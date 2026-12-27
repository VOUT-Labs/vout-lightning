
use bitcoin::absolute::LockTime;
use bitcoin::hashes::Hash;
use bitcoin::secp256k1::{Message, PublicKey, Secp256k1, SecretKey};
use bitcoin::sighash::{EcdsaSighashType, SighashCache};
use bitcoin::{Amount, OutPoint, ScriptBuf, Sequence, Transaction, TxIn, TxOut, Witness};
use lightning::ln::chan_utils::{
    ChannelTransactionParameters, HTLCOutputInCommitment, TxCreationKeys, get_htlc_redeemscript,
    get_revokeable_redeemscript,
};
use lightning::sign::ecdsa::EcdsaChannelSigner;
use lightning::sign::{ChannelSigner, KeysManager};
use lightning::util::persist::KVStoreSync;
use lightning::util::ser::{Readable, ReadableArgs, Writeable, Writer};
use lightning_persister::fs_store::FilesystemStore;
use std::fs::{self, File};
use std::path::Path;
use std::sync::Mutex;

const NAMESPACE: &str = "rgb_justice_quarantine_v1";
const VERSION: u8 = 1;
const MAX_RECORD_BYTES: u64 = 65_536;
const ANTI_REORG_DEPTH: u32 = 6;
const CONTESTED_DEPTH: u32 = 1;
const MAX_FEE_RATE_SAT_PER_KW: u32 = 250_000;
static QUARANTINE_WRITER: Mutex<()> = Mutex::new(());

#[derive(Clone, PartialEq, Eq)]
pub enum JusticeOutputKind {
    ToLocal,
    Htlc(HTLCOutputInCommitment),
}

#[derive(Clone, Copy)]
pub enum JusticeParent<'a> {
    Direct(&'a Transaction),
    SecondStage {
        htlc_transaction: &'a Transaction,
        commitment: &'a Transaction,
    },
}

impl<'a> JusticeParent<'a> {
    pub fn source_transaction(&self) -> &'a Transaction {
        match self {
            Self::Direct(parent) => parent,
            Self::SecondStage {
                htlc_transaction, ..
            } => htlc_transaction,
        }
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct QuarantinedJusticeOutput {
    pub source: OutPoint,
    pub amount_sat: u64,
    pub channel_keys_id: [u8; 32],
    pub channel_parameters: ChannelTransactionParameters,
    pub per_commitment_secret: SecretKey,
    pub kind: JusticeOutputKind,
}

impl Writeable for QuarantinedJusticeOutput {
    fn write<W: Writer>(&self, writer: &mut W) -> Result<(), lightning::io::Error> {
        self.source.write(writer)?;
        self.amount_sat.write(writer)?;
        self.channel_keys_id.write(writer)?;
        self.per_commitment_secret.write(writer)?;
        match &self.kind {
            JusticeOutputKind::ToLocal => 0u8.write(writer)?,
            JusticeOutputKind::Htlc(htlc) => {
                1u8.write(writer)?;
                htlc.write(writer)?;
            }
        }
        self.channel_parameters.write(writer)
    }
}

impl Readable for QuarantinedJusticeOutput {
    fn read<R: lightning::io::Read>(
        reader: &mut R,
    ) -> Result<Self, lightning::ln::msgs::DecodeError> {
        let source = Readable::read(reader)?;
        let amount_sat = Readable::read(reader)?;
        let channel_keys_id = Readable::read(reader)?;
        let per_commitment_secret = Readable::read(reader)?;
        let kind = match u8::read(reader)? {
            0 => JusticeOutputKind::ToLocal,
            1 => JusticeOutputKind::Htlc(Readable::read(reader)?),
            _ => return Err(lightning::ln::msgs::DecodeError::InvalidValue),
        };
        Ok(Self {
            source,
            amount_sat,
            channel_keys_id,
            per_commitment_secret,
            kind,
            channel_parameters: ReadableArgs::read(reader, None)?,
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RgbJusticeError {
    InvalidDescriptor,
    InvalidParent,
    InvalidDestination,
    InvalidFeeRate,
    InvalidConfirmation,
    ImmatureOutput,
    InsufficientFunds,
    InvalidAnchor,
    InvalidTransaction,
    WrongKeys,
    SigningFailed,
}

impl std::fmt::Display for RgbJusticeError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "RGB justice recovery refused: {self:?}")
    }
}
impl std::error::Error for RgbJusticeError {}

impl QuarantinedJusticeOutput {
    pub fn validate_descriptor(&self) -> Result<(), RgbJusticeError> {
        let p = &self.channel_parameters;
        if !p.is_populated()
            || !p.channel_type_features.supports_rgb_channel()
            || !p.channel_type_features.supports_static_remote_key()
            || p.channel_type_features.supports_zero_conf()
            || p.channel_type_features
                .supports_anchor_zero_fee_commitments()
            || p.holder_selected_contest_delay == 0
            || self.amount_sat == 0
            || self.amount_sat > p.channel_value_satoshis
            || p.channel_value_satoshis > Amount::MAX_MONEY.to_sat()
        {
            return Err(RgbJusticeError::InvalidDescriptor);
        }
        if let JusticeOutputKind::Htlc(htlc) = &self.kind {
            if htlc.transaction_output_index != Some(self.source.vout)
                || htlc.amount_msat / 1000 != self.amount_sat
                || htlc.rgb_amount == Some(0)
                || htlc.cltv_expiry >= 500_000_000
            {
                return Err(RgbJusticeError::InvalidDescriptor);
            }
        }
        Ok(())
    }

    fn transaction_keys(&self) -> Result<TxCreationKeys, RgbJusticeError> {
        self.validate_descriptor()?;
        let secp = Secp256k1::new();
        let p = &self.channel_parameters;
        let remote = &p
            .counterparty_parameters
            .as_ref()
            .ok_or(RgbJusticeError::InvalidDescriptor)?
            .pubkeys;
        let point = PublicKey::from_secret_key(&secp, &self.per_commitment_secret);
        Ok(TxCreationKeys::from_channel_static_keys(
            &point,
            remote,
            &p.holder_pubkeys,
            &secp,
        ))
    }

    fn witness_script(&self) -> Result<ScriptBuf, RgbJusticeError> {
        let keys = self.transaction_keys()?;
        Ok(match &self.kind {
            JusticeOutputKind::ToLocal => get_revokeable_redeemscript(
                &keys.revocation_key,
                self.channel_parameters.holder_selected_contest_delay,
                &keys.broadcaster_delayed_payment_key,
            ),
            JusticeOutputKind::Htlc(htlc) => {
                get_htlc_redeemscript(htlc, &self.channel_parameters.channel_type_features, &keys)
            }
        })
    }

    fn witness_branch(&self) -> Result<Vec<u8>, RgbJusticeError> {
        Ok(match self.kind {
            JusticeOutputKind::ToLocal => vec![1],
            JusticeOutputKind::Htlc(_) => self
                .transaction_keys()?
                .revocation_key
                .to_public_key()
                .serialize()
                .to_vec(),
        })
    }

    pub fn required_depth(&self) -> u32 {
        match self.kind {
            JusticeOutputKind::ToLocal => ANTI_REORG_DEPTH,
            JusticeOutputKind::Htlc(_) => CONTESTED_DEPTH,
        }
    }

    fn validate_confirmation(&self, height: u32, tip: u32) -> Result<(), RgbJusticeError> {
        let depth = tip
            .checked_sub(height)
            .and_then(|delta| delta.checked_add(1))
            .filter(|_| height > 0 && tip < 500_000_000)
            .ok_or(RgbJusticeError::InvalidConfirmation)?;
        if depth < self.required_depth() {
            return Err(RgbJusticeError::ImmatureOutput);
        }
        Ok(())
    }

    pub fn validate_parent(
        &self,
        parent: &Transaction,
        height: u32,
        tip: u32,
    ) -> Result<(), RgbJusticeError> {
        self.validate_descriptor()?;
        let funding = self
            .channel_parameters
            .funding_outpoint
            .ok_or(RgbJusticeError::InvalidDescriptor)?;
        let output = parent
            .output
            .get(self.source.vout as usize)
            .ok_or(RgbJusticeError::InvalidParent)?;
        if parent.compute_txid() != self.source.txid
            || parent.version != bitcoin::transaction::Version::TWO
            || parent.input.len() != 1
            || parent.input[0].previous_output != funding.into_bitcoin_outpoint()
            || output.value != Amount::from_sat(self.amount_sat)
            || output.script_pubkey != self.witness_script()?.to_p2wsh()
        {
            return Err(RgbJusticeError::InvalidParent);
        }
        self.validate_confirmation(height, tip)
    }

    pub fn validate_second_stage_parent(
        &self,
        htlc_transaction: &Transaction,
        commitment: &Transaction,
        height: u32,
        tip: u32,
    ) -> Result<(), RgbJusticeError> {
        self.validate_descriptor()?;
        if self.kind != JusticeOutputKind::ToLocal {
            return Err(RgbJusticeError::InvalidParent);
        }
        let funding = self
            .channel_parameters
            .funding_outpoint
            .ok_or(RgbJusticeError::InvalidDescriptor)?;
        let commitment_txid = commitment.compute_txid();
        if commitment_txid == self.source.txid
            || commitment.version != bitcoin::transaction::Version::TWO
            || commitment.input.len() != 1
            || commitment.input[0].previous_output != funding.into_bitcoin_outpoint()
        {
            return Err(RgbJusticeError::InvalidParent);
        }
        let index = self.source.vout as usize;
        let input = htlc_transaction
            .input
            .get(index)
            .ok_or(RgbJusticeError::InvalidParent)?;
        let output = htlc_transaction
            .output
            .get(index)
            .ok_or(RgbJusticeError::InvalidParent)?;
        let witness: Vec<_> = input.witness.iter().collect();
        if htlc_transaction.compute_txid() != self.source.txid
            || htlc_transaction.version != bitcoin::transaction::Version::TWO
            || input.previous_output.txid != commitment_txid
            || witness.len() != 5
            || output.value != Amount::from_sat(self.amount_sat)
            || output.script_pubkey != self.witness_script()?.to_p2wsh()
        {
            return Err(RgbJusticeError::InvalidParent);
        }
        let spent = commitment
            .output
            .get(input.previous_output.vout as usize)
            .ok_or(RgbJusticeError::InvalidParent)?;
        let revealed = ScriptBuf::from_bytes(witness[4].to_vec());
        if spent.script_pubkey != revealed.to_p2wsh()
            || !revealed
                .as_bytes()
                .starts_with(&self.htlc_revocation_prefix()?)
        {
            return Err(RgbJusticeError::InvalidParent);
        }
        self.validate_confirmation(height, tip)
    }

    fn htlc_revocation_prefix(&self) -> Result<Vec<u8>, RgbJusticeError> {
        let revocation = self.transaction_keys()?.revocation_key.to_public_key();
        let hash = bitcoin::PubkeyHash::hash(&revocation.serialize());
        let mut prefix = vec![0x76, 0xa9, 0x14];
        prefix.extend_from_slice(hash.as_byte_array());
        prefix.extend_from_slice(&[0x87, 0x63, 0xac, 0x67]);
        Ok(prefix)
    }

    pub fn validate_saved(
        &self,
        parent: JusticeParent<'_>,
        signed: &Transaction,
        height: u32,
        tip: u32,
    ) -> Result<(), RgbJusticeError> {
        self.validate_proof(parent, height, tip)?;
        self.validate_claim(signed, tip)
    }

    pub fn validate_proof(
        &self,
        parent: JusticeParent<'_>,
        height: u32,
        tip: u32,
    ) -> Result<(), RgbJusticeError> {
        match parent {
            JusticeParent::Direct(parent) => self.validate_parent(parent, height, tip),
            JusticeParent::SecondStage {
                htlc_transaction,
                commitment,
            } => self.validate_second_stage_parent(htlc_transaction, commitment, height, tip),
        }
    }

    fn validate_claim(&self, tx: &Transaction, tip: u32) -> Result<(), RgbJusticeError> {
        if tx.version != bitcoin::transaction::Version::TWO
            || tx.input.len() != 1
            || tx.output.len() != 2
            || tx.input[0].previous_output != self.source
            || !tx.input[0].script_sig.is_empty()
            || tx.input[0].sequence != Sequence::ENABLE_RBF_NO_LOCKTIME
            || !tx.lock_time.is_block_height()
            || tx.lock_time.to_consensus_u32() > tip
        {
            return Err(RgbJusticeError::InvalidTransaction);
        }
        let anchor = tx.output[0].script_pubkey.as_bytes();
        if tx.output[0].value != Amount::ZERO
            || anchor.len() != 34
            || anchor[..2] != [0x6a, 0x20]
            || anchor[2..] == [0; 32]
        {
            return Err(RgbJusticeError::InvalidAnchor);
        }
        let destination = &tx.output[1];
        if !valid_destination(&destination.script_pubkey)
            || destination.value < destination.script_pubkey.minimal_non_dust()
            || destination.value >= Amount::from_sat(self.amount_sat)
        {
            return Err(RgbJusticeError::InvalidTransaction);
        }
        let witness: Vec<_> = tx.input[0].witness.iter().collect();
        let script = self.witness_script()?;
        if witness.len() != 3
            || witness[2] != script.as_bytes()
            || witness[1] != self.witness_branch()?
        {
            return Err(RgbJusticeError::InvalidTransaction);
        }
        let signature = bitcoin::ecdsa::Signature::from_slice(witness[0])
            .map_err(|_| RgbJusticeError::SigningFailed)?;
        if signature.sighash_type != EcdsaSighashType::All {
            return Err(RgbJusticeError::SigningFailed);
        }
        let sighash = SighashCache::new(tx)
            .p2wsh_signature_hash(
                0,
                &script,
                Amount::from_sat(self.amount_sat),
                EcdsaSighashType::All,
            )
            .map_err(|_| RgbJusticeError::SigningFailed)?;
        Secp256k1::new()
            .verify_ecdsa(
                &Message::from_digest(sighash.to_byte_array()),
                &signature.signature,
                &self.transaction_keys()?.revocation_key.to_public_key(),
            )
            .map_err(|_| RgbJusticeError::SigningFailed)
    }
}

fn valid_destination(script: &ScriptBuf) -> bool {
    script.is_p2wpkh() || script.is_p2wsh() || script.is_p2tr()
}

pub struct RgbJusticePlan {
    record: QuarantinedJusticeOutput,
    transaction: Transaction,
    confirmation_height: u32,
    expected_max_weight: u64,
    fee_sats: u64,
}

impl RgbJusticePlan {
    pub fn prepare(
        record: &QuarantinedJusticeOutput,
        parent: JusticeParent<'_>,
        destination: ScriptBuf,
        fee_sat_per_kw: u32,
        height: u32,
        tip: u32,
    ) -> Result<Self, RgbJusticeError> {
        record.validate_proof(parent, height, tip)?;
        if !valid_destination(&destination) {
            return Err(RgbJusticeError::InvalidDestination);
        }
        if fee_sat_per_kw == 0 || fee_sat_per_kw > MAX_FEE_RATE_SAT_PER_KW {
            return Err(RgbJusticeError::InvalidFeeRate);
        }
        let mut transaction = Transaction {
            version: bitcoin::transaction::Version::TWO,
            lock_time: LockTime::from_height(tip)
                .map_err(|_| RgbJusticeError::InvalidConfirmation)?,
            input: vec![TxIn {
                previous_output: record.source,
                script_sig: ScriptBuf::new(),
                sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
                witness: Witness::new(),
            }],
            output: vec![
                TxOut {
                    value: Amount::ZERO,
                    script_pubkey: ScriptBuf::new_op_return([0; 32]),
                },
                TxOut {
                    value: Amount::from_sat(record.amount_sat),
                    script_pubkey: destination.clone(),
                },
            ],
        };
        let script = record.witness_script()?;
        let branch = record.witness_branch()?;
        transaction.input[0].witness =
            Witness::from_slice(&[&[0u8; 73][..], branch.as_slice(), script.as_bytes()]);
        let expected_max_weight = transaction.weight().to_wu();
        transaction.input[0].witness.clear();
        let fee_sats = expected_max_weight
            .checked_mul(u64::from(fee_sat_per_kw))
            .ok_or(RgbJusticeError::InvalidFeeRate)?
            .div_ceil(1000);
        let payout = record
            .amount_sat
            .checked_sub(fee_sats)
            .ok_or(RgbJusticeError::InsufficientFunds)?;
        if payout < destination.minimal_non_dust().to_sat() || fee_sats == 0 {
            return Err(RgbJusticeError::InsufficientFunds);
        }
        transaction.output[1].value = Amount::from_sat(payout);
        Ok(Self {
            record: record.clone(),
            transaction,
            confirmation_height: height,
            expected_max_weight,
            fee_sats,
        })
    }

    pub fn unsigned_transaction(&self) -> Transaction {
        let mut tx = self.transaction.clone();
        tx.output.remove(0);
        tx
    }

    pub fn fee_sats(&self) -> u64 {
        self.fee_sats
    }
    pub fn destination_vout(&self) -> u32 {
        1
    }

    pub fn sign(
        &self,
        keys: &KeysManager,
        anchor: [u8; 32],
        height: u32,
        tip: u32,
    ) -> Result<Transaction, RgbJusticeError> {
        if anchor == [0; 32] {
            return Err(RgbJusticeError::InvalidAnchor);
        }
        if height != self.confirmation_height || tip < self.transaction.lock_time.to_consensus_u32()
        {
            return Err(RgbJusticeError::InvalidConfirmation);
        }
        self.record.validate_confirmation(height, tip)?;
        let secp = Secp256k1::new();
        let signer = keys.derive_channel_keys(&self.record.channel_keys_id);
        if signer.pubkeys(&secp) != self.record.channel_parameters.holder_pubkeys {
            return Err(RgbJusticeError::WrongKeys);
        }
        let mut tx = self.transaction.clone();
        tx.output[0].script_pubkey = ScriptBuf::new_op_return(anchor);
        let signature = match &self.record.kind {
            JusticeOutputKind::ToLocal => signer.sign_justice_revoked_output(
                &self.record.channel_parameters,
                &tx,
                0,
                self.record.amount_sat,
                &self.record.per_commitment_secret,
                &secp,
            ),
            JusticeOutputKind::Htlc(htlc) => signer.sign_justice_revoked_htlc(
                &self.record.channel_parameters,
                &tx,
                0,
                self.record.amount_sat,
                &self.record.per_commitment_secret,
                htlc,
                &secp,
            ),
        }
        .map_err(|_| RgbJusticeError::SigningFailed)?;
        let signature = bitcoin::ecdsa::Signature::sighash_all(signature).to_vec();
        let branch = self.record.witness_branch()?;
        let script = self.record.witness_script()?;
        tx.input[0].witness =
            Witness::from_slice(&[signature.as_slice(), branch.as_slice(), script.as_bytes()]);
        if tx.weight().to_wu() > self.expected_max_weight {
            return Err(RgbJusticeError::SigningFailed);
        }
        self.record.validate_claim(&tx, tip)?;
        Ok(tx)
    }
}

pub struct RgbJusticeQuarantine {
    store: FilesystemStore,
}

impl RgbJusticeQuarantine {
    pub fn at(node_directory: &Path) -> Self {
        Self {
            store: FilesystemStore::new(node_directory.to_path_buf()),
        }
    }

    pub fn hold(&self, record: &QuarantinedJusticeOutput) -> Result<(), lightning::io::Error> {
        let _guard = QUARANTINE_WRITER
            .lock()
            .map_err(|_| invalid_record("justice quarantine lock poisoned"))?;
        record
            .validate_descriptor()
            .map_err(|_| invalid_record("invalid justice descriptor"))?;
        let directory = self.store.get_data_dir().join(NAMESPACE);
        ensure_private_directory(&directory)?;
        let key = record_key(record.source);
        let path = directory.join(&key);
        let mut canonical = record.clone();
        if let JusticeOutputKind::Htlc(htlc) = &mut canonical.kind {
            htlc.rgb_amount = None;
        }
        let mut bytes = vec![VERSION];
        canonical.write(&mut bytes)?;
        if bytes.len() as u64 > MAX_RECORD_BYTES {
            return Err(invalid_record("justice descriptor too large"));
        }
        match fs::symlink_metadata(&path) {
            Ok(metadata) => {
                if !metadata.is_file() || metadata.len() > MAX_RECORD_BYTES {
                    return Err(invalid_record("unsafe justice quarantine entry"));
                }
                if self.store.read(NAMESPACE, "", &key)? != bytes {
                    return Err(invalid_record("conflicting justice descriptor"));
                }
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                self.store.write(NAMESPACE, "", &key, bytes)?;
            }
            Err(error) => return Err(error.into()),
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&path, fs::Permissions::from_mode(0o600))?;
        }
        if !private_permissions(&fs::symlink_metadata(&path)?, 0o600) {
            return Err(invalid_record(
                "justice quarantine entry must be owner-only",
            ));
        }
        File::open(&path)?.sync_all()?;
        File::open(&directory)?.sync_all()?;
        File::open(self.store.get_data_dir())?.sync_all()?;
        Ok(())
    }

    pub fn read_pending(
        node_directory: &Path,
    ) -> Result<Vec<QuarantinedJusticeOutput>, lightning::io::Error> {
        let store = FilesystemStore::new(node_directory.to_path_buf());
        let directory = node_directory.join(NAMESPACE);
        match fs::symlink_metadata(&directory) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(error) => return Err(error.into()),
            Ok(metadata) => validate_private_directory(&metadata)?,
        }
        let mut records = Vec::new();
        for key in store.list(NAMESPACE, "")? {
            let metadata = fs::symlink_metadata(directory.join(&key))?;
            if !metadata.is_file()
                || metadata.len() > MAX_RECORD_BYTES
                || !private_permissions(&metadata, 0o600)
            {
                return Err(invalid_record("unsafe justice quarantine entry"));
            }
            let bytes = store.read(NAMESPACE, "", &key)?;
            if bytes.first() != Some(&VERSION) {
                return Err(invalid_record("unsupported justice descriptor version"));
            }
            let mut reader = std::io::Cursor::new(&bytes[1..]);
            let record = QuarantinedJusticeOutput::read(&mut reader)
                .map_err(|_| invalid_record("invalid justice descriptor encoding"))?;
            if reader.position() != (bytes.len() - 1) as u64 || record_key(record.source) != key {
                return Err(invalid_record("justice descriptor does not match record"));
            }
            record
                .validate_descriptor()
                .map_err(|_| invalid_record("invalid justice descriptor"))?;
            records.push(record);
        }
        records.sort_unstable_by_key(|record| record.source);
        Ok(records)
    }
}

fn invalid_record(message: &'static str) -> lightning::io::Error {
    lightning::io::Error::new(lightning::io::ErrorKind::InvalidData, message)
}
fn record_key(source: OutPoint) -> String {
    format!("{}-{}", source.txid, source.vout)
}
fn private_permissions(metadata: &fs::Metadata, permissions: u32) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        metadata.permissions().mode() & 0o777 == permissions
    }
    #[cfg(not(unix))]
    {
        let _ = (metadata, permissions);
        false
    }
}
fn validate_private_directory(metadata: &fs::Metadata) -> Result<(), lightning::io::Error> {
    if !metadata.is_dir() || !private_permissions(metadata, 0o700) {
        return Err(invalid_record(
            "justice quarantine directory must be owner-only",
        ));
    }
    Ok(())
}
fn ensure_private_directory(path: &Path) -> Result<(), lightning::io::Error> {
    match fs::symlink_metadata(path) {
        Ok(metadata) => validate_private_directory(&metadata)?,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            let mut builder = fs::DirBuilder::new();
            #[cfg(unix)]
            {
                use std::os::unix::fs::DirBuilderExt;
                builder.mode(0o700);
            }
            builder.create(path)?;
            validate_private_directory(&fs::symlink_metadata(path)?)?;
        }
        Err(error) => return Err(error.into()),
    }
    File::open(path)?.sync_all()?;
    File::open(
        path.parent()
            .ok_or_else(|| invalid_record("missing node directory"))?,
    )?
    .sync_all()?;
    Ok(())
}

#[cfg(test)]
pub(crate) fn test_justice_fixture(
    kind: Option<bool>,
    anchors: bool,
) -> (KeysManager, QuarantinedJusticeOutput, Transaction) {
    tests::fixture(kind, anchors)
}

#[cfg(test)]
mod tests {
    use super::*;
    use lightning::chain::transaction::OutPoint as LdkOutPoint;
    use lightning::ln::chan_utils::CounterpartyChannelTransactionParameters;
    use lightning::sign::SignerProvider;
    use lightning::types::features::ChannelTypeFeatures;
    use lightning::types::payment::PaymentHash;

    pub(super) fn fixture(
        kind: Option<bool>,
        anchors: bool,
    ) -> (KeysManager, QuarantinedJusticeOutput, Transaction) {
        let secp = Secp256k1::new();
        let keys = KeysManager::new(&[71; 32], 1, 0, true);
        let remote_keys = KeysManager::new(&[72; 32], 1, 0, true);
        let channel_keys_id = keys.generate_channel_keys_id(false, 1);
        let signer = keys.derive_channel_keys(&channel_keys_id);
        let remote = remote_keys.derive_channel_keys(&channel_keys_id);
        let mut features = if anchors {
            ChannelTypeFeatures::anchors_zero_htlc_fee_and_dependencies()
        } else {
            ChannelTypeFeatures::only_static_remote_key()
        };
        features.set_rgb_channel_required();
        let funding = LdkOutPoint {
            txid: bitcoin::Txid::from_byte_array([73; 32]),
            index: 0,
        };
        let secret = remote.release_commitment_secret(42).unwrap();
        let mut record = QuarantinedJusticeOutput {
            source: OutPoint {
                txid: bitcoin::Txid::all_zeros(),
                vout: 0,
            },
            amount_sat: 20_000,
            channel_keys_id,
            channel_parameters: ChannelTransactionParameters {
                holder_pubkeys: signer.pubkeys(&secp),
                holder_selected_contest_delay: 144,
                is_outbound_from_holder: true,
                counterparty_parameters: Some(CounterpartyChannelTransactionParameters {
                    pubkeys: remote.pubkeys(&secp),
                    selected_contest_delay: 144,
                }),
                funding_outpoint: Some(funding),
                splice_parent_funding_txid: None,
                channel_type_features: features,
                channel_value_satoshis: 100_000,
            },
            per_commitment_secret: SecretKey::from_slice(&secret).unwrap(),
            kind: kind
                .map(|offered| {
                    JusticeOutputKind::Htlc(HTLCOutputInCommitment {
                        offered,
                        amount_msat: 20_000_000,
                        cltv_expiry: 500,
                        rgb_amount: Some(200),
                        asset_amount: None,
                        payment_hash: PaymentHash([74; 32]),
                        transaction_output_index: Some(0),
                    })
                })
                .unwrap_or(JusticeOutputKind::ToLocal),
        };
        let parent = Transaction {
            version: bitcoin::transaction::Version::TWO,
            lock_time: LockTime::ZERO,
            input: vec![TxIn {
                previous_output: funding.into_bitcoin_outpoint(),
                script_sig: ScriptBuf::new(),
                sequence: Sequence::ZERO,
                witness: Witness::new(),
            }],
            output: vec![TxOut {
                value: Amount::from_sat(record.amount_sat),
                script_pubkey: record.witness_script().unwrap().to_p2wsh(),
            }],
        };
        record.source.txid = parent.compute_txid();
        (keys, record, parent)
    }

    fn second_stage_fixture(
        offered: bool,
        anchors: bool,
        index: usize,
    ) -> (
        KeysManager,
        QuarantinedJusticeOutput,
        Transaction,
        Transaction,
    ) {
        let (keys, mut record, _) = fixture(None, anchors);
        let htlc = HTLCOutputInCommitment {
            offered,
            amount_msat: 21_000_000,
            cltv_expiry: 500,
            rgb_amount: Some(200),
            asset_amount: None,
            payment_hash: PaymentHash([74; 32]),
            transaction_output_index: Some(1),
        };
        let htlc_script = get_htlc_redeemscript(
            &htlc,
            &record.channel_parameters.channel_type_features,
            &record.transaction_keys().unwrap(),
        );
        let funding = record.channel_parameters.funding_outpoint.unwrap();
        let commitment = Transaction {
            version: bitcoin::transaction::Version::TWO,
            lock_time: LockTime::ZERO,
            input: vec![TxIn {
                previous_output: funding.into_bitcoin_outpoint(),
                script_sig: ScriptBuf::new(),
                sequence: Sequence::ZERO,
                witness: Witness::new(),
            }],
            output: vec![
                TxOut {
                    value: Amount::from_sat(30_000),
                    script_pubkey: record.witness_script().unwrap().to_p2wsh(),
                },
                TxOut {
                    value: Amount::from_sat(21_000),
                    script_pubkey: htlc_script.to_p2wsh(),
                },
            ],
        };
        let witness = Witness::from_slice(&[
            &[][..],
            &[71u8; 71][..],
            &[72u8; 71][..],
            if offered { &[73u8; 32][..] } else { &[][..] },
            htlc_script.as_bytes(),
        ]);
        let filler = TxIn {
            previous_output: OutPoint {
                txid: bitcoin::Txid::from_byte_array([90; 32]),
                vout: 7,
            },
            script_sig: ScriptBuf::new(),
            sequence: Sequence::ZERO,
            witness: Witness::from_slice(&[&[9u8; 71][..], &[1u8][..]]),
            ..Default::default()
        };
        let dust = TxOut {
            value: Amount::from_sat(600),
            script_pubkey: destination(),
        };
        let mut htlc_transaction = Transaction {
            version: bitcoin::transaction::Version::TWO,
            lock_time: LockTime::ZERO,
            input: vec![filler; index],
            output: vec![dust; index],
        };
        htlc_transaction.input.push(TxIn {
            previous_output: OutPoint {
                txid: commitment.compute_txid(),
                vout: 1,
            },
            script_sig: ScriptBuf::new(),
            sequence: Sequence::ZERO,
            witness,
        });
        htlc_transaction.output.push(TxOut {
            value: Amount::from_sat(record.amount_sat),
            script_pubkey: record.witness_script().unwrap().to_p2wsh(),
        });
        record.source = OutPoint {
            txid: htlc_transaction.compute_txid(),
            vout: index as u32,
        };
        (keys, record, htlc_transaction, commitment)
    }

    fn destination() -> ScriptBuf {
        ScriptBuf::new_p2wpkh(&bitcoin::WPubkeyHash::from_byte_array([75; 20]))
    }
    fn plan(record: &QuarantinedJusticeOutput, parent: &Transaction) -> RgbJusticePlan {
        RgbJusticePlan::prepare(
            record,
            JusticeParent::Direct(parent),
            destination(),
            1001,
            100,
            105,
        )
        .unwrap()
    }

    #[test]
    fn real_revocation_signatures_cover_to_local_and_both_htlc_branches_without_waiting() {
        for kind in [None, Some(true), Some(false)] {
            for anchors in [false, true] {
                let (keys, record, parent) = fixture(kind, anchors);
                let plan = plan(&record, &parent);
                let tx = plan.sign(&keys, [8; 32], 100, 105).unwrap();
                record
                    .validate_saved(JusticeParent::Direct(&parent), &tx, 100, 105)
                    .unwrap();
                assert_eq!(tx.input[0].sequence, Sequence::ENABLE_RBF_NO_LOCKTIME);
                assert_eq!(tx.lock_time.to_consensus_u32(), 105);
                assert_eq!(
                    tx.output[1].value.to_sat() + plan.fee_sats(),
                    record.amount_sat
                );
                assert!(plan.fee_sats() >= (tx.weight().to_wu() * 1001).div_ceil(1000));
                assert_eq!(plan.unsigned_transaction().output.len(), 1);
                assert_eq!(plan.destination_vout(), 1);
                let branch = tx.input[0].witness.iter().nth(1).unwrap();
                assert_eq!(branch.len(), if kind.is_none() { 1 } else { 33 });
            }
        }
    }

    #[test]
    fn direct_parent_proof_rejects_second_stage_foreign_value_script_and_secret() {
        for kind in [None, Some(true), Some(false)] {
            let (_, record, parent) = fixture(kind, true);
            for change in 0..5 {
                let mut p = parent.clone();
                let mut r = record.clone();
                match change {
                    0 => p.input[0].previous_output.txid = bitcoin::Txid::from_byte_array([9; 32]),
                    1 => p.input.push(p.input[0].clone()),
                    2 => p.output[0].value -= Amount::from_sat(1),
                    3 => p.output[0].script_pubkey = destination(),
                    _ => r.per_commitment_secret = SecretKey::from_slice(&[9; 32]).unwrap(),
                }
                r.source.txid = p.compute_txid();
                assert_eq!(
                    r.validate_parent(&p, 100, 105),
                    Err(RgbJusticeError::InvalidParent)
                );
            }
            let depth = record.required_depth();
            assert_eq!(depth, if kind.is_none() { 6 } else { 1 });
            assert_eq!(
                record.validate_parent(&parent, 100, 98 + depth),
                Err(if depth > 1 {
                    RgbJusticeError::ImmatureOutput
                } else {
                    RgbJusticeError::InvalidConfirmation
                })
            );
            record.validate_parent(&parent, 100, 99 + depth).unwrap();
            assert_eq!(
                record.validate_parent(&parent, 0, 105),
                Err(RgbJusticeError::InvalidConfirmation)
            );
            assert_eq!(
                record.validate_parent(&parent, 106, 105),
                Err(RgbJusticeError::InvalidConfirmation)
            );
        }
    }

    #[test]
    fn every_signed_payout_anchor_source_and_branch_is_bound() {
        for kind in [None, Some(true), Some(false)] {
            let (keys, record, parent) = fixture(kind, true);
            let tx = plan(&record, &parent)
                .sign(&keys, [8; 32], 100, 105)
                .unwrap();
            for change in 0..8 {
                let mut bad = tx.clone();
                match change {
                    0 => bad.output[0].script_pubkey = ScriptBuf::new_op_return([9; 32]),
                    1 => bad.output[1].value -= Amount::from_sat(1),
                    2 => {
                        bad.output[1].script_pubkey =
                            ScriptBuf::new_p2wpkh(&bitcoin::WPubkeyHash::from_byte_array([9; 20]))
                    }
                    3 => bad.input[0].previous_output.vout += 1,
                    4 => bad.output.push(bad.output[1].clone()),
                    5 => bad.input.push(bad.input[0].clone()),
                    6 => bad.lock_time = LockTime::from_height(106).unwrap(),
                    _ => {
                        let mut witness: Vec<Vec<u8>> =
                            bad.input[0].witness.iter().map(|v| v.to_vec()).collect();
                        witness[1] = vec![];
                        bad.input[0].witness = Witness::from_slice(&witness);
                    }
                }
                assert!(
                    record
                        .validate_saved(JusticeParent::Direct(&parent), &bad, 100, 105)
                        .is_err()
                );
            }
        }
    }

    #[test]
    fn descriptors_keys_fees_and_changed_confirmation_fail_closed() {
        let (keys, record, parent) = fixture(Some(true), true);
        let plan = plan(&record, &parent);
        assert_eq!(
            plan.sign(&keys, [0; 32], 100, 105),
            Err(RgbJusticeError::InvalidAnchor)
        );
        assert_eq!(
            plan.sign(&keys, [8; 32], 99, 105),
            Err(RgbJusticeError::InvalidConfirmation)
        );
        let foreign = KeysManager::new(&[9; 32], 1, 0, true);
        assert_eq!(
            plan.sign(&foreign, [8; 32], 100, 105),
            Err(RgbJusticeError::WrongKeys)
        );
        for rate in [0, 250_001] {
            assert!(matches!(
                RgbJusticePlan::prepare(
                    &record,
                    JusticeParent::Direct(&parent),
                    destination(),
                    rate,
                    100,
                    105,
                ),
                Err(RgbJusticeError::InvalidFeeRate)
            ));
        }
        assert!(matches!(
            RgbJusticePlan::prepare(
                &record,
                JusticeParent::Direct(&parent),
                destination(),
                250_000,
                100,
                105,
            ),
            Err(RgbJusticeError::InsufficientFunds)
        ));
        for change in 0..7 {
            let mut bad = record.clone();
            match change {
                0 => bad.amount_sat += 1,
                1 => bad.source.vout += 1,
                2 => {
                    if let JusticeOutputKind::Htlc(h) = &mut bad.kind {
                        h.rgb_amount = Some(0);
                    }
                }
                3 => bad.channel_parameters.funding_outpoint = None,
                5 => bad.channel_parameters.channel_type_features.set_zero_conf_required(),
                6 => bad.channel_parameters.channel_type_features.set_anchor_zero_fee_commitments_required(),
                _ => {
                    bad.channel_parameters.channel_type_features =
                        ChannelTypeFeatures::only_static_remote_key()
                }
            }
            assert_eq!(
                bad.validate_descriptor(),
                Err(RgbJusticeError::InvalidDescriptor)
            );
        }
    }

    #[test]
    fn restart_retains_private_immutable_descriptors_and_normalizes_auxiliary_rgb_amount() {
        let dir = tempfile::tempdir().unwrap();
        let (_, mut record, _) = fixture(Some(true), true);
        let store = RgbJusticeQuarantine::at(dir.path());
        store.hold(&record).unwrap();
        if let JusticeOutputKind::Htlc(htlc) = &mut record.kind {
            htlc.rgb_amount = None;
        }
        store.hold(&record).unwrap();
        let loaded = RgbJusticeQuarantine::read_pending(dir.path()).unwrap();
        assert!(loaded.len() == 1 && loaded[0] == record);
        assert!(private_permissions(
            &fs::symlink_metadata(dir.path().join(NAMESPACE)).unwrap(),
            0o700
        ));
        let path = dir.path().join(NAMESPACE).join(record_key(record.source));
        assert!(private_permissions(
            &fs::symlink_metadata(&path).unwrap(),
            0o600
        ));
        let mut conflict = record.clone();
        conflict.per_commitment_secret = SecretKey::from_slice(&[9; 32]).unwrap();
        assert!(store.hold(&conflict).is_err());
        assert!(RgbJusticeQuarantine::read_pending(dir.path()).unwrap()[0] == record);
    }

    #[test]
    #[cfg(unix)]
    fn replay_repairs_file_permissions_but_never_follows_symlink_or_unsafe_directory() {
        use std::os::unix::fs::{PermissionsExt, symlink};
        let dir = tempfile::tempdir().unwrap();
        let (_, record, _) = fixture(None, true);
        let store = RgbJusticeQuarantine::at(dir.path());
        store.hold(&record).unwrap();
        let namespace = dir.path().join(NAMESPACE);
        let path = namespace.join(record_key(record.source));
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(RgbJusticeQuarantine::read_pending(dir.path()).is_err());
        store.hold(&record).unwrap();
        assert!(RgbJusticeQuarantine::read_pending(dir.path()).unwrap()[0] == record);
        fs::set_permissions(&namespace, fs::Permissions::from_mode(0o755)).unwrap();
        assert!(store.hold(&record).is_err());
        fs::set_permissions(&namespace, fs::Permissions::from_mode(0o700)).unwrap();
        let other = tempfile::tempdir().unwrap();
        symlink(&namespace, other.path().join(NAMESPACE)).unwrap();
        assert!(
            RgbJusticeQuarantine::at(other.path())
                .hold(&record)
                .is_err()
        );
        assert!(RgbJusticeQuarantine::read_pending(other.path()).is_err());
    }

    #[test]
    fn a_revoked_second_stage_is_swept_by_the_same_revocation_branch_without_waiting() {
        for offered in [true, false] {
            for anchors in [false, true] {
                for index in [0, 2] {
                    let (keys, record, htlc_transaction, commitment) =
                        second_stage_fixture(offered, anchors, index);
                    let parent = JusticeParent::SecondStage {
                        htlc_transaction: &htlc_transaction,
                        commitment: &commitment,
                    };
                    assert_eq!(parent.source_transaction(), &htlc_transaction);
                    let plan =
                        RgbJusticePlan::prepare(&record, parent, destination(), 1001, 100, 105)
                            .unwrap();
                    let tx = plan.sign(&keys, [8; 32], 100, 105).unwrap();
                    record.validate_saved(parent, &tx, 100, 105).unwrap();
                    assert_eq!(tx.input[0].previous_output, record.source);
                    assert_eq!(tx.input[0].witness.iter().nth(1).unwrap(), &[1u8]);
                    assert_eq!(tx.lock_time.to_consensus_u32(), 105);
                    assert_eq!(
                        tx.output[1].value.to_sat() + plan.fee_sats(),
                        record.amount_sat
                    );
                    assert_eq!(
                        record.validate_proof(parent, 100, 104),
                        Err(RgbJusticeError::ImmatureOutput)
                    );
                }
            }
        }
    }

    #[test]
    fn the_two_level_proof_refuses_every_broken_link_in_the_chain() {
        for offered in [true, false] {
            let (_, record, htlc_transaction, commitment) = second_stage_fixture(offered, true, 1);
            for change in 0..10 {
                let mut h = htlc_transaction.clone();
                let mut c = commitment.clone();
                let mut r = record.clone();
                let index = r.source.vout as usize;
                match change {
                    0 => c.input[0].previous_output.vout += 1,
                    1 => c.input.push(c.input[0].clone()),
                    2 => h.input[index].previous_output.txid =
                        bitcoin::Txid::from_byte_array([9; 32]),
                    3 => h.input.swap(0, index),
                    4 => h.input[index].witness = Witness::from_slice(&[&[1u8][..], &[2u8][..]]),
                    5 => h.output[index].value -= Amount::from_sat(1),
                    6 => h.output[index].script_pubkey = destination(),
                    7 => c.output[1].script_pubkey = destination(),
                    8 => {
                        h.input[index].previous_output.vout = 0;
                        let mut witness: Vec<Vec<u8>> =
                            h.input[index].witness.iter().map(<[u8]>::to_vec).collect();
                        witness[4] = r.witness_script().unwrap().to_bytes();
                        h.input[index].witness = Witness::from_slice(&witness);
                    }
                    _ => r.per_commitment_secret = SecretKey::from_slice(&[9; 32]).unwrap(),
                }
                r.source.txid = h.compute_txid();
                assert_eq!(
                    r.validate_second_stage_parent(&h, &c, 100, 105),
                    Err(RgbJusticeError::InvalidParent),
                    "change {change} was admitted"
                );
            }
        }
    }

    #[test]
    fn neither_depth_of_proof_accepts_the_other_shape() {
        let (_, second, htlc_transaction, commitment) = second_stage_fixture(true, true, 0);
        assert_eq!(
            second.validate_parent(&htlc_transaction, 100, 105),
            Err(RgbJusticeError::InvalidParent)
        );
        let (_, direct, parent) = fixture(None, true);
        assert_eq!(
            direct.validate_second_stage_parent(&parent, &parent, 100, 105),
            Err(RgbJusticeError::InvalidParent)
        );
        for offered in [true, false] {
            let (_, mut htlc_record, _) = fixture(Some(offered), true);
            htlc_record.source = second.source;
            assert_eq!(
                htlc_record.validate_second_stage_parent(&htlc_transaction, &commitment, 100, 105),
                Err(RgbJusticeError::InvalidParent)
            );
        }
    }
}
