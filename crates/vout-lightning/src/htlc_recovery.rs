
use bitcoin::absolute::LockTime;
use bitcoin::hashes::{Hash, sha256};
use bitcoin::secp256k1::{Message, PublicKey, Secp256k1};
use bitcoin::sighash::{EcdsaSighashType, SighashCache};
use bitcoin::{Amount, OutPoint, ScriptBuf, Sequence, Transaction, TxIn, TxOut, Witness};
use lightning::ln::chan_utils::{
    ChannelTransactionParameters, HTLCOutputInCommitment, TxCreationKeys, get_htlc_redeemscript,
};
use lightning::ln::channel_keys::HtlcKey;
use lightning::sign::ecdsa::EcdsaChannelSigner;
use lightning::sign::{ChannelSigner, KeysManager};
use lightning::types::payment::PaymentPreimage;
use lightning::util::persist::KVStoreSync;
use lightning::util::ser::{Readable, ReadableArgs, Writeable, Writer};
use lightning_persister::fs_store::FilesystemStore;
use std::fs::{self, File};
use std::path::Path;
use std::sync::Mutex;

const NAMESPACE: &str = "rgb_htlc_quarantine_v1";
const VERSION: u8 = 1;
const MAX_RECORD_BYTES: u64 = 65_536;
const ANTI_REORG_DEPTH: u32 = 6;
static QUARANTINE_WRITER: Mutex<()> = Mutex::new(());

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct QuarantinedCounterpartyHtlc {
    pub source: OutPoint,
    pub channel_keys_id: [u8; 32],
    pub channel_parameters: ChannelTransactionParameters,
    pub per_commitment_point: PublicKey,
    pub htlc: HTLCOutputInCommitment,
}

impl Writeable for QuarantinedCounterpartyHtlc {
    fn write<W: Writer>(&self, writer: &mut W) -> Result<(), lightning::io::Error> {
        self.source.write(writer)?;
        self.channel_keys_id.write(writer)?;
        self.per_commitment_point.write(writer)?;
        self.htlc.write(writer)?;
        self.channel_parameters.write(writer)
    }
}

impl Readable for QuarantinedCounterpartyHtlc {
    fn read<R: lightning::io::Read>(
        reader: &mut R,
    ) -> Result<Self, lightning::ln::msgs::DecodeError> {
        Ok(Self {
            source: Readable::read(reader)?,
            channel_keys_id: Readable::read(reader)?,
            per_commitment_point: Readable::read(reader)?,
            htlc: Readable::read(reader)?,
            channel_parameters: ReadableArgs::read(reader, None)?,
        })
    }
}

pub struct RgbHtlcQuarantine {
    store: FilesystemStore,
}

impl RgbHtlcQuarantine {
    pub fn at(node_directory: &Path) -> Self {
        Self {
            store: FilesystemStore::new(node_directory.to_path_buf()),
        }
    }

    pub fn hold(&self, record: &QuarantinedCounterpartyHtlc) -> Result<(), lightning::io::Error> {
        let _guard = QUARANTINE_WRITER
            .lock()
            .map_err(|_| invalid_record("HTLC quarantine lock poisoned"))?;
        record
            .validate_descriptor()
            .map_err(|_| invalid_record("invalid HTLC descriptor"))?;
        let directory = self.store.get_data_dir().join(NAMESPACE);
        ensure_private_directory(&directory)?;
        let key = record_key(record.source);
        let path = directory.join(&key);
        let mut bytes = vec![VERSION];
        record.write(&mut bytes)?;
        if bytes.len() as u64 > MAX_RECORD_BYTES {
            return Err(invalid_record("HTLC descriptor is too large"));
        }
        match fs::symlink_metadata(&path) {
            Ok(metadata) => {
                if !metadata.is_file() || metadata.len() > MAX_RECORD_BYTES {
                    return Err(invalid_record("unsafe HTLC quarantine entry"));
                }
                if self.store.read(NAMESPACE, "", &key)? != bytes {
                    return Err(invalid_record("conflicting HTLC descriptor"));
                }
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                self.store.write(NAMESPACE, "", &key, bytes)?;
            }
            Err(error) => return Err(error.into()),
        }
        make_private_file(&path)?;
        File::open(&path)?.sync_all()?;
        File::open(&directory)?.sync_all()?;
        File::open(self.store.get_data_dir())?.sync_all()?;
        Ok(())
    }

    pub fn read_pending(
        node_directory: &Path,
    ) -> Result<Vec<QuarantinedCounterpartyHtlc>, lightning::io::Error> {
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
                return Err(invalid_record("unsafe HTLC quarantine entry"));
            }
            let bytes = store.read(NAMESPACE, "", &key)?;
            if bytes.first() != Some(&VERSION) {
                return Err(invalid_record("unsupported HTLC descriptor version"));
            }
            let mut reader = std::io::Cursor::new(&bytes[1..]);
            let record = QuarantinedCounterpartyHtlc::read(&mut reader)
                .map_err(|_| invalid_record("invalid HTLC descriptor encoding"))?;
            if reader.position() != (bytes.len() - 1) as u64 || record_key(record.source) != key {
                return Err(invalid_record("HTLC descriptor does not match its record"));
            }
            record
                .validate_descriptor()
                .map_err(|_| invalid_record("invalid HTLC descriptor"))?;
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
            "HTLC quarantine directory must be owner-only",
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

fn make_private_file(path: &Path) -> Result<(), lightning::io::Error> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    }
    if !private_permissions(&fs::symlink_metadata(path)?, 0o600) {
        return Err(invalid_record("HTLC quarantine file must be owner-only"));
    }
    Ok(())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RgbHtlcClaimError {
    InvalidDescriptor,
    InvalidParent,
    InvalidDestination,
    InvalidFeeRate,
    InvalidConfirmation,
    ImmatureOutput,
    InvalidPreimage,
    InsufficientFunds,
    InvalidAnchor,
    InvalidTransaction,
    WrongKeys,
    SigningFailed,
}

impl std::fmt::Display for RgbHtlcClaimError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "RGB HTLC claim refused: {self:?}")
    }
}
impl std::error::Error for RgbHtlcClaimError {}

impl QuarantinedCounterpartyHtlc {
    fn validate_descriptor(&self) -> Result<(), RgbHtlcClaimError> {
        let params = &self.channel_parameters;
        if !params.is_populated()
            || !params.channel_type_features.supports_rgb_channel()
            || self.htlc.transaction_output_index != Some(self.source.vout)
            || self.htlc.rgb_amount == Some(0)
            || self.htlc.amount_msat / 1000 == 0
            || self.htlc.amount_msat / 1000 > params.channel_value_satoshis
            || params.channel_value_satoshis > Amount::MAX_MONEY.to_sat()
            || self.htlc.cltv_expiry >= 500_000_000
        {
            return Err(RgbHtlcClaimError::InvalidDescriptor);
        }
        Ok(())
    }

    fn witness_script(&self) -> Result<ScriptBuf, RgbHtlcClaimError> {
        self.validate_descriptor()?;
        let secp = Secp256k1::new();
        let params = &self.channel_parameters;
        let remote = &params
            .counterparty_parameters
            .as_ref()
            .ok_or(RgbHtlcClaimError::InvalidDescriptor)?
            .pubkeys;
        let keys = TxCreationKeys::from_channel_static_keys(
            &self.per_commitment_point,
            remote,
            &params.holder_pubkeys,
            &secp,
        );
        Ok(get_htlc_redeemscript(
            &self.htlc,
            &params.channel_type_features,
            &keys,
        ))
    }

    fn sequence(&self) -> Sequence {
        Sequence(u32::from(
            self.channel_parameters
                .channel_type_features
                .supports_anchors_zero_fee_htlc_tx()
                || self
                    .channel_parameters
                    .channel_type_features
                    .supports_anchor_zero_fee_commitments(),
        ))
    }

    fn validate_maturity(
        &self,
        confirmation_height: u32,
        tip_height: u32,
    ) -> Result<(), RgbHtlcClaimError> {
        let depth = tip_height
            .checked_sub(confirmation_height)
            .and_then(|delta| delta.checked_add(1))
            .filter(|_| confirmation_height > 0 && tip_height < 500_000_000)
            .ok_or(RgbHtlcClaimError::InvalidConfirmation)?;
        if depth < ANTI_REORG_DEPTH || (!self.htlc.offered && tip_height < self.htlc.cltv_expiry) {
            return Err(RgbHtlcClaimError::ImmatureOutput);
        }
        Ok(())
    }

    pub fn validate_parent(
        &self,
        parent: &Transaction,
        confirmation_height: u32,
        tip_height: u32,
    ) -> Result<(), RgbHtlcClaimError> {
        self.validate_descriptor()?;
        let funding = self
            .channel_parameters
            .funding_outpoint
            .ok_or(RgbHtlcClaimError::InvalidDescriptor)?;
        let output = parent
            .output
            .get(self.source.vout as usize)
            .ok_or(RgbHtlcClaimError::InvalidParent)?;
        if parent.compute_txid() != self.source.txid
            || parent.input.len() != 1
            || parent.input[0].previous_output != funding.into_bitcoin_outpoint()
            || output.value != self.htlc.to_bitcoin_amount()
            || output.script_pubkey != self.witness_script()?.to_p2wsh()
        {
            return Err(RgbHtlcClaimError::InvalidParent);
        }
        self.validate_maturity(confirmation_height, tip_height)
    }

    pub fn validate_saved(
        &self,
        parent: &Transaction,
        saved: &Transaction,
        confirmation_height: u32,
        tip_height: u32,
    ) -> Result<(), RgbHtlcClaimError> {
        self.validate_parent(parent, confirmation_height, tip_height)?;
        self.validate_claim(saved, tip_height)
    }

    fn validate_claim(&self, tx: &Transaction, tip_height: u32) -> Result<(), RgbHtlcClaimError> {
        if tx.version != bitcoin::transaction::Version::TWO
            || tx.input.len() != 1
            || tx.output.len() != 2
            || tx.input[0].previous_output != self.source
            || !tx.input[0].script_sig.is_empty()
            || tx.input[0].sequence != self.sequence()
            || !tx.lock_time.is_block_height()
            || tx.lock_time.to_consensus_u32() > tip_height
            || (!self.htlc.offered && tx.lock_time.to_consensus_u32() < self.htlc.cltv_expiry)
        {
            return Err(RgbHtlcClaimError::InvalidTransaction);
        }
        let anchor = tx.output[0].script_pubkey.as_bytes();
        if tx.output[0].value != Amount::ZERO
            || anchor.len() != 34
            || anchor[..2] != [0x6a, 0x20]
            || anchor[2..] == [0; 32]
        {
            return Err(RgbHtlcClaimError::InvalidAnchor);
        }
        let destination = &tx.output[1];
        if !valid_destination(&destination.script_pubkey)
            || destination.value < destination.script_pubkey.minimal_non_dust()
            || destination.value >= self.htlc.to_bitcoin_amount()
        {
            return Err(RgbHtlcClaimError::InvalidTransaction);
        }
        let witness: Vec<_> = tx.input[0].witness.iter().collect();
        let script = self.witness_script()?;
        if witness.len() != 3 || witness[2] != script.as_bytes() {
            return Err(RgbHtlcClaimError::InvalidTransaction);
        }
        if self.htlc.offered {
            if witness[1].len() != 32
                || sha256::Hash::hash(witness[1]).to_byte_array() != self.htlc.payment_hash.0
            {
                return Err(RgbHtlcClaimError::InvalidPreimage);
            }
        } else if !witness[1].is_empty() {
            return Err(RgbHtlcClaimError::InvalidPreimage);
        }
        let signature = bitcoin::ecdsa::Signature::from_slice(witness[0])
            .map_err(|_| RgbHtlcClaimError::SigningFailed)?;
        if signature.sighash_type != EcdsaSighashType::All {
            return Err(RgbHtlcClaimError::SigningFailed);
        }
        let sighash = SighashCache::new(tx)
            .p2wsh_signature_hash(
                0,
                &script,
                self.htlc.to_bitcoin_amount(),
                EcdsaSighashType::All,
            )
            .map_err(|_| RgbHtlcClaimError::SigningFailed)?;
        let secp = Secp256k1::new();
        let key = HtlcKey::from_basepoint(
            &secp,
            &self.channel_parameters.holder_pubkeys.htlc_basepoint,
            &self.per_commitment_point,
        );
        secp.verify_ecdsa(
            &Message::from_digest(sighash.to_byte_array()),
            &signature.signature,
            &key.to_public_key(),
        )
        .map_err(|_| RgbHtlcClaimError::SigningFailed)
    }
}

fn valid_destination(destination: &ScriptBuf) -> bool {
    destination.is_p2wpkh() || destination.is_p2wsh() || destination.is_p2tr()
}

pub struct RgbHtlcClaimPlan {
    record: QuarantinedCounterpartyHtlc,
    transaction: Transaction,
    preimage: Option<PaymentPreimage>,
    confirmation_height: u32,
    expected_max_weight: u64,
    fee_sats: u64,
}

impl RgbHtlcClaimPlan {
    pub fn prepare(
        record: &QuarantinedCounterpartyHtlc,
        actual_parent_tx: &Transaction,
        destination: ScriptBuf,
        fee_sat_per_kw: u32,
        confirmation_height: u32,
        tip_height: u32,
        preimage: Option<PaymentPreimage>,
    ) -> Result<Self, RgbHtlcClaimError> {
        record.validate_parent(actual_parent_tx, confirmation_height, tip_height)?;
        if !valid_destination(&destination) {
            return Err(RgbHtlcClaimError::InvalidDestination);
        }
        if fee_sat_per_kw == 0 {
            return Err(RgbHtlcClaimError::InvalidFeeRate);
        }
        if record.htlc.offered {
            if preimage.as_ref().is_none_or(|preimage| {
                sha256::Hash::hash(&preimage.0).to_byte_array() != record.htlc.payment_hash.0
            }) {
                return Err(RgbHtlcClaimError::InvalidPreimage);
            }
        } else if preimage.is_some() {
            return Err(RgbHtlcClaimError::InvalidPreimage);
        }
        let mut transaction = Transaction {
            version: bitcoin::transaction::Version::TWO,
            lock_time: LockTime::from_height(tip_height)
                .map_err(|_| RgbHtlcClaimError::InvalidConfirmation)?,
            input: vec![TxIn {
                previous_output: record.source,
                script_sig: ScriptBuf::new(),
                sequence: record.sequence(),
                witness: Witness::new(),
            }],
            output: vec![
                TxOut {
                    value: Amount::ZERO,
                    script_pubkey: ScriptBuf::new_op_return([0; 32]),
                },
                TxOut {
                    value: record.htlc.to_bitcoin_amount(),
                    script_pubkey: destination.clone(),
                },
            ],
        };
        let script = record.witness_script()?;
        let branch = preimage
            .as_ref()
            .map(|preimage| preimage.0.as_slice())
            .unwrap_or(&[]);
        transaction.input[0].witness =
            Witness::from_slice(&[&[0_u8; 73][..], branch, script.as_bytes()]);
        let expected_max_weight = transaction.weight().to_wu();
        transaction.input[0].witness.clear();
        let fee_sats = expected_max_weight
            .checked_mul(u64::from(fee_sat_per_kw))
            .ok_or(RgbHtlcClaimError::InvalidFeeRate)?
            .div_ceil(1000);
        let payout = record
            .htlc
            .to_bitcoin_amount()
            .to_sat()
            .checked_sub(fee_sats)
            .ok_or(RgbHtlcClaimError::InsufficientFunds)?;
        if payout < destination.minimal_non_dust().to_sat() || fee_sats == 0 {
            return Err(RgbHtlcClaimError::InsufficientFunds);
        }
        transaction.output[1].value = Amount::from_sat(payout);
        Ok(Self {
            record: record.clone(),
            transaction,
            preimage,
            confirmation_height,
            expected_max_weight,
            fee_sats,
        })
    }

    pub fn unsigned_transaction(&self) -> Transaction {
        let mut transaction = self.transaction.clone();
        transaction.output.remove(0);
        transaction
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
        confirmation_height: u32,
        tip_height: u32,
    ) -> Result<Transaction, RgbHtlcClaimError> {
        if anchor == [0; 32] {
            return Err(RgbHtlcClaimError::InvalidAnchor);
        }
        if confirmation_height != self.confirmation_height
            || tip_height < self.transaction.lock_time.to_consensus_u32()
        {
            return Err(RgbHtlcClaimError::InvalidConfirmation);
        }
        self.record
            .validate_maturity(confirmation_height, tip_height)?;
        let secp = Secp256k1::new();
        let signer = keys.derive_channel_keys(&self.record.channel_keys_id);
        if signer.pubkeys(&secp) != self.record.channel_parameters.holder_pubkeys {
            return Err(RgbHtlcClaimError::WrongKeys);
        }
        let mut transaction = self.transaction.clone();
        transaction.output[0].script_pubkey = ScriptBuf::new_op_return(anchor);
        let signature = signer
            .sign_counterparty_htlc_transaction(
                &self.record.channel_parameters,
                &transaction,
                0,
                self.record.htlc.to_bitcoin_amount().to_sat(),
                &self.record.per_commitment_point,
                &self.record.htlc,
                &secp,
            )
            .map_err(|_| RgbHtlcClaimError::SigningFailed)?;
        let mut signature = signature.serialize_der().to_vec();
        signature.push(EcdsaSighashType::All as u8);
        let branch = self
            .preimage
            .as_ref()
            .map(|preimage| preimage.0.as_slice())
            .unwrap_or(&[]);
        transaction.input[0].witness = Witness::from_slice(&[
            signature.as_slice(),
            branch,
            self.record.witness_script()?.as_bytes(),
        ]);
        if transaction.weight().to_wu() > self.expected_max_weight {
            return Err(RgbHtlcClaimError::SigningFailed);
        }
        self.record.validate_claim(&transaction, tip_height)?;
        Ok(transaction)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use lightning::chain::transaction::OutPoint as LdkOutPoint;
    use lightning::ln::chan_utils::CounterpartyChannelTransactionParameters;
    use lightning::sign::SignerProvider;
    use lightning::types::features::ChannelTypeFeatures;
    use lightning::types::payment::PaymentHash;

    fn fixture(
        offered: bool,
        anchors: bool,
    ) -> (
        KeysManager,
        QuarantinedCounterpartyHtlc,
        Transaction,
        PaymentPreimage,
    ) {
        let secp = Secp256k1::new();
        let keys = KeysManager::new(&[61; 32], 1, 0, true);
        let remote_keys = KeysManager::new(&[62; 32], 1, 0, true);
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
            txid: bitcoin::Txid::from_byte_array([63; 32]),
            index: 0,
        };
        let preimage = PaymentPreimage([64; 32]);
        let mut record = QuarantinedCounterpartyHtlc {
            source: OutPoint {
                txid: bitcoin::Txid::all_zeros(),
                vout: 0,
            },
            channel_keys_id,
            channel_parameters: ChannelTransactionParameters {
                holder_pubkeys: signer.pubkeys(&secp),
                holder_selected_contest_delay: 18,
                is_outbound_from_holder: true,
                counterparty_parameters: Some(CounterpartyChannelTransactionParameters {
                    pubkeys: remote.pubkeys(&secp),
                    selected_contest_delay: 18,
                }),
                funding_outpoint: Some(funding),
                splice_parent_funding_txid: None,
                channel_type_features: features,
                channel_value_satoshis: 100_000,
            },
            per_commitment_point: remote.get_per_commitment_point(42, &secp).unwrap(),
            htlc: HTLCOutputInCommitment {
                offered,
                amount_msat: 20_000_000,
                cltv_expiry: 120,
                rgb_amount: Some(200),
                asset_amount: None,
                payment_hash: PaymentHash(sha256::Hash::hash(&preimage.0).to_byte_array()),
                transaction_output_index: Some(0),
            },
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
                value: record.htlc.to_bitcoin_amount(),
                script_pubkey: record.witness_script().unwrap().to_p2wsh(),
            }],
        };
        record.source.txid = parent.compute_txid();
        (keys, record, parent, preimage)
    }

    fn destination() -> ScriptBuf {
        ScriptBuf::new_p2wpkh(&bitcoin::WPubkeyHash::from_byte_array([65; 20]))
    }

    #[test]
    fn genuine_keys_sign_success_and_timeout_and_saved_bytes_verify() {
        for offered in [true, false] {
            for anchors in [true, false] {
                let (keys, record, parent, preimage) = fixture(offered, anchors);
                let plan = RgbHtlcClaimPlan::prepare(
                    &record,
                    &parent,
                    destination(),
                    1001,
                    100,
                    120,
                    offered.then_some(preimage),
                )
                .unwrap();
                let bare = plan.unsigned_transaction();
                assert_eq!(bare.output.len(), 1);
                let tx = plan.sign(&keys, [9; 32], 100, 120).unwrap();
                assert_eq!(tx.output[1], bare.output[0]);
                assert_eq!(tx.input[0].sequence, Sequence(u32::from(anchors)));
                assert_eq!(plan.fee_sats() + tx.output[1].value.to_sat(), 20_000);
                assert!(plan.fee_sats() >= (tx.weight().to_wu() * 1001).div_ceil(1000));
                record.validate_saved(&parent, &tx, 100, 121).unwrap();
                let mut tampered = tx.clone();
                tampered.output[0].script_pubkey = ScriptBuf::new_op_return([8; 32]);
                assert_eq!(
                    record.validate_saved(&parent, &tampered, 100, 121),
                    Err(RgbHtlcClaimError::SigningFailed)
                );
                let mut tampered = tx.clone();
                tampered.output[1].value -= Amount::from_sat(1);
                assert!(record.validate_saved(&parent, &tampered, 100, 121).is_err());
            }
        }
    }

    #[test]
    fn wrong_preimage_parent_seed_and_early_timeout_are_refused() {
        let (keys, record, parent, preimage) = fixture(true, true);
        assert!(matches!(
            RgbHtlcClaimPlan::prepare(
                &record,
                &parent,
                destination(),
                1000,
                100,
                120,
                Some(PaymentPreimage([1; 32]))
            ),
            Err(RgbHtlcClaimError::InvalidPreimage)
        ));
        assert!(matches!(
            RgbHtlcClaimPlan::prepare(
                &record,
                &parent,
                destination(),
                1000,
                100,
                104,
                Some(preimage)
            ),
            Err(RgbHtlcClaimError::ImmatureOutput)
        ));
        let mut wrong = parent.clone();
        wrong.output[0].value -= Amount::from_sat(1);
        assert_eq!(
            record.validate_parent(&wrong, 100, 120),
            Err(RgbHtlcClaimError::InvalidParent)
        );
        let plan = RgbHtlcClaimPlan::prepare(
            &record,
            &parent,
            destination(),
            1000,
            100,
            120,
            Some(preimage),
        )
        .unwrap();
        let wrong_keys = KeysManager::new(&[99; 32], 1, 0, true);
        assert_eq!(
            plan.sign(&wrong_keys, [9; 32], 100, 120),
            Err(RgbHtlcClaimError::WrongKeys)
        );
        assert_eq!(
            plan.sign(&keys, [9; 32], 101, 121),
            Err(RgbHtlcClaimError::InvalidConfirmation)
        );
        assert_eq!(
            plan.sign(&keys, [0; 32], 100, 120),
            Err(RgbHtlcClaimError::InvalidAnchor)
        );
        let (keys, timeout, parent, _) = fixture(false, true);
        assert_eq!(
            timeout.validate_parent(&parent, 100, 119),
            Err(RgbHtlcClaimError::ImmatureOutput)
        );
        let plan =
            RgbHtlcClaimPlan::prepare(&timeout, &parent, destination(), 1000, 100, 120, None)
                .unwrap();
        assert_eq!(
            plan.sign(&keys, [9; 32], 100, 119),
            Err(RgbHtlcClaimError::InvalidConfirmation)
        );
        let saved = plan.sign(&keys, [9; 32], 100, 120).unwrap();
        assert_eq!(
            timeout.validate_saved(&parent, &saved, 100, 119),
            Err(RgbHtlcClaimError::ImmatureOutput)
        );
    }

    #[test]
    fn persistence_replays_exactly_and_rejects_conflicts_and_corruption() {
        let directory = tempfile::tempdir().unwrap();
        let (_, record, _, _) = fixture(true, true);
        let quarantine = RgbHtlcQuarantine::at(directory.path());
        quarantine.hold(&record).unwrap();
        quarantine.hold(&record).unwrap();
        assert_eq!(
            RgbHtlcQuarantine::read_pending(directory.path()).unwrap(),
            vec![record.clone()]
        );
        let mut conflict = record.clone();
        conflict.htlc.rgb_amount = Some(201);
        assert!(quarantine.hold(&conflict).is_err());
        assert_eq!(
            RgbHtlcQuarantine::read_pending(directory.path()).unwrap(),
            vec![record.clone()]
        );
        let path = directory
            .path()
            .join(NAMESPACE)
            .join(record_key(record.source));
        assert!(private_permissions(&fs::metadata(&path).unwrap(), 0o600));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
            assert!(RgbHtlcQuarantine::read_pending(directory.path()).is_err());
            quarantine.hold(&record).unwrap();
            assert_eq!(
                RgbHtlcQuarantine::read_pending(directory.path()).unwrap(),
                vec![record.clone()]
            );
        }
        fs::write(&path, [VERSION, 0]).unwrap();
        assert!(RgbHtlcQuarantine::read_pending(directory.path()).is_err());
        assert!(quarantine.hold(&record).is_err());
    }

    #[test]
    fn matching_txid_is_not_a_substitute_for_parent_script_value_and_funding() {
        let (_, record, parent, _) = fixture(true, true);
        for alteration in 0..3 {
            let mut parent = parent.clone();
            match alteration {
                0 => parent.output[0].value -= Amount::from_sat(1),
                1 => parent.output[0].script_pubkey = destination(),
                _ => parent.input[0].previous_output.vout += 1,
            }
            let mut descriptor = record.clone();
            descriptor.source.txid = parent.compute_txid();
            assert_eq!(
                descriptor.validate_parent(&parent, 100, 120),
                Err(RgbHtlcClaimError::InvalidParent)
            );
        }
        assert!(matches!(
            RgbHtlcClaimPlan::prepare(
                &record,
                &parent,
                destination(),
                u32::MAX,
                100,
                120,
                Some(PaymentPreimage([64; 32]))
            ),
            Err(RgbHtlcClaimError::InsufficientFunds)
        ));
    }

    #[test]
    fn legacy_monitor_missing_rgb_amount_keeps_exact_bitcoin_recovery_and_rgb_gate() {
        let directory = tempfile::tempdir().unwrap();
        let (keys, mut record, parent, _) = fixture(false, true);
        record.htlc.rgb_amount = None;
        let quarantine = RgbHtlcQuarantine::at(directory.path());
        quarantine.hold(&record).unwrap();
        let restored = RgbHtlcQuarantine::read_pending(directory.path())
            .unwrap()
            .remove(0);
        assert_eq!(restored.htlc.rgb_amount, None);
        let plan =
            RgbHtlcClaimPlan::prepare(&restored, &parent, destination(), 1000, 100, 120, None)
                .unwrap();
        let transaction = plan.sign(&keys, [9; 32], 100, 120).unwrap();
        restored
            .validate_saved(&parent, &transaction, 100, 121)
            .unwrap();

        let mut non_rgb = restored.clone();
        non_rgb.channel_parameters.channel_type_features =
            ChannelTypeFeatures::anchors_zero_htlc_fee_and_dependencies();
        assert_eq!(
            non_rgb.validate_parent(&parent, 100, 120),
            Err(RgbHtlcClaimError::InvalidDescriptor)
        );
        assert!(quarantine.hold(&non_rgb).is_err());
        let mut zero = restored;
        zero.htlc.rgb_amount = Some(0);
        assert_eq!(
            zero.validate_parent(&parent, 100, 120),
            Err(RgbHtlcClaimError::InvalidDescriptor)
        );
        assert!(quarantine.hold(&zero).is_err());
    }
}
