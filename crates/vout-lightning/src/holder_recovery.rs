
use bitcoin::absolute::LockTime;
use bitcoin::hashes::{Hash, sha256};
use bitcoin::secp256k1::{Message, Secp256k1, XOnlyPublicKey};
use bitcoin::sighash::{EcdsaSighashType, Prevouts, SighashCache, TapSighashType};
use bitcoin::{Amount, OutPoint, ScriptBuf, Sequence, Transaction, TxIn, TxOut, Witness};
use lightning::ln::channel_keys::{HtlcKey, RevocationKey};
use lightning::sign::ecdsa::EcdsaChannelSigner;
use lightning::sign::{
    ChannelSigner, DelayedPaymentOutputDescriptor, HTLCDescriptor, KeysManager,
    SpendableOutputDescriptor,
};
use lightning::util::persist::KVStoreSync;
use lightning::util::ser::{Readable, Writeable};
use lightning_persister::fs_store::FilesystemStore;
use std::fs::{self, File};
use std::path::Path;
use std::sync::Mutex;

const NAMESPACE: &str = "rgb_holder_htlc_quarantine_v1";
const VERSION: u8 = 1;
const MAX_RECORD_BYTES: u64 = 65_536;
const MAX_FEE_RATE_SAT_PER_KW: u32 = 250_000;
static QUARANTINE_WRITER: Mutex<()> = Mutex::new(());

#[derive(Clone, PartialEq, Eq)]
pub struct QuarantinedHolderHtlc {
    pub descriptor: HTLCDescriptor,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RgbHolderHtlcError {
    InvalidDescriptor,
    InvalidParent,
    InvalidConfirmation,
    ImmatureOutput,
    InvalidPreimage,
    InvalidFeeInput,
    InvalidFeeRate,
    InsufficientFunds,
    InvalidAnchor,
    InvalidTransaction,
    WrongKeys,
    SigningFailed,
}

impl std::fmt::Display for RgbHolderHtlcError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "RGB holder HTLC recovery refused: {self:?}")
    }
}
impl std::error::Error for RgbHolderHtlcError {}

impl QuarantinedHolderHtlc {
    pub fn source(&self) -> Result<OutPoint, RgbHolderHtlcError> {
        self.validate_descriptor()?;
        Ok(self.descriptor.outpoint())
    }

    pub fn validate_descriptor(&self) -> Result<(), RgbHolderHtlcError> {
        let d = &self.descriptor;
        let p = &d.channel_derivation_parameters.transaction_parameters;
        let features = &p.channel_type_features;
        if !p.is_populated()
            || !features.supports_rgb_channel()
            || !features.supports_anchors_zero_fee_htlc_tx()
            || features.supports_anchor_zero_fee_commitments()
            || d.per_commitment_number >= (1 << 48)
            || d.htlc.transaction_output_index.is_none()
            || d.htlc.rgb_amount == Some(0)
            || d.htlc.amount_msat / 1000 == 0
            || d.htlc.amount_msat / 1000 > p.channel_value_satoshis
            || p.channel_value_satoshis > Amount::MAX_MONEY.to_sat()
            || d.channel_derivation_parameters.value_satoshis != p.channel_value_satoshis
            || d.htlc.cltv_expiry >= 500_000_000
            || p.counterparty_parameters
                .as_ref()
                .is_none_or(|remote| remote.selected_contest_delay == 0)
        {
            return Err(RgbHolderHtlcError::InvalidDescriptor);
        }
        match (d.htlc.offered, d.preimage.as_ref()) {
            (true, None) => {}
            (false, Some(preimage))
                if sha256::Hash::hash(&preimage.0).to_byte_array() == d.htlc.payment_hash.0 => {}
            _ => return Err(RgbHolderHtlcError::InvalidPreimage),
        }
        let output = d.tx_output(&Secp256k1::new());
        if output.value != d.htlc.to_bitcoin_amount()
            || output.value < output.script_pubkey.minimal_non_dust()
        {
            return Err(RgbHolderHtlcError::InvalidDescriptor);
        }
        Ok(())
    }

    fn validate_maturity(&self, height: u32, tip: u32) -> Result<(), RgbHolderHtlcError> {
        let depth = tip
            .checked_sub(height)
            .and_then(|delta| delta.checked_add(1))
            .filter(|_| height > 0 && tip < 500_000_000)
            .ok_or(RgbHolderHtlcError::InvalidConfirmation)?;
        if depth < 6 || (self.descriptor.htlc.offered && tip < self.descriptor.htlc.cltv_expiry) {
            return Err(RgbHolderHtlcError::ImmatureOutput);
        }
        Ok(())
    }

    pub fn validate_parent(
        &self,
        parent: &Transaction,
        height: u32,
        tip: u32,
    ) -> Result<(), RgbHolderHtlcError> {
        self.validate_descriptor()?;
        let d = &self.descriptor;
        let funding = d
            .channel_derivation_parameters
            .transaction_parameters
            .funding_outpoint
            .ok_or(RgbHolderHtlcError::InvalidDescriptor)?;
        if parent.version != bitcoin::transaction::Version::TWO
            || parent.compute_txid() != d.commitment_txid
            || parent.input.len() != 1
            || parent.input[0].previous_output != funding.into_bitcoin_outpoint()
            || parent.output.get(d.outpoint().vout as usize)
                != Some(&d.previous_utxo(&Secp256k1::new()))
        {
            return Err(RgbHolderHtlcError::InvalidParent);
        }
        self.validate_maturity(height, tip)
    }

    pub fn validate_saved(
        &self,
        parent: &Transaction,
        saved: &Transaction,
        fee_outpoint: OutPoint,
        fee_prevout: &TxOut,
        change_script: &ScriptBuf,
        height: u32,
        tip: u32,
    ) -> Result<(), RgbHolderHtlcError> {
        self.validate_parent(parent, height, tip)?;
        self.validate_transaction(saved, fee_outpoint, fee_prevout, change_script)?;
        let witness: Vec<_> = saved.input[1].witness.iter().collect();
        if witness.len() != 1 {
            return Err(RgbHolderHtlcError::SigningFailed);
        }
        let signature = bitcoin::taproot::Signature::from_slice(witness[0])
            .map_err(|_| RgbHolderHtlcError::SigningFailed)?;
        if !matches!(
            signature.sighash_type,
            TapSighashType::Default | TapSighashType::All
        ) {
            return Err(RgbHolderHtlcError::SigningFailed);
        }
        let key = XOnlyPublicKey::from_slice(&fee_prevout.script_pubkey.as_bytes()[2..])
            .map_err(|_| RgbHolderHtlcError::InvalidFeeInput)?;
        let prevouts = [
            self.descriptor.previous_utxo(&Secp256k1::new()),
            fee_prevout.clone(),
        ];
        let sighash = SighashCache::new(saved)
            .taproot_key_spend_signature_hash(1, &Prevouts::All(&prevouts), signature.sighash_type)
            .map_err(|_| RgbHolderHtlcError::SigningFailed)?;
        Secp256k1::new()
            .verify_schnorr(
                &signature.signature,
                &Message::from_digest(sighash.to_byte_array()),
                &key,
            )
            .map_err(|_| RgbHolderHtlcError::SigningFailed)
    }

    fn lock_time(&self) -> LockTime {
        LockTime::from_consensus(if self.descriptor.htlc.offered {
            self.descriptor.htlc.cltv_expiry
        } else {
            0
        })
    }

    fn verify_signature(
        &self,
        tx: &Transaction,
        signature: &bitcoin::secp256k1::ecdsa::Signature,
        remote: bool,
    ) -> Result<(), RgbHolderHtlcError> {
        let secp = Secp256k1::new();
        let d = &self.descriptor;
        let params = &d.channel_derivation_parameters.transaction_parameters;
        let basepoint = if remote {
            &params
                .counterparty_parameters
                .as_ref()
                .ok_or(RgbHolderHtlcError::InvalidDescriptor)?
                .pubkeys
                .htlc_basepoint
        } else {
            &params.holder_pubkeys.htlc_basepoint
        };
        let key = HtlcKey::from_basepoint(&secp, basepoint, &d.per_commitment_point);
        let hash_type = if remote {
            EcdsaSighashType::SinglePlusAnyoneCanPay
        } else {
            EcdsaSighashType::All
        };
        let sighash = SighashCache::new(tx)
            .p2wsh_signature_hash(
                0,
                &d.witness_script(&secp),
                d.htlc.to_bitcoin_amount(),
                hash_type,
            )
            .map_err(|_| RgbHolderHtlcError::SigningFailed)?;
        secp.verify_ecdsa(
            &Message::from_digest(sighash.to_byte_array()),
            signature,
            &key.to_public_key(),
        )
        .map_err(|_| RgbHolderHtlcError::SigningFailed)
    }

    fn validate_shape(
        &self,
        tx: &Transaction,
        fee_outpoint: OutPoint,
        fee_prevout: &TxOut,
        change_script: &ScriptBuf,
    ) -> Result<(), RgbHolderHtlcError> {
        self.validate_descriptor()?;
        validate_fee_input(
            self.descriptor.outpoint(),
            fee_outpoint,
            fee_prevout,
            change_script,
        )?;
        let d = &self.descriptor;
        if tx.version != bitcoin::transaction::Version::TWO
            || tx.lock_time != self.lock_time()
            || tx.input.len() != 2
            || !(2..=3).contains(&tx.output.len())
            || tx.input[0].previous_output != d.outpoint()
            || tx.input[0].sequence != Sequence(1)
            || tx.input[1].previous_output != fee_outpoint
            || tx.input[1].sequence != Sequence::ENABLE_RBF_NO_LOCKTIME
            || tx.input.iter().any(|input| !input.script_sig.is_empty())
            || tx.output[0] != d.tx_output(&Secp256k1::new())
        {
            return Err(RgbHolderHtlcError::InvalidTransaction);
        }
        let anchor = tx.output[1].script_pubkey.as_bytes();
        if tx.output[1].value != Amount::ZERO
            || anchor.len() != 34
            || anchor[..2] != [0x6a, 0x20]
            || anchor[2..] == [0; 32]
        {
            return Err(RgbHolderHtlcError::InvalidAnchor);
        }
        let change = if let Some(change) = tx.output.get(2) {
            if change.script_pubkey != *change_script
                || change.value < change_script.minimal_non_dust()
            {
                return Err(RgbHolderHtlcError::InvalidTransaction);
            }
            change.value.to_sat()
        } else {
            0
        };
        let fee = fee_prevout
            .value
            .to_sat()
            .checked_sub(change)
            .filter(|fee| *fee > 0)
            .ok_or(RgbHolderHtlcError::InvalidFeeInput)?;
        let max_fee = maximum_weight(self, tx)
            .checked_mul(u64::from(MAX_FEE_RATE_SAT_PER_KW))
            .ok_or(RgbHolderHtlcError::InvalidFeeRate)?
            .div_ceil(1000)
            + change_script.minimal_non_dust().to_sat();
        if fee > max_fee {
            return Err(RgbHolderHtlcError::InvalidFeeRate);
        }
        Ok(())
    }

    fn validate_transaction(
        &self,
        tx: &Transaction,
        fee_outpoint: OutPoint,
        fee_prevout: &TxOut,
        change_script: &ScriptBuf,
    ) -> Result<(), RgbHolderHtlcError> {
        self.validate_shape(tx, fee_outpoint, fee_prevout, change_script)?;
        let d = &self.descriptor;
        let witness: Vec<_> = tx.input[0].witness.iter().collect();
        let script = d.witness_script(&Secp256k1::new());
        let branch = d.preimage.as_ref().map(|p| p.0.as_slice()).unwrap_or(&[]);
        if witness.len() != 5
            || !witness[0].is_empty()
            || witness[3] != branch
            || witness[4] != script.as_bytes()
        {
            return Err(RgbHolderHtlcError::InvalidTransaction);
        }
        for (index, remote, expected) in [
            (1, true, EcdsaSighashType::SinglePlusAnyoneCanPay),
            (2, false, EcdsaSighashType::All),
        ] {
            let signature = bitcoin::ecdsa::Signature::from_slice(witness[index])
                .map_err(|_| RgbHolderHtlcError::SigningFailed)?;
            if signature.sighash_type != expected
                || (remote && signature.signature != d.counterparty_sig)
            {
                return Err(RgbHolderHtlcError::SigningFailed);
            }
            self.verify_signature(tx, &signature.signature, remote)?;
        }
        Ok(())
    }
}

fn validate_fee_input(
    source: OutPoint,
    fee: OutPoint,
    prevout: &TxOut,
    change: &ScriptBuf,
) -> Result<(), RgbHolderHtlcError> {
    if fee == source
        || fee.is_null()
        || !prevout.script_pubkey.is_p2tr()
        || !change.is_p2tr()
        || prevout.value == Amount::ZERO
        || prevout.value > Amount::MAX_MONEY
        || XOnlyPublicKey::from_slice(&prevout.script_pubkey.as_bytes()[2..]).is_err()
        || XOnlyPublicKey::from_slice(&change.as_bytes()[2..]).is_err()
    {
        return Err(RgbHolderHtlcError::InvalidFeeInput);
    }
    Ok(())
}

fn maximum_weight(record: &QuarantinedHolderHtlc, tx: &Transaction) -> u64 {
    let mut estimated = tx.clone();
    let script = record.descriptor.witness_script(&Secp256k1::new());
    let branch = record
        .descriptor
        .preimage
        .as_ref()
        .map(|p| p.0.as_slice())
        .unwrap_or(&[]);
    estimated.input[0].witness =
        Witness::from_slice(&[&[][..], &[0; 73], &[0; 73], branch, script.as_bytes()]);
    estimated.input[1].witness = Witness::from_slice(&[&[0; 65][..]]);
    estimated.weight().to_wu()
}

pub struct RgbHolderHtlcPlan {
    record: QuarantinedHolderHtlc,
    transaction: Transaction,
    fee_prevout: TxOut,
    change_script: ScriptBuf,
    confirmation_height: u32,
    expected_max_weight: u64,
    fee_sats: u64,
    saved_anchor: Option<[u8; 32]>,
}

impl RgbHolderHtlcPlan {
    pub fn prepare(
        record: &QuarantinedHolderHtlc,
        parent: &Transaction,
        fee_outpoint: OutPoint,
        fee_prevout: TxOut,
        change_script: ScriptBuf,
        fee_sat_per_kw: u32,
        height: u32,
        tip: u32,
    ) -> Result<Self, RgbHolderHtlcError> {
        record.validate_parent(parent, height, tip)?;
        validate_fee_input(
            record.descriptor.outpoint(),
            fee_outpoint,
            &fee_prevout,
            &change_script,
        )?;
        if fee_sat_per_kw == 0 || fee_sat_per_kw > MAX_FEE_RATE_SAT_PER_KW {
            return Err(RgbHolderHtlcError::InvalidFeeRate);
        }
        let mut transaction = Transaction {
            version: bitcoin::transaction::Version::TWO,
            lock_time: record.lock_time(),
            input: vec![
                record.descriptor.unsigned_tx_input(),
                TxIn {
                    previous_output: fee_outpoint,
                    script_sig: ScriptBuf::new(),
                    sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
                    witness: Witness::new(),
                },
            ],
            output: vec![
                record.descriptor.tx_output(&Secp256k1::new()),
                TxOut {
                    value: Amount::ZERO,
                    script_pubkey: ScriptBuf::new_op_return([0; 32]),
                },
                TxOut {
                    value: fee_prevout.value,
                    script_pubkey: change_script.clone(),
                },
            ],
        };
        record.verify_signature(&transaction, &record.descriptor.counterparty_sig, true)?;
        let mut expected_max_weight = maximum_weight(record, &transaction);
        let mut fee_sats = (expected_max_weight * u64::from(fee_sat_per_kw)).div_ceil(1000);
        let change = fee_prevout.value.to_sat().saturating_sub(fee_sats);
        if change >= change_script.minimal_non_dust().to_sat() {
            transaction.output[2].value = Amount::from_sat(change);
        } else {
            transaction.output.pop();
            expected_max_weight = maximum_weight(record, &transaction);
            let required = (expected_max_weight * u64::from(fee_sat_per_kw)).div_ceil(1000);
            if fee_prevout.value.to_sat() < required {
                return Err(RgbHolderHtlcError::InsufficientFunds);
            }
            fee_sats = fee_prevout.value.to_sat();
        }
        Ok(Self {
            record: record.clone(),
            transaction,
            fee_prevout,
            change_script,
            confirmation_height: height,
            expected_max_weight,
            fee_sats,
            saved_anchor: None,
        })
    }

    pub fn unsigned_transaction(&self) -> Transaction {
        let mut transaction = self.transaction.clone();
        transaction.output.remove(1);
        transaction
    }
    pub fn fee_sats(&self) -> u64 {
        self.fee_sats
    }
    pub fn destination_vout(&self) -> u32 {
        0
    }

    pub fn resume(
        record: &QuarantinedHolderHtlc,
        parent: &Transaction,
        anchored_unsigned: &Transaction,
        fee_prevout: TxOut,
        height: u32,
        tip: u32,
    ) -> Result<Self, RgbHolderHtlcError> {
        record.validate_parent(parent, height, tip)?;
        if anchored_unsigned.input.len() != 2
            || anchored_unsigned
                .input
                .iter()
                .any(|input| !input.witness.is_empty())
        {
            return Err(RgbHolderHtlcError::InvalidTransaction);
        }
        let change_script = anchored_unsigned
            .output
            .get(2)
            .map(|output| output.script_pubkey.clone())
            .unwrap_or_else(|| fee_prevout.script_pubkey.clone());
        record.validate_shape(
            anchored_unsigned,
            anchored_unsigned.input[1].previous_output,
            &fee_prevout,
            &change_script,
        )?;
        record.verify_signature(anchored_unsigned, &record.descriptor.counterparty_sig, true)?;
        let fee_sats = fee_prevout.value.to_sat()
            - anchored_unsigned
                .output
                .get(2)
                .map(|output| output.value.to_sat())
                .unwrap_or(0);
        let anchor: [u8; 32] = anchored_unsigned.output[1].script_pubkey.as_bytes()[2..]
            .try_into()
            .map_err(|_| RgbHolderHtlcError::InvalidAnchor)?;
        Ok(Self {
            record: record.clone(),
            transaction: anchored_unsigned.clone(),
            fee_prevout,
            change_script,
            confirmation_height: height,
            expected_max_weight: maximum_weight(record, anchored_unsigned),
            fee_sats,
            saved_anchor: Some(anchor),
        })
    }

    pub fn sign(
        &self,
        keys: &KeysManager,
        anchor: [u8; 32],
        height: u32,
        tip: u32,
    ) -> Result<Transaction, RgbHolderHtlcError> {
        if anchor == [0; 32] {
            return Err(RgbHolderHtlcError::InvalidAnchor);
        }
        if self.saved_anchor.is_some_and(|saved| saved != anchor) {
            return Err(RgbHolderHtlcError::InvalidAnchor);
        }
        if height != self.confirmation_height {
            return Err(RgbHolderHtlcError::InvalidConfirmation);
        }
        self.record.validate_maturity(height, tip)?;
        let secp = Secp256k1::new();
        let d = &self.record.descriptor;
        let signer = keys.derive_channel_keys(&d.channel_derivation_parameters.keys_id);
        if signer.pubkeys(&secp)
            != d.channel_derivation_parameters
                .transaction_parameters
                .holder_pubkeys
            || signer
                .get_per_commitment_point(d.per_commitment_number, &secp)
                .map_err(|_| RgbHolderHtlcError::WrongKeys)?
                != d.per_commitment_point
        {
            return Err(RgbHolderHtlcError::WrongKeys);
        }
        let mut tx = self.transaction.clone();
        tx.output[1].script_pubkey = ScriptBuf::new_op_return(anchor);
        let signature = signer
            .sign_holder_htlc_transaction(&tx, 0, d, &secp)
            .map_err(|_| RgbHolderHtlcError::SigningFailed)?;
        tx.input[0].witness = d.tx_input_witness(&signature, &d.witness_script(&secp));
        self.record.validate_transaction(
            &tx,
            tx.input[1].previous_output,
            &self.fee_prevout,
            &self.change_script,
        )?;
        if maximum_weight(&self.record, &tx) > self.expected_max_weight {
            return Err(RgbHolderHtlcError::SigningFailed);
        }
        Ok(tx)
    }

    pub fn delayed_descriptor(
        &self,
        signed: &Transaction,
    ) -> Result<SpendableOutputDescriptor, RgbHolderHtlcError> {
        self.record.validate_transaction(
            signed,
            self.transaction.input[1].previous_output,
            &self.fee_prevout,
            &self.change_script,
        )?;
        let d = &self.record.descriptor;
        let params = &d.channel_derivation_parameters.transaction_parameters;
        let remote = params
            .counterparty_parameters
            .as_ref()
            .ok_or(RgbHolderHtlcError::InvalidDescriptor)?;
        Ok(SpendableOutputDescriptor::DelayedPaymentOutput(
            DelayedPaymentOutputDescriptor {
                outpoint: lightning::chain::transaction::OutPoint {
                    txid: signed.compute_txid(),
                    index: 0,
                },
                per_commitment_point: d.per_commitment_point,
                to_self_delay: remote.selected_contest_delay,
                output: signed.output[0].clone(),
                revocation_pubkey: RevocationKey::from_basepoint(
                    &Secp256k1::new(),
                    &remote.pubkeys.revocation_basepoint,
                    &d.per_commitment_point,
                ),
                channel_keys_id: d.channel_derivation_parameters.keys_id,
                channel_value_satoshis: params.channel_value_satoshis,
                channel_transaction_parameters: Some(params.clone()),
            },
        ))
    }
}

pub struct RgbHolderHtlcQuarantine {
    store: FilesystemStore,
}

impl RgbHolderHtlcQuarantine {
    pub fn at(node_directory: &Path) -> Self {
        Self {
            store: FilesystemStore::new(node_directory.to_path_buf()),
        }
    }

    pub fn hold(&self, record: &QuarantinedHolderHtlc) -> Result<(), lightning::io::Error> {
        let _guard = QUARANTINE_WRITER
            .lock()
            .map_err(|_| invalid_record("holder quarantine lock poisoned"))?;
        let source = record
            .source()
            .map_err(|_| invalid_record("invalid holder HTLC descriptor"))?;
        let directory = self.store.get_data_dir().join(NAMESPACE);
        ensure_private_directory(&directory)?;
        let key = record_key(source);
        let path = directory.join(&key);
        let mut bytes = vec![VERSION];
        let mut canonical = record.descriptor.clone();
        canonical.htlc.rgb_amount = None;
        canonical.write(&mut bytes)?;
        if bytes.len() as u64 > MAX_RECORD_BYTES {
            return Err(invalid_record("holder descriptor too large"));
        }
        match fs::symlink_metadata(&path) {
            Ok(metadata) => {
                if !metadata.is_file() || metadata.len() > MAX_RECORD_BYTES {
                    return Err(invalid_record("unsafe holder quarantine entry"));
                }
                if self.store.read(NAMESPACE, "", &key)? != bytes {
                    return Err(invalid_record("conflicting holder descriptor"));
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
            return Err(invalid_record("holder quarantine entry must be owner-only"));
        }
        File::open(&path)?.sync_all()?;
        File::open(&directory)?.sync_all()?;
        File::open(self.store.get_data_dir())?.sync_all()?;
        Ok(())
    }

    pub fn read_pending(
        node_directory: &Path,
    ) -> Result<Vec<QuarantinedHolderHtlc>, lightning::io::Error> {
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
                return Err(invalid_record("unsafe holder quarantine entry"));
            }
            let bytes = store.read(NAMESPACE, "", &key)?;
            if bytes.first() != Some(&VERSION) {
                return Err(invalid_record("unsupported holder descriptor version"));
            }
            let mut reader = std::io::Cursor::new(&bytes[1..]);
            let descriptor = HTLCDescriptor::read(&mut reader)
                .map_err(|_| invalid_record("invalid holder descriptor encoding"))?;
            let record = QuarantinedHolderHtlc { descriptor };
            let source = record
                .source()
                .map_err(|_| invalid_record("invalid holder descriptor"))?;
            if reader.position() != (bytes.len() - 1) as u64 || record_key(source) != key {
                return Err(invalid_record("holder descriptor does not match record"));
            }
            records.push(record);
        }
        records.sort_unstable_by_key(|record| record.descriptor.outpoint());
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
            "holder quarantine directory must be owner-only",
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
pub(crate) fn test_holder_record(offered: bool) -> QuarantinedHolderHtlc {
    tests::record_fixture(offered)
}

#[cfg(test)]
mod tests {
    use super::*;
    use bitcoin::key::TapTweak;
    use bitcoin::secp256k1::{Keypair, SecretKey};
    use lightning::chain::transaction::OutPoint as LdkOutPoint;
    use lightning::ln::chan_utils::{
        ChannelTransactionParameters, CounterpartyChannelTransactionParameters,
        HTLCOutputInCommitment, derive_private_key,
    };
    use lightning::sign::{ChannelDerivationParameters, SignerProvider};
    use lightning::types::features::ChannelTypeFeatures;
    use lightning::types::payment::{PaymentHash, PaymentPreimage};

    struct Fixture {
        keys: KeysManager,
        record: QuarantinedHolderHtlc,
        parent: Transaction,
        fee: OutPoint,
        prevout: TxOut,
        fee_key: Keypair,
    }

    fn fixture(offered: bool) -> Fixture {
        let secp = Secp256k1::new();
        let keys = KeysManager::new(&[71; 32], 1, 0, true);
        let remote_keys = KeysManager::new(&[72; 32], 1, 0, true);
        let id = keys.generate_channel_keys_id(false, 1);
        let signer = keys.derive_channel_keys(&id);
        let remote = remote_keys.derive_channel_keys(&id);
        let mut features = ChannelTypeFeatures::anchors_zero_htlc_fee_and_dependencies();
        features.set_rgb_channel_required();
        let funding = LdkOutPoint {
            txid: bitcoin::Txid::from_byte_array([73; 32]),
            index: 0,
        };
        let preimage = PaymentPreimage([74; 32]);
        let parameters = ChannelTransactionParameters {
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
        };
        let mut d = HTLCDescriptor {
            channel_derivation_parameters: ChannelDerivationParameters {
                value_satoshis: 100_000,
                keys_id: id,
                transaction_parameters: parameters,
            },
            commitment_txid: bitcoin::Txid::all_zeros(),
            per_commitment_number: 42,
            per_commitment_point: signer.get_per_commitment_point(42, &secp).unwrap(),
            rgb_htlc_anchor: None,
            feerate_per_kw: 2000,
            htlc: HTLCOutputInCommitment {
                offered,
                amount_msat: 20_000_000,
                cltv_expiry: 120,
                rgb_amount: Some(200),
                asset_amount: None,
                payment_hash: PaymentHash(sha256::Hash::hash(&preimage.0).to_byte_array()),
                transaction_output_index: Some(0),
            },
            preimage: (!offered).then_some(preimage),
            counterparty_sig: secp
                .sign_ecdsa(&Message::from_digest([75; 32]), &remote.htlc_base_key),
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
            output: vec![d.previous_utxo(&secp)],
        };
        d.commitment_txid = parent.compute_txid();
        let original = Transaction {
            version: bitcoin::transaction::Version::TWO,
            lock_time: LockTime::from_consensus(if offered { 120 } else { 0 }),
            input: vec![d.unsigned_tx_input()],
            output: vec![d.tx_output(&secp)],
        };
        let hash = SighashCache::new(&original)
            .p2wsh_signature_hash(
                0,
                &d.witness_script(&secp),
                d.htlc.to_bitcoin_amount(),
                EcdsaSighashType::SinglePlusAnyoneCanPay,
            )
            .unwrap();
        let remote_key = derive_private_key(&secp, &d.per_commitment_point, &remote.htlc_base_key);
        d.counterparty_sig =
            secp.sign_ecdsa(&Message::from_digest(hash.to_byte_array()), &remote_key);
        let fee_key = Keypair::from_secret_key(&secp, &SecretKey::from_slice(&[76; 32]).unwrap())
            .tap_tweak(&secp, None);
        let script = ScriptBuf::new_p2tr_tweaked(fee_key.public_parts().0);
        Fixture {
            keys,
            record: QuarantinedHolderHtlc { descriptor: d },
            parent,
            fee: OutPoint {
                txid: bitcoin::Txid::from_byte_array([77; 32]),
                vout: 1,
            },
            prevout: TxOut {
                value: Amount::from_sat(10_000),
                script_pubkey: script,
            },
            fee_key: fee_key.to_keypair(),
        }
    }

    pub(super) fn record_fixture(offered: bool) -> QuarantinedHolderHtlc {
        fixture(offered).record
    }

    fn plan(f: &Fixture) -> RgbHolderHtlcPlan {
        RgbHolderHtlcPlan::prepare(
            &f.record,
            &f.parent,
            f.fee,
            f.prevout.clone(),
            f.prevout.script_pubkey.clone(),
            1001,
            100,
            120,
        )
        .unwrap()
    }

    fn fee_sign(f: &Fixture, transaction: &mut Transaction, hash_type: TapSighashType) {
        let prevouts = [
            f.record.descriptor.previous_utxo(&Secp256k1::new()),
            f.prevout.clone(),
        ];
        let hash = SighashCache::new(&*transaction)
            .taproot_key_spend_signature_hash(1, &Prevouts::All(&prevouts), hash_type)
            .unwrap();
        let signature = bitcoin::taproot::Signature {
            signature: Secp256k1::new()
                .sign_schnorr_no_aux_rand(&Message::from_digest(hash.to_byte_array()), &f.fee_key),
            sighash_type: hash_type,
        };
        transaction.input[1].witness = Witness::from_slice(&[signature.to_vec()]);
    }

    #[test]
    fn anchored_success_and_timeout_keep_peer_signature_and_full_htlc_value() {
        for offered in [false, true] {
            for fee_sighash in [TapSighashType::Default, TapSighashType::All] {
                let f = fixture(offered);
                let plan = plan(&f);
                let bare = plan.unsigned_transaction();
                assert_eq!(bare.output.len(), 2);
                let mut signed = plan.sign(&f.keys, [9; 32], 100, 120).unwrap();
                assert_eq!(signed.output[0], bare.output[0]);
                assert_eq!(
                    signed.output[0].value,
                    f.record.descriptor.htlc.to_bitcoin_amount()
                );
                assert_eq!(
                    signed.output[2].value.to_sat() + plan.fee_sats(),
                    f.prevout.value.to_sat()
                );
                fee_sign(&f, &mut signed, fee_sighash);
                assert!(plan.fee_sats() >= (signed.weight().to_wu() * 1001).div_ceil(1000));
                f.record
                    .validate_saved(
                        &f.parent,
                        &signed,
                        f.fee,
                        &f.prevout,
                        &f.prevout.script_pubkey,
                        100,
                        120,
                    )
                    .unwrap();
                let delayed = plan.delayed_descriptor(&signed).unwrap();
                let SpendableOutputDescriptor::DelayedPaymentOutput(delayed) = delayed else {
                    panic!("wrong delayed descriptor kind")
                };
                assert_eq!(delayed.outpoint.txid, signed.compute_txid());
                assert_eq!(delayed.output, signed.output[0]);
                assert_eq!(delayed.to_self_delay, 18);
                assert_eq!(
                    SpendableOutputDescriptor::DelayedPaymentOutput(delayed.clone())
                        .to_psbt_input(&Secp256k1::new())
                        .witness_script
                        .unwrap()
                        .to_p2wsh(),
                    signed.output[0].script_pubkey
                );
            }
        }
    }

    #[test]
    fn peer_sighash_allows_anchor_and_fee_but_never_changes_frozen_pair() {
        let f = fixture(true);
        let mut tx = plan(&f).transaction.clone();
        tx.output[1].script_pubkey = ScriptBuf::new_op_return([8; 32]);
        tx.input[1].previous_output.vout += 1;
        tx.output[2].value -= Amount::from_sat(1);
        f.record
            .verify_signature(&tx, &f.record.descriptor.counterparty_sig, true)
            .unwrap();
        for alteration in 0..4 {
            let mut tx = tx.clone();
            match alteration {
                0 => tx.output[0].value -= Amount::from_sat(1),
                1 => tx.output[0].script_pubkey = f.prevout.script_pubkey.clone(),
                2 => tx.input[0].sequence = Sequence(2),
                _ => tx.lock_time = LockTime::from_height(121).unwrap(),
            }
            assert!(
                f.record
                    .verify_signature(&tx, &f.record.descriptor.counterparty_sig, true)
                    .is_err()
            );
        }
    }

    #[test]
    fn delayed_descriptor_requires_full_csv_before_existing_rgb_sweep() {
        let f = fixture(false);
        let plan = plan(&f);
        let signed = plan.sign(&f.keys, [9; 32], 100, 120).unwrap();
        let retained = crate::QuarantinedSpendableOutput {
            channel_id: None,
            descriptor: plan.delayed_descriptor(&signed).unwrap(),
        };
        assert!(matches!(
            crate::RgbSweepPlan::prepare(
                &retained,
                f.prevout.script_pubkey.clone(),
                1001,
                200,
                216
            ),
            Err(crate::RgbSweepError::ImmatureOutput)
        ));
        let sweep = crate::RgbSweepPlan::prepare(
            &retained,
            f.prevout.script_pubkey.clone(),
            1001,
            200,
            217,
        )
        .unwrap();
        let swept = sweep.sign(&f.keys, [8; 32], 200, 217).unwrap();
        assert_eq!(
            swept.input[0].previous_output,
            OutPoint {
                txid: signed.compute_txid(),
                vout: 0
            }
        );
        assert_eq!(swept.input[0].sequence, Sequence(18));
        assert!(!swept.input[0].witness.is_empty());
    }

    #[test]
    fn sub_dust_change_is_bounded_fee_without_consuming_htlc_value() {
        let mut f = fixture(true);
        let required_with_change = plan(&f).fee_sats();
        f.prevout.value = Amount::from_sat(required_with_change + 100);
        let plan = plan(&f);
        assert_eq!(plan.unsigned_transaction().output.len(), 1);
        assert_eq!(plan.fee_sats(), f.prevout.value.to_sat());
        let mut tx = plan.sign(&f.keys, [9; 32], 100, 120).unwrap();
        fee_sign(&f, &mut tx, TapSighashType::Default);
        f.record
            .validate_saved(
                &f.parent,
                &tx,
                f.fee,
                &f.prevout,
                &f.prevout.script_pubkey,
                100,
                120,
            )
            .unwrap();
        assert_eq!(tx.output.len(), 2);
        assert_eq!(
            tx.output[0].value,
            f.record.descriptor.htlc.to_bitcoin_amount()
        );
    }

    #[test]
    fn local_and_fee_signatures_bind_anchor_fee_coin_and_change() {
        let f = fixture(false);
        let mut signed = plan(&f).sign(&f.keys, [9; 32], 100, 120).unwrap();
        assert!(
            f.record
                .validate_saved(
                    &f.parent,
                    &signed,
                    f.fee,
                    &f.prevout,
                    &f.prevout.script_pubkey,
                    100,
                    120
                )
                .is_err()
        );
        fee_sign(&f, &mut signed, TapSighashType::Default);
        for alteration in 0..6 {
            let mut bad = signed.clone();
            match alteration {
                0 => bad.output[1].script_pubkey = ScriptBuf::new_op_return([8; 32]),
                1 => bad.output[2].value -= Amount::from_sat(1),
                2 => bad.input[1].previous_output.vout += 1,
                3 => bad.input[0].witness = Witness::from_slice(&[&[1; 10][..]]),
                4 => bad.input[1].witness = Witness::from_slice(&[&[1; 64][..]]),
                _ => fee_sign(&f, &mut bad, TapSighashType::SinglePlusAnyoneCanPay),
            }
            assert!(
                f.record
                    .validate_saved(
                        &f.parent,
                        &bad,
                        f.fee,
                        &f.prevout,
                        &f.prevout.script_pubkey,
                        100,
                        120
                    )
                    .is_err()
            );
        }
    }

    #[test]
    fn chain_maturity_preimage_and_channel_modes_fail_closed() {
        let f = fixture(true);
        assert_eq!(
            f.record.validate_parent(&f.parent, 100, 119),
            Err(RgbHolderHtlcError::ImmatureOutput)
        );
        assert_eq!(
            f.record.validate_parent(&f.parent, 120, 124),
            Err(RgbHolderHtlcError::ImmatureOutput)
        );
        assert_eq!(
            f.record.validate_parent(&f.parent, 0, 120),
            Err(RgbHolderHtlcError::InvalidConfirmation)
        );
        for alteration in 0..6 {
            let mut d = f.record.clone();
            match alteration {
                0 => d.descriptor.preimage = Some(PaymentPreimage([74; 32])),
                1 => d.descriptor.per_commitment_number = 1 << 48,
                2 => d.descriptor.channel_derivation_parameters.value_satoshis += 1,
                3 => {
                    d.descriptor
                        .channel_derivation_parameters
                        .transaction_parameters
                        .channel_type_features = ChannelTypeFeatures::only_static_remote_key()
                }
                4 => {
                    let mut features = ChannelTypeFeatures::anchors_zero_fee_commitments();
                    features.set_rgb_channel_required();
                    d.descriptor
                        .channel_derivation_parameters
                        .transaction_parameters
                        .channel_type_features = features;
                }
                _ => d.descriptor.htlc.transaction_output_index = None,
            }
            assert!(d.validate_descriptor().is_err());
        }
        let mut success = fixture(false).record;
        success.descriptor.preimage = Some(PaymentPreimage([1; 32]));
        assert_eq!(
            success.validate_descriptor(),
            Err(RgbHolderHtlcError::InvalidPreimage)
        );
        success.descriptor.preimage = None;
        assert_eq!(
            success.validate_descriptor(),
            Err(RgbHolderHtlcError::InvalidPreimage)
        );
    }

    #[test]
    fn malformed_parent_and_fee_inputs_are_rejected_before_signing() {
        let f = fixture(false);
        for alteration in 0..3 {
            let mut parent = f.parent.clone();
            match alteration {
                0 => parent.output[0].value -= Amount::from_sat(1),
                1 => parent.output[0].script_pubkey = f.prevout.script_pubkey.clone(),
                _ => parent.input[0].previous_output.vout += 1,
            }
            let mut record = f.record.clone();
            record.descriptor.commitment_txid = parent.compute_txid();
            assert_eq!(
                record.validate_parent(&parent, 100, 120),
                Err(RgbHolderHtlcError::InvalidParent)
            );
        }
        for alteration in 0..5 {
            let mut prevout = f.prevout.clone();
            let mut fee = f.fee;
            let mut rate = 1001;
            match alteration {
                0 => prevout.value = Amount::from_sat(1),
                1 => prevout.script_pubkey = ScriptBuf::new(),
                2 => fee = f.record.source().unwrap(),
                3 => rate = 0,
                _ => rate = u32::MAX,
            }
            assert!(
                RgbHolderHtlcPlan::prepare(
                    &f.record,
                    &f.parent,
                    fee,
                    prevout,
                    f.prevout.script_pubkey.clone(),
                    rate,
                    100,
                    120
                )
                .is_err()
            );
        }
        assert_eq!(
            plan(&f).sign(&KeysManager::new(&[1; 32], 1, 0, true), [9; 32], 100, 120),
            Err(RgbHolderHtlcError::WrongKeys)
        );
        assert_eq!(
            plan(&f).sign(&f.keys, [0; 32], 100, 120),
            Err(RgbHolderHtlcError::InvalidAnchor)
        );
        assert_eq!(
            plan(&f).sign(&f.keys, [9; 32], 101, 121),
            Err(RgbHolderHtlcError::InvalidConfirmation)
        );
    }

    #[test]
    fn persisted_unsigned_intent_resumes_without_coin_or_anchor_replacement() {
        let f = fixture(false);
        let plan = plan(&f);
        let mut anchored = plan.transaction.clone();
        anchored.output[1].script_pubkey = ScriptBuf::new_op_return([9; 32]);
        let resumed =
            RgbHolderHtlcPlan::resume(&f.record, &f.parent, &anchored, f.prevout.clone(), 100, 120)
                .unwrap();
        assert_eq!(resumed.unsigned_transaction(), plan.unsigned_transaction());
        assert_eq!(resumed.fee_sats(), plan.fee_sats());
        assert_eq!(
            resumed.sign(&f.keys, [8; 32], 100, 120),
            Err(RgbHolderHtlcError::InvalidAnchor)
        );
        let mut signed = resumed.sign(&f.keys, [9; 32], 100, 120).unwrap();
        fee_sign(&f, &mut signed, TapSighashType::Default);
        f.record
            .validate_saved(
                &f.parent,
                &signed,
                f.fee,
                &f.prevout,
                &f.prevout.script_pubkey,
                100,
                120,
            )
            .unwrap();
        let mut invalid = anchored.clone();
        invalid.output[0].value -= Amount::from_sat(1);
        assert!(
            RgbHolderHtlcPlan::resume(&f.record, &f.parent, &invalid, f.prevout.clone(), 100, 120)
                .is_err()
        );
        assert!(
            RgbHolderHtlcPlan::resume(&f.record, &f.parent, &signed, f.prevout.clone(), 100, 120)
                .is_err()
        );
    }

    #[test]
    fn private_quarantine_normalizes_legacy_restart_without_replacing_evidence() {
        let directory = tempfile::tempdir().unwrap();
        let f = fixture(false);
        let store = RgbHolderHtlcQuarantine::at(directory.path());
        store.hold(&f.record).unwrap();
        let path = directory
            .path()
            .join(NAMESPACE)
            .join(record_key(f.record.source().unwrap()));
        let original = fs::read(&path).unwrap();
        let mut legacy = f.record.clone();
        legacy.descriptor.htlc.rgb_amount = None;
        store.hold(&legacy).unwrap();
        assert_eq!(fs::read(&path).unwrap(), original);
        assert!(
            RgbHolderHtlcQuarantine::read_pending(directory.path()).unwrap()
                == vec![legacy.clone()]
        );
        let mut conflict = legacy.clone();
        conflict.descriptor.per_commitment_number += 1;
        assert!(store.hold(&conflict).is_err());
        assert_eq!(fs::read(&path).unwrap(), original);
        let mut zero = legacy.clone();
        zero.descriptor.htlc.rgb_amount = Some(0);
        assert!(store.hold(&zero).is_err());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
            assert!(RgbHolderHtlcQuarantine::read_pending(directory.path()).is_err());
            store.hold(&legacy).unwrap();
            assert!(private_permissions(&fs::metadata(&path).unwrap(), 0o600));
        }
        let reloaded = RgbHolderHtlcQuarantine::read_pending(directory.path())
            .unwrap()
            .remove(0);
        RgbHolderHtlcPlan::prepare(
            &reloaded,
            &f.parent,
            f.fee,
            f.prevout.clone(),
            f.prevout.script_pubkey.clone(),
            1001,
            100,
            120,
        )
        .unwrap();
        fs::write(&path, [VERSION, 0]).unwrap();
        assert!(RgbHolderHtlcQuarantine::read_pending(directory.path()).is_err());
        assert!(store.hold(&legacy).is_err());
    }
}
