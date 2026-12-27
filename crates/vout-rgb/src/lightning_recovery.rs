use super::*;
use bitcoin::hex::FromHex;
use bpstd::{Derive, Keychain, NormalIndex, Terminal};
use rgbp::UtxoSet;

const JOURNAL: &str = "ln-recovery-v1";
const MAX_RECORD_BYTES: usize = 1_000_000;

pub(crate) const LIGHTNING_RECOVERY_SCAN_GAP: u32 = 20;

pub(crate) fn lightning_recovery_terminal(index: u32) -> Result<Terminal, RgbAdapterError> {
    Ok(Terminal::new(
        Keychain::OUTER,
        NormalIndex::try_from_child_number(index).map_err(|_| RgbAdapterError::InvalidRequest)?,
    ))
}

pub(crate) fn rust_bitcoin_network(network: WalletNetwork) -> Result<bitcoin::Network, RgbAdapterError> {
    Ok(match network {
        WalletNetwork::Regtest => bitcoin::Network::Regtest,
        WalletNetwork::Testnet4 => bitcoin::Network::Testnet4,
        WalletNetwork::Mainnet => bitcoin::Network::Bitcoin,
        WalletNetwork::FractalMainnet => return Err(RgbAdapterError::NetworkMismatch),
    })
}

#[path = "lightning_holder_recovery.rs"]
mod holder;
use holder::HolderRecovery;
pub use holder::LightningRecoveryKey;

#[path = "lightning_anchor_child.rs"]
mod anchor_child;

#[derive(serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct RecordedTransition {
    version: u8,
    network: String,
    contract: String,
    precision: u8,
    funding: String,
    amount: u64,
    transaction: String,
    anchor_vout: u32,
    outputs: Vec<RgbCommitmentOutput>,
    destination_index: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    holder: Option<HolderRecovery>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    htlc_of: Option<String>,
}

impl RecordedTransition {
    pub(crate) fn kind(&self) -> LightningTransactionKind {
        if self.holder.is_some() {
            LightningTransactionKind::HolderHtlc
        } else if self.htlc_of.is_some() {
            LightningTransactionKind::Htlc
        } else {
            LightningTransactionKind::Commitment
        }
    }
    fn transaction(&self) -> Result<bitcoin::Transaction, RgbAdapterError> {
        decode_transaction(&self.transaction)
    }

    pub(crate) fn request<'a>(
        &'a self,
        bare: &'a bitcoin::Transaction,
    ) -> Result<RgbCommitmentAnchorRequest<'a>, RgbAdapterError> {
        Ok(RgbCommitmentAnchorRequest {
            contract: ContractId::new(&self.contract)
                .map_err(|_| RgbAdapterError::InvalidRequest)?,
            precision: self.precision,
            funding_outpoint: &self.funding,
            channel_amount: self.amount,
            commitment: bare,
            anchor_vout: self.anchor_vout,
            outputs: &self.outputs,
        })
    }

    pub(crate) fn bare(&self) -> Result<bitcoin::Transaction, RgbAdapterError> {
        let mut tx = self.transaction()?;
        if self.anchor_vout as usize >= tx.output.len() {
            return Err(RgbAdapterError::InvalidRequest);
        }
        tx.output.remove(self.anchor_vout as usize);
        Ok(tx)
    }
}

#[derive(serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct SignedSweep {
    version: u8,
    network: String,
    source: String,
    transaction: String,
}

fn unsigned_copy(transaction: &bitcoin::Transaction) -> bitcoin::Transaction {
    let mut copy = transaction.clone();
    for input in &mut copy.input {
        input.witness = bitcoin::Witness::new();
    }
    copy
}

impl PinnedRgbAdapter {
    pub fn recorded_lightning_transaction_matches(
        &self,
        transaction: &bitcoin::Transaction,
        contract: &ContractId,
        precision: u8,
        amount: u64,
    ) -> Result<(), RgbAdapterError> {
        let txid = transaction.compute_txid();
        let record = self.read_lightning_transition(txid)?;
        let mut unsigned = transaction.clone();
        for input in &mut unsigned.input {
            input.witness.clear();
        }
        if record.contract != contract.as_str()
            || record.precision != precision
            || record.amount != amount
            || record.transaction()? != unsigned
        {
            return Err(RgbAdapterError::InvalidRequest);
        }
        let root = self.recovery_directory()?;
        File::open(root.join(format!("tx-{txid}.json")))
            .and_then(|file| file.sync_all())
            .map_err(|_| RgbAdapterError::StateFailure)?;
        sync_directory(&root).map_err(|_| RgbAdapterError::StateFailure)
    }

    pub fn remember_lightning_commitment(
        &self,
        request: &RgbCommitmentAnchorRequest<'_>,
    ) -> Result<[u8; 32], RgbAdapterError> {
        self.remember_lightning_transition(request, None, false)
    }

    pub fn remember_lightning_htlc(
        &self,
        request: &RgbCommitmentAnchorRequest<'_>,
    ) -> Result<[u8; 32], RgbAdapterError> {
        self.remember_lightning_transition(request, None, true)
    }

    fn remember_lightning_transition(
        &self,
        request: &RgbCommitmentAnchorRequest<'_>,
        destination_index: Option<u32>,
        htlc: bool,
    ) -> Result<[u8; 32], RgbAdapterError> {
        let anchor = if htlc {
            self.rgb_htlc_anchor(request)?
        } else {
            self.rgb_commitment_anchor(request)?
        };
        let mut tx = request.commitment.clone();
        let mut script = vec![0x6a, 0x20];
        script.extend_from_slice(&anchor);
        tx.output.insert(
            request.anchor_vout as usize,
            bitcoin::TxOut {
                value: bitcoin::Amount::ZERO,
                script_pubkey: bitcoin::ScriptBuf::from_bytes(script),
            },
        );
        let record = RecordedTransition {
            version: 1,
            network: self.network.as_str().to_owned(),
            contract: request.contract.as_str().to_owned(),
            precision: request.precision,
            funding: request.funding_outpoint.to_owned(),
            amount: request.channel_amount,
            transaction: bitcoin::consensus::encode::serialize_hex(&tx),
            anchor_vout: request.anchor_vout,
            outputs: request.outputs.to_vec(),
            destination_index,
            holder: None,
            htlc_of: htlc.then(|| {
                request.funding_outpoint.split(':').next().unwrap_or_default().to_owned()
            }),
        };
        let bytes = serde_json::to_vec(&record).map_err(|_| RgbAdapterError::StateFailure)?;
        write_immutable(
            &self.recovery_directory()?,
            &format!("tx-{}.json", tx.compute_txid()),
            &bytes,
        )?;
        Ok(anchor)
    }

    pub fn settle_recorded_lightning_transaction(
        &mut self,
        observed: &bitcoin::Transaction,
    ) -> Result<(), RgbAdapterError> {
        self.require_lightning_recovery_network()?;
        let record = self.read_lightning_transition(observed.compute_txid())?;
        let bare = record.bare()?;
        let request = record.request(&bare)?;
        validate_lightning_shape(&request, record.kind())?;
        validate_observed_lightning(&request, observed, record.kind())?;
        if self.has_lightning_witness(&request.contract, observed.compute_txid())? {
            self.verify_lightning_confirmation(observed)?;
            return Ok(());
        }
        let owned = if record.holder.is_some() {
            self.holder_change_terminal(&record)?
        } else {
            self.recovery_owned_terminal(&record)?
        };
        let attempt = rgb_sync_operation_id(&self.data_dir, self.network)?;
        self.settle_lightning_transaction(&attempt, &request, observed, owned, record.kind(), false)?;
        Ok(())
    }

    pub fn settle_observed_lightning_htlc(
        &mut self,
        observed: &bitcoin::Transaction,
    ) -> Result<(), RgbAdapterError> {
        self.require_lightning_recovery_network()?;
        let spent = observed.input.first().ok_or(RgbAdapterError::InvalidRequest)?.previous_output;
        let parent = self.read_lightning_transition(spent.txid)?;
        if !matches!(parent.kind(), LightningTransactionKind::Commitment) {
            return Err(RgbAdapterError::InvalidRequest);
        }
        let contract =
            ContractId::new(&parent.contract).map_err(|_| RgbAdapterError::InvalidRequest)?;
        if !self.has_lightning_witness(&contract, spent.txid)? {
            return Err(RgbAdapterError::InvalidRequest);
        }
        let amount = parent
            .outputs
            .iter()
            .find(|output| output.vout == spent.vout)
            .ok_or(RgbAdapterError::InvalidRequest)?
            .amount;
        let mut bare = unsigned_copy(observed);
        if bare.output.len() < 2 {
            return Err(RgbAdapterError::InvalidRequest);
        }
        bare.output.remove(1);
        let funding = spent.to_string();
        let outputs = [RgbCommitmentOutput { vout: 0, amount }];
        let request = RgbCommitmentAnchorRequest {
            contract,
            precision: parent.precision,
            funding_outpoint: &funding,
            channel_amount: amount,
            commitment: &bare,
            anchor_vout: 1,
            outputs: &outputs,
        };
        validate_lightning_shape(&request, LightningTransactionKind::Htlc)?;
        validate_observed_lightning(&request, observed, LightningTransactionKind::Htlc)?;
        let record = RecordedTransition {
            version: 1,
            network: self.network.as_str().to_owned(),
            contract: parent.contract.clone(),
            precision: parent.precision,
            funding: funding.clone(),
            amount,
            transaction: bitcoin::consensus::encode::serialize_hex(&unsigned_copy(observed)),
            anchor_vout: 1,
            outputs: outputs.to_vec(),
            destination_index: None,
            holder: None,
            htlc_of: Some(spent.txid.to_string()),
        };
        let bytes = serde_json::to_vec(&record).map_err(|_| RgbAdapterError::StateFailure)?;
        write_immutable(
            &self.recovery_directory()?,
            &format!("tx-{}.json", observed.compute_txid()),
            &bytes,
        )?;
        self.settle_recorded_lightning_transaction(observed)
    }

    pub fn lightning_recovery_destination(
        &mut self,
    ) -> Result<(u32, bitcoin::ScriptBuf), RgbAdapterError> {
        self.require_lightning_recovery_network()?;
        let (child_index, script_pubkey) = self.next_receive_target()?;
        let address = bitcoin::Address::from_str(&self.funding_address()?)
            .map_err(|_| RgbAdapterError::InvalidSdkResponse)?
            .require_network(rust_bitcoin_network(self.network)?)
            .map_err(|_| RgbAdapterError::InvalidSdkResponse)?;
        if address.script_pubkey() != script_pubkey {
            return Err(RgbAdapterError::InvalidSdkResponse);
        }
        Ok((child_index, script_pubkey))
    }

    pub fn prepare_lightning_sweep_anchor(
        &self,
        source: bitcoin::OutPoint,
        bare: &bitcoin::Transaction,
        destination_index: u32,
    ) -> Result<[u8; 32], RgbAdapterError> {
        self.prepare_lightning_single_input_recovery(source, bare, destination_index)
    }

    pub fn prepare_lightning_justice_anchor(
        &self,
        source: bitcoin::OutPoint,
        bare: &bitcoin::Transaction,
        destination_index: u32,
    ) -> Result<[u8; 32], RgbAdapterError> {
        self.require_lightning_recovery_network()?;
        let parent = self.read_lightning_transition(source.txid)?;
        if !matches!(
            parent.kind(),
            LightningTransactionKind::Commitment | LightningTransactionKind::Htlc
        ) || parent.destination_index.is_some()
        {
            return Err(RgbAdapterError::InvalidRequest);
        }
        self.prepare_lightning_single_input_recovery(source, bare, destination_index)
    }

    fn prepare_lightning_single_input_recovery(
        &self,
        source: bitcoin::OutPoint,
        bare: &bitcoin::Transaction,
        destination_index: u32,
    ) -> Result<[u8; 32], RgbAdapterError> {
        self.require_lightning_recovery_network()?;
        if self.saved_lightning_sweep(source)?.is_some()
            || self.prepared_lightning_holder_htlc(source)?.is_some()
        {
            return Err(RgbAdapterError::InvalidRequest);
        }
        let parent = self.read_lightning_transition(source.txid)?;
        let contract =
            ContractId::new(&parent.contract).map_err(|_| RgbAdapterError::InvalidRequest)?;
        if !self.has_lightning_witness(&contract, source.txid)? || bare.output.len() != 1 {
            return Err(RgbAdapterError::InvalidRequest);
        }
        self.verify_lightning_confirmation(&parent.transaction()?)?;
        let amount = parent
            .outputs
            .iter()
            .find(|output| output.vout == source.vout)
            .ok_or(RgbAdapterError::InvalidRequest)?
            .amount;
        let terminal = self.reserved_recovery_terminal(destination_index)?;
        let script = self
            .runtime
            .wallet
            .descriptor()
            .derive(terminal.keychain, terminal.index)
            .next()
            .ok_or(RgbAdapterError::StateFailure)?
            .to_script_pubkey();
        if bare.output[0].script_pubkey.as_bytes() != script.as_slice() {
            return Err(RgbAdapterError::InvalidRequest);
        }
        let funding = source.to_string();
        let outputs = [RgbCommitmentOutput { vout: 1, amount }];
        self.remember_lightning_transition(
            &RgbCommitmentAnchorRequest {
                contract,
                precision: parent.precision,
                funding_outpoint: &funding,
                channel_amount: amount,
                commitment: bare,
                anchor_vout: 0,
                outputs: &outputs,
            },
            Some(destination_index),
            false,
        )
    }

    pub fn save_lightning_sweep(
        &self,
        source: bitcoin::OutPoint,
        signed: &bitcoin::Transaction,
    ) -> Result<(), RgbAdapterError> {
        self.require_lightning_recovery_network()?;
        if self.prepared_lightning_holder_htlc(source)?.is_some() {
            return Err(RgbAdapterError::InvalidRequest);
        }
        self.validate_signed_lightning_sweep(source, signed)?;
        let record = SignedSweep {
            version: 1,
            network: self.network.as_str().to_owned(),
            source: source.to_string(),
            transaction: bitcoin::consensus::encode::serialize_hex(signed),
        };
        let bytes = serde_json::to_vec(&record).map_err(|_| RgbAdapterError::StateFailure)?;
        write_immutable(&self.recovery_directory()?, &sweep_key(source), &bytes)
    }

    pub fn lightning_wallet_holds(&self, source: bitcoin::OutPoint) -> Result<bool, RgbAdapterError> {
        self.require_lightning_recovery_network()?;
        let source = source.to_string();
        Ok(self.runtime.wallet.utxos().any(|coin| coin.to_string() == source))
    }

    pub fn saved_lightning_sweep(
        &self,
        source: bitcoin::OutPoint,
    ) -> Result<Option<bitcoin::Transaction>, RgbAdapterError> {
        self.require_lightning_recovery_network()?;
        let path = self.data_dir.join(JOURNAL).join(sweep_key(source));
        if !path_entry_exists(&path)? {
            return Ok(None);
        }
        self.recovery_directory()?;
        let record: SignedSweep = serde_json::from_slice(&read_record(&path)?)
            .map_err(|_| RgbAdapterError::StateFailure)?;
        if record.version != 1
            || record.network != self.network.as_str()
            || record.source != source.to_string()
        {
            return Err(RgbAdapterError::InvalidRequest);
        }
        let tx = decode_transaction(&record.transaction)?;
        self.validate_signed_lightning_sweep(source, &tx)?;
        File::open(&path)
            .and_then(|file| file.sync_all())
            .map_err(|_| RgbAdapterError::StateFailure)?;
        sync_directory(&self.data_dir.join(JOURNAL)).map_err(|_| RgbAdapterError::StateFailure)?;
        Ok(Some(tx))
    }

    fn validate_signed_lightning_sweep(
        &self,
        source: bitcoin::OutPoint,
        signed: &bitcoin::Transaction,
    ) -> Result<(), RgbAdapterError> {
        let record = self.read_lightning_transition(signed.compute_txid())?;
        if signed.input.len() != 1
            || signed.input[0].previous_output != source
            || signed.input[0].witness.is_empty()
            || record.funding != source.to_string()
            || self.recovery_owned_terminal(&record)?.is_none()
        {
            return Err(RgbAdapterError::InvalidRequest);
        }
        validate_observed_close(&record.request(&record.bare()?)?, signed)?;
        Ok(())
    }

    pub fn lightning_recovery_output(
        &self,
        observed: &bitcoin::Transaction,
    ) -> Result<Option<(u32, u32)>, RgbAdapterError> {
        self.require_lightning_recovery_network()?;
        let cursor = OwnerProvider::utxos(&*self.runtime.wallet)
            .next_index_noshift(Keychain::OUTER)
            .index();
        for index in 0..cursor.max(LIGHTNING_RECOVERY_SCAN_GAP) {
            let terminal = lightning_recovery_terminal(index)?;
            let script = self
                .runtime
                .wallet
                .descriptor()
                .derive(terminal.keychain, terminal.index)
                .next()
                .ok_or(RgbAdapterError::StateFailure)?
                .to_script_pubkey();
            for (vout, output) in observed.output.iter().enumerate() {
                if script.as_slice() == output.script_pubkey.as_bytes() {
                    return Ok(Some((vout as u32, index)));
                }
            }
        }
        Ok(None)
    }

    fn reserved_recovery_terminal(&self, index: u32) -> Result<Terminal, RgbAdapterError> {
        let cursor = OwnerProvider::utxos(&*self.runtime.wallet)
            .next_index_noshift(Keychain::OUTER)
            .index();
        if index >= cursor {
            return Err(RgbAdapterError::InvalidRequest);
        }
        Ok(Terminal::new(
            Keychain::OUTER,
            NormalIndex::try_from_child_number(index)
                .map_err(|_| RgbAdapterError::InvalidRequest)?,
        ))
    }

    fn recovery_owned_terminal(
        &self,
        record: &RecordedTransition,
    ) -> Result<Option<(u32, Terminal)>, RgbAdapterError> {
        let Some(index) = record.destination_index else {
            return Ok(None);
        };
        let terminal = self.reserved_recovery_terminal(index)?;
        let tx = record.transaction()?;
        let script = self
            .runtime
            .wallet
            .descriptor()
            .derive(terminal.keychain, terminal.index)
            .next()
            .ok_or(RgbAdapterError::StateFailure)?
            .to_script_pubkey();
        if record.anchor_vout != 0
            || record.outputs
                != [RgbCommitmentOutput {
                    vout: 1,
                    amount: record.amount,
                }]
            || tx.output.len() != 2
            || tx.output[1].script_pubkey.as_bytes() != script.as_slice()
        {
            return Err(RgbAdapterError::InvalidRequest);
        }
        Ok(Some((1, terminal)))
    }

    fn has_lightning_witness(
        &self,
        contract: &ContractId,
        txid: bitcoin::Txid,
    ) -> Result<bool, RgbAdapterError> {
        let active = resolve_active_sdk_state(&self.data_dir, self.network, false)?;
        Ok(
            contract_witness_transaction_ids(&active.data_dir, self.network, contract)?
                .contains(&txid.to_string()),
        )
    }

    fn verify_lightning_confirmation(
        &self,
        tx: &bitcoin::Transaction,
    ) -> Result<(), RgbAdapterError> {
        let resolver = rgb_sync_resolver(
            self.network,
            self.test_resolver_endpoint.as_deref(),
            RgbSyncKind::Maintenance,
        )?;
        let txid = bpstd::Txid::from_str(&tx.compute_txid().to_string())
            .map_err(|_| RgbAdapterError::InvalidRequest)?;
        let observed = resolver
            .resolve_tx(txid)
            .map_err(|error| crate::esplora_resolver::adapter_resolver_error(&error))?
            .ok_or(RgbAdapterError::InvalidSdkResponse)?;
        let expected = bpstd::UnsignedTx::with_sigs_removed(
            <bpstd::Tx as bpstd::ConsensusDecode>::consensus_deserialize(
                bitcoin::consensus::serialize(tx),
            )
            .map_err(|_| RgbAdapterError::InvalidRequest)?,
        );
        if observed != expected
            || resolver
                .confirmed_transaction_block(txid)
                .map_err(|error| crate::esplora_resolver::adapter_resolver_error(&error))?
                .is_none()
        {
            return Err(RgbAdapterError::InvalidSdkResponse);
        }
        Ok(())
    }

    pub(crate) fn read_lightning_transition(
        &self,
        txid: bitcoin::Txid,
    ) -> Result<RecordedTransition, RgbAdapterError> {
        let path = self.recovery_directory()?.join(format!("tx-{txid}.json"));
        let record: RecordedTransition = serde_json::from_slice(&read_record(&path)?)
            .map_err(|_| RgbAdapterError::StateFailure)?;
        if record.version != 1 || record.network != self.network.as_str() || record.precision > 18 {
            return Err(RgbAdapterError::InvalidRequest);
        }
        let tx = record.transaction()?;
        if tx.compute_txid() != txid {
            return Err(RgbAdapterError::InvalidRequest);
        }
        let bare = record.bare()?;
        let request = record.request(&bare)?;
        validate_lightning_shape(&request, record.kind())?;
        validate_observed_lightning(&request, &tx, record.kind())?;
        if record.holder.is_some() {
            self.validate_holder_record(&record)?;
        }
        Ok(record)
    }

    fn require_lightning_recovery_network(&self) -> Result<(), RgbAdapterError> {
        self.require_lightning_network()
    }

    fn recovery_directory(&self) -> Result<PathBuf, RgbAdapterError> {
        let path = self.data_dir.join(JOURNAL);
        if !path_entry_exists(&path)? {
            create_owner_only_directory(&path).map_err(|_| RgbAdapterError::StateFailure)?;
            sync_directory(&self.data_dir).map_err(|_| RgbAdapterError::StateFailure)?;
        }
        let metadata = fs::symlink_metadata(&path).map_err(|_| RgbAdapterError::StateFailure)?;
        if !metadata.is_dir() || !owner_only_directory(&metadata) {
            return Err(RgbAdapterError::StateFailure);
        }
        sync_directory(&self.data_dir).map_err(|_| RgbAdapterError::StateFailure)?;
        Ok(path)
    }
}

fn sweep_key(source: bitcoin::OutPoint) -> String {
    format!("sweep-{}-{}.json", source.txid, source.vout)
}

fn decode_transaction(hex: &str) -> Result<bitcoin::Transaction, RgbAdapterError> {
    if hex.len() > MAX_RECORD_BYTES {
        return Err(RgbAdapterError::InvalidRequest);
    }
    let bytes = Vec::<u8>::from_hex(hex).map_err(|_| RgbAdapterError::InvalidRequest)?;
    bitcoin::consensus::deserialize(&bytes).map_err(|_| RgbAdapterError::InvalidRequest)
}

fn read_record(path: &Path) -> Result<Vec<u8>, RgbAdapterError> {
    let metadata = fs::symlink_metadata(path).map_err(|_| RgbAdapterError::StateFailure)?;
    if !metadata.is_file()
        || !owner_only_file(&metadata)
        || metadata.len() > MAX_RECORD_BYTES as u64
    {
        return Err(RgbAdapterError::StateFailure);
    }
    fs::read(path).map_err(|_| RgbAdapterError::StateFailure)
}

fn write_immutable(root: &Path, key: &str, bytes: &[u8]) -> Result<(), RgbAdapterError> {
    if bytes.len() > MAX_RECORD_BYTES {
        return Err(RgbAdapterError::InvalidRequest);
    }
    let path = root.join(key);
    if path_entry_exists(&path)? {
        if read_record(&path)? != bytes {
            return Err(RgbAdapterError::StateFailure);
        }
        File::open(&path)
            .and_then(|file| file.sync_all())
            .map_err(|_| RgbAdapterError::StateFailure)?;
        return sync_directory(root).map_err(|_| RgbAdapterError::StateFailure);
    }
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let ordinal = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let tmp = root.join(format!(".pending-{}-{ordinal}", std::process::id()));
    let result = (|| {
        let mut file =
            create_new_owner_only_file(&tmp).map_err(|_| RgbAdapterError::StateFailure)?;
        file.write_all(bytes)
            .and_then(|()| file.sync_all())
            .map_err(|_| RgbAdapterError::StateFailure)?;
        match fs::hard_link(&tmp, &path) {
            Ok(()) => {}
            Err(error)
                if error.kind() == std::io::ErrorKind::AlreadyExists
                    && read_record(&path)? == bytes => {}
            Err(_) => return Err(RgbAdapterError::StateFailure),
        }
        sync_directory(root).map_err(|_| RgbAdapterError::StateFailure)
    })();
    if result.is_ok() {
        let _ = fs::remove_file(&tmp);
    }
    result
}
