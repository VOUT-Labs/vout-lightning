use super::*;
use base64::Engine as _;
use serde::{Deserialize, Serialize};

const ISSUER_SHA256: &str = "98fc1890d8514c27ca1fb50337c77644d72a57079b17c5f86a0c85621a953449";
pub(super) const ISSUER_CODEX: &str = "7C15w3W1-L0T~zXw-Aeh5~kV-Zquz729-HXQFKQW-_5lX9O8#heavy-cactus-quiet";
const ISSUANCE_RECEIPT: &str = "rgb-issuance-v1.json";

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProductNiaIssueRequest {
    pub ticker: String,
    pub name: String,
    pub precision: u8,
    pub supply_base_units: String,
    pub beneficiary_outpoint: String,
    pub issued_at: u64,
    #[serde(default)]
    pub lots: Vec<ProductNiaLot>,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProductNiaLot {
    pub outpoint: String,
    pub base_units: String,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct StagedNiaIssuance {
    operation_id: String,
    network: String,
    request: ProductNiaIssueRequest,
    contract_id: String,
    before: [u8; 32],
    after: [u8; 32],
}

impl StagedNiaIssuance {
    pub fn contract_id(&self) -> Result<ContractId, RgbAdapterError> {
        ContractId::new(self.contract_id.clone()).map_err(|_| RgbAdapterError::StateFailure)
    }
    pub fn snapshot_commitment(&self) -> String { hex_commitment(&self.before) }
    pub fn generation_commitment(&self) -> String { hex_commitment(&self.after) }
}

fn canonical_base_units(value: &str) -> Result<u64, RgbAdapterError> {
    if value.is_empty() || value.len() > 20 || !value.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(RgbAdapterError::InvalidRequest);
    }
    let amount = value.parse::<u64>().map_err(|_| RgbAdapterError::AmountOverflow)?;
    if amount == 0 || amount.to_string() != value { return Err(RgbAdapterError::InvalidAmount); }
    Ok(amount)
}

pub fn validate_product_nia_parameters(ticker: &str, name: &str, precision: u8, supply: &str) -> Result<u64, RgbAdapterError> {
    if ticker.is_empty() || ticker.len() > 8 || !ticker.bytes().all(|byte| byte.is_ascii_uppercase() || byte.is_ascii_digit())
        || name.is_empty() || name.len() > 64 || name.trim() != name || name.chars().any(char::is_control)
        || AssetPrecision::new(precision).is_err() {
        return Err(RgbAdapterError::InvalidRequest);
    }
    canonical_base_units(supply)
}

pub const PRODUCT_NIA_MAX_LOTS: usize = 10_000;

pub fn validate_product_nia_lots(supply: u64, beneficiary: &str, lots: &[ProductNiaLot]) -> Result<Vec<(Outpoint, u64)>, RgbAdapterError> {
    let first = Outpoint::from_str(beneficiary).map_err(|_| RgbAdapterError::InvalidRequest)?;
    if lots.is_empty() { return Ok(vec![(first, supply)]); }
    if lots.len() > PRODUCT_NIA_MAX_LOTS || lots[0].outpoint != beneficiary {
        return Err(RgbAdapterError::InvalidRequest);
    }
    let mut seen = std::collections::BTreeSet::new();
    let mut allocation = Vec::with_capacity(lots.len());
    let mut total = 0_u64;
    for lot in lots {
        let outpoint = Outpoint::from_str(&lot.outpoint).map_err(|_| RgbAdapterError::InvalidRequest)?;
        if !seen.insert(outpoint.to_string()) { return Err(RgbAdapterError::InvalidRequest); }
        let amount = canonical_base_units(&lot.base_units)?;
        total = total.checked_add(amount).ok_or(RgbAdapterError::AmountOverflow)?;
        allocation.push((outpoint, amount));
    }
    if total != supply { return Err(RgbAdapterError::InvalidAmount); }
    Ok(allocation)
}

fn issuance_directory(root: &Path, operation: &OperationId) -> PathBuf {
    root.join(SEND_STAGING_SUBDIR).join(hex_commitment(&sha256_commitment(operation.as_str().as_bytes())))
}

fn read_receipt(path: &Path) -> Result<StagedNiaIssuance, RgbAdapterError> {
    let metadata = fs::symlink_metadata(path).map_err(|_| RgbAdapterError::StagingRequiresRepair)?;
    if !metadata.is_file() || metadata.file_type().is_symlink() || metadata.len() > 16_384 || !owner_only_file(&metadata) {
        return Err(RgbAdapterError::UnsafeStagingEntry);
    }
    serde_json::from_slice(&fs::read(path).map_err(|_| RgbAdapterError::StateFailure)?)
        .map_err(|_| RgbAdapterError::StagingRequiresRepair)
}

fn validate_receipt(root: &Path, network: WalletNetwork, operation: &OperationId, request: &ProductNiaIssueRequest, receipt: &StagedNiaIssuance) -> Result<(), RgbAdapterError> {
    if receipt.network != network.as_str() || receipt.operation_id != operation.as_str() || &receipt.request != request {
        return Err(RgbAdapterError::CanonicalSnapshotMismatch);
    }
    let directory = issuance_directory(root, operation);
    if sdk_state_commitment(&directory)? != receipt.after { return Err(RgbAdapterError::CanonicalSnapshotMismatch); }
    let cloned = evidence_text(&[
        ("version", "1".to_owned()), ("phase", "state_cloned".to_owned()), ("network", network.as_str().to_owned()),
        ("operation_commitment", hex_commitment(&sha256_commitment(operation.as_str().as_bytes()))),
        ("snapshot_commitment", hex_commitment(&receipt.before)),
    ]);
    if !exact_evidence_file_matches(&directory.join(CLONED_EVIDENCE_FILE), &cloned) { return Err(RgbAdapterError::StagingRequiresRepair); }
    let runtime = build_runtime_from_generation(&directory, network)?;
    let contract = RgbContractId::from_str(&receipt.contract_id).map_err(|_| RgbAdapterError::ContractMismatch)?;
    if !runtime.contracts.has_contract(contract) { return Err(RgbAdapterError::ContractMismatch); }
    let state = runtime.wallet_contract_state(contract);
    let articles = runtime.contracts.contract_articles(contract);
    let issued = state.immutable.get(&state_name("issued")).and_then(|items| items.first())
        .and_then(|item| match item.data.verified.skip_wrapper() {
            StrictVal::Number(StrictNum::Uint(value)) => u64::try_from(*value).ok(),
            _ => None,
        });
    let expected = validate_product_nia_parameters(&request.ticker, &request.name, request.precision, &request.supply_base_units)?;
    let allocation = validate_product_nia_lots(expected, &request.beneficiary_outpoint, &request.lots)?;
    let balances = state.owned.get(&state_name("balance")).ok_or(RgbAdapterError::ContractMismatch)?;
    if try_extract_immutable_string(&state,"ticker").as_deref() != Some(request.ticker.as_str())
        || try_extract_immutable_string(&state,"name").as_deref() != Some(request.name.as_str())
        || try_extract_immutable_uint(&state,&articles,"precision")? != Some(request.precision)
        || issued != Some(expected) || balances.len() != allocation.len()
        || !balances.iter().all(|cell| matches!(cell.status, rgb::WitnessStatus::Genesis)) {
        return Err(RgbAdapterError::ContractMismatch);
    }
    let mut observed: Vec<(String,u64)> = balances.iter()
        .map(|cell| (cell.assignment.seal.to_string(), cell.assignment.data.unwrap_uint::<u64>())).collect();
    let mut declared: Vec<(String,u64)> = allocation.iter()
        .map(|(outpoint,amount)| (outpoint.to_string(),*amount)).collect();
    observed.sort();
    declared.sort();
    if observed != declared { return Err(RgbAdapterError::ContractMismatch); }
    drop(runtime);
    if sdk_state_commitment(&directory)? != receipt.after { return Err(RgbAdapterError::CanonicalSnapshotMismatch); }
    Ok(())
}

impl PinnedRgbAdapter {
    pub fn verify_product_nia_issuance_recovery(root: &Path, network: WalletNetwork, operation: &OperationId,
        request: &ProductNiaIssueRequest) -> Result<StagedNiaIssuance, RgbAdapterError> {
        if !network.is_bitcoin_public() || request.issued_at == 0 { return Err(RgbAdapterError::InvalidRequest); }
        validate_public_network_binding(root, network)?;
        let directory = issuance_directory(root, operation);
        for path in [root.join(SEND_STAGING_SUBDIR), directory.clone()] {
            let metadata = fs::symlink_metadata(path).map_err(|_| RgbAdapterError::StagingRequiresRepair)?;
            if metadata.file_type().is_symlink() || !metadata.is_dir() { return Err(RgbAdapterError::UnsafeStagingEntry); }
        }
        let receipt = read_receipt(&directory.join(ISSUANCE_RECEIPT))?;
        validate_receipt(root, network, operation, request, &receipt)?;
        let active = resolve_active_sdk_state(root, network, false)?;
        if !(active.state_commitment == receipt.before
            || active.data_dir == directory && active.state_commitment == receipt.after) {
            return Err(RgbAdapterError::CanonicalSnapshotMismatch);
        }
        let pending = root.join(format!("{RGB_SYNC_MARKER_PREFIX}{}{RGB_SYNC_MARKER_SUFFIX}",
            hex_commitment(&sha256_commitment(operation.as_str().as_bytes()))));
        if path_entry_exists(&pending)? && !exact_evidence_file_matches(&pending,
            &active_generation_marker_text(network, &sha256_commitment(operation.as_str().as_bytes()), &receipt.after)) {
            return Err(RgbAdapterError::CanonicalPromotionRequiresRecovery);
        }
        sync_tree(&directory)?;
        sync_directory(&root.join(SEND_STAGING_SUBDIR)).map_err(|_| RgbAdapterError::StateFailure)?;
        for marker in [root.join(ACTIVE_GENERATION_FILE), pending] {
            if path_entry_exists(&marker)? {
                File::open(marker).and_then(|file| file.sync_all()).map_err(|_| RgbAdapterError::StateFailure)?;
            }
        }
        sync_directory(root).map_err(|_| RgbAdapterError::StateFailure)?;
        Ok(receipt)
    }

    pub fn confirmed_issuance_output(&self, outpoint: &str) -> Result<Option<(SdkUnspentOutput, u32)>, RgbAdapterError> {
        self.first_confirmed_issuance_output(|output| output.outpoint == outpoint)
    }

    pub fn first_confirmed_issuance_output(
        &self,
        eligible: impl Fn(&SdkUnspentOutput) -> bool,
    ) -> Result<Option<(SdkUnspentOutput, u32)>, RgbAdapterError> {
        let mut candidates: Vec<SdkUnspentOutput> = self.unspent_outputs()?.into_iter().filter(eligible).collect();
        if candidates.is_empty() { return Ok(None); }
        let outpoints = candidates.iter()
            .map(|output| Outpoint::from_str(&output.outpoint).map_err(|_| RgbAdapterError::InvalidRequest))
            .collect::<Result<Vec<_>, _>>()?;
        let resolver = VoutEsploraResolver::new_for_user_action(self.network)
            .map_err(|error| crate::esplora_resolver::adapter_resolver_error(&error))?;
        let confirmed = resolver.first_confirmed_unspent(&outpoints)
            .map_err(|error| crate::esplora_resolver::adapter_resolver_error(&error))?;
        Ok(confirmed.map(|(index, height)| (candidates.swap_remove(index), height)))
    }

    pub fn stage_product_nia_issuance(root: &Path, network: WalletNetwork, operation: &OperationId, request: &ProductNiaIssueRequest) -> Result<StagedNiaIssuance, RgbAdapterError> {
        if !network.is_bitcoin_public() || request.issued_at == 0 { return Err(RgbAdapterError::InvalidRequest); }
        validate_public_network_binding(root, network)?;
        let supply = validate_product_nia_parameters(&request.ticker,&request.name,request.precision,&request.supply_base_units)?;
        let allocation = validate_product_nia_lots(supply,&request.beneficiary_outpoint,&request.lots)?;
        let directory = issuance_directory(root, operation);
        let receipt_path = directory.join(ISSUANCE_RECEIPT);
        if path_entry_exists(&receipt_path)? {
            let receipt = read_receipt(&receipt_path)?;
            validate_receipt(root,network,operation,request,&receipt)?;
            return Ok(receipt);
        }
        let staging = if path_entry_exists(&directory)? {
            let active = resolve_active_sdk_state(root,network,false)?;
            let operation_commitment = sha256_commitment(operation.as_str().as_bytes());
            let cloned = evidence_text(&[("version","1".to_owned()),("phase","state_cloned".to_owned()),("network",network.as_str().to_owned()),
                ("operation_commitment",hex_commitment(&operation_commitment)),("snapshot_commitment",hex_commitment(&active.state_commitment))]);
            if sdk_state_commitment(&directory)? != active.state_commitment
                || !exact_evidence_file_matches(&directory.join(CLONED_EVIDENCE_FILE),&cloned) {
                return Err(RgbAdapterError::StagingRequiresRepair);
            }
            IsolatedSdkState { data_dir: directory.clone(), network, operation_commitment, canonical_snapshot_commitment: active.state_commitment, superseded: None }
        } else { create_isolated_sdk_state(root,network,operation)? };
        let mut runtime = build_runtime_from_generation(&staging.data_dir,network)?;
        let owned: std::collections::BTreeSet<String> = runtime.wallet.utxos().map(|output| output.to_string()).collect();
        let targets: std::collections::BTreeSet<String> = allocation.iter().map(|(outpoint,_)| outpoint.to_string()).collect();
        if targets.iter().any(|outpoint| !owned.contains(outpoint)) { return Err(RgbAdapterError::InsufficientFunds); }
        for contract in runtime.contracts.contract_ids() {
            if runtime.wallet_contract_state(contract).owned.values().flatten().any(|state| targets.contains(&state.assignment.seal.to_string())) {
                return Err(RgbAdapterError::InvalidRequest);
            }
        }
        let bytes = base64::engine::general_purpose::STANDARD.decode(include_str!("../assets/RGB20-FNA.issuer.b64").trim())
            .map_err(|_| RgbAdapterError::UnsupportedSchema)?;
        if hex_commitment(&sha256_commitment(&bytes)) != ISSUER_SHA256 { return Err(RgbAdapterError::UnsupportedSchema); }
        let issuer_path = staging.data_dir.join("RGB20-FNA.issuer");
        if path_entry_exists(&issuer_path)? {
            if fs::read(&issuer_path).map_err(|_| RgbAdapterError::StateFailure)? != bytes { return Err(RgbAdapterError::UnsupportedSchema); }
        } else {
            let mut file = create_new_owner_only_file(&issuer_path).map_err(|_| RgbAdapterError::StateFailure)?;
            file.write_all(&bytes).and_then(|()| file.sync_all()).map_err(|_| RgbAdapterError::StateFailure)?;
        }
        let issuer = rgb::Issuer::load(&issuer_path, |_,_,_| -> Result<(),Infallible> { Ok(()) }).map_err(|_| RgbAdapterError::UnsupportedSchema)?;
        let codex = issuer.codex_id();
        if codex.to_string() != ISSUER_CODEX { return Err(RgbAdapterError::UnsupportedSchema); }
        if !runtime.contracts.has_issuer(codex) {
            runtime.contracts.import_issuer(issuer).map_err(|_| RgbAdapterError::StateFailure)?;
        }
        let mut params = CreateParams::<Outpoint>::new_testnet(codex,rgb::Consensus::Bitcoin,"NIA");
        params.testnet = network == WalletNetwork::Testnet4;
        params.timestamp = DateTime::<Utc>::from_timestamp(i64::try_from(request.issued_at).map_err(|_| RgbAdapterError::InvalidRequest)?,0);
        if params.timestamp.is_none() { return Err(RgbAdapterError::InvalidRequest); }
        params = params.with_global_verified("ticker",StrictVal::from(request.ticker.as_str()))
            .with_global_verified("name",StrictVal::from(request.name.as_str()))
            .with_global_verified("precision",StrictVal::num(request.precision))
            .with_global_verified("issued",StrictVal::num(supply));
        for (outpoint,amount) in &allocation {
            params.push_owned_unlocked("balance",Assignment::new_internal(*outpoint,StrictVal::num(*amount)));
        }
        let contract = runtime.issue(params).map_err(|_| RgbAdapterError::ProtocolFailure)?;
        drop(runtime);
        sync_tree(&staging.data_dir)?;
        let receipt = StagedNiaIssuance { operation_id: operation.as_str().to_owned(),network: network.as_str().to_owned(), request: request.clone(),
            contract_id: contract.to_string(),before: staging.canonical_snapshot_commitment, after: sdk_state_commitment(&staging.data_dir)? };
        validate_receipt(root,network,operation,request,&receipt)?;
        let encoded = serde_json::to_vec(&receipt).map_err(|_| RgbAdapterError::StateFailure)?;
        let mut file = create_new_owner_only_file(&receipt_path).map_err(|_| RgbAdapterError::StagingRequiresRepair)?;
        file.write_all(&encoded).and_then(|()| file.sync_all()).map_err(|_| RgbAdapterError::StagingRequiresRepair)?;
        sync_directory(&staging.data_dir).map_err(|_| RgbAdapterError::StateFailure)?;
        Ok(receipt)
    }

    pub fn activate_product_nia_issuance(root: &Path, network: WalletNetwork, operation: &OperationId, request: &ProductNiaIssueRequest,
        expected_contract: &str, expected_before: &str, expected_after: &str) -> Result<(),RgbAdapterError> {
        let directory = issuance_directory(root,operation);
        let receipt = read_receipt(&directory.join(ISSUANCE_RECEIPT))?;
        validate_receipt(root,network,operation,request,&receipt)?;
        if receipt.contract_id != expected_contract || receipt.snapshot_commitment() != expected_before || receipt.generation_commitment() != expected_after {
            return Err(RgbAdapterError::CanonicalSnapshotMismatch);
        }
        let active = resolve_active_sdk_state(root,network,false)?;
        if active.data_dir == directory && active.state_commitment == receipt.after { return Ok(()); }
        let staging = IsolatedSdkState { data_dir: directory,network,operation_commitment: sha256_commitment(operation.as_str().as_bytes()),canonical_snapshot_commitment:receipt.before, superseded: None };
        let pending = root.join(format!("{RGB_SYNC_MARKER_PREFIX}{}{RGB_SYNC_MARKER_SUFFIX}",hex_commitment(&staging.operation_commitment)));
        if path_entry_exists(&pending)? {
            let expected = active_generation_marker_text(network,&staging.operation_commitment,&receipt.after);
            if active.state_commitment != receipt.before || !exact_evidence_file_matches(&pending,&expected) { return Err(RgbAdapterError::CanonicalPromotionRequiresRecovery); }
            fs::rename(&pending,root.join(ACTIVE_GENERATION_FILE)).and_then(|()| sync_directory(root)).map_err(|_| RgbAdapterError::CanonicalPromotionRequiresRecovery)?;
            let selected = resolve_active_sdk_state(root,network,false)?;
            if selected.data_dir != staging.data_dir || selected.state_commitment != receipt.after { return Err(RgbAdapterError::CanonicalPromotionRequiresRecovery); }
            return Ok(());
        }
        activate_synchronized_generation(root,network,&staging)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bpstd::{Derive, Keychain, Terminal};
    use rgbp::UtxoSet;

    const SUPPLY: u64 = 2_100_000_000_000_000;
    const MINT: u64 = 210_000_000_000;

    fn wallet(temp: &Path) -> PinnedRgbAdapter {
        wallet_on_network(temp, WalletNetwork::Testnet4)
    }

    fn wallet_on_network(temp: &Path, network: WalletNetwork) -> PinnedRgbAdapter {
        let mnemonic = bip39::Mnemonic::from_entropy(&[0x64; 16]).unwrap().to_string();
        PinnedRgbAdapter::create_public_sdk_wallet(temp, &mnemonic, network).unwrap().0
    }

    fn fund(adapter: &mut PinnedRgbAdapter, value: u64) -> String {
        let next = adapter.runtime.wallet.utxos_mut().next_index(Keychain::OUTER, true);
        let terminal = Terminal::new(Keychain::OUTER, next);
        let script = adapter.runtime.wallet.descriptor().derive(terminal.keychain, terminal.index).next().unwrap().to_script_pubkey();
        let transaction = bitcoin::Transaction {
            version: bitcoin::transaction::Version::TWO, lock_time: bitcoin::absolute::LockTime::ZERO,
            input: vec![bitcoin::TxIn { previous_output: bitcoin::OutPoint::null(), script_sig: bitcoin::ScriptBuf::new(), sequence: bitcoin::Sequence::MAX, witness: bitcoin::Witness::new() }],
            output: vec![bitcoin::TxOut { value: bitcoin::Amount::from_sat(value), script_pubkey: bitcoin::ScriptBuf::from_bytes(script.as_slice().to_vec()) }],
        };
        let outpoint = format!("{}:0", transaction.compute_txid());
        adapter.runtime.wallet.utxos_mut().insert(Outpoint::from_str(&outpoint).unwrap(), BpSats::from_sats(value), terminal);
        adapter.runtime.wallet.save().unwrap();
        outpoint
    }

    fn lot(outpoint: &str, base_units: u64) -> ProductNiaLot {
        ProductNiaLot { outpoint: outpoint.to_owned(), base_units: base_units.to_string() }
    }

    fn mint_request(beneficiary: &str, lots: Vec<ProductNiaLot>) -> ProductNiaIssueRequest {
        ProductNiaIssueRequest { ticker: "VOUT".to_owned(), name: "VOUT".to_owned(), precision: 8,
            supply_base_units: SUPPLY.to_string(), beneficiary_outpoint: beneficiary.to_owned(), issued_at: 1_757_000_000, lots }
    }


    #[test]
    fn issuance_recovery_rejects_missing_changed_or_wrong_scope_receipts_without_creating_state() {
        for network in [WalletNetwork::Mainnet, WalletNetwork::Testnet4] {
            let temp = tempfile::tempdir().unwrap();
            let mut adapter = wallet_on_network(temp.path(), network);
            let seal = fund(&mut adapter, 10_000);
            let root = adapter.data_dir.clone();
            drop(adapter);
            let operation = OperationId::new("receipt-proof-check").unwrap();
            let request = mint_request(&seal, Vec::new());
            let directory = issuance_directory(&root, &operation);
            assert!(PinnedRgbAdapter::verify_product_nia_issuance_recovery(&root, network, &operation, &request).is_err());
            assert!(!directory.exists(), "recovery must not create a replacement genesis");
            PinnedRgbAdapter::stage_product_nia_issuance(&root, network, &operation, &request).unwrap();
            let path = directory.join(ISSUANCE_RECEIPT);
            let bytes = fs::read(&path).unwrap();
            let state = sdk_state_commitment(&directory).unwrap();
            let active = resolve_active_sdk_state(&root, network, false).unwrap().state_commitment;
            let other_network = if network == WalletNetwork::Mainnet { WalletNetwork::Testnet4 } else { WalletNetwork::Mainnet };
            assert!(PinnedRgbAdapter::verify_product_nia_issuance_recovery(&root, other_network, &operation, &request).is_err());
            let other_operation = OperationId::new("different-issuance").unwrap();
            assert!(PinnedRgbAdapter::verify_product_nia_issuance_recovery(&root, network, &other_operation, &request).is_err());
            let mut changed = request.clone(); changed.supply_base_units = "1".to_owned();
            assert!(PinnedRgbAdapter::verify_product_nia_issuance_recovery(&root, network, &operation, &changed).is_err());
            for content in [b"{".to_vec(), {
                let mut receipt: StagedNiaIssuance = serde_json::from_slice(&bytes).unwrap();
                receipt.operation_id = other_operation.to_string();
                serde_json::to_vec(&receipt).unwrap()
            }, {
                let mut receipt: StagedNiaIssuance = serde_json::from_slice(&bytes).unwrap();
                receipt.after[0] ^= 1;
                serde_json::to_vec(&receipt).unwrap()
            }] {
                fs::write(&path, &content).unwrap();
                assert!(PinnedRgbAdapter::verify_product_nia_issuance_recovery(&root, network, &operation, &request).is_err());
                assert_eq!(fs::read(&path).unwrap(), content, "failed proof is retained");
                assert_eq!(sdk_state_commitment(&directory).unwrap(), state);
                assert_eq!(resolve_active_sdk_state(&root, network, false).unwrap().state_commitment, active);
            }
            fs::write(&path, &bytes).unwrap();
            let other = create_isolated_sdk_state(&root, network, &other_operation).unwrap();
            fs::write(other.data_dir.join(WALLET_SUBDIR).join("unrelated-state"), b"unexpected generation").unwrap();
            activate_synchronized_generation(&root, network, &other).unwrap();
            let marker = fs::read(root.join(ACTIVE_GENERATION_FILE)).unwrap();
            assert!(PinnedRgbAdapter::verify_product_nia_issuance_recovery(&root, network, &operation, &request).is_err());
            assert_eq!(fs::read(root.join(ACTIVE_GENERATION_FILE)).unwrap(), marker);
            assert_eq!(fs::read(&path).unwrap(), bytes);
            assert_eq!(sdk_state_commitment(&directory).unwrap(), state);
        }
    }

    fn sealed(directory: &Path, contract: &str) -> Vec<(String, u64)> {
        let runtime = build_runtime_from_generation(directory, WalletNetwork::Testnet4).unwrap();
        let id = RgbContractId::from_str(contract).unwrap();
        let state = runtime.wallet_contract_state(id);
        let mut cells: Vec<(String, u64)> = state.owned.get(&state_name("balance")).unwrap().iter()
            .map(|cell| (cell.assignment.seal.to_string(), cell.assignment.data.unwrap_uint::<u64>())).collect();
        cells.sort();
        cells
    }

    #[test]
    fn product_genesis_seals_one_lot_per_outpoint_and_the_receipt_pins_every_one() {
        let temp = tempfile::tempdir().unwrap();
        let mut adapter = wallet(temp.path());
        let outpoints: Vec<String> = (0..4).map(|_| fund(&mut adapter, 1_000)).collect();
        let root = adapter.data_dir.clone();
        drop(adapter);

        let lots = vec![lot(&outpoints[0], MINT), lot(&outpoints[1], MINT), lot(&outpoints[2], MINT),
            lot(&outpoints[3], SUPPLY - 3 * MINT)];
        let request = mint_request(&outpoints[0], lots);
        let operation = OperationId::new("vout-mint-genesis".to_owned()).unwrap();
        let staged = PinnedRgbAdapter::stage_product_nia_issuance(&root, WalletNetwork::Testnet4, &operation, &request).unwrap();
        let contract = staged.contract_id().unwrap();

        let mut expected: Vec<(String, u64)> = vec![(outpoints[0].clone(), MINT), (outpoints[1].clone(), MINT),
            (outpoints[2].clone(), MINT), (outpoints[3].clone(), SUPPLY - 3 * MINT)];
        expected.sort();
        assert_eq!(sealed(&issuance_directory(&root, &operation), contract.as_str()), expected);
        assert_eq!(expected.iter().map(|(_, amount)| amount).sum::<u64>(), SUPPLY);

        let reread = PinnedRgbAdapter::stage_product_nia_issuance(&root, WalletNetwork::Testnet4, &operation, &request).unwrap();
        assert_eq!(reread.contract_id().unwrap(), contract);
        assert_eq!(reread.generation_commitment(), staged.generation_commitment());

        let moved = mint_request(&outpoints[0], vec![lot(&outpoints[0], MINT), lot(&outpoints[1], MINT),
            lot(&outpoints[2], MINT + 1), lot(&outpoints[3], SUPPLY - 3 * MINT - 1)]);
        assert!(matches!(PinnedRgbAdapter::stage_product_nia_issuance(&root, WalletNetwork::Testnet4, &operation, &moved),
            Err(RgbAdapterError::CanonicalSnapshotMismatch)));
    }

    #[test]
    fn a_wallet_that_has_issued_once_can_issue_again() {
        let temp = tempfile::tempdir().unwrap();
        let mut adapter = wallet(temp.path());
        let seals: Vec<String> = (0..2).map(|_| fund(&mut adapter, 1_000)).collect();
        let root = adapter.data_dir.clone();
        drop(adapter);

        let mut issued = Vec::new();
        for (index, seal) in seals.iter().enumerate() {
            let request = ProductNiaIssueRequest { ticker: format!("TEST{index}"), name: format!("Test {index}"), precision: 2,
                supply_base_units: "100000".to_owned(), beneficiary_outpoint: seal.clone(), issued_at: 1_757_000_000, lots: Vec::new() };
            let operation = OperationId::new(format!("issue-{index}")).unwrap();
            let staged = PinnedRgbAdapter::stage_product_nia_issuance(&root, WalletNetwork::Testnet4, &operation, &request)
                .unwrap_or_else(|error| panic!("issuance {index} stages: {error:?}"));
            let contract = staged.contract_id().unwrap();
            PinnedRgbAdapter::activate_product_nia_issuance(&root, WalletNetwork::Testnet4, &operation, &request,
                contract.as_str(), &staged.snapshot_commitment(), &staged.generation_commitment()).unwrap();
            issued.push(contract);
        }

        let (adapter, _) = PinnedRgbAdapter::load_public_sdk_watch_wallet(&root, WalletNetwork::Testnet4).unwrap();
        let mut listed: Vec<String> = adapter.list_nia_assets().unwrap().into_iter().map(|asset| asset.ticker).collect();
        listed.sort();
        assert_eq!(listed, vec!["TEST0", "TEST1"]);
    }

    #[test]
    fn product_genesis_without_lots_is_unchanged_and_still_seals_the_whole_supply() {
        let temp = tempfile::tempdir().unwrap();
        let mut adapter = wallet(temp.path());
        let outpoint = fund(&mut adapter, 1_000);
        let root = adapter.data_dir.clone();
        drop(adapter);

        let request = mint_request(&outpoint, Vec::new());
        let operation = OperationId::new("single-beneficiary".to_owned()).unwrap();
        let staged = PinnedRgbAdapter::stage_product_nia_issuance(&root, WalletNetwork::Testnet4, &operation, &request).unwrap();
        assert_eq!(sealed(&issuance_directory(&root, &operation), staged.contract_id().unwrap().as_str()),
            vec![(outpoint.clone(), SUPPLY)]);

        let decoded: ProductNiaIssueRequest = serde_json::from_str(
            r#"{"ticker":"VOUT","name":"VOUT","precision":8,"supply_base_units":"2100000000000000","beneficiary_outpoint":"x","issued_at":1}"#).unwrap();
        assert!(decoded.lots.is_empty(), "a receipt written before `lots` existed still deserializes");
    }

    #[test]
    fn a_distribution_that_does_not_add_up_or_reuses_a_seal_is_refused() {
        let a = format!("{}:0", "11".repeat(32));
        let b = format!("{}:1", "11".repeat(32));
        let ok = validate_product_nia_lots(SUPPLY, &a, &[lot(&a, MINT), lot(&b, SUPPLY - MINT)]).unwrap();
        assert_eq!(ok.len(), 2);
        assert_eq!(ok.iter().map(|(_, amount)| amount).sum::<u64>(), SUPPLY);
        assert_eq!(validate_product_nia_lots(SUPPLY, &a, &[]).unwrap(), vec![(Outpoint::from_str(&a).unwrap(), SUPPLY)]);

        for wrong in [SUPPLY - MINT - 1, SUPPLY - MINT + 1] {
            assert!(matches!(validate_product_nia_lots(SUPPLY, &a, &[lot(&a, MINT), lot(&b, wrong)]),
                Err(RgbAdapterError::InvalidAmount)));
        }
        assert!(matches!(validate_product_nia_lots(SUPPLY, &a, &[lot(&a, MINT), lot(&a, SUPPLY - MINT)]),
            Err(RgbAdapterError::InvalidRequest)));
        assert!(matches!(validate_product_nia_lots(SUPPLY, &a, &[lot(&b, MINT), lot(&a, SUPPLY - MINT)]),
            Err(RgbAdapterError::InvalidRequest)));
        assert!(matches!(validate_product_nia_lots(SUPPLY, &a, &[lot(&a, 0), lot(&b, SUPPLY)]),
            Err(RgbAdapterError::InvalidAmount)));
        let padded = ProductNiaLot { outpoint: b.clone(), base_units: format!("0{}", SUPPLY - MINT) };
        assert!(matches!(validate_product_nia_lots(SUPPLY, &a, &[lot(&a, MINT), padded]),
            Err(RgbAdapterError::InvalidAmount)));
        let many: Vec<ProductNiaLot> = std::iter::once(lot(&a, 1))
            .chain((0..PRODUCT_NIA_MAX_LOTS).map(|index| lot(&format!("{}:{index}", "22".repeat(32)), 1))).collect();
        assert!(matches!(validate_product_nia_lots(many.len() as u64, &a, &many), Err(RgbAdapterError::InvalidRequest)));
    }

    #[test]
    fn a_lot_on_an_outpoint_the_wallet_does_not_hold_is_refused() {
        let temp = tempfile::tempdir().unwrap();
        let mut adapter = wallet(temp.path());
        let owned = fund(&mut adapter, 1_000);
        let root = adapter.data_dir.clone();
        drop(adapter);

        let foreign = format!("{}:7", "33".repeat(32));
        let request = mint_request(&owned, vec![lot(&owned, MINT), lot(&foreign, SUPPLY - MINT)]);
        let operation = OperationId::new("foreign-lot".to_owned()).unwrap();
        assert!(matches!(PinnedRgbAdapter::stage_product_nia_issuance(&root, WalletNetwork::Testnet4, &operation, &request),
            Err(RgbAdapterError::InsufficientFunds)));
    }
}
