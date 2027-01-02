use std::collections::{BTreeMap, BTreeSet};
use std::convert::Infallible;
use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::time::{SystemTime, UNIX_EPOCH};

use bpstd::psbt::{Beneficiary, Payment, PsbtConstructor};
use bpstd::seals::TxoSeal;
use bpstd::{
    Address, Descriptor, HardenedIndex, Idx, IdxBase, Network, Outpoint, PsbtVer, Sats as BpSats,
    SpkClass, XpubDerivable,
};
use chrono::{DateTime, Utc};
use rgb::ContractId as RgbContractId;
use rgb::popls::bp::WalletProvider;
use rgb::{Assignment, CodexId, CreateParams, RgbSealDef};
use rgb_persist_fs::StockpileDir;
use rgbp::descriptors::RgbDescr;
use rgbp::{FileHolder, Holder, MemUtxos, Owner, OwnerProvider, RgbRuntime};
use sha2::{Digest, Sha256};
use strict_encoding::{StreamWriter, StrictDecode, StrictReader, StrictWriter};
use strict_types::StrictVal;
use strict_types::value::{EnumTag, StrictNum};
use vout_domain::{
    AssetPrecision, ContractId, OperationId, RgbAmount, Sats, WalletNetwork,
};

use vout_domain::RGB_RECIPIENT_CONSIGNMENT_MAX_BYTES;
use crate::integration::RgbRecipientConsignmentPayload;
use crate::proof_transport::rgb_invoice_transport_endpoint;
use crate::esplora_resolver::VoutEsploraResolver;
use crate::{MainnetRgbAssetAction, MainnetRgbAssetPolicyError, enforce_mainnet_rgb_asset_policy};

#[path = "issuance.rs"]
pub(crate) mod issuance;
#[path = "lightning.rs"]
pub(crate) mod lightning;

#[path = "lightning_funding.rs"]
pub(crate) mod lightning_funding;
pub use lightning::*;
#[path = "canonical_history.rs"]
mod canonical_history;
pub use canonical_history::{compact_generation_history, RgbGenerationCompaction};

#[path = "rwp_address.rs"]
pub(crate) mod rwp_address;

const SUPPORTED_MIN_CONFIRMATIONS: u8 = 1;
const VOUT_CONFIRMATIONS_QUERY: &str = "vout-min-confirmations";
const VOUT_NETWORK_QUERY: &str = "vout-network";

pub const WALLET_SUBDIR: &str = "wallet";
pub const CONTRACTS_SUBDIR: &str = "contracts";
pub const SEND_STAGING_SUBDIR: &str = "send-staging-v1";
pub const CLONED_EVIDENCE_FILE: &str = "state-cloned.evidence";
pub const ACTIVE_GENERATION_FILE: &str = "active-generation.v1";
const RECOVERED_ACTIVE_GENERATION_PREFIX: &str = "active-generation-recovered-v1-";
const RECOVERED_ACTIVE_GENERATION_SUFFIX: &str = ".evidence";
const ACTIVE_GENERATION_PENDING_PREFIX: &str = ".active-generation-v1-";
const ACTIVE_GENERATION_PENDING_SUFFIX: &str = ".pending";
const ACTIVE_GENERATION_MARKER_MAX_BYTES: u64 = 512;
pub const RGB_SYNC_MARKER_PREFIX: &str = ".rgb-sync-active-v1-";
pub const RGB_SYNC_MARKER_SUFFIX: &str = ".tmp";
const RGB_NETWORK_BINDING_FILE: &str = "network-binding.v1";

pub type Runtime = RgbRuntime<Owner<VoutEsploraResolver, WalletFiles>, StockpileDir<TxoSeal>>;

pub struct WalletFiles {
    inner: Holder,
    path: PathBuf,
}

impl WalletFiles {
    const DESCRIPTOR: &'static str = "descriptor.toml";
    const UTXOS: &'static str = "utxo.toml";

    fn load(path: PathBuf) -> Result<Self, RgbAdapterError> {
        let read = |name: &str| fs::read_to_string(path.join(name)).map_err(|_| RgbAdapterError::StateFailure);
        let descriptor: RgbDescr = toml::from_str(&read(Self::DESCRIPTOR)?).map_err(|_| RgbAdapterError::StateFailure)?;
        let utxos: MemUtxos = toml::from_str(&read(Self::UTXOS)?).map_err(|_| RgbAdapterError::StateFailure)?;
        Ok(Self { inner: Holder::with_components(descriptor, utxos), path })
    }

    pub fn save(&self) -> std::io::Result<()> {
        let invalid = |error| std::io::Error::new(std::io::ErrorKind::InvalidData, error);
        for (name, text) in [
            (Self::DESCRIPTOR, toml::to_string(self.inner.descriptor()).map_err(invalid)?),
            (Self::UTXOS, toml::to_string(self.inner.utxos()).map_err(invalid)?),
        ] {
            let path = self.path.join(name);
            if fs::read(&path).ok().as_deref() != Some(text.as_bytes()) {
                fs::write(path, text)?;
            }
        }
        Ok(())
    }
}

impl Drop for WalletFiles {
    fn drop(&mut self) {
        if self.save().is_err() {
            eprintln!("VOUT_RGB_WALLET_FILES failure=save");
        }
    }
}

impl OwnerProvider for WalletFiles {
    type Key = XpubDerivable;
    type UtxoSet = MemUtxos;
    fn descriptor(&self) -> &RgbDescr<Self::Key> { self.inner.descriptor() }
    fn utxos(&self) -> &Self::UtxoSet { self.inner.utxos() }
    fn descriptor_mut(&mut self) -> &mut RgbDescr<Self::Key> { self.inner.descriptor_mut() }
    fn utxos_mut(&mut self) -> &mut Self::UtxoSet { self.inner.utxos_mut() }
}

pub fn bp_network(network: WalletNetwork) -> Result<Network, RgbAdapterError> {
    Ok(match network {
        WalletNetwork::Regtest => Network::Regtest,
        WalletNetwork::Testnet4 => Network::Testnet4,
        WalletNetwork::Mainnet => Network::Mainnet,
        WalletNetwork::FractalMainnet => return Err(RgbAdapterError::NetworkMismatch),
    })
}

fn vout_invoice_transport_endpoint(
    network: WalletNetwork,
) -> Result<String, RgbAdapterError> {
    rgb_invoice_transport_endpoint(network).map_err(|_| RgbAdapterError::UnsupportedTransport)
}

fn rgb_bip86_path(network: WalletNetwork) -> Result<[HardenedIndex; 3], RgbAdapterError> {
    rgb_bip86_path_for_account(network, 0)
}

fn rgb_bip86_path_for_account(
    network: WalletNetwork,
    account_index: u32,
) -> Result<[HardenedIndex; 3], RgbAdapterError> {
    if account_index >= (1 << 31) {
        return Err(RgbAdapterError::InvalidRequest);
    }
    let rgb_coin_type: u32 = match network {
        WalletNetwork::FractalMainnet => return Err(RgbAdapterError::NetworkMismatch),
        WalletNetwork::Mainnet => 827_166,
        WalletNetwork::Regtest | WalletNetwork::Testnet4 => 827_167,
    };
    Ok([
        HardenedIndex::hardened(86),
        HardenedIndex::try_from_child_number(rgb_coin_type)
            .map_err(|_| RgbAdapterError::UnsafeSdkBuild)?,
        HardenedIndex::try_from_child_number(account_index)
            .map_err(|_| RgbAdapterError::InvalidRequest)?,
    ])
}

fn xpub_from_mnemonic_with_passphrase(
    mnemonic: &str,
    passphrase: &str,
    network: WalletNetwork,
    account_index: u32,
) -> Result<(XpubDerivable, bpstd::XpubFp), RgbAdapterError> {
    let parsed =
        bip39::Mnemonic::from_str(mnemonic).map_err(|_| RgbAdapterError::InvalidRequest)?;
    let seed = zeroize::Zeroizing::new(parsed.to_seed(passphrase));
    let testnet = bp_network(network)?.is_testnet();
    let master = bpstd::XprivAccount::with_seed(testnet, seed.as_ref());
    let master_fp = master.master_fp();
    let account = master.derive(rgb_bip86_path_for_account(network, account_index)?);
    let xpub_account = account.to_xpub_account();
    Ok((XpubDerivable::from(xpub_account), master_fp))
}

fn build_runtime(data_dir: &Path, network: WalletNetwork) -> Result<Runtime, RgbAdapterError> {
    let active = resolve_active_sdk_state(data_dir, network, false)?;
    build_runtime_from_generation(&active.data_dir, network)
}

pub fn build_runtime_from_generation(
    generation_dir: &Path,
    network: WalletNetwork,
) -> Result<Runtime, RgbAdapterError> {
    build_runtime_from_generation_with_test_endpoint(generation_dir, network, None)
}

fn build_runtime_from_generation_with_test_endpoint(
    generation_dir: &Path,
    network: WalletNetwork,
    test_endpoint: Option<&str>,
) -> Result<Runtime, RgbAdapterError> {
    let resolver = rgb_sync_resolver(network, test_endpoint, RgbSyncKind::Maintenance)?;
    build_runtime_from_generation_with_resolver(generation_dir, network, resolver)
}

#[derive(Clone, Copy)]
enum RgbSyncKind { Routine, UserAction, Maintenance }

const SYNC_MIN_CONFIRMATIONS: u32 = 1;

impl RgbSyncKind {
    fn resolver(self, network: WalletNetwork) -> Result<VoutEsploraResolver, rgbp::resolvers::ResolverError> {
        match self {
            Self::Routine => VoutEsploraResolver::new_for_routine_sync(network),
            Self::UserAction => VoutEsploraResolver::new_for_user_action(network),
            Self::Maintenance => VoutEsploraResolver::new(network),
        }
    }
}

fn rgb_sync_resolver(
    network: WalletNetwork,
    test_endpoint: Option<&str>,
    sync_kind: RgbSyncKind,
) -> Result<VoutEsploraResolver, RgbAdapterError> {
    #[cfg(any(test, feature = "deterministic-test-resolver"))]
    let resolver = match test_endpoint {
        Some(endpoint) => VoutEsploraResolver::with_deterministic_test_endpoint(endpoint),
        None => sync_kind.resolver(network),
    }
    .map_err(|error| crate::esplora_resolver::adapter_resolver_error(&error))?;
    #[cfg(not(any(test, feature = "deterministic-test-resolver")))]
    let resolver = {
        debug_assert!(test_endpoint.is_none());
        sync_kind.resolver(network)
        .map_err(|error| crate::esplora_resolver::adapter_resolver_error(&error))?
    };
    Ok(resolver)
}

fn build_runtime_from_generation_with_resolver(
    generation_dir: &Path,
    network: WalletNetwork,
    resolver: VoutEsploraResolver,
) -> Result<Runtime, RgbAdapterError> {
    let wallet_path = generation_dir.join(WALLET_SUBDIR);
    let holder = WalletFiles::load(wallet_path)?;
    if holder.descriptor().class() != SpkClass::P2tr {
        return Err(RgbAdapterError::UnsafeSdkBuild);
    }
    let owner = Owner::with_components(bp_network(network)?, holder, resolver);
    let stockpile = generation_stockpile(generation_dir, network).ok_or(RgbAdapterError::StateFailure)?;
    let contracts = rgb::Contracts::load(stockpile);
    Ok(Runtime::from(rgb::popls::bp::RgbWallet {
        wallet: owner,
        contracts,
    }))
}

fn create_runtime(
    data_dir: &Path,
    mnemonic: &str,
    network: WalletNetwork,
) -> Result<(Runtime, String), RgbAdapterError> {
    create_runtime_with_passphrase(data_dir, mnemonic, "", network)
}

fn create_runtime_with_passphrase(
    data_dir: &Path,
    mnemonic: &str,
    passphrase: &str,
    network: WalletNetwork,
) -> Result<(Runtime, String), RgbAdapterError> {
    create_runtime_for_account(data_dir, mnemonic, passphrase, network, 0)
}

fn create_runtime_for_account(
    data_dir: &Path,
    mnemonic: &str,
    passphrase: &str,
    network: WalletNetwork,
    account_index: u32,
) -> Result<(Runtime, String), RgbAdapterError> {
    let wallet_path = data_dir.join(WALLET_SUBDIR);
    let contracts_path = data_dir.join(CONTRACTS_SUBDIR);

    let (xpub, master_fp) = xpub_from_mnemonic_with_passphrase(mnemonic, passphrase, network, account_index)?;
    let noise = xpub.xpub().chain_code().to_byte_array();
    let descr = RgbDescr::key_only_unfunded(xpub, noise);

    std::fs::create_dir_all(&wallet_path).map_err(|_| RgbAdapterError::StateFailure)?;
    std::fs::create_dir_all(&contracts_path).map_err(|_| RgbAdapterError::StateFailure)?;

    drop(FileHolder::create(wallet_path.clone(), descr).map_err(|_| RgbAdapterError::StateFailure)?);
    let holder = WalletFiles::load(wallet_path)?;
    let resolver =
        VoutEsploraResolver::new(network).map_err(|_| RgbAdapterError::TransportUnavailable)?;
    let owner = Owner::with_components(bp_network(network)?, holder, resolver);
    let stockpile = generation_stockpile(data_dir, network).ok_or(RgbAdapterError::StateFailure)?;
    let contracts = rgb::Contracts::load(stockpile);
    let runtime = Runtime::from(rgb::popls::bp::RgbWallet {
        wallet: owner,
        contracts,
    });
    Ok((runtime, master_fp.to_string()))
}

pub fn persist_public_network_binding(
    data_dir: &Path,
    network: WalletNetwork,
) -> Result<(), RgbAdapterError> {
    if network == WalletNetwork::Regtest {
        return Err(RgbAdapterError::InvalidRequest);
    }
    let binding = data_dir.join(RGB_NETWORK_BINDING_FILE);
    if path_entry_exists(&binding)? {
        return Err(RgbAdapterError::StateFailure);
    }
    write_evidence_file(
        &binding,
        &[
            ("version", "1".to_owned()),
            ("phase", "network_bound".to_owned()),
            ("network", network.as_str().to_owned()),
        ],
    )?;
    sync_directory(data_dir).map_err(|_| RgbAdapterError::StateFailure)
}

fn validate_public_network_binding(
    data_dir: &Path,
    expected_network: WalletNetwork,
) -> Result<(), RgbAdapterError> {
    if expected_network == WalletNetwork::Regtest {
        return Err(RgbAdapterError::InvalidRequest);
    }
    let binding = data_dir.join(RGB_NETWORK_BINDING_FILE);
    let metadata = match fs::symlink_metadata(&binding) {
        Ok(metadata) => metadata,
        Err(error)
            if error.kind() == std::io::ErrorKind::NotFound
                && expected_network == WalletNetwork::Testnet4 =>
        {
            return Ok(());
        }
        Err(_) => return Err(RgbAdapterError::StateFailure),
    };
    if metadata.file_type().is_symlink()
        || !metadata.is_file()
        || metadata.len() == 0
        || metadata.len() > 256
        || !owner_only_file(&metadata)
    {
        return Err(RgbAdapterError::StateFailure);
    }
    let expected = evidence_text(&[
        ("version", "1".to_owned()),
        ("phase", "network_bound".to_owned()),
        ("network", expected_network.as_str().to_owned()),
    ]);
    let actual = fs::read(&binding).map_err(|_| RgbAdapterError::StateFailure)?;
    if actual != expected.as_bytes() {
        return Err(RgbAdapterError::NetworkMismatch);
    }
    Ok(())
}

pub struct IsolatedSdkState {
    pub data_dir: PathBuf,
    pub network: WalletNetwork,
    pub operation_commitment: [u8; 32],
    pub canonical_snapshot_commitment: [u8; 32],
    pub superseded: Option<PathBuf>,
}

pub fn create_isolated_sdk_state(
    canonical_data_dir: &Path,
    network: WalletNetwork,
    operation_id: &OperationId,
) -> Result<IsolatedSdkState, RgbAdapterError> {
    let active_before = resolve_active_sdk_state(canonical_data_dir, network, false)?;
    create_isolated_sdk_state_from_active(canonical_data_dir, network, operation_id, active_before)
}

fn create_isolated_sdk_state_from_active(
    canonical_data_dir: &Path,
    network: WalletNetwork,
    operation_id: &OperationId,
    active_before: ActiveSdkState,
) -> Result<IsolatedSdkState, RgbAdapterError> {
    let operation_commitment = sha256_commitment(operation_id.as_str().as_bytes());
    let operation_name = hex_commitment(&operation_commitment);
    let staging_root = canonical_data_dir.join(SEND_STAGING_SUBDIR);
    fs::create_dir_all(&staging_root).map_err(|_| RgbAdapterError::StateFailure)?;
    let staging_metadata =
        fs::symlink_metadata(&staging_root).map_err(|_| RgbAdapterError::StateFailure)?;
    if staging_metadata.file_type().is_symlink() || !staging_metadata.is_dir() {
        return Err(RgbAdapterError::UnsafeStagingEntry);
    }
    restrict_directory(&staging_root).map_err(|_| RgbAdapterError::StateFailure)?;
    sync_directory(canonical_data_dir).map_err(|_| RgbAdapterError::StateFailure)?;

    let copying = staging_root.join(format!(".{operation_name}.copying"));
    let prepared = staging_root.join(operation_name);
    if path_entry_exists(&copying)? || path_entry_exists(&prepared)? {
        return Err(RgbAdapterError::StagingRequiresRepair);
    }

    let before = active_before.state_commitment;
    fs::create_dir(&copying).map_err(|_| RgbAdapterError::StateFailure)?;
    restrict_directory(&copying).map_err(|_| RgbAdapterError::StateFailure)?;

    let copy_result = (|| {
        copy_tree_exact(
            &active_before.data_dir.join(WALLET_SUBDIR),
            &copying.join(WALLET_SUBDIR),
        )?;
        copy_tree_exact(
            &active_before.data_dir.join(CONTRACTS_SUBDIR),
            &copying.join(CONTRACTS_SUBDIR),
        )?;
        let active_after = resolve_active_sdk_state(canonical_data_dir, network, false)?;
        let after = active_after.state_commitment;
        let copied = sdk_state_commitment(&copying)?;
        if active_before.data_dir != active_after.data_dir
            || active_before.marker_commitment != active_after.marker_commitment
            || before != after
            || before != copied
        {
            return Err(RgbAdapterError::StateFailure);
        }
        write_evidence_file(
            &copying.join(CLONED_EVIDENCE_FILE),
            &clone_receipt_fields(network, &operation_commitment, &before),
        )?;
        sync_directory(&copying).map_err(|_| RgbAdapterError::StateFailure)?;
        Ok(())
    })();

    if let Err(error) = copy_result {
        if fs::remove_dir_all(&copying).is_err() {
            return Err(RgbAdapterError::StagingRequiresRepair);
        }
        return Err(error);
    }

    if fs::rename(&copying, &prepared).is_err() || sync_directory(&staging_root).is_err() {
        return Err(RgbAdapterError::StagingRequiresRepair);
    }

    let superseded = (active_before.data_dir.parent() == Some(staging_root.as_path()))
        .then(|| active_before.data_dir.clone());
    Ok(IsolatedSdkState {
        data_dir: prepared,
        network,
        operation_commitment,
        canonical_snapshot_commitment: before,
        superseded,
    })
}

fn clone_receipt_fields(
    network: WalletNetwork,
    operation_commitment: &[u8; 32],
    parent: &[u8; 32],
) -> [(&'static str, String); 5] {
    [
        ("version", "1".to_owned()),
        ("phase", "state_cloned".to_owned()),
        ("network", network.as_str().to_owned()),
        ("operation_commitment", hex_commitment(operation_commitment)),
        ("snapshot_commitment", hex_commitment(parent)),
    ]
}

fn remove_superseded_generation(
    canonical_data_dir: &Path,
    network: WalletNetwork,
    staging: &IsolatedSdkState,
) {
    let Some(superseded) = staging.superseded.as_deref() else {
        return;
    };
    let staging_root = canonical_data_dir.join(SEND_STAGING_SUBDIR);
    if superseded.parent() != Some(staging_root.as_path())
        || superseded == staging.data_dir
        || superseded == canonical_data_dir
    {
        return;
    }
    let Ok(active) = resolve_active_sdk_state(canonical_data_dir, network, false) else {
        return;
    };
    if active.data_dir != staging.data_dir || active.data_dir == superseded {
        return;
    }
    if !generation_holds_no_operation(superseded) {
        eprintln!("VOUT_RGB_SYNC stage=superseded_generation_retained reason=operation_artifacts");
        return;
    }
    if !generation_holds_no_operation(&staging.data_dir) {
        eprintln!("VOUT_RGB_SYNC stage=superseded_generation_retained reason=successor_holds_operation");
        return;
    }
    if inherit_clone_parent(staging, superseded, network).is_err() {
        eprintln!("VOUT_RGB_SYNC stage=superseded_generation_retained reason=lineage_unrewritten");
        return;
    }
    if fs::remove_dir_all(superseded).is_err() {
        eprintln!("VOUT_RGB_SYNC stage=superseded_generation_retained reason=removal_failed");
        return;
    }
    let _ = sync_directory(&staging_root);
    eprintln!("VOUT_RGB_SYNC stage=superseded_generation_removed");
}

fn inherit_clone_parent(
    successor: &IsolatedSdkState,
    superseded: &Path,
    network: WalletNetwork,
) -> Result<(), RgbAdapterError> {
    if canonical_history::clone_parent(&successor.data_dir, network)?
        != successor.canonical_snapshot_commitment
    {
        return Err(RgbAdapterError::StagingRequiresRepair);
    }
    let ancestor = canonical_history::clone_parent(superseded, network)?;
    let pending = successor.data_dir.join(format!(".{CLONED_EVIDENCE_FILE}.pending"));
    write_evidence_file(
        &pending,
        &clone_receipt_fields(network, &successor.operation_commitment, &ancestor),
    )?;
    fs::rename(&pending, successor.data_dir.join(CLONED_EVIDENCE_FILE))
        .and_then(|()| sync_directory(&successor.data_dir))
        .map_err(|_| RgbAdapterError::StagingRequiresRepair)
}

fn generation_holds_no_operation(data_dir: &Path) -> bool {
    let Ok(metadata) = fs::symlink_metadata(data_dir) else {
        return false;
    };
    if metadata.file_type().is_symlink() || !metadata.is_dir() {
        return false;
    }
    let Ok(entries) = fs::read_dir(data_dir) else {
        return false;
    };
    for entry in entries {
        let Ok(entry) = entry else { return false };
        let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
            return false;
        };
        if !matches!(
            name.as_str(),
            WALLET_SUBDIR | CONTRACTS_SUBDIR | CLONED_EVIDENCE_FILE
        ) {
            return false;
        }
    }
    true
}

fn rgb_sync_operation_id(
    canonical_data_dir: &Path,
    network: WalletNetwork,
) -> Result<OperationId, RgbAdapterError> {
    let active = resolve_active_sdk_state(canonical_data_dir, network, false)?;
    rgb_sync_operation_id_for_commitment(&active.state_commitment)
}

fn rgb_sync_operation_id_for_commitment(
    state_commitment: &[u8; 32],
) -> Result<OperationId, RgbAdapterError> {
    let timestamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| RgbAdapterError::StateFailure)?
        .as_nanos();
    OperationId::new(format!(
        "rgb-sync:v1:{}:{timestamp}",
        hex_commitment(state_commitment)
    ))
    .map_err(|_| RgbAdapterError::StateFailure)
}

pub fn activate_synchronized_generation(
    canonical_data_dir: &Path,
    network: WalletNetwork,
    staging: &IsolatedSdkState,
) -> Result<(), RgbAdapterError> {
    let _ = activate_synchronized_generation_inner(canonical_data_dir, network, staging, false)?;
    Ok(())
}

fn activate_synchronized_generation_inner(
    canonical_data_dir: &Path,
    network: WalletNetwork,
    staging: &IsolatedSdkState,
    skip_if_unchanged: bool,
) -> Result<bool, RgbAdapterError> {
    let active = resolve_active_sdk_state(canonical_data_dir, network, false)?;
    if staging.network != network
        || active.state_commitment != staging.canonical_snapshot_commitment
    {
        return Err(RgbAdapterError::CanonicalSnapshotMismatch);
    }
    let synchronized_state = sdk_state_commitment(&staging.data_dir)?;
    if skip_if_unchanged && synchronized_state == staging.canonical_snapshot_commitment {
        return Ok(false);
    }
    sync_tree(&staging.data_dir)?;
    let marker =
        active_generation_marker_text(network, &staging.operation_commitment, &synchronized_state);
    let marker_commitment = sha256_commitment(marker.as_bytes());
    let temporary_marker = canonical_data_dir.join(format!(
        "{RGB_SYNC_MARKER_PREFIX}{}{RGB_SYNC_MARKER_SUFFIX}",
        hex_commitment(&staging.operation_commitment)
    ));
    let mut file = create_new_owner_only_file(&temporary_marker)
        .map_err(|_| RgbAdapterError::CanonicalPromotionRequiresRecovery)?;
    restrict_file(&temporary_marker)
        .map_err(|_| RgbAdapterError::CanonicalPromotionRequiresRecovery)?;
    file.write_all(marker.as_bytes())
        .and_then(|()| file.sync_all())
        .map_err(|_| RgbAdapterError::CanonicalPromotionRequiresRecovery)?;
    sync_directory(canonical_data_dir)
        .map_err(|_| RgbAdapterError::CanonicalPromotionRequiresRecovery)?;
    fs::rename(
        &temporary_marker,
        canonical_data_dir.join(ACTIVE_GENERATION_FILE),
    )
    .and_then(|()| sync_directory(canonical_data_dir))
    .map_err(|_| RgbAdapterError::CanonicalPromotionRequiresRecovery)?;

    let selected = resolve_active_sdk_state(canonical_data_dir, network, false)?;
    if selected.data_dir != staging.data_dir
        || selected.state_commitment != synchronized_state
        || selected.marker_commitment != Some(marker_commitment)
    {
        return Err(RgbAdapterError::CanonicalPromotionRequiresRecovery);
    }
    Ok(true)
}

pub fn path_entry_exists(path: &Path) -> Result<bool, RgbAdapterError> {
    match fs::symlink_metadata(path) {
        Ok(_) => Ok(true),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(_) => Err(RgbAdapterError::StateFailure),
    }
}

fn remove_uncommitted_sdk_state(staging: &IsolatedSdkState) -> Result<(), RgbAdapterError> {
    remove_uncommitted_sdk_directory(&staging.data_dir)
}

fn remove_uncommitted_sdk_directory(data_dir: &Path) -> Result<(), RgbAdapterError> {
    fs::remove_dir_all(data_dir).map_err(|_| RgbAdapterError::StagingRequiresRepair)?;
    let parent = data_dir
        .parent()
        .ok_or(RgbAdapterError::StagingRequiresRepair)?;
    sync_directory(parent).map_err(|_| RgbAdapterError::StagingRequiresRepair)
}

pub fn sync_tree(path: &Path) -> Result<(), RgbAdapterError> {
    let metadata =
        fs::symlink_metadata(path).map_err(|_| RgbAdapterError::StagingRequiresRepair)?;
    if metadata.file_type().is_symlink() {
        return Err(RgbAdapterError::UnsafeStagingEntry);
    }
    if metadata.is_dir() {
        let entries = fs::read_dir(path)
            .map_err(|_| RgbAdapterError::StagingRequiresRepair)?
            .collect::<Result<Vec<_>, _>>()
            .map_err(|_| RgbAdapterError::StagingRequiresRepair)?;
        for entry in entries {
            sync_tree(&entry.path())?;
        }
        sync_directory(path).map_err(|_| RgbAdapterError::StagingRequiresRepair)
    } else if metadata.is_file() {
        File::open(path)
            .and_then(|file| file.sync_all())
            .map_err(|_| RgbAdapterError::StagingRequiresRepair)
    } else {
        Err(RgbAdapterError::UnsafeStagingEntry)
    }
}

pub fn sdk_state_commitment(data_dir: &Path) -> Result<[u8; 32], RgbAdapterError> {
    let mut hasher = Sha256::new();
    let mut buffer = [0_u8; 64 * 1024];
    for subdir in [WALLET_SUBDIR, CONTRACTS_SUBDIR] {
        let root = data_dir.join(subdir);
        if !root.is_dir() {
            return Err(RgbAdapterError::StateFailure);
        }
        hash_tree(&root, Path::new(subdir), &mut hasher, &mut buffer)?;
    }
    Ok(hasher.finalize().into())
}

pub struct ActiveSdkState {
    pub data_dir: PathBuf,
    pub state_commitment: [u8; 32],
    marker_commitment: Option<[u8; 32]>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RgbActiveGenerationRepairOutcome {
    NotRequired,
    RecoveredCanonicalRoot,
    RecoveryProofRequired,
}

pub fn repair_sync_only_active_generation(
    canonical_data_dir: &Path,
    network: WalletNetwork,
) -> Result<RgbActiveGenerationRepairOutcome, RgbAdapterError> {
    if network == WalletNetwork::Regtest {
        return Err(RgbAdapterError::InvalidRequest);
    }
    validate_public_network_binding(canonical_data_dir, network)?;

    let root_metadata =
        fs::symlink_metadata(canonical_data_dir).map_err(|_| RgbAdapterError::StateFailure)?;
    if root_metadata.file_type().is_symlink() || !root_metadata.is_dir() {
        return Err(RgbAdapterError::UnsafeStagingEntry);
    }
    if !pending_active_generation_paths(canonical_data_dir)?.is_empty() {
        return Ok(RgbActiveGenerationRepairOutcome::RecoveryProofRequired);
    }

    let marker_path = canonical_data_dir.join(ACTIVE_GENERATION_FILE);
    let marker_metadata = match fs::symlink_metadata(&marker_path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Ok(RgbActiveGenerationRepairOutcome::NotRequired);
        }
        Err(_) => return Err(RgbAdapterError::CanonicalPromotionRequiresRecovery),
    };
    if marker_metadata.file_type().is_symlink()
        || !marker_metadata.is_file()
        || marker_metadata.len() == 0
        || marker_metadata.len() > ACTIVE_GENERATION_MARKER_MAX_BYTES
        || !owner_only_file(&marker_metadata)
    {
        return Ok(RgbActiveGenerationRepairOutcome::RecoveryProofRequired);
    }

    let marker_bytes =
        fs::read(&marker_path).map_err(|_| RgbAdapterError::CanonicalPromotionRequiresRecovery)?;
    let (operation_commitment, expected_state) =
        match parse_active_generation_marker(&marker_bytes, network) {
            Ok(marker) => marker,
            Err(RgbAdapterError::CanonicalPromotionRequiresRecovery) => {
                return Ok(RgbActiveGenerationRepairOutcome::RecoveryProofRequired);
            }
            Err(error) => return Err(error),
        };
    let generation_dir = canonical_data_dir
        .join(SEND_STAGING_SUBDIR)
        .join(hex_commitment(&operation_commitment));
    let generation_metadata = match fs::symlink_metadata(&generation_dir) {
        Ok(metadata) => metadata,
        Err(_) => return Ok(RgbActiveGenerationRepairOutcome::RecoveryProofRequired),
    };
    if generation_metadata.file_type().is_symlink() || !generation_metadata.is_dir() {
        return Ok(RgbActiveGenerationRepairOutcome::RecoveryProofRequired);
    }
    let selected_state = match sdk_state_commitment(&generation_dir) {
        Ok(commitment) => commitment,
        Err(_) => return Ok(RgbActiveGenerationRepairOutcome::RecoveryProofRequired),
    };
    if selected_state == expected_state {
        return Ok(RgbActiveGenerationRepairOutcome::NotRequired);
    }

    let canonical_state = sdk_state_commitment(canonical_data_dir)?;
    if canonical_state != expected_state {
        return Ok(RgbActiveGenerationRepairOutcome::RecoveryProofRequired);
    }

    let retained_marker_path = canonical_data_dir.join(format!(
        "{RECOVERED_ACTIVE_GENERATION_PREFIX}{}{RECOVERED_ACTIVE_GENERATION_SUFFIX}",
        hex_commitment(&sha256_commitment(&marker_bytes))
    ));
    if path_entry_exists(&retained_marker_path)? {
        return Ok(RgbActiveGenerationRepairOutcome::RecoveryProofRequired);
    }
    fs::rename(&marker_path, &retained_marker_path)
        .and_then(|()| sync_directory(canonical_data_dir))
        .map_err(|_| RgbAdapterError::CanonicalPromotionRequiresRecovery)?;

    let retained_metadata = fs::symlink_metadata(&retained_marker_path)
        .map_err(|_| RgbAdapterError::CanonicalPromotionRequiresRecovery)?;
    let retained_bytes = fs::read(&retained_marker_path)
        .map_err(|_| RgbAdapterError::CanonicalPromotionRequiresRecovery)?;
    let active = resolve_active_sdk_state(canonical_data_dir, network, false)?;
    if retained_metadata.file_type().is_symlink()
        || !retained_metadata.is_file()
        || !owner_only_file(&retained_metadata)
        || retained_bytes != marker_bytes
        || active.data_dir != canonical_data_dir
        || active.state_commitment != expected_state
        || active.marker_commitment.is_some()
    {
        return Err(RgbAdapterError::CanonicalPromotionRequiresRecovery);
    }
    Ok(RgbActiveGenerationRepairOutcome::RecoveredCanonicalRoot)
}

pub fn resolve_active_sdk_state(
    canonical_data_dir: &Path,
    network: WalletNetwork,
    allow_pending_marker: bool,
) -> Result<ActiveSdkState, RgbAdapterError> {
    let root_metadata =
        fs::symlink_metadata(canonical_data_dir).map_err(|_| RgbAdapterError::StateFailure)?;
    if root_metadata.file_type().is_symlink() || !root_metadata.is_dir() {
        return Err(RgbAdapterError::UnsafeStagingEntry);
    }
    if !allow_pending_marker && !pending_active_generation_paths(canonical_data_dir)?.is_empty() {
        return Err(RgbAdapterError::CanonicalPromotionRequiresRecovery);
    }

    let marker_path = canonical_data_dir.join(ACTIVE_GENERATION_FILE);
    let marker_metadata = match fs::symlink_metadata(&marker_path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Ok(ActiveSdkState {
                data_dir: canonical_data_dir.to_path_buf(),
                state_commitment: sdk_state_commitment(canonical_data_dir)?,
                marker_commitment: None,
            });
        }
        Err(_) => return Err(RgbAdapterError::CanonicalPromotionRequiresRecovery),
    };
    if marker_metadata.file_type().is_symlink()
        || !marker_metadata.is_file()
        || marker_metadata.len() == 0
        || marker_metadata.len() > ACTIVE_GENERATION_MARKER_MAX_BYTES
        || !owner_only_file(&marker_metadata)
    {
        return Err(RgbAdapterError::CanonicalPromotionRequiresRecovery);
    }
    let marker_bytes =
        fs::read(&marker_path).map_err(|_| RgbAdapterError::CanonicalPromotionRequiresRecovery)?;
    let (operation_commitment, expected_state) =
        parse_active_generation_marker(&marker_bytes, network)?;
    let generation_dir = canonical_data_dir
        .join(SEND_STAGING_SUBDIR)
        .join(hex_commitment(&operation_commitment));
    let generation_metadata = fs::symlink_metadata(&generation_dir)
        .map_err(|_| RgbAdapterError::CanonicalPromotionRequiresRecovery)?;
    if generation_metadata.file_type().is_symlink() || !generation_metadata.is_dir() {
        return Err(RgbAdapterError::CanonicalPromotionRequiresRecovery);
    }
    let actual_state = sdk_state_commitment(&generation_dir)?;
    if actual_state != expected_state {
        return Err(RgbAdapterError::CanonicalPromotionRequiresRecovery);
    }
    Ok(ActiveSdkState {
        data_dir: generation_dir,
        state_commitment: actual_state,
        marker_commitment: Some(sha256_commitment(&marker_bytes)),
    })
}

pub fn active_generation_marker_text(
    network: WalletNetwork,
    operation_commitment: &[u8; 32],
    state_commitment: &[u8; 32],
) -> String {
    evidence_text(&[
        ("version", "1".to_owned()),
        ("phase", "canonical_active".to_owned()),
        ("network", network.as_str().to_owned()),
        ("operation_commitment", hex_commitment(operation_commitment)),
        ("state_commitment", hex_commitment(state_commitment)),
    ])
}

fn parse_active_generation_marker(
    bytes: &[u8],
    expected_network: WalletNetwork,
) -> Result<([u8; 32], [u8; 32]), RgbAdapterError> {
    let text = std::str::from_utf8(bytes)
        .map_err(|_| RgbAdapterError::CanonicalPromotionRequiresRecovery)?;
    if !text.ends_with('\n') {
        return Err(RgbAdapterError::CanonicalPromotionRequiresRecovery);
    }
    let lines = text.lines().collect::<Vec<_>>();
    if lines.len() != 5
        || lines[0] != "version=1"
        || lines[1] != "phase=canonical_active"
        || lines[2] != format!("network={}", expected_network.as_str())
        || !lines[3].starts_with("operation_commitment=")
        || !lines[4].starts_with("state_commitment=")
    {
        return Err(RgbAdapterError::CanonicalPromotionRequiresRecovery);
    }
    let operation = parse_hex_commitment(
        lines[3]
            .strip_prefix("operation_commitment=")
            .ok_or(RgbAdapterError::CanonicalPromotionRequiresRecovery)?,
    )?;
    let state = parse_hex_commitment(
        lines[4]
            .strip_prefix("state_commitment=")
            .ok_or(RgbAdapterError::CanonicalPromotionRequiresRecovery)?,
    )?;
    Ok((operation, state))
}

fn pending_active_generation_paths(
    canonical_data_dir: &Path,
) -> Result<Vec<PathBuf>, RgbAdapterError> {
    let entries = fs::read_dir(canonical_data_dir)
        .map_err(|_| RgbAdapterError::CanonicalPromotionRequiresRecovery)?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| RgbAdapterError::CanonicalPromotionRequiresRecovery)?;
    Ok(entries
        .into_iter()
        .filter_map(|entry| {
            let name = entry.file_name();
            let name = name.to_str()?;
            (name.starts_with(ACTIVE_GENERATION_PENDING_PREFIX)
                && name.ends_with(ACTIVE_GENERATION_PENDING_SUFFIX))
            .then(|| entry.path())
        })
        .collect())
}

fn parse_hex_commitment(value: &str) -> Result<[u8; 32], RgbAdapterError> {
    if value.len() != 64
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        return Err(RgbAdapterError::CanonicalPromotionRequiresRecovery);
    }
    let mut decoded = [0_u8; 32];
    for (index, output) in decoded.iter_mut().enumerate() {
        let offset = index * 2;
        *output = u8::from_str_radix(&value[offset..offset + 2], 16)
            .map_err(|_| RgbAdapterError::CanonicalPromotionRequiresRecovery)?;
    }
    Ok(decoded)
}

pub fn generation_stockpile(generation_dir: &Path, network: WalletNetwork) -> Option<StockpileDir<TxoSeal>> {
    StockpileDir::load(generation_dir.join(CONTRACTS_SUBDIR), rgb::Consensus::Bitcoin, bp_network(network).ok()?.is_testnet()).ok()
}

pub fn generation_witness_statuses(
    generation_dir: &Path,
    network: WalletNetwork,
) -> Result<BTreeMap<bpstd::Txid, rgb::WitnessStatus>, RgbAdapterError> {
    let stockpile = generation_stockpile(generation_dir, network).ok_or(RgbAdapterError::StateFailure)?;
    let mut witnesses = BTreeMap::new();
    for contract_id in rgb::Stockpile::contract_ids(&stockpile) {
        let contract = rgb::Stockpile::contract(&stockpile, contract_id)
            .ok_or(RgbAdapterError::ContractMismatch)?;
        witnesses.extend(contract.witnesses().map(|witness| (witness.id, witness.status)));
    }
    Ok(witnesses)
}

pub fn contract_witness_transaction_ids(
    generation_dir: &Path,
    network: WalletNetwork,
    contract_id: &ContractId,
) -> Result<BTreeSet<String>, RgbAdapterError> {
    let contract_id = RgbContractId::from_str(contract_id.as_str())
        .map_err(|_| RgbAdapterError::ReceiveAnchorMismatch)?;
    let stockpile = generation_stockpile(generation_dir, network)
        .ok_or(RgbAdapterError::ReceiveAnchorMismatch)?;
    if !rgb::Stockpile::has_contract(&stockpile, contract_id) {
        return Ok(BTreeSet::new());
    }
    let contract = rgb::Stockpile::contract(&stockpile, contract_id)
        .ok_or(RgbAdapterError::ReceiveAnchorMismatch)?;
    Ok(contract
        .witness_ids()
        .map(|transaction_id| transaction_id.to_string())
        .collect())
}

fn hash_tree(current: &Path, relative: &Path, hasher: &mut Sha256, buffer: &mut [u8]) -> Result<(), RgbAdapterError> {
    let metadata = fs::symlink_metadata(current).map_err(|_| RgbAdapterError::StateFailure)?;
    if metadata.file_type().is_symlink() {
        return Err(RgbAdapterError::UnsafeStagingEntry);
    }
    let relative = relative
        .to_str()
        .ok_or(RgbAdapterError::UnsafeStagingEntry)?;
    if metadata.is_dir() {
        hash_field(hasher, b"directory");
        hash_field(hasher, relative.as_bytes());
        let mut entries = fs::read_dir(current)
            .map_err(|_| RgbAdapterError::StateFailure)?
            .collect::<Result<Vec<_>, _>>()
            .map_err(|_| RgbAdapterError::StateFailure)?;
        entries.sort_by_key(|entry| entry.file_name());
        for entry in entries {
            hash_tree(
                &entry.path(),
                &Path::new(relative).join(entry.file_name()),
                hasher,
                buffer,
            )?;
        }
    } else if metadata.is_file() {
        hash_field(hasher, b"file");
        hash_field(hasher, relative.as_bytes());
        hash_field(hasher, &metadata.len().to_be_bytes());
        let mut file = File::open(current).map_err(|_| RgbAdapterError::StateFailure)?;
        loop {
            let read = file
                .read(buffer)
                .map_err(|_| RgbAdapterError::StateFailure)?;
            if read == 0 {
                break;
            }
            hasher.update(&buffer[..read]);
        }
    } else {
        return Err(RgbAdapterError::UnsafeStagingEntry);
    }
    Ok(())
}

pub fn copy_tree_exact(source: &Path, destination: &Path) -> Result<(), RgbAdapterError> {
    let metadata = fs::symlink_metadata(source).map_err(|_| RgbAdapterError::StateFailure)?;
    if metadata.file_type().is_symlink() || !metadata.is_dir() {
        return Err(RgbAdapterError::UnsafeStagingEntry);
    }
    fs::create_dir(destination).map_err(|_| RgbAdapterError::StateFailure)?;
    restrict_directory(destination).map_err(|_| RgbAdapterError::StateFailure)?;
    let mut entries = fs::read_dir(source)
        .map_err(|_| RgbAdapterError::StateFailure)?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| RgbAdapterError::StateFailure)?;
    entries.sort_by_key(|entry| entry.file_name());
    for entry in entries {
        let entry_source = entry.path();
        let entry_destination = destination.join(entry.file_name());
        let entry_metadata =
            fs::symlink_metadata(&entry_source).map_err(|_| RgbAdapterError::StateFailure)?;
        if entry_metadata.file_type().is_symlink() {
            return Err(RgbAdapterError::UnsafeStagingEntry);
        }
        if entry_metadata.is_dir() {
            copy_tree_exact(&entry_source, &entry_destination)?;
        } else if entry_metadata.is_file() {
            copy_file_exact(&entry_source, &entry_destination)?;
        } else {
            return Err(RgbAdapterError::UnsafeStagingEntry);
        }
    }
    sync_directory(destination).map_err(|_| RgbAdapterError::StateFailure)
}

fn copy_file_exact(source: &Path, destination: &Path) -> Result<(), RgbAdapterError> {
    if path_entry_exists(destination)? {
        return Err(RgbAdapterError::StateFailure);
    }
    // `fs::copy` uses kernel copy-on-write (`fcopyfile`/`clonefile`) on Apple
    // APFS while preserving exact byte isolation; callers fsync the tree at commit.
    fs::copy(source, destination).map_err(|_| RgbAdapterError::StateFailure)?;
    restrict_file(destination).map_err(|_| RgbAdapterError::StateFailure)
}

fn write_evidence_file(path: &Path, fields: &[(&str, String)]) -> Result<(), RgbAdapterError> {
    let mut file =
        create_new_owner_only_file(path).map_err(|_| RgbAdapterError::StagingRequiresRepair)?;
    restrict_file(path).map_err(|_| RgbAdapterError::StagingRequiresRepair)?;
    file.write_all(evidence_text(fields).as_bytes())
        .map_err(|_| RgbAdapterError::StagingRequiresRepair)?;
    file.sync_all()
        .map_err(|_| RgbAdapterError::StagingRequiresRepair)
}

pub fn create_new_owner_only_file(path: &Path) -> std::io::Result<File> {
    let mut options = OpenOptions::new();
    options.create_new(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options.open(path)
}

fn create_owner_only_directory(path: &Path) -> std::io::Result<()> {
    let mut builder = fs::DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.create(path)
}

pub fn evidence_text(fields: &[(&str, String)]) -> String {
    let mut text = String::new();
    for (key, value) in fields {
        text.push_str(key);
        text.push('=');
        text.push_str(value);
        text.push('\n');
    }
    text
}

pub fn exact_evidence_file_matches(path: &Path, expected: &str) -> bool {
    let Ok(metadata) = fs::symlink_metadata(path) else {
        return false;
    };
    let Ok(expected_len) = u64::try_from(expected.len()) else {
        return false;
    };
    if metadata.file_type().is_symlink()
        || !metadata.is_file()
        || metadata.len() != expected_len
        || !owner_only_file(&metadata)
    {
        return false;
    }
    fs::read_to_string(path).is_ok_and(|stored| stored == expected)
}

#[cfg(unix)]
pub fn owner_only_file(metadata: &fs::Metadata) -> bool {
    use std::os::unix::fs::PermissionsExt;
    metadata.permissions().mode() & 0o777 == 0o600
}

#[cfg(not(unix))]
pub fn owner_only_file(_metadata: &fs::Metadata) -> bool {
    true
}

#[cfg(unix)]
fn owner_only_directory(metadata: &fs::Metadata) -> bool {
    use std::os::unix::fs::PermissionsExt;
    metadata.permissions().mode() & 0o777 == 0o700
}

#[cfg(not(unix))]
fn owner_only_directory(_metadata: &fs::Metadata) -> bool {
    true
}

fn hash_field(hasher: &mut Sha256, value: &[u8]) {
    hasher.update(u64::try_from(value.len()).unwrap_or(u64::MAX).to_be_bytes());
    hasher.update(value);
}

pub fn sha256_commitment(value: &[u8]) -> [u8; 32] {
    Sha256::digest(value).into()
}

pub fn hex_commitment(commitment: &[u8; 32]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut encoded = String::with_capacity(64);
    for byte in commitment {
        encoded.push(char::from(HEX[usize::from(byte >> 4)]));
        encoded.push(char::from(HEX[usize::from(byte & 0x0f)]));
    }
    encoded
}

pub fn sync_directory(path: &Path) -> std::io::Result<()> {
    File::open(path)?.sync_all()
}

#[cfg(unix)]
pub fn restrict_directory(path: &Path) -> std::io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(path, fs::Permissions::from_mode(0o700))
}

#[cfg(not(unix))]
pub fn restrict_directory(_path: &Path) -> std::io::Result<()> {
    Ok(())
}

#[cfg(unix)]
fn restrict_file(path: &Path) -> std::io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(path, fs::Permissions::from_mode(0o600))
}

#[cfg(not(unix))]
fn restrict_file(_path: &Path) -> std::io::Result<()> {
    Ok(())
}

pub struct PinnedRgbAdapter {
    runtime: Runtime,
    network: WalletNetwork,
    signing_account: Option<bpstd::XprivAccount>,
    data_dir: PathBuf,
    test_resolver_endpoint: Option<String>,
    lightning_staging: Option<PathBuf>,
    lightning_recovery_key: Option<LightningRecoveryKey>,
}

use rgb::popls::bp::UsedState;

pub fn exact_lot(runtime: &Runtime, contract: RgbContractId, outpoint: Outpoint, quantity: u64, precision: u8) -> Result<Vec<UsedState>, RgbAdapterError> {
    nia_contract(runtime, contract, precision)?;
    if quantity == 0 { return Err(RgbAdapterError::InvalidAmount); }
    let mut using = Vec::new();
    let mut total = 0_u64;
    for id in runtime.contracts.contract_ids() {
        for (name, cells) in runtime.contract_state_full(id).owned {
            for cell in cells {
                if !cell.status.is_valid() { continue; }
                if cell.assignment.seal.primary != outpoint { continue; }
                if id != contract || name != state_name("balance") || using.len() >= 128 {
                    return Err(RgbAdapterError::UnsupportedTransferMode);
                }
                let StrictVal::Number(StrictNum::Uint(value)) = cell.assignment.data.skip_wrapper() else {
                    return Err(RgbAdapterError::UnsupportedSchema);
                };
                let value = u64::try_from(*value).map_err(|_| RgbAdapterError::AmountOverflow)?;
                if value == 0 { return Err(RgbAdapterError::InvalidAmount); }
                total = total.checked_add(value).ok_or(RgbAdapterError::AmountOverflow)?;
                using.push(UsedState { addr: cell.addr, outpoint, satisfaction: None });
            }
        }
    }
    if using.is_empty() || total != quantity { return Err(RgbAdapterError::AmountMismatch); }
    Ok(using)
}

pub fn nia_contract(runtime: &Runtime, contract: RgbContractId, precision: u8) -> Result<(), RgbAdapterError> {
    if !runtime.contracts.has_contract(contract) { return Err(RgbAdapterError::ContractMismatch); }
    let articles = runtime.contracts.contract_articles(contract);
    let codex = CodexId::from_str(issuance::ISSUER_CODEX).map_err(|_| RgbAdapterError::UnsupportedSchema)?;
    let state = runtime.contract_state_full(contract).filter_map(|seal| Some(seal.primary));
    if articles.issue().codex_id() != codex
        || articles.issue().meta.testnet != runtime.wallet.network().is_testnet()
        || articles.issue().meta.consensus != rgb::Consensus::Bitcoin
        || try_extract_immutable_uint(&state, &articles, "precision")? != Some(precision)
        || precision > AssetPrecision::MAX
    { return Err(RgbAdapterError::UnsupportedSchema); }
    Ok(())
}

impl PinnedRgbAdapter {
    fn next_receive_target(&self) -> Result<(u32, bitcoin::ScriptBuf), RgbAdapterError> {
        use bpstd::{Derive, Keychain};
        use rgbp::UtxoSet;
        let index = OwnerProvider::utxos(&*self.runtime.wallet).next_index_noshift(Keychain::OUTER);
        let script = self.runtime.wallet.descriptor().derive(Keychain::OUTER, index).next()
            .ok_or(RgbAdapterError::StateFailure)?.to_script_pubkey();
        Ok((index.index(), bitcoin::ScriptBuf::from_bytes(script.as_slice().to_vec())))
    }

}

impl PinnedRgbAdapter {
    pub fn create_testnet4_sdk_wallet(
        data_directory: &Path,
        mnemonic: &str,
    ) -> Result<(Self, String), RgbAdapterError> {
        Self::create_public_sdk_wallet(data_directory, mnemonic, WalletNetwork::Testnet4)
    }

    pub fn create_public_sdk_wallet(
        data_directory: &Path,
        mnemonic: &str,
        network: WalletNetwork,
    ) -> Result<(Self, String), RgbAdapterError> {
        Self::create_public_sdk_wallet_with_passphrase(data_directory, mnemonic, "", network)
    }

    pub fn create_public_sdk_wallet_with_passphrase(
        data_directory: &Path,
        mnemonic: &str,
        passphrase: &str,
        network: WalletNetwork,
    ) -> Result<(Self, String), RgbAdapterError> {
        Self::create_public_sdk_wallet_for_account(data_directory, mnemonic, passphrase, network, 0)
    }

    pub fn create_public_sdk_wallet_for_account(
        data_directory: &Path,
        mnemonic: &str,
        passphrase: &str,
        network: WalletNetwork,
        account_index: u32,
    ) -> Result<(Self, String), RgbAdapterError> {
        if network == WalletNetwork::Regtest {
            return Err(RgbAdapterError::InvalidRequest);
        }
        if mnemonic.is_empty() {
            return Err(RgbAdapterError::InvalidRequest);
        }
        let (runtime, fingerprint) =
            create_runtime_for_account(data_directory, mnemonic, passphrase, network, account_index)?;
        persist_public_network_binding(data_directory, network)?;
        let adapter = Self {
            runtime,
            network,
            signing_account: None,
            data_dir: data_directory.to_path_buf(),
            test_resolver_endpoint: None,
            lightning_staging: None,
            lightning_recovery_key: None,
        };
        Ok((adapter, fingerprint))
    }

    pub fn create_regtest_sdk_wallet(
        data_directory: &Path,
        mnemonic: &str,
    ) -> Result<(Self, String), RgbAdapterError> {
        if mnemonic.is_empty() {
            return Err(RgbAdapterError::InvalidRequest);
        }
        let parsed =
            bip39::Mnemonic::from_str(mnemonic).map_err(|_| RgbAdapterError::InvalidRequest)?;
        let seed = parsed.to_seed("");
        let master = bpstd::XprivAccount::with_seed(true, &seed);
        let account = master.derive(rgb_bip86_path(WalletNetwork::Regtest)?);

        let (runtime, fingerprint) =
            create_runtime(data_directory, mnemonic, WalletNetwork::Regtest)?;
        let adapter = Self {
            runtime,
            network: WalletNetwork::Regtest,
            signing_account: Some(account),
            data_dir: data_directory.to_path_buf(),
            test_resolver_endpoint: None,
            lightning_staging: None,
            lightning_recovery_key: None,
        };
        Ok((adapter, fingerprint))
    }

    pub fn load_testnet4_sdk_watch_wallet(
        data_directory: &Path,
    ) -> Result<(Self, String), RgbAdapterError> {
        Self::load_public_sdk_watch_wallet(data_directory, WalletNetwork::Testnet4)
    }

    pub fn load_public_sdk_watch_wallet(
        data_directory: &Path,
        network: WalletNetwork,
    ) -> Result<(Self, String), RgbAdapterError> {
        if network == WalletNetwork::Regtest {
            return Err(RgbAdapterError::InvalidRequest);
        }
        validate_public_network_binding(data_directory, network)?;
        let wallet_path = data_directory.join(WALLET_SUBDIR);
        if !wallet_path.join("descriptor.toml").is_file() {
            return Err(RgbAdapterError::InvalidRequest);
        }
        let runtime = build_runtime(data_directory, network)?;
        let fingerprint = runtime
            .wallet
            .descriptor()
            .xpubs()
            .next()
            .map(|xa| xa.master_fp().to_string())
            .ok_or(RgbAdapterError::UnsafeSdkBuild)?;
        let adapter = Self {
            runtime,
            network,
            signing_account: None,
            data_dir: data_directory.to_path_buf(),
            test_resolver_endpoint: None,
            lightning_staging: None,
            lightning_recovery_key: None,
        };
        Ok((adapter, fingerprint))
    }

    pub fn matches_public_sdk_wallet(&self, data_directory: &Path, network: WalletNetwork) -> bool {
        network.is_bitcoin_public()
            && self.network == network
            && self.data_dir == data_directory
    }

    pub fn holds_same_sdk_account(&self, other: &Self) -> Result<bool, RgbAdapterError> {
        let single = |adapter: &Self| {
            let mut accounts = adapter.runtime.wallet.descriptor().xpubs();
            let account = accounts.next().ok_or(RgbAdapterError::UnsafeSdkBuild)?;
            if accounts.next().is_some() {
                return Err(RgbAdapterError::UnsafeSdkBuild);
            }
            let path = account.derivation().iter().map(IdxBase::child_number).collect::<Vec<_>>();
            Ok((account.master_fp().to_string(), account.xpub().to_string(), path))
        };
        Ok(self.network == other.network && single(self)? == single(other)?)
    }

    #[cfg(feature = "deterministic-test-resolver")]
    pub fn load_testnet4_sdk_watch_wallet_with_deterministic_resolver(
        data_directory: &Path,
        endpoint: &str,
    ) -> Result<(Self, String), RgbAdapterError> {
        let wallet_path = data_directory.join(WALLET_SUBDIR);
        if !wallet_path.join("descriptor.toml").is_file() {
            return Err(RgbAdapterError::InvalidRequest);
        }
        let runtime = build_runtime_from_generation_with_test_endpoint(
            data_directory,
            WalletNetwork::Testnet4,
            Some(endpoint),
        )?;
        let fingerprint = runtime
            .wallet
            .descriptor()
            .xpubs()
            .next()
            .map(|xa| xa.master_fp().to_string())
            .ok_or(RgbAdapterError::UnsafeSdkBuild)?;
        Ok((
            Self {
                runtime,
                network: WalletNetwork::Testnet4,
                signing_account: None,
                data_dir: data_directory.to_path_buf(),
                test_resolver_endpoint: Some(endpoint.to_owned()),
                lightning_staging: None,
                lightning_recovery_key: None,
            },
            fingerprint,
        ))
    }

    pub fn load_regtest_sdk_state(
        data_directory: &Path,
        _master_fingerprint: &str,
        mnemonic: String,
    ) -> Result<Self, RgbAdapterError> {
        if mnemonic.is_empty() {
            return Err(RgbAdapterError::InvalidRequest);
        }
        let parsed =
            bip39::Mnemonic::from_str(&mnemonic).map_err(|_| RgbAdapterError::InvalidRequest)?;
        let seed = parsed.to_seed("");
        let master = bpstd::XprivAccount::with_seed(true, &seed);
        let account = master.derive(rgb_bip86_path(WalletNetwork::Regtest)?);

        let runtime = build_runtime(data_directory, WalletNetwork::Regtest)?;
        Ok(Self {
            runtime,
            network: WalletNetwork::Regtest,
            signing_account: Some(account),
            data_dir: data_directory.to_path_buf(),
            test_resolver_endpoint: None,
            lightning_staging: None,
            lightning_recovery_key: None,
        })
    }

    pub fn load_regtest_sdk_state_with_endpoint(
        data_directory: &Path,
        mnemonic: String,
        endpoint: &str,
    ) -> Result<Self, RgbAdapterError> {
        if mnemonic.is_empty() {
            return Err(RgbAdapterError::InvalidRequest);
        }
        let parsed =
            bip39::Mnemonic::from_str(&mnemonic).map_err(|_| RgbAdapterError::InvalidRequest)?;
        let seed = parsed.to_seed("");
        let master = bpstd::XprivAccount::with_seed(true, &seed);
        let account = master.derive(rgb_bip86_path(WalletNetwork::Regtest)?);

        let active = resolve_active_sdk_state(data_directory, WalletNetwork::Regtest, false)?;
        let runtime = build_runtime_from_generation_with_test_endpoint(
            &active.data_dir,
            WalletNetwork::Regtest,
            Some(endpoint),
        )?;
        Ok(Self {
            runtime,
            network: WalletNetwork::Regtest,
            signing_account: Some(account),
            data_dir: data_directory.to_path_buf(),
            test_resolver_endpoint: Some(endpoint.to_owned()),
            lightning_staging: None,
            lightning_recovery_key: None,
        })
    }

    pub fn load_testnet4_sdk_state(
        data_directory: &Path,
        _master_fingerprint: &str,
        mnemonic: String,
    ) -> Result<Self, RgbAdapterError> {
        Self::load_public_sdk_state(data_directory, WalletNetwork::Testnet4, mnemonic)
    }

    pub fn load_public_sdk_state(
        data_directory: &Path,
        network: WalletNetwork,
        mnemonic: String,
    ) -> Result<Self, RgbAdapterError> {
        if network == WalletNetwork::Regtest {
            return Err(RgbAdapterError::InvalidRequest);
        }
        validate_public_network_binding(data_directory, network)?;
        if mnemonic.is_empty() {
            return Err(RgbAdapterError::InvalidRequest);
        }
        let runtime = build_runtime(data_directory, network)?;
        Ok(Self {
            runtime,
            network,
            signing_account: None,
            data_dir: data_directory.to_path_buf(),
            test_resolver_endpoint: None,
            lightning_staging: None,
            lightning_recovery_key: None,
        })
    }

    fn stage_runtime(&self, operation_id: &OperationId) -> Result<(IsolatedSdkState, Runtime), RgbAdapterError> {
        let staging = create_isolated_sdk_state(&self.data_dir, self.network, operation_id)?;
        match build_runtime_from_generation_with_test_endpoint(&staging.data_dir, self.network, self.test_resolver_endpoint.as_deref()) {
            Ok(runtime) => Ok((staging, runtime)),
            Err(error) => {
                remove_uncommitted_sdk_state(&staging)?;
                Err(error)
            }
        }
    }

    pub fn funding_address(&mut self) -> Result<String, RgbAdapterError> {
        if self.network != WalletNetwork::Regtest {
            validate_public_network_binding(&self.data_dir, self.network)?;
        }
        let operation_id = rgb_sync_operation_id(&self.data_dir, self.network)?;
        let (staging, mut runtime) = self.stage_runtime(&operation_id)?;
        let address = runtime.wallet.next_address().to_string();
        drop(runtime);
        sync_tree(&staging.data_dir)?;
        activate_synchronized_generation(&self.data_dir, self.network, &staging)?;
        self.runtime = build_runtime(&self.data_dir, self.network)?;
        remove_superseded_generation(&self.data_dir, self.network, &staging);
        Ok(address)
    }

    pub fn go_online(&mut self) -> Result<RgbOnlineSession, RgbAdapterError> {
        Ok(RgbOnlineSession { _unit: () })
    }

    pub fn synchronize(&mut self, _session: RgbOnlineSession) -> Result<(), RgbAdapterError> {
        self.synchronize_with_resolver_budget(RgbSyncKind::Routine, false, || ())
    }

    pub fn synchronize_for_refresh<G>(
        &mut self,
        _session: RgbOnlineSession,
        yielding: bool,
        activation_gate: impl FnOnce() -> G,
    ) -> Result<(), RgbAdapterError> {
        self.synchronize_with_resolver_budget(RgbSyncKind::Routine, yielding, activation_gate)
    }

    pub fn synchronize_for_user_action(
        &mut self,
        _session: RgbOnlineSession,
    ) -> Result<(), RgbAdapterError> {
        self.synchronize_with_resolver_budget(RgbSyncKind::UserAction, false, || ())
    }

    pub fn synchronize_for_maintenance(
        &mut self,
        _session: RgbOnlineSession,
    ) -> Result<(), RgbAdapterError> {
        self.synchronize_with_resolver_budget(RgbSyncKind::Maintenance, false, || ())
    }

    fn synchronize_with_resolver_budget<G>(
        &mut self,
        sync_kind: RgbSyncKind,
        yielding: bool,
        activation_gate: impl FnOnce() -> G,
    ) -> Result<(), RgbAdapterError> {
        let started = std::time::Instant::now();
        let mut resolver = rgb_sync_resolver(self.network, self.test_resolver_endpoint.as_deref(), sync_kind)?;
        if yielding {
            resolver = resolver.yielding();
        }
        let mut retried = false;
        let has_contracts = self.runtime.contracts.contracts_count() > 0;
        let staging = loop {
            let active_before = resolve_active_sdk_state(&self.data_dir, self.network, false)?;
            let operation_id = rgb_sync_operation_id_for_commitment(&active_before.state_commitment)?;
            let staging = create_isolated_sdk_state_from_active(
                &self.data_dir,
                self.network,
                &operation_id,
                active_before,
            )?;
            eprintln!("VOUT_RGB_SYNC stage=cloned elapsed_ms={}", started.elapsed().as_millis());
            if has_contracts {
                resolver.prefetch_witness_transactions(
                    &generation_witness_statuses(&staging.data_dir, self.network).unwrap_or_default(),
                    SYNC_MIN_CONFIRMATIONS,
                );
            }
            let mut synchronized = match build_runtime_from_generation_with_resolver(
                &staging.data_dir, self.network, resolver,
            ) {
                Ok(runtime) => runtime,
                Err(error) => {
                    remove_uncommitted_sdk_state(&staging)?;
                    return Err(error);
                }
            };
            eprintln!("VOUT_RGB_SYNC stage=network_started elapsed_ms={}", started.elapsed().as_millis());
            if let Err(error) = synchronized.update(SYNC_MIN_CONFIRMATIONS) {
                let failure = match error {
                    amplify::MultiError::A(rgb::SyncError::Wallet(error) | rgb::SyncError::Status(error)) =>
                        crate::esplora_resolver::adapter_resolver_error(&error),
                    amplify::MultiError::A(rgb::SyncError::Forward(_)) => RgbAdapterError::ProtocolFailure,
                    amplify::MultiError::B(_) => RgbAdapterError::StateFailure,
                    amplify::MultiError::C(never) => match never {},
                };
                eprintln!("VOUT_RGB_SYNC failure={failure:?} elapsed_ms={}", started.elapsed().as_millis());
                let (owner, contracts) = synchronized.into_components();
                let (holder, failed_resolver) = owner.into_components();
                drop(contracts);
                drop(holder);
                remove_uncommitted_sdk_state(&staging)?;
                if (matches!(sync_kind, RgbSyncKind::UserAction) || failed_resolver.uses_wallet_gateway())
                    && !retried && failure == RgbAdapterError::TransportUnavailable
                    && !failed_resolver.cancelled()
                {
                    if let Some(alternate) = failed_resolver.alternate_source()
                        .map_err(|error| crate::esplora_resolver::adapter_resolver_error(&error))?
                    {
                        resolver = alternate;
                        retried = true;
                        eprintln!("VOUT_RGB_SYNC stage=alternate_started elapsed_ms={}", started.elapsed().as_millis());
                        continue;
                    }
                }
                return Err(failure);
            }
            eprintln!("VOUT_RGB_SYNC stage=network_finished elapsed_ms={}", started.elapsed().as_millis());
            drop(synchronized);
            break staging;
        };
        let activated = {
            let _gate = activation_gate();
            activate_synchronized_generation_inner(&self.data_dir, self.network, &staging, true)
        };
        if let Err(RgbAdapterError::CanonicalSnapshotMismatch) = activated {
            remove_uncommitted_sdk_state(&staging)?;
        }
        let promoted = activated?;
        if promoted {
            self.runtime = build_runtime(&self.data_dir, self.network)?;
            remove_superseded_generation(&self.data_dir, self.network, &staging);
            eprintln!("VOUT_RGB_SYNC stage=promoted elapsed_ms={}", started.elapsed().as_millis());
        } else {
            let _ = remove_uncommitted_sdk_state(&staging);
            eprintln!("VOUT_RGB_SYNC stage=unchanged elapsed_ms={}", started.elapsed().as_millis());
        }
        Ok(())
    }

    pub fn create_colorable_utxos(
        &mut self,
        _session: RgbOnlineSession,
        _count: u8,
        _size_sats: u32,
        _fee_rate_sat_vb: u64,
    ) -> Result<u8, RgbAdapterError> {
        Ok(0)
    }

    pub fn restore_sdk_state_backup(
        backup_directory: &Path,
        target_directory: &Path,
        network: WalletNetwork,
    ) -> Result<Self, RgbAdapterError> {
        if !network.is_bitcoin_public() || path_entry_exists(target_directory)? {
            return Err(RgbAdapterError::StateFailure);
        }
        let backup_metadata =
            fs::symlink_metadata(backup_directory).map_err(|_| RgbAdapterError::StateFailure)?;
        let mut entries = fs::read_dir(backup_directory)
            .map_err(|_| RgbAdapterError::StateFailure)?
            .collect::<Result<Vec<_>, _>>()
            .map_err(|_| RgbAdapterError::StateFailure)?;
        entries.sort_by_key(|entry| entry.file_name());
        if backup_metadata.file_type().is_symlink()
            || !backup_metadata.is_dir()
            || entries.len() != 2
            || entries[0].file_name() != CONTRACTS_SUBDIR
            || entries[1].file_name() != WALLET_SUBDIR
        {
            return Err(RgbAdapterError::UnsafeStagingEntry);
        }
        fs::create_dir(target_directory).map_err(|_| RgbAdapterError::StateFailure)?;
        restrict_directory(target_directory).map_err(|_| RgbAdapterError::StateFailure)?;
        let restore = (|| {
            copy_tree_exact(
                &backup_directory.join(WALLET_SUBDIR),
                &target_directory.join(WALLET_SUBDIR),
            )?;
            copy_tree_exact(
                &backup_directory.join(CONTRACTS_SUBDIR),
                &target_directory.join(CONTRACTS_SUBDIR),
            )?;
            persist_public_network_binding(target_directory, network)?;
            sync_tree(target_directory)?;
            sync_directory(
                target_directory
                    .parent()
                    .ok_or(RgbAdapterError::StateFailure)?,
            )
            .map_err(|_| RgbAdapterError::StateFailure)?;
            let runtime = build_runtime(target_directory, network)?;
            Ok(Self {
                runtime,
                network,
                signing_account: None,
                data_dir: target_directory.to_path_buf(),
                test_resolver_endpoint: None,
                lightning_staging: None,
                lightning_recovery_key: None,
            })
        })();
        if restore.is_err() {
            let _ = fs::remove_dir_all(target_directory);
        }
        restore
    }

    pub fn export_sdk_state_backup(&self, destination: &Path) -> Result<(), RgbAdapterError> {
        if !self.network.is_bitcoin_public() || path_entry_exists(destination)? {
            return Err(RgbAdapterError::StateFailure);
        }
        let active = resolve_active_sdk_state(&self.data_dir, self.network, false)?;
        create_owner_only_directory(destination).map_err(|_| RgbAdapterError::StateFailure)?;
        restrict_directory(destination).map_err(|_| RgbAdapterError::StateFailure)?;
        let result = (|| {
            copy_tree_exact(
                &active.data_dir.join(WALLET_SUBDIR),
                &destination.join(WALLET_SUBDIR),
            )?;
            copy_tree_exact(
                &active.data_dir.join(CONTRACTS_SUBDIR),
                &destination.join(CONTRACTS_SUBDIR),
            )?;
            sync_tree(destination)?;
            if sdk_state_commitment(destination)? != active.state_commitment {
                return Err(RgbAdapterError::StateFailure);
            }
            sync_directory(destination.parent().ok_or(RgbAdapterError::StateFailure)?)
                .map_err(|_| RgbAdapterError::StateFailure)
        })();
        if result.is_err() {
            let _ = fs::remove_dir_all(destination);
        }
        result
    }

    pub fn create_blind_invoice(
        &mut self,
        request: BlindInvoiceRequest,
    ) -> Result<CreatedInvoice, RgbAdapterError> {
        if request.use_local_proxy {
            return Err(RgbAdapterError::UnsupportedTransport);
        }
        if request.min_confirmations != SUPPORTED_MIN_CONFIRMATIONS {
            return Err(RgbAdapterError::UnsupportedConfirmationPolicy);
        }
        let expiry =
            validated_future_expiry(request.expiration_timestamp, current_unix_timestamp()?)?;
        let invoice_endpoint = vout_invoice_transport_endpoint(self.network)?;
        let auth = self
            .runtime
            .auth_token(None)
            .ok_or(RgbAdapterError::InsufficientFunds)?;

        let rgb_id = match &request.contract_id {
            Some(id) => {
                RgbContractId::from_str(id.as_str()).map_err(|_| RgbAdapterError::InvalidRequest)?
            }
            None => return Err(RgbAdapterError::InvalidRequest),
        };
        if self.network == WalletNetwork::Mainnet {
            enforce_rgb_asset_policy(
                self.network,
                request
                    .contract_id
                    .as_ref()
                    .ok_or(RgbAdapterError::InvalidRequest)?,
                request
                    .amount
                    .ok_or(RgbAdapterError::AssetPolicyAmountLimit)?,
                MainnetRgbAssetAction::Receive,
            )?;
        }

        let recipient_id = auth.to_string();
        let invoice_str = compose_vout_invoice(
            rgb_id,
            rgb::invoice::RgbBeneficiary::Token(auth),
            request.amount,
            self.network,
            &invoice_endpoint,
            expiry,
            request.min_confirmations,
        )?;

        Ok(CreatedInvoice {
            invoice: invoice_str,
            recipient_id,
            expiration_timestamp: request.expiration_timestamp,
            sdk_transfer_index: 0,
        })
    }

    pub fn btc_balance(
        &mut self,
        _session: RgbOnlineSession,
    ) -> Result<SdkBtcBalance, RgbAdapterError> {
        let mut total_sats: u64 = 0;
        let outpoints: Vec<_> = self.runtime.wallet.utxos().collect();
        for outpoint in outpoints {
            if let Some((utxo, _spk)) = self.runtime.wallet.utxo(outpoint) {
                total_sats = total_sats.saturating_add(utxo.value.sats());
            }
        }
        Ok(SdkBtcBalance {
            vanilla_settled_sats: total_sats,
            vanilla_future_sats: 0,
            vanilla_spendable_sats: total_sats,
            colored_settled_sats: 0,
            colored_future_sats: 0,
            colored_spendable_sats: 0,
        })
    }

    pub fn unspent_outputs(&self) -> Result<Vec<SdkUnspentOutput>, RgbAdapterError> {
        let mut outputs = self
            .runtime
            .wallet
            .utxos()
            .map(|outpoint| {
                let (utxo, _) = self
                    .runtime
                    .wallet
                    .utxo(outpoint)
                    .ok_or(RgbAdapterError::StateFailure)?;
                Ok(SdkUnspentOutput {
                    outpoint: outpoint.to_string(),
                    value: Sats::new(utxo.value.sats()),
                })
            })
            .collect::<Result<Vec<_>, RgbAdapterError>>()?;
        outputs.sort_by(|left, right| left.outpoint.cmp(&right.outpoint));
        Ok(outputs)
    }

    pub fn btc_transactions(
        &mut self,
        _session: RgbOnlineSession,
    ) -> Result<Vec<SdkBtcTransaction>, RgbAdapterError> {
        Ok(Vec::new())
    }

    pub fn send_btc_regtest(
        &mut self,
        _session: RgbOnlineSession,
        address: &str,
        amount_sats: u64,
        fee_rate_sat_vb: u64,
    ) -> Result<String, RgbAdapterError> {
        if self.network != WalletNetwork::Regtest {
            return Err(RgbAdapterError::NetworkMismatch);
        }
        let account = self
            .signing_account
            .as_ref()
            .ok_or(RgbAdapterError::SigningUnavailable)?;

        let dest = Address::from_str(address).map_err(|_| RgbAdapterError::InvalidRequest)?;
        let coins: Vec<Outpoint> = self.runtime.wallet.utxos().collect();
        if coins.is_empty() {
            return Err(RgbAdapterError::InsufficientFunds);
        }

        let fee = BpSats::from_sats(fee_rate_sat_vb.max(1).saturating_mul(150));
        let beneficiaries = vec![Beneficiary::new(
            dest,
            Payment::Fixed(BpSats::from_sats(amount_sats)),
        )];
        let params = bpstd::psbt::TxParams::with(fee);

        let (mut psbt, meta) = self
            .runtime
            .wallet
            .construct_psbt(coins, beneficiaries, params)
            .map_err(|_| RgbAdapterError::InsufficientFunds)?;

        let signer = bpstd::signers::TestnetRefSigner::new(account);
        psbt.sign(&signer)
            .map_err(|_| RgbAdapterError::SigningUnavailable)?;

        let txid = psbt.txid().to_string();

        self.runtime
            .finalize(psbt, meta)
            .map_err(|_| RgbAdapterError::ProtocolFailure)?;

        Ok(txid)
    }

    pub fn refresh(
        &mut self,
        _session: RgbOnlineSession,
        _contract_id: Option<&ContractId>,
    ) -> Result<Vec<SdkRefreshUpdate>, RgbAdapterError> {
        self.runtime
            .update(1)
            .map_err(|_| RgbAdapterError::TransportUnavailable)?;
        Ok(Vec::new())
    }

    pub fn transfer_statuses(
        &self,
        _contract_id: &ContractId,
    ) -> Result<Vec<SdkTransferStatus>, RgbAdapterError> {
        Ok(Vec::new())
    }

    pub fn transfer_history(
        &self,
        _contract_id: &ContractId,
    ) -> Result<Vec<SdkTransferHistoryEntry>, RgbAdapterError> {
        Ok(Vec::new())
    }

    pub fn list_allocations(
        &mut self,
        _settled_only: bool,
    ) -> Result<Vec<SdkAllocation>, RgbAdapterError> {
        let mut allocations = Vec::new();
        for contract_id in self.runtime.contracts.contract_ids() {
            let state = self.runtime.wallet_contract_state(contract_id);
            for (state_name, owned_list) in &state.owned {
                if state_name.as_str() != "balance" {
                    continue;
                }
                for owned in owned_list {
                    let amount = owned.assignment.data.unwrap_uint::<u64>();
                    let vout_id = ContractId::new(contract_id.to_string())
                        .map_err(|_| RgbAdapterError::InvalidSdkResponse)?;
                    allocations.push(SdkAllocation {
                        outpoint: owned.assignment.seal.to_string(),
                        contract_id: vout_id,
                        assignment: SdkAssignment::Fungible(RgbAmount::from_base_units(amount)),
                        settled: rgb_state_is_settled(owned.status),
                    });
                }
            }
        }
        Ok(allocations)
    }

    pub fn validated_balance(
        &self,
        contract_id: &ContractId,
    ) -> Result<ValidatedRgbBalance, RgbAdapterError> {
        let rgb_id = RgbContractId::from_str(contract_id.as_str())
            .map_err(|_| RgbAdapterError::InvalidRequest)?;
        let state = self.runtime.wallet_contract_state(rgb_id);
        let mut settled: u64 = 0;
        let mut total: u64 = 0;
        if let Some(owners) = state.owned.get(&state_name("balance")) {
            for owned in owners {
                let amount = owned.assignment.data.unwrap_uint::<u64>();
                total = total.saturating_add(amount);
                if rgb_state_is_settled(owned.status) {
                    settled = settled.saturating_add(amount);
                }
            }
        }
        Ok(ValidatedRgbBalance {
            settled: RgbAmount::from_base_units(settled),
            future: RgbAmount::from_base_units(total),
            spendable: RgbAmount::from_base_units(settled),
        })
    }

    pub fn nia_issued_supply(&self, contract: &str) -> Result<Option<u64>, RgbAdapterError> {
        let id = RgbContractId::from_str(contract).map_err(|_| RgbAdapterError::InvalidRequest)?;
        if !self.runtime.contracts.has_contract(id) { return Ok(None); }
        let articles = self.runtime.contracts.contract_articles(id);
        let state = self.runtime.contract_state_full(id).filter_map(|seal| Some(seal.primary));
        let Some(precision) = try_extract_immutable_uint(&state, &articles, "precision")? else { return Ok(None) };
        if nia_contract(&self.runtime, id, precision).is_err() { return Ok(None); }
        Ok(state.immutable.get(&state_name("issued")).filter(|items| items.len() == 1)
            .and_then(|items| items.first()).and_then(|item| match item.data.verified.skip_wrapper() {
                StrictVal::Number(StrictNum::Uint(value)) => u64::try_from(*value).ok().filter(|value| *value > 0),
                _ => None,
            }))
    }

    pub fn list_nia_assets(&self) -> Result<Vec<SdkNiaAsset>, RgbAdapterError> {
        let mut assets = Vec::new();
        for contract_id in self.runtime.contracts.contract_ids() {
            let state = self.runtime.wallet_contract_state(contract_id);
            let articles = self.runtime.contracts.contract_articles(contract_id);

            let ticker = extract_immutable_string(&state, "ticker").unwrap_or_default();
            let name = extract_immutable_string(&state, "name").unwrap_or_default();
            let precision =
                try_extract_immutable_uint(&state, &articles, "precision")?.unwrap_or(0);

            if ticker.is_empty() {
                continue;
            }

            let mut settled: u64 = 0;
            let mut total: u64 = 0;
            if let Some(owners) = state.owned.get(&state_name("balance")) {
                for owned in owners {
                    let amount = owned.assignment.data.unwrap_uint::<u64>();
                    total = total.saturating_add(amount);
                    if rgb_state_is_settled(owned.status) {
                        settled = settled.saturating_add(amount);
                    }
                }
            }

            let vout_id = ContractId::new(contract_id.to_string())
                .map_err(|_| RgbAdapterError::InvalidSdkResponse)?;

            assets.push(SdkNiaAsset {
                contract_id: vout_id,
                ticker,
                name,
                precision,
                balance: ValidatedRgbBalance {
                    settled: RgbAmount::from_base_units(settled),
                    future: RgbAmount::from_base_units(total),
                    spendable: RgbAmount::from_base_units(settled),
                },
            });
        }
        assets.sort_by(|a, b| a.contract_id.cmp(&b.contract_id));
        Ok(assets)
    }

    pub fn issue_nia_generation(
        &mut self,
        operation_id: &OperationId,
        issuer: Option<&Path>,
        request: NiaIssueRequest,
    ) -> Result<IssuedNia, RgbAdapterError> {
        if self.network != WalletNetwork::Regtest {
            return Err(RgbAdapterError::InvalidRequest);
        }
        let (staging, runtime) = self.stage_runtime(operation_id)?;

        let canonical = std::mem::replace(&mut self.runtime, runtime);
        let issued = issuer
            .map(|path| self.import_issuer_from_file(path).map(|_| ()))
            .unwrap_or(Ok(()))
            .and_then(|()| self.issue_nia(request));
        drop(std::mem::replace(&mut self.runtime, canonical));

        let issued = match issued {
            Ok(issued) => issued,
            Err(error) => {
                remove_uncommitted_sdk_state(&staging)?;
                return Err(error);
            },
        };

        sync_tree(&staging.data_dir)?;
        activate_synchronized_generation(&self.data_dir, self.network, &staging)?;
        self.runtime = build_runtime_from_generation_with_test_endpoint(
            &resolve_active_sdk_state(&self.data_dir, self.network, false)?.data_dir,
            self.network,
            self.test_resolver_endpoint.as_deref(),
        )?;
        remove_superseded_generation(&self.data_dir, self.network, &staging);
        Ok(issued)
    }

    pub fn issue_nia(&mut self, request: NiaIssueRequest) -> Result<IssuedNia, RgbAdapterError> {
        validate_nia_request(&request)?;

        let mut supported_issuers = self
            .runtime
            .contracts
            .issuers()
            .filter(|(_, issuer)| {
                let api = issuer.default_api();
                ["ticker", "name", "precision", "issued"]
                    .into_iter()
                    .all(|name| api.global.contains_key(&state_name(name)))
                    && api.owned.contains_key(&state_name("balance"))
                    && api.verifier("issue").is_some()
            })
            .map(|(id, _)| id);
        let codex_id = supported_issuers
            .next()
            .ok_or(RgbAdapterError::UnsupportedSchema)?;
        let issuer_is_ambiguous = supported_issuers.next().is_some();
        drop(supported_issuers);
        if issuer_is_ambiguous {
            return Err(RgbAdapterError::UnsupportedSchema);
        }

        let total_supply: u64 = request.amounts.iter().map(|a| a.base_units()).sum();

        let ticker = request.ticker.clone();
        let name = request.name.clone();

        let testnet = bp_network(self.network)?.is_testnet();
        let mut params =
            CreateParams::<Outpoint>::new_testnet(codex_id, rgb::Consensus::Bitcoin, "NIA");
        params.testnet = testnet;
        params = params
            .with_global_verified("ticker", StrictVal::from(ticker.as_str()))
            .with_global_verified("name", StrictVal::from(name.as_str()))
            .with_global_verified("precision", StrictVal::num(request.precision.value()))
            .with_global_verified("issued", StrictVal::num(total_supply));

        let beneficiary = self
            .runtime
            .wallet
            .utxos()
            .next()
            .ok_or(RgbAdapterError::InsufficientFunds)?;

        for amount in &request.amounts {
            params.push_owned_unlocked(
                "balance",
                Assignment::new_internal(beneficiary, StrictVal::num(amount.base_units())),
            );
        }

        let rgb_contract_id = self
            .runtime
            .issue(params)
            .map_err(|_| RgbAdapterError::ProtocolFailure)?;

        let contract_id = ContractId::new(rgb_contract_id.to_string())
            .map_err(|_| RgbAdapterError::InvalidSdkResponse)?;

        Ok(IssuedNia {
            contract_id: contract_id.clone(),
            ticker,
            name,
            precision: request.precision,
            issued_supply: RgbAmount::from_base_units(total_supply),
        })
    }

    pub fn backup_sdk_state(
        &self,
        backup_path: &Path,
        _password: &str,
    ) -> Result<(), RgbAdapterError> {
        std::fs::create_dir_all(backup_path).map_err(|_| RgbAdapterError::StateFailure)?;
        let active = resolve_active_sdk_state(&self.data_dir, self.network, false)?;
        copy_dir_recursive(
            &active.data_dir.join(WALLET_SUBDIR),
            &backup_path.join(WALLET_SUBDIR),
        )
        .map_err(|_| RgbAdapterError::StateFailure)?;
        copy_dir_recursive(
            &active.data_dir.join(CONTRACTS_SUBDIR),
            &backup_path.join(CONTRACTS_SUBDIR),
        )
        .map_err(|_| RgbAdapterError::StateFailure)?;
        Ok(())
    }

    pub fn import_issuer_from_file(&mut self, path: &Path) -> Result<CodexId, RgbAdapterError> {
        if !path.is_file() {
            return Err(RgbAdapterError::InvalidRequest);
        }
        let issuer = rgb::Issuer::load(path, |_, _, _| -> Result<(), Infallible> { Ok(()) })
            .map_err(|_| RgbAdapterError::InvalidConsignment)?;
        let codex_id = issuer.codex_id();
        if !self.runtime.contracts.has_issuer(codex_id) {
            self.runtime
                .contracts
                .import_issuer(issuer)
                .map_err(|_| RgbAdapterError::StateFailure)?;
        }
        Ok(codex_id)
    }

    #[must_use]
    pub fn network(&self) -> WalletNetwork {
        self.network
    }
}

fn rgb_state_is_settled(status: rgb::WitnessStatus) -> bool {
    matches!(
        status,
        rgb::WitnessStatus::Genesis | rgb::WitnessStatus::Mined(_)
    )
}

pub fn state_name(name: &str) -> rgb::StateName {
    rgb::StateName::from_str(name).expect("state name is valid")
}

pub fn generate_recipient_consignment(
    runtime: &mut Runtime,
    contract_id: &ContractId,
    payment: &rgbp::Payment,
) -> Result<RgbRecipientConsignmentPayload, RgbAdapterError> {
    if payment.terminals.is_empty() {
        return Err(RgbAdapterError::InvalidSdkResponse);
    }
    let rgb_contract_id = RgbContractId::from_str(contract_id.as_str())
        .map_err(|_| RgbAdapterError::InvalidRequest)?;
    if !runtime.contracts.has_contract(rgb_contract_id) {
        return Err(RgbAdapterError::ProtocolFailure);
    }
    let mut stream = StreamWriter::in_memory::<RGB_RECIPIENT_CONSIGNMENT_MAX_BYTES>();
    runtime
        .contracts
        .consign(
            rgb_contract_id,
            &payment.terminals,
            StrictWriter::with(&mut stream),
        )
        .map_err(|_| RgbAdapterError::ProtocolFailure)?;
    let bytes = stream.unconfine();
    validate_recipient_consignment_bytes(&bytes, contract_id)?;
    RgbRecipientConsignmentPayload::from_trusted_rgb_adapter(bytes)
        .map_err(|_| RgbAdapterError::InvalidSdkResponse)
}

pub fn validate_recipient_consignment_bytes(
    bytes: &[u8],
    expected_contract_id: &ContractId,
) -> Result<(), RgbAdapterError> {
    if bytes.is_empty() || bytes.len() > RGB_RECIPIENT_CONSIGNMENT_MAX_BYTES {
        return Err(RgbAdapterError::InvalidConsignment);
    }
    let mut reader = StrictReader::in_memory::<RGB_RECIPIENT_CONSIGNMENT_MAX_BYTES>(bytes);
    let actual_contract_id =
        rgb::parse_consignment(&mut reader).map_err(|_| RgbAdapterError::InvalidConsignment)?;
    let expected_contract_id = RgbContractId::from_str(expected_contract_id.as_str())
        .map_err(|_| RgbAdapterError::InvalidRequest)?;
    if actual_contract_id != expected_contract_id {
        return Err(RgbAdapterError::ContractMismatch);
    }
    let _consignment = rgb::Consignment::<TxoSeal>::strict_decode(&mut reader)
        .map_err(|_| RgbAdapterError::InvalidConsignment)?;
    if usize::try_from(reader.into_cursor().position())
        .ok()
        .is_none_or(|position| position != bytes.len())
    {
        return Err(RgbAdapterError::InvalidConsignment);
    }
    Ok(())
}

fn compose_vout_invoice(
    contract_id: RgbContractId,
    beneficiary: rgb::invoice::RgbBeneficiary,
    amount: Option<RgbAmount>,
    network: WalletNetwork,
    transport_endpoint: &str,
    expiry: DateTime<Utc>,
    min_confirmations: u8,
) -> Result<String, RgbAdapterError> {
    let value = amount.map(|amount| StrictVal::num(amount.base_units()));
    let invoice = rgb::invoice::RgbInvoice::<RgbContractId>::new(
        contract_id,
        rgb::Consensus::Bitcoin,
        bp_network(network)?.is_testnet(),
        beneficiary,
        value,
    )
    .use_expiry(expiry);

    Ok(format!(
        "{invoice}&endpoints={transport_endpoint}&{VOUT_NETWORK_QUERY}={}&{VOUT_CONFIRMATIONS_QUERY}={min_confirmations}",
        network.as_str(),
    ))
}

fn copy_dir_recursive(src: &Path, dst: &Path) -> std::io::Result<()> {
    std::fs::create_dir_all(dst)?;
    for entry in std::fs::read_dir(src)? {
        let entry = entry?;
        let ty = entry.file_type()?;
        let dest_path = dst.join(entry.file_name());
        if ty.is_dir() {
            copy_dir_recursive(&entry.path(), &dest_path)?;
        } else {
            std::fs::copy(entry.path(), dest_path)?;
        }
    }
    Ok(())
}

fn extract_immutable_string(
    state: &rgb::ContractState<bpstd::Outpoint>,
    name: &str,
) -> Option<String> {
    let sn = state_name(name);
    let items = state.immutable.get(&sn)?;
    let first = items.first()?;
    Some(first.data.verified.clone().unwrap_string())
}

pub fn try_extract_immutable_string(
    state: &rgb::ContractState<bpstd::Outpoint>,
    name: &str,
) -> Option<String> {
    let items = state.immutable.get(&state_name(name))?;
    let first = items.first()?;
    match first.data.verified.skip_wrapper() {
        StrictVal::String(value) => Some(value.clone()),
        _ => None,
    }
}

fn try_extract_immutable_uint(
    state: &rgb::ContractState<bpstd::Outpoint>,
    articles: &rgb::Articles,
    name: &str,
) -> Result<Option<u8>, RgbAdapterError> {
    let Some(items) = state.immutable.get(&state_name(name)) else {
        return Ok(None);
    };
    let Some(first) = items.first() else {
        return Ok(None);
    };
    match first.data.verified.skip_wrapper() {
        StrictVal::Number(StrictNum::Uint(value)) => u8::try_from(*value)
            .map(Some)
            .map_err(|_| RgbAdapterError::UnsupportedSchema),
        StrictVal::Enum(EnumTag::Ord(value)) => Ok(Some(*value)),
        StrictVal::Enum(EnumTag::Name(value)) => {
            let global = articles
                .default_api()
                .global
                .get(&state_name(name))
                .ok_or(RgbAdapterError::UnsupportedSchema)?;
            let strict_types::Ty::Enum(variants) = articles
                .types()
                .get(global.sem_id)
                .ok_or(RgbAdapterError::UnsupportedSchema)?
            else {
                return Err(RgbAdapterError::UnsupportedSchema);
            };
            variants
                .tag_by_name(value)
                .map(Some)
                .ok_or(RgbAdapterError::UnsupportedSchema)
        }
        _ => Err(RgbAdapterError::UnsupportedSchema),
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SdkNiaAsset {
    pub contract_id: ContractId,
    pub ticker: String,
    pub name: String,
    pub precision: u8,
    pub balance: ValidatedRgbBalance,
}

#[derive(Debug, Clone, Copy)]
pub struct RgbOnlineSession {
    _unit: (),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NiaIssueRequest {
    pub ticker: String,
    pub name: String,
    pub precision: AssetPrecision,
    pub amounts: Vec<RgbAmount>,
}

#[derive(Clone, PartialEq, Eq)]
pub struct IssuedNia {
    pub contract_id: ContractId,
    pub ticker: String,
    pub name: String,
    pub precision: AssetPrecision,
    pub issued_supply: RgbAmount,
}

#[derive(Clone, PartialEq, Eq)]
pub struct BlindInvoiceRequest {
    pub contract_id: Option<ContractId>,
    pub amount: Option<RgbAmount>,
    pub expiration_timestamp: u64,
    pub min_confirmations: u8,
    pub use_local_proxy: bool,
}

#[derive(Clone, PartialEq, Eq)]
pub struct CreatedInvoice {
    pub invoice: String,
    pub recipient_id: String,
    pub expiration_timestamp: u64,
    pub sdk_transfer_index: i32,
}

fn read_wallet_file<T: serde::de::DeserializeOwned>(generation: &Path, name: &str) -> Option<T> {
    let path = generation.join(WALLET_SUBDIR).join(name);
    let metadata = fs::symlink_metadata(&path).ok()?;
    if !metadata.is_file() || metadata.file_type().is_symlink() || metadata.len() > 16 * 1024 * 1024 {
        return None;
    }
    toml::from_str(&fs::read_to_string(path).ok()?).ok()
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatedRgbBalance {
    pub settled: RgbAmount,
    pub future: RgbAmount,
    pub spendable: RgbAmount,
}

#[derive(Clone, PartialEq, Eq)]
pub struct InspectedInvoice {
    pub network: WalletNetwork,
    pub contract_id: Option<ContractId>,
    pub amount: Option<RgbAmount>,
    pub expiration_timestamp: u64,
    pub min_confirmations: u8,
    pub schema: Option<String>,
    pub recipient_id: String,
    pub uses_local_proxy: bool,
}

#[derive(Clone, PartialEq, Eq)]
pub struct SdkAllocation {
    pub outpoint: String,
    pub contract_id: ContractId,
    pub assignment: SdkAssignment,
    pub settled: bool,
}

#[derive(Clone, PartialEq, Eq)]
pub struct SdkUnspentOutput {
    pub outpoint: String,
    pub value: Sats,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SdkAssignment {
    Fungible(RgbAmount),
    NonFungible,
    InflationRight(RgbAmount),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SdkTransferStage {
    Initiated,
    WaitingCounterparty,
    WaitingSafeHeight,
    WaitingBroadcast,
    WaitingConfirmations,
    Settled,
    Failed,
}

#[derive(Clone, PartialEq, Eq)]
pub struct SdkRefreshUpdate {
    pub sdk_transfer_index: i32,
    pub status: Option<SdkTransferStage>,
    pub failed: bool,
}

#[derive(Clone, PartialEq, Eq)]
pub struct SdkTransferStatus {
    pub sdk_transfer_index: i32,
    pub status: SdkTransferStage,
    pub transaction_id: Option<String>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct SdkBtcBalance {
    pub vanilla_settled_sats: u64,
    pub vanilla_future_sats: u64,
    pub vanilla_spendable_sats: u64,
    pub colored_settled_sats: u64,
    pub colored_future_sats: u64,
    pub colored_spendable_sats: u64,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum SdkBtcTransactionKind {
    RgbSend,
    Drain,
    CreateUtxos,
    SendBtc,
    Incoming,
}

#[derive(Clone, PartialEq, Eq)]
pub struct SdkBtcTransaction {
    pub kind: SdkBtcTransactionKind,
    pub transaction_id: String,
    pub received_sats: u64,
    pub sent_sats: u64,
    pub fee_sats: u64,
    pub confirmed_at: Option<i64>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum SdkTransferKind {
    Issuance,
    ReceiveBlind,
    ReceiveWitness,
    Send,
    Inflation,
    Burn,
}

#[derive(Clone, PartialEq, Eq)]
pub struct SdkTransferHistoryEntry {
    pub sdk_transfer_index: i32,
    pub kind: SdkTransferKind,
    pub stage: SdkTransferStage,
    pub amount_base_units: Option<u64>,
    pub created_at: i64,
    pub updated_at: i64,
    pub transaction_id: Option<String>,
}

pub const MAX_INVOICE_LENGTH: usize = 4_096;

pub fn rgb_receive_mailbox_ids(
    invoice: &str,
    network: WalletNetwork,
) -> Result<Vec<String>, RgbAdapterError> {
    let inspected = inspect_invoice_for_network(invoice, network, None, None)?;
    let invoice_mailbox = hex_commitment(&sha256_commitment(invoice.as_bytes()));
    match rgb::invoice::RgbBeneficiary::from_str(&inspected.recipient_id)
        .map_err(|_| RgbAdapterError::UnsupportedInvoiceFeatures)?
    {
        rgb::invoice::RgbBeneficiary::Token(_) => Ok(vec![inspected.recipient_id, invoice_mailbox]),
        rgb::invoice::RgbBeneficiary::WitnessOut(_) => Ok(vec![invoice_mailbox]),
    }
}

pub fn inspect_invoice(
    invoice: &str,
    expected_contract_id: Option<&ContractId>,
    expected_amount: Option<RgbAmount>,
) -> Result<InspectedInvoice, RgbAdapterError> {
    inspect_invoice_for_network(
        invoice,
        WalletNetwork::Regtest,
        expected_contract_id,
        expected_amount,
    )
}

pub fn is_rgb_contract_id(value: &str) -> bool {
    RgbContractId::from_str(value).is_ok()
}

pub fn rgb_contract_id_bytes(value: &str) -> Option<[u8; 32]> {
    let id = RgbContractId::from_str(value).ok()?;
    <[u8; 32]>::try_from(AsRef::<[u8]>::as_ref(&id)).ok()
}

pub fn inspect_invoice_for_network(
    invoice: &str,
    expected_network: WalletNetwork,
    expected_contract_id: Option<&ContractId>,
    expected_amount: Option<RgbAmount>,
) -> Result<InspectedInvoice, RgbAdapterError> {
    if invoice.is_empty() || invoice.len() > MAX_INVOICE_LENGTH {
        return Err(RgbAdapterError::InvalidInvoice);
    }

    let parsed = rgb::invoice::RgbInvoice::<RgbContractId>::from_str(invoice)
        .map_err(|_| RgbAdapterError::InvalidInvoice)?;

    let expected_testnet = expected_network != WalletNetwork::Mainnet;
    if parsed.layer1.consensus != rgb::Consensus::Bitcoin
        || parsed.layer1.testnet != expected_testnet
    {
        return Err(RgbAdapterError::NetworkMismatch);
    }
    if parsed
        .unknown_query
        .keys()
        .any(|parameter| parameter != VOUT_NETWORK_QUERY && parameter != VOUT_CONFIRMATIONS_QUERY)
    {
        return Err(RgbAdapterError::UnknownInvoiceParameters);
    }
    let invoice_network = parsed
        .unknown_query
        .get(VOUT_NETWORK_QUERY)
        .ok_or(RgbAdapterError::NetworkMismatch)?;
    if invoice_network != expected_network.as_str() {
        return Err(RgbAdapterError::NetworkMismatch);
    }
    let min_confirmations = parsed
        .unknown_query
        .get(VOUT_CONFIRMATIONS_QUERY)
        .ok_or(RgbAdapterError::UnsupportedConfirmationPolicy)?
        .parse::<u8>()
        .map_err(|_| RgbAdapterError::UnsupportedConfirmationPolicy)?;
    if min_confirmations != SUPPORTED_MIN_CONFIRMATIONS {
        return Err(RgbAdapterError::UnsupportedConfirmationPolicy);
    }
    if parsed.lock.is_some() || parsed.api.is_some() || parsed.call.is_some() {
        return Err(RgbAdapterError::UnsupportedInvoiceFeatures);
    }
    let invoice_endpoint_values = invoice
        .split_once('?')
        .map(|(_, query)| {
            query
                .split('&')
                .filter_map(|parameter| parameter.strip_prefix("endpoints="))
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();
    if !invoice_endpoint_values.is_empty() || !parsed.endpoints.is_empty() {
        let expected_endpoint = vout_invoice_transport_endpoint(expected_network)?;
        if invoice_endpoint_values.as_slice() != [expected_endpoint.as_str()]
            || parsed.endpoints.len() != 1
            || !matches!(
                parsed.endpoints.iter().next(),
                Some(rgb::Endpoint::JsonRpc(endpoint)) if endpoint == &expected_endpoint
            )
        {
            return Err(RgbAdapterError::UnsupportedTransport);
        }
    }
    let expiration_timestamp = parsed
        .expiry
        .as_ref()
        .ok_or(RgbAdapterError::InvalidExpiration)?
        .timestamp()
        .try_into()
        .map_err(|_| RgbAdapterError::InvalidExpiration)?;

    let contract_id = ContractId::new(parsed.scope.to_string()).ok();

    if let Some(expected) = expected_contract_id
        && contract_id.as_ref() != Some(expected)
    {
        return Err(RgbAdapterError::ContractMismatch);
    }

    let amount = match parsed.data.as_ref().map(StrictVal::skip_wrapper) {
        None => None,
        Some(StrictVal::Number(StrictNum::Uint(value))) => Some(RgbAmount::from_base_units(*value)),
        Some(_) => return Err(RgbAdapterError::InvalidAmount),
    };

    if let Some(expected) = expected_amount
        && amount != Some(expected)
    {
        return Err(RgbAdapterError::AmountMismatch);
    }

    let recipient_id = match &parsed.auth {
        rgb::invoice::RgbBeneficiary::Token(auth) => auth.to_string(),
        rgb::invoice::RgbBeneficiary::WitnessOut(wout) => wout.to_string(),
    };

    Ok(InspectedInvoice {
        network: expected_network,
        contract_id,
        amount,
        expiration_timestamp,
        min_confirmations,
        schema: None,
        recipient_id,
        uses_local_proxy: false,
    })
}

fn validate_nia_request(request: &NiaIssueRequest) -> Result<(), RgbAdapterError> {
    if request.ticker.is_empty()
        || request.name.is_empty()
        || request.amounts.is_empty()
        || !request
            .ticker
            .chars()
            .all(|character| character.is_ascii_uppercase() || character.is_ascii_digit())
    {
        return Err(RgbAdapterError::InvalidRequest);
    }
    request.amounts.iter().try_fold(0_u64, |sum, amount| {
        if *amount == RgbAmount::ZERO {
            return Err(RgbAdapterError::InvalidAmount);
        }
        sum.checked_add(amount.base_units())
            .ok_or(RgbAdapterError::AmountOverflow)
    })?;
    Ok(())
}

fn current_unix_timestamp() -> Result<u64, RgbAdapterError> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .map_err(|_| RgbAdapterError::StateFailure)
}

fn validated_future_expiry(
    expiration_timestamp: u64,
    current_timestamp: u64,
) -> Result<DateTime<Utc>, RgbAdapterError> {
    if expiration_timestamp <= current_timestamp {
        return Err(RgbAdapterError::InvoiceExpired);
    }
    let timestamp =
        i64::try_from(expiration_timestamp).map_err(|_| RgbAdapterError::InvalidExpiration)?;
    DateTime::<Utc>::from_timestamp(timestamp, 0).ok_or(RgbAdapterError::InvalidExpiration)
}

fn enforce_rgb_asset_policy(
    network: WalletNetwork,
    contract_id: &ContractId,
    amount: RgbAmount,
    action: MainnetRgbAssetAction,
) -> Result<(), RgbAdapterError> {
    enforce_mainnet_rgb_asset_policy(network, contract_id, amount, action).map_err(|error| {
        match error {
            MainnetRgbAssetPolicyError::ConfigurationUnavailable
            | MainnetRgbAssetPolicyError::InvalidConfiguration => {
                RgbAdapterError::AssetPolicyUnavailable
            }
            MainnetRgbAssetPolicyError::ContractNotAllowed
            | MainnetRgbAssetPolicyError::ActionNotAllowed => RgbAdapterError::AssetNotAllowed,
            MainnetRgbAssetPolicyError::AmountLimitExceeded => {
                RgbAdapterError::AssetPolicyAmountLimit
            }
        }
    })
}

#[must_use]
pub const fn rgb_send_pipeline_available() -> bool {
    rgb_send_pipeline_available_for_network(WalletNetwork::Testnet4)
}

#[must_use]
pub const fn rgb_send_pipeline_available_for_network(network: WalletNetwork) -> bool {
    match network {
        WalletNetwork::Regtest | WalletNetwork::Testnet4 => {
            cfg!(feature = "testnet-alpha-send")
        }
        WalletNetwork::Mainnet => cfg!(feature = "mainnet-production-send"),
        WalletNetwork::FractalMainnet => false,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RgbAdapterError {
    NetworkMismatch,
    ContractMismatch,
    UnknownContract,
    AmountMismatch,
    ExpirationMismatch,
    ConfirmationMismatch,
    UnsupportedSchema,
    UnsupportedConfirmationPolicy,
    UnsupportedInvoiceFeatures,
    UnsupportedTransferMode,
    UnsupportedTransport,
    UnknownInvoiceParameters,
    InvalidInvoice,
    InvalidConsignment,
    InvalidExpiration,
    InvoiceExpired,
    InvalidAmount,
    AmountOverflow,
    AssetPolicyUnavailable,
    AssetNotAllowed,
    AssetPolicyAmountLimit,
    InvalidRequest,
    InvalidSdkResponse,
    InsufficientFunds,
    FeeFundingUnavailable,
    SigningUnavailable,
    SigningBoundaryUnavailable,
    UnsafeSdkBuild,
    TransportUnavailable,
    ConsignmentDeliveryUnavailable,
    ConsignmentDeliveryRequiresRecovery,
    ReceiveValidationJournalRequired,
    ReceiveValidationProofMismatch,
    ReceiveValidationRequiresRecovery,
    ReceiveRequestProofMismatch,
    ReceiveRequestRequiresRecovery,
    ReceiveAnchorMismatch,
    ReceivePromotionRequiresRecovery,
    ReceiveAcknowledgementRequiresRecovery,
    UnsafeStagingEntry,
    StagingRequiresRepair,
    CanonicalSnapshotMismatch,
    CanonicalPromotionRequiresRecovery,
    ReservationProofMismatch,
    StateFailure,
    ProtocolFailure,
    BackupAuthenticationFailed,
}

impl fmt::Display for RgbAdapterError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "RGB adapter failure: {self:?}")
    }
}

impl std::error::Error for RgbAdapterError {}

