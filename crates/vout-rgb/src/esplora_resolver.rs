use std::collections::{BTreeMap, BTreeSet};
use std::io::Read;
use std::num::NonZeroU64;
use std::str::FromStr;
use std::sync::{Arc, Mutex, OnceLock, mpsc};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use bitcoin::hex::DisplayHex;
use bpstd::psbt::Utxo;
use bpstd::{BlockHash, ConsensusDecode, Sats, ScriptPubkey, Terminal, Tx, Txid, UnsignedTx, Vout};
use reqwest::StatusCode;
use reqwest::blocking::{Client, Response};
use rgb::{Outpoint, WitnessStatus};
use rgbp::resolvers::{Resolver, ResolverError};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use vout_domain::WalletNetwork;

pub(crate) fn adapter_resolver_error(error: &ResolverError) -> crate::RgbAdapterError {
    use crate::RgbAdapterError;
    match error {
        ResolverError::Connectivity => RgbAdapterError::TransportUnavailable,
        ResolverError::ServerSide(status) if status.strip_prefix("HTTP ")
            .and_then(|code| code.parse::<u16>().ok())
            .is_some_and(|code| matches!(code, 408 | 429 | 500..=599)) => RgbAdapterError::TransportUnavailable,
        ResolverError::ServerSide(_) | ResolverError::Protocol => RgbAdapterError::InvalidSdkResponse,
        ResolverError::Logic => RgbAdapterError::ProtocolFailure,
        ResolverError::Local | ResolverError::Io(_) => RgbAdapterError::StateFailure,
    }
}

const LOCAL_ESPLORA_API: &str = "http://127.0.0.1:3002/regtest/api";
use crate::rgb_endpoints;

const MAX_GATEWAY_TIP_BYTES: usize = 512;
const MAX_TRANSACTION_HEX_CHARS: usize = 800_000;
const ENDPOINT_SELECTION_TIMEOUT: Duration = Duration::from_secs(5);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(8);
const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);
const ROUTINE_CONNECT_TIMEOUT: Duration = Duration::from_secs(3);
const ROUTINE_REQUEST_TIMEOUT: Duration = Duration::from_secs(15);
const ROUTINE_OPERATION_BUDGET: Duration = Duration::from_secs(25);
const USER_ACTION_REQUEST_TIMEOUT: Duration = Duration::from_secs(30);
const USER_ACTION_OPERATION_BUDGET: Duration = Duration::from_secs(60);
const PARALLEL_SCRIPT_REQUESTS: usize = 20;
const GATEWAY_BATCH_READS: usize = 40;
const GATEWAY_PARALLEL_BATCHES: usize = 4;
const MAX_TRANSACTION_BYTES: usize = 4_000_000;
const MAX_STATUS_BYTES: usize = 4_096;
const MAX_HEIGHT_BYTES: usize = 32;
const MAX_UTXO_RESPONSE_BYTES: usize = 4_000_000;
const MAX_GATEWAY_BATCH_BYTES: usize = 8_000_000;
const MAX_SCRIPTS_PER_RESOLUTION: usize = 10_000;
const MAX_UTXOS_PER_RESOLUTION: usize = 10_000;
const MAX_BROADCAST_RESPONSE_BYTES: usize = 128;

static ROUTINE_HTTP_CLIENT: OnceLock<Client> = OnceLock::new();
static USER_ACTION_HTTP_CLIENT: OnceLock<Client> = OnceLock::new();
static STANDARD_HTTP_CLIENT: OnceLock<Client> = OnceLock::new();

fn resolver_http_client(
    connect_timeout: Duration,
    request_timeout: Duration,
) -> Result<Client, ResolverError> {
    let shared = if connect_timeout == ROUTINE_CONNECT_TIMEOUT && request_timeout == ROUTINE_REQUEST_TIMEOUT {
        Some(&ROUTINE_HTTP_CLIENT)
    } else if connect_timeout == ROUTINE_CONNECT_TIMEOUT && request_timeout == USER_ACTION_REQUEST_TIMEOUT {
        Some(&USER_ACTION_HTTP_CLIENT)
    } else if connect_timeout == CONNECT_TIMEOUT && request_timeout == REQUEST_TIMEOUT {
        Some(&STANDARD_HTTP_CLIENT)
    } else {
        None
    };
    if let Some(client) = shared.and_then(OnceLock::get) {
        return Ok(client.clone());
    }
    let client = Client::builder()
        .connect_timeout(connect_timeout)
        .timeout(request_timeout)
        .pool_idle_timeout(Duration::from_secs(30))
        .tcp_keepalive(Duration::from_secs(30))
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .map_err(|_| ResolverError::Local)?;
    if let Some(shared) = shared {
        let _ = shared.set(client.clone());
        return Ok(shared.get().unwrap_or(&client).clone());
    }
    Ok(client)
}

enum EndpointSelectionFailure { Unavailable, InvalidResponse }

struct GatewayTransactionRecord {
    raw: Vec<u8>,
    status: StatusResponse,
}

type ScriptUtxos = Vec<(Txid, u32, u64)>;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct GatewayUtxo {
    txid: String,
    vout: u32,
    value: u64,
    height: Option<u32>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TransactionResponse { txid: String, hex: String, status: StatusResponse }

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct GatewayBatchEntry {
    status: u16,
    body: serde_json::Value,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct GatewayBatchResponse {
    results: Vec<GatewayBatchEntry>,
}

struct WalletGatewaySource {
    base: String,
    network: bitcoin::Network,
    expected_genesis: String,
    tip: OnceLock<Result<u64, EndpointSelectionFailure>>,
    transactions: Mutex<BTreeMap<Txid, Arc<Option<GatewayTransactionRecord>>>>,
}

pub struct VoutEsploraResolver {
    client: Client,
    endpoint: String,
    fallback: Option<String>,
    expected_genesis: Option<String>,
    selected_endpoint: OnceLock<Result<String, EndpointSelectionFailure>>,
    selection_gate: Mutex<()>,
    best_chain_blocks: Mutex<BTreeMap<String, bool>>,
    gateway: Option<WalletGatewaySource>,
    deadline: Option<Instant>,
    request_timeout: Duration,
    cancellable: bool,
}

fn primary_endpoint(network: WalletNetwork) -> Result<&'static str, ResolverError> {
    match network {
        WalletNetwork::Regtest => Ok(LOCAL_ESPLORA_API),
        WalletNetwork::Testnet4 => Ok(rgb_endpoints().ok_or(ResolverError::Logic)?.testnet4.primary),
        WalletNetwork::Mainnet => Ok(rgb_endpoints().ok_or(ResolverError::Logic)?.mainnet.primary),
        WalletNetwork::FractalMainnet => Err(ResolverError::Logic),
    }
}

impl VoutEsploraResolver {
    pub fn new(network: WalletNetwork) -> Result<Self, ResolverError> {
        let endpoint = primary_endpoint(network)?;
        Self::with_endpoint(endpoint).map(|resolver| resolver.with_network_candidates(network))
    }

    pub(crate) fn new_for_routine_sync(network: WalletNetwork) -> Result<Self, ResolverError> {
        let endpoint = primary_endpoint(network)?;
        Self::with_limits(
            endpoint,
            ROUTINE_CONNECT_TIMEOUT,
            ROUTINE_REQUEST_TIMEOUT,
            Some(Instant::now() + ROUTINE_OPERATION_BUDGET),
        )
        .map(|resolver| resolver.with_network_candidates(network))
    }

    pub(crate) fn yielding(mut self) -> Self {
        self.cancellable = true;
        self
    }

    pub(crate) fn cancelled(&self) -> bool {
        self.cancellable && crate::routine_rgb_resolution_cancelled()
    }

    pub(crate) fn new_for_user_action(network: WalletNetwork) -> Result<Self, ResolverError> {
        let mut resolver = Self::new(network)?;
        resolver.client = resolver_http_client(ROUTINE_CONNECT_TIMEOUT, USER_ACTION_REQUEST_TIMEOUT)?;
        resolver.request_timeout = USER_ACTION_REQUEST_TIMEOUT;
        resolver.deadline = Some(Instant::now() + USER_ACTION_OPERATION_BUDGET);
        Ok(resolver)
    }

    pub(crate) fn alternate_source(&self) -> Result<Option<Self>, ResolverError> {
        let deadline = match self.deadline {
            Some(deadline) if deadline > Instant::now() => Some(deadline),
            Some(_) => return Ok(None),
            None => None,
        };
        let connect_timeout =
            if self.request_timeout == REQUEST_TIMEOUT { CONNECT_TIMEOUT } else { ROUTINE_CONNECT_TIMEOUT };
        if self.gateway.is_some() {
            let mut resolver =
                Self::with_limits(&self.endpoint, connect_timeout, self.request_timeout, deadline)?;
            resolver.fallback = self.fallback.clone();
            resolver.expected_genesis = self.expected_genesis.clone();
            resolver.cancellable = self.cancellable;
            return Ok(Some(resolver));
        }
        let Some(deadline) = deadline else { return Ok(None); };
        let Some(fallback) = &self.fallback else { return Ok(None); };
        let Some(Ok(selected)) = self.selected_endpoint.get() else { return Ok(None); };
        let alternative = if selected == &self.endpoint { fallback } else { &self.endpoint };
        let mut resolver = Self::with_limits(
            alternative, connect_timeout, self.request_timeout, Some(deadline),
        )?;
        resolver.expected_genesis = self.expected_genesis.clone();
        resolver.cancellable = self.cancellable;
        Ok(Some(resolver))
    }

    pub(crate) fn uses_wallet_gateway(&self) -> bool {
        self.gateway.is_some()
    }

    fn with_network_candidates(mut self, network: WalletNetwork) -> Self {
        let Some(routes) = rgb_endpoints() else { return self; };
        let (source, bitcoin_network) = match network {
            WalletNetwork::Mainnet => (routes.mainnet, bitcoin::Network::Bitcoin),
            WalletNetwork::Testnet4 => (routes.testnet4, bitcoin::Network::Testnet4),
            WalletNetwork::Regtest | WalletNetwork::FractalMainnet => return self,
        };
        let genesis = bitcoin::constants::genesis_block(bitcoin_network).block_hash().to_string();
        self.fallback = Some(source.fallback.to_owned());
        self.expected_genesis = Some(genesis.clone());
        self.gateway = Some(WalletGatewaySource {
            base: source.wallet.to_owned(),
            network: bitcoin_network,
            expected_genesis: genesis,
            tip: OnceLock::new(),
            transactions: Mutex::new(BTreeMap::new()),
        });
        self
    }

    #[cfg(test)]
    fn with_test_wallet_gateway(mut self, endpoint: &str, network: bitcoin::Network) -> Self {
        let genesis = bitcoin::constants::genesis_block(network).block_hash().to_string();
        self.gateway = Some(WalletGatewaySource {
            base: endpoint.trim_end_matches('/').to_owned(),
            network,
            expected_genesis: genesis,
            tip: OnceLock::new(),
            transactions: Mutex::new(BTreeMap::new()),
        });
        self
    }

    #[cfg(test)]
    fn with_test_esplora_pair(mut self, endpoint: &str) -> Self {
        self.endpoint = endpoint.trim_end_matches('/').to_owned();
        self.fallback = None;
        self
    }

    fn selected_endpoint(&self) -> Result<&str, ResolverError> {
        if self.expected_genesis.is_none() { return Ok(&self.endpoint); }
        if let Some(selected) = self.selected_endpoint.get() {
            return Self::selection_outcome(selected);
        }
        if self.cancelled() { return Err(ResolverError::Connectivity); }
        let _gate = self.selection_gate.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some(selected) = self.selected_endpoint.get() {
            return Self::selection_outcome(selected);
        }
        if self.cancelled() { return Err(ResolverError::Connectivity); }
        let Some(outcome) = self.select_endpoint() else {
            return Err(ResolverError::Connectivity);
        };
        let _ = self.selected_endpoint.set(outcome);
        Self::selection_outcome(self.selected_endpoint.get().ok_or(ResolverError::Local)?)
    }

    fn selection_outcome(
        selected: &Result<String, EndpointSelectionFailure>,
    ) -> Result<&str, ResolverError> {
        match selected {
            Ok(endpoint) => Ok(endpoint.as_str()),
            Err(EndpointSelectionFailure::Unavailable) => Err(ResolverError::Connectivity),
            Err(EndpointSelectionFailure::InvalidResponse) => Err(ResolverError::Protocol),
        }
    }

    fn selection_failure(error: &ResolverError) -> EndpointSelectionFailure {
        match adapter_resolver_error(error) {
            crate::RgbAdapterError::TransportUnavailable => EndpointSelectionFailure::Unavailable,
            _ => EndpointSelectionFailure::InvalidResponse,
        }
    }

    fn select_endpoint(&self) -> Option<Result<String, EndpointSelectionFailure>> {
        let timeout = self.deadline.map_or(ENDPOINT_SELECTION_TIMEOUT, |deadline|
            deadline.saturating_duration_since(Instant::now()).min(ENDPOINT_SELECTION_TIMEOUT));
        if timeout.is_zero() {
            return Some(Err(Self::selection_failure(&ResolverError::Connectivity)));
        }
        let Some(expected) = self.expected_genesis.clone() else {
            return Some(Err(Self::selection_failure(&ResolverError::Local)));
        };
        let (sender, receiver) = mpsc::channel();
        for endpoint in std::iter::once(&self.endpoint).chain(self.fallback.iter()) {
            let client = self.client.clone();
            let endpoint = endpoint.clone();
            let expected = expected.clone();
            let sender = sender.clone();
            std::thread::spawn(move || {
                let result = (|| {
                    let response = client.get(format!("{endpoint}/block-height/0"))
                        .timeout(timeout).send().map_err(|_| ResolverError::Connectivity)?;
                    if edge_challenged(&response) {
                        crate::integration::line(&format!(
                            "VOUT_RGB_READ route=genesis source={} failure=edge_challenge status={}",
                            source_label(&endpoint), response.status().as_u16()
                        ));
                        return Err(ResolverError::Connectivity);
                    }
                    require_success(&response)?;
                    let body = read_bounded(response, MAX_BROADCAST_RESPONSE_BYTES)?;
                    if std::str::from_utf8(&body).map_err(|_| ResolverError::Protocol)?.trim() != expected {
                        return Err(ResolverError::Protocol);
                    }
                    Ok(endpoint)
                })();
                let _ = sender.send(result);
            });
        }
        drop(sender);
        let deadline = Instant::now() + timeout;
        let mut failure = ResolverError::Connectivity;
        let mut outstanding = 1 + usize::from(self.fallback.is_some());
        while outstanding > 0 {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() { break; }
            let step = if self.cancellable { remaining.min(YIELD_POLL_INTERVAL) } else { remaining };
            match receiver.recv_timeout(step) {
                Ok(Ok(endpoint)) => return Some(Ok(endpoint)),
                Ok(Err(error)) => {
                    if !matches!(error, ResolverError::Connectivity) { failure = error; }
                    outstanding -= 1;
                }
                Err(mpsc::RecvTimeoutError::Timeout) => {
                    if self.cancelled() { return None; }
                }
                Err(mpsc::RecvTimeoutError::Disconnected) => break,
            }
        }
        Some(Err(Self::selection_failure(&failure)))
    }

    fn broadcast_endpoint(&self) -> Result<&str, ResolverError> {
        let selected = self.selected_endpoint()?;
        if let Some(routes) = rgb_endpoints() {
            for source in [routes.mainnet, routes.testnet4] {
                if selected == source.primary || selected == source.fallback {
                    return Ok(source.broadcast);
                }
            }
        }
        match selected {
            LOCAL_ESPLORA_API => Ok(LOCAL_ESPLORA_API),
            #[cfg(any(test, feature = "deterministic-test-resolver"))]
            endpoint if endpoint.starts_with("http://127.0.0.1:") || endpoint.starts_with("http://[::1]:") => Ok(endpoint),
            _ => Err(ResolverError::Local),
        }
    }

    fn with_endpoint(endpoint: &str) -> Result<Self, ResolverError> {
        Self::with_limits(endpoint, CONNECT_TIMEOUT, REQUEST_TIMEOUT, None)
    }

    fn with_limits(
        endpoint: &str,
        connect_timeout: Duration,
        request_timeout: Duration,
        deadline: Option<Instant>,
    ) -> Result<Self, ResolverError> {
        let client = resolver_http_client(connect_timeout, request_timeout)?;
        Ok(Self {
            client,
            endpoint: endpoint.trim_end_matches('/').to_owned(),
            fallback: None,
            expected_genesis: None,
            selected_endpoint: OnceLock::new(),
            selection_gate: Mutex::new(()),
            best_chain_blocks: Mutex::new(BTreeMap::new()),
            gateway: None,
            deadline,
            request_timeout,
            cancellable: false,
        })
    }

    #[cfg(any(test, feature = "deterministic-test-resolver"))]
    pub(crate) fn with_deterministic_test_endpoint(endpoint: &str) -> Result<Self, ResolverError> {
        let endpoint = endpoint.trim_end_matches('/');
        let port = endpoint
            .strip_prefix("http://127.0.0.1:")
            .or_else(|| endpoint.strip_prefix("http://[::1]:"))
            .ok_or(ResolverError::Local)?;
        if port.parse::<u16>().ok().filter(|port| *port != 0).is_none() {
            return Err(ResolverError::Local);
        }
        Self::with_endpoint(endpoint)
    }

    fn get_bounded(
        &self,
        path: &str,
        max_bytes: usize,
        allow_not_found: bool,
    ) -> Result<Option<Vec<u8>>, ResolverError> {
        let endpoint = self.selected_endpoint()?;
        self.bounded_get(endpoint, path, max_bytes, allow_not_found)
    }

    fn bounded_get(
        &self,
        base: &str,
        path: &str,
        max_bytes: usize,
        allow_not_found: bool,
    ) -> Result<Option<Vec<u8>>, ResolverError> {
        self.bounded_request(base, path, None, max_bytes, allow_not_found)
    }

    fn bounded_request(
        &self,
        base: &str,
        path: &str,
        body: Option<String>,
        max_bytes: usize,
        allow_not_found: bool,
    ) -> Result<Option<Vec<u8>>, ResolverError> {
        let started = Instant::now();
        if self.deadline.is_some_and(|deadline| Instant::now() >= deadline) || self.cancelled() {
            return Err(ResolverError::Connectivity);
        }
        let timeout = match self.deadline {
            Some(deadline) => {
                let remaining = deadline.saturating_duration_since(Instant::now());
                if remaining.is_zero() { return Err(ResolverError::Connectivity); }
                Some(remaining.min(self.request_timeout))
            }
            None => None,
        };
        let url = format!("{base}{path}");
        let result = if self.cancellable {
            yielding_bounded_get(self.client.clone(), url, body, timeout, max_bytes, allow_not_found)
        } else {
            perform_bounded_request(&self.client, url, body, timeout, max_bytes, allow_not_found)
        };
        result.map_err(|failure| {
            self.log_read_failure(path, base, failure.category, failure.status, started);
            failure.error
        })
    }

    fn log_read_failure(&self, path: &str, endpoint: &str, failure: &str, status: u16, started: Instant) {
        let route = if path.starts_with("/scripthash/") || path.ends_with("/utxo") { "script_utxos" }
            else if path == "/blocks/tip/height" || path == "/tip" { "tip_height" }
            else if path.ends_with("/status") { "tx_status" }
            else if path.ends_with("/raw") { "tx_raw" }
            else if path.contains("/outspend/") { "outspend" }
            else if path.starts_with("/tx/") { "tx" }
            else { "other" };
        crate::integration::line(&format!(
            "VOUT_RGB_READ route={route} source={} failure={failure} status={status} elapsed_ms={}",
            source_label(endpoint), started.elapsed().as_millis()
        ));
    }

    fn gateway_get(
        &self,
        gateway: &WalletGatewaySource,
        path: &str,
        max_bytes: usize,
        allow_not_found: bool,
    ) -> Result<Option<Vec<u8>>, ResolverError> {
        if path != "/tip" {
            self.gateway_tip_height(gateway)?;
        }
        self.bounded_get(&gateway.base, path, max_bytes, allow_not_found)
    }

    fn gateway_tip_height(&self, gateway: &WalletGatewaySource) -> Result<u64, ResolverError> {
        match gateway.tip.get_or_init(|| (|| {
            #[derive(Deserialize)]
            #[serde(deny_unknown_fields)]
            struct TipResponse { height: u32, hash: String, genesis: String }
            let bytes = self.gateway_get(gateway, "/tip", MAX_GATEWAY_TIP_BYTES, false)?
                .ok_or(ResolverError::Protocol)?;
            let tip: TipResponse = serde_json::from_slice(&bytes).map_err(|_| ResolverError::Protocol)?;
            if tip.genesis != gateway.expected_genesis
                || BlockHash::from_str(&tip.hash).map_err(|_| ResolverError::Protocol)?.to_string() != tip.hash
                || tip.height == 0
            {
                return Err(ResolverError::Protocol);
            }
            Ok(u64::from(tip.height))
        })().map_err(|error| match adapter_resolver_error(&error) {
            crate::RgbAdapterError::TransportUnavailable => EndpointSelectionFailure::Unavailable,
            _ => EndpointSelectionFailure::InvalidResponse,
        })) {
            Ok(height) => Ok(*height),
            Err(EndpointSelectionFailure::Unavailable) => Err(ResolverError::Connectivity),
            Err(EndpointSelectionFailure::InvalidResponse) => Err(ResolverError::Protocol),
        }
    }

    fn gateway_transaction(
        &self,
        gateway: &WalletGatewaySource,
        txid: Txid,
    ) -> Result<Arc<Option<GatewayTransactionRecord>>, ResolverError> {
        if let Some(record) = gateway.transactions.lock().map_err(|_| ResolverError::Local)?.get(&txid) {
            return Ok(Arc::clone(record));
        }
        let body = match self.gateway_get(gateway, &format!("/tx/{txid}"), MAX_TRANSACTION_BYTES, true)? {
            None => None,
            Some(bytes) => Some(serde_json::from_slice(&bytes).map_err(|_| ResolverError::Protocol)?),
        };
        let record = Arc::new(Self::transaction_record(txid, body)?);
        gateway.transactions.lock().map_err(|_| ResolverError::Local)?.insert(txid, Arc::clone(&record));
        Ok(record)
    }

    fn public_raw_transaction(&self, txid: Txid) -> Result<Option<Vec<u8>>, ResolverError> {
        let started = Instant::now();
        let result = self
            .get_bounded(&format!("/tx/{txid}/raw"), MAX_TRANSACTION_BYTES, true)
            .and_then(|raw| match raw {
                Some(raw) => {
                    let transaction =
                        Tx::consensus_deserialize(raw.as_slice()).map_err(|_| ResolverError::Protocol)?;
                    if transaction.txid() != txid {
                        return Err(ResolverError::Protocol);
                    }
                    Ok(Some(raw))
                }
                None => Ok(None),
            });
        let outcome = match &result {
            Ok(Some(_)) => "recovered",
            Ok(None) => "absent",
            Err(ResolverError::Protocol) => "invalid",
            Err(_) => "failed",
        };
        crate::integration::line(&format!(
            "VOUT_RGB_READ route=tx_raw source=esplora fallback_from=gateway outcome={outcome} elapsed_ms={}",
            started.elapsed().as_millis()
        ));
        result
    }

    fn transaction_record(
        txid: Txid,
        body: Option<TransactionResponse>,
    ) -> Result<Option<GatewayTransactionRecord>, ResolverError> {
        let Some(response) = body else { return Ok(None) };
        if response.txid != txid.to_string() || response.hex.len() > MAX_TRANSACTION_HEX_CHARS {
            return Err(ResolverError::Protocol);
        }
        let raw = decode_hex(&response.hex).ok_or(ResolverError::Protocol)?;
        let transaction = Tx::consensus_deserialize(raw.as_slice()).map_err(|_| ResolverError::Protocol)?;
        if transaction.txid() != txid {
            return Err(ResolverError::Protocol);
        }
        canonical_witness_status(&response.status)?;
        Ok(Some(GatewayTransactionRecord { raw, status: response.status }))
    }

    pub(crate) fn prefetch_witness_transactions(
        &self,
        witnesses: &BTreeMap<Txid, WitnessStatus>,
        min_conformations: u32,
    ) {
        let Some(gateway) = &self.gateway else { return };
        let Ok(tip) = self.gateway_tip_height(gateway) else { return };
        let Ok(memo) = gateway.transactions.lock() else { return };
        let wanted = witnesses
            .iter()
            .filter(|&(txid, status)| {
                !memo.contains_key(txid)
                    && !matches!(status, WitnessStatus::Mined(height)
                        if tip.saturating_sub(height.get()) > u64::from(min_conformations))
            })
            .map(|(txid, _)| *txid)
            .collect::<Vec<_>>();
        drop(memo);
        if wanted.len() < 2 {
            return;
        }
        let chunks = wanted.chunks(GATEWAY_BATCH_READS).map(<[Txid]>::to_vec).collect::<Vec<_>>();
        let started = Instant::now();
        let Ok(answers) = parallel_batches(&chunks, GATEWAY_PARALLEL_BATCHES, |chunk| {
            let body = serde_json::json!({
                "reads": chunk.iter()
                    .map(|txid| serde_json::json!({ "kind": "tx", "txid": txid.to_string() }))
                    .collect::<Vec<_>>(),
            }).to_string();
            let Some(bytes) = self
                .bounded_request(&gateway.base, "/batch", Some(body), MAX_GATEWAY_BATCH_BYTES, false)?
            else {
                return Ok(Vec::new());
            };
            let response: GatewayBatchResponse =
                serde_json::from_slice(&bytes).map_err(|_| ResolverError::Protocol)?;
            if response.results.len() != chunk.len() { return Err(ResolverError::Protocol); }
            let mut records = Vec::with_capacity(chunk.len());
            for (txid, entry) in chunk.iter().zip(response.results) {
                let body = match entry.status {
                    200 => Some(serde_json::from_value(entry.body).map_err(|_| ResolverError::Protocol)?),
                    404 => None,
                    _ => continue,
                };
                records.push((*txid, Self::transaction_record(*txid, body)?));
            }
            Ok(records)
        }) else { return };
        let Ok(mut memo) = gateway.transactions.lock() else { return };
        let mut warmed = 0_usize;
        for (txid, record) in answers.into_iter().flatten() {
            memo.entry(txid).or_insert_with(|| Arc::new(record));
            warmed += 1;
        }
        eprintln!(
            "VOUT_RGB_SYNC stage=witness_prefetch witnesses={warmed} batches={} elapsed_ms={}",
            chunks.len(), started.elapsed().as_millis()
        );
    }

    fn status(&self, txid: Txid) -> Result<StatusResponse, ResolverError> {
        if let Some(gateway) = &self.gateway {
            return Ok(match self.gateway_transaction(gateway, txid)?.as_ref() {
                Some(record) => record.status.clone(),
                None => StatusResponse { confirmed: false, block_height: None, block_hash: None, block_time: None },
            });
        }
        let bytes = self
            .get_bounded(&format!("/tx/{txid}/status"), MAX_STATUS_BYTES, false)?
            .ok_or(ResolverError::Protocol)?;
        let status: StatusResponse = serde_json::from_slice(&bytes).map_err(|_| ResolverError::Protocol)?;
        let WitnessStatus::Mined(height) = canonical_witness_status(&status)? else { return Ok(status) };
        let block_hash = status.block_hash.as_deref().ok_or(ResolverError::Protocol)?;
        if self.block_in_best_chain(block_hash, height.get())? {
            return Ok(status);
        }
        Ok(StatusResponse { confirmed: false, block_height: None, block_hash: None, block_time: None })
    }

    fn block_in_best_chain(&self, block_hash: &str, height: u64) -> Result<bool, ResolverError> {
        #[derive(Deserialize)]
        struct BlockStatus { in_best_chain: bool, height: Option<u64> }
        if let Some(known) = self.best_chain_blocks.lock().map_err(|_| ResolverError::Local)?.get(block_hash) {
            return Ok(*known);
        }
        let bytes = self
            .get_bounded(&format!("/block/{block_hash}/status"), MAX_STATUS_BYTES, false)?
            .ok_or(ResolverError::Protocol)?;
        let block: BlockStatus = serde_json::from_slice(&bytes).map_err(|_| ResolverError::Protocol)?;
        if block.in_best_chain && block.height != Some(height) {
            return Err(ResolverError::Protocol);
        }
        self.best_chain_blocks
            .lock()
            .map_err(|_| ResolverError::Local)?
            .insert(block_hash.to_owned(), block.in_best_chain);
        Ok(block.in_best_chain)
    }

    fn gateway_address(gateway: &WalletGatewaySource, script: &ScriptPubkey) -> Result<String, ResolverError> {
        bitcoin::Address::from_script(bitcoin::Script::from_bytes(script.as_slice()), gateway.network)
            .map(|address| address.to_string())
            .map_err(|_| ResolverError::Protocol)
    }

    fn canonical_utxos(listed: Vec<GatewayUtxo>) -> Result<Vec<(Txid, u32, u64)>, ResolverError> {
        listed.into_iter().map(|utxo| {
            if utxo.height == Some(0) { return Err(ResolverError::Protocol); }
            let txid = Txid::from_str(&utxo.txid).map_err(|_| ResolverError::Protocol)?;
            if txid.to_string() != utxo.txid { return Err(ResolverError::Protocol); }
            Ok((txid, utxo.vout, utxo.value))
        }).collect()
    }

    fn gateway_script_utxos(
        &self,
        gateway: &WalletGatewaySource,
        scripts: &[(Terminal, ScriptPubkey)],
    ) -> Result<Option<Vec<ScriptUtxos>>, ResolverError> {
        self.gateway_tip_height(gateway)?;
        let addresses = scripts.iter()
            .map(|(_, script)| Self::gateway_address(gateway, script))
            .collect::<Result<Vec<_>, _>>()?;
        let chunks = addresses.chunks(GATEWAY_BATCH_READS).map(<[String]>::to_vec).collect::<Vec<_>>();
        let answers = parallel_batches(&chunks, GATEWAY_PARALLEL_BATCHES, |chunk| {
            let body = serde_json::json!({
                "reads": chunk.iter()
                    .map(|address| serde_json::json!({ "kind": "utxo", "address": address }))
                    .collect::<Vec<_>>(),
            }).to_string();
            let Some(bytes) = self
                .bounded_request(&gateway.base, "/batch", Some(body), MAX_GATEWAY_BATCH_BYTES, false)?
            else {
                return Ok(None);
            };
            let response: GatewayBatchResponse =
                serde_json::from_slice(&bytes).map_err(|_| ResolverError::Protocol)?;
            if response.results.len() != chunk.len() { return Err(ResolverError::Protocol); }
            if response.results.iter().any(|entry| entry.status == 503
                && entry.body.get("error") == Some(&serde_json::json!("batch_budget_exhausted"))) {
                return Ok(None);
            }
            response.results.into_iter().map(|entry| {
                if entry.status != 200 { return Err(ResolverError::Connectivity); }
                let listed: Vec<GatewayUtxo> =
                    serde_json::from_value(entry.body).map_err(|_| ResolverError::Protocol)?;
                Self::canonical_utxos(listed)
            }).collect::<Result<Vec<_>, _>>().map(Some)
        })?;
        if answers.iter().any(Option::is_none) {
            return Ok(None);
        }
        Ok(Some(answers.into_iter().flatten().flatten().collect()))
    }

    fn script_utxos(&self, script: &ScriptPubkey) -> Result<Vec<(Txid, u32, u64)>, ResolverError> {
        if let Some(gateway) = &self.gateway {
            let address = Self::gateway_address(gateway, script)?;
            let bytes = self
                .gateway_get(gateway, &format!("/address/{address}/utxo"), MAX_UTXO_RESPONSE_BYTES, false)?
                .ok_or(ResolverError::Protocol)?;
            let listed: Vec<GatewayUtxo> =
                serde_json::from_slice(&bytes).map_err(|_| ResolverError::Protocol)?;
            return Self::canonical_utxos(listed);
        }
        let script_hash = Sha256::digest(script.as_slice());
        let path = format!("/scripthash/{}/utxo", script_hash.to_lower_hex_string());
        let bytes = self
            .get_bounded(&path, MAX_UTXO_RESPONSE_BYTES, false)?
            .ok_or(ResolverError::Protocol)?;
        let response: Vec<UtxoResponse> =
            serde_json::from_slice(&bytes).map_err(|_| ResolverError::Protocol)?;
        response.into_iter().map(canonical_utxo).collect()
    }

    pub(crate) fn confirmed_unspent_height(&self, outpoint: Outpoint) -> Result<Option<u32>, ResolverError> {
        let WitnessStatus::Mined(height) = canonical_witness_status(&self.status(outpoint.txid)?)? else {
            return Ok(None);
        };
        let height = u32::try_from(height.get()).map_err(|_| ResolverError::Protocol)?;
        if let Some(gateway) = &self.gateway {
            let record = self.gateway_transaction(gateway, outpoint.txid)?;
            let Some(record) = record.as_ref() else { return Ok(None); };
            let transaction = Tx::consensus_deserialize(record.raw.as_slice()).map_err(|_| ResolverError::Protocol)?;
            let Some(output) = transaction.outputs.get(outpoint.vout.into_usize()) else {
                return Err(ResolverError::Protocol);
            };
            let unspent = self.script_utxos(&output.script_pubkey)?.into_iter()
                .any(|(txid, vout, _)| txid == outpoint.txid && vout == outpoint.vout.into_u32());
            return Ok(unspent.then_some(height));
        }
        #[derive(Deserialize)]
        struct Outspend { spent: bool }
        let bytes = self.get_bounded(&format!("/tx/{}/outspend/{}", outpoint.txid, outpoint.vout), MAX_STATUS_BYTES, false)?
            .ok_or(ResolverError::Protocol)?;
        let response: Outspend = serde_json::from_slice(&bytes).map_err(|_| ResolverError::Protocol)?;
        if response.spent { return Ok(None); }
        Ok(Some(height))
    }

    pub(crate) fn first_confirmed_unspent(
        &self,
        outpoints: &[Outpoint],
    ) -> Result<Option<(usize, u32)>, ResolverError> {
        let scan = |resolver: &Self| -> Result<Option<(usize, u32)>, ResolverError> {
            for (index, outpoint) in outpoints.iter().enumerate() {
                if let Some(height) = resolver.confirmed_unspent_height(*outpoint)? {
                    return Ok(Some((index, height)));
                }
            }
            Ok(None)
        };
        match scan(self) {
            Err(error) if adapter_resolver_error(&error) == crate::RgbAdapterError::TransportUnavailable => {
                let Some(alternate) = self.alternate_source()? else { return Err(error) };
                crate::integration::line("VOUT_RGB_ISSUANCE stage=seal_check_alternate_started");
                scan(&alternate)
            }
            observed => observed,
        }
    }

    pub(crate) fn confirmed_transaction_block(&self, txid: Txid) -> Result<Option<(u32, BlockHash)>, ResolverError> {
        let status = self.status(txid)?;
        let WitnessStatus::Mined(height) = canonical_witness_status(&status)? else {
            return Ok(None);
        };
        let hash = BlockHash::from_str(status.block_hash.as_deref().ok_or(ResolverError::Protocol)?)
            .map_err(|_| ResolverError::Protocol)?;
        Ok(Some((u32::try_from(height.get()).map_err(|_| ResolverError::Protocol)?, hash)))
    }
}

impl Resolver for VoutEsploraResolver {
    fn resolve_tx(&self, txid: Txid) -> Result<Option<UnsignedTx>, ResolverError> {
        let raw = match &self.gateway {
            Some(gateway) => match self.gateway_transaction(gateway, txid) {
                Ok(record) => match record.as_ref() {
                    Some(record) => record.raw.clone(),
                    None => return Ok(None),
                },
                Err(ResolverError::Connectivity | ResolverError::ServerSide(_)) => {
                    match self.public_raw_transaction(txid)? {
                        Some(raw) => raw,
                        None => return Ok(None),
                    }
                }
                Err(error) => return Err(error),
            },
            None => match self.get_bounded(&format!("/tx/{txid}/raw"), MAX_TRANSACTION_BYTES, true)? {
                Some(raw) => raw,
                None => return Ok(None),
            },
        };
        let transaction = Tx::consensus_deserialize(raw).map_err(|_| ResolverError::Protocol)?;
        if transaction.txid() != txid {
            return Err(ResolverError::Protocol);
        }
        Ok(Some(UnsignedTx::with_sigs_removed(transaction)))
    }

    fn resolve_tx_status(&self, txid: Txid) -> Result<WitnessStatus, ResolverError> {
        canonical_witness_status(&self.status(txid)?)
    }

    fn resolve_utxos(
        &self,
        iter: impl IntoIterator<Item = (Terminal, ScriptPubkey)>,
    ) -> impl Iterator<Item = Result<Utxo, ResolverError>> {
        let resolved = (|| {
            let started = Instant::now();
            let mut resolved = Vec::new();
            let mut seen = BTreeSet::new();
            let scripts = iter.into_iter().collect::<Vec<_>>();
            if scripts.len() > MAX_SCRIPTS_PER_RESOLUTION {
                return Err(ResolverError::Protocol);
            }
            let batched = match &self.gateway {
                Some(gateway) => self.gateway_script_utxos(gateway, &scripts)?,
                None => None,
            };
            let responses = match batched {
                Some(lists) => scripts.iter().map(|(terminal, _)| *terminal)
                    .zip(lists)
                    .collect::<Vec<_>>(),
                None => {
                    let next = AtomicUsize::new(0);
                    let failed = AtomicBool::new(false);
                    let mut completed = std::thread::scope(|scope| {
                        let handles = (0..scripts.len().min(PARALLEL_SCRIPT_REQUESTS)).map(|_| scope.spawn(|| {
                            let mut completed = Vec::new();
                            while !failed.load(Ordering::Relaxed) {
                                let index = next.fetch_add(1, Ordering::Relaxed);
                                let Some((terminal, script)) = scripts.get(index) else { break; };
                                match self.script_utxos(script) {
                                    Ok(utxos) => completed.push((index, *terminal, utxos)),
                                    Err(error) => { failed.store(true, Ordering::Relaxed); return Err(error); }
                                }
                            }
                            Ok(completed)
                        })).collect::<Vec<_>>();
                        handles.into_iter().map(|handle| handle.join().map_err(|_| ResolverError::Local)?)
                            .collect::<Result<Vec<_>, ResolverError>>()
                            .map(|groups| groups.into_iter().flatten().collect::<Vec<_>>())
                    })?;
                    completed.sort_by_key(|(index, _, _)| *index);
                    completed.into_iter().map(|(_, terminal, utxos)| (terminal, utxos)).collect()
                }
            };
            for (terminal, utxos) in responses {
                if resolved.len().saturating_add(utxos.len()) > MAX_UTXOS_PER_RESOLUTION {
                    return Err(ResolverError::Protocol);
                }
                for (txid, vout, value) in utxos {
                    if !seen.insert((txid, vout)) {
                        return Err(ResolverError::Protocol);
                    }
                    resolved.push(Utxo {
                        outpoint: Outpoint::new(txid, Vout::from_u32(vout)),
                        value: Sats::from_sats(value),
                        terminal,
                    });
                }
            }
            eprintln!("VOUT_RGB_SYNC stage=script_window_finished elapsed_ms={}", started.elapsed().as_millis());
            Ok(resolved)
        })();
        match resolved {
            Ok(utxos) => utxos.into_iter().map(Ok).collect::<Vec<_>>(),
            Err(error) => vec![Err(error)],
        }
        .into_iter()
    }

    fn last_block_height(&self) -> Result<u64, ResolverError> {
        if let Some(gateway) = &self.gateway {
            return self.gateway_tip_height(gateway);
        }
        let bytes = self
            .get_bounded("/blocks/tip/height", MAX_HEIGHT_BYTES, false)?
            .ok_or(ResolverError::Protocol)?;
        let height = std::str::from_utf8(&bytes)
            .map_err(|_| ResolverError::Protocol)?
            .trim()
            .parse::<u32>()
            .map_err(|_| ResolverError::Protocol)?;
        Ok(u64::from(height))
    }

    fn broadcast(&self, tx: &Tx) -> Result<(), ResolverError> {
        let expected_txid = tx.txid();
        let response = self
            .client
            .post(format!("{}/tx", self.broadcast_endpoint()?))
            .header(reqwest::header::CONTENT_TYPE, "text/plain")
            .body(format!("{tx:x}"))
            .send()
            .map_err(|_| ResolverError::Connectivity)?;
        require_success(&response)?;
        let bytes = read_bounded(response, MAX_BROADCAST_RESPONSE_BYTES)?;
        let returned = std::str::from_utf8(&bytes)
            .map_err(|_| ResolverError::Protocol)?
            .trim();
        let returned_txid = Txid::from_str(returned).map_err(|_| ResolverError::Protocol)?;
        if returned_txid != expected_txid || returned_txid.to_string() != returned {
            return Err(ResolverError::Protocol);
        }
        Ok(())
    }
}

fn source_label(endpoint: &str) -> &'static str {
    if let Some(routes) = rgb_endpoints() {
        for source in [routes.mainnet, routes.testnet4] {
            if endpoint == source.primary { return "primary"; }
            if endpoint == source.fallback { return "fallback"; }
            if endpoint == source.wallet { return "gateway"; }
        }
    }
    "local"
}

fn edge_challenged(response: &Response) -> bool {
    vout_domain::is_edge_challenge(response.status().as_u16(), |name| {
        response.headers().get(name).map(|value| value.to_str().unwrap_or(""))
    })
}

fn require_success(response: &Response) -> Result<(), ResolverError> {
    if response.status() == StatusCode::OK {
        return Ok(());
    }
    Err(ResolverError::ServerSide(format!(
        "HTTP {}",
        response.status().as_u16()
    )))
}

struct ReadFailure {
    category: &'static str,
    status: u16,
    error: ResolverError,
}

fn parallel_batches<T: Sync, R: Send>(
    items: &[T],
    limit: usize,
    operation: impl Fn(&T) -> Result<R, ResolverError> + Sync,
) -> Result<Vec<R>, ResolverError> {
    if items.is_empty() {
        return Ok(Vec::new());
    }
    let next = AtomicUsize::new(0);
    let failed = AtomicBool::new(false);
    let mut completed = std::thread::scope(|scope| {
        let handles = (0..items.len().min(limit.max(1))).map(|_| scope.spawn(|| {
            let mut completed = Vec::new();
            while !failed.load(Ordering::Relaxed) {
                let index = next.fetch_add(1, Ordering::Relaxed);
                let Some(item) = items.get(index) else { break; };
                match operation(item) {
                    Ok(result) => completed.push((index, result)),
                    Err(error) => { failed.store(true, Ordering::Relaxed); return Err(error); }
                }
            }
            Ok(completed)
        })).collect::<Vec<_>>();
        handles.into_iter().map(|handle| handle.join().map_err(|_| ResolverError::Local)?)
            .collect::<Result<Vec<_>, ResolverError>>()
            .map(|groups| groups.into_iter().flatten().collect::<Vec<_>>())
    })?;
    completed.sort_by_key(|(index, _)| *index);
    Ok(completed.into_iter().map(|(_, result)| result).collect())
}

fn perform_bounded_request(
    client: &Client,
    url: String,
    body: Option<String>,
    timeout: Option<Duration>,
    max_bytes: usize,
    allow_not_found: bool,
) -> Result<Option<Vec<u8>>, ReadFailure> {
    let allow_absent_route = body.is_some();
    let mut request = match body {
        Some(body) => client
            .post(url)
            .header(reqwest::header::CONTENT_TYPE, "application/json")
            .body(body),
        None => client.get(url),
    };
    if let Some(timeout) = timeout {
        request = request.timeout(timeout);
    }
    let response = request.send().map_err(|error| ReadFailure {
        category: if error.is_timeout() { "timeout" } else { "transport" },
        status: 0,
        error: ResolverError::Connectivity,
    })?;
    let status = response.status().as_u16();
    if edge_challenged(&response) {
        return Err(ReadFailure { category: "edge_challenge", status, error: ResolverError::Connectivity });
    }
    if (allow_not_found && response.status() == StatusCode::NOT_FOUND)
        || (allow_absent_route
            && matches!(response.status(), StatusCode::NOT_FOUND | StatusCode::METHOD_NOT_ALLOWED))
    {
        return Ok(None);
    }
    require_success(&response).map_err(|error| ReadFailure { category: "http", status, error })?;
    read_bounded(response, max_bytes)
        .map(Some)
        .map_err(|error| ReadFailure { category: "body", status: 0, error })
}

const YIELD_POLL_INTERVAL: Duration = Duration::from_millis(100);

fn yielding_bounded_get(
    client: Client,
    url: String,
    body: Option<String>,
    timeout: Option<Duration>,
    max_bytes: usize,
    allow_not_found: bool,
) -> Result<Option<Vec<u8>>, ReadFailure> {
    let yielded = || ReadFailure { category: "yielded", status: 0, error: ResolverError::Connectivity };
    let (sender, receiver) = mpsc::channel();
    std::thread::Builder::new()
        .name("vout-rgb-read".to_owned())
        .spawn(move || {
            let _ = sender.send(perform_bounded_request(&client, url, body, timeout, max_bytes, allow_not_found));
        })
        .map_err(|_| ReadFailure { category: "transport", status: 0, error: ResolverError::Local })?;
    loop {
        match receiver.recv_timeout(YIELD_POLL_INTERVAL) {
            Ok(result) => return result,
            Err(mpsc::RecvTimeoutError::Timeout) => {
                if crate::routine_rgb_resolution_cancelled() {
                    return Err(yielded());
                }
            }
            Err(mpsc::RecvTimeoutError::Disconnected) => return Err(yielded()),
        }
    }
}

fn read_bounded(response: Response, max_bytes: usize) -> Result<Vec<u8>, ResolverError> {
    if response
        .content_length()
        .is_some_and(|length| length > max_bytes as u64)
    {
        return Err(ResolverError::Protocol);
    }
    let take_limit = u64::try_from(max_bytes)
        .map_err(|_| ResolverError::Local)?
        .saturating_add(1);
    let mut bytes = Vec::with_capacity(max_bytes.min(16 * 1024));
    response
        .take(take_limit)
        .read_to_end(&mut bytes)
        .map_err(|_| ResolverError::Connectivity)?;
    if bytes.len() > max_bytes {
        return Err(ResolverError::Protocol);
    }
    Ok(bytes)
}

fn canonical_witness_status(status: &StatusResponse) -> Result<WitnessStatus, ResolverError> {
    if !status.confirmed {
        if status.block_height.is_some()
            || status.block_hash.is_some()
            || status.block_time.is_some()
        {
            return Err(ResolverError::Protocol);
        }
        return Ok(WitnessStatus::Tentative);
    }
    let height = status.block_height.ok_or(ResolverError::Protocol)?;
    let block_hash = status
        .block_hash
        .as_deref()
        .ok_or(ResolverError::Protocol)?;
    let parsed_hash = BlockHash::from_str(block_hash).map_err(|_| ResolverError::Protocol)?;
    if parsed_hash.to_string() != block_hash || status.block_time.is_none() {
        return Err(ResolverError::Protocol);
    }
    Ok(match NonZeroU64::new(u64::from(height)) {
        Some(height) => WitnessStatus::Mined(height),
        None => WitnessStatus::Genesis,
    })
}

fn canonical_utxo(response: UtxoResponse) -> Result<(Txid, u32, u64), ResolverError> {
    canonical_witness_status(&response.status)?;
    let txid = Txid::from_str(&response.txid).map_err(|_| ResolverError::Protocol)?;
    if txid.to_string() != response.txid {
        return Err(ResolverError::Protocol);
    }
    Ok((txid, response.vout, response.value))
}

fn decode_hex(text: &str) -> Option<Vec<u8>> {
    if text.len() % 2 != 0 {
        return None;
    }
    text.as_bytes()
        .chunks_exact(2)
        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).ok()?, 16).ok())
        .collect()
}


#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct StatusResponse {
    confirmed: bool,
    block_height: Option<u32>,
    block_hash: Option<String>,
    block_time: Option<u64>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct UtxoResponse {
    txid: String,
    vout: u32,
    value: u64,
    status: StatusResponse,
}

#[cfg(test)]
mod tests {
    use std::io::{Read as _, Write as _};
    use std::net::TcpListener;
    use std::thread;
    use std::thread::JoinHandle;

    use bpstd::{ConsensusEncode, Keychain, NormalIndex};

    use super::*;

    fn block_hash(byte: &str) -> String {
        byte.repeat(64)
    }

    #[test]
    fn gateway_broadcast_keeps_the_verified_network_without_changing_read_affinity() {
        for (network, sources) in [
            (WalletNetwork::Mainnet, [
                (rgb_endpoints().unwrap().mainnet.primary, "https://bitcoin.example/mainnet"),
                (rgb_endpoints().unwrap().mainnet.fallback, "https://bitcoin.example/mainnet"),
            ]),
            (WalletNetwork::Testnet4, [
                (rgb_endpoints().unwrap().testnet4.primary, "https://bitcoin.example/testnet4"),
                (rgb_endpoints().unwrap().testnet4.fallback, "https://bitcoin.example/testnet4"),
            ]),
        ] {
            for (read_endpoint, broadcast_endpoint) in sources {
                let resolver = VoutEsploraResolver::new(network).expect("resolver");
                assert!(resolver.endpoint.starts_with("https://bitcoin.example/"));
                assert!(read_endpoint == resolver.endpoint || Some(read_endpoint) == resolver.fallback.as_deref());
                assert!(resolver.selected_endpoint.set(Ok(read_endpoint.to_owned())).is_ok());
                assert_eq!(resolver.broadcast_endpoint().unwrap(), broadcast_endpoint);
                assert_eq!(resolver.selected_endpoint().unwrap(), read_endpoint);
            }
        }
        let local = VoutEsploraResolver::new(WalletNetwork::Regtest).expect("local resolver");
        assert_eq!(local.broadcast_endpoint().unwrap(), LOCAL_ESPLORA_API);
    }

    #[test]
    fn a_slow_script_does_not_block_the_next_available_worker() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("listener");
        let endpoint = format!("http://{}", listener.local_addr().unwrap());
        let (release_first, first_released) = mpsc::channel();
        let (next_started, next_observed) = mpsc::channel();
        let server = thread::spawn(move || {
            let (mut first, _) = listener.accept().unwrap();
            let held = thread::spawn(move || {
                let mut request = [0_u8; 4096];
                let _read = first.read(&mut request).expect("request is readable");
                first_released.recv_timeout(Duration::from_secs(20)).expect("first released");
                first.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n[]").unwrap();
            });
            for index in 1..=PARALLEL_SCRIPT_REQUESTS {
                let (mut stream, _) = listener.accept().unwrap();
                let mut request = [0_u8; 4096];
                let _read = stream.read(&mut request).expect("request is readable");
                if index == PARALLEL_SCRIPT_REQUESTS { next_started.send(()).unwrap(); }
                stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n[]").unwrap();
            }
            held.join().unwrap();
        });
        let worker = thread::spawn(move || {
            let resolver = VoutEsploraResolver::with_endpoint(&endpoint).unwrap();
            resolver.resolve_utxos((0..=PARALLEL_SCRIPT_REQUESTS).map(|index| (
                Terminal::new(Keychain::OUTER, NormalIndex::normal(index as u16)), ScriptPubkey::new(),
            ))).collect::<Result<Vec<_>, _>>()
        });
        let progressed = next_observed.recv_timeout(Duration::from_secs(10)).is_ok();
        release_first.send(()).unwrap();
        let result = worker.join().unwrap();
        server.join().unwrap();
        assert!(progressed, "do not wait for an entire batch before scheduling more work");
        assert!(result.unwrap().is_empty());
    }

    #[test]
    fn endpoint_selection_does_not_wait_for_the_stalled_primary_or_reselect_mid_run() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("primary listener");
        let primary = format!("http://{}", listener.local_addr().unwrap());
        let (release, held) = mpsc::channel();
        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut request = [0_u8; 4096];
            let count = stream.read(&mut request).unwrap();
            assert!(std::str::from_utf8(&request[..count]).unwrap().starts_with("GET /block-height/0 "));
            held.recv_timeout(Duration::from_secs(10)).expect("released after selection");
        });
        let genesis = bitcoin::constants::genesis_block(bitcoin::Network::Testnet4).block_hash().to_string();
        let (fallback, fallback_server) = serve_once("GET /block-height/0 ".to_owned(), "200 OK", genesis.into_bytes());
        let mut resolver = VoutEsploraResolver::with_endpoint(&primary).unwrap()
            .with_network_candidates(WalletNetwork::Testnet4);
        resolver.fallback = Some(fallback.clone());
        let selected = resolver.selected_endpoint().map(str::to_owned);
        release.send(()).unwrap();
        server.join().unwrap();
        fallback_server.join().unwrap();
        assert_eq!(selected.unwrap(), fallback);
        resolver.gateway = None;
        assert!(resolver.last_block_height().is_err());
        assert_eq!(resolver.selected_endpoint().unwrap(), fallback);
    }

    #[test]
    fn endpoint_selection_rejects_the_other_network_and_invalid_responses() {
        for network in [WalletNetwork::Mainnet, WalletNetwork::Testnet4] {
            let (expected, other) = if network == WalletNetwork::Mainnet {
                (bitcoin::Network::Bitcoin, bitcoin::Network::Testnet4)
            } else { (bitcoin::Network::Testnet4, bitcoin::Network::Bitcoin) };
            let (primary, primary_server) = serve_once("GET /block-height/0 ".to_owned(), "200 OK",
                bitcoin::constants::genesis_block(other).block_hash().to_string().into_bytes());
            let (fallback, fallback_server) = serve_once("GET /block-height/0 ".to_owned(), "200 OK",
                bitcoin::constants::genesis_block(expected).block_hash().to_string().into_bytes());
            let mut resolver = VoutEsploraResolver::with_endpoint(&primary).unwrap().with_network_candidates(network);
            resolver.fallback = Some(fallback.clone());
            assert_eq!(resolver.selected_endpoint().unwrap(), fallback);
            primary_server.join().unwrap();
            fallback_server.join().unwrap();
        }
        use crate::RgbAdapterError;
        assert_eq!(adapter_resolver_error(&ResolverError::Protocol), RgbAdapterError::InvalidSdkResponse);
        assert_eq!(adapter_resolver_error(&ResolverError::ServerSide("HTTP 404".to_owned())), RgbAdapterError::InvalidSdkResponse);
        assert_eq!(adapter_resolver_error(&ResolverError::ServerSide("HTTP 503".to_owned())), RgbAdapterError::TransportUnavailable);
        assert_eq!(adapter_resolver_error(&ResolverError::Local), RgbAdapterError::StateFailure);
    }

    #[test]
    fn whole_observation_retry_revalidates_one_source_without_resetting_deadline() {
        for network in [WalletNetwork::Mainnet, WalletNetwork::Testnet4] {
            let bitcoin_network = if network == WalletNetwork::Mainnet {
                bitcoin::Network::Bitcoin
            } else { bitcoin::Network::Testnet4 };
            let genesis = bitcoin::constants::genesis_block(bitcoin_network).block_hash().to_string();
            let (fallback, server) = serve_once("GET /block-height/0 ".to_owned(), "200 OK", genesis.into_bytes());
            let mut first = VoutEsploraResolver::new_for_user_action(network).unwrap();
            first.gateway = None;
            first.fallback = Some(fallback.clone());
            first.selected_endpoint.set(Ok(first.endpoint.clone())).ok().unwrap();
            let retry = first.alternate_source().unwrap().unwrap();
            assert_eq!(retry.deadline, first.deadline, "retry spends the original whole-run budget");
            assert!(retry.selected_endpoint.get().is_none(), "genesis must be read again");
            assert_eq!(retry.selected_endpoint().unwrap(), fallback);
            server.join().unwrap();
            assert_eq!(first.selected_endpoint().unwrap(), first.endpoint, "the failed observation must not switch source");
            assert!(retry.alternate_source().unwrap().is_none(), "at most one complete retry");
            first.deadline = Some(Instant::now());
            assert!(first.alternate_source().unwrap().is_none(), "an expired action must not start more I/O");
        }
    }

    #[test]
    fn alternate_observation_cannot_skip_network_validation() {
        let wrong = bitcoin::constants::genesis_block(bitcoin::Network::Bitcoin).block_hash().to_string();
        let (fallback, server) = serve_once("GET /block-height/0 ".to_owned(), "200 OK", wrong.into_bytes());
        let mut first = VoutEsploraResolver::new_for_user_action(WalletNetwork::Testnet4).unwrap();
        first.gateway = None;
        first.fallback = Some(fallback);
        first.selected_endpoint.set(Ok(first.endpoint.clone())).ok().unwrap();
        let retry = first.alternate_source().unwrap().unwrap();
        assert!(matches!(retry.last_block_height(), Err(ResolverError::Protocol)));
        server.join().unwrap();
    }

    fn serve_routes(
        expected: usize,
        route: impl Fn(&str) -> (&'static str, Vec<u8>) + Send + 'static,
    ) -> (String, JoinHandle<Vec<String>>) {
        let listener = TcpListener::bind("127.0.0.1:0").expect("loopback listener");
        let endpoint = format!("http://{}", listener.local_addr().expect("loopback address"));
        let server = thread::spawn(move || {
            let mut paths = Vec::new();
            for _ in 0..expected {
                let (mut stream, _) = listener.accept().expect("resolver request");
                let (head, body) = read_request(&mut stream);
                let path = head.split(' ').nth(1).expect("request path").to_owned();
                let (status, body) = if path == "/batch" && route("/batch").0 != "405 Method Not Allowed" {
                    let reads: serde_json::Value = serde_json::from_slice(&body).expect("batch body is JSON");
                    let mut answers = Vec::new();
                    for read in reads["reads"].as_array().expect("batch reads") {
                        let member = match read["kind"].as_str().expect("batch read kind") {
                            "utxo" => format!("/address/{}/utxo", read["address"].as_str().expect("batch address")),
                            "tx" => format!("/tx/{}", read["txid"].as_str().expect("batch txid")),
                            kind => panic!("unexpected batch read kind {kind}"),
                        };
                        let (status, body) = route(&member);
                        let code = status.split(' ').next().expect("status code");
                        let value = serde_json::from_slice::<serde_json::Value>(&body)
                            .unwrap_or(serde_json::Value::Null);
                        answers.push(format!(r#"{{"status":{code},"body":{value}}}"#));
                        paths.push(member);
                    }
                    ("200 OK", format!(r#"{{"results":[{}]}}"#, answers.join(",")).into_bytes())
                } else {
                    let (status, body) = route(&path);
                    paths.push(path);
                    (status, body)
                };
                let headers = format!(
                    "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                stream.write_all(headers.as_bytes()).expect("response headers are written");
                stream.write_all(&body).expect("response body is written");
            }
            paths
        });
        (endpoint, server)
    }

    fn read_request(stream: &mut std::net::TcpStream) -> (String, Vec<u8>) {
        let mut buffer = Vec::new();
        let mut byte = [0_u8; 1];
        let head_end = loop {
            let read = stream.read(&mut byte).expect("request is readable");
            assert_eq!(read, 1, "request head is complete");
            buffer.push(byte[0]);
            if buffer.ends_with(b"\r\n\r\n") {
                break buffer.len();
            }
        };
        let head = String::from_utf8(buffer[..head_end].to_vec()).expect("HTTP head is UTF-8");
        let length = head
            .lines()
            .find_map(|line| line.strip_prefix("content-length: ").or_else(|| line.strip_prefix("Content-Length: ")))
            .map_or(0, |value| value.trim().parse::<usize>().expect("content length"));
        let mut body = vec![0_u8; length];
        stream.read_exact(&mut body).expect("request body is readable");
        (head, body)
    }

    fn gateway_tip_json(height: u32, genesis: &str) -> Vec<u8> {
        format!(r#"{{"height":{height},"hash":"{}","genesis":"{genesis}"}}"#, "b".repeat(64)).into_bytes()
    }

    #[test]
    fn gateway_reads_verify_the_tip_once_and_share_one_transaction_observation() {
        let network = bitcoin::Network::Testnet4;
        let genesis = bitcoin::constants::genesis_block(network).block_hash().to_string();
        let tx = sample_tx();
        let txid = tx.txid();
        let mut raw = Vec::new();
        tx.consensus_encode(&mut raw).unwrap();
        let tx_json = format!(
            r#"{{"txid":"{txid}","hex":"{}","status":{{"confirmed":true,"block_height":90,"block_hash":"{}","block_time":1}}}}"#,
            raw.to_lower_hex_string(), "c".repeat(64)
        );
        let (endpoint, server) = serve_routes(2, move |path| match path {
            "/tip" => ("200 OK", gateway_tip_json(100, &genesis)),
            path if path == format!("/tx/{txid}") => ("200 OK", tx_json.clone().into_bytes()),
            _ => ("404 Not Found", Vec::new()),
        });
        let resolver = VoutEsploraResolver::with_endpoint("http://127.0.0.1:1").unwrap()
            .with_test_wallet_gateway(&endpoint, network);
        assert_eq!(resolver.last_block_height().unwrap(), 100);
        assert!(matches!(resolver.resolve_tx_status(txid).unwrap(), WitnessStatus::Mined(height) if height.get() == 90));
        let resolved = resolver.resolve_tx(txid).unwrap().expect("transaction body");
        assert_eq!(resolved.txid(), txid);
        assert!(matches!(resolver.resolve_tx_status(txid).unwrap(), WitnessStatus::Mined(_)));
        assert_eq!(resolver.last_block_height().unwrap(), 100);
        let paths = server.join().unwrap();
        assert_eq!(paths, vec!["/tip".to_owned(), format!("/tx/{txid}")]);
    }

    #[test]
    fn a_failed_gateway_transaction_body_is_read_from_esplora_but_its_status_is_not() {
        let network = bitcoin::Network::Testnet4;
        let genesis = bitcoin::constants::genesis_block(network).block_hash().to_string();
        let tx = sample_tx();
        let txid = tx.txid();
        let mut raw = Vec::new();
        tx.consensus_encode(&mut raw).unwrap();
        let (endpoint, server) = serve_routes(4, move |path| match path {
            "/tip" => ("200 OK", gateway_tip_json(100, &genesis)),
            path if path == format!("/tx/{txid}") => ("503 Service Unavailable", br#"{"error":"upstream"}"#.to_vec()),
            path if path == format!("/tx/{txid}/raw") => ("200 OK", raw.clone()),
            _ => ("500 Internal Server Error", Vec::new()),
        });
        let resolver = VoutEsploraResolver::with_endpoint("http://127.0.0.1:1").unwrap()
            .with_test_wallet_gateway(&endpoint, network)
            .with_test_esplora_pair(&endpoint);
        assert_eq!(resolver.resolve_tx(txid).unwrap().expect("body from Esplora").txid(), txid);
        let status = resolver.resolve_tx_status(txid).unwrap_err();
        assert_eq!(adapter_resolver_error(&status), crate::RgbAdapterError::TransportUnavailable);
        let paths = server.join().unwrap();
        assert_eq!(paths, vec![
            "/tip".to_owned(), format!("/tx/{txid}"), format!("/tx/{txid}/raw"), format!("/tx/{txid}"),
        ]);
    }

    #[test]
    fn an_esplora_fallback_body_with_another_id_is_rejected() {
        let network = bitcoin::Network::Testnet4;
        let genesis = bitcoin::constants::genesis_block(network).block_hash().to_string();
        let txid = sample_tx().txid();
        let mut other = Vec::new();
        sample_tx_with_locktime(9).consensus_encode(&mut other).unwrap();
        let (endpoint, server) = serve_routes(3, move |path| match path {
            "/tip" => ("200 OK", gateway_tip_json(100, &genesis)),
            path if path == format!("/tx/{txid}") => ("502 Bad Gateway", Vec::new()),
            path if path == format!("/tx/{txid}/raw") => ("200 OK", other.clone()),
            _ => ("500 Internal Server Error", Vec::new()),
        });
        let resolver = VoutEsploraResolver::with_endpoint("http://127.0.0.1:1").unwrap()
            .with_test_wallet_gateway(&endpoint, network)
            .with_test_esplora_pair(&endpoint);
        assert!(matches!(resolver.resolve_tx(txid), Err(ResolverError::Protocol)));
        assert_eq!(server.join().unwrap().len(), 3);
    }

    #[test]
    fn witnesses_a_walk_will_ask_for_are_read_together_and_settled_ones_are_left_alone() {
        let network = bitcoin::Network::Testnet4;
        let genesis = bitcoin::constants::genesis_block(network).block_hash().to_string();
        let mined_deep = sample_tx_with_locktime(1);
        let mined_shallow = sample_tx_with_locktime(2);
        let tentative = sample_tx_with_locktime(3);
        let bodies = [&mined_deep, &mined_shallow, &tentative]
            .map(|tx| (tx.txid(), transaction_json(tx, Some(90))))
            .into_iter()
            .collect::<BTreeMap<_, _>>();
        let batches = Arc::new(AtomicUsize::new(0));
        let counted = Arc::clone(&batches);
        let (endpoint, server) = serve_routes(3, move |path| match path {
            "/tip" => ("200 OK", gateway_tip_json(100, &genesis)),
            "/batch" => { counted.fetch_add(1, Ordering::Relaxed); ("200 OK", Vec::new()) }
            path => match path.strip_prefix("/tx/").and_then(|txid| Txid::from_str(txid).ok()) {
                Some(txid) => match bodies.get(&txid) {
                    Some(body) => ("200 OK", body.clone().into_bytes()),
                    None => ("404 Not Found", br#"{"error":"not_found"}"#.to_vec()),
                },
                None => ("500 Internal Server Error", Vec::new()),
            },
        });
        let resolver = VoutEsploraResolver::with_endpoint("http://127.0.0.1:1").unwrap()
            .with_test_wallet_gateway(&endpoint, network);
        let height = |value: u64| WitnessStatus::Mined(NonZeroU64::new(value).unwrap());
        resolver.prefetch_witness_transactions(
            &BTreeMap::from([
                (mined_deep.txid(), height(50)),
                (mined_shallow.txid(), height(100)),
                (tentative.txid(), WitnessStatus::Tentative),
            ]),
            1,
        );
        assert_eq!(batches.load(Ordering::Relaxed), 1);
        assert!(matches!(resolver.resolve_tx_status(mined_shallow.txid()).unwrap(), WitnessStatus::Mined(_)));
        assert!(matches!(resolver.resolve_tx_status(tentative.txid()).unwrap(), WitnessStatus::Mined(_)));
        assert_eq!(resolver.resolve_tx(tentative.txid()).unwrap().unwrap().txid(), tentative.txid());
        assert!(matches!(resolver.resolve_tx_status(mined_deep.txid()).unwrap(), WitnessStatus::Mined(_)));
        let mut paths = server.join().unwrap();
        let tip = paths.remove(0);
        assert_eq!(tip, "/tip");
        assert_eq!(paths.pop().unwrap(), format!("/tx/{}", mined_deep.txid()));
        paths.sort();
        let mut expected = vec![
            format!("/tx/{}", mined_shallow.txid()),
            format!("/tx/{}", tentative.txid()),
        ];
        expected.sort();
        assert_eq!(paths, expected);
    }

    #[test]
    fn gateway_absent_transactions_stay_tentative_and_utxos_are_read_by_address() {
        let network = bitcoin::Network::Testnet4;
        let genesis = bitcoin::constants::genesis_block(network).block_hash().to_string();
        let script = ScriptPubkey::from_checked(
            [&[0x00, 0x14][..], &[0x11; 20][..]].concat(),
        );
        let address = bitcoin::Address::from_script(bitcoin::Script::from_bytes(script.as_slice()), network).unwrap();
        let missing = Txid::from_str(&"d".repeat(64)).unwrap();
        let utxo_json = format!(r#"[{{"txid":"{}","vout":1,"value":5000,"height":90}},{{"txid":"{}","vout":0,"value":7,"height":null}}]"#, "a".repeat(64), "e".repeat(64));
        let (endpoint, server) = serve_routes(3, move |path| match path {
            "/tip" => ("200 OK", gateway_tip_json(100, &genesis)),
            path if path == format!("/tx/{missing}") => ("404 Not Found", br#"{"error":"not_found"}"#.to_vec()),
            path if path == format!("/address/{address}/utxo") => ("200 OK", utxo_json.clone().into_bytes()),
            _ => ("500 Internal Server Error", Vec::new()),
        });
        let resolver = VoutEsploraResolver::with_endpoint("http://127.0.0.1:1").unwrap()
            .with_test_wallet_gateway(&endpoint, network);
        assert!(matches!(resolver.resolve_tx_status(missing).unwrap(), WitnessStatus::Tentative));
        assert!(resolver.resolve_tx(missing).unwrap().is_none());
        let terminal = Terminal::new(Keychain::OUTER, NormalIndex::normal(0));
        let utxos = resolver.resolve_utxos([(terminal, script)]).collect::<Result<Vec<_>, _>>().unwrap();
        assert_eq!(utxos.len(), 2);
        assert_eq!(utxos[0].value, Sats::from_sats(5000_u64));
        assert_eq!(utxos[0].outpoint.vout.into_u32(), 1);
        assert_eq!(utxos[1].value, Sats::from_sats(7_u64));
        let paths = server.join().unwrap();
        assert_eq!(paths.len(), 3);
    }

    #[test]
    fn a_gateway_without_the_batch_route_still_resolves_utxos_by_address() {
        let network = bitcoin::Network::Testnet4;
        let genesis = bitcoin::constants::genesis_block(network).block_hash().to_string();
        let script = ScriptPubkey::from_checked([&[0x00, 0x14][..], &[0x22; 20][..]].concat());
        let address = bitcoin::Address::from_script(bitcoin::Script::from_bytes(script.as_slice()), network).unwrap();
        let utxo_json = format!(r#"[{{"txid":"{}","vout":0,"value":4200,"height":90}}]"#, "a".repeat(64));
        let utxo_path = format!("/address/{address}/utxo");
        let expected = utxo_path.clone();
        let (endpoint, server) = serve_routes(3, move |path| match path {
            "/batch" => ("405 Method Not Allowed", br#"{"error":"read_only_gateway"}"#.to_vec()),
            "/tip" => ("200 OK", gateway_tip_json(100, &genesis)),
            path if path == utxo_path => ("200 OK", utxo_json.clone().into_bytes()),
            _ => ("500 Internal Server Error", Vec::new()),
        });
        let resolver = VoutEsploraResolver::with_endpoint("http://127.0.0.1:1").unwrap()
            .with_test_wallet_gateway(&endpoint, network);
        let terminal = Terminal::new(Keychain::OUTER, NormalIndex::normal(0));
        let utxos = resolver.resolve_utxos([(terminal, script)]).collect::<Result<Vec<_>, _>>().unwrap();
        assert_eq!(utxos.len(), 1);
        assert_eq!(utxos[0].value, Sats::from_sats(4200_u64));
        let paths = server.join().unwrap();
        assert_eq!(paths, vec!["/tip".to_owned(), "/batch".to_owned(), expected]);
    }

    #[test]
    fn gateway_wrong_network_and_malformed_answers_fail_the_whole_run() {
        let wrong = bitcoin::constants::genesis_block(bitcoin::Network::Bitcoin).block_hash().to_string();
        let (endpoint, server) = serve_routes(1, move |_| ("200 OK", gateway_tip_json(100, &wrong)));
        let resolver = VoutEsploraResolver::with_endpoint("http://127.0.0.1:1").unwrap()
            .with_test_wallet_gateway(&endpoint, bitcoin::Network::Testnet4);
        assert!(matches!(resolver.last_block_height(), Err(ResolverError::Protocol)));
        assert!(matches!(resolver.resolve_tx_status(Txid::from_str(&"d".repeat(64)).unwrap()), Err(ResolverError::Protocol)));
        server.join().unwrap();

        let genesis = bitcoin::constants::genesis_block(bitcoin::Network::Testnet4).block_hash().to_string();
        let mismatched = Txid::from_str(&"d".repeat(64)).unwrap();
        let tx = sample_tx();
        let mut raw = Vec::new();
        tx.consensus_encode(&mut raw).unwrap();
        let body = format!(r#"{{"txid":"{mismatched}","hex":"{}","status":{{"confirmed":false,"block_height":null,"block_hash":null,"block_time":null}}}}"#, raw.to_lower_hex_string());
        let (endpoint, server) = serve_routes(2, move |path| match path {
            "/tip" => ("200 OK", gateway_tip_json(100, &genesis)),
            _ => ("200 OK", body.clone().into_bytes()),
        });
        let resolver = VoutEsploraResolver::with_endpoint("http://127.0.0.1:1").unwrap()
            .with_test_wallet_gateway(&endpoint, bitcoin::Network::Testnet4);
        assert!(matches!(resolver.resolve_tx(mismatched), Err(ResolverError::Protocol)));
        server.join().unwrap();
    }

    #[test]
    fn only_a_yielding_resolver_observes_the_cancellation_flag() {
        let _serialized = crate::yield_flag_test_lock();
        let genesis = bitcoin::constants::genesis_block(bitcoin::Network::Testnet4).block_hash().to_string();
        let (endpoint, server) = serve_routes(2, move |_| ("200 OK", gateway_tip_json(100, &genesis)));
        let yielding = VoutEsploraResolver::new_for_routine_sync(WalletNetwork::Testnet4).unwrap()
            .with_test_wallet_gateway(&endpoint, bitcoin::Network::Testnet4)
            .with_test_esplora_pair(&endpoint)
            .yielding();
        let routine = VoutEsploraResolver::new_for_routine_sync(WalletNetwork::Testnet4).unwrap()
            .with_test_wallet_gateway(&endpoint, bitcoin::Network::Testnet4);
        let user_action = VoutEsploraResolver::new_for_user_action(WalletNetwork::Testnet4).unwrap()
            .with_test_wallet_gateway(&endpoint, bitcoin::Network::Testnet4);
        crate::cancel_routine_rgb_resolution();
        assert!(yielding.cancelled());
        assert!(matches!(yielding.last_block_height(), Err(ResolverError::Connectivity)));
        let handover = yielding.alternate_source().unwrap().expect("gateway hands over to Esplora");
        assert!(handover.cancelled());
        assert!(matches!(handover.last_block_height(), Err(ResolverError::Connectivity)));
        assert!(handover.selected_endpoint.get().is_none(), "a cancelled run selects no provider");
        assert!(!routine.cancelled());
        assert_eq!(routine.last_block_height().unwrap(), 100);
        assert!(!user_action.cancelled());
        assert_eq!(user_action.last_block_height().unwrap(), 100);
        crate::reset_routine_rgb_resolution_cancellation();
        assert!(!yielding.cancelled());
        assert_eq!(server.join().unwrap(), vec!["/tip".to_owned(), "/tip".to_owned()]);
    }

    #[test]
    fn a_yielding_read_in_flight_returns_within_a_poll_interval_of_cancellation() {
        let _serialized = crate::yield_flag_test_lock();
        const STALL: Duration = Duration::from_secs(3);
        let genesis = bitcoin::constants::genesis_block(bitcoin::Network::Testnet4).block_hash().to_string();
        let (endpoint, server) = serve_routes(1, move |_| {
            thread::sleep(STALL);
            ("200 OK", gateway_tip_json(100, &genesis))
        });
        crate::reset_routine_rgb_resolution_cancellation();
        let resolver = VoutEsploraResolver::new_for_routine_sync(WalletNetwork::Testnet4).unwrap()
            .with_test_wallet_gateway(&endpoint, bitcoin::Network::Testnet4)
            .yielding();
        let (started_sender, started) = mpsc::channel();
        let reader = thread::spawn(move || {
            started_sender.send(()).expect("test observes the start");
            (resolver.last_block_height(), Instant::now())
        });
        started.recv().expect("read started");
        thread::sleep(Duration::from_millis(300));
        let cancelled_at = Instant::now();
        crate::cancel_routine_rgb_resolution();
        let (result, returned_at) = reader.join().expect("reader thread");
        let latency = returned_at.saturating_duration_since(cancelled_at);
        assert!(matches!(result, Err(ResolverError::Connectivity)), "{result:?}");
        assert!(latency < Duration::from_secs(1), "yielded after {latency:?}, not within a poll interval");
        assert!(cancelled_at.elapsed() < STALL, "the stalled request was abandoned, not awaited");
        crate::reset_routine_rgb_resolution_cancellation();
        assert_eq!(server.join().unwrap(), vec!["/tip".to_owned()]);
    }

    #[test]
    fn a_yielding_provider_selection_yields_and_pins_nothing() {
        let _serialized = crate::yield_flag_test_lock();
        const STALL: Duration = Duration::from_secs(3);
        let genesis = bitcoin::constants::genesis_block(bitcoin::Network::Testnet4).block_hash().to_string();
        let (endpoint, server) = serve_routes(1, move |_| {
            thread::sleep(STALL);
            ("200 OK", genesis.clone().into_bytes())
        });
        crate::reset_routine_rgb_resolution_cancellation();
        let handover = VoutEsploraResolver::new_for_routine_sync(WalletNetwork::Testnet4).unwrap()
            .with_test_wallet_gateway(&endpoint, bitcoin::Network::Testnet4)
            .with_test_esplora_pair(&endpoint)
            .yielding()
            .alternate_source().unwrap().expect("gateway hands over to Esplora");
        assert!(handover.selected_endpoint.get().is_none(), "selection starts on the first read");
        let (started_sender, started) = mpsc::channel();
        let reader = thread::spawn(move || {
            started_sender.send(()).expect("test observes the start");
            (handover.last_block_height(), Instant::now(), handover)
        });
        started.recv().expect("read started");
        thread::sleep(Duration::from_millis(300));
        let cancelled_at = Instant::now();
        crate::cancel_routine_rgb_resolution();
        let (result, returned_at, handover) = reader.join().expect("reader thread");
        let latency = returned_at.saturating_duration_since(cancelled_at);
        assert!(matches!(result, Err(ResolverError::Connectivity)), "{result:?}");
        assert!(latency < Duration::from_secs(1), "yielded after {latency:?}, not within a poll interval");
        assert!(cancelled_at.elapsed() < STALL, "the stalled probe was abandoned, not awaited");
        assert!(handover.selected_endpoint.get().is_none(), "a cancelled probe pins no provider");
        crate::reset_routine_rgb_resolution_cancellation();
        assert_eq!(server.join().unwrap(), vec!["/block-height/0".to_owned()]);
    }

    #[test]
    fn a_failed_gateway_run_hands_over_to_esplora_once_within_the_same_deadline() {
        let first = VoutEsploraResolver::new_for_routine_sync(WalletNetwork::Mainnet).unwrap();
        assert!(first.uses_wallet_gateway());
        let esplora = first.alternate_source().unwrap().expect("gateway hands over to Esplora");
        assert!(!esplora.uses_wallet_gateway());
        assert_eq!(esplora.deadline, first.deadline, "the handover spends the original budget");
        assert_eq!(esplora.fallback, first.fallback);
        assert_eq!(esplora.expected_genesis, first.expected_genesis);
        assert!(esplora.selected_endpoint.get().is_none(), "Esplora genesis is validated afresh");
        let maintenance = VoutEsploraResolver::new(WalletNetwork::Testnet4).unwrap();
        let handover = maintenance.alternate_source().unwrap().expect("maintenance also hands over");
        assert!(handover.deadline.is_none() && !handover.uses_wallet_gateway());
    }

    const EDGE_CHALLENGE: &str =
        "403 Forbidden\r\ncf-mitigated: challenge\r\nServer: cloudflare\r\nContent-Type: text/html; charset=UTF-8";

    #[test]
    fn an_edge_challenge_is_an_unreachable_source_not_an_invalid_answer() {
        use crate::RgbAdapterError;
        let (endpoint, server) = serve_routes(1, |_| (EDGE_CHALLENGE, b"<!DOCTYPE html>".to_vec()));
        let resolver = VoutEsploraResolver::with_endpoint("http://127.0.0.1:1").unwrap()
            .with_test_wallet_gateway(&endpoint, bitcoin::Network::Testnet4);
        let error = resolver.last_block_height().unwrap_err();
        assert_eq!(adapter_resolver_error(&error), RgbAdapterError::TransportUnavailable);
        server.join().unwrap();

        let (endpoint, server) = serve_routes(1, |_| {
            ("403 Forbidden\r\nServer: cloudflare\r\nContent-Type: application/json", br#"{"error":"forbidden"}"#.to_vec())
        });
        let resolver = VoutEsploraResolver::with_endpoint("http://127.0.0.1:1").unwrap()
            .with_test_wallet_gateway(&endpoint, bitcoin::Network::Testnet4);
        let error = resolver.last_block_height().unwrap_err();
        assert_eq!(adapter_resolver_error(&error), RgbAdapterError::InvalidSdkResponse);
        server.join().unwrap();
    }

    #[test]
    fn a_challenged_gateway_hands_the_seal_check_to_esplora_which_proves_it_as_strictly() {
        use crate::RgbAdapterError;
        let genesis = bitcoin::constants::genesis_block(bitcoin::Network::Testnet4).block_hash().to_string();
        let outpoint = |byte: &str, vout| Outpoint::new(Txid::from_str(&byte.repeat(64)).unwrap(), Vout::from_u32(vout));
        let candidates = [outpoint("c", 0), outpoint("a", 0), outpoint("b", 1)];
        let mined = format!(r#"{{"confirmed":true,"block_height":90,"block_hash":"{}","block_time":1}}"#, "e".repeat(64));
        let probe_genesis = genesis.clone();
        let (gateway, gateway_server) = serve_routes(1, |_| (EDGE_CHALLENGE, Vec::new()));
        let (esplora, esplora_server) = serve_routes(7, move |path| match path {
            "/block-height/0" => ("200 OK", probe_genesis.clone().into_bytes()),
            path if path.starts_with("/block/") => ("200 OK", br#"{"in_best_chain":true,"height":90}"#.to_vec()),
            path if path.starts_with(&format!("/tx/{}", "c".repeat(64))) => ("200 OK", br#"{"confirmed":false}"#.to_vec()),
            path if path.ends_with("/status") => ("200 OK", mined.clone().into_bytes()),
            path if path.ends_with("/outspend/0") => ("200 OK", br#"{"spent":true}"#.to_vec()),
            path if path.ends_with("/outspend/1") => ("200 OK", br#"{"spent":false}"#.to_vec()),
            _ => ("500 Internal Server Error", Vec::new()),
        });
        let resolver = VoutEsploraResolver::new_for_user_action(WalletNetwork::Testnet4).unwrap()
            .with_test_wallet_gateway(&gateway, bitcoin::Network::Testnet4)
            .with_test_esplora_pair(&esplora);
        assert_eq!(resolver.first_confirmed_unspent(&candidates).unwrap(), Some((2, 90)));
        assert_eq!(gateway_server.join().unwrap(), vec!["/tip".to_owned()]);
        assert_eq!(esplora_server.join().unwrap().len(), 7, "the alternate rescans every candidate itself");

        let (gateway, gateway_server) = serve_routes(1, |_| (EDGE_CHALLENGE, Vec::new()));
        let (esplora, esplora_server) = serve_routes(1, |_| (EDGE_CHALLENGE, Vec::new()));
        let resolver = VoutEsploraResolver::new_for_user_action(WalletNetwork::Testnet4).unwrap()
            .with_test_wallet_gateway(&gateway, bitcoin::Network::Testnet4)
            .with_test_esplora_pair(&esplora);
        let error = resolver.first_confirmed_unspent(&candidates).unwrap_err();
        assert_eq!(adapter_resolver_error(&error), RgbAdapterError::TransportUnavailable);
        assert_eq!(gateway_server.join().unwrap(), vec!["/tip".to_owned()]);
        assert_eq!(esplora_server.join().unwrap(), vec!["/block-height/0".to_owned()]);

        let foreign = bitcoin::constants::genesis_block(bitcoin::Network::Bitcoin).block_hash().to_string();
        let (gateway, gateway_server) = serve_routes(1, move |_| ("200 OK", gateway_tip_json(100, &foreign)));
        let resolver = VoutEsploraResolver::new_for_user_action(WalletNetwork::Testnet4).unwrap()
            .with_test_wallet_gateway(&gateway, bitcoin::Network::Testnet4)
            .with_test_esplora_pair("http://127.0.0.1:1");
        assert!(matches!(resolver.first_confirmed_unspent(&candidates), Err(ResolverError::Protocol)));
        gateway_server.join().unwrap();
    }

    fn serve_once(
        expected_request_prefix: String,
        status: &'static str,
        body: Vec<u8>,
    ) -> (String, JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").expect("loopback listener");
        let endpoint = format!(
            "http://{}",
            listener.local_addr().expect("loopback address")
        );
        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().expect("one resolver request");
            let mut request = [0_u8; 4096];
            let read = stream.read(&mut request).expect("request is readable");
            let request = std::str::from_utf8(&request[..read]).expect("HTTP request is UTF-8");
            assert!(request.starts_with(&expected_request_prefix));
            let headers = format!(
                "HTTP/1.1 {status}\r\nContent-Length: {}\r\n\
                 Connection: close\r\n\r\n",
                body.len()
            );
            stream
                .write_all(headers.as_bytes())
                .expect("response headers are written");
            stream.write_all(&body).expect("response body is written");
        });
        (endpoint, server)
    }

    fn sample_tx_with_locktime(locktime: u8) -> Tx {
        let mut raw = Vec::new();
        sample_tx().consensus_encode(&mut raw).expect("sample transaction encodes");
        let last = raw.len() - 4;
        raw[last] = locktime;
        Tx::consensus_deserialize(raw.as_slice()).expect("sample transaction with locktime")
    }

    fn transaction_json(tx: &Tx, height: Option<u32>) -> String {
        let mut raw = Vec::new();
        tx.consensus_encode(&mut raw).expect("transaction encodes");
        let status = match height {
            Some(height) => format!(
                r#"{{"confirmed":true,"block_height":{height},"block_hash":"{}","block_time":1}}"#,
                "c".repeat(64)
            ),
            None => r#"{"confirmed":false,"block_height":null,"block_hash":null,"block_time":null}"#.to_owned(),
        };
        format!(r#"{{"txid":"{}","hex":"{}","status":{status}}}"#, tx.txid(), raw.to_lower_hex_string())
    }

    fn sample_tx() -> Tx {
        let raw = decode_hex(
            "02000000010000000000000000000000000000000000000000000000000000000000000000\
             ffffffff00ffffffff0100000000000000000000000000",
        );
        Tx::consensus_deserialize(raw).expect("sample transaction")
    }

    fn decode_hex(value: &str) -> Vec<u8> {
        let compact: String = value
            .chars()
            .filter(|character| !character.is_whitespace())
            .collect();
        compact
            .as_bytes()
            .chunks_exact(2)
            .map(|pair| {
                u8::from_str_radix(std::str::from_utf8(pair).expect("hex pair"), 16)
                    .expect("hex byte")
            })
            .collect()
    }

    #[cfg(feature = "deterministic-test-resolver")]
    #[test]
    fn deterministic_test_resolver_accepts_only_loopback_authorities() {
        assert!(
            VoutEsploraResolver::with_deterministic_test_endpoint("http://127.0.0.1:18443").is_ok()
        );
        assert!(
            VoutEsploraResolver::with_deterministic_test_endpoint("http://[::1]:18443/").is_ok()
        );

        for rejected in [
            "https://127.0.0.1:18443",
            "http://localhost:18443",
            "http://127.0.0.1:0",
            "http://127.0.0.1:65536",
            "http://127.0.0.1:18443/path",
            "http://192.0.2.1:18443",
        ] {
            assert!(
                VoutEsploraResolver::with_deterministic_test_endpoint(rejected).is_err(),
                "accepted non-loopback test endpoint: {rejected}"
            );
        }
    }

    #[test]
    fn status_requires_one_complete_canonical_shape() {
        let tentative = canonical_witness_status(&StatusResponse {
            confirmed: false,
            block_height: None,
            block_hash: None,
            block_time: None,
        })
        .expect("canonical mempool status");
        assert_eq!(tentative, WitnessStatus::Tentative);
        assert!(matches!(
            canonical_witness_status(&StatusResponse {
                confirmed: false,
                block_height: Some(1),
                block_hash: None,
                block_time: None,
            }),
            Err(ResolverError::Protocol)
        ));
        let mined = canonical_witness_status(&StatusResponse {
            confirmed: true,
            block_height: Some(42),
            block_hash: Some(block_hash("a")),
            block_time: Some(1_700_000_000),
        })
        .expect("canonical confirmed status");
        assert_eq!(
            mined,
            WitnessStatus::Mined(NonZeroU64::new(42).expect("non-zero"))
        );
        assert!(matches!(
            canonical_witness_status(&StatusResponse {
                confirmed: true,
                block_height: Some(42),
                block_hash: Some(block_hash("A")),
                block_time: Some(1_700_000_000),
            }),
            Err(ResolverError::Protocol)
        ));
    }

    #[test]
    fn utxo_rejects_noncanonical_identity_and_status() {
        let txid = "ab".repeat(32);
        let canonical = canonical_utxo(UtxoResponse {
            txid: txid.clone(),
            vout: 3,
            value: 500,
            status: StatusResponse {
                confirmed: false,
                block_height: None,
                block_hash: None,
                block_time: None,
            },
        })
        .expect("canonical UTXO");
        assert_eq!(canonical, (Txid::from_str(&txid).expect("txid"), 3, 500));
        assert!(matches!(
            canonical_utxo(UtxoResponse {
                txid: txid.to_uppercase(),
                vout: 3,
                value: 500,
                status: StatusResponse {
                    confirmed: false,
                    block_height: None,
                    block_hash: None,
                    block_time: None,
                },
            }),
            Err(ResolverError::Protocol)
        ));
    }

    #[test]
    fn fixed_client_requests_only_the_exact_txid_and_strictly_parses_status() {
        let txid_text = "ab".repeat(32);
        let expected_path = format!("/tx/{txid_text}/status");
        let body = format!(
            "{{\"confirmed\":true,\"block_height\":42,\"block_hash\":\"{}\",\
             \"block_time\":1700000000}}",
            block_hash("a")
        );
        let block_path = format!("/block/{}/status", block_hash("a"));
        let (endpoint, server) = serve_routes(2, move |path| {
            if path == expected_path { ("200 OK", body.clone().into_bytes()) }
            else if path == block_path { ("200 OK", br#"{"in_best_chain":true,"height":42,"next_best":null}"#.to_vec()) }
            else { panic!("unexpected request {path}") }
        });

        let resolver = VoutEsploraResolver::with_endpoint(&endpoint).expect("test resolver");
        let status = resolver
            .resolve_tx_status(Txid::from_str(&txid_text).expect("txid"))
            .expect("strict response is accepted");
        assert_eq!(
            status,
            WitnessStatus::Mined(NonZeroU64::new(42).expect("non-zero"))
        );
        server.join().expect("test server exits cleanly");

        assert!(
            serde_json::from_str::<StatusResponse>(
                r#"{"confirmed":false,"block_height":null,"block_hash":null,
                "block_time":null,"unexpected":true}"#
            )
            .is_err()
        );
    }

    #[test]
    fn a_confirmation_in_a_block_off_the_best_chain_is_tentative_and_read_once() {
        let mined = format!(r#"{{"confirmed":true,"block_height":42,"block_hash":"{}","block_time":1}}"#, block_hash("a"));
        let first = "ab".repeat(32);
        let second = "cd".repeat(32);
        let stale_block = format!("/block/{}/status", block_hash("a"));
        let (endpoint, server) = serve_routes(3, move |path| {
            if path == stale_block { ("200 OK", br#"{"in_best_chain":false,"height":null,"next_best":null}"#.to_vec()) }
            else if path.ends_with("/status") { ("200 OK", mined.clone().into_bytes()) }
            else { panic!("unexpected request {path}") }
        });
        let resolver = VoutEsploraResolver::with_endpoint(&endpoint).expect("test resolver");
        for txid in [&first, &second] {
            let status = resolver.resolve_tx_status(Txid::from_str(txid).expect("txid")).expect("stale block is not an error");
            assert_eq!(status, WitnessStatus::Tentative);
        }
        let paths = server.join().expect("test server exits cleanly");
        assert_eq!(paths.iter().filter(|path| path.starts_with("/block/")).count(), 1);
    }

    #[test]
    fn a_best_chain_block_at_another_height_is_rejected() {
        let txid = "ab".repeat(32);
        let block_path = format!("/block/{}/status", block_hash("a"));
        let mined = format!(r#"{{"confirmed":true,"block_height":42,"block_hash":"{}","block_time":1}}"#, block_hash("a"));
        let (endpoint, server) = serve_routes(2, move |path| {
            if path == block_path { ("200 OK", br#"{"in_best_chain":true,"height":41,"next_best":null}"#.to_vec()) }
            else { ("200 OK", mined.clone().into_bytes()) }
        });
        let resolver = VoutEsploraResolver::with_endpoint(&endpoint).expect("test resolver");
        assert!(matches!(
            resolver.resolve_tx_status(Txid::from_str(&txid).expect("txid")),
            Err(ResolverError::Protocol)
        ));
        server.join().expect("test server exits cleanly");
    }

    #[test]
    fn transaction_response_must_match_the_requested_txid() {
        let requested = "ab".repeat(32);
        let transaction = sample_tx();
        let (endpoint, server) = serve_once(
            format!("GET /tx/{requested}/raw HTTP/1.1\r\n"),
            "200 OK",
            transaction.consensus_serialize(),
        );
        let resolver = VoutEsploraResolver::with_endpoint(&endpoint).expect("test resolver");
        assert!(matches!(
            resolver.resolve_tx(Txid::from_str(&requested).expect("requested txid")),
            Err(ResolverError::Protocol)
        ));
        server.join().expect("test server exits cleanly");
    }

    #[test]
    fn oversized_status_is_rejected_before_json_parsing() {
        let requested = "ab".repeat(32);
        let (endpoint, server) = serve_once(
            format!("GET /tx/{requested}/status HTTP/1.1\r\n"),
            "200 OK",
            vec![b' '; MAX_STATUS_BYTES + 1],
        );
        let resolver = VoutEsploraResolver::with_endpoint(&endpoint).expect("test resolver");
        assert!(matches!(
            resolver.resolve_tx_status(Txid::from_str(&requested).expect("requested txid")),
            Err(ResolverError::Protocol)
        ));
        server.join().expect("test server exits cleanly");
    }

    #[test]
    fn duplicate_utxos_from_the_backend_fail_closed() {
        let script = ScriptPubkey::new();
        let script_hash = Sha256::digest(script.as_slice()).to_lower_hex_string();
        let txid = "ab".repeat(32);
        let entry = format!(
            "{{\"txid\":\"{txid}\",\"vout\":0,\"value\":500,\
             \"status\":{{\"confirmed\":false,\"block_height\":null,\
             \"block_hash\":null,\"block_time\":null}}}}"
        );
        let (endpoint, server) = serve_once(
            format!("GET /scripthash/{script_hash}/utxo HTTP/1.1\r\n"),
            "200 OK",
            format!("[{entry},{entry}]").into_bytes(),
        );
        let resolver = VoutEsploraResolver::with_endpoint(&endpoint).expect("test resolver");
        let terminal = Terminal::new(Keychain::OUTER, NormalIndex::normal(0));
        let mut results = resolver.resolve_utxos([(terminal, script)]);
        assert!(matches!(
            results.next().expect("atomic duplicate failure"),
            Err(ResolverError::Protocol)
        ));
        assert!(results.next().is_none());
        server.join().expect("test server exits cleanly");
    }

    #[test]
    fn failed_network_validation_never_produces_a_broadcast_route() {
        let resolver = VoutEsploraResolver::new(WalletNetwork::Testnet4).expect("resolver");
        assert!(resolver.selected_endpoint.set(Err(EndpointSelectionFailure::InvalidResponse)).is_ok());
        assert!(matches!(resolver.broadcast_endpoint(), Err(ResolverError::Protocol)));
    }

    #[test]
    fn broadcast_accepts_the_exact_receipt_on_each_network_route() {
        let transaction = sample_tx();
        for network in ["mainnet", "testnet4"] {
            let (endpoint, server) = serve_once(
                format!("POST /{network}/tx HTTP/1.1\r\n"),
                "200 OK",
                transaction.txid().to_string().into_bytes(),
            );
            let resolver = VoutEsploraResolver::with_endpoint(&format!("{endpoint}/{network}")).expect("test resolver");
            resolver.broadcast(&transaction).expect("exact canonical receipt");
            server.join().expect("test server exits cleanly");
        }
    }

    #[test]
    fn gateway_http_failure_is_preserved_without_bypassing_the_gateway() {
        let (endpoint, server) = serve_once(
            "POST /tx HTTP/1.1\r\n".to_owned(),
            "503 Service Unavailable",
            b"unavailable".to_vec(),
        );
        let resolver = VoutEsploraResolver::with_endpoint(&endpoint).expect("test resolver");
        assert!(matches!(resolver.broadcast(&sample_tx()),
            Err(ResolverError::ServerSide(status)) if status == "HTTP 503"));
        server.join().expect("test server exits cleanly");
    }

    #[test]
    fn broadcast_requires_the_exact_canonical_txid_receipt() {
        let transaction = sample_tx();
        let (endpoint, server) = serve_once(
            "POST /tx HTTP/1.1\r\n".to_owned(),
            "200 OK",
            "00".repeat(32).into_bytes(),
        );
        let resolver = VoutEsploraResolver::with_endpoint(&endpoint).expect("test resolver");
        assert!(matches!(
            resolver.broadcast(&transaction),
            Err(ResolverError::Protocol)
        ));
        server.join().expect("test server exits cleanly");
    }
}
