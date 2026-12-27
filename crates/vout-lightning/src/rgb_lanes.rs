use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bitcoin::secp256k1::PublicKey;
use bitcoin::{OutPoint, Transaction};
use lightning::events::Event;
use lightning::ln::channelmanager::{PaymentId, RecipientOnionFields, RetryableSendFailure};
use lightning::ln::types::ChannelId;
use lightning::routing::router::{Path as RoutePath, Route, RouteHop};
use lightning::types::features::{ChannelFeatures, NodeFeatures};
use lightning::types::payment::{PaymentHash, PaymentSecret};
use lightning::util::config::UserConfig;
use serde_json::{Value, json};
use vout_domain::{ContractId, OperationId, RgbAmount};
use vout_rgb::{
    LightningFundingRequest, PinnedRgbAdapter, PreparedLightningFunding, RgbCommitmentOutput,
};

use crate::{
    AssetAllocation, ChannelTerms, ConsignmentDirectory, ContractRegistry, FetchPolicy,
    FundingPolicy, NodeComponents, PendingRgbOpen, RawTransactionSink, RgbChannelBinding,
    RgbChannelBindings, RgbRegistries, RgbRuntimeSource, anchor_request,
    confirm_counterparty_can_fetch, plan_funding, propose_rgb_channel, release_funding,
    serve_consignments, settle_base_amounts,
};

const CLOSES_FILE: &str = "rgb-closes.json";
const CLOSING_ANCHOR_VOUT: u32 = 0;
const FINAL_CLTV_DELTA: u32 = 144;
const ESPLORA_TIMEOUT: Duration = Duration::from_secs(20);

pub struct RgbLaneSettings {
    pub adapter: PinnedRgbAdapter,
    pub reopen: Option<crate::ReopenWallet>,
    pub funding_signer: Option<FundingSigner>,
    pub consignment_dir: PathBuf,
    pub consignment_base_url: String,
    pub consignment_listener: Option<std::net::TcpListener>,
    pub admit_unknown_contracts: bool,
    pub funding_fee_rate_sat_vb: u64,
    pub fetch_policy: FetchPolicy,
}

pub struct FundingToSign {
    pub operation: OperationId,
    pub contract: ContractId,
    pub amount: RgbAmount,
    pub funding_sats: u64,
    pub fee_rate_sat_vb: u64,
    pub unsigned: bitcoin::Psbt,
    pub funding_vout: u32,
    pub change_output_indices: BTreeSet<usize>,
    pub spent_outpoints: Vec<String>,
}

pub type FundingSigner = Arc<dyn Fn(FundingToSign) -> Result<bitcoin::Psbt, String> + Send + Sync>;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RgbLaneBalance {
    pub channel_id: ChannelId,
    pub peer: PublicKey,
    pub funding: Option<OutPoint>,
    pub contract: String,
    pub local: u64,
    pub remote: u64,
}

#[derive(Debug, PartialEq, Eq)]
pub enum RgbLaneError {
    Disabled,
    Wallet(String),
    Funding(String),
    NoUsableChannel,
    AlreadySending,
    Refused(String),
}

impl std::fmt::Display for RgbLaneError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Disabled => write!(f, "this node was started without rgb lanes"),
            Self::Wallet(error) => write!(f, "rgb wallet: {error}"),
            Self::Funding(error) => write!(f, "rgb funding: {error}"),
            Self::NoUsableChannel => write!(f, "no usable rgb channel with that peer"),
            Self::AlreadySending => write!(f, "a payment with this hash is already in flight"),
            Self::Refused(error) => write!(f, "lightning refused: {error}"),
        }
    }
}

impl std::error::Error for RgbLaneError {}

struct OpenInProgress {
    pending: PendingRgbOpen,
    built: Option<PreparedLightningFunding>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct ClosingLane {
    binding: RgbChannelBinding,
    local: u64,
    remote: u64,
}

pub struct RgbLanes {
    pub runtime: Arc<RgbRuntimeSource>,
    pub bindings: Arc<RgbChannelBindings>,
    pub registry: Arc<ContractRegistry>,
    consignments: Arc<ConsignmentDirectory>,
    listener: Mutex<Option<std::net::TcpListener>>,
    fee_rate_sat_vb: u64,
    fetch_policy: FetchPolicy,
    funding_signer: Option<FundingSigner>,
    opens: Mutex<HashMap<ChannelId, OpenInProgress>>,
    admitting: Mutex<HashSet<ChannelId>>,
    closes: Mutex<BTreeMap<OutPoint, ClosingLane>>,
    closes_path: PathBuf,
    esplora: String,
}

impl RgbLanes {
    pub fn new(
        settings: RgbLaneSettings,
        data_dir: &Path,
        esplora: &str,
    ) -> Result<Self, String> {
        let registry = ContractRegistry::at(data_dir).map_err(|error| error.to_string())?;
        let closes_path = data_dir.join(CLOSES_FILE);
        let closes = read_closes(&closes_path)?;
        let runtime = match settings.reopen {
            Some(reopen) => RgbRuntimeSource::reopenable(settings.adapter, reopen),
            None => RgbRuntimeSource::new(settings.adapter),
        }
        .admitting_unknown_contracts(settings.admit_unknown_contracts);
        Ok(Self {
            runtime: Arc::new(runtime),
            bindings: Arc::new(RgbChannelBindings::new()),
            registry: Arc::new(registry),
            consignments: Arc::new(ConsignmentDirectory::new(
                settings.consignment_dir,
                settings.consignment_base_url,
            )),
            listener: Mutex::new(settings.consignment_listener),
            fee_rate_sat_vb: settings.funding_fee_rate_sat_vb,
            fetch_policy: settings.fetch_policy,
            funding_signer: settings.funding_signer,
            opens: Mutex::new(HashMap::new()),
            admitting: Mutex::new(HashSet::new()),
            closes: Mutex::new(closes),
            closes_path,
            esplora: esplora.to_owned(),
        })
    }

    pub fn serve(&self) -> Result<(), String> {
        let Some(listener) = self.listener.lock().unwrap().take() else {
            return Ok(());
        };
        listener
            .set_nonblocking(true)
            .map_err(|error| error.to_string())?;
        let listener =
            tokio::net::TcpListener::from_std(listener).map_err(|error| error.to_string())?;
        tokio::spawn(serve_consignments(self.consignments.clone(), listener));
        Ok(())
    }

    pub fn restore_bindings<B: RawTransactionSink>(
        &self,
        components: &NodeComponents<B>,
    ) -> usize {
        self.bindings
            .restore(components.channel_manager.rgb_channels(), |data| {
                self.registry.contract_of(data)
            })
    }

    pub fn wallet_address(&self) -> Result<String, RgbLaneError> {
        self.runtime
            .with_adapter(|adapter| adapter.funding_address())
            .ok_or_else(runtime_gone)?
            .map_err(|error| RgbLaneError::Wallet(format!("{error:?}")))
    }

    pub fn open<B: RawTransactionSink>(
        &self,
        components: &NodeComponents<B>,
        terms: ChannelTerms,
        contract: &str,
        units: u64,
    ) -> Result<ChannelId, RgbLaneError> {
        let contract = ContractId::new(contract)
            .map_err(|error| RgbLaneError::Funding(format!("{error:?}")))?;
        let funding_sats = terms.funding_satoshis;
        let fee_rate_sat_vb = self.fee_rate_sat_vb;
        let plan = self
            .runtime
            .with_adapter(move |adapter| {
                plan_open(adapter, &contract, units, funding_sats, fee_rate_sat_vb)
            })
            .ok_or_else(runtime_gone)??;
        let reserved = self.consignments.reserve(components.keys.as_ref());
        let pending = propose_rgb_channel(components, terms, plan, reserved)
            .map_err(|error| RgbLaneError::Funding(error.to_string()))?;
        let channel_id = pending.channel_id;
        self.opens.lock().unwrap().insert(
            channel_id,
            OpenInProgress {
                pending,
                built: None,
            },
        );
        Ok(channel_id)
    }

    pub fn owns_funding(&self, event: &Event) -> bool {
        matches!(event, Event::FundingGenerationReady { temporary_channel_id, .. }
            if self.opens.lock().unwrap().contains_key(temporary_channel_id))
    }

    pub async fn handle<B: RawTransactionSink>(
        &self,
        components: &NodeComponents<B>,
        event: &Event,
    ) {
        match event {
            Event::OpenChannelRequest {
                temporary_channel_id,
                channel_type,
                ..
            } if channel_type.supports_rgb_channel() => {
                self.admitting.lock().unwrap().insert(*temporary_channel_id);
            }
            Event::FundingGenerationReady {
                temporary_channel_id,
                channel_value_satoshis,
                output_script,
                ..
            } => {
                if let Err(error) = self
                    .fund(
                        components,
                        *temporary_channel_id,
                        *channel_value_satoshis,
                        output_script.to_bytes(),
                    )
                    .await
                {
                    eprintln!("rgb lanes: funding {temporary_channel_id}: {error}");
                    self.abandon(components, temporary_channel_id).await;
                }
            }
            Event::ChannelPending {
                channel_id,
                former_temporary_channel_id,
                counterparty_node_id,
                ..
            } => {
                let Some(temporary) = former_temporary_channel_id else {
                    return;
                };
                let opened = self.opens.lock().unwrap().remove(temporary);
                if let Some(open) = opened {
                    self.commit_funding(open.built).await;
                } else if self.admitting.lock().unwrap().remove(temporary) {
                    self.commit_admission(components, channel_id, counterparty_node_id)
                        .await;
                }
            }
            Event::ChannelClosed { channel_id, .. } => {
                let abandoned = self.opens.lock().unwrap().remove(channel_id);
                if let Some(open) = abandoned {
                    self.discard_funding(open.built).await;
                }
                if self.admitting.lock().unwrap().remove(channel_id) {
                    let runtime = self.runtime.clone();
                    if let Ok(Err(error)) =
                        tokio::task::spawn_blocking(move || runtime.discard_accepted()).await
                    {
                        eprintln!("rgb lanes: discarding admission: {error:?}");
                    }
                }
            }
            _ => {}
        }
    }

    async fn fund<B: RawTransactionSink>(
        &self,
        components: &NodeComponents<B>,
        temporary_channel_id: ChannelId,
        funding_sats: u64,
        funding_script: Vec<u8>,
    ) -> Result<(), RgbLaneError> {
        let pending = self
            .opens
            .lock()
            .unwrap()
            .get(&temporary_channel_id)
            .map(|open| open.pending.clone())
            .ok_or_else(|| RgbLaneError::Funding("not an rgb open of ours".into()))?;
        let amount = pending.plan.channel_amount;
        let operation = OperationId::new(format!("ln-open-{}", pending.consignment.token))
            .map_err(|error| RgbLaneError::Funding(format!("{error:?}")))?;
        let request = LightningFundingRequest {
            contract_id: ContractId::new(&pending.plan.contract)
                .map_err(|error| RgbLaneError::Funding(format!("{error:?}")))?,
            amount: RgbAmount::from_base_units(amount),
            funding_script_pubkey: funding_script,
            funding_sats,
            fee_rate_sat_vb: self.fee_rate_sat_vb,
            allocations: pending
                .plan
                .spend
                .iter()
                .map(|allocation| allocation.outpoint.to_string())
                .collect(),
        };
        let runtime = self.runtime.clone();
        let signer = self.funding_signer.clone();
        let prepared = tokio::task::spawn_blocking(move || {
            runtime.with_adapter(move |adapter| match signer {
                Some(signer) => fund_through_review(adapter, &operation, request, &signer),
                None => adapter
                    .prepare_lightning_funding(&operation, request)
                    .map_err(|error| format!("{error:?}")),
            })
        })
        .await
        .map_err(|error| RgbLaneError::Funding(error.to_string()))?
        .ok_or_else(runtime_gone)?
        .map_err(RgbLaneError::Funding)?;

        self.consignments
            .fulfil(&pending.consignment, &prepared.consignment)
            .map_err(|error| RgbLaneError::Funding(error.to_string()))?;
        let proof = confirm_counterparty_can_fetch(
            &pending.consignment.url,
            &prepared.consignment,
            self.fetch_policy,
        )
        .await
        .map_err(|error| RgbLaneError::Funding(error.to_string()))?;
        let registries = RgbRegistries {
            bindings: &self.bindings,
            contracts: &self.registry,
        };
        settle_base_amounts(
            components,
            registries,
            &pending,
            &pending.channel_id,
            amount,
            0,
        )
        .map_err(|error| RgbLaneError::Funding(error.to_string()))?;
        let funding: Transaction = bitcoin::consensus::deserialize(&prepared.funding_tx)
            .map_err(|error| RgbLaneError::Funding(error.to_string()))?;
        if let Some(open) = self.opens.lock().unwrap().get_mut(&temporary_channel_id) {
            open.built = Some(prepared);
        }
        release_funding(components, &pending, funding, &proof)
            .map_err(|error| RgbLaneError::Funding(error.to_string()))
    }

    async fn abandon<B: RawTransactionSink>(
        &self,
        components: &NodeComponents<B>,
        temporary_channel_id: &ChannelId,
    ) {
        let abandoned = self.opens.lock().unwrap().remove(temporary_channel_id);
        if let Some(open) = abandoned {
            let _ = crate::abandon_open(components, &open.pending);
            self.discard_funding(open.built).await;
        }
    }

    async fn commit_funding(&self, built: Option<PreparedLightningFunding>) {
        let Some(prepared) = built else { return };
        let runtime = self.runtime.clone();
        let committed = tokio::task::spawn_blocking(move || {
            runtime.with_adapter(move |adapter| adapter.activate_lightning_funding(&prepared))
        })
        .await;
        if !matches!(committed, Ok(Some(Ok(())))) {
            eprintln!("rgb lanes: committing the funding transfer failed");
        }
    }

    async fn discard_funding(&self, built: Option<PreparedLightningFunding>) {
        let Some(prepared) = built else { return };
        let runtime = self.runtime.clone();
        let discarded = tokio::task::spawn_blocking(move || {
            runtime.with_adapter(move |adapter| adapter.abandon_lightning_funding(&prepared))
        })
        .await;
        if !matches!(discarded, Ok(Some(Ok(())))) {
            eprintln!("rgb lanes: discarding the funding transfer failed");
        }
    }

    async fn commit_admission<B: RawTransactionSink>(
        &self,
        components: &NodeComponents<B>,
        channel_id: &ChannelId,
        peer: &PublicKey,
    ) {
        let runtime = self.runtime.clone();
        match tokio::task::spawn_blocking(move || runtime.commit_accepted()).await {
            Ok(Ok(Some(admission))) => {
                if let Err(error) = components.channel_manager.set_rgb_channel_amounts(
                    peer,
                    channel_id,
                    admission.local_amount,
                    admission.remote_amount,
                ) {
                    eprintln!("rgb lanes: amounts for {channel_id}: {error:?}");
                }
            }
            Ok(Ok(None)) => {}
            Ok(Err(error)) => eprintln!("rgb lanes: committing admission: {error:?}"),
            Err(error) => eprintln!("rgb lanes: committing admission: {error}"),
        }
        self.record_admissions(components);
    }

    fn record_admissions<B: RawTransactionSink>(&self, components: &NodeComponents<B>) {
        for (keys_id, context_data, _) in components.channel_manager.rgb_channels() {
            let Some(binding) = self.bindings.get(&keys_id) else {
                continue;
            };
            if self.registry.contract_of(&context_data).is_none() {
                if let Err(error) =
                    self.registry
                        .record(&context_data, &binding.contract, binding.precision)
                {
                    eprintln!("rgb lanes: recording a contract: {error}");
                }
            }
        }
    }

    fn live_lanes<B: RawTransactionSink>(
        &self,
        components: &NodeComponents<B>,
    ) -> Vec<(OutPoint, ClosingLane)> {
        let channels = components.channel_manager.list_channels();
        components
            .channel_manager
            .rgb_channels()
            .into_iter()
            .filter_map(|(keys_id, _, amounts)| {
                let (local, remote) = amounts?;
                let binding = self.bindings.get(&keys_id)?;
                let channel = channels
                    .iter()
                    .find(|channel| channel.channel_keys_id == keys_id)?;
                let funding = channel.funding_txo?.into_bitcoin_outpoint();
                Some((
                    funding,
                    ClosingLane {
                        binding,
                        local,
                        remote,
                    },
                ))
            })
            .collect()
    }

    pub fn balances<B: RawTransactionSink>(
        &self,
        components: &NodeComponents<B>,
    ) -> Vec<RgbLaneBalance> {
        let channels = components.channel_manager.list_channels();
        components
            .channel_manager
            .rgb_channels()
            .into_iter()
            .filter_map(|(keys_id, _, amounts)| {
                let (local, remote) = amounts?;
                let binding = self.bindings.get(&keys_id)?;
                let channel = channels
                    .iter()
                    .find(|channel| channel.channel_keys_id == keys_id)?;
                Some(RgbLaneBalance {
                    channel_id: channel.channel_id,
                    peer: channel.counterparty.node_id,
                    funding: channel.funding_txo.map(|txo| txo.into_bitcoin_outpoint()),
                    contract: binding.contract,
                    local,
                    remote,
                })
            })
            .collect()
    }

    pub fn release_wallet(&self) -> Result<crate::ReleasedWallet<'_>, RgbLaneError> {
        self.runtime
            .release_wallet()
            .ok_or_else(|| RgbLaneError::Wallet("the wallet cannot be put down".into()))
    }

    pub fn precision(&self, contract: &str) -> Result<Option<u8>, RgbLaneError> {
        let contract = ContractId::new(contract)
            .map_err(|error| RgbLaneError::Funding(format!("{error:?}")))?;
        self.runtime
            .with_adapter(move |adapter| {
                adapter.list_nia_assets().map(|assets| {
                    assets
                        .into_iter()
                        .find(|asset| asset.contract_id == contract)
                        .map(|asset| asset.precision)
                })
            })
            .ok_or_else(runtime_gone)?
            .map_err(|error| RgbLaneError::Wallet(format!("{error:?}")))
    }

    pub fn payment_request<B: RawTransactionSink>(
        &self,
        components: &NodeComponents<B>,
        expiry_secs: u32,
    ) -> Result<([u8; 32], [u8; 32]), RgbLaneError> {
        let (hash, secret) = components
            .channel_manager
            .create_inbound_payment(None, expiry_secs, None)
            .map_err(|()| RgbLaneError::Refused("no payment hash".into()))?;
        Ok((hash.0, secret.0))
    }

    pub fn pay<B: RawTransactionSink>(
        &self,
        components: &NodeComponents<B>,
        funding: OutPoint,
        units: u64,
        carrier_msat: u64,
        hash: [u8; 32],
        secret: [u8; 32],
    ) -> Result<(), RgbLaneError> {
        let rgb_keys: Vec<[u8; 32]> = components
            .channel_manager
            .rgb_channels()
            .into_iter()
            .map(|(keys_id, _, _)| keys_id)
            .collect();
        let channel = components
            .channel_manager
            .list_channels()
            .into_iter()
            .find(|channel| {
                channel.is_usable
                    && rgb_keys.contains(&channel.channel_keys_id)
                    && channel.funding_txo.map(|txo| txo.into_bitcoin_outpoint()) == Some(funding)
            })
            .ok_or(RgbLaneError::NoUsableChannel)?;
        let peer = channel.counterparty.node_id;
        let short_channel_id = channel
            .get_outbound_payment_scid()
            .ok_or(RgbLaneError::NoUsableChannel)?;
        let route = direct_route(peer, short_channel_id, units, carrier_msat);
        components
            .channel_manager
            .send_payment_with_route(
                route,
                PaymentHash(hash),
                RecipientOnionFields::secret_only(PaymentSecret(secret)),
                PaymentId(hash),
            )
            .map_err(|error| match error {
                RetryableSendFailure::DuplicatePayment => RgbLaneError::AlreadySending,
                error => RgbLaneError::Refused(format!("{error:?}")),
            })
    }

    pub fn remember_closes<B: RawTransactionSink>(&self, components: &NodeComponents<B>) {
        let mut closes = self.closes.lock().unwrap();
        let mut changed = false;
        for (funding, lane) in self.live_lanes(components) {
            if closes.get(&funding) != Some(&lane) {
                closes.insert(funding, lane);
                changed = true;
            }
        }
        if changed {
            if let Err(error) = write_closes(&self.closes_path, &closes) {
                eprintln!("rgb lanes: writing {CLOSES_FILE}: {error}");
            }
        }
    }

    pub async fn settle_closes<B: RawTransactionSink>(
        &self,
        components: &NodeComponents<B>,
    ) {
        let open: Vec<OutPoint> = components
            .channel_manager
            .list_channels()
            .into_iter()
            .filter_map(|channel| channel.funding_txo.map(|txo| txo.into_bitcoin_outpoint()))
            .collect();
        let closed: Vec<(OutPoint, ClosingLane)> = self
            .closes
            .lock()
            .unwrap()
            .iter()
            .filter(|(funding, _)| !open.contains(funding))
            .map(|(funding, lane)| (*funding, lane.clone()))
            .collect();
        for (funding, lane) in closed {
            match self.settle_close(funding, lane).await {
                Ok(Some(txid)) => {
                    eprintln!("rgb lanes: close of {funding} settled in {txid}");
                    let mut closes = self.closes.lock().unwrap();
                    closes.remove(&funding);
                    if let Err(error) = write_closes(&self.closes_path, &closes) {
                        eprintln!("rgb lanes: writing {CLOSES_FILE}: {error}");
                    }
                }
                Ok(None) => {}
                Err(error) => eprintln!("rgb lanes: settling the close of {funding}: {error}"),
            }
        }
    }

    async fn settle_close(
        &self,
        funding: OutPoint,
        lane: ClosingLane,
    ) -> Result<Option<bitcoin::Txid>, String> {
        let Some(observed) = self.closing_transaction(funding).await? else {
            return Ok(None);
        };
        let txid = observed.compute_txid();
        let (closing, on_chain) = strip_anchor(&observed)?;
        let assignments = candidate_assignments(&lane, closing.output.len())?;
        let binding = lane.binding.clone();
        let funding_text = funding.to_string();
        let runtime = self.runtime.clone();
        tokio::task::spawn_blocking(move || {
            runtime.with_adapter(move |adapter| {
                settle_matching(
                    adapter,
                    &binding,
                    &funding_text,
                    &assignments,
                    &closing,
                    &observed,
                    on_chain,
                )
            })
        })
        .await
        .map_err(|error| error.to_string())?
        .ok_or_else(|| "the rgb runtime is gone".to_owned())??;
        Ok(Some(txid))
    }

    async fn closing_transaction(&self, funding: OutPoint) -> Result<Option<Transaction>, String> {
        let client = crate::http::async_client()?;
        let get = |path: String| {
            let client = client.clone();
            let url = format!("{}{path}", self.esplora);
            async move {
                client
                    .get(url)
                    .timeout(ESPLORA_TIMEOUT)
                    .send()
                    .await
                    .map_err(|error| error.to_string())?
                    .error_for_status()
                    .map_err(|error| error.to_string())?
                    .text()
                    .await
                    .map_err(|error| error.to_string())
            }
        };
        let spend: Value = serde_json::from_str(
            &get(format!("/tx/{}/outspend/{}", funding.txid, funding.vout)).await?,
        )
        .map_err(|error| error.to_string())?;
        if spend.get("spent").and_then(Value::as_bool) != Some(true)
            || spend.pointer("/status/confirmed").and_then(Value::as_bool) != Some(true)
        {
            return Ok(None);
        }
        let txid = spend
            .get("txid")
            .and_then(Value::as_str)
            .ok_or("esplora named no spender")?;
        let raw = get(format!("/tx/{txid}/hex")).await?;
        let bytes: Vec<u8> = bitcoin::hex::FromHex::from_hex(raw.trim())
            .map_err(|error: bitcoin::hex::HexToBytesError| error.to_string())?;
        let transaction: Transaction =
            bitcoin::consensus::deserialize(&bytes).map_err(|error| error.to_string())?;
        if transaction.compute_txid().to_string() != txid {
            return Err("esplora returned a different transaction".into());
        }
        Ok(Some(transaction))
    }
}

pub fn rgb_user_config(mut config: UserConfig) -> UserConfig {
    config.advertise_rgb_channel = true;
    config
}

fn runtime_gone() -> RgbLaneError {
    RgbLaneError::Wallet("the rgb runtime is gone".into())
}

fn require_capacity(funding_sats: u64, max_channel_sats: u64) -> Result<(), RgbLaneError> {
    if funding_sats > max_channel_sats {
        return Err(RgbLaneError::Funding(format!(
            "a {funding_sats} sat channel needs more bitcoin than the lane wallet holds; \
             it can fund at most {max_channel_sats} sats"
        )));
    }
    Ok(())
}

fn plan_open(
    adapter: &mut PinnedRgbAdapter,
    contract: &ContractId,
    units: u64,
    funding_sats: u64,
    fee_rate_sat_vb: u64,
) -> Result<crate::FundingPlan, RgbLaneError> {
    let wallet = |error: vout_rgb::RgbAdapterError| RgbLaneError::Wallet(format!("{error:?}"));
    let online = adapter.go_online().map_err(wallet)?;
    adapter.synchronize(online).map_err(wallet)?;
    let capacity = adapter
        .lightning_funding_capacity(contract, fee_rate_sat_vb)
        .map_err(wallet)?;
    require_capacity(funding_sats, capacity.max_channel_sats)?;
    let asset = adapter
        .list_nia_assets()
        .map_err(wallet)?
        .into_iter()
        .find(|asset| asset.contract_id == *contract)
        .ok_or_else(|| RgbLaneError::Wallet("this wallet does not hold that contract".into()))?;
    let available: Vec<AssetAllocation> = adapter
        .list_allocations(false)
        .map_err(wallet)?
        .into_iter()
        .filter(|allocation| allocation.contract_id == *contract)
        .filter_map(|allocation| {
            let vout_rgb::SdkAssignment::Fungible(amount) = allocation.assignment else {
                return None;
            };
            Some(AssetAllocation {
                outpoint: allocation.outpoint.parse().ok()?,
                amount: amount.base_units(),
            })
        })
        .collect();
    plan_funding(
        contract.as_str(),
        asset.precision,
        &available,
        units,
        &FundingPolicy::default(),
    )
    .map_err(|error| RgbLaneError::Funding(error.to_string()))
}

fn direct_route(peer: PublicKey, short_channel_id: u64, units: u64, carrier_msat: u64) -> Route {
    Route {
        paths: vec![RoutePath {
            hops: vec![RouteHop {
                pubkey: peer,
                node_features: NodeFeatures::empty(),
                short_channel_id,
                channel_features: ChannelFeatures::empty(),
                fee_msat: carrier_msat,
                cltv_expiry_delta: FINAL_CLTV_DELTA,
                maybe_announced_channel: false,
                rgb_amount: Some(units),
                asset_amount: None,
            }],
            blinded_tail: None,
        }],
        route_params: None,
    }
}

fn strip_anchor(observed: &Transaction) -> Result<(Transaction, [u8; 32]), String> {
    let mut closing = observed.clone();
    for input in &mut closing.input {
        input.witness = bitcoin::Witness::new();
    }
    if closing.output.is_empty() {
        return Err("a closing transaction with no outputs".into());
    }
    let anchor = closing.output.remove(CLOSING_ANCHOR_VOUT as usize);
    let script = anchor.script_pubkey.as_bytes();
    if anchor.value != bitcoin::Amount::ZERO || script.len() != 34 || script[..2] != [0x6a, 0x20] {
        return Err("the closing transaction carries no cooperative-close rgb anchor".into());
    }
    let mut on_chain = [0u8; 32];
    on_chain.copy_from_slice(&script[2..]);
    Ok((closing, on_chain))
}

fn candidate_assignments(
    lane: &ClosingLane,
    outputs: usize,
) -> Result<Vec<Vec<RgbCommitmentOutput>>, String> {
    match outputs {
        1 => Ok(vec![place(&[lane.local.saturating_add(lane.remote)])]),
        2 => Ok(vec![
            place(&[lane.local, lane.remote]),
            place(&[lane.remote, lane.local]),
        ]),
        other => Err(format!(
            "a closing transaction with {other} balance outputs"
        )),
    }
}

fn place(amounts: &[u64]) -> Vec<RgbCommitmentOutput> {
    amounts
        .iter()
        .enumerate()
        .filter(|(_, amount)| **amount > 0)
        .map(|(index, amount)| RgbCommitmentOutput {
            vout: index as u32 + CLOSING_ANCHOR_VOUT + 1,
            amount: *amount,
        })
        .collect()
}

fn fund_through_review(
    adapter: &mut PinnedRgbAdapter,
    operation: &OperationId,
    request: LightningFundingRequest,
    sign: &FundingSigner,
) -> Result<PreparedLightningFunding, String> {
    let contract = request.contract_id.clone();
    let amount = request.amount;
    let funding_sats = request.funding_sats;
    let fee_rate_sat_vb = request.fee_rate_sat_vb;
    let reviewed = adapter
        .prepare_lightning_funding_for_review(operation, request)
        .map_err(|error| format!("{error:?}"))?;
    let signed = sign(FundingToSign {
        operation: operation.clone(),
        contract,
        amount,
        funding_sats,
        fee_rate_sat_vb,
        unsigned: reviewed.unsigned_psbt.clone(),
        funding_vout: reviewed.funding_vout,
        change_output_indices: reviewed.change_output_indices.clone(),
        spent_outpoints: reviewed.spent_outpoints.clone(),
    });
    match signed {
        Ok(signed) => adapter
            .complete_reviewed_lightning_funding(reviewed, &signed)
            .map_err(|error| format!("{error:?}")),
        Err(error) => {
            let _ = adapter.abandon_lightning_funding_review(reviewed);
            Err(error)
        }
    }
}

fn settle_matching(
    adapter: &mut PinnedRgbAdapter,
    binding: &RgbChannelBinding,
    funding: &str,
    assignments: &[Vec<RgbCommitmentOutput>],
    closing: &Transaction,
    observed: &Transaction,
    on_chain: [u8; 32],
) -> Result<[u8; 32], String> {
    for outputs in assignments {
        let request = anchor_request(binding, funding, outputs, closing, CLOSING_ANCHOR_VOUT)
            .ok_or_else(|| "the channel binding is not a contract id".to_owned())?;
        if adapter.rgb_commitment_anchor(&request).ok() == Some(on_chain) {
            let operation = OperationId::new(format!("ln-close-{funding}"))
                .map_err(|error| format!("{error:?}"))?;
            return adapter
                .settle_lightning_close(&operation, &request, observed)
                .map_err(|error| format!("{error:?}"));
        }
    }
    Err("no allocation reproduces the anchor on chain".into())
}

fn read_closes(path: &Path) -> Result<BTreeMap<OutPoint, ClosingLane>, String> {
    let text = match std::fs::read_to_string(path) {
        Ok(text) => text,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(BTreeMap::new()),
        Err(error) => return Err(error.to_string()),
    };
    let value: Value = serde_json::from_str(&text).map_err(|error| error.to_string())?;
    let entries = value.as_array().ok_or("rgb closes must be a list")?;
    entries
        .iter()
        .map(close_from_json)
        .collect::<Option<BTreeMap<_, _>>>()
        .ok_or_else(|| "a malformed rgb close".into())
}

fn close_from_json(entry: &Value) -> Option<(OutPoint, ClosingLane)> {
    let number = |key: &str| entry.get(key)?.as_u64();
    Some((
        entry.get("funding")?.as_str()?.parse().ok()?,
        ClosingLane {
            binding: RgbChannelBinding {
                contract: entry.get("contract")?.as_str()?.to_owned(),
                precision: u8::try_from(number("precision")?).ok()?,
                channel_amount: number("channel_amount")?,
            },
            local: number("local")?,
            remote: number("remote")?,
        },
    ))
}

fn write_closes(path: &Path, closes: &BTreeMap<OutPoint, ClosingLane>) -> std::io::Result<()> {
    let entries: Vec<Value> = closes
        .iter()
        .map(|(funding, lane)| {
            json!({
                "funding": funding.to_string(),
                "contract": lane.binding.contract,
                "precision": lane.binding.precision,
                "channel_amount": lane.binding.channel_amount,
                "local": lane.local,
                "remote": lane.remote,
            })
        })
        .collect();
    let staged = path.with_extension("json.tmp");
    std::fs::write(&staged, serde_json::to_vec_pretty(&entries)?)?;
    std::fs::rename(staged, path)
}

#[cfg(test)]
mod tests {
    use super::*;
    use bitcoin::hashes::Hash as _;

    fn lane(local: u64, remote: u64) -> ClosingLane {
        ClosingLane {
            binding: RgbChannelBinding {
                contract: "rgb:test".into(),
                precision: 0,
                channel_amount: local + remote,
            },
            local,
            remote,
        }
    }

    fn funding(byte: u8) -> OutPoint {
        OutPoint {
            txid: bitcoin::Txid::from_byte_array([byte; 32]),
            vout: 1,
        }
    }

    #[test]
    fn an_open_the_wallet_can_fund_goes_ahead() {
        assert!(require_capacity(400_000, 400_000).is_ok());
        assert!(require_capacity(399_999, 400_000).is_ok());
    }

    #[test]
    fn an_open_the_wallet_cannot_fund_is_refused_before_the_peer_hears_of_it() {
        let error = require_capacity(400_000, 399_715).unwrap_err();
        assert!(matches!(&error, RgbLaneError::Funding(reason) if reason.contains("399715")));
    }

    #[test]
    fn closes_survive_a_restart() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(CLOSES_FILE);
        let closes = BTreeMap::from([(funding(1), lane(700, 300)), (funding(2), lane(0, 50))]);
        write_closes(&path, &closes).unwrap();
        assert_eq!(read_closes(&path).unwrap(), closes);
    }

    #[test]
    fn no_file_means_no_closes() {
        let dir = tempfile::tempdir().unwrap();
        assert!(
            read_closes(&dir.path().join(CLOSES_FILE))
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn two_outputs_try_both_owners() {
        let tried = candidate_assignments(&lane(700, 300), 2).unwrap();
        assert_eq!(
            tried[0],
            vec![
                RgbCommitmentOutput {
                    vout: 1,
                    amount: 700
                },
                RgbCommitmentOutput {
                    vout: 2,
                    amount: 300
                }
            ]
        );
        assert_eq!(
            tried[1],
            vec![
                RgbCommitmentOutput {
                    vout: 1,
                    amount: 300
                },
                RgbCommitmentOutput {
                    vout: 2,
                    amount: 700
                }
            ]
        );
    }

    #[test]
    fn one_output_carries_the_whole_amount() {
        assert_eq!(
            candidate_assignments(&lane(0, 300), 1).unwrap(),
            vec![vec![RgbCommitmentOutput {
                vout: 1,
                amount: 300
            }]]
        );
        assert!(candidate_assignments(&lane(1, 1), 3).is_err());
    }

    #[test]
    fn a_direct_route_carries_the_asset_on_its_only_hop() {
        let peer = bitcoin::secp256k1::PublicKey::from_secret_key(
            &bitcoin::secp256k1::Secp256k1::new(),
            &bitcoin::secp256k1::SecretKey::from_slice(&[7; 32]).unwrap(),
        );
        let route = direct_route(peer, 42, 1_000, 546_000);
        let hop = &route.paths[0].hops[0];
        assert_eq!(
            (
                hop.short_channel_id,
                hop.rgb_amount,
                hop.fee_msat,
                hop.pubkey
            ),
            (42, Some(1_000), 546_000, peer)
        );
        assert_eq!(route.paths.len(), 1);
    }

    #[test]
    fn an_anchor_must_lead_the_close() {
        let output = |script: bitcoin::ScriptBuf, sats| bitcoin::TxOut {
            value: bitcoin::Amount::from_sat(sats),
            script_pubkey: script,
        };
        let mut anchor = vec![0x6a, 0x20];
        anchor.extend([9u8; 32]);
        let transaction = Transaction {
            version: bitcoin::transaction::Version::TWO,
            lock_time: bitcoin::absolute::LockTime::ZERO,
            input: vec![],
            output: vec![
                output(bitcoin::ScriptBuf::from_bytes(anchor), 0),
                output(bitcoin::ScriptBuf::new(), 1_000),
            ],
        };
        let (closing, on_chain) = strip_anchor(&transaction).unwrap();
        assert_eq!((closing.output.len(), on_chain), (1, [9; 32]));
        let mut unanchored = transaction.clone();
        unanchored.output.remove(0);
        assert!(strip_anchor(&unanchored).is_err());
    }
}
