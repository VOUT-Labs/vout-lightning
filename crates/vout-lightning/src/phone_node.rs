
use crate::phone::{
    PRIVATE_CHANNEL_CONFIRMATIONS, PrivateChannelEvent, PrivateChannelSink, handle_phone_event,
    phone_asset_user_config, phone_btc_open_config, phone_fee_bumper, phone_user_config,
};
use crate::rune_payments::{RuneAmount, RunePayments, looks_like_rune_request, parse_rune_request_description, rune_request_description};
use crate::asset_router::RuneIntent;
use crate::asset_funding::{GatewayRuneSource, RuneOutputSource as _, settle_asset_funding};
use crate::asset_sweep::{AssetSweepHold, HeldOutput, signed_sweep, sweep_transaction};
use crate::phone_assets::{AssetSettings, HeldState, Invite, Invites, PHONE_CARRIER_SAT, channels_breaking_terms, held_state};
use crate::runes_funding::{FundingChange, FundingTransaction, RunesFundingError, fund_from};
use lightning::ln::msgs::AssetChannelOpen;
use crate::relay::{RelayEndpoint, RelayError, dial_via_relay_cancellable, listen_via_relay};
use crate::sweep::SweepTo;
use crate::{
    NodeComponents, NodeConfig, NodeInfrastructure, NodeNetwork, RawTransactionSink, RgbChannelBindings, RgbCommitmentSource,
    SnapshotFeeEstimator, StderrLogger, UnattendedBroadcaster, connection_layer_with, esplora_chain_source, fresh_node,
    keep_in_sync, restore_node, run_on_phone,
};

use lightning::chain::BestBlock;
use lightning::chain::channelmonitor::Balance;
use lightning::events::bump_transaction::BumpTransactionEvent;
use crate::clean_first_wallet::CleanCoinSource;
use lightning::ln::channelmanager::{Bolt11InvoiceParameters, PaymentId, RecipientOnionFields, Retry};
use lightning::ln::types::ChannelId;
use lightning::routing::router::{PaymentParameters, RouteParameters, RouteParametersConfig};
use lightning::sign::{ChannelSigner, EntropySource, SignerProvider};
use lightning::types::payment::PaymentHash;
use lightning::bolt11_invoice::{Bolt11Invoice, Bolt11InvoiceDescription, Description};

use bitcoin::hashes::{Hash, sha256};
use bitcoin::secp256k1::{Message, PublicKey, Secp256k1, ecdsa::Signature};
use bitcoin::{BlockHash, Network, ScriptBuf, Transaction};

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::str::FromStr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

const SYNC_EVERY: Duration = Duration::from_secs(30);
const SYNC_TIMEOUT: Duration = Duration::from_secs(60);
const FEES_EVERY: Duration = Duration::from_secs(600);
const RELAY_RETRY: Duration = Duration::from_secs(5);
const PEER_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const PEER_HANDSHAKE_CHECK: Duration = Duration::from_millis(20);
const PAYMENT_RETRY: Duration = Duration::from_secs(60);
const STOP_TIMEOUT: Duration = Duration::from_secs(10);

pub struct PhoneNodeSettings {
    pub network: Network,
    pub data_dir: PathBuf,
    pub seed: [u8; 32],
    pub esplora: String,
    pub relay: RelayEndpoint,
    pub wallet_script: ScriptBuf,
    pub assets: Option<AssetSettings>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LaneChannel {
    pub peer: PublicKey,
    pub channel_id: ChannelId,
    pub user_channel_id: u128,
    pub outbound: bool,
    pub capacity_sats: u64,
    pub funding: Option<bitcoin::OutPoint>,
    pub funding_key: PublicKey,
    pub confirmations: u32,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChannelSummary {
    pub channel_id: ChannelId,
    pub counterparty: PublicKey,
    pub capacity_sats: u64,
    pub outbound_msat: u64,
    pub inbound_msat: u64,
    pub reserve_sats: u64,
    pub confirmations: u32,
    pub confirmations_required: u32,
    pub ready: bool,
    pub usable: bool,
    pub funding_txid: Option<bitcoin::Txid>,
    pub runes: Option<ChannelRunes>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChannelRunes {
    pub rune: crate::rune_payments::RuneId,
    pub local: u64,
    pub remote: u64,
    pub pending: u64,
    pub funding_verified: bool,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PendingClaims {
    pub amount_sats: u64,
    pub ready_at_height: Option<u32>,
    pub held_rune_outputs: usize,
}

#[derive(Default)]
struct Queue(Mutex<Vec<PrivateChannelEvent>>);
impl PrivateChannelSink for Queue {
    fn note(&self, event: PrivateChannelEvent) {
        self.0.lock().unwrap().push(event);
    }
}


struct NoRgb;
impl RgbCommitmentSource for NoRgb {
    fn commitment_anchor(
        &self,
        _binding: &crate::RgbChannelBinding,
        _request: &lightning::ln::rgb::RgbCommitmentRequest<'_>,
    ) -> Option<[u8; 32]> {
        None
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum PhoneNodeError {
    Chain(String),
    Restore(String),
    Relay(RelayError),
    Refused(String),
}

pub struct PhoneNode<B: RawTransactionSink + 'static, W: CleanCoinSource + Send + Sync + 'static> {
    runtime: tokio::runtime::Runtime,
    components: Arc<NodeComponents<B>>,
    network: Arc<NodeNetwork<B>>,
    events: Arc<Queue>,
    expected: Arc<Invites>,
    assets: Option<AssetSettings>,
    rune_opens: Mutex<std::collections::HashMap<ChannelId, (AssetChannelOpen, u64)>>,
    runes: Arc<RunePayments>,
    relay: RelayEndpoint,
    esplora: String,
    static_keys: std::sync::OnceLock<crate::seed_recovery::StaticCloseKeys>,
    seed: [u8; 32],
    wallet_script: ScriptBuf,
    indexed_fundings: Arc<Mutex<std::collections::HashSet<ChannelId>>>,
    stop: tokio::sync::watch::Sender<bool>,
    running: tokio::task::JoinHandle<()>,
    #[cfg_attr(not(feature = "real-rgb"), allow(dead_code))]
    rgb: RgbLaneOption,
    _wallet: std::marker::PhantomData<W>,
}

type RgbLaneOption = Option<Arc<rgb_hooks::Lanes>>;

#[cfg(feature = "real-rgb")]
mod rgb_hooks {
    use super::*;
    pub(super) use crate::rgb_lanes::RgbLanes as Lanes;

    pub(super) fn equip<B: RawTransactionSink>(
        rgb: &RgbLaneOption,
        infrastructure: &mut NodeInfrastructure<B>,
        network: Network,
    ) -> Result<(), PhoneNodeError> {
        let Some(lanes) = rgb else { return Ok(()) };
        let restore = |error: String| PhoneNodeError::Restore(error);
        let address = lanes.wallet_address().map_err(|error| restore(error.to_string()))?;
        let script = bitcoin::Address::from_str(&address)
            .map_err(|error| restore(error.to_string()))?
            .require_network(network)
            .map_err(|error| restore(error.to_string()))?
            .script_pubkey();
        let shutdown = lightning::ln::script::ShutdownScript::try_from(script)
            .map_err(|_| restore("the rgb wallet address is not a shutdown script".to_owned()))?;
        infrastructure.bindings = lanes.bindings.clone();
        infrastructure.rgb = lanes.runtime.clone();
        infrastructure.sweep_destination = None;
        infrastructure.shutdown_destination = Some(Arc::new(crate::provider::ShutdownTo::new(move || Ok(shutdown.clone()))));
        Ok(())
    }

    pub(super) fn user_config(phone: lightning::util::config::UserConfig) -> lightning::util::config::UserConfig {
        crate::rgb_lanes::rgb_user_config(phone)
    }

    pub(super) fn contract_of(rgb: &RgbLaneOption, context_data: &[u8]) -> Option<(String, u8)> {
        rgb.as_ref()?.registry.contract_of(context_data)
    }

    pub(super) fn start<B: RawTransactionSink + 'static>(
        rgb: &RgbLaneOption,
        runtime: &tokio::runtime::Runtime,
        components: &Arc<NodeComponents<B>>,
    ) -> Result<(), PhoneNodeError> {
        let Some(lanes) = rgb.clone() else { return Ok(()) };
        lanes.restore_bindings(components);
        let _entered = runtime.enter();
        lanes.serve().map_err(PhoneNodeError::Restore)?;
        let components = components.clone();
        runtime.spawn(async move {
            loop {
                lanes.remember_closes(&components);
                lanes.settle_closes(&components).await;
                tokio::time::sleep(SYNC_EVERY).await;
            }
        });
        Ok(())
    }

    pub(super) async fn consumes<B: RawTransactionSink>(
        rgb: &RgbLaneOption,
        components: &NodeComponents<B>,
        event: &lightning::events::Event,
    ) -> bool {
        let Some(lanes) = rgb else { return false };
        let funding_is_ours = lanes.owns_funding(event);
        lanes.handle(components, event).await;
        funding_is_ours
    }
}

#[cfg(not(feature = "real-rgb"))]
mod rgb_hooks {
    use super::*;
    pub(super) type Lanes = std::convert::Infallible;

    pub(super) fn equip<B: RawTransactionSink>(
        _: &RgbLaneOption,
        _: &mut NodeInfrastructure<B>,
        _: Network,
    ) -> Result<(), PhoneNodeError> {
        Ok(())
    }

    pub(super) fn user_config(phone: lightning::util::config::UserConfig) -> lightning::util::config::UserConfig {
        phone
    }

    pub(super) fn contract_of(_: &RgbLaneOption, _: &[u8]) -> Option<(String, u8)> {
        None
    }

    pub(super) fn start<B: RawTransactionSink + 'static>(
        _: &RgbLaneOption,
        _: &tokio::runtime::Runtime,
        _: &Arc<NodeComponents<B>>,
    ) -> Result<(), PhoneNodeError> {
        Ok(())
    }

    pub(super) async fn consumes<B: RawTransactionSink>(
        _: &RgbLaneOption,
        _: &NodeComponents<B>,
        _: &lightning::events::Event,
    ) -> bool {
        false
    }
}

async fn chain_tip(esplora: &str) -> Result<BestBlock, String> {
    let client = crate::http::async_client()?;
    let text = |path: &'static str| {
        let url = format!("{esplora}{path}");
        let client = client.clone();
        async move {
            client.get(url).timeout(Duration::from_secs(20)).send().await.map_err(|e| e.to_string())?
                .error_for_status().map_err(|e| e.to_string())?
                .text().await.map_err(|e| e.to_string())
        }
    };
    let (height_raw, hash_raw) = tokio::try_join!(
        text("/blocks/tip/height"),
        text("/blocks/tip/hash"),
    )?;
    let height: u32 = height_raw.trim().parse().map_err(|_| "tip height".to_owned())?;
    let hash = BlockHash::from_str(hash_raw.trim()).map_err(|_| "tip hash".to_owned())?;
    Ok(BestBlock::new(hash, height))
}

async fn fee_estimates(esplora: &str) -> Option<BTreeMap<u16, u64>> {
    let answer = crate::http::async_client().ok()?
        .get(format!("{esplora}/fee-estimates"))
        .timeout(Duration::from_secs(20))
        .send()
        .await
        .ok()?
        .error_for_status()
        .ok()?;
    let parsed: BTreeMap<String, f64> = answer.json().await.ok()?;
    let estimates: BTreeMap<u16, u64> = parsed
        .into_iter()
        .filter_map(|(target, rate)| Some((target.parse().ok()?, rate.ceil().max(1.0) as u64)))
        .collect();
    (!estimates.is_empty()).then_some(estimates)
}

impl<B: RawTransactionSink + 'static, W: CleanCoinSource + Send + Sync + 'static> PhoneNode<B, W> {
    pub fn start(settings: PhoneNodeSettings, sink: B, wallet: Arc<W>) -> Result<Self, PhoneNodeError> {
        Self::start_with(settings, sink, wallet, None)
    }

    pub fn start_with(
        settings: PhoneNodeSettings,
        sink: B,
        wallet: Arc<W>,
        extension: Option<Arc<dyn crate::PeerExtension>>,
    ) -> Result<Self, PhoneNodeError> {
        Self::start_inner(settings, sink, wallet, extension, None)
    }

    #[cfg(feature = "real-rgb")]
    pub fn start_with_rgb(
        settings: PhoneNodeSettings,
        sink: B,
        wallet: Arc<W>,
        extension: Option<Arc<dyn crate::PeerExtension>>,
        rgb: crate::rgb_lanes::RgbLaneSettings,
    ) -> Result<Self, PhoneNodeError> {
        std::fs::create_dir_all(&settings.data_dir).map_err(|error| PhoneNodeError::Restore(error.to_string()))?;
        let lanes = crate::rgb_lanes::RgbLanes::new(rgb, &settings.data_dir, settings.esplora.trim_end_matches('/'))
            .map_err(PhoneNodeError::Restore)?;
        Self::start_inner(settings, sink, wallet, extension, Some(Arc::new(lanes)))
    }

    fn start_inner(
        settings: PhoneNodeSettings,
        sink: B,
        wallet: Arc<W>,
        extension: Option<Arc<dyn crate::PeerExtension>>,
        rgb: RgbLaneOption,
    ) -> Result<Self, PhoneNodeError> {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .thread_name("vout-private-channel")
            .build()
            .map_err(|error| PhoneNodeError::Chain(error.to_string()))?;
        let esplora = settings.esplora.trim_end_matches('/').to_owned();
        let esplora_for_recovery = esplora.clone();
        let restoring = settings.data_dir.join("manager").exists();
        let fees = Arc::new(SnapshotFeeEstimator::empty());
        let tip = if restoring {
            // `restore_node` loads the persisted chain tip from `manager` and
            // `keep_in_sync` catches up asynchronously; avoid blocking startup
            // for up to 20-40s on remote Esplora I/O when restoring local state.
            let esplora_bg = esplora.clone();
            let fees_bg = fees.clone();
            runtime.spawn(async move {
                if let Some(estimates) = fee_estimates(&esplora_bg).await {
                    fees_bg.refresh(estimates);
                }
            });
            BestBlock::from_network(settings.network)
        } else {
            let (tip, estimates) = runtime.block_on(async { tokio::join!(chain_tip(&esplora), fee_estimates(&esplora)) });
            if let Some(estimates) = estimates {
                fees.refresh(estimates);
            }
            tip.map_err(PhoneNodeError::Chain)?
        };
        let logger = Arc::new(StderrLogger::new());
        let script = settings.wallet_script.clone();
        let mut infrastructure = NodeInfrastructure {
            broadcaster: Arc::new(UnattendedBroadcaster::new(sink)),
            fee_estimator: fees.clone(),
            logger: logger.clone(),
            chain_filter: Some(esplora_chain_source(esplora.clone(), logger).map_err(PhoneNodeError::Chain)?),
            bindings: Arc::new(RgbChannelBindings::new()),
            rgb: Arc::new(NoRgb),
            sweep_destination: Some(Arc::new(SweepTo::new(move || Ok(script.clone())))),
            shutdown_destination: None,
            justice_destination: Some(settings.wallet_script.clone()),
        };
        rgb_hooks::equip(&rgb, &mut infrastructure, settings.network)?;
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap_or_default();
        let config = NodeConfig {
            network: settings.network,
            data_dir: settings.data_dir.clone(),
            seed: settings.seed,
            now_secs: now.as_secs(),
            now_nanos: now.subsec_nanos(),
            best_block: tip,
            user_config: if rgb.is_some() {
                rgb_hooks::user_config(phone_user_config())
            } else if settings.assets.is_some() {
                phone_asset_user_config()
            } else {
                phone_user_config()
            },
        };
        std::fs::create_dir_all(&settings.data_dir).map_err(|error| PhoneNodeError::Restore(error.to_string()))?;
        let components = if settings.data_dir.join("manager").exists() {
            restore_node(config, infrastructure, |data| rgb_hooks::contract_of(&rgb, data))
                .map_err(|error| PhoneNodeError::Restore(format!("{error:?}")))?
        } else {
            fresh_node(config, infrastructure)
        };
        let components = Arc::new(components);
        rgb_hooks::start(&rgb, &runtime, &components)?;
        let now_secs = now.as_secs() as u32;
        let network = Arc::new(runtime.block_on(async { connection_layer_with(&components, None, now_secs, None, extension) }));
        let events = Arc::new(Queue::default());
        let expected = Arc::new(match settings.assets {
            Some(_) => Invites::load(&settings.data_dir).map_err(PhoneNodeError::Restore)?,
            None => Invites::in_memory(),
        });
        let runes = Arc::new(RunePayments::load(&settings.data_dir).map_err(PhoneNodeError::Restore)?);
        let (stop, stopped) = tokio::sync::watch::channel(false);

        let bumper = Arc::new(phone_fee_bumper(&components, wallet.clone()));
        let handler = {
            let (components, events, expected, runes, rgb) =
                (components.clone(), events.clone(), expected.clone(), runes.clone(), rgb.clone());
            move |event: lightning::events::Event| {
                let (components, events, expected, runes, rgb, bumper) =
                    (components.clone(), events.clone(), expected.clone(), runes.clone(), rgb.clone(), bumper.clone());
                async move {
                    if rgb_hooks::consumes(&rgb, &components, &event).await {
                        return Ok(());
                    }
                    let bump = |event: &BumpTransactionEvent| bumper.handle_event(event);
                    handle_phone_event(&components, expected.as_ref(), events.as_ref(), &runes, &bump, event)
                }
            }
        };
        let (components_for_run, network_for_run) = (components.clone(), network.clone());
        let running = runtime.spawn(async move {
            let _ = run_on_phone(components_for_run, network_for_run, handler, stopped).await;
        });
        runtime.spawn(keep_in_sync(components.clone(), SYNC_EVERY, SYNC_TIMEOUT));
        let indexed_fundings = Arc::new(Mutex::new(std::collections::HashSet::new()));
        if let Some(assets) = settings.assets.clone() {
            let source = GatewayRuneSource::new("gateway", assets.rune_source.clone()).map_err(PhoneNodeError::Chain)?;
            let tick = AssetTick {
                indexed_fundings: indexed_fundings.clone(),
                components: components.clone(),
                invites: expected.clone(),
                source,
                assets,
                wallet: wallet.clone(),
                wallet_script: settings.wallet_script.clone(),
                esplora: esplora.clone(),
                fees: fees.clone(),
            };
            runtime.spawn(async move {
                loop {
                    tick.run().await;
                    tokio::time::sleep(SYNC_EVERY).await;
                }
            });
        }
        runtime.spawn(async move {
            loop {
                tokio::time::sleep(FEES_EVERY).await;
                if let Some(estimates) = fee_estimates(&esplora).await {
                    fees.refresh(estimates);
                }
            }
        });
        {
            let (peers, secret, relay) = (network.peers.clone(), components.keys.get_node_secret_key(), settings.relay.clone());
            runtime.spawn(async move {
                loop {
                    match listen_via_relay(peers.clone(), relay.clone(), secret).await {
                        Ok((_, connection)) => {
                            tokio::spawn(connection);
                        }
                        Err(_) => tokio::time::sleep(RELAY_RETRY).await,
                    }
                }
            });
        }
        Ok(Self {
            runtime,
            components,
            network,
            events,
            expected,
            assets: settings.assets,
            rune_opens: Mutex::new(std::collections::HashMap::new()),
            runes,
            relay: settings.relay,
            esplora: esplora_for_recovery,
            static_keys: std::sync::OnceLock::new(),
            seed: settings.seed,
            wallet_script: settings.wallet_script,
            indexed_fundings,
            stop,
            running,
            rgb,
            _wallet: std::marker::PhantomData,
        })
    }

    /// Signal background tasks and connected peers to stop without requiring
    /// unique ownership (e.g. while a lock-free `connect`/`recover` holds an `Arc`).
    pub fn signal_stop(&self) {
        let _ = self.stop.send(true);
        self.network.peers.disconnect_all_peers();
    }

    pub fn stop(self) {
        self.signal_stop();
        let running = self.running;
        let _ = self.runtime.block_on(async move { tokio::time::timeout(STOP_TIMEOUT, running).await });
        self.runtime.shutdown_timeout(Duration::from_secs(1));
    }

    pub fn node_id(&self) -> PublicKey {
        self.components.channel_manager.get_our_node_id()
    }

    pub fn sign(&self, message: &str) -> Signature {
        let digest = Message::from_digest(sha256::Hash::hash(message.as_bytes()).to_byte_array());
        Secp256k1::signing_only().sign_ecdsa(&digest, &self.components.keys.get_node_secret_key())
    }

    pub fn expect_channel(&self, peer: PublicKey, sats: u64) {
        let _ = self.expected.add(Invite { peer, sats, runes: None });
    }

    pub fn settled_balance_msat(&self, peer: &PublicKey, channel_id: &ChannelId) -> Option<(u64, u64)> {
        self.components.channel_manager.settled_balance_msat(peer, channel_id)
    }

    pub fn lane_channels(&self) -> Vec<LaneChannel> {
        let secp = Secp256k1::new();
        self.components
            .channel_manager
            .list_channels()
            .into_iter()
            .map(|channel| LaneChannel {
                peer: channel.counterparty.node_id,
                channel_id: channel.channel_id,
                user_channel_id: channel.user_channel_id,
                outbound: channel.is_outbound,
                capacity_sats: channel.channel_value_satoshis,
                funding: channel.funding_txo.map(|txo| txo.into_bitcoin_outpoint()),
                funding_key: self
                    .components
                    .signer_provider
                    .derive_channel_signer(channel.channel_keys_id)
                    .pubkeys(&secp)
                    .funding_pubkey,
                confirmations: channel.confirmations.unwrap_or(0),
            })
            .collect()
    }

    pub fn wake_peers(&self) {
        self.network.peers.process_events();
    }

    pub fn is_connected(&self, peer: &PublicKey) -> bool {
        self.network.peers.peer_by_node_id(peer).is_some()
    }

    pub fn connect(&self, peer: PublicKey) -> Result<(), PhoneNodeError> {
        if self.is_connected(&peer) {
            return Ok(());
        }
        let secret = self.components.keys.get_node_secret_key();
        self.runtime.block_on(async {
            let (connection, shutdown) = dial_via_relay_cancellable(self.network.peers.clone(), self.relay.clone(), secret, peer)
                .await.map_err(PhoneNodeError::Relay)?;
            let mut driving = tokio::spawn(connection);
            let deadline = tokio::time::sleep(PEER_HANDSHAKE_TIMEOUT);
            tokio::pin!(deadline);
            let mut check = tokio::time::interval(PEER_HANDSHAKE_CHECK);
            check.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            let result = loop {
                tokio::select! {
                    biased;
                    _ = &mut driving => break Err(PhoneNodeError::Relay(RelayError::Unreachable)),
                    _ = &mut deadline => break Err(PhoneNodeError::Relay(RelayError::Unreachable)),
                    _ = check.tick() => {
                        if self.is_connected(&peer) {
                            break Ok(());
                        }
                    }
                }
            };
            if result.is_err() {
                let _ = shutdown.shutdown(std::net::Shutdown::Both);
            }
            result
        })
    }

    pub fn open(&self, peer: PublicKey, sats: u64, user_channel_id: u128) -> Result<ChannelId, PhoneNodeError> {
        let config = self.assets.as_ref().map(|_| phone_btc_open_config());
        self.components
            .channel_manager
            .create_channel(peer, sats, 0, user_channel_id, None, config)
            .map_err(|error| PhoneNodeError::Refused(format!("{error:?}")))
    }

    #[cfg(feature = "real-rgb")]
    fn rgb_lanes(&self) -> Result<&crate::rgb_lanes::RgbLanes, crate::RgbLaneError> {
        self.rgb.as_deref().ok_or(crate::RgbLaneError::Disabled)
    }

    #[cfg(feature = "real-rgb")]
    pub fn open_rgb(
        &self,
        peer: PublicKey,
        sats: u64,
        contract: &str,
        units: u64,
        user_channel_id: u128,
    ) -> Result<ChannelId, crate::RgbLaneError> {
        let terms = crate::ChannelTerms {
            counterparty: peer,
            funding_satoshis: sats,
            push_msat: 0,
            user_channel_id,
            config: rgb_hooks::user_config(phone_user_config()),
        };
        self.rgb_lanes()?.open(&self.components, terms, contract, units)
    }

    #[cfg(feature = "real-rgb")]
    pub fn rgb_lane_balances(&self) -> Vec<crate::RgbLaneBalance> {
        self.rgb.as_ref().map(|lanes| lanes.balances(&self.components)).unwrap_or_default()
    }

    #[cfg(feature = "real-rgb")]
    pub fn release_rgb_wallet(&self) -> Result<crate::ReleasedWallet<'_>, crate::RgbLaneError> {
        self.rgb_lanes()?.release_wallet()
    }

    #[cfg(feature = "real-rgb")]
    pub fn rgb_precision(&self, contract: &str) -> Result<Option<u8>, crate::RgbLaneError> {
        self.rgb_lanes()?.precision(contract)
    }

    #[cfg(feature = "real-rgb")]
    pub fn rgb_payment_request(&self, expiry_secs: u32) -> Result<([u8; 32], [u8; 32]), crate::RgbLaneError> {
        self.rgb_lanes()?.payment_request(&self.components, expiry_secs)
    }

    #[cfg(feature = "real-rgb")]
    pub fn pay_rgb(
        &self,
        funding: lightning::bitcoin::OutPoint,
        units: u64,
        carrier_msat: u64,
        payment_hash: [u8; 32],
        payment_secret: [u8; 32],
    ) -> Result<(), crate::RgbLaneError> {
        self.rgb_lanes()?.pay(&self.components, funding, units, carrier_msat, payment_hash, payment_secret)
    }

    pub fn expect_rune_channel(&self, peer: PublicKey, sats: u64, rune: crate::rune_payments::RuneId, amount: u64) -> Result<(), PhoneNodeError> {
        if self.assets.is_none() {
            return Err(PhoneNodeError::Refused("Runes channels are not on for this network".to_owned()));
        }
        self.expected.add(Invite { peer, sats, runes: Some((rune, amount)) }).map_err(PhoneNodeError::Restore)
    }

    pub fn open_runes(&self, peer: PublicKey, sats: u64, rune: crate::rune_payments::RuneId, amount: u64, user_channel_id: u128) -> Result<ChannelId, PhoneNodeError> {
        if self.assets.is_none() {
            return Err(PhoneNodeError::Refused("Runes channels are not on for this network".to_owned()));
        }
        if amount == 0 {
            return Err(PhoneNodeError::Refused("a Runes channel needs an amount".to_owned()));
        }
        let terms = AssetChannelOpen::runes(rune.0, rune.1, amount, PHONE_CARRIER_SAT);
        let mut config = phone_asset_user_config();
        config.asset_open = Some(terms);
        let temporary = self
            .components
            .channel_manager
            .create_channel(peer, sats, PHONE_CARRIER_SAT * 1000, user_channel_id, None, Some(config))
            .map_err(|error| PhoneNodeError::Refused(format!("{error:?}")))?;
        self.rune_opens.lock().unwrap().insert(temporary, (terms, sats));
        Ok(temporary)
    }

    pub fn funding_runes(&self, temporary_channel_id: ChannelId) -> Option<crate::rune_payments::RuneAmount> {
        let (terms, _) = *self.rune_opens.lock().unwrap().get(&temporary_channel_id)?;
        Some((terms.rune_id()?, terms.funding_asset_amount))
    }

    pub fn rune_funding(
        &self,
        temporary_channel_id: ChannelId,
        coins: &[lightning::events::bump_transaction::Utxo],
        funding_script: ScriptBuf,
        change: &FundingChange,
        fee_rate: bitcoin::FeeRate,
    ) -> Result<FundingTransaction, PhoneNodeError> {
        let assets = self.assets.as_ref().ok_or_else(|| PhoneNodeError::Refused("Runes channels are not on".to_owned()))?;
        let (terms, sats) = *self
            .rune_opens
            .lock()
            .unwrap()
            .get(&temporary_channel_id)
            .ok_or_else(|| PhoneNodeError::Refused("not a Runes channel we opened".to_owned()))?;
        let source = GatewayRuneSource::new("gateway", assets.rune_source.clone()).map_err(PhoneNodeError::Chain)?;
        let built: Result<FundingTransaction, RunesFundingError> = self.runtime.block_on(fund_from(
            &source,
            coins,
            &terms,
            bitcoin::Amount::from_sat(sats),
            funding_script,
            change,
            fee_rate,
        ));
        built.map_err(|error| PhoneNodeError::Refused(error.to_string()))
    }

    pub fn fund(&self, temporary_channel_id: ChannelId, peer: PublicKey, transaction: Transaction) -> Result<(), PhoneNodeError> {
        self.components
            .channel_manager
            .funding_transaction_generated(temporary_channel_id, peer, transaction)
            .map_err(|error| PhoneNodeError::Refused(format!("{error:?}")))
    }

    pub fn pay(&self, peer: PublicKey, amount_msat: u64) -> Result<[u8; 32], PhoneNodeError> {
        let payment_id = PaymentId(self.components.keys.get_secure_random_bytes());
        let params = RouteParameters::from_payment_params_and_value(PaymentParameters::for_keysend(peer, 40, false), amount_msat);
        self.components
            .channel_manager
            .send_spontaneous_payment(None, RecipientOnionFields::spontaneous_empty(), payment_id, params, Retry::Timeout(PAYMENT_RETRY))
            .map(|PaymentHash(hash)| hash)
            .map_err(|error| PhoneNodeError::Refused(format!("{error:?}")))
    }

    pub fn invoice(&self, amount_msat: u64, memo: &str, expiry_secs: u32) -> Result<String, PhoneNodeError> {
        let description = Description::new(memo.to_owned()).map_err(|error| PhoneNodeError::Refused(format!("{error:?}")))?;
        self.components
            .channel_manager
            .create_bolt11_invoice(Bolt11InvoiceParameters {
                amount_msats: Some(amount_msat),
                description: Bolt11InvoiceDescription::Direct(description),
                invoice_expiry_delta_secs: Some(expiry_secs),
                ..Default::default()
            })
            .map(|invoice| invoice.to_string())
            .map_err(|error| PhoneNodeError::Refused(format!("{error:?}")))
    }

    pub fn pay_invoice(&self, invoice: &str) -> Result<[u8; 32], PhoneNodeError> {
        let invoice = Bolt11Invoice::from_str(invoice.trim()).map_err(|error| PhoneNodeError::Refused(format!("{error:?}")))?;
        let request = Self::rune_request(&invoice)?;
        self.pay_parsed(&invoice, request)
    }

    pub fn pay_request(&self, invoice: &str, amount_msat: u64, runes: Option<RuneAmount>) -> Result<[u8; 32], PhoneNodeError> {
        let parsed = Bolt11Invoice::from_str(invoice.trim()).map_err(|error| PhoneNodeError::Refused(format!("{error:?}")))?;
        let request = Self::rune_request(&parsed)?;
        if !request_is_as_shown(parsed.amount_milli_satoshis(), request, amount_msat, runes) {
            return Err(PhoneNodeError::Refused("the request is not what was shown".to_owned()));
        }
        self.pay_parsed(&parsed, request)
    }

    fn pay_parsed(&self, invoice: &Bolt11Invoice, request: Option<RuneAmount>) -> Result<[u8; 32], PhoneNodeError> {
        if let Some(request) = request {
            return self.pay_rune_invoice(invoice, request);
        }
        let hash = *invoice.payment_hash().as_ref();
        self.components
            .channel_manager
            .pay_for_bolt11_invoice(invoice, PaymentId(hash), None, RouteParametersConfig::default(), Retry::Timeout(PAYMENT_RETRY))
            .map_err(|error| PhoneNodeError::Refused(format!("{error:?}")))?;
        Ok(hash)
    }

    fn asset_channel(&self, channel_id: ChannelId) -> Option<lightning::ln::channel_state::AssetChannelDetails> {
        self.components.channel_manager.asset_channels().into_iter().find(|channel| channel.channel_id == channel_id)
    }

    pub fn pay_runes(&self, peer: PublicKey, channel_id: ChannelId, amount: u64) -> Result<[u8; 32], PhoneNodeError> {
        let refused = |text: &str| PhoneNodeError::Refused(text.to_owned());
        let channel = self.asset_channel(channel_id).ok_or_else(|| refused("not an asset channel of ours"))?;
        let carrier_msat = channel.asset_open.carrier_sat.saturating_mul(1000);
        let payment_id = PaymentId(self.components.keys.get_secure_random_bytes());
        let intent = RuneIntent { channel: channel_id, payee: peer, amount, carrier_msat };
        self.components.router.register(payment_id, intent).map_err(refused)?;
        let params = RouteParameters::from_payment_params_and_value(PaymentParameters::for_keysend(peer, 40, false), carrier_msat);
        self.components
            .channel_manager
            .send_spontaneous_payment(None, RecipientOnionFields::spontaneous_empty(), payment_id, params, Retry::Timeout(PAYMENT_RETRY))
            .map(|PaymentHash(hash)| hash)
            .map_err(|error| {
                self.components.router.forget(&payment_id);
                PhoneNodeError::Refused(format!("{error:?}"))
            })
    }

    pub fn rune_invoice(&self, channel_id: ChannelId, amount: u64, memo: &str, expiry_secs: u32) -> Result<String, PhoneNodeError> {
        let refused = |text: &str| PhoneNodeError::Refused(text.to_owned());
        let channel = self.asset_channel(channel_id).ok_or_else(|| refused("not an asset channel of ours"))?;
        let rune = channel.asset_open.rune_id().ok_or_else(|| refused("not a Runes channel"))?;
        if amount == 0 {
            return Err(refused("a rune request needs an amount"));
        }
        let text = rune_request_description(rune, amount, memo);
        let description = Description::new(text).map_err(|error| PhoneNodeError::Refused(format!("{error:?}")))?;
        let invoice = self
            .components
            .channel_manager
            .create_bolt11_invoice(Bolt11InvoiceParameters {
                amount_msats: Some(channel.asset_open.carrier_sat.saturating_mul(1000)),
                description: Bolt11InvoiceDescription::Direct(description),
                invoice_expiry_delta_secs: Some(expiry_secs),
                ..Default::default()
            })
            .map_err(|error| PhoneNodeError::Refused(format!("{error:?}")))?;
        let hash: [u8; 32] = *invoice.payment_hash().as_ref();
        self.runes.insert(hash, (rune, amount)).map_err(PhoneNodeError::Restore)?;
        Ok(invoice.to_string())
    }

    pub fn rune_request(invoice: &Bolt11Invoice) -> Result<Option<RuneAmount>, PhoneNodeError> {
        let lightning::bolt11_invoice::Bolt11InvoiceDescriptionRef::Direct(description) = invoice.description() else { return Ok(None) };
        let text = description.as_inner().0.as_str();
        match parse_rune_request_description(text) {
            Some(request) => Ok(Some(request)),
            None if looks_like_rune_request(text) => Err(PhoneNodeError::Refused("malformed rune request".to_owned())),
            None => Ok(None),
        }
    }

    fn pay_rune_invoice(&self, invoice: &Bolt11Invoice, (rune, amount): RuneAmount) -> Result<[u8; 32], PhoneNodeError> {
        let refused = |text: &str| PhoneNodeError::Refused(text.to_owned());
        let payee = invoice.recover_payee_pub_key();
        let usable: Vec<ChannelId> = self
            .components
            .channel_manager
            .list_usable_channels()
            .into_iter()
            .filter(|details| details.counterparty.node_id == payee)
            .map(|details| details.channel_id)
            .collect();
        let channel = self
            .components
            .channel_manager
            .asset_channels()
            .into_iter()
            .find(|channel| {
                usable.contains(&channel.channel_id)
                    && channel.asset_open.rune_id() == Some(rune)
                    && channel.local_asset_amount >= amount
            })
            .ok_or_else(|| refused("no usable channel with this payee holds enough of this rune"))?;
        let carrier_msat = channel.asset_open.carrier_sat.saturating_mul(1000);
        if invoice.amount_milli_satoshis() != Some(carrier_msat) {
            return Err(refused("a rune request must ask for exactly the channel's carrier"));
        }
        let hash = *invoice.payment_hash().as_ref();
        let payment_id = PaymentId(hash);
        let intent = RuneIntent { channel: channel.channel_id, payee, amount, carrier_msat };
        self.components.router.register(payment_id, intent).map_err(refused)?;
        self.components
            .channel_manager
            .pay_for_bolt11_invoice(invoice, payment_id, None, RouteParametersConfig::default(), Retry::Timeout(PAYMENT_RETRY))
            .map_err(|error| {
                self.components.router.forget(&payment_id);
                PhoneNodeError::Refused(format!("{error:?}"))
            })?;
        Ok(hash)
    }

    pub fn close(&self, channel_id: ChannelId, peer: PublicKey, force: bool) -> Result<(), PhoneNodeError> {
        let manager = &self.components.channel_manager;
        let closed = if force {
            manager.force_close_broadcasting_latest_txn(&channel_id, &peer, "closed by its owner".to_owned())
        } else {
            manager.close_channel(&channel_id, &peer)
        };
        closed.map_err(|error| PhoneNodeError::Refused(format!("{error:?}")))
    }

    pub fn channels(&self) -> Vec<ChannelSummary> {
        let assets = self.components.channel_manager.asset_channels();
        let indexed = self.indexed_fundings.lock().map(|set| set.clone()).unwrap_or_default();
        self.components
            .channel_manager
            .list_channels()
            .into_iter()
            .map(|channel| ChannelSummary {
                channel_id: channel.channel_id,
                counterparty: channel.counterparty.node_id,
                capacity_sats: channel.channel_value_satoshis,
                outbound_msat: channel.outbound_capacity_msat,
                inbound_msat: channel.inbound_capacity_msat,
                reserve_sats: channel.unspendable_punishment_reserve.unwrap_or(0),
                confirmations: channel.confirmations.unwrap_or(0),
                confirmations_required: channel.confirmations_required.unwrap_or(PRIVATE_CHANNEL_CONFIRMATIONS),
                ready: channel.is_channel_ready,
                usable: channel.is_usable,
                funding_txid: channel.funding_txo.map(|outpoint| outpoint.txid),
                runes: assets.iter().find(|asset| asset.channel_id == channel.channel_id).and_then(channel_runes).map(|mut runes| {
                    if channel.is_outbound {
                        runes.funding_verified = indexed.contains(&channel.channel_id);
                    }
                    runes
                }),
            })
            .collect()
    }

    pub fn pending_claims(&self) -> PendingClaims {
        let open = self.components.channel_manager.list_channels();
        let open: Vec<_> = open.iter().collect();
        let balances = self.components.chain_monitor.get_claimable_balances(&open);
        PendingClaims {
            amount_sats: balances.iter().map(Balance::claimable_amount_satoshis).sum(),
            ready_at_height: balances
                .iter()
                .filter_map(|balance| match balance {
                    Balance::ClaimableAwaitingConfirmations { confirmation_height, .. } => Some(*confirmation_height),
                    _ => None,
                })
                .max(),
            held_rune_outputs: AssetSweepHold::new(self.components.store.clone()).pending().map(|held| held.len()).unwrap_or(0),
        }
    }

    pub fn tower_outbox(&self) -> Vec<crate::tower::SealedJustice> {
        self.components.tower.outbox()
    }

    pub fn tower_uploaded(&self, key: &str) {
        self.components.tower.uploaded(key)
    }

    pub fn recover(&self, lost: &[ChannelId]) -> (Vec<ChannelId>, u64) {
        let keys = self.static_keys.get_or_init(|| crate::seed_recovery::StaticCloseKeys::derive(&self.seed));
        let feerate = u64::from(
            lightning::chain::chaininterface::FeeEstimator::get_est_sat_per_1000_weight(
                self.components.fee_estimator.as_ref(),
                lightning::chain::chaininterface::ConfirmationTarget::OutputSpendingFee,
            ),
        )
        .div_ceil(250)
        .max(1);
        let esplora = self.esplora.clone();
        let (closed, outputs) = self.runtime.block_on(async {
            let Ok(client) = crate::http::async_client() else { return (Vec::new(), Vec::new()) };
            let bytes = |path: String| {
                let (client, url) = (client.clone(), format!("{esplora}{path}"));
                async move {
                    let response = client.get(url).timeout(Duration::from_secs(20)).send().await.ok()?;
                    response.status().is_success().then_some(())?;
                    response.bytes().await.ok().map(|body| body.to_vec())
                }
            };
            let get = |path: String| {
                let bytes = bytes(path);
                async move { String::from_utf8(bytes.await?).ok() }
            };
            let mut closed = Vec::new();
            let mut outputs = Vec::new();
            for channel in lost {
                for vout in 0u16..4 {
                    let mut txid = channel.0;
                    txid[30] ^= (vout >> 8) as u8;
                    txid[31] ^= vout as u8;
                    let funding = bitcoin::Txid::from_byte_array(txid);
                    let Some(spend) = get(format!("/tx/{funding}/outspend/{vout}")).await else { continue };
                    let Ok(spend) = serde_json::from_str::<serde_json::Value>(&spend) else { continue };
                    if spend["spent"] != true || spend["status"]["confirmed"] != true {
                        continue;
                    }
                    let Some(close) = spend["txid"].as_str().and_then(|txid| bitcoin::Txid::from_str(txid).ok()) else { continue };
                    let Some(raw) = bytes(format!("/tx/{close}/raw")).await else { break };
                    let Some(close_tx) = bitcoin::consensus::deserialize::<Transaction>(&raw).ok() else { break };
                    let mut complete = true;
                    for (index, output) in close_tx.output.iter().enumerate().filter(|(_, output)| keys.owns(&output.script_pubkey)) {
                        match get(format!("/tx/{close}/outspend/{index}")).await
                            .and_then(|text| serde_json::from_str::<serde_json::Value>(&text).ok())
                        {
                            Some(status) if status["spent"] == false => outputs.push((
                                bitcoin::OutPoint { txid: close, vout: index as u32 },
                                output.clone(),
                            )),
                            Some(_) => {}
                            None => complete = false,
                        }
                    }
                    if complete {
                        closed.push(*channel);
                    }
                    break;
                }
            }
            (closed, outputs)
        });
        let mut swept = 0;
        if !outputs.is_empty() {
            if let Some(sweep) = keys.sweep(&outputs, self.wallet_script.clone(), feerate) {
                swept = sweep.output[0].value.to_sat();
                lightning::chain::chaininterface::BroadcasterInterface::broadcast_transactions(
                    self.components.broadcaster.as_ref(),
                    &[&sweep],
                );
            }
        }
        (closed, swept)
    }

    pub fn take_events(&self) -> Vec<PrivateChannelEvent> {
        std::mem::take(&mut *self.events.0.lock().unwrap())
    }
}

fn channel_runes(asset: &lightning::ln::channel_state::AssetChannelDetails) -> Option<ChannelRunes> {
    let pending: u64 = asset.pending_htlcs.iter().map(|htlc| htlc.asset_amount).sum();
    Some(ChannelRunes {
        rune: asset.asset_open.rune_id()?,
        local: asset.local_asset_amount,
        remote: asset
            .asset_open
            .funding_asset_amount
            .saturating_sub(asset.local_asset_amount)
            .saturating_sub(pending),
        pending,
        funding_verified: asset.funding_verified,
    })
}

struct AssetTick<B: RawTransactionSink + 'static, W: CleanCoinSource + Send + Sync + 'static> {
    indexed_fundings: Arc<Mutex<std::collections::HashSet<ChannelId>>>,
    components: Arc<NodeComponents<B>>,
    invites: Arc<Invites>,
    source: GatewayRuneSource,
    assets: AssetSettings,
    wallet: Arc<W>,
    wallet_script: ScriptBuf,
    esplora: String,
    fees: Arc<SnapshotFeeEstimator>,
}

impl<B: RawTransactionSink + 'static, W: CleanCoinSource + Send + Sync + 'static> AssetTick<B, W> {
    async fn run(&self) {
        let manager = &self.components.channel_manager;
        for (channel, peer, why) in channels_breaking_terms(&manager.asset_channels(), &manager.list_channels(), &self.invites.all()) {
            eprintln!("VOUT_LN stage=asset_terms channel={channel} refused={why}");
            let _ = manager.force_close_broadcasting_latest_txn(&channel, &peer, format!("not the invited terms: {why}"));
        }
        settle_asset_funding(&**manager, &self.source, &self.source).await;
        self.check_own_fundings().await;
        if let Err(error) = self.sweep().await {
            eprintln!("VOUT_LN stage=asset_sweep error={error}");
        }
    }

    async fn check_own_fundings(&self) {
        let manager = &self.components.channel_manager;
        let confirmed: Vec<_> = manager
            .list_channels()
            .into_iter()
            .filter(|channel| channel.is_outbound && channel.confirmations.unwrap_or(0) > 0)
            .map(|channel| channel.channel_id)
            .collect();
        for asset in manager.asset_channels() {
            let known = self.indexed_fundings.lock().map(|set| set.contains(&asset.channel_id)).unwrap_or(true);
            let Some(funding) = asset.funding_txo.filter(|_| !known && confirmed.contains(&asset.channel_id)) else { continue };
            let verdict = crate::asset_funding::verify_funding(&self.source, &self.source, funding.into_bitcoin_outpoint(), &asset.asset_open).await;
            if verdict == crate::asset_funding::FundingVerdict::Verified {
                if let Ok(mut set) = self.indexed_fundings.lock() {
                    set.insert(asset.channel_id);
                }
            }
        }
    }

    async fn sweep(&self) -> Result<(), String> {
        let hold = AssetSweepHold::new(self.components.store.clone());
        let pending = hold.pending().map_err(|error| error.to_string())?;
        if pending.is_empty() {
            return Ok(());
        }
        let client = crate::http::async_client()?;
        let mut held = Vec::new();
        for output in pending {
            let outpoint = output.descriptor.spendable_outpoint().into_bitcoin_outpoint();
            let url = format!("{}/tx/{}/outspend/{}", self.esplora, outpoint.txid, outpoint.vout);
            let answer: serde_json::Value = match client.get(&url).send().await.and_then(|response| response.error_for_status()) {
                Ok(response) => response.json().await.map_err(|error| error.to_string())?,
                Err(error) => {
                    eprintln!("VOUT_LN stage=asset_sweep outpoint={outpoint} outspend={error}");
                    continue;
                }
            };
            match held_state(&answer)? {
                HeldState::Release => {
                    eprintln!("VOUT_LN stage=asset_sweep outpoint={outpoint} released=spent_confirmed");
                    hold.release(&outpoint).map_err(|error| error.to_string())?;
                }
                HeldState::Wait => {}
                HeldState::Candidate => match self.source.output(outpoint).await {
                    Ok(Some(indexed)) => held.push(HeldOutput { descriptor: output.descriptor, runes: indexed.runes }),
                    Ok(None) => eprintln!("VOUT_LN stage=asset_sweep outpoint={outpoint} skipped=not_indexed"),
                    Err(error) => eprintln!("VOUT_LN stage=asset_sweep outpoint={outpoint} index={error}"),
                },
            }
        }
        if held.is_empty() {
            return Ok(());
        }
        use lightning::chain::chaininterface::{ConfirmationTarget, FeeEstimator as _};
        let rate = self.fees.get_est_sat_per_1000_weight(ConfirmationTarget::OutputSpendingFee);
        let fee_rate = bitcoin::FeeRate::from_sat_per_kwu(u64::from(rate.max(253)));
        let coins = self.wallet.list_confirmed_utxos().map_err(|()| "no fee coins".to_owned())?;
        let sweep = sweep_transaction(&held, &coins, self.assets.rune_destination.clone(), self.wallet_script.clone(), fee_rate)
            .map_err(|error| error.to_string())?;
        let descriptors: Vec<_> = held.iter().map(|output| &output.descriptor).collect();
        let psbt = self
            .components
            .keys
            .sign_spendable_outputs_psbt(&descriptors, sweep.psbt, &Secp256k1::new())
            .map_err(|()| "the node did not sign its outputs".to_owned())?;
        let tx = signed_sweep(psbt, held.len(), |psbt| self.wallet.sign_psbt(psbt))?;
        lightning::chain::chaininterface::BroadcasterInterface::broadcast_transactions(&*self.components.broadcaster, &[&tx]);
        eprintln!("VOUT_LN stage=asset_sweep txid={} outputs={} fee={}", tx.compute_txid(), held.len(), sweep.fee);
        Ok(())
    }
}

fn request_is_as_shown(invoice_msat: Option<u64>, request: Option<RuneAmount>, shown_msat: u64, shown_runes: Option<RuneAmount>) -> bool {
    invoice_msat == Some(shown_msat) && request == shown_runes
}

#[cfg(test)]
mod tests {
    #[test]
    fn a_request_is_paid_only_as_shown() {
        use super::request_is_as_shown as shown;
        let runes = Some(((161132, 6), 25));
        assert!(shown(Some(20_000), None, 20_000, None));
        assert!(!shown(Some(20_001), None, 20_000, None), "another BTC amount");
        assert!(!shown(None, None, 20_000, None), "an open amount");
        assert!(shown(Some(354_000), runes, 354_000, runes));
        assert!(!shown(Some(354_000), Some(((161132, 6), 26)), 354_000, runes), "another rune amount");
        assert!(!shown(Some(354_000), Some(((161132, 7), 25)), 354_000, runes), "another rune");
        assert!(!shown(Some(354_000), runes, 354_000, None), "runes shown as BTC");
        assert!(!shown(Some(354_000), None, 354_000, runes), "BTC shown as runes");
    }

    use super::*;
    use crate::test_support::{NoNetwork, serve};

    use lightning::events::bump_transaction::sync::WalletSourceSync;

    struct NoWallet;
    impl CleanCoinSource for NoWallet {
        fn list_clean_confirmed_utxos(
            &self,
        ) -> Result<Vec<lightning::events::bump_transaction::Utxo>, crate::clean_first_wallet::CoinsUnavailable> {
            Ok(Vec::new())
        }
    }
    impl WalletSourceSync for NoWallet {
        fn list_confirmed_utxos(&self) -> Result<Vec<lightning::events::bump_transaction::Utxo>, ()> {
            Ok(Vec::new())
        }
        fn get_change_script(&self) -> Result<ScriptBuf, ()> {
            Err(())
        }
        fn sign_psbt(&self, _psbt: bitcoin::Psbt) -> Result<Transaction, ()> {
            Err(())
        }
    }

    fn regtest_chain() -> (String, crate::test_support::Stop) {
        let genesis = bitcoin::constants::genesis_block(Network::Regtest).block_hash().to_string();
        let (url, _, stop) = serve(move |path| match path {
            "/blocks/tip/height" => Some(b"0".to_vec()),
            "/blocks/tip/hash" => Some(genesis.clone().into_bytes()),
            "/fee-estimates" => Some(br#"{"1": 12.5, "6": 4.0, "144": 1.0}"#.to_vec()),
            _ => None,
        });
        (url, stop)
    }

    #[derive(Clone, Default)]
    struct Published(Arc<Mutex<Vec<Transaction>>>);
    impl RawTransactionSink for Published {
        fn publish(&self, raw: &[u8]) -> Result<(), String> {
            self.0.lock().unwrap().push(bitcoin::consensus::deserialize(raw).map_err(|error| error.to_string())?);
            Ok(())
        }
    }

    #[test]
    fn a_restored_node_sweeps_what_a_peers_close_paid_its_seed() {
        use bitcoin::{Amount, OutPoint, TxIn, TxOut};
        let dir = tempfile::tempdir().unwrap();
        let ours = crate::seed_recovery::StaticCloseKeys::derive(&[0x5c; 32]);
        let peer_keys = lightning::sign::KeysManager::new(&[0x5c; 32], 1, 0, true);
        let script = peer_keys.possible_v2_counterparty_closed_balance_spks(&Secp256k1::new())[1].clone();
        assert!(ours.owns(&script));
        let funding = bitcoin::Txid::from_byte_array([0x11; 32]);
        let close = Transaction {
            version: bitcoin::transaction::Version::TWO,
            lock_time: bitcoin::absolute::LockTime::ZERO,
            input: vec![TxIn { previous_output: OutPoint { txid: funding, vout: 1 }, ..Default::default() }],
            output: vec![
                TxOut { value: Amount::from_sat(330), script_pubkey: ScriptBuf::new_p2wsh(&bitcoin::WScriptHash::all_zeros()) },
                TxOut { value: Amount::from_sat(70_000), script_pubkey: script },
            ],
        };
        let close_id = close.compute_txid();
        let genesis = bitcoin::constants::genesis_block(Network::Regtest).block_hash().to_string();
        let close_raw = bitcoin::consensus::serialize(&close);
        let (esplora, _, _stop) = serve(move |path| {
            let spent = format!(r#"{{"spent":true,"txid":"{close_id}","status":{{"confirmed":true}}}}"#);
            match path {
                "/blocks/tip/height" => Some(b"0".to_vec()),
                "/blocks/tip/hash" => Some(genesis.clone().into_bytes()),
                "/fee-estimates" => Some(br#"{"1": 3.0}"#.to_vec()),
                _ if path == format!("/tx/{funding}/outspend/1") => Some(spent.into_bytes()),
                _ if path == format!("/tx/{close_id}/raw") => Some(close_raw.clone()),
                _ if path == format!("/tx/{close_id}/outspend/1") => Some(br#"{"spent":false}"#.to_vec()),
                _ => None,
            }
        });
        let published = Published::default();
        let node = PhoneNode::start(settings(dir.path(), &esplora), published.clone(), Arc::new(NoWallet)).expect("starts");
        let mut id = [0x11; 32];
        id[31] ^= 1;
        let (closed, swept) = node.recover(&[ChannelId(id), ChannelId([0x22; 32])]);
        assert_eq!(closed, vec![ChannelId(id)], "only the channel whose close is on chain");
        assert!(swept > 69_000 && swept < 70_000);
        let sweeps = published.0.lock().unwrap().clone();
        assert_eq!(sweeps.len(), 1);
        assert_eq!(sweeps[0].input[0].previous_output, OutPoint { txid: close_id, vout: 1 });
        assert_eq!(sweeps[0].output[0].script_pubkey, settings(dir.path(), &esplora).wallet_script);
        node.stop();
    }

    fn settings(dir: &std::path::Path, esplora: &str) -> PhoneNodeSettings {
        PhoneNodeSettings {
            network: Network::Regtest,
            data_dir: dir.join("lightning"),
            seed: [0x5c; 32],
            esplora: esplora.to_owned(),
            relay: RelayEndpoint::Tcp("127.0.0.1:9".parse().unwrap()),
            wallet_script: ScriptBuf::new_p2wpkh(&bitcoin::WPubkeyHash::from_byte_array([1; 20])),
            assets: None,
        }
    }

    async fn accept_paired_socket(listener: tokio::net::TcpListener) -> tokio::net::TcpStream {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let (mut stream, _) = listener.accept().await.unwrap();
        stream.write_all(b"VOUTRLY1").await.unwrap();
        stream.write_all(&[7; 32]).await.unwrap();
        let mut hello = [0u8; 131];
        stream.read_exact(&mut hello).await.unwrap();
        assert_eq!(hello[0], 1, "this socket is the dialler, not a listener");
        stream.write_all(&[0]).await.unwrap();
        stream
    }

    #[test]
    fn connect_waits_for_ldk_handshake_then_immediate_open_succeeds() {
        let alice_dir = tempfile::tempdir().unwrap();
        let bob_dir = tempfile::tempdir().unwrap();
        let (esplora, _stop) = regtest_chain();
        let mut alice = PhoneNode::start(settings(alice_dir.path(), &esplora), NoNetwork, Arc::new(NoWallet)).unwrap();
        let mut bob_settings = settings(bob_dir.path(), &esplora);
        bob_settings.seed = [0x6d; 32];
        let bob = PhoneNode::start(bob_settings, NoNetwork, Arc::new(NoWallet)).unwrap();
        let peer = bob.node_id();
        bob.expect_channel(alice.node_id(), 100_000);
        let listener = bob.runtime.block_on(tokio::net::TcpListener::bind("127.0.0.1:0")).unwrap();
        alice.relay = RelayEndpoint::Tcp(listener.local_addr().unwrap());
        let (paired_tx, paired_rx) = std::sync::mpsc::channel();
        let (release, gate) = tokio::sync::oneshot::channel();
        let peers = bob.network.peers.clone();
        bob.runtime.spawn(async move {
            let socket = accept_paired_socket(listener).await;
            paired_tx.send(()).unwrap();
            gate.await.unwrap();
            lightning_net_tokio::setup_inbound(peers, socket.into_std().unwrap()).await;
        });
        let (result_tx, result_rx) = std::sync::mpsc::channel();
        let caller = std::thread::spawn(move || {
            let connected = alice.connect(peer);
            result_tx.send(connected).unwrap();
            assert!(alice.is_connected(&peer));
            assert!(alice.open(peer, 100_000, 1).is_ok());
            assert_eq!(alice.connect(peer), Ok(()), "a ready peer needs no new relay socket");
            alice
        });
        paired_rx.recv_timeout(Duration::from_secs(3)).unwrap();
        let early = result_rx.recv_timeout(Duration::from_millis(250));
        release.send(()).unwrap();
        assert!(matches!(early, Err(std::sync::mpsc::RecvTimeoutError::Timeout)),
            "relay pairing must not report connected while the LDK handshake is blocked: {early:?}");
        assert_eq!(result_rx.recv_timeout(Duration::from_secs(3)).unwrap(), Ok(()));
        let alice = caller.join().unwrap();
        alice.stop();
        bob.stop();
    }

    #[test]
    fn a_runes_channel_opens_with_one_carrier_for_the_peer() {
        let alice_dir = tempfile::tempdir().unwrap();
        let bob_dir = tempfile::tempdir().unwrap();
        let (esplora, _stop) = regtest_chain();
        let assets = || Some(crate::phone_assets::AssetSettings {
            rune_source: "http://127.0.0.1:9".to_owned(),
            rune_destination: ScriptBuf::new_p2wpkh(&bitcoin::WPubkeyHash::from_byte_array([2; 20])),
        });
        let mut alice_settings = settings(alice_dir.path(), &esplora);
        alice_settings.assets = assets();
        let mut alice = PhoneNode::start(alice_settings, NoNetwork, Arc::new(NoWallet)).unwrap();
        let mut bob_settings = settings(bob_dir.path(), &esplora);
        bob_settings.seed = [0x6d; 32];
        bob_settings.assets = assets();
        let bob = PhoneNode::start(bob_settings, NoNetwork, Arc::new(NoWallet)).unwrap();
        let peer = bob.node_id();
        bob.expect_rune_channel(alice.node_id(), 60_000, (161_132, 6), 10_000).unwrap();
        let listener = bob.runtime.block_on(tokio::net::TcpListener::bind("127.0.0.1:0")).unwrap();
        alice.relay = RelayEndpoint::Tcp(listener.local_addr().unwrap());
        let peers = bob.network.peers.clone();
        bob.runtime.spawn(async move {
            let socket = accept_paired_socket(listener).await;
            lightning_net_tokio::setup_inbound(peers, socket.into_std().unwrap()).await;
        });
        assert_eq!(alice.connect(peer), Ok(()));
        let opened = alice.open_runes(peer, 60_000, (161_132, 6), 10_000, 1);
        let temporary = opened.expect("the open is accepted locally");
        assert_eq!(alice.funding_runes(temporary), Some(((161_132, 6), 10_000)));
        alice.stop();
        bob.stop();
    }

    #[test]
    fn connect_rejects_a_paired_socket_that_closes_before_ldk_handshake() {
        let dir = tempfile::tempdir().unwrap();
        let (esplora, _stop) = regtest_chain();
        let mut node = PhoneNode::start(settings(dir.path(), &esplora), NoNetwork, Arc::new(NoWallet)).unwrap();
        let listener = node.runtime.block_on(tokio::net::TcpListener::bind("127.0.0.1:0")).unwrap();
        node.relay = RelayEndpoint::Tcp(listener.local_addr().unwrap());
        node.runtime.spawn(async move { drop(accept_paired_socket(listener).await); });
        let peer = PublicKey::from_slice(&[2; 33]).unwrap();
        assert_eq!(node.connect(peer), Err(PhoneNodeError::Relay(RelayError::Unreachable)));
        assert!(!node.is_connected(&peer));
        node.stop();
    }

    #[test]
    fn connect_deadline_closes_a_paired_socket_that_never_completes_ldk_handshake() {
        use tokio::io::AsyncReadExt;
        let dir = tempfile::tempdir().unwrap();
        let (esplora, _stop) = regtest_chain();
        let mut node = PhoneNode::start(settings(dir.path(), &esplora), NoNetwork, Arc::new(NoWallet)).unwrap();
        let listener = node.runtime.block_on(tokio::net::TcpListener::bind("127.0.0.1:0")).unwrap();
        node.relay = RelayEndpoint::Tcp(listener.local_addr().unwrap());
        let (closed_tx, closed_rx) = std::sync::mpsc::channel();
        node.runtime.spawn(async move {
            let mut socket = accept_paired_socket(listener).await;
            let mut noise = Vec::new();
            socket.read_to_end(&mut noise).await.unwrap();
            closed_tx.send(()).unwrap();
        });
        let peer = PublicKey::from_slice(&[2; 33]).unwrap();
        let started = std::time::Instant::now();
        assert_eq!(node.connect(peer), Err(PhoneNodeError::Relay(RelayError::Unreachable)));
        assert!(started.elapsed() < PEER_HANDSHAKE_TIMEOUT + Duration::from_secs(2),
            "connect must not wait for LDK's unrelated periodic peer timeout");
        assert!(!node.is_connected(&peer));
        closed_rx.recv_timeout(Duration::from_secs(3)).expect("deadline disconnects the transport");
        node.stop();
    }

    #[test]
    fn a_node_restarts_from_its_own_state_with_the_same_identity() {
        let dir = tempfile::tempdir().unwrap();
        let (esplora, _stop) = regtest_chain();
        let first = PhoneNode::start(settings(dir.path(), &esplora), NoNetwork, Arc::new(NoWallet)).expect("starts");
        let id = first.node_id();
        let message = "vout-private-channel-node:v1:user:testnet4:node:1";
        let digest = Message::from_digest(sha256::Hash::hash(message.as_bytes()).to_byte_array());
        Secp256k1::verification_only().verify_ecdsa(&digest, &first.sign(message), &id).expect("the binding proof verifies");
        first.stop();
        assert!(dir.path().join("lightning/manager").exists(), "the channel manager was written");

        let again = PhoneNode::start(settings(dir.path(), &esplora), NoNetwork, Arc::new(NoWallet)).expect("restores");
        assert_eq!(again.node_id(), id, "the same seed restores the same node");
        assert!(again.channels().is_empty());
        assert_eq!(again.pending_claims(), PendingClaims::default());
        again.stop();
    }

    #[test]
    fn expected_channels_are_exact_about_peer_and_size() {
        use crate::phone::PrivateChannelPolicy as _;
        let expected = Invites::in_memory();
        let peer = PublicKey::from_slice(&[2; 33]).unwrap();
        expected.add(Invite { peer, sats: 100_000, runes: None }).unwrap();
        assert!(expected.expects_channel(&peer, 100_000, false));
        assert!(!expected.expects_channel(&peer, 100_001, false), "a different size is a different channel");
    }
}
