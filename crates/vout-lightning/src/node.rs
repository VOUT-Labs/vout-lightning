
use crate::{RawTransactionSink, SnapshotFeeEstimator, StderrLogger, UnattendedBroadcaster};
use crate::{
    RgbChannelBindings, RgbChannelRecord, RgbChannelSigner, RgbCommitmentSource, RgbSignerProvider,
};

use lightning::chain::chainmonitor::ChainMonitor;
use lightning::chain::{BestBlock, Watch};
use lightning::ln::channelmanager::{ChainParameters, ChannelManager, ChannelManagerReadArgs};
use lightning::ln::msgs::DecodeError;
use lightning::ln::types::ChannelId;
use lightning::onion_message::messenger::DefaultMessageRouter;
use lightning::routing::gossip::NetworkGraph;
use lightning::routing::router::DefaultRouter;
use lightning::routing::scoring::{ProbabilisticScorer, ProbabilisticScoringFeeParameters};
use lightning::sign::{InMemorySigner, KeysManager, NodeSigner as _};
use lightning::util::config::UserConfig;
use lightning::util::persist::{
    CHANNEL_MANAGER_PERSISTENCE_KEY, CHANNEL_MANAGER_PERSISTENCE_PRIMARY_NAMESPACE,
    CHANNEL_MANAGER_PERSISTENCE_SECONDARY_NAMESPACE, KVStoreSync, read_channel_monitors,
};
use lightning::util::persist::{
    OUTPUT_SWEEPER_PERSISTENCE_KEY, OUTPUT_SWEEPER_PERSISTENCE_PRIMARY_NAMESPACE,
    OUTPUT_SWEEPER_PERSISTENCE_SECONDARY_NAMESPACE,
};
use lightning::util::ser::ReadableArgs;
use lightning_persister::fs_store::FilesystemStore;
use lightning_transaction_sync::EsploraSyncClient;

use crate::sweep::{NodeSweeper, RgbSweepQuarantine, SweepTo};

use bitcoin::{BlockHash, Network};

use std::path::PathBuf;
use std::sync::{Arc, Mutex};

pub type NodeSigner = RgbChannelSigner<InMemorySigner>;

pub type NodeSignerProvider = RgbSignerProvider<Arc<KeysManager>>;

pub type NodeChainFilter = EsploraSyncClient<Arc<StderrLogger>>;

pub type NodeScorer =
    Mutex<ProbabilisticScorer<Arc<NetworkGraph<Arc<StderrLogger>>>, Arc<StderrLogger>>>;

pub type NodeBtcRouter = DefaultRouter<
    Arc<NetworkGraph<Arc<StderrLogger>>>,
    Arc<StderrLogger>,
    Arc<KeysManager>,
    Arc<NodeScorer>,
    ProbabilisticScoringFeeParameters,
    ProbabilisticScorer<Arc<NetworkGraph<Arc<StderrLogger>>>, Arc<StderrLogger>>,
>;

pub type NodeRouter = crate::asset_router::AssetRouter<NodeBtcRouter>;

pub type NodeMessageRouter =
    DefaultMessageRouter<Arc<NetworkGraph<Arc<StderrLogger>>>, Arc<StderrLogger>, Arc<KeysManager>>;

pub type NodeChainMonitor<B> = ChainMonitor<
    NodeSigner,
    Arc<NodeChainFilter>,
    Arc<UnattendedBroadcaster<B>>,
    Arc<SnapshotFeeEstimator>,
    Arc<StderrLogger>,
    Arc<crate::tower::TowerPersister>,
    Arc<KeysManager>,
>;

pub type NodeChannelManager<B> = ChannelManager<
    Arc<NodeChainMonitor<B>>,
    Arc<UnattendedBroadcaster<B>>,
    Arc<KeysManager>,
    Arc<KeysManager>,
    Arc<NodeSignerProvider>,
    Arc<SnapshotFeeEstimator>,
    Arc<NodeRouter>,
    Arc<NodeMessageRouter>,
    Arc<StderrLogger>,
>;

pub struct NodeComponents<B: RawTransactionSink> {
    pub keys: Arc<KeysManager>,
    pub signer_provider: Arc<NodeSignerProvider>,
    pub fee_estimator: Arc<SnapshotFeeEstimator>,
    pub broadcaster: Arc<UnattendedBroadcaster<B>>,
    pub logger: Arc<StderrLogger>,
    pub store: Arc<FilesystemStore>,
    pub tower: Arc<crate::tower::TowerPersister>,
    pub network_graph: Arc<NetworkGraph<Arc<StderrLogger>>>,
    pub scorer: Arc<NodeScorer>,
    pub router: Arc<NodeRouter>,
    pub message_router: Arc<NodeMessageRouter>,
    pub chain_monitor: Arc<NodeChainMonitor<B>>,
    pub channel_manager: Arc<NodeChannelManager<B>>,
    pub chain_filter: Option<Arc<NodeChainFilter>>,
    pub sweeper: Option<Arc<NodeSweeper<B>>>,
    pub sweep_quarantine: Option<Arc<RgbSweepQuarantine>>,
}

pub struct NodeConfig {
    pub network: Network,
    pub data_dir: PathBuf,
    pub seed: [u8; 32],
    pub now_secs: u64,
    pub now_nanos: u32,
    pub best_block: BestBlock,
    pub user_config: UserConfig,
}

pub struct NodeInfrastructure<B: RawTransactionSink> {
    pub broadcaster: Arc<UnattendedBroadcaster<B>>,
    pub fee_estimator: Arc<SnapshotFeeEstimator>,
    pub logger: Arc<StderrLogger>,
    pub chain_filter: Option<Arc<NodeChainFilter>>,
    pub bindings: Arc<RgbChannelBindings>,
    pub rgb: Arc<dyn RgbCommitmentSource>,
    pub sweep_destination: Option<Arc<SweepTo>>,
    pub shutdown_destination: Option<Arc<crate::provider::ShutdownTo>>,
    pub justice_destination: Option<bitcoin::ScriptBuf>,
}

struct Scaffold<B: RawTransactionSink> {
    chain_filter: Option<Arc<NodeChainFilter>>,
    keys: Arc<KeysManager>,
    signer_provider: Arc<NodeSignerProvider>,
    store: Arc<FilesystemStore>,
    tower: Arc<crate::tower::TowerPersister>,
    network_graph: Arc<NetworkGraph<Arc<StderrLogger>>>,
    scorer: Arc<NodeScorer>,
    router: Arc<NodeRouter>,
    message_router: Arc<NodeMessageRouter>,
    chain_monitor: Arc<NodeChainMonitor<B>>,
}

fn scaffold<B>(config: &NodeConfig, infra: &NodeInfrastructure<B>) -> Scaffold<B>
where
    B: RawTransactionSink,
{
    let (broadcaster, fee_estimator, logger) =
        (&infra.broadcaster, &infra.fee_estimator, &infra.logger);
    let (bindings, rgb) = (infra.bindings.clone(), infra.rgb.clone());
    let keys = Arc::new(KeysManager::new(
        &config.seed,
        config.now_secs,
        config.now_nanos,
        true,
    ));
    let signer_provider = {
        let provider = RgbSignerProvider::new(keys.clone(), bindings, rgb)
            .with_htlc_quarantine(Arc::new(crate::RgbHtlcQuarantine::at(&config.data_dir)))
            .with_justice_quarantine(Arc::new(crate::RgbJusticeQuarantine::at(&config.data_dir)));
        Arc::new(match infra.shutdown_destination.as_ref() {
            Some(to) => provider.shutting_down_to(to.clone()),
            None => provider,
        })
    };
    let store = Arc::new(FilesystemStore::new(config.data_dir.clone()));

    let network_graph = Arc::new(NetworkGraph::new(config.network, logger.clone()));
    let scorer = Arc::new(Mutex::new(ProbabilisticScorer::new(
        Default::default(),
        network_graph.clone(),
        logger.clone(),
    )));
    let router = Arc::new(crate::asset_router::AssetRouter::new(DefaultRouter::new(
        network_graph.clone(),
        logger.clone(),
        keys.clone(),
        scorer.clone(),
        ProbabilisticScoringFeeParameters::default(),
    )));
    let message_router = Arc::new(DefaultMessageRouter::new(
        network_graph.clone(),
        keys.clone(),
    ));

    let tower = Arc::new(match &infra.justice_destination {
        Some(destination) => crate::tower::TowerPersister::with_tower(store.clone(), destination.clone(), fee_estimator.clone()),
        None => crate::tower::TowerPersister::plain(store.clone()),
    });
    let chain_monitor = Arc::new(ChainMonitor::new(
        infra.chain_filter.clone(),
        broadcaster.clone(),
        logger.clone(),
        fee_estimator.clone(),
        tower.clone(),
        keys.clone(),
        keys.get_peer_storage_key(),
    ));

    Scaffold {
        chain_filter: infra.chain_filter.clone(),
        keys,
        signer_provider,
        store,
        tower,
        network_graph,
        scorer,
        router,
        message_router,
        chain_monitor,
    }
}

impl<B: RawTransactionSink> Scaffold<B> {
    fn into_components(
        self,
        fee_estimator: Arc<SnapshotFeeEstimator>,
        broadcaster: Arc<UnattendedBroadcaster<B>>,
        logger: Arc<StderrLogger>,
        channel_manager: Arc<NodeChannelManager<B>>,
        sweeper: Option<Arc<NodeSweeper<B>>>,
        sweep_quarantine: Option<Arc<RgbSweepQuarantine>>,
    ) -> NodeComponents<B> {
        NodeComponents {
            keys: self.keys,
            signer_provider: self.signer_provider,
            fee_estimator,
            broadcaster,
            logger,
            store: self.store,
            tower: self.tower,
            network_graph: self.network_graph,
            scorer: self.scorer,
            router: self.router,
            message_router: self.message_router,
            chain_monitor: self.chain_monitor,
            channel_manager,
            chain_filter: self.chain_filter,
            sweeper,
            sweep_quarantine,
        }
    }
}

pub fn fresh_node<B>(config: NodeConfig, infra: NodeInfrastructure<B>) -> NodeComponents<B>
where
    B: RawTransactionSink,
{
    let parts = scaffold(&config, &infra);
    let sweep_quarantine = RgbSweepQuarantine::open(
        parts.store.clone(),
        config.user_config.advertise_rgb_channel
            || config.user_config.rgb_context_data.is_some()
            || !infra.bindings.is_empty(),
    )
    .expect("RGB sweep safety state must be persisted before node startup");
    let NodeInfrastructure {
        broadcaster,
        fee_estimator,
        logger,
        sweep_destination,
        ..
    } = infra;

    let channel_manager = Arc::new(ChannelManager::new(
        fee_estimator.clone(),
        parts.chain_monitor.clone(),
        broadcaster.clone(),
        parts.router.clone(),
        parts.message_router.clone(),
        logger.clone(),
        parts.keys.clone(),
        parts.keys.clone(),
        parts.signer_provider.clone(),
        config.user_config,
        ChainParameters {
            network: config.network,
            best_block: config.best_block,
        },
        config.now_secs as u32,
    ));

    let sweeper = sweep_destination
        .filter(|_| sweep_quarantine.is_none())
        .map(|destination| {
            Arc::new(NodeSweeper::new(
                config.best_block,
                broadcaster.clone(),
                fee_estimator.clone(),
                parts.chain_filter.clone(),
                parts.keys.clone(),
                destination,
                parts.store.clone(),
                logger.clone(),
            ))
        });

    parts.into_components(
        fee_estimator,
        broadcaster,
        logger,
        channel_manager,
        sweeper,
        sweep_quarantine,
    )
}

#[derive(Debug)]
pub enum RestoreError {
    NoManager,
    Store(lightning::io::Error),
    Decode(DecodeError),
    UnboundRgbChannels(Vec<[u8; 32]>),
    Watch(ChannelId),
}

impl std::fmt::Display for RestoreError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NoManager => write!(f, "no channel manager has been persisted here"),
            Self::Store(error) => write!(f, "the node's store could not be accessed: {error}"),
            Self::Decode(error) => write!(f, "persisted node state did not decode: {error:?}"),
            Self::UnboundRgbChannels(channels) => write!(
                f,
                "{} RGB channel(s) came back without a contract the node could name",
                channels.len(),
            ),
            Self::Watch(channel_id) => {
                write!(f, "the chain monitor refused the monitor for {channel_id}")
            }
        }
    }
}

impl std::error::Error for RestoreError {}

pub fn restore_node<B>(
    config: NodeConfig,
    infra: NodeInfrastructure<B>,
    contract_of: impl Fn(&[u8]) -> Option<(String, u8)>,
) -> Result<NodeComponents<B>, RestoreError>
where
    B: RawTransactionSink,
{
    let parts = scaffold(&config, &infra);
    let NodeInfrastructure {
        broadcaster,
        fee_estimator,
        logger,
        bindings,
        sweep_destination,
        ..
    } = infra;

    let monitors = read_channel_monitors(
        parts.store.clone(),
        parts.keys.clone(),
        parts.signer_provider.clone(),
    )
    .map_err(RestoreError::Store)?;

    let mut sweep_quarantine = RgbSweepQuarantine::open(
        parts.store.clone(),
        config.user_config.advertise_rgb_channel
            || config.user_config.rgb_context_data.is_some()
            || !bindings.is_empty()
            || monitors
                .iter()
                .any(|(_, monitor)| monitor.channel_type_features().supports_rgb_channel()),
    )
    .map_err(RestoreError::Store)?;

    let persisted = parts
        .store
        .read(
            CHANNEL_MANAGER_PERSISTENCE_PRIMARY_NAMESPACE,
            CHANNEL_MANAGER_PERSISTENCE_SECONDARY_NAMESPACE,
            CHANNEL_MANAGER_PERSISTENCE_KEY,
        )
        .map_err(|error| match error.kind() {
            lightning::io::ErrorKind::NotFound => RestoreError::NoManager,
            _ => RestoreError::Store(error),
        })?;

    let channel_manager = {
        let args = ChannelManagerReadArgs::new(
            parts.keys.clone(),
            parts.keys.clone(),
            parts.signer_provider.clone(),
            fee_estimator.clone(),
            parts.chain_monitor.clone(),
            broadcaster.clone(),
            parts.router.clone(),
            parts.message_router.clone(),
            logger.clone(),
            config.user_config,
            monitors.iter().map(|(_, monitor)| monitor).collect(),
        );
        let (_tip, manager) =
            <(BlockHash, NodeChannelManager<B>)>::read(&mut std::io::Cursor::new(persisted), args)
                .map_err(RestoreError::Decode)?;
        Arc::new(manager)
    };

    let rgb_channels = channel_manager.rgb_channels();
    if sweep_quarantine.is_none() && !rgb_channels.is_empty() {
        sweep_quarantine =
            RgbSweepQuarantine::open(parts.store.clone(), true).map_err(RestoreError::Store)?;
    }
    bindings.restore(rgb_channels.clone(), contract_of);
    let unbound = unbound_rgb_channels(&rgb_channels, &bindings);
    if !unbound.is_empty() {
        return Err(RestoreError::UnboundRgbChannels(unbound));
    }

    for (_, monitor) in monitors {
        let channel_id = monitor.channel_id();
        parts
            .chain_monitor
            .watch_channel(channel_id, monitor)
            .map_err(|()| RestoreError::Watch(channel_id))?;
    }

    let sweeper = match sweep_destination.filter(|_| sweep_quarantine.is_none()) {
        None => None,
        Some(destination) => {
            let args = (
                broadcaster.clone(),
                fee_estimator.clone(),
                parts.chain_filter.clone(),
                parts.keys.clone(),
                destination.clone(),
                parts.store.clone(),
                logger.clone(),
            );
            match parts.store.read(
                OUTPUT_SWEEPER_PERSISTENCE_PRIMARY_NAMESPACE,
                OUTPUT_SWEEPER_PERSISTENCE_SECONDARY_NAMESPACE,
                OUTPUT_SWEEPER_PERSISTENCE_KEY,
            ) {
                Ok(persisted) => {
                    let (_tip, sweeper) = <(BestBlock, NodeSweeper<B>)>::read(
                        &mut std::io::Cursor::new(persisted),
                        args,
                    )
                    .map_err(RestoreError::Decode)?;
                    Some(Arc::new(sweeper))
                }
                Err(error) if error.kind() == lightning::io::ErrorKind::NotFound => {
                    Some(Arc::new(NodeSweeper::new(
                        channel_manager.current_best_block(),
                        broadcaster.clone(),
                        fee_estimator.clone(),
                        parts.chain_filter.clone(),
                        parts.keys.clone(),
                        destination,
                        parts.store.clone(),
                        logger.clone(),
                    )))
                }
                Err(error) => return Err(RestoreError::Store(error)),
            }
        }
    };

    Ok(parts.into_components(
        fee_estimator,
        broadcaster,
        logger,
        channel_manager,
        sweeper,
        sweep_quarantine,
    ))
}

fn unbound_rgb_channels(
    channels: &[RgbChannelRecord],
    bindings: &RgbChannelBindings,
) -> Vec<[u8; 32]> {
    channels
        .iter()
        .filter(|(keys_id, _, amounts)| amounts.is_some() && bindings.get(keys_id).is_none())
        .map(|(keys_id, _, _)| *keys_id)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::{
        NoNetwork, Recording, binding, infrastructure, test_config as config, test_node as node,
    };
    use lightning::sign::{ChannelSigner, SignerProvider};

    #[test]
    fn a_node_is_its_seed() {
        let dir = tempfile::tempdir().unwrap();
        let (first, _, _) = node(&dir.path().join("a"), [0x11; 32], UserConfig::default());
        let (again, _, _) = node(&dir.path().join("b"), [0x11; 32], UserConfig::default());
        let (other, _, _) = node(&dir.path().join("c"), [0x22; 32], UserConfig::default());

        assert_eq!(
            first.channel_manager.get_our_node_id(),
            again.channel_manager.get_our_node_id()
        );
        assert_ne!(
            first.channel_manager.get_our_node_id(),
            other.channel_manager.get_our_node_id()
        );
        assert!(first.channel_manager.list_channels().is_empty());
    }

    #[test]
    fn only_a_node_told_to_do_rgb_advertises_it() {
        let dir = tempfile::tempdir().unwrap();
        let (btc, _, _) = node(&dir.path().join("btc"), [0x11; 32], UserConfig::default());
        assert!(!btc.channel_manager.init_features().supports_rgb_channel());
        assert!(!btc.channel_manager.node_features().supports_rgb_channel());

        let rgb_config = UserConfig {
            advertise_rgb_channel: true,
            ..Default::default()
        };
        let (rgb, _, _) = node(&dir.path().join("rgb"), [0x11; 32], rgb_config);
        assert!(rgb.channel_manager.init_features().supports_rgb_channel());
        assert!(rgb.channel_manager.node_features().supports_rgb_channel());
    }

    #[test]
    fn the_nodes_own_provider_is_what_binds_a_channel_to_its_contract() {
        let dir = tempfile::tempdir().unwrap();
        let (components, bindings, source) = node(dir.path(), [0x11; 32], UserConfig::default());

        let keys_id = components
            .signer_provider
            .generate_channel_keys_id(false, 1);
        assert!(
            components
                .signer_provider
                .derive_channel_signer(keys_id)
                .binding()
                .is_none()
        );

        bindings.bind(keys_id, binding());
        let signer = components.signer_provider.derive_channel_signer(keys_id);
        assert_eq!(signer.binding(), Some(binding()));

        let tx = crate::test_support::commitment();
        let anchor = signer.rgb_commitment_anchor(&lightning::ln::rgb::RgbCommitmentRequest {
            commitment_number: 1,
            for_counterparty: false,
            commitment: &tx,
            outputs: &[lightning::ln::rgb::RgbOutputAmount {
                vout: 0,
                amount: 1_000,
            }],
        });
        assert_eq!(anchor, Some([0x5a; 32]));
        assert!(source.taken().is_some());
    }

    #[test]
    fn a_node_writes_its_state_under_the_directory_it_was_given() {
        let dir = tempfile::tempdir().unwrap();
        let data_dir = dir.path().join("node-state");
        let (components, _, _) = node(&data_dir, [0x11; 32], UserConfig::default());
        assert!(components.chain_monitor.list_monitors().is_empty());

        use lightning::util::persist::KVStoreSync;
        components
            .store
            .write("test", "", "probe", b"written".to_vec())
            .unwrap();
        assert_eq!(
            components.store.read("test", "", "probe").unwrap(),
            b"written"
        );
        assert!(
            data_dir.join("test").join("probe").exists(),
            "under the given data dir"
        );
    }

    fn persist(components: &NodeComponents<NoNetwork>) {
        use lightning::util::persist::KVStoreSync;
        use lightning::util::ser::Writeable;
        components
            .store
            .write(
                CHANNEL_MANAGER_PERSISTENCE_PRIMARY_NAMESPACE,
                CHANNEL_MANAGER_PERSISTENCE_SECONDARY_NAMESPACE,
                CHANNEL_MANAGER_PERSISTENCE_KEY,
                components.channel_manager.encode(),
            )
            .unwrap();
    }

    fn restore(
        dir: &std::path::Path,
        seed: [u8; 32],
    ) -> Result<(NodeComponents<NoNetwork>, Arc<RgbChannelBindings>), RestoreError> {
        let bindings = Arc::new(RgbChannelBindings::new());
        let rgb = Arc::new(Recording::new([0x5a; 32]));
        let components = restore_node(
            config(dir, seed, UserConfig::default()),
            infrastructure(&bindings, &rgb),
            |_| Some(("rgb:test".to_owned(), 8)),
        )?;
        Ok((components, bindings))
    }

    #[test]
    fn a_node_that_was_never_written_is_not_silently_started_fresh() {
        let dir = tempfile::tempdir().unwrap();
        assert!(matches!(
            restore(dir.path(), [0x11; 32]),
            Err(RestoreError::NoManager)
        ));
    }

    #[test]
    fn a_restarted_node_is_read_back_from_what_it_wrote() {
        let dir = tempfile::tempdir().unwrap();
        let (components, _, _) = node(dir.path(), [0x11; 32], UserConfig::default());
        let node_id = components.channel_manager.get_our_node_id();

        assert!(matches!(
            restore(dir.path(), [0x11; 32]),
            Err(RestoreError::NoManager)
        ));

        persist(&components);
        drop(components);

        let (restored, bindings) = restore(dir.path(), [0x11; 32]).expect("the node comes back");
        assert_eq!(restored.channel_manager.get_our_node_id(), node_id);
        assert!(restored.channel_manager.list_channels().is_empty());
        assert!(
            bindings.is_empty(),
            "a node with no RGB channels binds nothing"
        );
    }

    #[test]
    fn truncated_node_state_is_refused_rather_than_read_around() {
        use lightning::util::persist::KVStoreSync;
        let dir = tempfile::tempdir().unwrap();
        let (components, _, _) = node(dir.path(), [0x11; 32], UserConfig::default());
        persist(&components);
        let whole = components
            .store
            .read(
                CHANNEL_MANAGER_PERSISTENCE_PRIMARY_NAMESPACE,
                CHANNEL_MANAGER_PERSISTENCE_SECONDARY_NAMESPACE,
                CHANNEL_MANAGER_PERSISTENCE_KEY,
            )
            .unwrap();
        components
            .store
            .write(
                CHANNEL_MANAGER_PERSISTENCE_PRIMARY_NAMESPACE,
                CHANNEL_MANAGER_PERSISTENCE_SECONDARY_NAMESPACE,
                CHANNEL_MANAGER_PERSISTENCE_KEY,
                whole[..whole.len() / 2].to_vec(),
            )
            .unwrap();
        drop(components);

        assert!(matches!(
            restore(dir.path(), [0x11; 32]),
            Err(RestoreError::Decode(_))
        ));
    }

    #[test]
    fn only_an_rgb_channel_that_could_sign_has_to_be_bound() {
        let can_sign = [1u8; 32];
        let waiting_for_amounts = [2u8; 32];
        let also_can_sign = [3u8; 32];
        let channels = vec![
            (
                can_sign,
                b"https://example.invalid/a".to_vec(),
                Some((600, 400)),
            ),
            (
                waiting_for_amounts,
                b"https://example.invalid/b".to_vec(),
                None,
            ),
            (
                also_can_sign,
                b"https://example.invalid/c".to_vec(),
                Some((1_000, 0)),
            ),
        ];

        let bindings = RgbChannelBindings::new();
        assert_eq!(
            unbound_rgb_channels(&channels, &bindings),
            vec![can_sign, also_can_sign],
            "an unfunded channel is not yet a risk; the other two are",
        );

        bindings.bind(can_sign, binding());
        assert_eq!(
            unbound_rgb_channels(&channels, &bindings),
            vec![also_can_sign]
        );

        bindings.bind(also_can_sign, binding());
        assert!(unbound_rgb_channels(&channels, &bindings).is_empty());
        assert!(
            bindings.get(&waiting_for_amounts).is_none(),
            "and nothing invented a binding for the one that is still waiting",
        );
    }
}
