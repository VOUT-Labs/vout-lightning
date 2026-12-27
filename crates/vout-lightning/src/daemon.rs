
use crate::asset_hold::AssetSweepHold;
use crate::node::{NodeComponents, NodeMessageRouter};
use crate::peers::{NodeNetwork, NodeUtxoLookup};
use crate::sweep::EXCLUDE_STATIC_OUTPUTS;
use crate::{QuarantinedHolderHtlc, RawTransactionSink, RgbHolderHtlcQuarantine, StderrLogger};

use lightning::events::{Event, ReplayEvent};
use lightning::ln::types::ChannelId;
use lightning::routing::gossip::NetworkGraph;
use lightning::sign::KeysManager;
use lightning_background_processor::{
    GossipSync, NO_LIQUIDITY_MANAGER, process_events_async_with_kv_store_sync,
};
use lightning_rapid_gossip_sync::RapidGossipSync;

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

pub type NodeGossipChoice = GossipSync<
    Arc<crate::peers::NodeGossipSync>,
    Arc<RapidGossipSync<Arc<NetworkGraph<Arc<StderrLogger>>>, Arc<StderrLogger>>>,
    Arc<NetworkGraph<Arc<StderrLogger>>>,
    NodeUtxoLookup,
    Arc<StderrLogger>,
>;

type HandledEvent = Pin<Box<dyn Future<Output = Result<(), ReplayEvent>> + Send>>;

struct AssetOutputs {
    hold: Arc<AssetSweepHold>,
    is_asset_channel: Box<dyn Fn(ChannelId) -> bool + Send + Sync>,
    node_scripts: Vec<bitcoin::ScriptBuf>,
}

impl AssetOutputs {
    fn of<B: RawTransactionSink + 'static>(components: &NodeComponents<B>) -> Self {
        use lightning::sign::SignerProvider;
        let chain_monitor = components.chain_monitor.clone();
        let keys = &components.keys;
        let node_scripts = [
            keys.get_destination_script([0; 32]).ok(),
            keys.get_shutdown_scriptpubkey()
                .ok()
                .map(|script| script.into_inner()),
        ];
        Self {
            node_scripts: node_scripts.into_iter().flatten().collect(),
            hold: Arc::new(AssetSweepHold::new(components.store.clone())),
            is_asset_channel: Box::new(move |channel_id| {
                chain_monitor
                    .get_monitor(channel_id)
                    .is_ok_and(|monitor| monitor.channel_type_features().supports_asset_channel())
            }),
        }
    }

    fn are_asset_outputs(
        &self,
        outputs: &[lightning::sign::SpendableOutputDescriptor],
        channel_id: Option<ChannelId>,
    ) -> bool {
        use lightning::sign::SpendableOutputDescriptor::*;
        channel_id.is_some_and(|id| (self.is_asset_channel)(id))
            || outputs.iter().any(|descriptor| {
                let parameters = match descriptor {
                    DelayedPaymentOutput(output) => output.channel_transaction_parameters.as_ref(),
                    StaticPaymentOutput(output) => output.channel_transaction_parameters.as_ref(),
                    StaticOutput { .. } => None,
                };
                parameters.is_some_and(|parameters| {
                    parameters.channel_type_features.supports_asset_channel()
                })
            })
    }

    fn node_spends(&self, descriptor: &lightning::sign::SpendableOutputDescriptor) -> bool {
        match descriptor {
            lightning::sign::SpendableOutputDescriptor::StaticOutput { output, .. } => {
                self.node_scripts.contains(&output.script_pubkey)
            }
            _ => true,
        }
    }
}

fn sweeping_event_handler<B, H, Fut>(
    sweeper: Option<Arc<crate::sweep::NodeSweeper<B>>>,
    quarantine: Option<Arc<crate::sweep::RgbSweepQuarantine>>,
    holder_quarantine: Option<Arc<RgbHolderHtlcQuarantine>>,
    asset_outputs: AssetOutputs,
    handle_event: H,
) -> impl Fn(Event) -> HandledEvent
where
    B: RawTransactionSink + 'static,
    H: Fn(Event) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = Result<(), ReplayEvent>> + Send,
{
    let handle_event = Arc::new(handle_event);
    let asset_outputs = Arc::new(asset_outputs);
    move |event: Event| {
        let handle_event = handle_event.clone();
        let asset_outputs = asset_outputs.clone();
        let sweeper = sweeper.clone();
        let quarantine = quarantine.clone();
        let holder_quarantine = holder_quarantine.clone();
        Box::pin(async move {
            if let Event::BumpTransaction(lightning::events::BumpTransactionEvent::HTLCResolution {
                htlc_descriptors, ..
            }) = &event
                && let Some(quarantine) = holder_quarantine.as_ref()
            {
                for descriptor in htlc_descriptors {
                    if descriptor.channel_derivation_parameters.transaction_parameters
                        .channel_type_features.supports_rgb_channel()
                    {
                        quarantine.hold(&QuarantinedHolderHtlc {
                            descriptor: descriptor.clone(),
                        }).map_err(|_| ReplayEvent())?;
                    }
                }
            }
            if let Event::SpendableOutputs {
                outputs,
                channel_id,
            } = &event
            {
                if asset_outputs.are_asset_outputs(outputs, *channel_id) {
                    let held: Vec<_> = outputs
                        .iter()
                        .filter(|descriptor| asset_outputs.node_spends(descriptor))
                        .cloned()
                        .collect();
                    asset_outputs
                        .hold
                        .hold(&held, *channel_id)
                        .map_err(|_| ReplayEvent())?;
                } else if let Some(quarantine) = quarantine.as_ref() {
                    quarantine
                        .hold(outputs, *channel_id)
                        .map_err(|_| ReplayEvent())?;
                } else if let Some(sweeper) = sweeper.as_ref() {
                    sweeper
                        .track_spendable_outputs(
                            outputs.clone(),
                            *channel_id,
                            EXCLUDE_STATIC_OUTPUTS,
                            None,
                        )
                        .map_err(|()| ReplayEvent())?;
                }
            }
            handle_event(event).await
        })
    }
}

pub async fn run<B, H, Fut>(
    components: Arc<NodeComponents<B>>,
    network: Arc<NodeNetwork<B>>,
    handle_event: H,
    stop: tokio::sync::watch::Receiver<bool>,
) -> Result<(), lightning::io::Error>
where
    B: RawTransactionSink + 'static,
    H: Fn(Event) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = Result<(), ReplayEvent>> + Send,
{
    run_on(components, network, handle_event, stop, false).await
}

pub async fn run_on_phone<B, H, Fut>(
    components: Arc<NodeComponents<B>>,
    network: Arc<NodeNetwork<B>>,
    handle_event: H,
    stop: tokio::sync::watch::Receiver<bool>,
) -> Result<(), lightning::io::Error>
where
    B: RawTransactionSink + 'static,
    H: Fn(Event) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = Result<(), ReplayEvent>> + Send,
{
    run_on(components, network, handle_event, stop, true).await
}

async fn run_on<B, H, Fut>(
    components: Arc<NodeComponents<B>>,
    network: Arc<NodeNetwork<B>>,
    handle_event: H,
    stop: tokio::sync::watch::Receiver<bool>,
    mobile: bool,
) -> Result<(), lightning::io::Error>
where
    B: RawTransactionSink + 'static,
    H: Fn(Event) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = Result<(), ReplayEvent>> + Send,
{
    let event_handler = sweeping_event_handler(
        components.sweeper.clone(),
        components.sweep_quarantine.clone(),
        components.sweep_quarantine.as_ref().map(|_| Arc::new(
            RgbHolderHtlcQuarantine::at(&components.store.get_data_dir())
        )),
        AssetOutputs::of(components.as_ref()),
        handle_event,
    );

    let sleeper = move |duration: Duration| {
        let mut stop = stop.clone();
        Box::pin(async move {
            tokio::select! {
                _ = tokio::time::sleep(duration) => false,
                _ = stop.changed() => true,
            }
        })
    };

    process_events_async_with_kv_store_sync(
        components.store.clone(),
        event_handler,
        components.chain_monitor.clone(),
        components.channel_manager.clone(),
        None::<
            Arc<
                lightning::onion_message::messenger::OnionMessenger<
                    Arc<KeysManager>,
                    Arc<KeysManager>,
                    Arc<StderrLogger>,
                    Arc<crate::node::NodeChannelManager<B>>,
                    Arc<NodeMessageRouter>,
                    Arc<crate::node::NodeChannelManager<B>>,
                    Arc<crate::node::NodeChannelManager<B>>,
                    lightning::ln::peer_handler::IgnoringMessageHandler,
                    lightning::ln::peer_handler::IgnoringMessageHandler,
                >,
            >,
        >,
        NodeGossipChoice::P2P(network.gossip.clone()),
        network.peers.clone(),
        NO_LIQUIDITY_MANAGER,
        components.sweeper.clone(),
        components.logger.clone(),
        Some(components.scorer.clone()),
        sleeper,
        mobile,
        || {
            Some(
                SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .expect("a clock after 1970"),
            )
        },
    )
    .await
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::peers::connection_layer;
    use crate::sweep::{NodeSweeper, SweepTo};
    use crate::test_support::{NoNetwork, Recording, infrastructure, test_config};
    use crate::{RestoreError, RgbChannelBindings, fresh_node, restore_node};

    use bitcoin::{Amount, ScriptBuf, TxOut, Txid};
    use lightning::chain::transaction::OutPoint;
    use lightning::sign::SpendableOutputDescriptor;
    use lightning::util::config::UserConfig;
    use lightning::util::persist::{
        CHANNEL_MANAGER_PERSISTENCE_KEY, CHANNEL_MANAGER_PERSISTENCE_PRIMARY_NAMESPACE,
        CHANNEL_MANAGER_PERSISTENCE_SECONDARY_NAMESPACE, KVStoreSync,
        OUTPUT_SWEEPER_PERSISTENCE_KEY, OUTPUT_SWEEPER_PERSISTENCE_PRIMARY_NAMESPACE,
        OUTPUT_SWEEPER_PERSISTENCE_SECONDARY_NAMESPACE,
    };
    use lightning::util::ser::Writeable;
    use lightning_persister::fs_store::FilesystemStore;

    const NOW: u32 = 1_700_000_000;

    fn sweep_to() -> Arc<SweepTo> {
        Arc::new(SweepTo::new(|| {
            Ok(ScriptBuf::from_bytes(
                [&[0x00u8, 0x14][..], &[0x7a; 20][..]].concat(),
            ))
        }))
    }

    fn node_with_sweeper(
        dir: &std::path::Path,
    ) -> (NodeComponents<NoNetwork>, Arc<RgbChannelBindings>) {
        let bindings = Arc::new(RgbChannelBindings::new());
        let rgb = Arc::new(Recording::new([0x5a; 32]));
        let mut infra = infrastructure(&bindings, &rgb);
        infra.sweep_destination = Some(sweep_to());
        let components = fresh_node(test_config(dir, [0x11; 32], UserConfig::default()), infra);
        (components, bindings)
    }

    fn a_spendable_output() -> SpendableOutputDescriptor {
        SpendableOutputDescriptor::StaticOutput {
            outpoint: OutPoint {
                txid: Txid::from_raw_hash(bitcoin::hashes::Hash::all_zeros()),
                index: 1,
            },
            output: TxOut {
                value: Amount::from_sat(50_000),
                script_pubkey: ScriptBuf::from_bytes(
                    [&[0x00u8, 0x14][..], &[0x3c; 20][..]].concat(),
                ),
            },
            channel_keys_id: Some([0x11; 32]),
        }
    }

    fn persist_manager<B: RawTransactionSink>(components: &NodeComponents<B>) {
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

    #[tokio::test]
    async fn rgb_outputs_survive_replay_and_restart_without_live_bindings() {
        let dir = tempfile::tempdir().unwrap();
        let bindings = Arc::new(RgbChannelBindings::new());
        let rgb = Arc::new(Recording::new([0x5a; 32]));
        let mut infra = infrastructure(&bindings, &rgb);
        infra.sweep_destination = Some(sweep_to());
        let components = fresh_node(
            test_config(
                dir.path(),
                [0x11; 32],
                UserConfig {
                    advertise_rgb_channel: true,
                    ..UserConfig::default()
                },
            ),
            infra,
        );
        assert!(components.sweeper.is_none());
        assert!(bindings.is_empty());
        let seen = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let observed = seen.clone();
        let handler = sweeping_event_handler(
            components.sweeper.clone(),
            components.sweep_quarantine.clone(),
            None,
            AssetOutputs::of(&components),
            move |_| {
                observed.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                async { Ok(()) }
            },
        );
        for _ in 0..2 {
            handler(Event::SpendableOutputs {
                outputs: vec![a_spendable_output()],
                channel_id: None,
            })
            .await
            .unwrap();
        }
        assert_eq!(seen.load(std::sync::atomic::Ordering::SeqCst), 2);
        let retained = components
            .sweep_quarantine
            .as_ref()
            .unwrap()
            .pending_outputs()
            .unwrap();
        assert_eq!(retained.len(), 1);
        assert_eq!(retained[0].descriptor, a_spendable_output());
        persist_manager(&components);

        let mut infra = infrastructure(&Arc::new(RgbChannelBindings::new()), &rgb);
        infra.sweep_destination = Some(sweep_to());
        let restored = restore_node(
            test_config(dir.path(), [0x11; 32], UserConfig::default()),
            infra,
            |_| None,
        )
        .unwrap();
        assert!(restored.sweeper.is_none());
        assert_eq!(
            restored
                .sweep_quarantine
                .as_ref()
                .unwrap()
                .pending_outputs()
                .unwrap(),
            retained
        );
    }

    #[tokio::test]
    async fn a_partial_quarantine_io_failure_replays_before_the_caller() {
        let dir = tempfile::tempdir().unwrap();
        let bindings = Arc::new(RgbChannelBindings::new());
        let rgb = Arc::new(Recording::new([0x5a; 32]));
        let components = fresh_node(
            test_config(
                dir.path(),
                [0x11; 32],
                UserConfig {
                    advertise_rgb_channel: true,
                    ..UserConfig::default()
                },
            ),
            infrastructure(&bindings, &rgb),
        );
        let mut second = a_spendable_output();
        if let SpendableOutputDescriptor::StaticOutput { outpoint, .. } = &mut second {
            outpoint.index = 2;
        }
        let blocked = dir
            .path()
            .join(crate::sweep::RGB_SWEEP_QUARANTINE_NAMESPACE)
            .join("outputs")
            .join(format!("{}-2", second.spendable_outpoint().txid));
        std::fs::create_dir_all(&blocked).unwrap();
        let seen = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let observed = seen.clone();
        let handler = sweeping_event_handler(
            components.sweeper.clone(),
            components.sweep_quarantine.clone(),
            None,
            AssetOutputs::of(&components),
            move |_| {
                observed.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                async { Ok(()) }
            },
        );
        let event = || Event::SpendableOutputs {
            outputs: vec![a_spendable_output(), second.clone()],
            channel_id: None,
        };
        assert!(handler(event()).await.is_err());
        assert_eq!(seen.load(std::sync::atomic::Ordering::SeqCst), 0);
        std::fs::remove_dir(&blocked).unwrap();
        handler(event()).await.unwrap();
        assert_eq!(seen.load(std::sync::atomic::Ordering::SeqCst), 1);
        assert_eq!(
            components
                .sweep_quarantine
                .as_ref()
                .unwrap()
                .pending_outputs()
                .unwrap()
                .len(),
            2
        );
    }

    #[tokio::test]
    async fn holder_claim_is_durable_before_delivery_and_replays_io_failure() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let dir = tempfile::tempdir().unwrap();
        let (components, _) = node_with_sweeper(dir.path());
        let record = crate::holder_recovery::test_holder_record(true);
        let source = record.source().unwrap();
        let holder = Arc::new(RgbHolderHtlcQuarantine::at(dir.path()));
        let blocked = dir.path().join("rgb_holder_htlc_quarantine_v1");
        std::fs::write(&blocked, b"blocked storage").unwrap();
        let seen = Arc::new(AtomicUsize::new(0));
        let observed = seen.clone();
        let check_dir = dir.path().to_path_buf();
        let handler = sweeping_event_handler(
            components.sweeper.clone(),
            None,
            Some(holder),
            AssetOutputs::of(&components),
            move |_| {
                let retained = RgbHolderHtlcQuarantine::read_pending(&check_dir).unwrap();
                assert_eq!(retained.len(), 1);
                assert_eq!(retained[0].source().unwrap(), source);
                observed.fetch_add(1, Ordering::SeqCst);
                async { Ok(()) }
            },
        );
        let event = || Event::BumpTransaction(
            lightning::events::BumpTransactionEvent::HTLCResolution {
                channel_id: lightning::ln::types::ChannelId::from_bytes([3; 32]),
                counterparty_node_id: record.descriptor.channel_derivation_parameters
                    .transaction_parameters.counterparty_parameters.as_ref().unwrap()
                    .pubkeys.funding_pubkey,
                claim_id: lightning::chain::ClaimId([4; 32]),
                target_feerate_sat_per_1000_weight: 250,
                htlc_descriptors: vec![record.descriptor.clone()],
                tx_lock_time: bitcoin::absolute::LockTime::ZERO,
            },
        );
        assert!(handler(event()).await.is_err());
        assert_eq!(seen.load(Ordering::SeqCst), 0);
        std::fs::remove_file(blocked).unwrap();
        handler(event()).await.unwrap();
        handler(event()).await.unwrap();
        assert_eq!(seen.load(Ordering::SeqCst), 2);
        assert_eq!(RgbHolderHtlcQuarantine::read_pending(dir.path()).unwrap().len(), 1);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn rgb_restart_leaves_old_sweeps_dormant_even_after_configuration_reverts() {
        use lightning::sign::SignerProvider;
        use std::sync::atomic::{AtomicUsize, Ordering};

        struct CountBroadcasts(Arc<AtomicUsize>);
        impl RawTransactionSink for CountBroadcasts {
            fn publish(&self, _raw: &[u8]) -> Result<(), String> {
                self.0.fetch_add(1, Ordering::SeqCst);
                Ok(())
            }
        }
        let dir = tempfile::tempdir().unwrap();
        let published = Arc::new(AtomicUsize::new(0));
        let make_infra = || crate::NodeInfrastructure {
            broadcaster: Arc::new(crate::UnattendedBroadcaster::new(CountBroadcasts(
                published.clone(),
            ))),
            fee_estimator: Arc::new(crate::SnapshotFeeEstimator::empty()),
            logger: Arc::new(StderrLogger::new()),
            chain_filter: None,
            bindings: Arc::new(RgbChannelBindings::new()),
            rgb: Arc::new(Recording::new([0x5a; 32])),
            sweep_destination: Some(sweep_to()),
            shutdown_destination: None,
            justice_destination: None,
        };
        let components = fresh_node(
            test_config(dir.path(), [0x11; 32], UserConfig::default()),
            make_infra(),
        );
        let channel_keys_id = components.keys.generate_channel_keys_id(false, 1);
        let descriptor = SpendableOutputDescriptor::StaticOutput {
            outpoint: a_spendable_output().spendable_outpoint(),
            output: TxOut {
                value: Amount::from_sat(50_000),
                script_pubkey: components
                    .keys
                    .get_destination_script(channel_keys_id)
                    .unwrap(),
            },
            channel_keys_id: Some(channel_keys_id),
        };
        let sweeper = components.sweeper.as_ref().unwrap();
        sweeper
            .track_spendable_outputs(vec![descriptor], None, false, None)
            .unwrap();
        sweeper
            .regenerate_and_broadcast_spend_if_necessary()
            .unwrap();
        assert_eq!(
            published.load(Ordering::SeqCst),
            1,
            "ordinary BTC sweeping still broadcasts"
        );
        let read_inventory = |store: &FilesystemStore| {
            store
                .read(
                    OUTPUT_SWEEPER_PERSISTENCE_PRIMARY_NAMESPACE,
                    OUTPUT_SWEEPER_PERSISTENCE_SECONDARY_NAMESPACE,
                    OUTPUT_SWEEPER_PERSISTENCE_KEY,
                )
                .unwrap()
        };
        let inventory = read_inventory(&components.store);
        persist_manager(&components);
        drop(components);

        for rgb_enabled in [true, false] {
            let restored = Arc::new(
                restore_node(
                    test_config(
                        dir.path(),
                        [0x11; 32],
                        UserConfig {
                            advertise_rgb_channel: rgb_enabled,
                            ..UserConfig::default()
                        },
                    ),
                    make_infra(),
                    |_| None,
                )
                .unwrap(),
            );
            assert!(restored.sweeper.is_none());
            assert!(restored.sweep_quarantine.is_some());
            let network = Arc::new(connection_layer(&restored, None, NOW, None));
            let (stopper, stop) = tokio::sync::watch::channel(false);
            stopper.send(true).unwrap();
            run(restored.clone(), network, |_| async { Ok(()) }, stop)
                .await
                .unwrap();
            assert_eq!(published.load(Ordering::SeqCst), 1);
            assert_eq!(read_inventory(&restored.store), inventory);
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn the_loop_persists_the_manager_so_a_restart_can_read_it() {
        let dir = tempfile::tempdir().unwrap();
        let bindings = Arc::new(RgbChannelBindings::new());
        let rgb = Arc::new(Recording::new([0x5a; 32]));
        let components = Arc::new(fresh_node(
            test_config(dir.path(), [0x11; 32], UserConfig::default()),
            infrastructure(&bindings, &rgb),
        ));
        let node_id = components.channel_manager.get_our_node_id();

        let fresh_bindings = Arc::new(RgbChannelBindings::new());
        let before = restore_node(
            test_config(dir.path(), [0x11; 32], UserConfig::default()),
            infrastructure(&fresh_bindings, &rgb),
            |_| Some(("rgb:test".to_owned(), 8)),
        );
        assert!(matches!(before, Err(RestoreError::NoManager)));

        let network = Arc::new(connection_layer(&components, None, NOW, None));
        let (stopper, stop) = tokio::sync::watch::channel(false);
        let running = tokio::spawn(run(
            components.clone(),
            network,
            |_event| async { Ok(()) },
            stop,
        ));

        stopper.send(true).expect("the loop is listening");
        running
            .await
            .expect("the task finished")
            .expect("the loop exited cleanly");

        let after = restore_node(
            test_config(dir.path(), [0x11; 32], UserConfig::default()),
            infrastructure(&fresh_bindings, &rgb),
            |_| Some(("rgb:test".to_owned(), 8)),
        )
        .expect("the loop wrote a manager on the way out");
        assert_eq!(after.channel_manager.get_our_node_id(), node_id);
        assert!(
            components
                .store
                .read(
                    CHANNEL_MANAGER_PERSISTENCE_PRIMARY_NAMESPACE,
                    CHANNEL_MANAGER_PERSISTENCE_SECONDARY_NAMESPACE,
                    CHANNEL_MANAGER_PERSISTENCE_KEY,
                )
                .is_ok()
        );
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_closed_channels_outputs_reach_the_sweeper_and_the_caller() {
        let dir = tempfile::tempdir().unwrap();
        let (components, _) = node_with_sweeper(dir.path());
        let sweeper: Arc<NodeSweeper<NoNetwork>> = components
            .sweeper
            .clone()
            .expect("a sweep destination was given");
        assert!(sweeper.tracked_spendable_outputs().is_empty());

        let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
        let recorder = {
            let seen = seen.clone();
            move |event: Event| {
                let seen = seen.clone();
                async move {
                    seen.lock().unwrap().push(event);
                    Ok(())
                }
            }
        };
        let handler = sweeping_event_handler(
            components.sweeper.clone(),
            components.sweep_quarantine.clone(),
            None,
            AssetOutputs::of(&components),
            recorder,
        );

        handler(Event::SpendableOutputs {
            outputs: vec![a_spendable_output()],
            channel_id: None,
        })
        .await
        .expect("the event was handled");

        let tracked = sweeper.tracked_spendable_outputs();
        assert_eq!(tracked.len(), 1, "the sweeper is now watching the output");
        assert_eq!(
            seen.lock().unwrap().len(),
            1,
            "and the caller still saw the event"
        );
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_node_without_a_sweeper_still_hands_the_event_on() {
        let dir = tempfile::tempdir().unwrap();
        let bindings = Arc::new(RgbChannelBindings::new());
        let rgb = Arc::new(Recording::new([0x5a; 32]));
        let components = fresh_node(
            test_config(dir.path(), [0x11; 32], UserConfig::default()),
            infrastructure(&bindings, &rgb),
        );
        assert!(components.sweeper.is_none());

        let seen = Arc::new(std::sync::Mutex::new(0usize));
        let counter = {
            let seen = seen.clone();
            move |_event: Event| {
                let seen = seen.clone();
                async move {
                    *seen.lock().unwrap() += 1;
                    Ok(())
                }
            }
        };
        let handler = sweeping_event_handler(
            components.sweeper.clone(),
            components.sweep_quarantine.clone(),
            None,
            AssetOutputs::of(&components),
            counter,
        );

        handler(Event::SpendableOutputs {
            outputs: vec![a_spendable_output()],
            channel_id: None,
        })
        .await
        .expect("the event was handled");
        assert_eq!(*seen.lock().unwrap(), 1);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn an_asset_channels_outputs_its_keys_spend_are_held_and_none_swept() {
        use lightning::sign::SignerProvider;
        let dir = tempfile::tempdir().unwrap();
        let (components, _) = node_with_sweeper(dir.path());
        let asset_channel = ChannelId::from_bytes([7; 32]);
        let hold = Arc::new(AssetSweepHold::new(components.store.clone()));
        let asset_outputs = AssetOutputs::of(&components);
        assert_eq!(asset_outputs.node_scripts.len(), 2);
        let asset_outputs = AssetOutputs {
            hold: hold.clone(),
            is_asset_channel: Box::new(move |channel_id| channel_id == asset_channel),
            ..asset_outputs
        };
        let node_script = components.keys.get_destination_script([0; 32]).unwrap();
        let claimed = |index| SpendableOutputDescriptor::StaticOutput {
            outpoint: OutPoint {
                txid: Txid::from_raw_hash(bitcoin::hashes::Hash::all_zeros()),
                index,
            },
            output: TxOut {
                value: Amount::from_sat(354),
                script_pubkey: node_script.clone(),
            },
            channel_keys_id: Some([0x11; 32]),
        };
        let seen = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let observed = seen.clone();
        let handler = sweeping_event_handler(
            components.sweeper.clone(),
            components.sweep_quarantine.clone(),
            None,
            asset_outputs,
            move |_| {
                observed.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                async { Ok(()) }
            },
        );
        let event = || Event::SpendableOutputs {
            outputs: vec![claimed(2), a_spendable_output(), claimed(3)],
            channel_id: Some(asset_channel),
        };

        let blocked = dir
            .path()
            .join(crate::asset_hold::ASSET_SWEEP_NAMESPACE)
            .join("outputs")
            .join(format!("{}-3", claimed(3).spendable_outpoint().txid));
        std::fs::create_dir_all(&blocked).unwrap();
        assert!(handler(event()).await.is_err());
        assert_eq!(seen.load(std::sync::atomic::Ordering::SeqCst), 0);
        std::fs::remove_dir(&blocked).unwrap();

        handler(event()).await.unwrap();
        assert_eq!(seen.load(std::sync::atomic::Ordering::SeqCst), 1);
        let held: Vec<_> = hold
            .pending()
            .unwrap()
            .into_iter()
            .map(|output| output.descriptor)
            .collect();
        assert_eq!(held.len(), 2);
        assert!(held.contains(&claimed(2)) && held.contains(&claimed(3)));
        let sweeper = components.sweeper.as_ref().unwrap();
        assert!(sweeper.tracked_spendable_outputs().is_empty());

        handler(Event::SpendableOutputs {
            outputs: vec![a_spendable_output()],
            channel_id: Some(ChannelId::from_bytes([8; 32])),
        })
        .await
        .unwrap();
        assert_eq!(sweeper.tracked_spendable_outputs().len(), 1);
        assert_eq!(hold.pending().unwrap().len(), 2);
    }
}
