
use crate::gossip::EsploraUtxoLookup;
use crate::node::{NodeChainMonitor, NodeChannelManager, NodeComponents, NodeMessageRouter};
use crate::{RawTransactionSink, StderrLogger};

use lightning::ln::peer_handler::{IgnoringMessageHandler, MessageHandler, PeerManager};
use lightning::onion_message::messenger::OnionMessenger;
use lightning::routing::gossip::{NetworkGraph, P2PGossipSync};
use lightning::routing::utxo::UtxoLookup;
use lightning::sign::{EntropySource, KeysManager};
use lightning::util::logger::{Level, Logger, Record};
use lightning_net_tokio::SocketDescriptor;

use bitcoin::secp256k1::PublicKey;

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

pub type NodeUtxoLookup = Arc<dyn UtxoLookup + Send + Sync>;

pub type NodeGossipSync =
    P2PGossipSync<Arc<NetworkGraph<Arc<StderrLogger>>>, NodeUtxoLookup, Arc<StderrLogger>>;

pub type NodeOnionMessenger<B> = OnionMessenger<
    Arc<KeysManager>,
    Arc<KeysManager>,
    Arc<StderrLogger>,
    Arc<NodeChannelManager<B>>,
    Arc<NodeMessageRouter>,
    Arc<NodeChannelManager<B>>,
    Arc<NodeChannelManager<B>>,
    IgnoringMessageHandler,
    IgnoringMessageHandler,
>;

pub type NodePeerManager<B> = PeerManager<
    SocketDescriptor,
    Arc<NodeChannelManager<B>>,
    Arc<NodeGossipSync>,
    Arc<NodeOnionMessenger<B>>,
    Arc<StderrLogger>,
    Arc<crate::NodeCustomMessages>,
    Arc<KeysManager>,
    Arc<NodeChainMonitor<B>>,
>;

pub struct NodeNetwork<B: RawTransactionSink> {
    pub gossip: Arc<NodeGossipSync>,
    pub onion: Arc<NodeOnionMessenger<B>>,
    pub peers: Arc<NodePeerManager<B>>,
    pub recovery: Arc<crate::RgbRecoveryHandler>,
}

pub fn connection_layer<B: RawTransactionSink + 'static>(
    components: &NodeComponents<B>,
    utxo_lookup: Option<Arc<EsploraUtxoLookup>>,
    now_secs: u32,
    recovery: Option<Arc<dyn crate::RgbRecoveryResponder>>,
) -> NodeNetwork<B> {
    connection_layer_with(components, utxo_lookup, now_secs, recovery, None)
}

pub fn connection_layer_with<B: RawTransactionSink + 'static>(
    components: &NodeComponents<B>,
    utxo_lookup: Option<Arc<EsploraUtxoLookup>>,
    now_secs: u32,
    recovery: Option<Arc<dyn crate::RgbRecoveryResponder>>,
    extension: Option<Arc<dyn crate::PeerExtension>>,
) -> NodeNetwork<B> {
    let gossip = Arc::new(P2PGossipSync::new(
        components.network_graph.clone(),
        utxo_lookup.clone().map(|lookup| lookup as NodeUtxoLookup),
        components.logger.clone(),
    ));

    let onion = Arc::new(OnionMessenger::new(
        components.keys.clone(),
        components.keys.clone(),
        components.logger.clone(),
        components.channel_manager.clone(),
        components.message_router.clone(),
        components.channel_manager.clone(),
        components.channel_manager.clone(),
        IgnoringMessageHandler {},
        IgnoringMessageHandler {},
    ));

    let first_query_id = u64::from_be_bytes(
        components.keys.get_secure_random_bytes()[..8].try_into().expect("8 bytes"),
    );
    let recovery = Arc::new(match recovery {
        Some(responder) => crate::RgbRecoveryHandler::new(responder, first_query_id),
        None => crate::RgbRecoveryHandler::asking_only(first_query_id),
    });

    let peers = Arc::new(PeerManager::new(
        MessageHandler {
            chan_handler: components.channel_manager.clone(),
            route_handler: gossip.clone(),
            onion_message_handler: onion.clone(),
            custom_message_handler: Arc::new(crate::NodeCustomMessages::new(
                recovery.clone(),
                extension,
            )),
            send_only_message_handler: components.chain_monitor.clone(),
        },
        now_secs,
        &components.keys.get_secure_random_bytes(),
        components.logger.clone(),
        components.keys.clone(),
    ));

    if let Some(lookup) = utxo_lookup {
        let waking = peers.clone();
        lookup.attach(
            components.network_graph.clone(),
            gossip.clone(),
            Arc::new(move || waking.process_events()),
            tokio::runtime::Handle::current(),
        );
    }

    NodeNetwork {
        gossip,
        onion,
        peers,
        recovery,
    }
}

const ACCEPT_BACKOFF: Duration = Duration::from_millis(100);

pub async fn accept_loop<B: RawTransactionSink + 'static>(
    peers: Arc<NodePeerManager<B>>,
    logger: Arc<StderrLogger>,
    listener: tokio::net::TcpListener,
) {
    loop {
        let stream = match listener.accept().await {
            Ok((stream, _)) => stream,
            Err(error) => {
                complain(
                    &logger,
                    format_args!("accepting a connection failed: {error}"),
                );
                tokio::time::sleep(ACCEPT_BACKOFF).await;
                continue;
            }
        };
        let stream = match stream.into_std() {
            Ok(stream) => stream,
            Err(error) => {
                complain(
                    &logger,
                    format_args!("a connection could not be handed over: {error}"),
                );
                continue;
            }
        };
        let peers = peers.clone();
        tokio::spawn(async move {
            lightning_net_tokio::setup_inbound(peers, stream).await;
        });
    }
}

fn complain(logger: &StderrLogger, args: std::fmt::Arguments<'_>) {
    logger.log(Record::new(
        Level::Error,
        None,
        None,
        args,
        "vout_lightning::peers",
        "peers.rs",
        line!(),
        None,
    ));
}

pub async fn connect<B: RawTransactionSink + 'static>(
    peers: Arc<NodePeerManager<B>>,
    node_id: PublicKey,
    address: SocketAddr,
) -> Option<impl std::future::Future<Output = ()>> {
    lightning_net_tokio::connect_outbound(peers, node_id, address).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::{NoNetwork, test_node};

    use lightning::ln::peer_handler::PeerDetails;
    use lightning::util::config::UserConfig;

    use std::time::{Duration, Instant};

    const NOW: u32 = 1_700_000_000;

    fn advertising(rgb: bool) -> UserConfig {
        UserConfig {
            advertise_rgb_channel: rgb,
            ..Default::default()
        }
    }

    async fn connected_peer(peers: &NodePeerManager<NoNetwork>) -> PeerDetails {
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            if let Some(peer) = peers.list_peers().into_iter().next() {
                return peer;
            }
            assert!(
                Instant::now() < deadline,
                "no peer completed the handshake in time"
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }

    struct Connected {
        dialler: NodeNetwork<NoNetwork>,
        listener: NodeNetwork<NoNetwork>,
        listener_id: bitcoin::secp256k1::PublicKey,
        _dirs: (tempfile::TempDir, tempfile::TempDir),
        accepting: tokio::task::JoinHandle<()>,
    }

    async fn connect_two(dialler_rgb: bool, listener_rgb: bool) -> Connected {
        let dirs = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        let (a, _, _) = test_node(dirs.0.path(), [0x11; 32], advertising(dialler_rgb));
        let (b, _, _) = test_node(dirs.1.path(), [0x22; 32], advertising(listener_rgb));
        let listener_id = b.channel_manager.get_our_node_id();

        let dialler = connection_layer(&a, None, NOW, None);
        let listener = connection_layer(&b, None, NOW, None);

        let socket = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = socket.local_addr().unwrap();
        let accepting = tokio::spawn(accept_loop(
            listener.peers.clone(),
            b.logger.clone(),
            socket,
        ));

        let driving = connect(dialler.peers.clone(), listener_id, address)
            .await
            .expect("the loopback listener accepts");
        tokio::spawn(driving);

        Connected {
            dialler,
            listener,
            listener_id,
            _dirs: dirs,
            accepting,
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn two_nodes_tell_each_other_they_hold_rgb_channels() {
        let two = connect_two(true, true).await;

        let seen_by_dialler = connected_peer(&two.dialler.peers).await;
        let seen_by_listener = connected_peer(&two.listener.peers).await;

        assert_eq!(seen_by_dialler.counterparty_node_id, two.listener_id);
        assert!(!seen_by_dialler.is_inbound_connection);
        assert!(seen_by_listener.is_inbound_connection);
        assert!(
            seen_by_dialler.init_features.supports_rgb_channel(),
            "the listener advertised rgb_channel and the dialler read it",
        );
        assert!(
            seen_by_listener.init_features.supports_rgb_channel(),
            "and the other way round",
        );
        two.accepting.abort();
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_node_that_does_not_advertise_rgb_is_not_taken_for_one() {
        let two = connect_two(true, false).await;

        let seen_by_dialler = connected_peer(&two.dialler.peers).await;
        let seen_by_listener = connected_peer(&two.listener.peers).await;

        assert!(
            !seen_by_dialler.init_features.supports_rgb_channel(),
            "the listener said nothing about RGB, so the dialler must not assume it",
        );
        assert!(
            seen_by_listener.init_features.supports_rgb_channel(),
            "the dialler's own advertisement still crosses",
        );
        two.accepting.abort();
    }
}
