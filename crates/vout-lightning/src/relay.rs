
use crate::RawTransactionSink;
use crate::peers::NodePeerManager;

use bitcoin::hashes::{Hash, HashEngine, sha256};
use bitcoin::secp256k1::{Message, PublicKey, Secp256k1, SecretKey};

use futures_util::{SinkExt, StreamExt};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_tungstenite::{
    WebSocketStream,
    tungstenite::{Message as WsMessage, protocol::WebSocketConfig},
};

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

pub const RELAY_MAGIC: &[u8; 8] = b"VOUTRLY1";
const DOMAIN: &[u8] = b"VOUT relay v1";
const STATUS_PAIRED: u8 = 0;
const STATUS_WAITING: u8 = 1;
const STATUS_REFUSED: u8 = 2;
const STATUS_UNAVAILABLE: u8 = 3;
const ROLE_LISTEN: u8 = 0;
const ROLE_DIAL: u8 = 1;
const ROLE_PROBE: u8 = 0x80;
const HELLO_LEN: usize = 1 + 33 + 33 + 64;
const PROBE_LEN: usize = 8 + 64;
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(15);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(8);
const WS_MAX_MESSAGE: usize = 64 * 1024;
const WS_HEARTBEAT: Duration = Duration::from_secs(30);
const WS_IDLE_TIMEOUT: Duration = Duration::from_secs(90);

#[derive(Clone, Debug)]
pub enum RelayEndpoint {
    WebSocket(String),
    Tcp(SocketAddr),
}

impl From<SocketAddr> for RelayEndpoint {
    fn from(address: SocketAddr) -> Self {
        Self::Tcp(address)
    }
}

fn websocket_config() -> WebSocketConfig {
    WebSocketConfig::default()
        .max_message_size(Some(WS_MAX_MESSAGE))
        .max_frame_size(Some(WS_MAX_MESSAGE))
        .write_buffer_size(0)
        .max_write_buffer_size(WS_MAX_MESSAGE * 2)
}

async fn bridge_websocket<S>(mut websocket: WebSocketStream<S>) -> std::io::Result<TcpStream>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let listener = tokio::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).await?;
    let (local, accepted) = tokio::try_join!(
        TcpStream::connect(listener.local_addr()?),
        listener.accept()
    )?;
    local.set_nodelay(true)?;
    let (mut bridge, _) = accepted;
    bridge.set_nodelay(true)?;
    tokio::spawn(async move {
        let mut buffer = [0u8; 16 * 1024];
        let mut heartbeat = tokio::time::interval(WS_HEARTBEAT);
        heartbeat.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let mut last_received = tokio::time::Instant::now();
        loop {
            tokio::select! {
                read = bridge.read(&mut buffer) => {
                    let Ok(size) = read else { break };
                    if size == 0 { break; }
                    if !matches!(tokio::time::timeout(HANDSHAKE_TIMEOUT,
                        websocket.send(WsMessage::Binary(buffer[..size].to_vec().into()))).await, Ok(Ok(()))) { break; }
                }
                message = websocket.next() => {
                    last_received = tokio::time::Instant::now();
                    match message {
                        Some(Ok(WsMessage::Binary(bytes))) => {
                            if !matches!(tokio::time::timeout(HANDSHAKE_TIMEOUT, bridge.write_all(&bytes)).await, Ok(Ok(()))) { break; }
                        }
                        Some(Ok(WsMessage::Ping(_))) => {
                            if !matches!(tokio::time::timeout(HANDSHAKE_TIMEOUT, websocket.flush()).await, Ok(Ok(()))) { break; }
                        }
                        Some(Ok(WsMessage::Pong(_))) => {}
                        _ => break,
                    }
                }
                _ = heartbeat.tick() => {
                    if last_received.elapsed() >= WS_IDLE_TIMEOUT { break; }
                    if !matches!(tokio::time::timeout(HANDSHAKE_TIMEOUT,
                        websocket.send(WsMessage::Ping(Vec::new().into()))).await, Ok(Ok(()))) { break; }
                }
            }
        }
    });
    Ok(local)
}

async fn connect(relay: RelayEndpoint) -> Result<TcpStream, RelayError> {
    tokio::time::timeout(CONNECT_TIMEOUT, async {
        match relay {
            RelayEndpoint::Tcp(address) => TcpStream::connect(address)
                .await
                .map_err(|_| RelayError::Unreachable),
            RelayEndpoint::WebSocket(url) => {
                if !url.starts_with("wss://") && !cfg!(test) {
                    return Err(RelayError::Protocol);
                }
                let (websocket, _) = tokio_tungstenite::connect_async_with_config(
                    &url,
                    Some(websocket_config()),
                    true,
                )
                .await
                .map_err(|_| RelayError::Unreachable)?;
                bridge_websocket(websocket)
                    .await
                    .map_err(|_| RelayError::Unreachable)
            }
        }
    })
    .await
    .map_err(|_| RelayError::Unreachable)?
}

#[derive(Debug, PartialEq, Eq)]
pub enum RelayError {
    Unreachable,
    Protocol,
    Refused,
    Unavailable,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ProbeCertificate {
    pub epoch: u64,
    pub signature: [u8; 64],
}

impl ProbeCertificate {
    fn encode(&self) -> [u8; PROBE_LEN] {
        let mut bytes = [0u8; PROBE_LEN];
        bytes[..8].copy_from_slice(&self.epoch.to_be_bytes());
        bytes[8..].copy_from_slice(&self.signature);
        bytes
    }

    #[cfg(any(test, feature = "relay-server"))]
    fn decode(bytes: &[u8; PROBE_LEN]) -> Self {
        Self {
            epoch: u64::from_be_bytes(bytes[..8].try_into().expect("8 bytes")),
            signature: bytes[8..].try_into().expect("64 bytes"),
        }
    }
}

fn challenge(
    nonce: &[u8; 32],
    role: u8,
    own: &[u8; 33],
    target: &[u8; 33],
    probe: &[u8],
) -> Message {
    let mut engine = sha256::Hash::engine();
    engine.input(DOMAIN);
    engine.input(nonce);
    engine.input(&[role]);
    engine.input(own);
    engine.input(target);
    engine.input(probe);
    Message::from_digest(sha256::Hash::from_engine(engine).to_byte_array())
}

async fn hello(
    stream: &mut TcpStream,
    secret: &SecretKey,
    role: u8,
    target: Option<PublicKey>,
    probe: Option<&ProbeCertificate>,
) -> Result<(), RelayError> {
    let mut opening = [0u8; 40];
    stream
        .read_exact(&mut opening)
        .await
        .map_err(|_| RelayError::Unreachable)?;
    if &opening[..8] != RELAY_MAGIC {
        return Err(RelayError::Protocol);
    }
    let nonce: [u8; 32] = opening[8..].try_into().expect("32 bytes");
    let secp = Secp256k1::signing_only();
    let own = PublicKey::from_secret_key(&secp, secret).serialize();
    let target = target.map_or([0u8; 33], |id| id.serialize());
    let probe = probe.map(ProbeCertificate::encode);
    let probe = probe.as_ref().map_or(&[][..], |bytes| &bytes[..]);
    let role = if probe.is_empty() {
        role
    } else {
        role | ROLE_PROBE
    };
    let signature = secp.sign_ecdsa(&challenge(&nonce, role, &own, &target, probe), secret);
    let mut message = Vec::with_capacity(HELLO_LEN + probe.len());
    message.push(role);
    message.extend_from_slice(&own);
    message.extend_from_slice(&target);
    message.extend_from_slice(&signature.serialize_compact());
    message.extend_from_slice(probe);
    stream
        .write_all(&message)
        .await
        .map_err(|_| RelayError::Unreachable)
}

async fn status(stream: &mut TcpStream) -> Result<u8, RelayError> {
    stream.read_u8().await.map_err(|_| RelayError::Unreachable)
}

fn handed_over(stream: TcpStream) -> Result<std::net::TcpStream, RelayError> {
    stream.into_std().map_err(|_| RelayError::Unreachable)
}

pub async fn dial_via_relay<B: RawTransactionSink + 'static>(
    peers: Arc<NodePeerManager<B>>,
    relay: impl Into<RelayEndpoint>,
    secret: SecretKey,
    target: PublicKey,
) -> Result<impl std::future::Future<Output = ()>, RelayError> {
    let (connection, _) = dial_via_relay_cancellable(peers, relay, secret, target).await?;
    Ok(connection)
}

pub(crate) async fn dial_via_relay_cancellable<B: RawTransactionSink + 'static>(
    peers: Arc<NodePeerManager<B>>,
    relay: impl Into<RelayEndpoint>,
    secret: SecretKey,
    target: PublicKey,
) -> Result<(impl std::future::Future<Output = ()>, std::net::TcpStream), RelayError> {
    let stream = handed_over(dial_joined(relay.into(), &secret, target, None).await?)?;
    let shutdown = stream.try_clone().map_err(|_| RelayError::Unreachable)?;
    Ok((
        lightning_net_tokio::setup_outbound(peers, target, stream),
        shutdown,
    ))
}

async fn dial_joined(
    relay: RelayEndpoint,
    secret: &SecretKey,
    target: PublicKey,
    probe: Option<&ProbeCertificate>,
) -> Result<TcpStream, RelayError> {
    let mut stream = connect(relay).await?;
    tokio::time::timeout(HANDSHAKE_TIMEOUT, async {
        hello(&mut stream, secret, ROLE_DIAL, Some(target), probe).await?;
        match status(&mut stream).await? {
            STATUS_PAIRED => Ok(()),
            STATUS_REFUSED => Err(RelayError::Refused),
            STATUS_UNAVAILABLE => Err(RelayError::Unavailable),
            _ => Err(RelayError::Protocol),
        }
    })
    .await
    .map_err(|_| RelayError::Unreachable)??;
    Ok(stream)
}

async fn listen_joined(
    relay: RelayEndpoint,
    secret: &SecretKey,
    probe: Option<&ProbeCertificate>,
) -> Result<(PublicKey, TcpStream), RelayError> {
    let mut stream = connect(relay).await?;
    tokio::time::timeout(HANDSHAKE_TIMEOUT, async {
        hello(&mut stream, secret, ROLE_LISTEN, None, probe).await?;
        match status(&mut stream).await? {
            STATUS_WAITING => Ok(()),
            STATUS_REFUSED => Err(RelayError::Refused),
            _ => Err(RelayError::Protocol),
        }
    })
    .await
    .map_err(|_| RelayError::Unreachable)??;
    if status(&mut stream).await? != STATUS_PAIRED {
        return Err(RelayError::Protocol);
    }
    let mut dialler = [0u8; 33];
    tokio::time::timeout(HANDSHAKE_TIMEOUT, stream.read_exact(&mut dialler))
        .await
        .map_err(|_| RelayError::Unreachable)?
        .map_err(|_| RelayError::Unreachable)?;
    let dialler = PublicKey::from_slice(&dialler).map_err(|_| RelayError::Protocol)?;
    Ok((dialler, stream))
}

pub async fn probe_dial(
    relay: impl Into<RelayEndpoint>,
    secret: &SecretKey,
    target: PublicKey,
    certificate: &ProbeCertificate,
) -> Result<TcpStream, RelayError> {
    dial_joined(relay.into(), secret, target, Some(certificate)).await
}

pub async fn probe_listen(
    relay: impl Into<RelayEndpoint>,
    secret: &SecretKey,
    certificate: &ProbeCertificate,
) -> Result<(PublicKey, TcpStream), RelayError> {
    listen_joined(relay.into(), secret, Some(certificate)).await
}

pub async fn listen_via_relay<B: RawTransactionSink + 'static>(
    peers: Arc<NodePeerManager<B>>,
    relay: impl Into<RelayEndpoint>,
    secret: SecretKey,
) -> Result<(PublicKey, impl std::future::Future<Output = ()>), RelayError> {
    let (dialler, stream) = listen_joined(relay.into(), &secret, None).await?;
    Ok((
        dialler,
        lightning_net_tokio::setup_inbound(peers, handed_over(stream)?),
    ))
}

#[cfg(any(test, feature = "relay-server"))]
pub mod server {
    use super::*;
    use bitcoin::secp256k1::ecdsa::Signature;
    use std::collections::HashMap;
    use tokio::net::TcpListener;
    use tokio::sync::{Mutex, OwnedSemaphorePermit, Semaphore};

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct Party {
        pub node: PublicKey,
        pub probe: bool,
    }

    pub trait RelayPolicy: Send + Sync {
        fn admits(&self, node: &PublicKey, probe: Option<&ProbeCertificate>) -> bool;
        fn may_pair(&self, dialler: &Party, listener: &Party) -> bool;
    }

    const WAITING_PER_NODE: usize = 4;

    #[derive(Default)]
    struct Waiting(Mutex<HashMap<PublicKey, Vec<(TcpStream, bool)>>>);

    struct Greeting {
        role: u8,
        node: PublicKey,
        target: Option<PublicKey>,
        probe: Option<ProbeCertificate>,
    }

    fn nonce() -> std::io::Result<[u8; 32]> {
        use std::io::Read;
        let mut nonce = [0u8; 32];
        std::fs::File::open("/dev/urandom")?.read_exact(&mut nonce)?;
        Ok(nonce)
    }

    async fn greet(stream: &mut TcpStream) -> Option<Greeting> {
        let nonce = nonce().ok()?;
        let mut opening = Vec::with_capacity(40);
        opening.extend_from_slice(RELAY_MAGIC);
        opening.extend_from_slice(&nonce);
        stream.write_all(&opening).await.ok()?;
        let mut hello = [0u8; HELLO_LEN];
        stream.read_exact(&mut hello).await.ok()?;
        let signed_role = hello[0];
        let own: [u8; 33] = hello[1..34].try_into().ok()?;
        let target: [u8; 33] = hello[34..67].try_into().ok()?;
        let signature = Signature::from_compact(&hello[67..]).ok()?;
        let mut probe = [0u8; PROBE_LEN];
        let probe = if signed_role & ROLE_PROBE != 0 {
            stream.read_exact(&mut probe).await.ok()?;
            &probe[..]
        } else {
            &[][..]
        };
        let node = PublicKey::from_slice(&own).ok()?;
        Secp256k1::verification_only()
            .verify_ecdsa(
                &challenge(&nonce, signed_role, &own, &target, probe),
                &signature,
                &node,
            )
            .ok()?;
        let role = signed_role & !ROLE_PROBE;
        let target = match role {
            ROLE_LISTEN if target == [0u8; 33] => None,
            ROLE_DIAL => Some(PublicKey::from_slice(&target).ok()?),
            _ => return None,
        };
        let probe = <&[u8; PROBE_LEN]>::try_from(probe)
            .ok()
            .map(ProbeCertificate::decode);
        Some(Greeting {
            role,
            node,
            target,
            probe,
        })
    }

    async fn serve_one(mut stream: TcpStream, policy: Arc<dyn RelayPolicy>, waiting: Arc<Waiting>) {
        let Ok(Some(Greeting {
            role,
            node,
            target,
            probe,
        })) = tokio::time::timeout(HANDSHAKE_TIMEOUT, greet(&mut stream)).await
        else {
            return;
        };
        if !policy.admits(&node, probe.as_ref()) {
            let _ = stream.write_all(&[STATUS_REFUSED]).await;
            return;
        }
        let party = Party {
            node,
            probe: probe.is_some(),
        };
        match (role, target) {
            (ROLE_LISTEN, None) => {
                if stream.write_all(&[STATUS_WAITING]).await.is_err() {
                    return;
                }
                let mut queue = waiting.0.lock().await;
                let slot = queue.entry(node).or_default();
                if slot.len() >= WAITING_PER_NODE {
                    slot.remove(0);
                }
                slot.push((stream, party.probe));
            }
            (ROLE_DIAL, Some(target)) => {
                let wanted = Party {
                    node: target,
                    probe: party.probe,
                };
                if target == node || !policy.may_pair(&party, &wanted) {
                    let _ = stream.write_all(&[STATUS_REFUSED]).await;
                    return;
                }
                let listener = waiting.0.lock().await.get_mut(&target).and_then(|slot| {
                    let newest = slot.iter().rposition(|(_, probe)| *probe == wanted.probe)?;
                    Some(slot.remove(newest).0)
                });
                let Some(mut listener) = listener else {
                    let _ = stream.write_all(&[STATUS_UNAVAILABLE]).await;
                    return;
                };
                let mut joined = vec![STATUS_PAIRED];
                joined.extend_from_slice(&node.serialize());
                if listener.write_all(&joined).await.is_err() {
                    let _ = stream.write_all(&[STATUS_UNAVAILABLE]).await;
                    return;
                }
                if stream.write_all(&[STATUS_PAIRED]).await.is_err() {
                    return;
                }
                let _ = tokio::io::copy_bidirectional(&mut stream, &mut listener).await;
            }
            _ => {}
        }
    }

    async fn accept(
        listener: &TcpListener,
        slots: &Arc<Semaphore>,
    ) -> (TcpStream, OwnedSemaphorePermit) {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                tokio::time::sleep(Duration::from_millis(100)).await;
                continue;
            };
            if let Ok(permit) = slots.clone().try_acquire_owned() {
                return (stream, permit);
            }
        }
    }

    async fn serve_tcp(
        listener: TcpListener,
        policy: Arc<dyn RelayPolicy>,
        waiting: Arc<Waiting>,
        slots: Arc<Semaphore>,
    ) {
        loop {
            let (stream, permit) = accept(&listener, &slots).await;
            let (policy, waiting) = (policy.clone(), waiting.clone());
            tokio::spawn(async move {
                serve_one(stream, policy, waiting).await;
                drop(permit);
            });
        }
    }

    async fn serve_websocket(
        listener: TcpListener,
        policy: Arc<dyn RelayPolicy>,
        waiting: Arc<Waiting>,
        slots: Arc<Semaphore>,
    ) {
        loop {
            let (stream, permit) = accept(&listener, &slots).await;
            let (policy, waiting) = (policy.clone(), waiting.clone());
            tokio::spawn(async move {
                let _permit = permit;
                let Ok(Ok(websocket)) = tokio::time::timeout(
                    CONNECT_TIMEOUT,
                    tokio_tungstenite::accept_async_with_config(stream, Some(websocket_config())),
                )
                .await
                else {
                    return;
                };
                let Ok(stream) = bridge_websocket(websocket).await else {
                    return;
                };
                serve_one(stream, policy, waiting).await;
            });
        }
    }

    pub async fn serve(listener: TcpListener, policy: Arc<dyn RelayPolicy>) {
        serve_at_most(Semaphore::MAX_PERMITS, listener, None, policy).await;
    }

    pub async fn serve_with_websocket(
        raw: TcpListener,
        websocket: TcpListener,
        policy: Arc<dyn RelayPolicy>,
    ) {
        serve_at_most(Semaphore::MAX_PERMITS, raw, Some(websocket), policy).await;
    }

    pub async fn serve_at_most(
        max_connections: usize,
        raw: TcpListener,
        websocket: Option<TcpListener>,
        policy: Arc<dyn RelayPolicy>,
    ) {
        let waiting = Arc::new(Waiting::default());
        let slots = Arc::new(Semaphore::new(max_connections));
        let raw = serve_tcp(raw, policy.clone(), waiting.clone(), slots.clone());
        match websocket {
            Some(websocket) => {
                tokio::join!(raw, serve_websocket(websocket, policy, waiting, slots));
            }
            None => raw.await,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::server::{Party, RelayPolicy, serve};
    use super::*;
    use crate::connection_layer;
    use crate::test_support::{NoNetwork, test_node};

    use lightning::util::config::UserConfig;
    use std::time::Instant;

    const NOW: u32 = 1_700_000_000;

    struct Pairs(Vec<(PublicKey, PublicKey)>);

    const PROBE_EPOCH: u64 = 7;

    fn certificate(epoch: u64) -> ProbeCertificate {
        ProbeCertificate {
            epoch,
            signature: [0xc5; 64],
        }
    }

    impl RelayPolicy for Pairs {
        fn admits(&self, _node: &PublicKey, probe: Option<&ProbeCertificate>) -> bool {
            probe.is_none_or(|probe| *probe == certificate(PROBE_EPOCH))
        }
        fn may_pair(&self, dialler: &Party, listener: &Party) -> bool {
            if dialler.probe && listener.probe {
                return true;
            }
            let (dialler, listener) = (&dialler.node, &listener.node);
            self.0
                .iter()
                .any(|(a, b)| (a == dialler && b == listener) || (a == listener && b == dialler))
        }
    }

    async fn relay(policy: Pairs) -> SocketAddr {
        let socket = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = socket.local_addr().unwrap();
        tokio::spawn(serve(socket, Arc::new(policy)));
        address
    }

    async fn first_peer(peers: &NodePeerManager<NoNetwork>) -> PublicKey {
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            if let Some(peer) = peers.list_peers().into_iter().next() {
                return peer.counterparty_node_id;
            }
            assert!(Instant::now() < deadline, "no handshake through the relay");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }

    async fn pair_nodes_over_relay(websocket: bool, legacy_listener: bool) {
        let dirs = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        let (alice, _, _) = test_node(dirs.0.path(), [0x31; 32], UserConfig::default());
        let (bob, _, _) = test_node(dirs.1.path(), [0x32; 32], UserConfig::default());
        let (alice_id, bob_id) = (
            alice.channel_manager.get_our_node_id(),
            bob.channel_manager.get_our_node_id(),
        );
        assert_eq!(
            PublicKey::from_secret_key(&Secp256k1::new(), &bob.keys.get_node_secret_key()),
            bob_id
        );
        let (raw_address, websocket_address) =
            relay_transports(Pairs(vec![(alice_id, bob_id)])).await;
        let address = if websocket {
            websocket_address
        } else {
            raw_address.into()
        };
        let alice_net = connection_layer(&alice, None, NOW, None);
        let bob_net = connection_layer(&bob, None, NOW, None);

        let bob_secret = bob.keys.get_node_secret_key();
        let bob_peers = bob_net.peers.clone();
        let bob_address = if legacy_listener {
            raw_address.into()
        } else {
            address.clone()
        };
        let waiting =
            tokio::spawn(async move { listen_via_relay(bob_peers, bob_address, bob_secret).await });
        let driving = loop {
            match dial_via_relay(
                alice_net.peers.clone(),
                address.clone(),
                alice.keys.get_node_secret_key(),
                bob_id,
            )
            .await
            {
                Ok(driving) => break driving,
                Err(RelayError::Unavailable) => tokio::time::sleep(Duration::from_millis(20)).await,
                Err(other) => panic!("dial failed: {other:?}"),
            }
        };
        let outbound = tokio::spawn(driving);
        let (dialler, inbound) = waiting.await.unwrap().expect("bob is joined");
        let inbound = tokio::spawn(inbound);

        assert_eq!(dialler, alice_id, "the relay names who dialled");
        assert_eq!(first_peer(&alice_net.peers).await, bob_id);
        assert_eq!(first_peer(&bob_net.peers).await, alice_id);
        alice_net.peers.disconnect_by_node_id(bob_id);
        tokio::time::timeout(Duration::from_secs(3), async {
            outbound.await.unwrap();
            inbound.await.unwrap();
        })
        .await
        .expect("closing a relay transport ends both LDK connections");
        assert!(bob_net.peers.list_peers().is_empty());
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_connection_beyond_the_limit_is_closed_unanswered() {
        let socket = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = socket.local_addr().unwrap();
        tokio::spawn(super::server::serve_at_most(
            1,
            socket,
            None,
            Arc::new(Pairs(Vec::new())),
        ));
        let mut first = TcpStream::connect(address).await.unwrap();
        let mut opening = [0u8; 40];
        first.read_exact(&mut opening).await.unwrap();
        assert_eq!(&opening[..8], RELAY_MAGIC);

        let mut second = TcpStream::connect(address).await.unwrap();
        let mut byte = [0u8; 1];
        let read = tokio::time::timeout(Duration::from_secs(5), second.read(&mut byte))
            .await
            .expect("the relay closes the extra connection at once");
        assert_eq!(read.unwrap_or(0), 0);

        drop(first);
        let mut third = tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                let mut stream = TcpStream::connect(address).await.unwrap();
                if stream.read_exact(&mut opening).await.is_ok() {
                    return stream;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("a freed slot serves the next connection");
        third.shutdown().await.unwrap();
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn two_nodes_complete_the_lightning_handshake_through_the_relay() {
        pair_nodes_over_relay(false, false).await;
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn two_phones_pair_over_websocket_and_disconnect_cleanly() {
        pair_nodes_over_relay(true, false).await;
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn websocket_phone_pairs_with_legacy_tcp_phone() {
        pair_nodes_over_relay(true, true).await;
    }

    async fn websocket_relay(policy: Pairs) -> RelayEndpoint {
        relay_transports(policy).await.1
    }

    async fn relay_transports(policy: Pairs) -> (SocketAddr, RelayEndpoint) {
        let raw = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let ws = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let raw_address = raw.local_addr().unwrap();
        let url = format!("ws://{}/relay", ws.local_addr().unwrap());
        tokio::spawn(server::serve_with_websocket(raw, ws, Arc::new(policy)));
        (raw_address, RelayEndpoint::WebSocket(url))
    }

    #[tokio::test]
    async fn dropped_websocket_is_eof_on_the_ldk_socket() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("ws://{}/relay", listener.local_addr().unwrap());
        let accepted = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let websocket = tokio_tungstenite::accept_async(stream).await.unwrap();
            bridge_websocket(websocket).await.unwrap()
        });
        let (websocket, _) = tokio_tungstenite::connect_async(url).await.unwrap();
        let mut ldk_socket = accepted.await.unwrap();
        drop(websocket);
        let mut byte = [0u8; 1];
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(2), ldk_socket.read(&mut byte))
                .await
                .unwrap()
                .unwrap(),
            0
        );
    }

    #[tokio::test]
    async fn oversized_websocket_message_is_disconnected() {
        let RelayEndpoint::WebSocket(url) = websocket_relay(Pairs(Vec::new())).await else {
            unreachable!()
        };
        let (mut websocket, _) = tokio_tungstenite::connect_async(url).await.unwrap();
        websocket
            .send(WsMessage::Binary(vec![0u8; WS_MAX_MESSAGE + 1].into()))
            .await
            .unwrap();
        tokio::time::timeout(Duration::from_secs(2), async {
            while let Some(Ok(message)) = websocket.next().await {
                if message.is_close() {
                    return;
                }
            }
        })
        .await
        .expect("oversize peer was not closed");
    }

    #[tokio::test]
    async fn slow_websocket_upgrade_is_disconnected() {
        let raw = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let ws = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = ws.local_addr().unwrap();
        tokio::spawn(server::serve_with_websocket(
            raw,
            ws,
            Arc::new(Pairs(Vec::new())),
        ));
        let mut peer = TcpStream::connect(address).await.unwrap();
        peer.write_all(b"GET /relay HTTP/1.1\r\n").await.unwrap();
        let mut byte = [0u8; 1];
        assert_eq!(
            tokio::time::timeout(
                CONNECT_TIMEOUT + Duration::from_secs(2),
                peer.read(&mut byte)
            )
            .await
            .expect("incomplete upgrade was not closed")
            .unwrap(),
            0
        );
    }

    #[tokio::test]
    async fn slow_signed_hello_is_disconnected() {
        let RelayEndpoint::WebSocket(url) = websocket_relay(Pairs(Vec::new())).await else {
            unreachable!()
        };
        let (mut websocket, _) = tokio_tungstenite::connect_async(url).await.unwrap();
        tokio::time::timeout(HANDSHAKE_TIMEOUT + Duration::from_secs(2), async {
            while let Some(Ok(message)) = websocket.next().await {
                if message.is_close() {
                    return;
                }
                websocket.flush().await.unwrap();
            }
        })
        .await
        .expect("slow hello peer was not closed");
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn the_relay_joins_only_the_parties_its_policy_names() {
        let dirs = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        let (alice, _, _) = test_node(dirs.0.path(), [0x41; 32], UserConfig::default());
        let (bob, _, _) = test_node(dirs.1.path(), [0x42; 32], UserConfig::default());
        let address = relay(Pairs(Vec::new())).await;
        let alice_net = connection_layer(&alice, None, NOW, None);
        let refused = dial_via_relay(
            alice_net.peers.clone(),
            address,
            alice.keys.get_node_secret_key(),
            bob.channel_manager.get_our_node_id(),
        )
        .await;
        assert!(matches!(refused, Err(RelayError::Refused)));
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn dialling_a_node_that_is_not_waiting_is_unavailable() {
        let dirs = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        let (alice, _, _) = test_node(dirs.0.path(), [0x51; 32], UserConfig::default());
        let (bob, _, _) = test_node(dirs.1.path(), [0x52; 32], UserConfig::default());
        let (alice_id, bob_id) = (
            alice.channel_manager.get_our_node_id(),
            bob.channel_manager.get_our_node_id(),
        );
        let address = relay(Pairs(vec![(alice_id, bob_id)])).await;
        let alice_net = connection_layer(&alice, None, NOW, None);
        let unavailable = dial_via_relay(
            alice_net.peers.clone(),
            address,
            alice.keys.get_node_secret_key(),
            bob_id,
        )
        .await;
        assert!(matches!(unavailable, Err(RelayError::Unavailable)));
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_claimed_id_without_its_key_is_turned_away() {
        let address = relay(Pairs(Vec::new())).await;
        let mut stream = TcpStream::connect(address).await.unwrap();
        let mut opening = [0u8; 40];
        stream.read_exact(&mut opening).await.unwrap();
        let secp = Secp256k1::new();
        let impostor = SecretKey::from_slice(&[0x61; 32]).unwrap();
        let victim =
            PublicKey::from_secret_key(&secp, &SecretKey::from_slice(&[0x62; 32]).unwrap())
                .serialize();
        let nonce: [u8; 32] = opening[8..].try_into().unwrap();
        let signature = secp.sign_ecdsa(
            &challenge(&nonce, ROLE_LISTEN, &victim, &[0u8; 33], &[]),
            &impostor,
        );
        let mut hello = vec![ROLE_LISTEN];
        hello.extend_from_slice(&victim);
        hello.extend_from_slice(&[0u8; 33]);
        hello.extend_from_slice(&signature.serialize_compact());
        stream.write_all(&hello).await.unwrap();
        let mut answer = [0u8; 1];
        assert!(
            stream.read_exact(&mut answer).await.is_err(),
            "the relay closes instead of answering"
        );
    }

    fn probe_key(byte: u8) -> (SecretKey, PublicKey) {
        let secret = SecretKey::from_slice(&[byte; 32]).unwrap();
        (
            secret,
            PublicKey::from_secret_key(&Secp256k1::new(), &secret),
        )
    }

    async fn dial_until_waiting(
        address: SocketAddr,
        secret: &SecretKey,
        target: PublicKey,
        probe: &ProbeCertificate,
    ) -> Result<TcpStream, RelayError> {
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            match probe_dial(address, secret, target, probe).await {
                Err(RelayError::Unavailable) if Instant::now() < deadline => {
                    tokio::time::sleep(Duration::from_millis(20)).await
                }
                other => return other,
            }
        }
    }

    #[tokio::test]
    async fn certified_probes_are_joined_and_echo_bytes() {
        let address = relay(Pairs(Vec::new())).await;
        let (a_secret, a_id) = probe_key(0x71);
        let (b_secret, b_id) = probe_key(0x72);
        let listening = tokio::spawn(async move {
            let (dialler, mut stream) = probe_listen(address, &a_secret, &certificate(PROBE_EPOCH))
                .await
                .unwrap();
            let mut nonce = [0u8; 32];
            stream.read_exact(&mut nonce).await.unwrap();
            stream.write_all(&nonce).await.unwrap();
            dialler
        });
        let mut stream = dial_until_waiting(address, &b_secret, a_id, &certificate(PROBE_EPOCH))
            .await
            .unwrap();
        stream.write_all(&[0x5a; 32]).await.unwrap();
        let mut echo = [0u8; 32];
        stream.read_exact(&mut echo).await.unwrap();
        assert_eq!(echo, [0x5a; 32]);
        assert_eq!(listening.await.unwrap(), b_id);
    }

    #[tokio::test]
    async fn a_certificate_the_policy_rejects_is_refused() {
        let address = relay(Pairs(Vec::new())).await;
        let (secret, _) = probe_key(0x73);
        let refused = probe_listen(address, &secret, &certificate(PROBE_EPOCH + 1)).await;
        assert!(matches!(refused, Err(RelayError::Refused)));
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_probe_is_never_joined_to_a_waiting_node() {
        let dir = tempfile::tempdir().unwrap();
        let (bob, _, _) = test_node(dir.path(), [0x74; 32], UserConfig::default());
        let bob_id = bob.channel_manager.get_our_node_id();
        let address = relay(Pairs(Vec::new())).await;
        let bob_net = connection_layer(&bob, None, NOW, None);
        let bob_secret = bob.keys.get_node_secret_key();
        let _waiting = tokio::spawn(listen_via_relay(bob_net.peers.clone(), address, bob_secret));
        let (secret, _) = probe_key(0x75);
        tokio::time::sleep(Duration::from_millis(200)).await;
        let dialled = probe_dial(address, &secret, bob_id, &certificate(PROBE_EPOCH)).await;
        assert!(matches!(dialled, Err(RelayError::Unavailable)));
    }

    #[tokio::test]
    async fn a_tampered_certificate_breaks_the_node_signature() {
        let address = relay(Pairs(Vec::new())).await;
        let mut stream = TcpStream::connect(address).await.unwrap();
        let mut opening = [0u8; 40];
        stream.read_exact(&mut opening).await.unwrap();
        let nonce: [u8; 32] = opening[8..].try_into().unwrap();
        let (secret, id) = probe_key(0x76);
        let role = ROLE_LISTEN | ROLE_PROBE;
        let signed = certificate(PROBE_EPOCH + 1).encode();
        let signature = Secp256k1::new().sign_ecdsa(
            &challenge(&nonce, role, &id.serialize(), &[0u8; 33], &signed),
            &secret,
        );
        let mut hello = vec![role];
        hello.extend_from_slice(&id.serialize());
        hello.extend_from_slice(&[0u8; 33]);
        hello.extend_from_slice(&signature.serialize_compact());
        hello.extend_from_slice(&certificate(PROBE_EPOCH).encode());
        stream.write_all(&hello).await.unwrap();
        let mut answer = [0u8; 1];
        assert!(
            stream.read_exact(&mut answer).await.is_err(),
            "the relay closes instead of answering"
        );
    }
}
