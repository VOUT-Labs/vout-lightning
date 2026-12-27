use crate::recovery_protocol::{RgbRecoveryHandler, RgbRecoveryMessage, read_message};

use bitcoin::secp256k1::PublicKey;
use lightning::io;
use lightning::ln::msgs::{DecodeError, Init, LightningError};
use lightning::ln::peer_handler::CustomMessageHandler;
use lightning::ln::wire::{CustomMessageReader, Type};
use lightning::types::features::{InitFeatures, NodeFeatures};
use lightning::util::ser::{LengthLimitedRead, Writeable, Writer};

use std::sync::Arc;

pub trait PeerExtension: Send + Sync {
    fn handles(&self, message_type: u16) -> bool;
    fn receive(&self, peer: PublicKey, message_type: u16, payload: Vec<u8>);
    fn take_outbound(&self) -> Vec<(PublicKey, ExtensionMessage)>;
    fn peer_connected(&self, _peer: PublicKey) {}
    fn peer_disconnected(&self, _peer: PublicKey) {}
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExtensionMessage {
    pub message_type: u16,
    pub payload: Vec<u8>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum NodeCustomMessage {
    Recovery(RgbRecoveryMessage),
    Extension(ExtensionMessage),
}

impl Type for NodeCustomMessage {
    fn type_id(&self) -> u16 {
        match self {
            Self::Recovery(message) => message.type_id(),
            Self::Extension(message) => message.message_type,
        }
    }
}

impl Writeable for NodeCustomMessage {
    fn write<W: Writer>(&self, writer: &mut W) -> Result<(), io::Error> {
        match self {
            Self::Recovery(message) => message.write(writer),
            Self::Extension(message) => writer.write_all(&message.payload),
        }
    }
}

pub struct NodeCustomMessages {
    recovery: Arc<RgbRecoveryHandler>,
    extension: Option<Arc<dyn PeerExtension>>,
}

impl NodeCustomMessages {
    pub fn new(
        recovery: Arc<RgbRecoveryHandler>,
        extension: Option<Arc<dyn PeerExtension>>,
    ) -> Self {
        Self {
            recovery,
            extension,
        }
    }

    fn extension_for(&self, message_type: u16) -> Option<&Arc<dyn PeerExtension>> {
        self.extension
            .as_ref()
            .filter(|extension| extension.handles(message_type))
    }
}

impl CustomMessageReader for NodeCustomMessages {
    type CustomMessage = NodeCustomMessage;

    fn read<R: LengthLimitedRead>(
        &self,
        message_type: u16,
        buffer: &mut R,
    ) -> Result<Option<NodeCustomMessage>, DecodeError> {
        if let Some(recovery) = read_message(message_type, buffer)? {
            return Ok(Some(NodeCustomMessage::Recovery(recovery)));
        }
        if self.extension_for(message_type).is_none() {
            return Ok(None);
        }
        let mut payload = vec![0; buffer.remaining_bytes() as usize];
        buffer.read_exact(&mut payload)?;
        Ok(Some(NodeCustomMessage::Extension(ExtensionMessage {
            message_type,
            payload,
        })))
    }
}

impl CustomMessageHandler for NodeCustomMessages {
    fn handle_custom_message(
        &self,
        message: NodeCustomMessage,
        sender: PublicKey,
    ) -> Result<(), LightningError> {
        match message {
            NodeCustomMessage::Recovery(message) => {
                self.recovery.handle_custom_message(message, sender)
            }
            NodeCustomMessage::Extension(message) => {
                if let Some(extension) = self.extension_for(message.message_type) {
                    extension.receive(sender, message.message_type, message.payload);
                }
                Ok(())
            }
        }
    }

    fn get_and_clear_pending_msg(&self) -> Vec<(PublicKey, NodeCustomMessage)> {
        let recovery = self.recovery.get_and_clear_pending_msg().into_iter();
        let mut outbound: Vec<_> = recovery
            .map(|(peer, message)| (peer, NodeCustomMessage::Recovery(message)))
            .collect();
        if let Some(extension) = &self.extension {
            outbound.extend(
                extension
                    .take_outbound()
                    .into_iter()
                    .filter(|(_, message)| extension.handles(message.message_type))
                    .map(|(peer, message)| (peer, NodeCustomMessage::Extension(message))),
            );
        }
        outbound
    }

    fn peer_disconnected(&self, peer: PublicKey) {
        self.recovery.peer_disconnected(peer);
        if let Some(extension) = &self.extension {
            extension.peer_disconnected(peer);
        }
    }

    fn peer_connected(&self, peer: PublicKey, init: &Init, inbound: bool) -> Result<(), ()> {
        self.recovery.peer_connected(peer, init, inbound)?;
        if let Some(extension) = &self.extension {
            extension.peer_connected(peer);
        }
        Ok(())
    }

    fn provided_node_features(&self) -> NodeFeatures {
        self.recovery.provided_node_features()
    }

    fn provided_init_features(&self, peer: PublicKey) -> InitFeatures {
        self.recovery.provided_init_features(peer)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::recovery_protocol::RGBR_QUERY_CHANNEL_CLOSE;

    use bitcoin::hashes::Hash;
    use bitcoin::secp256k1::{Secp256k1, SecretKey};
    use std::sync::Mutex;

    const RECEIPT_TYPE: u16 = 61_001;

    #[derive(Default)]
    struct Echo {
        received: Mutex<Vec<(PublicKey, u16, Vec<u8>)>>,
        outbound: Mutex<Vec<(PublicKey, ExtensionMessage)>>,
        disconnected: Mutex<Vec<PublicKey>>,
    }

    impl PeerExtension for Echo {
        fn handles(&self, message_type: u16) -> bool {
            message_type == RECEIPT_TYPE
        }
        fn receive(&self, peer: PublicKey, message_type: u16, payload: Vec<u8>) {
            self.received
                .lock()
                .unwrap()
                .push((peer, message_type, payload));
        }
        fn take_outbound(&self) -> Vec<(PublicKey, ExtensionMessage)> {
            std::mem::take(&mut *self.outbound.lock().unwrap())
        }
        fn peer_disconnected(&self, peer: PublicKey) {
            self.disconnected.lock().unwrap().push(peer);
        }
    }

    fn peer(byte: u8) -> PublicKey {
        PublicKey::from_secret_key(
            &Secp256k1::new(),
            &SecretKey::from_slice(&[byte; 32]).unwrap(),
        )
    }

    fn messages(extension: &Arc<Echo>) -> NodeCustomMessages {
        let recovery = Arc::new(RgbRecoveryHandler::asking_only(1));
        NodeCustomMessages::new(recovery, Some(extension.clone() as Arc<dyn PeerExtension>))
    }

    fn read(
        messages: &NodeCustomMessages,
        message_type: u16,
        bytes: &[u8],
    ) -> Option<NodeCustomMessage> {
        let mut reader = bytes;
        messages.read(message_type, &mut reader).unwrap()
    }

    #[test]
    fn custom_messages_route_an_extension_type_to_the_extension() {
        let extension = Arc::new(Echo::default());
        let messages = messages(&extension);
        let message = read(&messages, RECEIPT_TYPE, b"receipt").unwrap();
        assert_eq!(message.type_id(), RECEIPT_TYPE);
        assert_eq!(message.encode(), b"receipt");

        messages.handle_custom_message(message, peer(1)).unwrap();
        assert_eq!(
            *extension.received.lock().unwrap(),
            vec![(peer(1), RECEIPT_TYPE, b"receipt".to_vec())]
        );
    }

    #[test]
    fn custom_messages_ignore_types_nobody_handles() {
        let extension = Arc::new(Echo::default());
        assert!(read(&messages(&extension), RECEIPT_TYPE + 2, b"x").is_none());

        let without = NodeCustomMessages::new(Arc::new(RgbRecoveryHandler::asking_only(1)), None);
        assert!(read(&without, RECEIPT_TYPE, b"x").is_none());
    }

    #[test]
    fn custom_messages_keep_recovery_queries_with_recovery() {
        let extension = Arc::new(Echo::default());
        let messages = messages(&extension);
        let query_id = messages.recovery.ask(
            peer(2),
            lightning::ln::types::ChannelId([7; 32]),
            bitcoin::Txid::from_byte_array([8; 32]),
        );
        let outbound = messages.get_and_clear_pending_msg();
        assert_eq!(outbound.len(), 1);
        let (to, query) = &outbound[0];
        assert_eq!(*to, peer(2));
        assert_eq!(query.type_id(), RGBR_QUERY_CHANNEL_CLOSE);

        let decoded = read(&messages, RGBR_QUERY_CHANNEL_CLOSE, &query.encode()).unwrap();
        assert!(matches!(decoded, NodeCustomMessage::Recovery(ref q) if q.query_id() == query_id));
        assert!(extension.received.lock().unwrap().is_empty());
    }

    #[test]
    fn custom_messages_send_extension_outbound_and_report_disconnects() {
        let extension = Arc::new(Echo::default());
        let messages = messages(&extension);
        let sent = ExtensionMessage {
            message_type: RECEIPT_TYPE,
            payload: vec![1, 2, 3],
        };
        let stray = ExtensionMessage {
            message_type: RECEIPT_TYPE + 2,
            payload: vec![9],
        };
        extension
            .outbound
            .lock()
            .unwrap()
            .extend([(peer(3), sent.clone()), (peer(3), stray)]);

        let outbound = messages.get_and_clear_pending_msg();
        assert_eq!(
            outbound,
            vec![(peer(3), NodeCustomMessage::Extension(sent))]
        );

        messages.peer_disconnected(peer(3));
        assert_eq!(*extension.disconnected.lock().unwrap(), vec![peer(3)]);
    }
}
