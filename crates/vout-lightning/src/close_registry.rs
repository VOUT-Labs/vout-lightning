
use lightning::ln::types::ChannelId;
use lightning::util::persist::KVStoreSync;
use lightning_persister::fs_store::FilesystemStore;

use bitcoin::Txid;
use bitcoin::hashes::Hash;
use bitcoin::secp256k1::PublicKey;

use std::collections::HashMap;
use std::sync::{Arc, RwLock};

const PRIMARY_NAMESPACE: &str = "vout_rgb_closes";
const SECONDARY_NAMESPACE: &str = "";

const FORMAT_VERSION: u8 = 2;

const MAX_URL_BYTES: usize = crate::RGBR_MAX_TEXT_BYTES;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CloseRecord {
    pub counterparty: PublicKey,
    pub funding_txid: Txid,
    pub close_txid: Txid,
    pub consignment_token: String,
    pub rgb_amount: u64,
}

#[derive(Debug)]
pub enum CloseRegistryError {
    Store(lightning::io::Error),
    Corrupt(String),
    Invalid(&'static str),
}

impl std::fmt::Display for CloseRegistryError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Store(error) => write!(f, "the close registry could not be read: {error}"),
            Self::Corrupt(key) => write!(f, "the close record at {key} is unreadable"),
            Self::Invalid(why) => write!(f, "the close record is unusable: {why}"),
        }
    }
}

impl std::error::Error for CloseRegistryError {}

fn key_for(channel_id: &ChannelId) -> String {
    channel_id.0.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn encode(channel_id: &ChannelId, record: &CloseRecord) -> Vec<u8> {
    let token = record.consignment_token.as_bytes();
    let mut bytes = Vec::with_capacity(1 + 32 + 33 + 32 + 32 + 8 + 2 + token.len());
    bytes.push(FORMAT_VERSION);
    bytes.extend_from_slice(&channel_id.0);
    bytes.extend_from_slice(&record.counterparty.serialize());
    bytes.extend_from_slice(record.funding_txid.as_raw_hash().as_byte_array());
    bytes.extend_from_slice(record.close_txid.as_raw_hash().as_byte_array());
    bytes.extend_from_slice(&record.rgb_amount.to_be_bytes());
    bytes.extend_from_slice(&(token.len() as u16).to_be_bytes());
    bytes.extend_from_slice(token);
    bytes
}

fn decode(bytes: &[u8]) -> Option<(ChannelId, CloseRecord)> {
    let mut rest = bytes;
    let mut take = |n: usize| -> Option<&[u8]> {
        if rest.len() < n {
            return None;
        }
        let (head, tail) = rest.split_at(n);
        rest = tail;
        Some(head)
    };
    if take(1)? != [FORMAT_VERSION] {
        return None;
    }
    let channel_id = ChannelId(take(32)?.try_into().ok()?);
    let counterparty = PublicKey::from_slice(take(33)?).ok()?;
    let funding_txid = Txid::from_byte_array(take(32)?.try_into().ok()?);
    let close_txid = Txid::from_byte_array(take(32)?.try_into().ok()?);
    let rgb_amount = u64::from_be_bytes(take(8)?.try_into().ok()?);
    let token_len = u16::from_be_bytes(take(2)?.try_into().ok()?) as usize;
    let token = take(token_len)?;
    if !rest.is_empty() {
        return None;
    }
    let consignment_token = String::from_utf8(token.to_vec()).ok()?;
    Some((
        channel_id,
        CloseRecord { counterparty, funding_txid, close_txid, consignment_token, rgb_amount },
    ))
}

pub struct RgbCloseRegistry {
    store: Arc<FilesystemStore>,
    known: RwLock<HashMap<ChannelId, CloseRecord>>,
}

impl RgbCloseRegistry {
    pub fn at(data_dir: impl Into<std::path::PathBuf>) -> Result<Self, CloseRegistryError> {
        Self::load(Arc::new(FilesystemStore::new(data_dir.into())))
    }

    pub fn load(store: Arc<FilesystemStore>) -> Result<Self, CloseRegistryError> {
        let keys = store
            .list(PRIMARY_NAMESPACE, SECONDARY_NAMESPACE)
            .map_err(CloseRegistryError::Store)?;
        let mut known = HashMap::new();
        for key in keys {
            let bytes = store
                .read(PRIMARY_NAMESPACE, SECONDARY_NAMESPACE, &key)
                .map_err(CloseRegistryError::Store)?;
            let (channel_id, record) =
                decode(&bytes).ok_or_else(|| CloseRegistryError::Corrupt(key.clone()))?;
            known.insert(channel_id, record);
        }
        Ok(Self { store, known: RwLock::new(known) })
    }

    pub fn record(
        &self, channel_id: ChannelId, record: CloseRecord,
    ) -> Result<(), CloseRegistryError> {
        if record.consignment_token.is_empty()
            || record.consignment_token.len() > MAX_URL_BYTES
        {
            return Err(CloseRegistryError::Invalid(
                "the consignment token is empty or longer than bLIP-0072 allows",
            ));
        }
        {
            let known = self.known.read().map_err(|_| {
                CloseRegistryError::Invalid("the close registry lock is poisoned")
            })?;
            if let Some(existing) = known.get(&channel_id) {
                return if *existing == record {
                    Ok(())
                } else {
                    Err(CloseRegistryError::Invalid(
                        "this channel already has a different close record",
                    ))
                };
            }
        }
        self.store
            .write(
                PRIMARY_NAMESPACE,
                SECONDARY_NAMESPACE,
                &key_for(&channel_id),
                encode(&channel_id, &record),
            )
            .map_err(CloseRegistryError::Store)?;
        self.known
            .write()
            .map(|mut known| known.insert(channel_id, record))
            .ok();
        Ok(())
    }

    pub fn get(&self, channel_id: &ChannelId) -> Option<CloseRecord> {
        self.known.read().ok()?.get(channel_id).cloned()
    }

    pub fn len(&self) -> usize {
        self.known.read().map(|known| known.len()).unwrap_or(0)
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

pub struct RecordedCloses {
    registry: Arc<RgbCloseRegistry>,
    base_url: String,
    still_open: Box<dyn Fn(ChannelId, PublicKey) -> bool + Send + Sync>,
    health: Box<dyn Fn() -> crate::PeerHealth + Send + Sync>,
}

impl RecordedCloses {
    pub fn new(
        registry: Arc<RgbCloseRegistry>,
        base_url: impl Into<String>,
        still_open: impl Fn(ChannelId, PublicKey) -> bool + Send + Sync + 'static,
    ) -> Self {
        Self {
            registry,
            base_url: base_url.into().trim_end_matches('/').to_owned(),
            still_open: Box::new(still_open),
            health: Box::new(|| crate::PeerHealth::Healthy),
        }
    }

    fn url_for(&self, token: &str) -> Option<String> {
        let url = format!("{}/{token}", self.base_url);
        (url.len() <= MAX_URL_BYTES).then_some(url)
    }

    pub fn reporting_health(
        mut self, health: impl Fn() -> crate::PeerHealth + Send + Sync + 'static,
    ) -> Self {
        self.health = Box::new(health);
        self
    }
}

impl crate::RgbRecoveryResponder for RecordedCloses {
    fn channel_close(
        &self, peer: PublicKey, channel_id: ChannelId, funding_txid: Txid,
    ) -> Result<crate::ChannelCloseAnswer, crate::RecoveryErrorCode> {
        if let Some(record) = self.registry.get(&channel_id) {
            if record.counterparty != peer || record.funding_txid != funding_txid {
                return Err(crate::RecoveryErrorCode::UnknownChannel);
            }
            let Some(url) = self.url_for(&record.consignment_token) else {
                return Err(crate::RecoveryErrorCode::ConsignmentUnavailable);
            };
            return Ok(crate::ChannelCloseAnswer {
                status: crate::CloseStatus::Closed,
                close_txid: Some(record.close_txid),
                consignment_url: Some(url),
                rgb_amount: Some(record.rgb_amount),
            });
        }
        if (self.still_open)(channel_id, peer) {
            return Ok(crate::ChannelCloseAnswer {
                status: crate::CloseStatus::Open,
                close_txid: None,
                consignment_url: None,
                rgb_amount: None,
            });
        }
        Err(crate::RecoveryErrorCode::UnknownChannel)
    }

    fn peer_health(&self) -> crate::PeerHealth {
        (self.health)()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{ChannelCloseAnswer, CloseStatus, PeerHealth, RecoveryErrorCode, RgbRecoveryResponder};
    use bitcoin::secp256k1::{Secp256k1, SecretKey};

    fn peer(byte: u8) -> PublicKey {
        PublicKey::from_secret_key(&Secp256k1::new(), &SecretKey::from_slice(&[byte; 32]).unwrap())
    }

    fn record(byte: u8) -> CloseRecord {
        CloseRecord {
            counterparty: peer(1),
            funding_txid: Txid::from_byte_array([byte; 32]),
            close_txid: Txid::from_byte_array([byte.wrapping_add(1); 32]),
            consignment_token: "d0b4e2f1a9c8".to_owned(),
            rgb_amount: 5_000,
        }
    }

    #[test]
    fn a_record_survives_a_restart_byte_for_byte() {
        let dir = tempfile::tempdir().unwrap();
        let channel = ChannelId([7; 32]);
        {
            let registry = RgbCloseRegistry::at(dir.path()).unwrap();
            assert!(registry.is_empty());
            registry.record(channel, record(3)).unwrap();
        }
        let reopened = RgbCloseRegistry::at(dir.path()).unwrap();
        assert_eq!(reopened.len(), 1);
        assert_eq!(reopened.get(&channel), Some(record(3)));
    }

    #[test]
    fn a_channel_closes_once_and_its_record_is_not_redirected() {
        let dir = tempfile::tempdir().unwrap();
        let registry = RgbCloseRegistry::at(dir.path()).unwrap();
        let channel = ChannelId([7; 32]);
        registry.record(channel, record(3)).unwrap();
        registry.record(channel, record(3)).unwrap();
        let mut redirected = record(3);
        redirected.consignment_token = "0000deadbeef".to_owned();
        assert!(registry.record(channel, redirected).is_err());
        assert_eq!(registry.get(&channel), Some(record(3)));
    }

    #[test]
    fn a_token_that_could_never_be_sent_is_refused_when_it_is_recorded() {
        let dir = tempfile::tempdir().unwrap();
        let registry = RgbCloseRegistry::at(dir.path()).unwrap();
        let mut empty = record(3);
        empty.consignment_token = String::new();
        assert!(registry.record(ChannelId([1; 32]), empty).is_err());
        let mut oversized = record(3);
        oversized.consignment_token = "u".repeat(MAX_URL_BYTES + 1);
        assert!(registry.record(ChannelId([2; 32]), oversized).is_err());
        assert!(registry.is_empty());
    }

    #[test]
    fn a_truncated_or_padded_record_is_corrupt_rather_than_read_as_something_else() {
        let channel = ChannelId([7; 32]);
        let bytes = encode(&channel, &record(3));
        assert_eq!(decode(&bytes), Some((channel, record(3))));
        assert_eq!(decode(&bytes[..bytes.len() - 1]), None);
        let mut padded = bytes.clone();
        padded.push(0);
        assert_eq!(decode(&padded), None);
        let mut wrong_version = bytes;
        wrong_version[0] = 1;
        assert_eq!(decode(&wrong_version), None);
    }

    #[test]
    fn only_the_counterparty_of_that_exact_channel_is_answered() {
        let dir = tempfile::tempdir().unwrap();
        let registry = Arc::new(RgbCloseRegistry::at(dir.path()).unwrap());
        let channel = ChannelId([7; 32]);
        registry.record(channel, record(3)).unwrap();
        let responder =
            RecordedCloses::new(registry, "https://ln.example.invalid/c/", |_, _| false);

        let funding = record(3).funding_txid;
        assert_eq!(
            responder.channel_close(peer(1), channel, funding),
            Ok(ChannelCloseAnswer {
                status: CloseStatus::Closed,
                close_txid: Some(record(3).close_txid),
                consignment_url: Some("https://ln.example.invalid/c/d0b4e2f1a9c8".to_owned()),
                rgb_amount: Some(5_000),
            })
        );
        assert_eq!(
            responder.channel_close(peer(2), channel, funding),
            Err(RecoveryErrorCode::UnknownChannel)
        );
        assert_eq!(
            responder.channel_close(peer(1), channel, Txid::from_byte_array([0xee; 32])),
            Err(RecoveryErrorCode::UnknownChannel)
        );
    }

    #[test]
    fn an_open_channel_is_reported_open_and_an_unheard_of_one_is_an_error() {
        let dir = tempfile::tempdir().unwrap();
        let registry = Arc::new(RgbCloseRegistry::at(dir.path()).unwrap());
        let open = ChannelId([8; 32]);
        let responder = RecordedCloses::new(registry, "https://ln.example.invalid", move |channel, node| {
            channel == open && node == peer(1)
        });
        assert_eq!(
            responder.channel_close(peer(1), open, Txid::from_byte_array([1; 32])),
            Ok(ChannelCloseAnswer {
                status: CloseStatus::Open,
                close_txid: None,
                consignment_url: None,
                rgb_amount: None,
            })
        );
        assert_eq!(
            responder.channel_close(peer(2), open, Txid::from_byte_array([1; 32])),
            Err(RecoveryErrorCode::UnknownChannel)
        );
        assert_eq!(
            responder.channel_close(peer(1), ChannelId([9; 32]), Txid::from_byte_array([1; 32])),
            Err(RecoveryErrorCode::UnknownChannel)
        );
    }

    #[test]
    fn a_node_rebuilding_its_own_state_says_so() {
        let dir = tempfile::tempdir().unwrap();
        let registry = Arc::new(RgbCloseRegistry::at(dir.path()).unwrap());
        let responder = RecordedCloses::new(registry, "https://ln.example.invalid", |_, _| false)
            .reporting_health(|| PeerHealth::Recovering);
        assert_eq!(responder.peer_health(), PeerHealth::Recovering);
    }

    #[test]
    fn a_base_url_too_long_to_send_is_an_unavailable_consignment_not_an_unknown_channel() {
        let dir = tempfile::tempdir().unwrap();
        let registry = Arc::new(RgbCloseRegistry::at(dir.path()).unwrap());
        let channel = ChannelId([7; 32]);
        registry.record(channel, record(3)).unwrap();
        let base = format!("https://{}.invalid", "n".repeat(MAX_URL_BYTES));
        let responder = RecordedCloses::new(registry, base, |_, _| false);
        assert_eq!(
            responder.channel_close(peer(1), channel, record(3).funding_txid),
            Err(RecoveryErrorCode::ConsignmentUnavailable)
        );
    }
}
