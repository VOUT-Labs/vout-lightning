
use crate::SnapshotFeeEstimator;

use lightning::chain::chaininterface::{ConfirmationTarget, FeeEstimator};
use lightning::chain::channelmonitor::{ChannelMonitor, ChannelMonitorUpdate};
use lightning::chain::chainmonitor::Persist;
use lightning::chain::ChannelMonitorUpdateStatus;
use lightning::ln::chan_utils::{CommitmentTransaction, shared_anchor_script_pubkey};
use lightning::sign::ecdsa::EcdsaChannelSigner;
use lightning::util::persist::{KVStoreSync, MonitorName};
use lightning::util::ser::{Readable, Writeable};
use lightning_persister::fs_store::FilesystemStore;

use bitcoin::hashes::{Hash, sha256};
use bitcoin::{ScriptBuf, Transaction, Txid, consensus};
use chacha20poly1305::aead::{Aead, KeyInit};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};

use std::sync::{Arc, Mutex};

const NAMESPACE: &str = "tower";
const PENDING: &str = "pending";
const PENDING_ASSET: &str = "pending_asset";
const ASSET_CLAIMS_MAGIC: &[u8; 8] = b"VOUTasc1";
const OUTBOX: &str = "outbox";
const JUSTICE_FEERATE_FLOOR_PER_KW: u32 = 2_500;

pub fn tower_hint(revoked: &Txid) -> [u8; 16] {
    let bytes = revoked.to_byte_array();
    let mut hint = [0; 16];
    hint.copy_from_slice(&bytes[..16]);
    hint
}

fn tower_key(revoked: &Txid) -> Key {
    let mut engine = sha256::Hash::engine();
    bitcoin::hashes::HashEngine::input(&mut engine, b"VOUT tower v1");
    bitcoin::hashes::HashEngine::input(&mut engine, &revoked.to_byte_array());
    Key::from(sha256::Hash::from_engine(engine).to_byte_array())
}

pub fn seal_justice(revoked: &Txid, justice: &Transaction) -> Vec<u8> {
    ChaCha20Poly1305::new(&tower_key(revoked))
        .encrypt(&Nonce::default(), consensus::serialize(justice).as_slice())
        .expect("ChaCha20-Poly1305 encryption cannot fail for in-memory data")
}

pub fn open_justice(revoked: &Txid, sealed: &[u8]) -> Option<Transaction> {
    let plain = ChaCha20Poly1305::new(&tower_key(revoked)).decrypt(&Nonce::default(), sealed).ok()?;
    let justice: Transaction = consensus::deserialize(&plain).ok()?;
    justice.input.iter().any(|input| input.previous_output.txid == *revoked).then_some(justice)
}

pub fn seal_asset_claims(revoked: &Txid, claims: &[Transaction]) -> Vec<u8> {
    let mut plain = ASSET_CLAIMS_MAGIC.to_vec();
    for claim in claims {
        let tx = consensus::serialize(claim);
        plain.extend_from_slice(&(tx.len() as u32).to_be_bytes());
        plain.extend_from_slice(&tx);
    }
    ChaCha20Poly1305::new(&tower_key(revoked))
        .encrypt(&Nonce::default(), plain.as_slice())
        .expect("ChaCha20-Poly1305 encryption cannot fail for in-memory data")
}

pub fn open_asset_claims(revoked: &Txid, sealed: &[u8]) -> Option<Vec<Transaction>> {
    let plain = ChaCha20Poly1305::new(&tower_key(revoked)).decrypt(&Nonce::default(), sealed).ok()?;
    let mut rest = plain.strip_prefix(ASSET_CLAIMS_MAGIC.as_slice())?;
    let mut claims = Vec::new();
    while !rest.is_empty() {
        let len = u32::from_be_bytes(rest.get(..4)?.try_into().ok()?) as usize;
        let claim: Transaction = consensus::deserialize(rest.get(4..4 + len)?).ok()?;
        rest = &rest[4 + len..];
        claims.push(claim);
    }
    let shaped = |claim: &Transaction| {
        claim.version == bitcoin::transaction::Version::non_standard(3)
            && claim.input.len() == 1
            && claim.output.len() == 2
            && claim.output[1].value == bitcoin::Amount::ZERO
            && claim.output[1].script_pubkey == shared_anchor_script_pubkey()
    };
    let answers = |claims: &[Transaction]| claims.iter().any(|claim| claim.input[0].previous_output.txid == *revoked);
    (claims.iter().all(shaped) && answers(&claims)).then_some(claims)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum OpenedCopy {
    Justice(Transaction),
    AssetClaims(Vec<Transaction>),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Breach {
    pub revoked: Txid,
    pub hint: [u8; 16],
    pub copy: OpenedCopy,
}

pub fn breaches_in_block<E>(
    txids: &[Txid],
    held: impl FnOnce(&[[u8; 16]]) -> Result<Vec<([u8; 16], Vec<u8>)>, E>,
) -> Result<Vec<Breach>, E> {
    let by_hint: std::collections::BTreeMap<[u8; 16], Txid> = txids.iter().map(|txid| (tower_hint(txid), *txid)).collect();
    let hints: Vec<[u8; 16]> = by_hint.keys().copied().collect();
    if hints.is_empty() {
        return Ok(Vec::new());
    }
    Ok(held(&hints)?
        .into_iter()
        .filter_map(|(hint, sealed)| {
            let revoked = *by_hint.get(&hint)?;
            let copy = open_justice(&revoked, &sealed)
                .map(OpenedCopy::Justice)
                .or_else(|| open_asset_claims(&revoked, &sealed).map(OpenedCopy::AssetClaims))?;
            Some(Breach { revoked, hint, copy })
        })
        .collect())
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SealedJustice {
    pub hint: [u8; 16],
    pub sealed: Vec<u8>,
    pub key: String,
}

struct Unsigned {
    justice: Transaction,
    value: u64,
    commitment_number: u64,
}

fn encode(entries: &[Unsigned]) -> Vec<u8> {
    let mut out = Vec::new();
    for entry in entries {
        let tx = consensus::serialize(&entry.justice);
        out.extend_from_slice(&entry.commitment_number.to_be_bytes());
        out.extend_from_slice(&entry.value.to_be_bytes());
        out.extend_from_slice(&(tx.len() as u32).to_be_bytes());
        out.extend_from_slice(&tx);
    }
    out
}

fn decode(mut bytes: &[u8]) -> Option<Vec<Unsigned>> {
    let mut entries = Vec::new();
    let take = |len: usize, bytes: &mut &[u8]| -> Option<Vec<u8>> {
        let (head, rest) = (bytes.get(..len)?.to_vec(), bytes.get(len..)?);
        *bytes = rest;
        Some(head)
    };
    while !bytes.is_empty() {
        let commitment_number = u64::from_be_bytes(take(8, &mut bytes)?.try_into().ok()?);
        let value = u64::from_be_bytes(take(8, &mut bytes)?.try_into().ok()?);
        let len = u32::from_be_bytes(take(4, &mut bytes)?.try_into().ok()?) as usize;
        let justice = consensus::deserialize(&take(len, &mut bytes)?).ok()?;
        entries.push(Unsigned { justice, value, commitment_number });
    }
    Some(entries)
}

struct JusticeWriter {
    destination: ScriptBuf,
    fees: Arc<SnapshotFeeEstimator>,
    lock: Mutex<()>,
}

pub struct TowerPersister {
    store: Arc<FilesystemStore>,
    justice: Option<JusticeWriter>,
}

impl TowerPersister {
    pub fn plain(store: Arc<FilesystemStore>) -> Self {
        Self { store, justice: None }
    }

    pub fn with_tower(store: Arc<FilesystemStore>, destination: ScriptBuf, fees: Arc<SnapshotFeeEstimator>) -> Self {
        Self { store, justice: Some(JusticeWriter { destination, fees, lock: Mutex::new(()) }) }
    }

    pub fn outbox(&self) -> Vec<SealedJustice> {
        let Ok(keys) = self.store.list(NAMESPACE, OUTBOX) else { return Vec::new() };
        keys.into_iter()
            .filter_map(|key| {
                let blob = self.store.read(NAMESPACE, OUTBOX, &key).ok()?;
                let hint = blob.get(..16)?.try_into().ok()?;
                Some(SealedJustice { hint, sealed: blob[16..].to_vec(), key })
            })
            .collect()
    }

    pub fn uploaded(&self, key: &str) {
        let _ = self.store.remove(NAMESPACE, OUTBOX, key, false);
    }

    fn candidate(writer: &JusticeWriter, commitment: &CommitmentTransaction) -> Option<Unsigned> {
        let trusted = commitment.trust();
        let output = trusted.revokeable_output_index()?;
        let value = trusted.built_transaction().transaction.output[output].value.to_sat();
        let feerate = writer
            .fees
            .get_est_sat_per_1000_weight(ConfirmationTarget::UrgentOnChainSweep)
            .max(JUSTICE_FEERATE_FLOOR_PER_KW);
        let justice = trusted.build_to_local_justice_tx(u64::from(feerate), writer.destination.clone()).ok()?;
        Some(Unsigned { justice, value, commitment_number: commitment.commitment_number() })
    }

    fn note<Signer: EcdsaChannelSigner>(&self, monitor: &ChannelMonitor<Signer>, fresh: Vec<CommitmentTransaction>) {
        let Some(writer) = &self.justice else { return };
        let _guard = writer.lock.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        if monitor.channel_type_features().supports_asset_channel() {
            return self.note_asset(monitor, fresh);
        }
        let key = monitor.channel_id().to_string();
        let mut pending = self
            .store
            .read(NAMESPACE, PENDING, &key)
            .ok()
            .and_then(|bytes| decode(&bytes))
            .unwrap_or_default();
        pending.extend(fresh.iter().filter_map(|commitment| Self::candidate(writer, commitment)));
        let before = pending.len();
        while let Some(next) = pending.first() {
            let revoked = next.justice.input[0].previous_output.txid;
            let Ok(signed) = monitor.sign_to_local_justice_tx(next.justice.clone(), 0, next.value, next.commitment_number)
            else {
                break;
            };
            let mut blob = tower_hint(&revoked).to_vec();
            blob.extend(seal_justice(&revoked, &signed));
            if self.store.write(NAMESPACE, OUTBOX, &revoked.to_string(), blob).is_err() {
                break;
            }
            pending.remove(0);
        }
        if pending.len() != before || !fresh.is_empty() {
            let _ = self.store.write(NAMESPACE, PENDING, &key, encode(&pending));
        }
    }
}

impl TowerPersister {
    fn note_asset<Signer: EcdsaChannelSigner>(&self, monitor: &ChannelMonitor<Signer>, fresh: Vec<CommitmentTransaction>) {
        let key = monitor.channel_id().to_string();
        let mut pending = self
            .store
            .read(NAMESPACE, PENDING_ASSET, &key)
            .ok()
            .and_then(|bytes| decode_commitments(&bytes))
            .unwrap_or_default();
        let fresh_count = fresh.len();
        pending.extend(fresh);
        let before = pending.len();
        while let Some(next) = pending.first() {
            let Ok(claims) = monitor.sign_asset_justice_claims(next) else {
                break;
            };
            if !claims.is_empty() {
                let revoked = next.trust().txid();
                let mut blob = tower_hint(&revoked).to_vec();
                blob.extend(seal_asset_claims(&revoked, &claims));
                if self.store.write(NAMESPACE, OUTBOX, &revoked.to_string(), blob).is_err() {
                    break;
                }
            }
            pending.remove(0);
        }
        if pending.len() != before || fresh_count > 0 {
            let _ = self.store.write(NAMESPACE, PENDING_ASSET, &key, encode_commitments(&pending));
        }
    }
}

fn encode_commitments(commitments: &[CommitmentTransaction]) -> Vec<u8> {
    let mut out = Vec::new();
    for commitment in commitments {
        let bytes = commitment.encode();
        out.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
        out.extend_from_slice(&bytes);
    }
    out
}

fn decode_commitments(mut bytes: &[u8]) -> Option<Vec<CommitmentTransaction>> {
    let mut commitments = Vec::new();
    while !bytes.is_empty() {
        let len = u32::from_be_bytes(bytes.get(..4)?.try_into().ok()?) as usize;
        let mut record = bytes.get(4..4 + len)?;
        commitments.push(CommitmentTransaction::read(&mut record).ok()?);
        if !record.is_empty() {
            return None;
        }
        bytes = &bytes[4 + len..];
    }
    Some(commitments)
}

impl<Signer: EcdsaChannelSigner> Persist<Signer> for TowerPersister {
    fn persist_new_channel(&self, monitor_name: MonitorName, monitor: &ChannelMonitor<Signer>) -> ChannelMonitorUpdateStatus {
        let status = Persist::persist_new_channel(self.store.as_ref(), monitor_name, monitor);
        if self.justice.is_some() {
            self.note(monitor, monitor.initial_counterparty_commitment_tx().into_iter().collect());
        }
        status
    }

    fn update_persisted_channel(
        &self,
        monitor_name: MonitorName,
        update: Option<&ChannelMonitorUpdate>,
        monitor: &ChannelMonitor<Signer>,
    ) -> ChannelMonitorUpdateStatus {
        let status = Persist::update_persisted_channel(self.store.as_ref(), monitor_name, update, monitor);
        if let (Some(_), Some(update)) = (&self.justice, update) {
            self.note(monitor, monitor.counterparty_commitment_txs_from_update(update));
        }
        status
    }

    fn archive_persisted_channel(&self, monitor_name: MonitorName) {
        Persist::<Signer>::archive_persisted_channel(self.store.as_ref(), monitor_name)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_sealed_justice_opens_only_for_its_revoked_txid() {
        let revoked = Txid::from_byte_array([7; 32]);
        let justice = Transaction {
            version: bitcoin::transaction::Version::TWO,
            lock_time: bitcoin::absolute::LockTime::ZERO,
            input: vec![bitcoin::TxIn {
                previous_output: bitcoin::OutPoint { txid: revoked, vout: 0 },
                ..Default::default()
            }],
            output: vec![],
        };
        let sealed = seal_justice(&revoked, &justice);
        assert_eq!(open_justice(&revoked, &sealed), Some(justice));
        assert_eq!(open_justice(&Txid::from_byte_array([8; 32]), &sealed), None);
        assert_eq!(tower_hint(&revoked), [7; 16]);
    }

    fn claim(spends: Txid) -> Transaction {
        Transaction {
            version: bitcoin::transaction::Version::non_standard(3),
            lock_time: bitcoin::absolute::LockTime::ZERO,
            input: vec![bitcoin::TxIn {
                previous_output: bitcoin::OutPoint { txid: spends, vout: 1 },
                ..Default::default()
            }],
            output: vec![
                bitcoin::TxOut { value: bitcoin::Amount::from_sat(354), script_pubkey: ScriptBuf::new() },
                bitcoin::TxOut { value: bitcoin::Amount::ZERO, script_pubkey: shared_anchor_script_pubkey() },
            ],
        }
    }

    #[test]
    fn an_asset_channels_claims_open_only_for_their_revoked_txid_and_only_as_claims() {
        let revoked = Txid::from_byte_array([7; 32]);
        let second_stage = Txid::from_byte_array([9; 32]);
        let claims = vec![claim(revoked), claim(revoked), claim(second_stage)];
        let sealed = seal_asset_claims(&revoked, &claims);
        assert_eq!(open_asset_claims(&revoked, &sealed), Some(claims.clone()));
        assert_eq!(open_asset_claims(&Txid::from_byte_array([8; 32]), &sealed), None);
        assert_eq!(open_justice(&revoked, &sealed), None);
        assert_eq!(open_asset_claims(&revoked, &seal_justice(&revoked, &claims[0])), None);

        assert_eq!(open_asset_claims(&revoked, &seal_asset_claims(&revoked, &claims[2..])), None);
        let mut paid = claims.clone();
        paid[0].output.pop();
        assert_eq!(open_asset_claims(&revoked, &seal_asset_claims(&revoked, &paid)), None);
    }

    fn justice_for(revoked: Txid) -> Transaction {
        Transaction {
            version: bitcoin::transaction::Version::TWO,
            lock_time: bitcoin::absolute::LockTime::ZERO,
            input: vec![bitcoin::TxIn { previous_output: bitcoin::OutPoint { txid: revoked, vout: 0 }, ..Default::default() }],
            output: vec![],
        }
    }

    #[test]
    fn a_block_opens_the_copies_filed_under_its_txids() {
        let revoked = Txid::from_byte_array([7; 32]);
        let asset_revoked = Txid::from_byte_array([5; 32]);
        let unrelated = Txid::from_byte_array([3; 32]);
        let justice = justice_for(revoked);
        let claims = vec![claim(asset_revoked)];
        let mut stranger = [7; 32];
        stranger[31] = 1;
        let held = vec![
            (tower_hint(&revoked), seal_justice(&revoked, &justice)),
            (tower_hint(&revoked), seal_justice(&Txid::from_byte_array(stranger), &justice_for(Txid::from_byte_array(stranger)))),
            (tower_hint(&asset_revoked), seal_asset_claims(&asset_revoked, &claims)),
            ([0xee; 16], seal_justice(&revoked, &justice)),
        ];
        let mut asked = Vec::new();
        let breaches = breaches_in_block::<()>(&[unrelated, revoked, asset_revoked], |hints| {
            asked = hints.to_vec();
            Ok(held)
        })
        .unwrap();
        assert_eq!(asked.len(), 3);
        assert_eq!(
            breaches,
            vec![
                Breach { revoked, hint: tower_hint(&revoked), copy: OpenedCopy::Justice(justice) },
                Breach { revoked: asset_revoked, hint: tower_hint(&asset_revoked), copy: OpenedCopy::AssetClaims(claims) },
            ]
        );
    }

    #[test]
    fn an_empty_block_asks_for_nothing() {
        let breaches = breaches_in_block::<()>(&[], |_| panic!("no hints to ask about")).unwrap();
        assert!(breaches.is_empty());
    }
}
