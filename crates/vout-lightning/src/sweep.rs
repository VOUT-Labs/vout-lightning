
use crate::node::NodeChainFilter;
use crate::{SnapshotFeeEstimator, StderrLogger, UnattendedBroadcaster};

use lightning::ln::types::ChannelId;
use lightning::sign::{ChangeDestinationSourceSync, KeysManager, SpendableOutputDescriptor};
use lightning::util::persist::KVStoreSync;
use lightning::util::ser::{Readable, Writeable};
use lightning::util::sweep::OutputSweeperSync;
use lightning_persister::fs_store::FilesystemStore;

use bitcoin::ScriptBuf;

use std::sync::{Arc, Mutex};

pub(crate) const RGB_SWEEP_QUARANTINE_NAMESPACE: &str = "rgb_sweep_quarantine";
const QUARANTINE_VERSION: u8 = 1;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct QuarantinedSpendableOutput {
    pub channel_id: Option<ChannelId>,
    pub descriptor: SpendableOutputDescriptor,
}

pub struct RgbSweepQuarantine {
    store: Arc<FilesystemStore>,
    write_lock: Mutex<()>,
}

impl RgbSweepQuarantine {
    pub fn hold_recovered(
        node_directory: &std::path::Path,
        records: &[QuarantinedSpendableOutput],
    ) -> Result<(), lightning::io::Error> {
        let store = Arc::new(FilesystemStore::new(node_directory.to_path_buf()));
        if store.read(RGB_SWEEP_QUARANTINE_NAMESPACE, "", "enabled")? != [QUARANTINE_VERSION] {
            return Err(invalid_quarantine("unsupported RGB sweep quarantine version"));
        }
        let quarantine = Self { store, write_lock: Mutex::new(()) };
        for record in records {
            quarantine.hold(std::slice::from_ref(&record.descriptor), record.channel_id)?;
        }
        Ok(())
    }

    pub fn read_pending(node_directory: &std::path::Path) -> Result<Vec<QuarantinedSpendableOutput>, lightning::io::Error> {
        let store = Arc::new(FilesystemStore::new(node_directory.to_path_buf()));
        if store.read(RGB_SWEEP_QUARANTINE_NAMESPACE, "", "enabled")? != [QUARANTINE_VERSION] {
            return Err(invalid_quarantine("unsupported RGB sweep quarantine version"));
        }
        Self { store, write_lock: Mutex::new(()) }.pending_outputs()
    }

    pub(crate) fn open(
        store: Arc<FilesystemStore>,
        rgb_enabled: bool,
    ) -> Result<Option<Arc<Self>>, lightning::io::Error> {
        let marked = match store.read(RGB_SWEEP_QUARANTINE_NAMESPACE, "", "enabled") {
            Ok(version) if version == [QUARANTINE_VERSION] => true,
            Ok(_) => {
                return Err(invalid_quarantine(
                    "unsupported RGB sweep quarantine version",
                ));
            }
            Err(error) if error.kind() == lightning::io::ErrorKind::NotFound => false,
            Err(error) => return Err(error),
        };
        if !marked
            && !store
                .list(RGB_SWEEP_QUARANTINE_NAMESPACE, "outputs")?
                .is_empty()
        {
            return Err(invalid_quarantine("RGB sweep quarantine marker is missing"));
        }
        if !marked && !rgb_enabled {
            return Ok(None);
        }
        store.write(
            RGB_SWEEP_QUARANTINE_NAMESPACE,
            "",
            "enabled",
            vec![QUARANTINE_VERSION],
        )?;
        let quarantine = Arc::new(Self {
            store,
            write_lock: Mutex::new(()),
        });
        quarantine.pending_outputs()?;
        Ok(Some(quarantine))
    }

    pub(crate) fn hold(
        &self,
        descriptors: &[SpendableOutputDescriptor],
        channel_id: Option<ChannelId>,
    ) -> Result<(), lightning::io::Error> {
        let _lock = self
            .write_lock
            .lock()
            .map_err(|_| invalid_quarantine("RGB sweep quarantine lock poisoned"))?;
        for descriptor in descriptors {
            let key = quarantine_key(descriptor);
            let mut encoded = vec![QUARANTINE_VERSION];
            (channel_id, descriptor.clone()).write(&mut encoded)?;
            match self
                .store
                .read(RGB_SWEEP_QUARANTINE_NAMESPACE, "outputs", &key)
            {
                Ok(previous) if previous == encoded => {}
                Ok(_) => return Err(invalid_quarantine("conflicting RGB sweep descriptor")),
                Err(error) if error.kind() == lightning::io::ErrorKind::NotFound => {}
                Err(error) => return Err(error),
            }
            self.store
                .write(RGB_SWEEP_QUARANTINE_NAMESPACE, "outputs", &key, encoded)?;
        }
        Ok(())
    }

    pub fn pending_outputs(&self) -> Result<Vec<QuarantinedSpendableOutput>, lightning::io::Error> {
        let mut outputs = Vec::new();
        for key in self.store.list(RGB_SWEEP_QUARANTINE_NAMESPACE, "outputs")? {
            let bytes = self
                .store
                .read(RGB_SWEEP_QUARANTINE_NAMESPACE, "outputs", &key)?;
            if bytes.first() != Some(&QUARANTINE_VERSION) {
                return Err(invalid_quarantine(
                    "unsupported RGB sweep descriptor version",
                ));
            }
            let mut cursor = std::io::Cursor::new(&bytes[1..]);
            let (channel_id, descriptor): (Option<ChannelId>, SpendableOutputDescriptor) =
                Readable::read(&mut cursor)
                    .map_err(|_| invalid_quarantine("invalid RGB sweep descriptor"))?;
            if cursor.position() != (bytes.len() - 1) as u64 || quarantine_key(&descriptor) != key {
                return Err(invalid_quarantine(
                    "RGB sweep descriptor does not match its record",
                ));
            }
            outputs.push(QuarantinedSpendableOutput {
                channel_id,
                descriptor,
            });
        }
        Ok(outputs)
    }
}

fn quarantine_key(descriptor: &SpendableOutputDescriptor) -> String {
    let outpoint = descriptor.spendable_outpoint();
    format!("{}-{}", outpoint.txid, outpoint.index)
}

fn invalid_quarantine(message: &'static str) -> lightning::io::Error {
    lightning::io::Error::new(lightning::io::ErrorKind::InvalidData, message)
}

pub struct SweepTo {
    next: Box<dyn Fn() -> Result<ScriptBuf, ()> + Send + Sync>,
}

impl SweepTo {
    pub fn new(next: impl Fn() -> Result<ScriptBuf, ()> + Send + Sync + 'static) -> Self {
        Self {
            next: Box::new(next),
        }
    }
}

impl ChangeDestinationSourceSync for SweepTo {
    fn get_change_destination_script(&self) -> Result<ScriptBuf, ()> {
        (self.next)()
    }
}

pub type NodeSweeper<B> = OutputSweeperSync<
    Arc<UnattendedBroadcaster<B>>,
    Arc<SweepTo>,
    Arc<SnapshotFeeEstimator>,
    Arc<NodeChainFilter>,
    Arc<FilesystemStore>,
    Arc<StderrLogger>,
    Arc<KeysManager>,
>;

pub const EXCLUDE_STATIC_OUTPUTS: bool = false;

#[cfg(test)]
mod tests {
    use super::*;
    use bitcoin::{Amount, TxOut, Txid};
    use lightning::chain::transaction::OutPoint;

    fn descriptor() -> SpendableOutputDescriptor {
        SpendableOutputDescriptor::StaticOutput {
            outpoint: OutPoint {
                txid: Txid::from_raw_hash(bitcoin::hashes::Hash::all_zeros()),
                index: 0,
            },
            output: TxOut {
                value: Amount::from_sat(10_000),
                script_pubkey: ScriptBuf::new(),
            },
            channel_keys_id: Some([1; 32]),
        }
    }

    #[test]
    fn quarantine_rejects_conflicting_descriptors_and_corrupt_persisted_state() {
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(FilesystemStore::new(dir.path().to_path_buf()));
        let quarantine = RgbSweepQuarantine::open(store.clone(), true)
            .unwrap()
            .unwrap();
        let original = descriptor();
        quarantine.hold(&[original.clone()], None).unwrap();
        assert_eq!(RgbSweepQuarantine::read_pending(dir.path()).unwrap(), quarantine.pending_outputs().unwrap());
        let mut conflicting = original.clone();
        if let SpendableOutputDescriptor::StaticOutput { output, .. } = &mut conflicting {
            output.value = Amount::from_sat(20_000);
        }
        assert!(quarantine.hold(&[conflicting], None).is_err());
        assert_eq!(
            quarantine.pending_outputs().unwrap()[0].descriptor,
            original
        );

        store
            .write(
                RGB_SWEEP_QUARANTINE_NAMESPACE,
                "outputs",
                &quarantine_key(&original),
                vec![1],
            )
            .unwrap();
        assert!(RgbSweepQuarantine::open(store.clone(), false).is_err());
        assert!(RgbSweepQuarantine::read_pending(dir.path()).is_err());
        store
            .write(RGB_SWEEP_QUARANTINE_NAMESPACE, "", "enabled", vec![2])
            .unwrap();
        assert!(RgbSweepQuarantine::open(store, false).is_err());
    }

    #[test]
    fn a_quarantine_marker_cannot_be_silently_lost_or_fail_to_persist() {
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(FilesystemStore::new(dir.path().to_path_buf()));
        let quarantine = RgbSweepQuarantine::open(store.clone(), true)
            .unwrap()
            .unwrap();
        quarantine.hold(&[descriptor()], None).unwrap();
        store
            .remove(RGB_SWEEP_QUARANTINE_NAMESPACE, "", "enabled", false)
            .unwrap();
        assert!(RgbSweepQuarantine::read_pending(dir.path()).is_err());
        assert!(matches!(store.read(RGB_SWEEP_QUARANTINE_NAMESPACE, "", "enabled"), Err(error) if error.kind() == lightning::io::ErrorKind::NotFound));
        assert!(RgbSweepQuarantine::open(store, false).is_err());

        let blocked = dir.path().join("not-a-directory");
        std::fs::write(&blocked, b"fixture").unwrap();
        let blocked_store = Arc::new(FilesystemStore::new(blocked));
        assert!(RgbSweepQuarantine::open(blocked_store, true).is_err());
    }

    #[test]
    fn offline_recovery_requires_existing_quarantine_and_is_idempotent() {
        let dir = tempfile::tempdir().unwrap();
        let records = [QuarantinedSpendableOutput { descriptor: descriptor(), channel_id: None }];
        assert!(RgbSweepQuarantine::hold_recovered(dir.path(), &records).is_err());
        let store = Arc::new(FilesystemStore::new(dir.path().to_path_buf()));
        RgbSweepQuarantine::open(store, true).unwrap();
        RgbSweepQuarantine::hold_recovered(dir.path(), &records).unwrap();
        RgbSweepQuarantine::hold_recovered(dir.path(), &records).unwrap();
        assert_eq!(RgbSweepQuarantine::read_pending(dir.path()).unwrap(), records);
    }
}
