use std::sync::{Arc, Mutex};

use bitcoin::OutPoint;
use lightning::ln::types::ChannelId;
use lightning::sign::SpendableOutputDescriptor;
use lightning::util::persist::KVStoreSync;
use lightning::util::ser::{Readable, Writeable};
use lightning_persister::fs_store::FilesystemStore;

use crate::QuarantinedSpendableOutput;

pub(crate) const ASSET_SWEEP_NAMESPACE: &str = "asset_sweep_hold";
const HOLD_VERSION: u8 = 1;

pub struct AssetSweepHold {
    store: Arc<FilesystemStore>,
    write_lock: Mutex<()>,
}

impl AssetSweepHold {
    pub fn new(store: Arc<FilesystemStore>) -> Self {
        Self {
            store,
            write_lock: Mutex::new(()),
        }
    }

    pub fn hold(
        &self,
        descriptors: &[SpendableOutputDescriptor],
        channel_id: Option<ChannelId>,
    ) -> Result<(), lightning::io::Error> {
        let _lock = self
            .write_lock
            .lock()
            .map_err(|_| invalid_hold("asset sweep hold lock poisoned"))?;
        for descriptor in descriptors {
            let key = hold_key(&descriptor.spendable_outpoint().into_bitcoin_outpoint());
            let mut encoded = vec![HOLD_VERSION];
            (channel_id, descriptor.clone()).write(&mut encoded)?;
            match self.store.read(ASSET_SWEEP_NAMESPACE, "outputs", &key) {
                Ok(previous) if previous == encoded => {}
                Ok(_) => return Err(invalid_hold("conflicting asset sweep descriptor")),
                Err(error) if error.kind() == lightning::io::ErrorKind::NotFound => {}
                Err(error) => return Err(error),
            }
            self.store
                .write(ASSET_SWEEP_NAMESPACE, "outputs", &key, encoded)?;
        }
        Ok(())
    }

    pub fn pending(&self) -> Result<Vec<QuarantinedSpendableOutput>, lightning::io::Error> {
        let mut outputs = Vec::new();
        for key in self.store.list(ASSET_SWEEP_NAMESPACE, "outputs")? {
            let bytes = self.store.read(ASSET_SWEEP_NAMESPACE, "outputs", &key)?;
            if bytes.first() != Some(&HOLD_VERSION) {
                return Err(invalid_hold("unsupported asset sweep record version"));
            }
            let mut cursor = std::io::Cursor::new(&bytes[1..]);
            let (channel_id, descriptor): (Option<ChannelId>, SpendableOutputDescriptor) =
                Readable::read(&mut cursor)
                    .map_err(|_| invalid_hold("invalid asset sweep record"))?;
            let outpoint = descriptor.spendable_outpoint().into_bitcoin_outpoint();
            if cursor.position() != (bytes.len() - 1) as u64 || hold_key(&outpoint) != key {
                return Err(invalid_hold("asset sweep record does not match its key"));
            }
            outputs.push(QuarantinedSpendableOutput {
                channel_id,
                descriptor,
            });
        }
        Ok(outputs)
    }

    pub fn release(&self, outpoint: &OutPoint) -> Result<(), lightning::io::Error> {
        let _lock = self
            .write_lock
            .lock()
            .map_err(|_| invalid_hold("asset sweep hold lock poisoned"))?;
        self.store
            .remove(ASSET_SWEEP_NAMESPACE, "outputs", &hold_key(outpoint), false)
    }
}

fn hold_key(outpoint: &OutPoint) -> String {
    format!("{}-{}", outpoint.txid, outpoint.vout)
}

fn invalid_hold(message: &'static str) -> lightning::io::Error {
    lightning::io::Error::new(lightning::io::ErrorKind::InvalidData, message)
}
