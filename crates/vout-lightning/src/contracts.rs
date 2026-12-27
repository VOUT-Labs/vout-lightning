
use lightning::util::persist::KVStoreSync;
use lightning_persister::fs_store::FilesystemStore;

use bitcoin::hashes::{Hash, sha256};

use std::collections::HashMap;
use std::sync::{Arc, RwLock};

const PRIMARY_NAMESPACE: &str = "vout_rgb_contracts";
const SECONDARY_NAMESPACE: &str = "";

const FORMAT_VERSION: u8 = 1;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ContractRecord {
    pub contract: String,
    pub precision: u8,
}

#[derive(Debug)]
pub enum ContractRegistryError {
    Store(lightning::io::Error),
    Corrupt(String),
}

impl std::fmt::Display for ContractRegistryError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Store(error) => write!(f, "the contract registry could not be read: {error}"),
            Self::Corrupt(key) => write!(f, "the contract record at {key} is unreadable"),
        }
    }
}

impl std::error::Error for ContractRegistryError {}

pub struct ContractRegistry {
    store: Arc<FilesystemStore>,
    known: RwLock<HashMap<Vec<u8>, ContractRecord>>,
}

impl ContractRegistry {
    pub fn at(data_dir: impl Into<std::path::PathBuf>) -> Result<Self, ContractRegistryError> {
        Self::load(Arc::new(FilesystemStore::new(data_dir.into())))
    }

    pub fn load(store: Arc<FilesystemStore>) -> Result<Self, ContractRegistryError> {
        let keys = store
            .list(PRIMARY_NAMESPACE, SECONDARY_NAMESPACE)
            .map_err(ContractRegistryError::Store)?;
        let mut known = HashMap::new();
        for key in keys {
            let bytes = store
                .read(PRIMARY_NAMESPACE, SECONDARY_NAMESPACE, &key)
                .map_err(ContractRegistryError::Store)?;
            let (context_data, record) =
                decode(&bytes).ok_or_else(|| ContractRegistryError::Corrupt(key.clone()))?;
            known.insert(context_data, record);
        }
        Ok(Self {
            store,
            known: RwLock::new(known),
        })
    }

    pub fn record(
        &self,
        context_data: &[u8],
        contract: &str,
        precision: u8,
    ) -> Result<(), ContractRegistryError> {
        let record = ContractRecord {
            contract: contract.to_owned(),
            precision,
        };
        self.store
            .write(
                PRIMARY_NAMESPACE,
                SECONDARY_NAMESPACE,
                &key_for(context_data),
                encode(context_data, &record),
            )
            .map_err(ContractRegistryError::Store)?;
        self.known
            .write()
            .map(|mut known| known.insert(context_data.to_vec(), record))
            .ok();
        Ok(())
    }

    pub fn contract_of(&self, context_data: &[u8]) -> Option<(String, u8)> {
        self.known
            .read()
            .ok()?
            .get(context_data)
            .map(|record| (record.contract.clone(), record.precision))
    }

    pub fn forget(&self, context_data: &[u8]) -> Result<(), ContractRegistryError> {
        self.store
            .remove(
                PRIMARY_NAMESPACE,
                SECONDARY_NAMESPACE,
                &key_for(context_data),
                false,
            )
            .map_err(ContractRegistryError::Store)?;
        self.known
            .write()
            .map(|mut known| known.remove(context_data))
            .ok();
        Ok(())
    }

    pub fn len(&self) -> usize {
        self.known.read().map(|known| known.len()).unwrap_or(0)
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

fn key_for(context_data: &[u8]) -> String {
    sha256::Hash::hash(context_data).to_string()
}

fn encode(context_data: &[u8], record: &ContractRecord) -> Vec<u8> {
    let contract = record.contract.as_bytes();
    let mut bytes = Vec::with_capacity(1 + 4 + context_data.len() + 4 + contract.len() + 1);
    bytes.push(FORMAT_VERSION);
    bytes.extend_from_slice(&(context_data.len() as u32).to_le_bytes());
    bytes.extend_from_slice(context_data);
    bytes.extend_from_slice(&(contract.len() as u32).to_le_bytes());
    bytes.extend_from_slice(contract);
    bytes.push(record.precision);
    bytes
}

fn decode(bytes: &[u8]) -> Option<(Vec<u8>, ContractRecord)> {
    let mut rest = bytes;
    let take = |rest: &mut &[u8], n: usize| -> Option<Vec<u8>> {
        if rest.len() < n {
            return None;
        }
        let (head, tail) = rest.split_at(n);
        *rest = tail;
        Some(head.to_vec())
    };
    let length = |rest: &mut &[u8]| -> Option<usize> {
        let bytes = take(rest, 4)?;
        usize::try_from(u32::from_le_bytes(bytes.try_into().ok()?)).ok()
    };

    if *take(&mut rest, 1)?.first()? != FORMAT_VERSION {
        return None;
    }
    let context_length = length(&mut rest)?;
    let context_data = take(&mut rest, context_length)?;
    let contract_length = length(&mut rest)?;
    let contract = String::from_utf8(take(&mut rest, contract_length)?).ok()?;
    let precision = *take(&mut rest, 1)?.first()?;
    rest.is_empty().then_some((
        context_data,
        ContractRecord {
            contract,
            precision,
        },
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    const CHANNEL_A: &[u8] = b"https://consignments.example.invalid/a";
    const CHANNEL_B: &[u8] = b"https://consignments.example.invalid/b";

    fn open(dir: &std::path::Path) -> ContractRegistry {
        ContractRegistry::load(Arc::new(FilesystemStore::new(dir.to_path_buf())))
            .expect("an empty store loads")
    }

    #[test]
    fn a_recorded_contract_survives_the_restart_it_exists_for() {
        let dir = tempfile::tempdir().unwrap();
        let first = open(dir.path());
        assert!(first.is_empty());
        first.record(CHANNEL_A, "rgb:contract-a", 8).unwrap();
        first.record(CHANNEL_B, "rgb:contract-b", 2).unwrap();

        let after = open(dir.path());
        assert_eq!(after.len(), 2);
        assert_eq!(
            after.contract_of(CHANNEL_A),
            Some(("rgb:contract-a".to_owned(), 8))
        );
        assert_eq!(
            after.contract_of(CHANNEL_B),
            Some(("rgb:contract-b".to_owned(), 2))
        );
    }

    #[test]
    fn an_unknown_channel_is_not_guessed_at() {
        let dir = tempfile::tempdir().unwrap();
        let registry = open(dir.path());
        registry.record(CHANNEL_A, "rgb:contract-a", 8).unwrap();

        assert_eq!(registry.contract_of(CHANNEL_B), None);
        assert_eq!(
            registry.contract_of(&CHANNEL_A[..CHANNEL_A.len() - 1]),
            None
        );
    }

    #[test]
    fn a_rerecorded_channel_keeps_one_record() {
        let dir = tempfile::tempdir().unwrap();
        let registry = open(dir.path());
        registry.record(CHANNEL_A, "rgb:first", 8).unwrap();
        registry.record(CHANNEL_A, "rgb:second", 4).unwrap();

        assert_eq!(registry.len(), 1);
        assert_eq!(
            open(dir.path()).contract_of(CHANNEL_A),
            Some(("rgb:second".to_owned(), 4))
        );
    }

    #[test]
    fn forgetting_a_channel_removes_it_from_disk_too() {
        let dir = tempfile::tempdir().unwrap();
        let registry = open(dir.path());
        registry.record(CHANNEL_A, "rgb:contract-a", 8).unwrap();
        registry.record(CHANNEL_B, "rgb:contract-b", 2).unwrap();

        registry.forget(CHANNEL_A).unwrap();

        assert_eq!(registry.contract_of(CHANNEL_A), None);
        let after = open(dir.path());
        assert_eq!(
            after.len(),
            1,
            "and it is gone after a restart, not just in memory"
        );
        assert_eq!(
            after.contract_of(CHANNEL_B),
            Some(("rgb:contract-b".to_owned(), 2))
        );
    }

    #[test]
    fn a_record_round_trips_exactly() {
        for (context_data, contract, precision) in [
            (&b""[..], "rgb:empty-context", 0u8),
            (CHANNEL_A, "rgb:ordinary", 8),
            (&b"\x00\xff\x00"[..], "rgb:\u{4e2d}\u{6587}", 255),
        ] {
            let record = ContractRecord {
                contract: contract.to_owned(),
                precision,
            };
            let bytes = encode(context_data, &record);
            assert_eq!(decode(&bytes), Some((context_data.to_vec(), record)));
        }
    }

    #[test]
    fn a_record_that_is_not_one_is_refused() {
        let record = ContractRecord {
            contract: "rgb:contract-a".to_owned(),
            precision: 8,
        };
        let bytes = encode(CHANNEL_A, &record);

        let mut wrong_version = bytes.clone();
        wrong_version[0] = FORMAT_VERSION + 1;
        assert_eq!(decode(&wrong_version), None);

        assert_eq!(decode(&bytes[..bytes.len() - 1]), None);
        let mut trailing = bytes.clone();
        trailing.push(0);
        assert_eq!(decode(&trailing), None);
        let mut overrun = bytes;
        overrun[1..5].copy_from_slice(&u32::MAX.to_le_bytes());
        assert_eq!(decode(&overrun), None);
    }
}
