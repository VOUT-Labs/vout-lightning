
use crate::node::{NodeChainFilter, NodeComponents};
use crate::{RawTransactionSink, StderrLogger};

use lightning::chain::Confirm;
use lightning::util::logger::{Level, Logger, Record};
use lightning_transaction_sync::EsploraSyncClient;
pub use lightning_transaction_sync::TxSyncError;

use std::sync::Arc;
use std::time::Duration;

pub fn esplora_chain_source(
    server_url: impl Into<String>,
    logger: Arc<StderrLogger>,
) -> Result<Arc<NodeChainFilter>, String> {
    let client = esplora_client::AsyncClient::from_client(server_url.into(), crate::http::async_client()?);
    Ok(Arc::new(EsploraSyncClient::from_client(client, logger)))
}

#[derive(Debug)]
pub enum SyncError {
    NoChainSource,
    Chain(TxSyncError),
}

impl std::fmt::Display for SyncError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NoChainSource => write!(f, "this node has no chain source"),
            Self::Chain(error) => write!(f, "the chain source could not answer: {error:?}"),
        }
    }
}

impl std::error::Error for SyncError {}

pub async fn sync_once<B: RawTransactionSink>(
    components: &NodeComponents<B>,
) -> Result<(), SyncError> {
    let chain = components
        .chain_filter
        .as_ref()
        .ok_or(SyncError::NoChainSource)?;
    let mut confirmables: Vec<&(dyn Confirm + Send + Sync)> = vec![
        components.channel_manager.as_ref(),
        components.chain_monitor.as_ref(),
    ];
    if let Some(sweeper) = components.sweeper.as_ref() {
        confirmables.push(sweeper.as_ref());
    }
    chain.sync(confirmables).await.map_err(SyncError::Chain)
}

pub async fn keep_in_sync<B: RawTransactionSink>(
    components: Arc<NodeComponents<B>>,
    interval: Duration,
    attempt_timeout: Duration,
) {
    loop {
        let complaint = match tokio::time::timeout(attempt_timeout, sync_once(&components)).await {
            Ok(Ok(())) => None,
            Ok(Err(error)) => Some(format!("chain sync failed, retrying: {error}")),
            Err(_) => Some(format!(
                "chain sync did not finish in {attempt_timeout:?}, retrying"
            )),
        };
        if let Some(complaint) = complaint {
            components.logger.log(Record::new(
                Level::Error,
                None,
                None,
                format_args!("{complaint}"),
                "vout_lightning::sync",
                "sync.rs",
                line!(),
                None,
            ));
        }
        tokio::time::sleep(interval).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::RgbChannelBindings;
    use crate::test_support::{Recording, infrastructure, serve, test_config};

    fn block_one() -> bitcoin::block::Header {
        let genesis = bitcoin::constants::genesis_block(bitcoin::Network::Regtest);
        bitcoin::block::Header {
            version: genesis.header.version,
            prev_blockhash: genesis.block_hash(),
            merkle_root: genesis.header.merkle_root,
            time: genesis.header.time + 600,
            bits: genesis.header.bits,
            nonce: 7,
        }
    }

    fn node_on(
        chain: &Arc<NodeChainFilter>,
        dir: &std::path::Path,
    ) -> NodeComponents<crate::test_support::NoNetwork> {
        let bindings = Arc::new(RgbChannelBindings::new());
        let rgb = Arc::new(Recording::new([0x5a; 32]));
        let mut infra = infrastructure(&bindings, &rgb);
        infra.chain_filter = Some(chain.clone());
        crate::fresh_node(test_config(dir, [0x11; 32], Default::default()), infra)
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_node_follows_the_tip_its_chain_source_reports() {
        let header = block_one();
        let hash = header.block_hash();
        let header_hex = bitcoin::consensus::encode::serialize_hex(&header);
        let (base, asked, _stop) = serve(move |path| match path {
            "/blocks/tip/hash" => Some(hash.to_string().into_bytes()),
            path if path == format!("/block/{hash}/header") => {
                Some(header_hex.clone().into_bytes())
            }
            path if path == format!("/block/{hash}/status") => {
                Some(br#"{"in_best_chain":true,"height":1,"next_best":null}"#.to_vec())
            }
            _ => None,
        });

        let dir = tempfile::tempdir().unwrap();
        let chain = esplora_chain_source(base, Arc::new(StderrLogger::new())).unwrap();
        let components = node_on(&chain, dir.path());

        assert_eq!(components.channel_manager.current_best_block().height, 0);

        sync_once(&components)
            .await
            .expect("the loopback chain answers");

        let best = components.channel_manager.current_best_block();
        assert_eq!(best.height, 1, "the manager moved to the reported tip");
        assert_eq!(best.block_hash, hash);
        assert!(
            asked
                .lock()
                .unwrap()
                .contains(&format!("/block/{hash}/status")),
            "the tip's chain membership was checked, not assumed",
        );
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_chain_source_that_cannot_answer_moves_nothing() {
        let header = block_one();
        let hash = header.block_hash();
        let (base, _asked, _stop) = serve(move |path| match path {
            "/blocks/tip/hash" => Some(hash.to_string().into_bytes()),
            _ => None,
        });

        let dir = tempfile::tempdir().unwrap();
        let chain = esplora_chain_source(base, Arc::new(StderrLogger::new())).unwrap();
        let components = node_on(&chain, dir.path());

        assert!(
            sync_once(&components).await.is_err(),
            "the sync reports its failure"
        );
        assert_eq!(
            components.channel_manager.current_best_block().height,
            0,
            "and the node stayed where it was",
        );
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_chain_source_that_contradicts_itself_never_lets_the_sync_return() {
        let header = block_one();
        let hash = header.block_hash();
        let header_hex = bitcoin::consensus::encode::serialize_hex(&header);
        let (base, asked, _stop) = serve(move |path| match path {
            "/blocks/tip/hash" => Some(hash.to_string().into_bytes()),
            path if path == format!("/block/{hash}/header") => {
                Some(header_hex.clone().into_bytes())
            }
            path if path == format!("/block/{hash}/status") => {
                Some(br#"{"in_best_chain":false,"height":1,"next_best":null}"#.to_vec())
            }
            _ => None,
        });

        let dir = tempfile::tempdir().unwrap();
        let chain = esplora_chain_source(base, Arc::new(StderrLogger::new())).unwrap();
        let components = node_on(&chain, dir.path());

        let bounded =
            tokio::time::timeout(Duration::from_millis(400), sync_once(&components)).await;
        assert!(
            bounded.is_err(),
            "the sync would have run forever without a bound"
        );
        assert!(
            asked
                .lock()
                .unwrap()
                .iter()
                .filter(|path| *path == "/blocks/tip/hash")
                .count()
                > 2,
            "and it was spinning, not blocked on one request",
        );
        assert_eq!(components.channel_manager.current_best_block().height, 0);
    }
}
