
use crate::StderrLogger;
use crate::node::NodeChainFilter;
use crate::peers::NodeGossipSync;

use lightning::routing::gossip::NetworkGraph;
use lightning::routing::utxo::{UtxoFuture, UtxoLookup, UtxoLookupError, UtxoResult};
use lightning::util::logger::{Level, Logger, Record};
use lightning::util::scid_utils::{block_from_scid, tx_index_from_scid, vout_from_scid};

use bitcoin::blockdata::constants::ChainHash;
use bitcoin::{Network, TxOut};

use std::sync::{Arc, OnceLock};
use std::time::Duration;

const LOOKUP_TIMEOUT: Duration = Duration::from_secs(5);

struct Attachment {
    graph: Arc<NetworkGraph<Arc<StderrLogger>>>,
    gossip: Arc<NodeGossipSync>,
    wake_peers: Arc<dyn Fn() + Send + Sync>,
    runtime: tokio::runtime::Handle,
}

pub struct EsploraUtxoLookup {
    chain: Arc<NodeChainFilter>,
    chain_hash: ChainHash,
    logger: Arc<StderrLogger>,
    attachment: OnceLock<Attachment>,
}

impl EsploraUtxoLookup {
    pub fn new(chain: Arc<NodeChainFilter>, network: Network, logger: Arc<StderrLogger>) -> Self {
        Self {
            chain,
            chain_hash: ChainHash::using_genesis_block(network),
            logger,
            attachment: OnceLock::new(),
        }
    }

    pub(crate) fn attach(
        &self,
        graph: Arc<NetworkGraph<Arc<StderrLogger>>>,
        gossip: Arc<NodeGossipSync>,
        wake_peers: Arc<dyn Fn() + Send + Sync>,
        runtime: tokio::runtime::Handle,
    ) {
        let _ = self.attachment.set(Attachment {
            graph,
            gossip,
            wake_peers,
            runtime,
        });
    }

    pub fn is_attached(&self) -> bool {
        self.attachment.get().is_some()
    }

    fn complain(&self, args: std::fmt::Arguments<'_>) {
        self.logger.log(Record::new(
            Level::Error,
            None,
            None,
            args,
            "vout_lightning::gossip",
            "gossip.rs",
            line!(),
            None,
        ));
    }
}

impl UtxoLookup for EsploraUtxoLookup {
    fn get_utxo(&self, chain_hash: &ChainHash, short_channel_id: u64) -> UtxoResult {
        if *chain_hash != self.chain_hash {
            return UtxoResult::Sync(Err(UtxoLookupError::UnknownChain));
        }
        let Some(attachment) = self.attachment.get() else {
            self.complain(format_args!(
                "a channel announcement was refused because the utxo lookup was never attached",
            ));
            return UtxoResult::Sync(Err(UtxoLookupError::UnknownTx));
        };

        let future = UtxoFuture::new();
        let resolving = future.clone();
        let chain = self.chain.clone();
        let graph = attachment.graph.clone();
        let gossip = attachment.gossip.clone();
        let wake_peers = attachment.wake_peers.clone();
        attachment.runtime.spawn(async move {
            let found =
                tokio::time::timeout(LOOKUP_TIMEOUT, funding_output(&chain, short_channel_id))
                    .await
                    .unwrap_or(Err(UtxoLookupError::UnknownTx));
            resolving.resolve(&graph, gossip, found);
            wake_peers();
        });
        UtxoResult::Async(future)
    }
}

async fn funding_output(
    chain: &NodeChainFilter,
    short_channel_id: u64,
) -> Result<TxOut, UtxoLookupError> {
    let client = chain.client();
    let height = block_from_scid(short_channel_id);
    let index = tx_index_from_scid(short_channel_id) as usize;
    let vout = usize::from(vout_from_scid(short_channel_id));

    let block = client
        .get_block_hash(height)
        .await
        .map_err(|_| UtxoLookupError::UnknownTx)?;
    let txid = client
        .get_txid_at_block_index(&block, index)
        .await
        .map_err(|_| UtxoLookupError::UnknownTx)?
        .ok_or(UtxoLookupError::UnknownTx)?;
    let transaction = client
        .get_tx(&txid)
        .await
        .map_err(|_| UtxoLookupError::UnknownTx)?
        .ok_or(UtxoLookupError::UnknownTx)?;

    transaction
        .output
        .get(vout)
        .cloned()
        .ok_or(UtxoLookupError::UnknownTx)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sync::esplora_chain_source;
    use crate::test_support::serve;

    use bitcoin::{Amount, ScriptBuf};
    use lightning::util::scid_utils::scid_from_parts;

    const HEIGHT: u64 = 812_345;
    const TX_INDEX: u64 = 3;
    const VOUT: u64 = 2;

    fn funding_transaction() -> bitcoin::Transaction {
        let output = |sats: u64, tag: u8| bitcoin::TxOut {
            value: Amount::from_sat(sats),
            script_pubkey: ScriptBuf::from_bytes(vec![0x51, tag]),
        };
        bitcoin::Transaction {
            version: bitcoin::transaction::Version::TWO,
            lock_time: bitcoin::absolute::LockTime::ZERO,
            input: Vec::new(),
            output: vec![
                output(1_000, 0xaa),
                output(2_000, 0xbb),
                output(3_000, 0xcc),
            ],
        }
    }

    fn chain_serving_the_funding_transaction()
    -> (Arc<NodeChainFilter>, super::super::test_support::Stop) {
        let transaction = funding_transaction();
        let txid = transaction.compute_txid();
        let raw = bitcoin::consensus::encode::serialize(&transaction);
        let block = bitcoin::constants::genesis_block(Network::Regtest).block_hash();
        let (base, _asked, stop) = serve(move |path| match path {
            path if path == format!("/block-height/{HEIGHT}") => {
                Some(block.to_string().into_bytes())
            }
            path if path == format!("/block/{block}/txid/{TX_INDEX}") => {
                Some(txid.to_string().into_bytes())
            }
            path if path == format!("/tx/{txid}/raw") => Some(raw.clone()),
            _ => None,
        });
        (
            esplora_chain_source(base, Arc::new(StderrLogger::new())).unwrap(),
            stop,
        )
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_short_channel_id_resolves_to_the_output_it_names() {
        let (chain, _stop) = chain_serving_the_funding_transaction();
        let scid = scid_from_parts(HEIGHT, TX_INDEX, VOUT).expect("a valid short channel id");

        let found = funding_output(&chain, scid)
            .await
            .expect("the loopback chain answers");

        assert_eq!(found, funding_transaction().output[VOUT as usize]);
        assert_eq!(
            found.value,
            Amount::from_sat(3_000),
            "the third output, not the first"
        );
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn an_output_index_past_the_end_is_not_a_channel() {
        let (chain, _stop) = chain_serving_the_funding_transaction();
        let scid = scid_from_parts(HEIGHT, TX_INDEX, 9).expect("a valid short channel id");

        assert!(matches!(
            funding_output(&chain, scid).await,
            Err(UtxoLookupError::UnknownTx),
        ));
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_chain_source_that_will_not_answer_is_not_a_channel_either() {
        let (base, _asked, _stop) = serve(|_| None);
        let chain = esplora_chain_source(base, Arc::new(StderrLogger::new())).unwrap();
        let scid = scid_from_parts(HEIGHT, TX_INDEX, VOUT).unwrap();

        assert!(matches!(
            funding_output(&chain, scid).await,
            Err(UtxoLookupError::UnknownTx),
        ));
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn another_chain_is_refused_without_a_round_trip() {
        let (chain, _stop) = chain_serving_the_funding_transaction();
        let lookup = EsploraUtxoLookup::new(chain, Network::Regtest, Arc::new(StderrLogger::new()));
        let scid = scid_from_parts(HEIGHT, TX_INDEX, VOUT).unwrap();

        let answer = lookup.get_utxo(&ChainHash::using_genesis_block(Network::Bitcoin), scid);
        assert!(matches!(
            answer,
            UtxoResult::Sync(Err(UtxoLookupError::UnknownChain))
        ));
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn an_unattached_lookup_refuses_rather_than_believes() {
        let (chain, _stop) = chain_serving_the_funding_transaction();
        let lookup = EsploraUtxoLookup::new(chain, Network::Regtest, Arc::new(StderrLogger::new()));
        assert!(!lookup.is_attached());

        let scid = scid_from_parts(HEIGHT, TX_INDEX, VOUT).unwrap();
        let answer = lookup.get_utxo(&ChainHash::using_genesis_block(Network::Regtest), scid);
        assert!(matches!(
            answer,
            UtxoResult::Sync(Err(UtxoLookupError::UnknownTx))
        ));
    }
}
