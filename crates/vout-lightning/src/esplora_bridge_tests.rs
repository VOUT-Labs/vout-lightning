use super::*;
use bitcoin::block::Version;
use bitcoin::consensus::encode::serialize_hex;
use bitcoin::hashes::Hash;
use bitcoin::{CompactTarget, TxMerkleNode};
use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex};

#[derive(Default)]
struct Mock {
    routes: Mutex<HashMap<String, VecDeque<(u16, String)>>>,
    hits: Mutex<HashMap<String, usize>>,
    posted: Mutex<Vec<String>>,
}

impl Mock {
    fn serve(&self, path: &str, status: u16, body: impl Into<String>) {
        self.routes.lock().unwrap().entry(path.to_owned()).or_default().push_back((status, body.into()));
    }

    fn hits(&self, path: &str) -> usize {
        self.hits.lock().unwrap().get(path).copied().unwrap_or(0)
    }

    fn answer(&self, path: &str) -> (u16, String) {
        *self.hits.lock().unwrap().entry(path.to_owned()).or_default() += 1;
        let mut routes = self.routes.lock().unwrap();
        match routes.get_mut(path) {
            Some(queue) if queue.len() > 1 => queue.pop_front().unwrap(),
            Some(queue) => queue.front().cloned().unwrap(),
            None => (404, "not found".to_owned()),
        }
    }
}

async fn mock_esplora(mock: Arc<Mock>) -> String {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}/api/", listener.local_addr().unwrap());
    tokio::spawn(async move {
        loop {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mock = mock.clone();
            tokio::spawn(async move {
                let mut request = Vec::new();
                let mut chunk = [0u8; 4096];
                while !request.windows(4).any(|w| w == b"\r\n\r\n") {
                    let read = stream.read(&mut chunk).await.unwrap();
                    if read == 0 {
                        return;
                    }
                    request.extend_from_slice(&chunk[..read]);
                }
                let end = request.windows(4).position(|w| w == b"\r\n\r\n").unwrap() + 4;
                let head = String::from_utf8_lossy(&request[..end]).into_owned();
                let length = head
                    .lines()
                    .find_map(|line| line.to_ascii_lowercase().strip_prefix("content-length:").map(|v| v.trim().parse::<usize>().unwrap()))
                    .unwrap_or(0);
                while request.len() < end + length {
                    let read = stream.read(&mut chunk).await.unwrap();
                    request.extend_from_slice(&chunk[..read]);
                }
                let method = head.split_whitespace().next().unwrap_or_default().to_owned();
                let path = head.split_whitespace().nth(1).unwrap_or_default();
                let path = path.split('?').next().unwrap_or_default().trim_start_matches("/api").to_owned();
                if method == "POST" {
                    mock.posted.lock().unwrap().push(String::from_utf8_lossy(&request[end..end + length]).into_owned());
                }
                let (status, body) = mock.answer(&format!("{method} {path}"));
                let extra = if status == 429 { "Retry-After: 0\r\n" } else { "" };
                let reply = format!(
                    "HTTP/1.1 {status} X\r\n{extra}Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = stream.write_all(reply.as_bytes()).await;
            });
        }
    });
    base
}

async fn bridge(mock: &Arc<Mock>) -> EsploraBridge {
    let mut bridge = EsploraBridge::new(mock_esplora(mock.clone()).await).unwrap();
    bridge.backoff = Duration::from_millis(10);
    bridge
}

fn genesis(network: bitcoin::Network) -> String {
    bitcoin::constants::genesis_block(network).block_hash().to_string()
}

fn transaction(sats: u64) -> Transaction {
    Transaction {
        version: bitcoin::transaction::Version::TWO,
        lock_time: bitcoin::absolute::LockTime::ZERO,
        input: vec![bitcoin::TxIn::default()],
        output: vec![bitcoin::TxOut { value: bitcoin::Amount::from_sat(sats), script_pubkey: bitcoin::ScriptBuf::new() }],
    }
}

#[tokio::test]
async fn the_chain_is_checked_by_genesis_and_nothing_is_published_before() {
    let mock = Arc::new(Mock::default());
    mock.serve("GET /block-height/0", 200, genesis(bitcoin::Network::Testnet4));
    let bridge = bridge(&mock).await;
    let raw = serialize_hex(&transaction(1000));
    assert!(matches!(bridge.broadcast(&raw).await, Err(BridgeError::Rejected(_))));
    assert!(mock.posted.lock().unwrap().is_empty());
    assert!(bridge.require_chain(bitcoin::Network::Bitcoin).await.is_err(), "a Testnet4 Esplora is not Mainnet");
    bridge.require_chain(bitcoin::Network::Testnet4).await.unwrap();
    let txid = transaction(1000).compute_txid();
    mock.serve("POST /tx", 200, txid.to_string());
    assert_eq!(bridge.broadcast(&raw).await.unwrap(), txid);
    assert_eq!(mock.posted.lock().unwrap().as_slice(), [raw.clone()]);
    mock.routes.lock().unwrap().remove("POST /tx");
    mock.serve("POST /tx", 200, "00".repeat(32));
    assert!(matches!(bridge.broadcast(&raw).await, Err(BridgeError::Upstream(_))));
    mock.routes.lock().unwrap().remove("POST /tx");
    mock.serve("POST /tx", 400, "sendrawtransaction RPC error: bad-txns-inputs-missingorspent");
    assert_eq!(
        bridge.broadcast(&raw).await.unwrap_err(),
        BridgeError::Rejected("sendrawtransaction RPC error: bad-txns-inputs-missingorspent".to_owned())
    );
}

#[tokio::test]
async fn throttling_is_retried_after_retry_after_and_bounded() {
    let mock = Arc::new(Mock::default());
    mock.serve("GET /blocks/tip/height", 429, "");
    mock.serve("GET /blocks/tip/height", 503, "");
    mock.serve("GET /blocks/tip/height", 200, "120000");
    let bridge = bridge(&mock).await;
    assert_eq!(bridge.tip_height().await.unwrap(), 120_000);
    assert_eq!(mock.hits("GET /blocks/tip/height"), 3);
    mock.serve("GET /blocks/tip/hash", 429, "");
    assert!(matches!(bridge.tip_hash().await, Err(BridgeError::Upstream(_))));
    assert_eq!(mock.hits("GET /blocks/tip/hash"), MAX_ATTEMPTS as usize);
    assert_eq!(bridge.hash_at(999_999).await.unwrap_err(), BridgeError::NotFound);
    assert_eq!(mock.hits("GET /block-height/999999"), 1);
    let report = esplora_usage_report();
    assert!(report.starts_with("VOUT_LN stage=esplora_usage minutes=10 requests="), "{report}");
}

fn esplora_tx(txid: &str, outputs: &[(&str, u64)], height: Option<u64>) -> Value {
    json!({
        "txid": txid,
        "vout": outputs.iter().map(|(address, value)| json!({"scriptpubkey_address": address, "value": value})).collect::<Vec<_>>(),
        "status": match height {
            Some(height) => json!({"confirmed": true, "block_height": height}),
            None => json!({"confirmed": false}),
        },
    })
}

#[tokio::test]
async fn receipts_are_every_output_paid_to_the_address_with_its_depth_across_pages() {
    let mock = Arc::new(Mock::default());
    let address = "tb1qdeposit";
    let id = |n: usize| format!("{n:064x}");
    let mut first = vec![esplora_tx(&id(100), &[("tb1qother", 5), (address, 7000)], None)];
    for n in 0..25 {
        first.push(esplora_tx(&id(n), &[(address, 1000 + n as u64)], Some(1000 - n as u64)));
    }
    mock.serve(&format!("GET /address/{address}/txs"), 200, Value::Array(first).to_string());
    mock.serve(
        &format!("GET /address/{address}/txs/chain/{}", id(24)),
        200,
        json!([esplora_tx(&id(25), &[(address, 148_000), ("tb1qchange", 1)], Some(900))]).to_string(),
    );
    mock.serve("GET /blocks/tip/height", 200, "1005");
    let bridge = bridge(&mock).await;
    let receipts = bridge.receipts(address).await.unwrap();
    let receipts = receipts.as_array().unwrap();
    assert_eq!(receipts.len(), 27);
    assert_eq!(receipts[0], json!({"txid": id(100), "vout": 1, "value": 7000, "confirmations": 0}));
    assert_eq!(receipts[1], json!({"txid": id(0), "vout": 0, "value": 1000, "confirmations": 6}));
    assert_eq!(receipts[26], json!({"txid": id(25), "vout": 0, "value": 148_000, "confirmations": 106}));
    assert_eq!(mock.hits("GET /blocks/tip/height"), 1, "one tip read per address");

    mock.serve("GET /address/tb1qfresh/txs", 200, "[]");
    assert_eq!(bridge.receipts("tb1qfresh").await.unwrap(), json!([]));
    assert_eq!(mock.hits("GET /blocks/tip/height"), 1);
    assert_eq!(bridge.receipts("tb1q/../x").await.unwrap_err(), BridgeError::NotFound);
}

#[tokio::test]
async fn headers_transactions_and_proofs_are_checked_before_they_are_passed_on() {
    let mock = Arc::new(Mock::default());
    let paid = transaction(5000);
    let txids = vec![transaction(1).compute_txid(), paid.compute_txid()];
    let root = bitcoin::merkle_tree::calculate_root(txids.iter().copied()).unwrap();
    let header = Header {
        version: Version::from_consensus(0x2000_0000),
        prev_blockhash: BlockHash::all_zeros(),
        merkle_root: TxMerkleNode::from_raw_hash(root.to_raw_hash()),
        time: 1_700_000_000,
        bits: CompactTarget::from_consensus(0x1d00_ffff),
        nonce: 7,
    };
    let hash = header.block_hash();
    let other = BlockHash::from_byte_array([9; 32]);
    mock.serve(&format!("GET /block/{hash}/header"), 200, serialize_hex(&header));
    mock.serve(&format!("GET /block/{other}/header"), 200, serialize_hex(&header));
    let txid = paid.compute_txid();
    let stranger = transaction(1).compute_txid();
    mock.serve(&format!("GET /tx/{txid}/hex"), 200, serialize_hex(&paid));
    mock.serve(&format!("GET /tx/{stranger}/hex"), 200, serialize_hex(&paid));
    let proof = MerkleBlock::from_header_txids_with_predicate(&header, &txids, |t| *t == txid);
    mock.serve(&format!("GET /tx/{txid}/merkleblock-proof"), 200, serialize_hex(&proof));
    mock.serve(&format!("GET /tx/{stranger}/merkleblock-proof"), 200, serialize_hex(&proof));
    mock.serve("GET /fee-estimates", 200, r#"{"1":3.2,"2":2.0,"6":0.4,"144":0.1,"1008":0}"#);
    let bridge = bridge(&mock).await;

    assert_eq!(bridge.header(&hash).await.unwrap(), header);
    assert!(matches!(bridge.header(&other).await, Err(BridgeError::Upstream(_))));
    assert_eq!(bridge.raw_transaction(&txid).await.unwrap(), bitcoin::consensus::serialize(&paid));
    assert!(matches!(bridge.raw_transaction(&stranger).await, Err(BridgeError::Upstream(_))));
    assert_eq!(bridge.merkle_block(&txid).await.unwrap().header, header);
    assert!(matches!(bridge.merkle_block(&stranger).await, Err(BridgeError::Upstream(_))));
    let unconfirmed = transaction(2).compute_txid();
    assert_eq!(bridge.merkle_block(&unconfirmed).await.unwrap_err(), BridgeError::NotFound);
    assert_eq!(
        bridge.fee_estimates().await.unwrap(),
        json!({"1": 4.0, "2": 2.0, "6": 1.0, "144": 1.0, "1008": 1.0})
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn ldk_sync_reads_every_route_through_the_loopback_bridge() {
    let mock = Arc::new(Mock::default());
    let paid = transaction(5000);
    let txid = paid.compute_txid();
    let txids = vec![transaction(1).compute_txid(), txid];
    let root = bitcoin::merkle_tree::calculate_root(txids.iter().copied()).unwrap();
    let header = Header {
        version: Version::from_consensus(0x2000_0000),
        prev_blockhash: BlockHash::all_zeros(),
        merkle_root: TxMerkleNode::from_raw_hash(root.to_raw_hash()),
        time: 1_700_000_000,
        bits: CompactTarget::from_consensus(0x1d00_ffff),
        nonce: 7,
    };
    let hash = header.block_hash();
    let spender = Txid::from_byte_array([5; 32]);
    let status = json!({"confirmed": true, "block_height": 101, "block_hash": hash.to_string(), "block_time": 1_700_000_000});
    mock.serve("GET /block-height/0", 200, genesis(bitcoin::Network::Testnet4));
    mock.serve("GET /blocks/tip/hash", 429, "");
    mock.serve("GET /blocks/tip/hash", 200, hash.to_string());
    mock.serve(&format!("GET /block/{hash}/header"), 200, serialize_hex(&header));
    mock.serve(&format!("GET /block/{hash}/status"), 200, json!({"in_best_chain": true, "height": 101, "next_best": null}).to_string());
    mock.serve(&format!("GET /tx/{txid}/hex"), 200, serialize_hex(&paid));
    let proof = MerkleBlock::from_header_txids_with_predicate(&header, &txids, |t| *t == txid);
    mock.serve(&format!("GET /tx/{txid}/merkleblock-proof"), 200, serialize_hex(&proof));
    mock.serve(&format!("GET /tx/{txid}/status"), 200, status.to_string());
    mock.serve(
        &format!("GET /tx/{txid}/outspend/0"),
        200,
        json!({"spent": true, "txid": spender.to_string(), "vin": 0, "status": status}).to_string(),
    );
    mock.serve("GET /fee-estimates", 200, r#"{"1":3.2,"6":1.5,"144":1.0}"#);
    let bridge = Arc::new(bridge(&mock).await);
    bridge.require_chain(bitcoin::Network::Testnet4).await.unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(serve_esplora_from_esplora(bridge, listener));
    let sync = lightning_transaction_sync::EsploraSyncClient::new(base, Arc::new(crate::StderrLogger::new()));
    let esplora = sync.client();

    assert_eq!(esplora.get_tip_hash().await.expect("tip hash, after one 429"), hash);
    assert_eq!(esplora.get_header_by_hash(&hash).await.expect("header"), header);
    let block = esplora.get_block_status(&hash).await.expect("block status");
    assert!(block.in_best_chain);
    assert_eq!(block.height, Some(101));
    assert_eq!(esplora.get_tx(&txid).await.expect("raw").expect("known").compute_txid(), txid);
    let proof = esplora.get_merkle_block(&txid).await.expect("proof").expect("confirmed");
    assert_eq!(proof.header.block_hash(), hash);
    let tx_status = esplora.get_tx_status(&txid).await.expect("status");
    assert_eq!((tx_status.block_height, tx_status.block_hash), (Some(101), Some(hash)));
    let spend = esplora.get_output_status(&txid, 0).await.expect("outspend").expect("output exists");
    assert_eq!((spend.spent, spend.txid), (true, Some(spender)));
    let fees = esplora.get_fee_estimates().await.expect("fee estimates");
    assert_eq!(fees.get(&1), Some(&4.0));
    let unknown = Txid::from_byte_array([6; 32]);
    assert!(esplora.get_tx(&unknown).await.expect("a 404 is an answer").is_none());
}
