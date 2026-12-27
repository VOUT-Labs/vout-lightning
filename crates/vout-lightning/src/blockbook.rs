
use bitcoin::block::{Header, Version};
use bitcoin::consensus::encode::{deserialize, serialize_hex};
use bitcoin::hashes::Hash;
use bitcoin::{BlockHash, CompactTarget, MerkleBlock, Transaction, TxMerkleNode, Txid};
use serde_json::{Value, json};

use std::str::FromStr;
use std::time::Duration;

const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);
const MAX_REQUEST_BYTES: usize = 4096;
const MAX_TRANSACTION_HEX: usize = 800_000;
const MAX_ADDRESS_HISTORY: usize = 1000;
const LOCATE_RADIUS: u64 = 12;
const LOCATE_PARALLEL: usize = 8;
const MAX_LOCATED: usize = 1024;

const USAGE_REPORT: Duration = Duration::from_secs(10 * 60);
const USAGE_KINDS: [&str; 7] = ["status", "block_index", "block", "tx", "address", "estimatefee", "other"];
static USAGE: [std::sync::atomic::AtomicU64; 7] = [const { std::sync::atomic::AtomicU64::new(0) }; 7];

fn usage_kind(path: &str) -> usize {
    let kind = match path.split(['/', '?']).next().unwrap_or_default() {
        "" => "status",
        "block-index" => "block_index",
        "block" => "block",
        "tx" => "tx",
        "address" => "address",
        "estimatefee" => "estimatefee",
        _ => "other",
    };
    USAGE_KINDS.iter().position(|known| *known == kind).unwrap_or(USAGE_KINDS.len() - 1)
}

fn count_request(path: &str) {
    USAGE[usage_kind(path)].fetch_add(1, std::sync::atomic::Ordering::Relaxed);
}

fn usage_report() -> String {
    let counts: Vec<String> = USAGE_KINDS
        .iter()
        .zip(&USAGE)
        .map(|(kind, count)| format!("{kind}={}", count.swap(0, std::sync::atomic::Ordering::Relaxed)))
        .collect();
    format!("VOUT_LN stage=blockbook_usage minutes={} {}", USAGE_REPORT.as_secs() / 60, counts.join(" "))
}

#[derive(Debug, PartialEq, Eq)]
pub enum BridgeError {
    NotFound,
    Upstream(String),
    Rejected(String),
}

impl std::fmt::Display for BridgeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NotFound => write!(f, "not found"),
            Self::Upstream(why) | Self::Rejected(why) => write!(f, "{why}"),
        }
    }
}

fn upstream(why: impl Into<String>) -> BridgeError {
    BridgeError::Upstream(why.into())
}

pub fn header_from_blockbook(block: &Value) -> Result<Header, BridgeError> {
    let field = |name: &str| block.get(name).ok_or_else(|| upstream(format!("block lacks {name}")));
    let hash = BlockHash::from_str(field("hash")?.as_str().unwrap_or_default())
        .map_err(|_| upstream("block hash is malformed"))?;
    let version = field("version")?
        .as_i64()
        .and_then(|version| i32::try_from(version).ok())
        .ok_or_else(|| upstream("block version is malformed"))?;
    let prev_blockhash = match block.get("previousBlockHash").and_then(Value::as_str) {
        Some(previous) => {
            BlockHash::from_str(previous).map_err(|_| upstream("previous hash is malformed"))?
        },
        None => BlockHash::all_zeros(),
    };
    let merkle_root = TxMerkleNode::from_str(field("merkleRoot")?.as_str().unwrap_or_default())
        .map_err(|_| upstream("merkle root is malformed"))?;
    let time = field("time")?
        .as_u64()
        .and_then(|time| u32::try_from(time).ok())
        .ok_or_else(|| upstream("block time is malformed"))?;
    let bits = u32::from_str_radix(field("bits")?.as_str().unwrap_or_default(), 16)
        .map_err(|_| upstream("block bits are malformed"))?;
    let nonce = field("nonce")?
        .as_str()
        .and_then(|nonce| nonce.parse::<u32>().ok())
        .ok_or_else(|| upstream("block nonce is malformed"))?;
    let header = Header {
        version: Version::from_consensus(version),
        prev_blockhash,
        merkle_root,
        time,
        bits: CompactTarget::from_consensus(bits),
        nonce,
    };
    if header.block_hash() != hash {
        return Err(upstream("the rebuilt header does not hash to the block"));
    }
    Ok(header)
}

pub fn merkle_block_for(
    header: &Header,
    txids: &[Txid],
    target: Txid,
) -> Result<MerkleBlock, BridgeError> {
    if !txids.contains(&target) {
        return Err(upstream("the transaction is not in the block Blockbook named"));
    }
    let proof = MerkleBlock::from_header_txids_with_predicate(header, txids, |txid| *txid == target);
    let (mut matches, mut indexes) = (Vec::new(), Vec::new());
    proof
        .extract_matches(&mut matches, &mut indexes)
        .map_err(|_| upstream("the block's txids do not produce its merkle root"))?;
    if matches != [target] {
        return Err(upstream("the proof does not match exactly the transaction asked about"));
    }
    Ok(proof)
}

#[derive(Clone)]
struct Located {
    hash: BlockHash,
    height: u64,
    time: u32,
}

fn tx_status(located: Option<&Located>) -> Value {
    match located {
        None => json!({"confirmed": false}),
        Some(located) => json!({
            "confirmed": true,
            "block_height": located.height,
            "block_hash": located.hash.to_string(),
            "block_time": located.time,
        }),
    }
}

fn spending_input(candidate: &Value, txid: &Txid, vout: u32) -> Option<u64> {
    let wanted = txid.to_string();
    candidate.get("vin")?.as_array()?.iter().enumerate().find_map(|(index, input)| {
        let spends = input.get("txid").and_then(Value::as_str) == Some(wanted.as_str())
            && input.get("vout").and_then(Value::as_u64).unwrap_or(0) == u64::from(vout);
        spends.then_some(index as u64)
    })
}

fn describe(base: &str, error: reqwest::Error) -> String {
    let error = error.without_url();
    let mut text = error.to_string();
    let mut cause = std::error::Error::source(&error);
    while let Some(inner) = cause {
        text.push_str(": ");
        text.push_str(&inner.to_string());
        cause = inner.source();
    }
    let url = base.split_once("://").map_or(base, |(_, rest)| rest);
    for piece in url.split('/').filter(|piece| !piece.is_empty()) {
        text = text.replace(piece, "<blockbook>");
    }
    text
}

async fn fetch(client: &reqwest::Client, base: &str, path: &str) -> Result<Value, BridgeError> {
    match fetch_once(client, base, path).await {
        Err(BridgeError::Upstream(_)) => {
            tokio::time::sleep(Duration::from_secs(1)).await;
            fetch_once(client, base, path).await
        },
        answered => answered,
    }
}

async fn fetch_once(client: &reqwest::Client, base: &str, path: &str) -> Result<Value, BridgeError> {
    count_request(path);
    let response = client
        .get(format!("{base}/api/v2/{path}"))
        .send()
        .await
        .map_err(|error| upstream(format!("blockbook unreachable: {}", describe(base, error))))?;
    let status = response.status();
    let body: Value = response
        .json()
        .await
        .map_err(|error| upstream(format!("blockbook sent no JSON: {}", describe(base, error))))?;
    if status.is_success() {
        return Ok(body);
    }
    let error = body.get("error").and_then(Value::as_str).unwrap_or_default();
    if error.to_ascii_lowercase().contains("not found") {
        return Err(BridgeError::NotFound);
    }
    Err(upstream(format!("blockbook answered {status}")))
}

pub struct BlockbookBridge {
    base: String,
    client: reqwest::Client,
    verified: std::sync::atomic::AtomicBool,
    located: std::sync::Mutex<std::collections::HashMap<Txid, Located>>,
}

impl BlockbookBridge {
    pub fn new(base: impl Into<String>) -> Result<Self, BridgeError> {
        let client = crate::http::async_client().map_err(|_| upstream("no HTTP client"))?;
        Ok(Self {
            base: base.into().trim_end_matches('/').to_owned(),
            client,
            verified: std::sync::atomic::AtomicBool::new(false),
            located: std::sync::Mutex::new(std::collections::HashMap::new()),
        })
    }

    async fn get(&self, path: &str) -> Result<Value, BridgeError> {
        fetch(&self.client, &self.base, path).await
    }

    async fn block(&self, hash: &BlockHash, page: u64) -> Result<Value, BridgeError> {
        self.get(&format!("block/{hash}?page={page}")).await
    }

    pub async fn tip_hash(&self) -> Result<BlockHash, BridgeError> {
        let status = self.get("").await?;
        let height = status["blockbook"]["bestHeight"]
            .as_u64()
            .ok_or_else(|| upstream("blockbook reports no height"))?;
        self.hash_at(height).await
    }

    pub async fn require_chain(&self, network: bitcoin::Network) -> Result<(), BridgeError> {
        let genesis = bitcoin::constants::genesis_block(network).block_hash();
        let served = self.hash_at(0).await?;
        if served != genesis {
            return Err(upstream(format!(
                "blockbook serves the chain with genesis {served}, not {network}"
            )));
        }
        self.verified.store(true, std::sync::atomic::Ordering::SeqCst);
        Ok(())
    }

    pub async fn broadcast(&self, raw_hex: &str) -> Result<Txid, BridgeError> {
        if !self.verified.load(std::sync::atomic::Ordering::SeqCst) {
            return Err(BridgeError::Rejected(
                "the bridge publishes only after its chain is verified".to_owned(),
            ));
        }
        let raw_hex = raw_hex.trim();
        let transaction: Transaction = bitcoin::consensus::encode::deserialize_hex(raw_hex)
            .map_err(|_| BridgeError::Rejected("the body is not a transaction".to_owned()))?;
        let txid = transaction.compute_txid();
        count_request("sendtx/");
        let response = self
            .client
            .post(format!("{}/api/v2/sendtx/", self.base))
            .header("Content-Type", "text/plain")
            .body(raw_hex.to_owned())
            .send()
            .await
            .map_err(|error| upstream(format!("blockbook unreachable: {}", describe(&self.base, error))))?;
        let body: Value = response
            .json()
            .await
            .map_err(|error| upstream(format!("blockbook sent no JSON: {}", describe(&self.base, error))))?;
        match body.get("result").and_then(Value::as_str) {
            Some(answered) if answered == txid.to_string() => Ok(txid),
            Some(answered) => Err(upstream(format!("blockbook acknowledged {answered}, not {txid}"))),
            None => Err(BridgeError::Rejected(
                body.get("error").map(Value::to_string).unwrap_or_else(|| "no reason given".to_owned()),
            )),
        }
    }

    async fn hash_at(&self, height: u64) -> Result<BlockHash, BridgeError> {
        let index = self.get(&format!("block-index/{height}")).await?;
        BlockHash::from_str(index["blockHash"].as_str().unwrap_or_default())
            .map_err(|_| upstream("block index is malformed"))
    }

    pub async fn header(&self, hash: &BlockHash) -> Result<Header, BridgeError> {
        header_from_blockbook(&self.block(hash, 1).await?)
    }

    pub async fn block_status(&self, hash: &BlockHash) -> Result<Value, BridgeError> {
        let block = match self.block(hash, 1).await {
            Ok(block) => block,
            Err(BridgeError::NotFound) => return Ok(json!({"in_best_chain": false})),
            Err(error) => return Err(error),
        };
        let height = block["height"].as_u64().ok_or_else(|| upstream("block has no height"))?;
        let in_best_chain = self.hash_at(height).await? == *hash;
        Ok(json!({
            "in_best_chain": in_best_chain,
            "height": height,
            "next_best": if in_best_chain { block.get("nextBlockHash").cloned() } else { None },
        }))
    }

    pub async fn raw_transaction(&self, txid: &Txid) -> Result<Vec<u8>, BridgeError> {
        let tx = self.get(&format!("tx/{txid}")).await?;
        let raw = hex_bytes(tx["hex"].as_str().unwrap_or_default())
            .ok_or_else(|| upstream("transaction hex is malformed"))?;
        let decoded: Transaction =
            deserialize(&raw).map_err(|_| upstream("transaction does not decode"))?;
        if decoded.compute_txid() != *txid {
            return Err(upstream("the transaction does not hash to the txid asked for"));
        }
        Ok(raw)
    }

    pub async fn merkle_block(&self, txid: &Txid) -> Result<MerkleBlock, BridgeError> {
        let tx = self.get(&format!("tx/{txid}")).await?;
        let located = self.locate(txid, &tx).await?.ok_or(BridgeError::NotFound)?;
        let (header, txids, _) = self.block_txids(&located.hash).await?;
        merkle_block_for(&header, &txids, *txid)
    }

    async fn block_txids(&self, hash: &BlockHash) -> Result<(Header, Vec<Txid>, u64), BridgeError> {
        self.complete_block(self.block(hash, 1).await?).await
    }

    async fn complete_block(&self, first: Value) -> Result<(Header, Vec<Txid>, u64), BridgeError> {
        let header = header_from_blockbook(&first)?;
        let hash = header.block_hash();
        let height = first["height"].as_u64().ok_or_else(|| upstream("block has no height"))?;
        let pages = first["totalPages"].as_u64().unwrap_or(1);
        let expected = first["txCount"].as_u64().ok_or_else(|| upstream("block has no txCount"))?;
        let mut txids = collect_txids(&first)?;
        for page in 2..=pages {
            txids.extend(collect_txids(&self.block(&hash, page).await?)?);
        }
        if txids.len() as u64 != expected {
            return Err(upstream("blockbook listed a different number of transactions than the block has"));
        }
        Ok((header, txids, height))
    }

    async fn locate(&self, txid: &Txid, tx: &Value) -> Result<Option<Located>, BridgeError> {
        if tx.get("confirmations").and_then(Value::as_u64).unwrap_or(0) == 0 {
            return Ok(None);
        }
        let known = self.located.lock().map_err(|_| upstream("location cache poisoned"))?.get(txid).cloned();
        if let Some(known) = known {
            if self.hash_at(known.height).await? == known.hash {
                return Ok(Some(known));
            }
        }
        if let Ok(named) = BlockHash::from_str(tx["blockHash"].as_str().unwrap_or_default()) {
            match self.block_txids(&named).await {
                Ok((header, txids, height)) if txids.contains(txid) && self.hash_at(height).await? == named => {
                    return self.remember(txid, Located { hash: named, height, time: header.time });
                },
                Ok(_) | Err(BridgeError::NotFound) => {},
                Err(error) => return Err(error),
            }
        }
        let claimed = tx.get("blockHeight").and_then(Value::as_u64).unwrap_or(0);
        let tip = self.tip_height().await?;
        let heights: Vec<u64> = (1..=LOCATE_RADIUS)
            .flat_map(|distance| [claimed.checked_sub(distance), claimed.checked_add(distance)])
            .flatten()
            .filter(|height| *height <= tip)
            .collect();
        for batch in heights.chunks(LOCATE_PARALLEL) {
            let mut reads = tokio::task::JoinSet::new();
            for (order, height) in batch.iter().copied().enumerate() {
                let (client, base) = (self.client.clone(), self.base.clone());
                reads.spawn(async move { (order, fetch(&client, &base, &format!("block/{height}?page=1")).await) });
            }
            let mut firsts: Vec<Option<Value>> = vec![None; batch.len()];
            while let Some(read) = reads.join_next().await {
                let (order, first) = read.map_err(|_| upstream("a block read did not finish"))?;
                firsts[order] = Some(first?);
            }
            for (height, first) in batch.iter().zip(firsts.into_iter().flatten()) {
                let (header, txids, read_height) = self.complete_block(first).await?;
                if read_height != *height || !txids.contains(txid) {
                    continue;
                }
                eprintln!("VOUT_LN stage=blockbook_misattributed txid={txid} named={claimed} found={height}");
                return self.remember(txid, Located { hash: header.block_hash(), height: *height, time: header.time });
            }
        }
        eprintln!("VOUT_LN stage=blockbook_unlocated txid={txid}");
        Ok(None)
    }

    fn remember(&self, txid: &Txid, located: Located) -> Result<Option<Located>, BridgeError> {
        let mut cache = self.located.lock().map_err(|_| upstream("location cache poisoned"))?;
        if cache.len() >= MAX_LOCATED {
            cache.clear();
        }
        cache.insert(*txid, located.clone());
        Ok(Some(located))
    }

    pub async fn tip_height(&self) -> Result<u64, BridgeError> {
        let status = self.get("").await?;
        status["blockbook"]["bestHeight"].as_u64().ok_or_else(|| upstream("blockbook reports no height"))
    }

    pub async fn tx_status(&self, txid: &Txid) -> Result<Value, BridgeError> {
        let tx = self.get(&format!("tx/{txid}")).await?;
        Ok(tx_status(self.locate(txid, &tx).await?.as_ref()))
    }

    pub async fn fee_estimates(&self) -> Result<Value, BridgeError> {
        let mut estimates = serde_json::Map::new();
        for target in [1u64, 2, 3, 6, 12, 144, 1008] {
            let answer = self.get(&format!("estimatefee/{target}")).await?;
            let btc_per_kb: f64 = answer["result"]
                .as_str()
                .and_then(|rate| rate.parse().ok())
                .ok_or_else(|| upstream("fee estimate is malformed"))?;
            let sat_per_vb = (btc_per_kb * 100_000.0).ceil().max(1.0);
            estimates.insert(target.to_string(), json!(sat_per_vb));
        }
        Ok(Value::Object(estimates))
    }

    pub async fn receipts(&self, address: &str) -> Result<Value, BridgeError> {
        if address.is_empty() || !address.bytes().all(|byte| byte.is_ascii_alphanumeric()) {
            return Err(BridgeError::NotFound);
        }
        let history = self
            .get(&format!("address/{address}?details=txs&pageSize={MAX_ADDRESS_HISTORY}"))
            .await?;
        if history["totalPages"].as_u64().unwrap_or(1) > 1 {
            return Err(upstream("the address has too much history to be a deposit address"));
        }
        let mut receipts = Vec::new();
        for tx in history["transactions"].as_array().into_iter().flatten() {
            let confirmations = tx["confirmations"].as_u64().unwrap_or(0);
            for output in tx["vout"].as_array().into_iter().flatten() {
                let paid_here = output["addresses"]
                    .as_array()
                    .is_some_and(|addresses| addresses.iter().any(|known| known.as_str() == Some(address)));
                if !paid_here {
                    continue;
                }
                let value = output["value"]
                    .as_str()
                    .and_then(|value| value.parse::<u64>().ok())
                    .ok_or_else(|| upstream("an output's value is malformed"))?;
                receipts.push(json!({
                    "txid": tx["txid"],
                    "vout": output.get("n").and_then(Value::as_u64).unwrap_or(0),
                    "value": value,
                    "confirmations": confirmations,
                }));
            }
        }
        Ok(Value::Array(receipts))
    }

    pub async fn outspend(&self, txid: &Txid, vout: u32) -> Result<Value, BridgeError> {
        let tx = self.get(&format!("tx/{txid}")).await?;
        let output = tx["vout"]
            .as_array()
            .and_then(|outputs| {
                outputs.iter().find(|output| output.get("n").and_then(Value::as_u64).unwrap_or(0) == u64::from(vout))
            })
            .ok_or(BridgeError::NotFound)?;
        let claimed_spent = output.get("spent").and_then(Value::as_bool).unwrap_or(false);
        if output["hex"].as_str().is_some_and(|script| script.starts_with("6a")) {
            return Ok(json!({"spent": false}));
        }
        let Some(address) = output["addresses"]
            .as_array()
            .and_then(|a| a.first())
            .and_then(Value::as_str)
            .filter(|_| output["isAddress"].as_bool() != Some(false))
        else {
            return Err(upstream("the output has no address a spend can be found under"));
        };
        let history = self.get(&format!("address/{address}?details=txids&pageSize={MAX_ADDRESS_HISTORY}")).await?;
        if history["totalPages"].as_u64().unwrap_or(1) > 1 {
            return Err(upstream("the output's address has too much history to belong to a channel"));
        }
        for candidate in history["txids"].as_array().into_iter().flatten().filter_map(Value::as_str) {
            if candidate == txid.to_string() {
                continue;
            }
            let spender = self.get(&format!("tx/{candidate}")).await?;
            if let Some(input) = spending_input(&spender, txid, vout) {
                let spender_txid = Txid::from_str(candidate).map_err(|_| upstream("history lists a malformed txid"))?;
                return Ok(json!({
                    "spent": true,
                    "txid": candidate,
                    "vin": input,
                    "status": tx_status(self.locate(&spender_txid, &spender).await?.as_ref()),
                }));
            }
        }
        if claimed_spent {
            return Err(upstream("blockbook says the output is spent but no spender was found"));
        }
        Ok(json!({"spent": false}))
    }
}

fn collect_txids(block: &Value) -> Result<Vec<Txid>, BridgeError> {
    block["txs"]
        .as_array()
        .ok_or_else(|| upstream("block lists no transactions"))?
        .iter()
        .map(|tx| {
            Txid::from_str(tx["txid"].as_str().unwrap_or_default())
                .map_err(|_| upstream("block lists a malformed txid"))
        })
        .collect()
}

fn hex_bytes(hex: &str) -> Option<Vec<u8>> {
    if hex.len() % 2 != 0 {
        return None;
    }
    (0..hex.len()).step_by(2).map(|at| u8::from_str_radix(hex.get(at..at + 2)?, 16).ok()).collect()
}

enum Answer {
    Text(String),
    Json(Value),
    Bytes(Vec<u8>),
}

trait EsploraRoutes: Send + Sync + 'static {
    const SOURCE: &'static str;
    fn route(&self, path: &str) -> impl std::future::Future<Output = Result<Answer, BridgeError>> + Send;
    fn publish(&self, raw_hex: &str) -> impl std::future::Future<Output = Result<Txid, BridgeError>> + Send;
    fn usage_report() -> String;
}

impl EsploraRoutes for BlockbookBridge {
    const SOURCE: &'static str = "blockbook";

    async fn route(&self, path: &str) -> Result<Answer, BridgeError> {
        route(self, path).await
    }

    async fn publish(&self, raw_hex: &str) -> Result<Txid, BridgeError> {
        self.broadcast(raw_hex).await
    }

    fn usage_report() -> String {
        usage_report()
    }
}

async fn route(bridge: &BlockbookBridge, path: &str) -> Result<Answer, BridgeError> {
    let parts: Vec<&str> = path.trim_start_matches('/').split('/').collect();
    let txid = |raw: &str| Txid::from_str(raw).map_err(|_| BridgeError::NotFound);
    let hash = |raw: &str| BlockHash::from_str(raw).map_err(|_| BridgeError::NotFound);
    match parts.as_slice() {
        ["blocks", "tip", "hash"] => Ok(Answer::Text(bridge.tip_hash().await?.to_string())),
        ["blocks", "tip", "height"] => Ok(Answer::Text(bridge.tip_height().await?.to_string())),
        ["block-height", height] => {
            let height = height.parse::<u64>().map_err(|_| BridgeError::NotFound)?;
            Ok(Answer::Text(bridge.hash_at(height).await?.to_string()))
        },
        ["fee-estimates"] => Ok(Answer::Json(bridge.fee_estimates().await?)),
        ["tx", tx, "status"] => Ok(Answer::Json(bridge.tx_status(&txid(tx)?).await?)),
        ["tx", tx, "hex"] => {
            let raw = bridge.raw_transaction(&txid(tx)?).await?;
            Ok(Answer::Text(raw.iter().map(|byte| format!("{byte:02x}")).collect()))
        },
        ["block", block, "header"] => {
            Ok(Answer::Text(serialize_hex(&bridge.header(&hash(block)?).await?)))
        },
        ["block", block, "status"] => Ok(Answer::Json(bridge.block_status(&hash(block)?).await?)),
        ["tx", tx, "raw"] => Ok(Answer::Bytes(bridge.raw_transaction(&txid(tx)?).await?)),
        ["tx", tx, "merkleblock-proof"] => {
            Ok(Answer::Text(serialize_hex(&bridge.merkle_block(&txid(tx)?).await?)))
        },
        ["address", address, "receipts"] => Ok(Answer::Json(bridge.receipts(address).await?)),
        ["tx", tx, "outspend", vout] => {
            let vout = vout.parse::<u32>().map_err(|_| BridgeError::NotFound)?;
            Ok(Answer::Json(bridge.outspend(&txid(tx)?, vout).await?))
        },
        _ => Err(BridgeError::NotFound),
    }
}

pub async fn serve_esplora_from_blockbook(
    bridge: std::sync::Arc<BlockbookBridge>,
    listener: tokio::net::TcpListener,
) {
    serve_loopback(bridge, listener).await
}

async fn serve_loopback<B: EsploraRoutes>(bridge: std::sync::Arc<B>, listener: tokio::net::TcpListener) {
    tokio::spawn(async {
        let mut report = tokio::time::interval_at(tokio::time::Instant::now() + USAGE_REPORT, USAGE_REPORT);
        loop {
            report.tick().await;
            eprintln!("{}", B::usage_report());
        }
    });
    loop {
        let Ok((stream, _)) = listener.accept().await else {
            tokio::time::sleep(Duration::from_millis(100)).await;
            continue;
        };
        let bridge = bridge.clone();
        tokio::spawn(async move {
            let _ = tokio::time::timeout(REQUEST_TIMEOUT * 4, answer(bridge.as_ref(), stream)).await;
        });
    }
}

async fn answer<B: EsploraRoutes>(bridge: &B, mut stream: tokio::net::TcpStream) -> std::io::Result<()> {
    use tokio::io::AsyncReadExt;

    let mut request = Vec::with_capacity(512);
    let mut chunk = [0u8; 1024];
    while !request.windows(4).any(|window| window == b"\r\n\r\n") && request.len() < MAX_REQUEST_BYTES {
        let read = stream.read(&mut chunk).await?;
        if read == 0 {
            break;
        }
        request.extend_from_slice(&chunk[..read]);
    }
    let line = String::from_utf8_lossy(&request);
    let mut parts = line.split_whitespace();
    let method = parts.next().unwrap_or_default();
    let path = parts.next().unwrap_or_default();

    let answered = if method == "POST" && path == "/tx" {
        match read_body(&request, &mut stream).await? {
            Some(body) => bridge.publish(&String::from_utf8_lossy(&body)).await.map(|txid| Answer::Text(txid.to_string())),
            None => Err(BridgeError::Rejected("the body is missing or too large".to_owned())),
        }
    } else if method != "GET" {
        return respond(&mut stream, "405 Method Not Allowed", "text/plain", b"GET, or POST /tx".to_vec()).await;
    } else {
        bridge.route(path).await
    };
    let (status, kind, body) = match answered {
        Ok(Answer::Text(text)) => ("200 OK", "text/plain", text.into_bytes()),
        Ok(Answer::Json(value)) => ("200 OK", "application/json", value.to_string().into_bytes()),
        Ok(Answer::Bytes(bytes)) => ("200 OK", "application/octet-stream", bytes),
        Err(BridgeError::NotFound) => ("404 Not Found", "text/plain", b"not found".to_vec()),
        Err(BridgeError::Rejected(why)) => ("400 Bad Request", "text/plain", why.into_bytes()),
        Err(BridgeError::Upstream(why)) => {
            eprintln!("VOUT_LN stage={}_bridge_failed path={path} why={why}", B::SOURCE);
            ("502 Bad Gateway", "text/plain", why.into_bytes())
        },
    };
    respond(&mut stream, status, kind, body).await
}

async fn read_body(
    request: &[u8],
    stream: &mut tokio::net::TcpStream,
) -> std::io::Result<Option<Vec<u8>>> {
    use tokio::io::AsyncReadExt;

    let Some(end) = request.windows(4).position(|window| window == b"\r\n\r\n").map(|at| at + 4) else {
        return Ok(None);
    };
    let head = String::from_utf8_lossy(&request[..end]);
    let length = head.lines().find_map(|line| {
        let (name, value) = line.split_once(':')?;
        name.trim().eq_ignore_ascii_case("content-length").then(|| value.trim().parse::<usize>().ok())?
    });
    let Some(length) = length.filter(|length| (1..=MAX_TRANSACTION_HEX).contains(length)) else {
        return Ok(None);
    };
    let mut body = request[end..].to_vec();
    let mut chunk = [0u8; 8192];
    while body.len() < length {
        let read = stream.read(&mut chunk).await?;
        if read == 0 {
            return Ok(None);
        }
        body.extend_from_slice(&chunk[..read]);
    }
    body.truncate(length);
    Ok(Some(body))
}

async fn respond(
    stream: &mut tokio::net::TcpStream,
    status: &str,
    kind: &str,
    body: Vec<u8>,
) -> std::io::Result<()> {
    use tokio::io::AsyncWriteExt;
    let head = format!(
        "HTTP/1.1 {status}\r\nContent-Type: {kind}\r\nContent-Length: {}\r\n\
         Cache-Control: no-store\r\nConnection: close\r\n\r\n",
        body.len()
    );
    stream.write_all(&[head.into_bytes(), body].concat()).await?;
    stream.flush().await
}

#[path = "esplora_bridge.rs"]
mod esplora_bridge;
pub use esplora_bridge::*;

#[cfg(test)]
mod tests {
    use super::*;
    use bitcoin::consensus::encode::serialize;

    fn block_153552() -> Value {
        serde_json::from_str(include_str!("../tests/fixtures/blockbook-testnet4-block-153552.json"))
            .expect("fixture parses")
    }

    #[test]
    fn requests_are_counted_by_kind_and_a_report_starts_the_counts_again() {
        for (path, kind) in [
            ("", "status"),
            ("block-index/7", "block_index"),
            ("block/00ab?page=2", "block"),
            ("tx/00ab", "tx"),
            ("address/bc1q?details=txs&pageSize=1000", "address"),
            ("estimatefee/6", "estimatefee"),
            ("sendtx/", "other"),
            ("xpub/abc", "other"),
        ] {
            assert_eq!(USAGE_KINDS[usage_kind(path)], kind, "{path}");
        }
        count_request("address/bc1q");
        let report = usage_report();
        assert!(report.starts_with("VOUT_LN stage=blockbook_usage minutes=10 status="), "{report}");
        for kind in USAGE_KINDS {
            assert!(report.contains(&format!(" {kind}=")), "{report}");
        }
    }

    async fn fake_blockbook(
        acknowledges: std::sync::Arc<std::sync::Mutex<String>>,
        published: std::sync::Arc<std::sync::atomic::AtomicUsize>,
    ) -> String {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move {
            loop {
                let (mut stream, _) = listener.accept().await.unwrap();
                let (acknowledges, published) = (acknowledges.clone(), published.clone());
                tokio::spawn(async move {
                    let mut request = Vec::new();
                    let mut chunk = [0u8; 4096];
                    while !request.windows(4).any(|w| w == b"\r\n\r\n") {
                        let read = stream.read(&mut chunk).await.unwrap();
                        request.extend_from_slice(&chunk[..read]);
                    }
                    let head = String::from_utf8_lossy(&request).into_owned();
                    let body = if head.starts_with("POST /api/v2/sendtx/") {
                        published.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                        json!({"result": *acknowledges.lock().unwrap()})
                    } else if head.starts_with("GET /api/v2/block-index/0 ") {
                        let genesis = bitcoin::constants::genesis_block(bitcoin::Network::Testnet4);
                        json!({"blockHash": genesis.block_hash().to_string()})
                    } else {
                        json!({"error": "not found"})
                    }
                    .to_string();
                    let reply = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = stream.write_all(reply.as_bytes()).await;
                });
            }
        });
        base
    }

    async fn blockbook_with_op_return(txid: String) -> String {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move {
            loop {
                let (mut stream, _) = listener.accept().await.unwrap();
                let txid = txid.clone();
                tokio::spawn(async move {
                    let mut request = Vec::new();
                    let mut chunk = [0u8; 4096];
                    while !request.windows(4).any(|w| w == b"\r\n\r\n") {
                        let read = stream.read(&mut chunk).await.unwrap();
                        request.extend_from_slice(&chunk[..read]);
                    }
                    let head = String::from_utf8_lossy(&request).into_owned();
                    let (status, body) = if head.starts_with(&format!("GET /api/v2/tx/{txid} ")) {
                        ("200 OK", json!({"txid": txid, "vout": [{"value": "0", "hex": "6a20ab5a",
                            "addresses": ["OP_RETURN ab5a"], "isAddress": false}]}))
                    } else {
                        ("400 Bad Request", json!({"error": "not an address"}))
                    };
                    let body = body.to_string();
                    let reply = format!(
                        "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = stream.write_all(reply.as_bytes()).await;
                });
            }
        });
        base
    }

    #[tokio::test]
    async fn an_op_return_is_unspent_without_asking_about_its_pseudo_address() {
        let txid = some_transaction().compute_txid();
        let bridge = BlockbookBridge::new(blockbook_with_op_return(txid.to_string()).await).unwrap();
        assert_eq!(bridge.outspend(&txid, 0).await, Ok(json!({"spent": false})));
    }

    fn some_transaction() -> Transaction {
        Transaction {
            version: bitcoin::transaction::Version::TWO,
            lock_time: bitcoin::absolute::LockTime::ZERO,
            input: vec![bitcoin::TxIn::default()],
            output: vec![bitcoin::TxOut {
                value: bitcoin::Amount::from_sat(1_000),
                script_pubkey: bitcoin::ScriptBuf::new(),
            }],
        }
    }

    #[tokio::test]
    async fn a_broadcast_needs_a_verified_chain_and_its_own_txid_back() {
        let acknowledges = std::sync::Arc::new(std::sync::Mutex::new(String::new()));
        let published = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let bridge = BlockbookBridge::new(fake_blockbook(acknowledges.clone(), published.clone()).await).unwrap();
        let transaction = some_transaction();
        let raw = serialize_hex(&transaction);

        assert!(matches!(bridge.broadcast(&raw).await, Err(BridgeError::Rejected(_))));
        assert_eq!(published.load(std::sync::atomic::Ordering::SeqCst), 0, "nothing left before the chain check");

        assert!(bridge.require_chain(bitcoin::Network::Bitcoin).await.is_err());
        assert!(matches!(bridge.broadcast(&raw).await, Err(BridgeError::Rejected(_))), "a failed check verifies nothing");
        bridge.require_chain(bitcoin::Network::Testnet4).await.unwrap();

        *acknowledges.lock().unwrap() = "00".repeat(32);
        assert!(matches!(bridge.broadcast(&raw).await, Err(BridgeError::Upstream(_))), "another txid is not success");
        *acknowledges.lock().unwrap() = transaction.compute_txid().to_string();
        assert_eq!(bridge.broadcast(&raw).await, Ok(transaction.compute_txid()));
        assert!(matches!(bridge.broadcast("not hex").await, Err(BridgeError::Rejected(_))));
    }

    #[tokio::test]
    async fn post_tx_is_served_as_esplora_answers_it() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let transaction = some_transaction();
        let acknowledges = std::sync::Arc::new(std::sync::Mutex::new(transaction.compute_txid().to_string()));
        let published = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let bridge = BlockbookBridge::new(fake_blockbook(acknowledges, published).await).unwrap();
        bridge.require_chain(bitcoin::Network::Testnet4).await.unwrap();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        tokio::spawn(serve_esplora_from_blockbook(std::sync::Arc::new(bridge), listener));

        let raw = serialize_hex(&transaction);
        let mut stream = tokio::net::TcpStream::connect(address).await.unwrap();
        let request = format!(
            "POST /tx HTTP/1.1\r\nHost: {address}\r\nContent-Length: {}\r\n\r\n{raw}",
            raw.len()
        );
        stream.write_all(request.as_bytes()).await.unwrap();
        let mut answer = String::new();
        stream.read_to_string(&mut answer).await.unwrap();
        assert!(answer.starts_with("HTTP/1.1 200 OK"), "{answer}");
        assert!(answer.ends_with(&transaction.compute_txid().to_string()), "{answer}");
    }

    #[test]
    fn a_rebuilt_header_hashes_back_to_its_block() {
        let block = block_153552();
        let header = header_from_blockbook(&block).expect("the real block's fields rebuild it");
        assert_eq!(header.block_hash().to_string(), block["hash"].as_str().unwrap());
        assert_eq!(serialize(&header).len(), 80);
    }

    #[test]
    fn a_header_that_does_not_hash_to_its_block_is_refused() {
        let mut block = block_153552();
        block["nonce"] = json!("1");
        assert!(matches!(header_from_blockbook(&block), Err(BridgeError::Upstream(_))));
    }

    #[test]
    fn a_merkle_proof_from_the_real_block_proves_the_transaction_and_nothing_else() {
        let block = block_153552();
        let header = header_from_blockbook(&block).unwrap();
        let txids = collect_txids(&block).unwrap();
        let target = Txid::from_str("5a32767b37529d37b59e363e0a2be4c0d37e98e2e62242be89c66ea0c447e673").unwrap();
        let proof = merkle_block_for(&header, &txids, target).expect("proof builds");
        let decoded: MerkleBlock = deserialize(&serialize(&proof)).unwrap();
        let (mut matches, mut indexes) = (Vec::new(), Vec::new());
        decoded.extract_matches(&mut matches, &mut indexes).expect("root matches the header");
        assert_eq!(matches, vec![target]);
        assert_eq!(decoded.header, header);
    }

    #[test]
    fn a_txid_list_that_is_not_the_block_is_refused() {
        let block = block_153552();
        let header = header_from_blockbook(&block).unwrap();
        let mut txids = collect_txids(&block).unwrap();
        let target = txids[5];
        txids.pop();
        assert!(merkle_block_for(&header, &txids, target).is_err(), "a missing txid changes the root");
        let stranger = Txid::from_str("3bb7ef69a47a2dc31139659c0d0a03ac7bcfc02d217f0276dc4c400cfba6abb7").unwrap();
        assert!(merkle_block_for(&header, &collect_txids(&block).unwrap(), stranger).is_err());
    }

    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "reads the live Testnet4 Blockbook named by TESTNET_RPC"]
    async fn every_route_answers_from_the_live_testnet4_blockbook() {
        let bridge = std::sync::Arc::new(
            BlockbookBridge::new(std::env::var("TESTNET_RPC").expect("TESTNET_RPC is set")).unwrap(),
        );
        bridge.require_chain(bitcoin::Network::Testnet4).await.expect("the Blockbook serves Testnet4");
        assert!(bridge.require_chain(bitcoin::Network::Bitcoin).await.is_err());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(serve_esplora_from_blockbook(bridge, listener));
        let sync = lightning_transaction_sync::EsploraSyncClient::new(
            base,
            std::sync::Arc::new(crate::StderrLogger::new()),
        );
        let esplora = sync.client();

        let paid = Txid::from_str("5a32767b37529d37b59e363e0a2be4c0d37e98e2e62242be89c66ea0c447e673").unwrap();
        let block = BlockHash::from_str("00000000000000014ad21434a257e7e86e3b3e06b0ea854d9fb932ff60995a03").unwrap();

        let tip = esplora.get_tip_hash().await.expect("tip hash");
        let header = esplora.get_header_by_hash(&tip).await.expect("tip header");
        assert_eq!(header.block_hash(), tip);
        let status = esplora.get_block_status(&block).await.expect("block status");
        assert!(status.in_best_chain);
        assert_eq!(status.height, Some(153552));
        let proof = esplora.get_merkle_block(&paid).await.expect("proof").expect("confirmed");
        assert_eq!(proof.header.block_hash(), block);
        let tx = esplora.get_tx(&paid).await.expect("raw").expect("known");
        assert_eq!(tx.compute_txid(), paid);
        let spent = esplora.get_output_status(&paid, 0).await.expect("outspend").expect("output exists");
        assert!(spent.spent);
        assert_eq!(
            spent.txid.map(|txid| txid.to_string()).as_deref(),
            Some("3bb7ef69a47a2dc31139659c0d0a03ac7bcfc02d217f0276dc4c400cfba6abb7")
        );
        let unconfirmed_or_not = esplora.get_merkle_block(&spent.txid.unwrap()).await.expect("proof query");
        let spender_status = esplora.get_tx_status(&spent.txid.unwrap()).await.expect("status");
        assert_eq!(unconfirmed_or_not.is_some(), spender_status.confirmed);
        let close = Txid::from_str("6b6e5ff7312263ffd2f6ab694b6e4d37709e57c4d1520ec5c3876bb927f2361c").unwrap();
        let proof = esplora.get_merkle_block(&close).await.expect("proof").expect("confirmed");
        let status = esplora.get_tx_status(&close).await.expect("status");
        assert_eq!((status.block_height, status.block_hash), (Some(153617), Some(proof.header.block_hash())));
        let fees = esplora.get_fee_estimates().await.expect("fee estimates");
        assert!(fees.values().all(|rate| *rate >= 1.0));
    }

    async fn blockbook_serving(routes: std::collections::HashMap<String, Value>) -> String {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let routes = std::sync::Arc::new(routes);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move {
            loop {
                let (mut stream, _) = listener.accept().await.unwrap();
                let routes = routes.clone();
                tokio::spawn(async move {
                    let mut request = Vec::new();
                    let mut chunk = [0u8; 4096];
                    while !request.windows(4).any(|w| w == b"\r\n\r\n") {
                        let read = stream.read(&mut chunk).await.unwrap();
                        request.extend_from_slice(&chunk[..read]);
                    }
                    let head = String::from_utf8_lossy(&request).into_owned();
                    let path = head.split_whitespace().nth(1).unwrap_or_default();
                    let path = path.split('?').next().unwrap_or_default();
                    let (status, body) = match routes.get(path) {
                        Some(body) => ("200 OK", body.to_string()),
                        None => ("400 Bad Request", json!({"error": "not found"}).to_string()),
                    };
                    let reply = format!(
                        "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = stream.write_all(reply.as_bytes()).await;
                });
            }
        });
        base
    }

    #[tokio::test]
    async fn a_transaction_is_located_in_the_block_that_contains_it_not_the_one_blockbook_names() {
        let txid = |byte: u8| Txid::from_byte_array([byte; 32]);
        let (moved, lost) = (txid(0xAA), txid(0xBB));
        let mut routes = std::collections::HashMap::new();
        let mut previous = BlockHash::all_zeros();
        let mut hashes = Vec::new();
        for height in 94u64..=108 {
            let mut txids = vec![txid(height as u8)];
            if height == 101 {
                txids.push(moved);
            }
            let root = bitcoin::merkle_tree::calculate_root(txids.iter().copied()).unwrap();
            let header = Header {
                version: Version::from_consensus(0x2000_0000),
                prev_blockhash: previous,
                merkle_root: TxMerkleNode::from_raw_hash(root.to_raw_hash()),
                time: 1_700_000_000 + height as u32,
                bits: CompactTarget::from_consensus(0x1d00_ffff),
                nonce: height as u32,
            };
            let hash = header.block_hash();
            let block = json!({
                "hash": hash.to_string(), "height": height, "version": 0x2000_0000,
                "previousBlockHash": previous.to_string(), "merkleRoot": header.merkle_root.to_string(),
                "time": header.time, "bits": "1d00ffff", "nonce": height.to_string(),
                "txCount": txids.len(), "totalPages": 1,
                "txs": txids.iter().map(|txid| json!({"txid": txid.to_string()})).collect::<Vec<_>>(),
            });
            routes.insert(format!("/api/v2/block/{hash}"), block.clone());
            routes.insert(format!("/api/v2/block/{height}"), block);
            routes.insert(format!("/api/v2/block-index/{height}"), json!({"blockHash": hash.to_string()}));
            hashes.push(hash);
            previous = hash;
        }
        routes.insert("/api/v2/".to_owned(), json!({"blockbook": {"bestHeight": 108}}));
        let named = json!({"confirmations": 2, "blockHeight": 107, "blockHash": hashes[13].to_string()});
        routes.insert(format!("/api/v2/tx/{moved}"), named.clone());
        routes.insert(format!("/api/v2/tx/{lost}"), named);
        let bridge = BlockbookBridge::new(blockbook_serving(routes).await).unwrap();

        let proof = bridge.merkle_block(&moved).await.expect("the transaction is found where it is");
        assert_eq!(proof.header.block_hash(), hashes[7]);
        let status = bridge.tx_status(&moved).await.unwrap();
        assert_eq!(status["block_hash"], json!(hashes[7].to_string()));
        assert_eq!(status["block_height"], json!(101));

        assert_eq!(bridge.merkle_block(&lost).await.unwrap_err(), BridgeError::NotFound);
        assert_eq!(bridge.tx_status(&lost).await.unwrap(), json!({"confirmed": false}));
    }

    #[test]
    fn a_spend_is_read_from_the_spenders_inputs_with_blockbooks_omitted_zero_vout() {
        let spent = Txid::from_str("5a32767b37529d37b59e363e0a2be4c0d37e98e2e62242be89c66ea0c447e673").unwrap();
        let spender = json!({"vin": [{"txid": spent.to_string()}]});
        assert_eq!(spending_input(&spender, &spent, 0), Some(0));
        assert_eq!(spending_input(&spender, &spent, 1), None);
        let second = json!({"vin": [{"txid": "00".repeat(32), "vout": 1}, {"txid": spent.to_string(), "vout": 1}]});
        assert_eq!(spending_input(&second, &spent, 1), Some(1));
    }
}
