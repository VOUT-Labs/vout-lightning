
use super::{Answer, BridgeError, EsploraRoutes, MAX_ADDRESS_HISTORY, MAX_TRANSACTION_HEX, USAGE_REPORT, hex_bytes, upstream};
use bitcoin::block::Header;
use bitcoin::consensus::encode::deserialize;
use bitcoin::{BlockHash, MerkleBlock, Transaction, Txid};
use serde_json::{Value, json};

use std::str::FromStr;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Duration;

const MAX_ATTEMPTS: u32 = 4;
const MAX_RETRY_AFTER: Duration = Duration::from_secs(10);
const MAX_IN_FLIGHT: usize = 2;
const CONFIRMED_PAGE: usize = 25;

static REQUESTS: AtomicU64 = AtomicU64::new(0);
static THROTTLED: AtomicU64 = AtomicU64::new(0);
static RETRIED: AtomicU64 = AtomicU64::new(0);

fn esplora_usage_report() -> String {
    format!(
        "VOUT_LN stage=esplora_usage minutes={} requests={} throttled={} retried={}",
        USAGE_REPORT.as_secs() / 60,
        REQUESTS.swap(0, Ordering::Relaxed),
        THROTTLED.swap(0, Ordering::Relaxed),
        RETRIED.swap(0, Ordering::Relaxed),
    )
}

enum Failure {
    Again(String, Option<Duration>),
    Final(BridgeError),
}

fn describe(error: reqwest::Error) -> String {
    let error = error.without_url();
    let mut text = error.to_string();
    let mut cause = std::error::Error::source(&error);
    while let Some(inner) = cause {
        text.push_str(": ");
        text.push_str(&inner.to_string());
        cause = inner.source();
    }
    text
}

fn confirmed_tail(txs: &[Value]) -> (usize, Option<String>) {
    let confirmed: Vec<&Value> = txs.iter().filter(|tx| tx["status"]["confirmed"] == true).collect();
    (confirmed.len(), confirmed.last().and_then(|tx| tx["txid"].as_str()).map(str::to_owned))
}

pub struct EsploraBridge {
    base: String,
    client: reqwest::Client,
    verified: AtomicBool,
    in_flight: tokio::sync::Semaphore,
    backoff: Duration,
}

impl EsploraBridge {
    pub fn new(base: impl Into<String>) -> Result<Self, BridgeError> {
        let client = crate::http::async_client().map_err(|_| upstream("no HTTP client"))?;
        Ok(Self {
            base: base.into().trim_end_matches('/').to_owned(),
            client,
            verified: AtomicBool::new(false),
            in_flight: tokio::sync::Semaphore::new(MAX_IN_FLIGHT),
            backoff: Duration::from_secs(1),
        })
    }

    async fn call(&self, path: &str, body: Option<&str>) -> Result<String, BridgeError> {
        let mut attempt = 1;
        loop {
            match self.call_once(path, body).await {
                Ok(text) => return Ok(text),
                Err(Failure::Final(error)) => return Err(error),
                Err(Failure::Again(why, _)) if attempt >= MAX_ATTEMPTS => return Err(upstream(why)),
                Err(Failure::Again(_, after)) => {
                    RETRIED.fetch_add(1, Ordering::Relaxed);
                    let wait = after.unwrap_or(self.backoff * 2u32.pow(attempt - 1)).min(MAX_RETRY_AFTER);
                    tokio::time::sleep(wait).await;
                    attempt += 1;
                },
            }
        }
    }

    async fn call_once(&self, path: &str, body: Option<&str>) -> Result<String, Failure> {
        let _permit = self.in_flight.acquire().await.map_err(|_| Failure::Final(upstream("bridge closed")))?;
        REQUESTS.fetch_add(1, Ordering::Relaxed);
        let url = format!("{}/{path}", self.base);
        let request = match body {
            Some(body) => self.client.post(url).header("Content-Type", "text/plain").body(body.to_owned()),
            None => self.client.get(url),
        };
        let response = request
            .send()
            .await
            .map_err(|error| Failure::Again(format!("esplora unreachable: {}", describe(error)), None))?;
        let status = response.status();
        if status == reqwest::StatusCode::TOO_MANY_REQUESTS {
            THROTTLED.fetch_add(1, Ordering::Relaxed);
            let after = response
                .headers()
                .get(reqwest::header::RETRY_AFTER)
                .and_then(|value| value.to_str().ok())
                .and_then(|value| value.trim().parse::<u64>().ok())
                .map(Duration::from_secs);
            return Err(Failure::Again("esplora is rate limiting".to_owned(), after));
        }
        if status.is_server_error() {
            return Err(Failure::Again(format!("esplora answered {status}"), None));
        }
        let text = response
            .text()
            .await
            .map_err(|error| Failure::Again(format!("esplora sent no body: {}", describe(error)), None))?;
        if status.is_success() {
            Ok(text)
        } else if status == reqwest::StatusCode::NOT_FOUND {
            Err(Failure::Final(BridgeError::NotFound))
        } else if body.is_some() {
            Err(Failure::Final(BridgeError::Rejected(text.chars().take(512).collect())))
        } else {
            Err(Failure::Final(upstream(format!("esplora answered {status}"))))
        }
    }

    async fn get(&self, path: &str) -> Result<String, BridgeError> {
        self.call(path, None).await
    }

    async fn get_json(&self, path: &str) -> Result<Value, BridgeError> {
        serde_json::from_str(&self.get(path).await?).map_err(|_| upstream("esplora sent no JSON"))
    }

    pub async fn require_chain(&self, network: bitcoin::Network) -> Result<(), BridgeError> {
        let genesis = bitcoin::constants::genesis_block(network).block_hash();
        let served = self.hash_at(0).await?;
        if served != genesis {
            return Err(upstream(format!("esplora serves the chain with genesis {served}, not {network}")));
        }
        self.verified.store(true, Ordering::SeqCst);
        Ok(())
    }

    pub async fn tip_hash(&self) -> Result<BlockHash, BridgeError> {
        BlockHash::from_str(self.get("blocks/tip/hash").await?.trim()).map_err(|_| upstream("tip hash is malformed"))
    }

    pub async fn tip_height(&self) -> Result<u64, BridgeError> {
        self.get("blocks/tip/height").await?.trim().parse().map_err(|_| upstream("tip height is malformed"))
    }

    async fn hash_at(&self, height: u64) -> Result<BlockHash, BridgeError> {
        BlockHash::from_str(self.get(&format!("block-height/{height}")).await?.trim())
            .map_err(|_| upstream("block hash is malformed"))
    }

    pub async fn header(&self, hash: &BlockHash) -> Result<Header, BridgeError> {
        let raw = hex_bytes(self.get(&format!("block/{hash}/header")).await?.trim())
            .ok_or_else(|| upstream("header hex is malformed"))?;
        let header: Header = deserialize(&raw).map_err(|_| upstream("header does not decode"))?;
        if header.block_hash() != *hash {
            return Err(upstream("the header does not hash to the block asked for"));
        }
        Ok(header)
    }

    pub async fn block_status(&self, hash: &BlockHash) -> Result<Value, BridgeError> {
        let status = match self.get_json(&format!("block/{hash}/status")).await {
            Ok(status) => status,
            Err(BridgeError::NotFound) => return Ok(json!({"in_best_chain": false})),
            Err(error) => return Err(error),
        };
        if !status["in_best_chain"].is_boolean() {
            return Err(upstream("block status is malformed"));
        }
        Ok(status)
    }

    pub async fn raw_transaction(&self, txid: &Txid) -> Result<Vec<u8>, BridgeError> {
        let hex = self.get(&format!("tx/{txid}/hex")).await?;
        let hex = hex.trim();
        if hex.len() > MAX_TRANSACTION_HEX {
            return Err(upstream("transaction is larger than any standard one"));
        }
        let raw = hex_bytes(hex).ok_or_else(|| upstream("transaction hex is malformed"))?;
        let decoded: Transaction = deserialize(&raw).map_err(|_| upstream("transaction does not decode"))?;
        if decoded.compute_txid() != *txid {
            return Err(upstream("the transaction does not hash to the txid asked for"));
        }
        Ok(raw)
    }

    pub async fn merkle_block(&self, txid: &Txid) -> Result<MerkleBlock, BridgeError> {
        let raw = hex_bytes(self.get(&format!("tx/{txid}/merkleblock-proof")).await?.trim())
            .ok_or_else(|| upstream("proof hex is malformed"))?;
        let proof: MerkleBlock = deserialize(&raw).map_err(|_| upstream("proof does not decode"))?;
        let (mut matches, mut indexes) = (Vec::new(), Vec::new());
        proof
            .txn
            .extract_matches(&mut matches, &mut indexes)
            .map_err(|_| upstream("the proof does not produce a merkle root"))?;
        if matches != [*txid] {
            return Err(upstream("the proof does not match exactly the transaction asked about"));
        }
        Ok(proof)
    }

    pub async fn tx_status(&self, txid: &Txid) -> Result<Value, BridgeError> {
        let status = self.get_json(&format!("tx/{txid}/status")).await?;
        if !status["confirmed"].is_boolean() {
            return Err(upstream("transaction status is malformed"));
        }
        Ok(status)
    }

    pub async fn outspend(&self, txid: &Txid, vout: u32) -> Result<Value, BridgeError> {
        let spend = self.get_json(&format!("tx/{txid}/outspend/{vout}")).await?;
        if !spend["spent"].is_boolean() {
            return Err(upstream("outspend is malformed"));
        }
        Ok(spend)
    }

    pub async fn fee_estimates(&self) -> Result<Value, BridgeError> {
        let answered = self.get_json("fee-estimates").await?;
        let mut estimates = serde_json::Map::new();
        for (target, rate) in answered.as_object().ok_or_else(|| upstream("fee estimates are malformed"))? {
            let (Ok(_), Some(rate)) = (target.parse::<u16>(), rate.as_f64()) else {
                return Err(upstream("fee estimates are malformed"));
            };
            estimates.insert(target.clone(), json!(rate.ceil().max(1.0)));
        }
        if estimates.is_empty() {
            return Err(upstream("esplora has no fee estimates"));
        }
        Ok(Value::Object(estimates))
    }

    pub async fn receipts(&self, address: &str) -> Result<Value, BridgeError> {
        if address.is_empty() || !address.bytes().all(|byte| byte.is_ascii_alphanumeric()) {
            return Err(BridgeError::NotFound);
        }
        let page = |value: Value| match value {
            Value::Array(txs) => Ok(txs),
            _ => Err(upstream("address history is malformed")),
        };
        let mut history = page(self.get_json(&format!("address/{address}/txs")).await?)?;
        let (mut count, mut last) = confirmed_tail(&history);
        while count >= CONFIRMED_PAGE {
            if history.len() > MAX_ADDRESS_HISTORY {
                return Err(upstream("the address has too much history to be a deposit address"));
            }
            let after = last.ok_or_else(|| upstream("address history is malformed"))?;
            let more = page(self.get_json(&format!("address/{address}/txs/chain/{after}")).await?)?;
            (count, last) = confirmed_tail(&more);
            history.extend(more);
        }
        let tip = match history.iter().any(|tx| tx["status"]["confirmed"] == true) {
            true => Some(self.tip_height().await?),
            false => None,
        };
        let mut receipts = Vec::new();
        for tx in &history {
            let confirmations = match (tx["status"]["confirmed"] == true, tip) {
                (true, Some(tip)) => {
                    let height = tx["status"]["block_height"]
                        .as_u64()
                        .ok_or_else(|| upstream("a confirmed transaction has no height"))?;
                    tip.checked_sub(height).map_or(1, |depth| depth + 1)
                },
                _ => 0,
            };
            for (index, output) in tx["vout"].as_array().into_iter().flatten().enumerate() {
                if output["scriptpubkey_address"].as_str() != Some(address) {
                    continue;
                }
                let value = output["value"].as_u64().ok_or_else(|| upstream("an output's value is malformed"))?;
                receipts.push(json!({
                    "txid": tx["txid"],
                    "vout": index,
                    "value": value,
                    "confirmations": confirmations,
                }));
            }
        }
        Ok(Value::Array(receipts))
    }

    pub async fn broadcast(&self, raw_hex: &str) -> Result<Txid, BridgeError> {
        if !self.verified.load(Ordering::SeqCst) {
            return Err(BridgeError::Rejected("the bridge publishes only after its chain is verified".to_owned()));
        }
        let raw_hex = raw_hex.trim();
        let transaction: Transaction = bitcoin::consensus::encode::deserialize_hex(raw_hex)
            .map_err(|_| BridgeError::Rejected("the body is not a transaction".to_owned()))?;
        let txid = transaction.compute_txid();
        let answered = self.call("tx", Some(raw_hex)).await?;
        if answered.trim() != txid.to_string() {
            return Err(upstream(format!("esplora acknowledged {}, not {txid}", answered.trim())));
        }
        Ok(txid)
    }

    async fn answer_path(&self, path: &str) -> Result<Answer, BridgeError> {
        let parts: Vec<&str> = path.trim_start_matches('/').split('/').collect();
        let txid = |raw: &str| Txid::from_str(raw).map_err(|_| BridgeError::NotFound);
        let hash = |raw: &str| BlockHash::from_str(raw).map_err(|_| BridgeError::NotFound);
        let hex = |raw: Vec<u8>| raw.iter().map(|byte| format!("{byte:02x}")).collect::<String>();
        match parts.as_slice() {
            ["blocks", "tip", "hash"] => Ok(Answer::Text(self.tip_hash().await?.to_string())),
            ["blocks", "tip", "height"] => Ok(Answer::Text(self.tip_height().await?.to_string())),
            ["block-height", height] => {
                let height = height.parse::<u64>().map_err(|_| BridgeError::NotFound)?;
                Ok(Answer::Text(self.hash_at(height).await?.to_string()))
            },
            ["fee-estimates"] => Ok(Answer::Json(self.fee_estimates().await?)),
            ["tx", tx, "status"] => Ok(Answer::Json(self.tx_status(&txid(tx)?).await?)),
            ["tx", tx, "hex"] => Ok(Answer::Text(hex(self.raw_transaction(&txid(tx)?).await?))),
            ["tx", tx, "raw"] => Ok(Answer::Bytes(self.raw_transaction(&txid(tx)?).await?)),
            ["block", block, "header"] => Ok(Answer::Text(bitcoin::consensus::encode::serialize_hex(
                &self.header(&hash(block)?).await?,
            ))),
            ["block", block, "status"] => Ok(Answer::Json(self.block_status(&hash(block)?).await?)),
            ["tx", tx, "merkleblock-proof"] => Ok(Answer::Text(bitcoin::consensus::encode::serialize_hex(
                &self.merkle_block(&txid(tx)?).await?,
            ))),
            ["address", address, "receipts"] => Ok(Answer::Json(self.receipts(address).await?)),
            ["tx", tx, "outspend", vout] => {
                let vout = vout.parse::<u32>().map_err(|_| BridgeError::NotFound)?;
                Ok(Answer::Json(self.outspend(&txid(tx)?, vout).await?))
            },
            _ => Err(BridgeError::NotFound),
        }
    }
}

impl EsploraRoutes for EsploraBridge {
    const SOURCE: &'static str = "esplora";

    async fn route(&self, path: &str) -> Result<Answer, BridgeError> {
        self.answer_path(path).await
    }

    async fn publish(&self, raw_hex: &str) -> Result<Txid, BridgeError> {
        self.broadcast(raw_hex).await
    }

    fn usage_report() -> String {
        esplora_usage_report()
    }
}

pub async fn serve_esplora_from_esplora(bridge: std::sync::Arc<EsploraBridge>, listener: tokio::net::TcpListener) {
    super::serve_loopback(bridge, listener).await
}

#[cfg(test)]
#[path = "esplora_bridge_tests.rs"]
mod tests;
