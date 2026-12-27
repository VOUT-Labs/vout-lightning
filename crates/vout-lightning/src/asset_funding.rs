
use std::collections::{BTreeMap, HashMap};
use std::fmt;
use std::future::Future;

use bitcoin::OutPoint;
use lightning::ln::channelmanager::AChannelManager;
use lightning::ln::msgs::AssetChannelOpen;
use lightning::ln::types::ChannelId;
use serde_json::Value;
use vout_runes::RuneId;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IndexedOutput {
    pub runes: BTreeMap<RuneId, u128>,
    pub inscriptions: usize,
}

impl fmt::Display for IndexedOutput {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "runes {:?} and {} inscriptions",
            self.runes, self.inscriptions
        )
    }
}

pub trait RuneOutputSource {
    fn name(&self) -> &str;

    fn output(
        &self,
        outpoint: OutPoint,
    ) -> impl Future<Output = Result<Option<IndexedOutput>, String>> + Send;
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FundingVerdict {
    Verified,
    Wrong(String),
    Unknown(String),
}

pub async fn verify_funding(
    ours: &impl RuneOutputSource,
    second: &impl RuneOutputSource,
    outpoint: OutPoint,
    asset_open: &AssetChannelOpen,
) -> FundingVerdict {
    let Some(id) = asset_open
        .rune_id()
        .and_then(|(block, tx)| RuneId::new(block, tx))
    else {
        return FundingVerdict::Wrong("the channel's asset is not a rune".to_owned());
    };
    let expected = IndexedOutput {
        runes: BTreeMap::from([(id, u128::from(asset_open.funding_asset_amount))]),
        inscriptions: 0,
    };
    match ours.output(outpoint).await {
        Ok(Some(output)) if output == expected => {}
        Ok(Some(output)) => {
            return FundingVerdict::Wrong(format!(
                "{} reports {output}, expected {expected}",
                ours.name()
            ));
        }
        Ok(None) => {
            return FundingVerdict::Unknown(format!("{} has not indexed it", ours.name()));
        }
        Err(error) => return FundingVerdict::Unknown(format!("{}: {error}", ours.name())),
    }
    match second.output(outpoint).await {
        Ok(Some(output)) if output == expected => FundingVerdict::Verified,
        Ok(Some(output)) => FundingVerdict::Unknown(format!(
            "{} reports {output}, {} reports {expected}",
            second.name(),
            ours.name()
        )),
        Ok(None) => FundingVerdict::Unknown(format!("{} has not indexed it", second.name())),
        Err(error) => FundingVerdict::Unknown(format!("{}: {error}", second.name())),
    }
}

pub async fn settle_asset_funding(
    manager: &impl AChannelManager,
    ours: &impl RuneOutputSource,
    second: &impl RuneOutputSource,
) -> Vec<(ChannelId, FundingVerdict)> {
    let manager = manager.get_cm();
    let channels: HashMap<_, _> = manager
        .list_channels()
        .into_iter()
        .map(|channel| {
            let confirmed = channel.confirmations.unwrap_or(0) > 0;
            (
                channel.channel_id,
                (channel.counterparty.node_id, confirmed),
            )
        })
        .collect();
    let mut verdicts = Vec::new();
    for channel in manager.asset_channels() {
        let (false, Some(funding_txo), Some(&(counterparty, true))) = (
            channel.funding_verified,
            channel.funding_txo,
            channels.get(&channel.channel_id),
        ) else {
            continue;
        };
        let outpoint = funding_txo.into_bitcoin_outpoint();
        let mut verdict = verify_funding(ours, second, outpoint, &channel.asset_open).await;
        match &verdict {
            FundingVerdict::Verified => {
                if let Err(error) =
                    manager.confirm_asset_funding(&counterparty, &channel.channel_id)
                {
                    verdict = FundingVerdict::Unknown(format!("not recorded: {error:?}"));
                }
            }
            FundingVerdict::Wrong(why) => {
                let _ = manager.force_close_broadcasting_latest_txn(
                    &channel.channel_id,
                    &counterparty,
                    format!("the asset funding output is wrong: {why}"),
                );
            }
            FundingVerdict::Unknown(_) => {}
        }
        eprintln!(
            "VOUT_LN stage=asset_funding channel={} outpoint={outpoint} verdict={verdict:?}",
            channel.channel_id
        );
        verdicts.push((channel.channel_id, verdict));
    }
    verdicts
}

pub struct OrdSource {
    name: String,
    base: String,
    client: reqwest::Client,
}

impl OrdSource {
    pub fn new(name: impl Into<String>, base: impl Into<String>) -> Result<Self, String> {
        Ok(Self {
            name: name.into(),
            base: base.into().trim_end_matches('/').to_owned(),
            client: crate::http::async_client()?,
        })
    }

    async fn get(&self, path: &str) -> Result<Option<Value>, String> {
        get_json(&self.client, &self.base, path).await
    }

    async fn rune_id(&self, name: &str) -> Result<RuneId, String> {
        let rune = self
            .get(&format!("/rune/{name}"))
            .await?
            .ok_or_else(|| format!("lists rune {name} but does not know it"))?;
        rune.get("id")
            .and_then(Value::as_str)
            .and_then(parse_rune_id)
            .ok_or_else(|| format!("rune {name} has no id"))
    }
}

impl RuneOutputSource for OrdSource {
    fn name(&self) -> &str {
        &self.name
    }

    async fn output(&self, outpoint: OutPoint) -> Result<Option<IndexedOutput>, String> {
        let Some(utxo) = self.get(&format!("/r/utxo/{outpoint}")).await? else {
            return Ok(None);
        };
        let inscriptions = utxo
            .get("inscriptions")
            .and_then(Value::as_array)
            .ok_or("reports no inscriptions: is it indexing them?")?
            .len();
        let piles = utxo
            .get("runes")
            .and_then(Value::as_object)
            .ok_or("reports no runes: is --index-runes set?")?;
        let mut runes = BTreeMap::new();
        for (name, pile) in piles {
            let amount = pile
                .get("amount")
                .and_then(Value::as_u64)
                .ok_or_else(|| format!("rune {name} has no amount it can read"))?;
            runes.insert(self.rune_id(name).await?, u128::from(amount));
        }
        Ok(Some(IndexedOutput {
            runes,
            inscriptions,
        }))
    }
}

async fn get_json(
    client: &reqwest::Client,
    base: &str,
    path: &str,
) -> Result<Option<Value>, String> {
    let response = client
        .get(format!("{base}{path}"))
        .header("Accept", "application/json")
        .send()
        .await
        .map_err(|error| format!("unreachable: {error}"))?;
    let status = response.status();
    if status == reqwest::StatusCode::NOT_FOUND {
        return Ok(None);
    }
    if !status.is_success() {
        return Err(format!("{path} answered {status}"));
    }
    let body = response
        .json()
        .await
        .map_err(|error| format!("{path} sent no JSON: {error}"))?;
    Ok(Some(body))
}

pub struct GatewayRuneSource {
    name: String,
    base: String,
    client: reqwest::Client,
}

impl GatewayRuneSource {
    pub fn new(name: impl Into<String>, base: impl Into<String>) -> Result<Self, String> {
        Ok(Self {
            name: name.into(),
            base: base.into().trim_end_matches('/').to_owned(),
            client: crate::http::async_client()?,
        })
    }
}

impl RuneOutputSource for GatewayRuneSource {
    fn name(&self) -> &str {
        &self.name
    }

    async fn output(&self, outpoint: OutPoint) -> Result<Option<IndexedOutput>, String> {
        match get_json(&self.client, &self.base, &format!("/{outpoint}")).await? {
            Some(answer) => gateway_asset_output(&answer, outpoint),
            None => Ok(None),
        }
    }
}

fn gateway_asset_output(answer: &Value, outpoint: OutPoint) -> Result<Option<IndexedOutput>, String> {
    if answer.get("outpoint").and_then(Value::as_str) != Some(outpoint.to_string().as_str()) {
        return Err(format!("answers for another output: {answer}"));
    }
    let status = answer.get("status").and_then(Value::as_str).ok_or("reports no status")?;
    if status == "unknown" {
        return Ok(None);
    }
    let inscriptions = answer
        .get("inscriptionsCount")
        .and_then(Value::as_u64)
        .and_then(|count| usize::try_from(count).ok())
        .ok_or("reports no inscription count")?;
    let mut runes = BTreeMap::new();
    for pile in answer.get("runes").and_then(Value::as_array).ok_or("reports no runes")? {
        let id = pile
            .get("id")
            .and_then(Value::as_str)
            .and_then(parse_rune_id)
            .ok_or_else(|| format!("a rune without an id: {pile}"))?;
        let amount = pile
            .get("amount")
            .and_then(Value::as_str)
            .filter(|amount| !amount.starts_with('0') && amount.bytes().all(|byte| byte.is_ascii_digit()))
            .and_then(|amount| amount.parse::<u128>().ok())
            .ok_or_else(|| format!("rune {id} has no amount it can read"))?;
        if runes.insert(id, amount).is_some() {
            return Err(format!("rune {id} is listed twice"));
        }
    }
    let carries = inscriptions > 0 || !runes.is_empty();
    match (status, carries) {
        ("clean", false) | ("assets", true) => Ok(Some(IndexedOutput { runes, inscriptions })),
        _ => Err(format!("status {status} contradicts what it lists: {answer}")),
    }
}

fn parse_rune_id(id: &str) -> Option<RuneId> {
    let (block, tx) = id.split_once(':')?;
    RuneId::new(block.parse().ok()?, tx.parse().ok()?)
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use bitcoin::Txid;
    use bitcoin::hashes::Hash;

    use super::*;

    const DOG: RuneId = RuneId {
        block: 840_000,
        tx: 3,
    };

    struct Fixed {
        name: &'static str,
        reading: Result<Option<IndexedOutput>, String>,
        queries: Mutex<usize>,
    }

    fn fixed(name: &'static str, reading: Result<Option<IndexedOutput>, String>) -> Fixed {
        Fixed {
            name,
            reading,
            queries: Mutex::new(0),
        }
    }

    impl RuneOutputSource for Fixed {
        fn name(&self) -> &str {
            self.name
        }

        async fn output(&self, _: OutPoint) -> Result<Option<IndexedOutput>, String> {
            *self.queries.lock().unwrap() += 1;
            self.reading.clone()
        }
    }

    fn holding(
        runes: &[(RuneId, u128)],
        inscriptions: usize,
    ) -> Result<Option<IndexedOutput>, String> {
        Ok(Some(IndexedOutput {
            runes: runes.iter().copied().collect(),
            inscriptions,
        }))
    }

    fn verdict(ours: &Fixed, second: &Fixed) -> FundingVerdict {
        let outpoint = OutPoint {
            txid: Txid::from_byte_array([1; 32]),
            vout: 0,
        };
        let open = AssetChannelOpen::runes(DOG.block, DOG.tx, 1_000, 354);
        tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap()
            .block_on(verify_funding(ours, second, outpoint, &open))
    }

    #[test]
    fn both_sources_reporting_exactly_the_asset_verify_it() {
        let ours = fixed("ord", holding(&[(DOG, 1_000)], 0));
        let second = fixed("second", holding(&[(DOG, 1_000)], 0));
        assert_eq!(verdict(&ours, &second), FundingVerdict::Verified);
    }

    #[test]
    fn our_ord_reporting_anything_else_makes_the_funding_wrong() {
        let other = RuneId {
            block: 840_000,
            tx: 4,
        };
        for wrong in [
            holding(&[(DOG, 999)], 0),
            holding(&[(DOG, 1_001)], 0),
            holding(&[(DOG, 1_000), (other, 1)], 0),
            holding(&[(DOG, 1_000)], 1),
            holding(&[], 0),
        ] {
            let ours = fixed("ord", wrong.clone());
            let second = fixed("second", holding(&[(DOG, 1_000)], 0));
            assert!(
                matches!(verdict(&ours, &second), FundingVerdict::Wrong(_)),
                "{wrong:?}"
            );
            assert_eq!(*second.queries.lock().unwrap(), 0);
        }
    }

    #[test]
    fn a_lagging_failing_or_disagreeing_source_leaves_it_unknown() {
        let right = || holding(&[(DOG, 1_000)], 0);
        for (ours, second) in [
            (Ok(None), right()),
            (Err("unreachable".to_owned()), right()),
            (right(), Ok(None)),
            (right(), Err("unreachable".to_owned())),
            (right(), holding(&[(DOG, 999)], 0)),
        ] {
            let ours = fixed("ord", ours);
            let second = fixed("second", second);
            assert!(
                matches!(verdict(&ours, &second), FundingVerdict::Unknown(_)),
                "ours {:?}, second {:?}",
                ours.reading,
                second.reading
            );
        }
    }

    #[test]
    fn the_gateways_answer_is_read_exactly_and_unknown_is_not_empty() {
        let outpoint: OutPoint =
            "0ad6deaa88198b1a0d5ab1dd73dcd6155c867fcd74f6cd4cd120a04c0eacb172:0".parse().unwrap();
        let at = outpoint.to_string();
        let answer = |status: &str, runes: Value, inscriptions: u64| {
            serde_json::json!({ "network": "testnet4", "outpoint": at, "status": status, "indexedHeight": 161_280,
                "height": 161_133, "value": "546", "inscriptionsCount": inscriptions, "inscriptions": [], "runes": runes })
        };
        let max = "340282366920938463463374607431768211455";
        assert_eq!(
            gateway_asset_output(&answer("assets", serde_json::json!([{ "id": "840000:3", "amount": max }]), 0), outpoint),
            Ok(Some(IndexedOutput { runes: BTreeMap::from([(DOG, u128::MAX)]), inscriptions: 0 }))
        );
        assert_eq!(
            gateway_asset_output(&answer("clean", serde_json::json!([]), 0), outpoint),
            Ok(Some(IndexedOutput { runes: BTreeMap::new(), inscriptions: 0 }))
        );
        let unknown = serde_json::json!({ "network": "testnet4", "outpoint": at, "status": "unknown",
            "reason": "pending_index", "indexedHeight": 161_231 });
        assert_eq!(gateway_asset_output(&unknown, outpoint), Ok(None));
        let one = serde_json::json!([{ "id": "840000:3", "amount": "1" }]);
        for bad in [
            answer("clean", one.clone(), 0),
            answer("clean", serde_json::json!([]), 1),
            answer("assets", serde_json::json!([]), 0),
            answer("spent", serde_json::json!([]), 0),
            answer("assets", serde_json::json!([{ "id": "840000:3", "amount": 1 }]), 0),
            answer("assets", serde_json::json!([{ "id": "840000:3", "amount": "01" }]), 0),
            answer("assets", serde_json::json!([{ "id": "840000:3", "amount": "340282366920938463463374607431768211456" }]), 0),
            answer("assets", serde_json::json!([{ "id": "840000", "amount": "1" }]), 0),
            answer("assets", serde_json::json!([{ "id": "840000:3", "amount": "1" }, { "id": "840000:3", "amount": "2" }]), 0),
            serde_json::json!({ "outpoint": at, "status": "clean", "runes": [] }),
            serde_json::json!({ "status": "unknown" }),
        ] {
            assert!(gateway_asset_output(&bad, outpoint).is_err(), "{bad}");
        }
        let elsewhere = OutPoint { vout: 1, ..outpoint };
        assert!(gateway_asset_output(&answer("clean", serde_json::json!([]), 0), elsewhere).is_err());
    }

    #[test]
    fn rune_ids_are_read_as_ord_writes_them() {
        assert_eq!(parse_rune_id("840000:3"), Some(DOG));
        for bad in ["840000", "840000:x", ":3", "0:1"] {
            assert_eq!(parse_rune_id(bad), None, "{bad}");
        }
    }
}
