
use crate::consignment::PublishedConsignment;
use crate::contracts::{ContractRegistry, ContractRegistryError};
use crate::node::NodeComponents;
use crate::provider::RgbChannelBindings;
use crate::{RawTransactionSink, RgbChannelRecord};

use bitcoin::secp256k1::PublicKey;
use bitcoin::{OutPoint, Transaction};
use lightning::ln::types::ChannelId;
use lightning::util::config::UserConfig;
use lightning::util::errors::APIError;

use std::collections::HashSet;
use std::net::IpAddr;
use std::time::Duration;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AssetAllocation {
    pub outpoint: OutPoint,
    pub amount: u64,
}

#[derive(Clone, Copy, Debug)]
pub struct FundingPolicy {
    pub max_inputs: usize,
    pub allow_entire_position: bool,
}

impl Default for FundingPolicy {
    fn default() -> Self {
        Self {
            max_inputs: 8,
            allow_entire_position: false,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FundingPlan {
    pub contract: String,
    pub precision: u8,
    pub channel_amount: u64,
    pub spend: Vec<AssetAllocation>,
    pub change: u64,
    pub retained: Vec<AssetAllocation>,
}

impl FundingPlan {
    pub fn spent(&self) -> u64 {
        self.spend.iter().map(|allocation| allocation.amount).sum()
    }

    pub fn keeps(&self) -> u64 {
        self.change
            + self
                .retained
                .iter()
                .map(|allocation| allocation.amount)
                .sum::<u64>()
    }

    pub fn accounts_for(&self, funding: &Transaction) -> Result<(), FundingRefusal> {
        let inputs: HashSet<OutPoint> = funding
            .input
            .iter()
            .map(|input| input.previous_output)
            .collect();
        for kept in &self.retained {
            if inputs.contains(&kept.outpoint) {
                return Err(FundingRefusal::SpendsWhatItWasToldToKeep(kept.outpoint));
            }
        }
        for planned in &self.spend {
            if !inputs.contains(&planned.outpoint) {
                return Err(FundingRefusal::MissingPlannedAllocation(planned.outpoint));
            }
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FundingRefusal {
    NothingToFund,
    NotEnough { available: u64, wanted: u64 },
    WouldSweepEverything { available: u64 },
    TooManyInputs { needed: usize, allowed: usize },
    DuplicateAllocation(OutPoint),
    EmptyAllocation(OutPoint),
    Unrepresentable,
    SpendsWhatItWasToldToKeep(OutPoint),
    MissingPlannedAllocation(OutPoint),
}

impl std::fmt::Display for FundingRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NothingToFund => write!(f, "a channel with no asset in it"),
            Self::NotEnough { available, wanted } => {
                write!(
                    f,
                    "the node holds {available} and the channel wants {wanted}"
                )
            }
            Self::WouldSweepEverything { available } => write!(
                f,
                "this would put the node's whole position of {available} into one channel and \
                 keep nothing back",
            ),
            Self::TooManyInputs { needed, allowed } => {
                write!(
                    f,
                    "{needed} allocations would be spent and at most {allowed} may be"
                )
            }
            Self::DuplicateAllocation(outpoint) => write!(f, "{outpoint} was offered twice"),
            Self::EmptyAllocation(outpoint) => write!(f, "{outpoint} holds nothing"),
            Self::Unrepresentable => write!(f, "the allocations do not add up"),
            Self::SpendsWhatItWasToldToKeep(outpoint) => {
                write!(
                    f,
                    "the funding transaction spends {outpoint}, which the plan kept back"
                )
            }
            Self::MissingPlannedAllocation(outpoint) => {
                write!(
                    f,
                    "the funding transaction does not spend {outpoint}, which the plan selected"
                )
            }
        }
    }
}

impl std::error::Error for FundingRefusal {}

pub fn plan_funding(
    contract: impl Into<String>,
    precision: u8,
    available: &[AssetAllocation],
    channel_amount: u64,
    policy: &FundingPolicy,
) -> Result<FundingPlan, FundingRefusal> {
    if channel_amount == 0 {
        return Err(FundingRefusal::NothingToFund);
    }

    let mut seen = HashSet::with_capacity(available.len());
    let mut total: u64 = 0;
    for allocation in available {
        if allocation.amount == 0 {
            return Err(FundingRefusal::EmptyAllocation(allocation.outpoint));
        }
        if !seen.insert(allocation.outpoint) {
            return Err(FundingRefusal::DuplicateAllocation(allocation.outpoint));
        }
        total = total
            .checked_add(allocation.amount)
            .ok_or(FundingRefusal::Unrepresentable)?;
    }
    if total < channel_amount {
        return Err(FundingRefusal::NotEnough {
            available: total,
            wanted: channel_amount,
        });
    }

    let spend = match available
        .iter()
        .find(|allocation| allocation.amount == channel_amount)
    {
        Some(exact) => vec![*exact],
        None => {
            let mut largest_first: Vec<AssetAllocation> = available.to_vec();
            largest_first.sort_by(|left, right| {
                right
                    .amount
                    .cmp(&left.amount)
                    .then(left.outpoint.cmp(&right.outpoint))
            });
            let mut chosen = Vec::new();
            let mut covered: u64 = 0;
            for allocation in largest_first {
                if covered >= channel_amount {
                    break;
                }
                covered += allocation.amount;
                chosen.push(allocation);
            }
            chosen
        }
    };

    if spend.len() > policy.max_inputs {
        return Err(FundingRefusal::TooManyInputs {
            needed: spend.len(),
            allowed: policy.max_inputs,
        });
    }

    let selected: HashSet<OutPoint> = spend.iter().map(|allocation| allocation.outpoint).collect();
    let retained: Vec<AssetAllocation> = available
        .iter()
        .filter(|allocation| !selected.contains(&allocation.outpoint))
        .copied()
        .collect();
    let change = spend
        .iter()
        .map(|allocation| allocation.amount)
        .sum::<u64>()
        - channel_amount;

    if retained.is_empty() && change == 0 && !policy.allow_entire_position {
        return Err(FundingRefusal::WouldSweepEverything { available: total });
    }

    Ok(FundingPlan {
        contract: contract.into(),
        precision,
        channel_amount,
        spend,
        change,
        retained,
    })
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FetchPolicy {
    PublicNetwork,
    SameHostOrPrivate,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Unreachable {
    NotAUrl(String),
    NotEncrypted(String),
    NotRoutable(String),
    Transport(String),
    Status(u16),
    NotTheConsignment {
        published_bytes: usize,
        served_bytes: usize,
    },
}

impl std::fmt::Display for Unreachable {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NotAUrl(why) => write!(f, "not a URL: {why}"),
            Self::NotEncrypted(url) => write!(f, "{url} would serve the consignment in the clear"),
            Self::NotRoutable(host) => write!(f, "no counterparty elsewhere can reach {host}"),
            Self::Transport(why) => write!(f, "the fetch failed: {why}"),
            Self::Status(status) => write!(f, "the server answered {status}"),
            Self::NotTheConsignment {
                published_bytes,
                served_bytes,
            } => write!(
                f,
                "{published_bytes} bytes were published and what came back was not them \
                 ({served_bytes} bytes read)",
            ),
        }
    }
}

impl std::error::Error for Unreachable {}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConsignmentReachable {
    url: String,
    bytes: usize,
}

impl ConsignmentReachable {
    pub fn url(&self) -> &str {
        &self.url
    }

    pub fn bytes(&self) -> usize {
        self.bytes
    }
}

const FETCH_TIMEOUT: Duration = Duration::from_secs(30);
pub const MAX_FETCHED_CONSIGNMENT_BYTES: usize = 64 * 1024 * 1024;

pub async fn fetch_consignment(url: &str, policy: FetchPolicy) -> Result<Vec<u8>, Unreachable> {
    let parsed =
        reqwest::Url::parse(url).map_err(|error| Unreachable::NotAUrl(error.to_string()))?;
    advertisable(&parsed, policy)?;
    if policy == FetchPolicy::PublicNetwork {
        resolves_publicly(&parsed).await?;
    }
    let client = crate::http::async_client().map_err(Unreachable::Transport)?;
    let mut response = client
        .get(parsed)
        .timeout(FETCH_TIMEOUT)
        .send()
        .await
        .map_err(|error| Unreachable::Transport(error.to_string()))?;
    if !response.status().is_success() {
        return Err(Unreachable::Status(response.status().as_u16()));
    }
    let mut served = Vec::new();
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|error| Unreachable::Transport(error.to_string()))?
    {
        served.extend_from_slice(&chunk);
        if served.len() > MAX_FETCHED_CONSIGNMENT_BYTES {
            return Err(Unreachable::NotTheConsignment {
                published_bytes: MAX_FETCHED_CONSIGNMENT_BYTES,
                served_bytes: served.len(),
            });
        }
    }
    Ok(served)
}


pub async fn confirm_counterparty_can_fetch(
    url: &str,
    consignment: &[u8],
    policy: FetchPolicy,
) -> Result<ConsignmentReachable, Unreachable> {
    let parsed =
        reqwest::Url::parse(url).map_err(|error| Unreachable::NotAUrl(error.to_string()))?;
    advertisable(&parsed, policy)?;
    if policy == FetchPolicy::PublicNetwork {
        resolves_publicly(&parsed).await?;
    }

    let client = crate::http::async_client().map_err(Unreachable::Transport)?;
    let mut response = client
        .get(parsed)
        .timeout(FETCH_TIMEOUT)
        .send()
        .await
        .map_err(|error| Unreachable::Transport(error.to_string()))?;
    if !response.status().is_success() {
        return Err(Unreachable::Status(response.status().as_u16()));
    }

    let mut served = Vec::with_capacity(consignment.len());
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|error| Unreachable::Transport(error.to_string()))?
    {
        served.extend_from_slice(&chunk);
        if served.len() > consignment.len() {
            return Err(Unreachable::NotTheConsignment {
                published_bytes: consignment.len(),
                served_bytes: served.len(),
            });
        }
    }
    if served != consignment {
        return Err(Unreachable::NotTheConsignment {
            published_bytes: consignment.len(),
            served_bytes: served.len(),
        });
    }

    Ok(ConsignmentReachable {
        url: url.to_owned(),
        bytes: served.len(),
    })
}

fn advertisable(url: &reqwest::Url, policy: FetchPolicy) -> Result<(), Unreachable> {
    if policy == FetchPolicy::SameHostOrPrivate {
        return Ok(());
    }
    if url.scheme() != "https" {
        return Err(Unreachable::NotEncrypted(url.to_string()));
    }
    let Some(host) = url.host_str() else {
        return Err(Unreachable::NotRoutable(url.to_string()));
    };
    let local = match host_literal(host).parse::<IpAddr>() {
        Ok(ip) => is_local(ip),
        Err(_) => {
            let name = host_literal(host)
                .trim_end_matches('.')
                .to_ascii_lowercase();
            name == "localhost"
                || [
                    ".localhost",
                    ".local",
                    ".internal",
                    ".invalid",
                    ".home.arpa",
                ]
                .iter()
                .any(|suffix| name.ends_with(suffix))
        }
    };
    if local {
        return Err(Unreachable::NotRoutable(host.to_owned()));
    }
    Ok(())
}

async fn resolves_publicly(url: &reqwest::Url) -> Result<(), Unreachable> {
    let Some(host) = url.host_str() else {
        return Err(Unreachable::NotRoutable(url.to_string()));
    };
    let literal = host_literal(host);
    if literal.parse::<IpAddr>().is_ok() {
        return Ok(());
    }
    let port = url.port_or_known_default().unwrap_or(443);
    let addresses = tokio::time::timeout(Duration::from_secs(8), tokio::net::lookup_host((literal, port)))
        .await
        .map_err(|_| Unreachable::Transport("network unavailable: DNS timeout".to_owned()))?
        .map_err(|error| Unreachable::Transport(error.to_string()))?;
    for address in addresses {
        if is_local(address.ip()) {
            return Err(Unreachable::NotRoutable(format!(
                "{host} ({})",
                address.ip()
            )));
        }
    }
    Ok(())
}

fn host_literal(host: &str) -> &str {
    host.trim_start_matches('[').trim_end_matches(']')
}

fn is_local(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => {
            ip.is_loopback() || ip.is_private() || ip.is_link_local() || ip.is_unspecified()
        }
        IpAddr::V6(ip) => {
            let segments = ip.segments();
            ip.is_loopback()
                || ip.is_unspecified()
                || segments[0] & 0xfe00 == 0xfc00
                || segments[0] & 0xffc0 == 0xfe80
        }
    }
}

#[derive(Clone, Debug)]
pub struct PendingRgbOpen {
    pub channel_id: ChannelId,
    pub counterparty: PublicKey,
    pub plan: FundingPlan,
    pub consignment: PublishedConsignment,
}

#[derive(Debug)]
pub enum FundingError {
    RgbSweepSafetyRequired,
    Refused(FundingRefusal),
    WrongConsignment { channel: String, proved: String },
    AmountsDoNotMatchThePlan { funded: u64, settled: u64 },
    Unrepresentable,
    NotBound,
    Registry(ContractRegistryError),
    Api(APIError),
}

impl std::fmt::Display for FundingError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::RgbSweepSafetyRequired => write!(
                f,
                "restart the node with RGB enabled before opening or funding an RGB channel"
            ),
            Self::Refused(refusal) => write!(f, "{refusal}"),
            Self::WrongConsignment { channel, proved } => {
                write!(
                    f,
                    "this channel's consignment is at {channel}, and {proved} was checked"
                )
            }
            Self::AmountsDoNotMatchThePlan { funded, settled } => {
                write!(
                    f,
                    "the channel was funded with {funded} and told it holds {settled}"
                )
            }
            Self::Unrepresentable => write!(f, "the base amounts do not add up"),
            Self::NotBound => write!(f, "the channel is not bound to a contract"),
            Self::Registry(error) => write!(f, "the contract registry refused: {error}"),
            Self::Api(error) => write!(f, "lightning refused: {error:?}"),
        }
    }
}

impl std::error::Error for FundingError {}

pub struct ChannelTerms {
    pub counterparty: PublicKey,
    pub funding_satoshis: u64,
    pub push_msat: u64,
    pub user_channel_id: u128,
    pub config: UserConfig,
}

pub fn propose_rgb_channel<B: RawTransactionSink>(
    components: &NodeComponents<B>,
    terms: ChannelTerms,
    plan: FundingPlan,
    consignment: PublishedConsignment,
) -> Result<PendingRgbOpen, FundingError> {
    require_rgb_sweep_safety(components)?;
    let config = UserConfig {
        rgb_context_data: Some(consignment.url.clone().into_bytes()),
        ..terms.config
    };
    let channel_id = components
        .channel_manager
        .create_channel(
            terms.counterparty,
            terms.funding_satoshis,
            terms.push_msat,
            terms.user_channel_id,
            None,
            Some(config),
        )
        .map_err(FundingError::Api)?;
    Ok(PendingRgbOpen {
        channel_id,
        counterparty: terms.counterparty,
        plan,
        consignment,
    })
}

pub fn release_funding<B: RawTransactionSink>(
    components: &NodeComponents<B>,
    pending: &PendingRgbOpen,
    funding: Transaction,
    reachable: &ConsignmentReachable,
) -> Result<(), FundingError> {
    releasable(pending, &funding, reachable)?;
    require_rgb_sweep_safety(components)?;
    components
        .channel_manager
        .funding_transaction_generated(pending.channel_id, pending.counterparty, funding)
        .map_err(FundingError::Api)
}

fn releasable(
    pending: &PendingRgbOpen,
    funding: &Transaction,
    reachable: &ConsignmentReachable,
) -> Result<(), FundingError> {
    if reachable.url() != pending.consignment.url {
        return Err(FundingError::WrongConsignment {
            channel: pending.consignment.url.clone(),
            proved: reachable.url().to_owned(),
        });
    }
    pending
        .plan
        .accounts_for(funding)
        .map_err(FundingError::Refused)
}

pub fn abandon_open<B: RawTransactionSink>(
    components: &NodeComponents<B>,
    pending: &PendingRgbOpen,
) -> Result<(), FundingError> {
    components
        .channel_manager
        .close_channel(&pending.channel_id, &pending.counterparty)
        .map_err(FundingError::Api)
}

#[derive(Clone, Copy)]
pub struct RgbRegistries<'a> {
    pub bindings: &'a RgbChannelBindings,
    pub contracts: &'a ContractRegistry,
}

pub fn settle_base_amounts<B: RawTransactionSink>(
    components: &NodeComponents<B>,
    registries: RgbRegistries<'_>,
    pending: &PendingRgbOpen,
    channel_id: &ChannelId,
    local_amount: u64,
    remote_amount: u64,
) -> Result<(), FundingError> {
    let settled = local_amount
        .checked_add(remote_amount)
        .ok_or(FundingError::Unrepresentable)?;
    if settled != pending.plan.channel_amount {
        return Err(FundingError::AmountsDoNotMatchThePlan {
            funded: pending.plan.channel_amount,
            settled,
        });
    }

    require_rgb_sweep_safety(components)?;
    components
        .channel_manager
        .set_rgb_channel_amounts(
            &pending.counterparty,
            channel_id,
            local_amount,
            remote_amount,
        )
        .map_err(FundingError::Api)?;

    let context_data = pending.consignment.url.as_bytes();
    registries
        .contracts
        .record(context_data, &pending.plan.contract, pending.plan.precision)
        .map_err(FundingError::Registry)?;

    let ours: Vec<RgbChannelRecord> = components
        .channel_manager
        .rgb_channels()
        .into_iter()
        .filter(|(_, data, _)| data.as_slice() == context_data)
        .collect();
    if registries
        .bindings
        .restore(ours, |data| registries.contracts.contract_of(data))
        == 0
    {
        return Err(FundingError::NotBound);
    }
    Ok(())
}

fn require_rgb_sweep_safety<B: RawTransactionSink>(
    components: &NodeComponents<B>,
) -> Result<(), FundingError> {
    if components.sweep_quarantine.is_none() || components.sweeper.is_some() {
        return Err(FundingError::RgbSweepSafetyRequired);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::{serve, test_node};

    fn outpoint(n: u8) -> OutPoint {
        use bitcoin::hashes::Hash as _;
        let txid =
            bitcoin::Txid::from_raw_hash(bitcoin::hashes::sha256d::Hash::from_byte_array([n; 32]));
        OutPoint { txid, vout: 0 }
    }

    fn allocation(n: u8, amount: u64) -> AssetAllocation {
        AssetAllocation {
            outpoint: outpoint(n),
            amount,
        }
    }

    fn spending(outpoints: &[OutPoint]) -> Transaction {
        Transaction {
            version: bitcoin::transaction::Version::TWO,
            lock_time: bitcoin::absolute::LockTime::ZERO,
            input: outpoints
                .iter()
                .map(|outpoint| bitcoin::TxIn {
                    previous_output: *outpoint,
                    ..Default::default()
                })
                .collect(),
            output: Vec::new(),
        }
    }

    #[test]
    fn a_plan_never_puts_the_whole_position_into_one_channel() {
        let available = [allocation(0, 400), allocation(1, 300), allocation(2, 300)];

        let refused = plan_funding("rgb:c", 8, &available, 1_000, &FundingPolicy::default());
        assert_eq!(
            refused,
            Err(FundingRefusal::WouldSweepEverything { available: 1_000 })
        );

        let only = [allocation(0, 1_000)];
        assert_eq!(
            plan_funding("rgb:c", 8, &only, 1_000, &FundingPolicy::default()),
            Err(FundingRefusal::WouldSweepEverything { available: 1_000 }),
        );

        let policy = FundingPolicy {
            allow_entire_position: true,
            ..Default::default()
        };
        let plan = plan_funding("rgb:c", 8, &only, 1_000, &policy).expect("said so explicitly");
        assert_eq!(plan.keeps(), 0);
    }

    #[test]
    fn a_plan_takes_the_fewest_allocations_that_cover_the_amount() {
        let available = [
            allocation(0, 100),
            allocation(1, 900),
            allocation(2, 50),
            allocation(3, 400),
        ];

        let plan = plan_funding("rgb:c", 8, &available, 1_000, &FundingPolicy::default()).unwrap();

        assert_eq!(
            plan.spend,
            vec![allocation(1, 900), allocation(3, 400)],
            "largest first"
        );
        assert_eq!(plan.spent(), 1_300);
        assert_eq!(plan.change, 300);
        assert_eq!(plan.retained, vec![allocation(0, 100), allocation(2, 50)]);
        assert_eq!(
            plan.keeps(),
            450,
            "the change and the untouched allocations"
        );
        assert_eq!(plan.channel_amount, 1_000);
        assert_eq!(plan.contract, "rgb:c");
        assert_eq!(plan.precision, 8);
    }

    #[test]
    fn an_exact_allocation_is_taken_over_one_that_needs_change() {
        let available = [
            allocation(0, 5_000),
            allocation(1, 1_000),
            allocation(2, 20),
        ];

        let plan = plan_funding("rgb:c", 8, &available, 1_000, &FundingPolicy::default()).unwrap();

        assert_eq!(plan.spend, vec![allocation(1, 1_000)]);
        assert_eq!(plan.change, 0);
        assert_eq!(plan.retained, vec![allocation(0, 5_000), allocation(2, 20)]);
    }

    #[test]
    fn the_same_allocations_in_any_order_plan_the_same_way() {
        let forwards = [allocation(1, 500), allocation(2, 500), allocation(3, 10)];
        let backwards = [allocation(3, 10), allocation(2, 500), allocation(1, 500)];

        let first = plan_funding("rgb:c", 8, &forwards, 600, &FundingPolicy::default()).unwrap();
        let second = plan_funding("rgb:c", 8, &backwards, 600, &FundingPolicy::default()).unwrap();

        assert_eq!(first.spend, second.spend);
        assert_eq!(first.spend, vec![allocation(1, 500), allocation(2, 500)]);
    }

    #[test]
    fn a_plan_that_cannot_be_made_is_refused_rather_than_approximated() {
        let default = FundingPolicy::default();
        let available = [allocation(0, 400), allocation(1, 300)];

        assert_eq!(
            plan_funding("rgb:c", 8, &available, 1_000, &default),
            Err(FundingRefusal::NotEnough {
                available: 700,
                wanted: 1_000
            }),
        );
        assert_eq!(
            plan_funding("rgb:c", 8, &available, 0, &default),
            Err(FundingRefusal::NothingToFund)
        );
        assert_eq!(
            plan_funding(
                "rgb:c",
                8,
                &[allocation(0, 400), allocation(0, 300)],
                500,
                &default
            ),
            Err(FundingRefusal::DuplicateAllocation(outpoint(0))),
            "counting one allocation twice would select too little",
        );
        assert_eq!(
            plan_funding(
                "rgb:c",
                8,
                &[allocation(0, 400), allocation(1, 0)],
                100,
                &default
            ),
            Err(FundingRefusal::EmptyAllocation(outpoint(1))),
        );
        assert_eq!(
            plan_funding(
                "rgb:c",
                8,
                &[allocation(0, u64::MAX), allocation(1, 2)],
                100,
                &default
            ),
            Err(FundingRefusal::Unrepresentable),
        );
    }

    #[test]
    fn an_open_that_would_drag_too_much_history_along_is_refused() {
        let available: Vec<AssetAllocation> = (0..10)
            .map(|index| allocation(index, 100))
            .chain([allocation(20, 5)])
            .collect();

        assert_eq!(
            plan_funding("rgb:c", 8, &available, 1_000, &FundingPolicy::default()),
            Err(FundingRefusal::TooManyInputs {
                needed: 10,
                allowed: 8
            }),
        );
        let generous = FundingPolicy {
            max_inputs: 10,
            ..Default::default()
        };
        assert!(plan_funding("rgb:c", 8, &available, 1_000, &generous).is_ok());
    }

    #[test]
    fn a_funding_transaction_that_sweeps_what_the_plan_kept_is_refused() {
        let available = [allocation(0, 900), allocation(1, 400), allocation(2, 100)];
        let plan = plan_funding("rgb:c", 8, &available, 1_000, &FundingPolicy::default()).unwrap();
        assert_eq!(plan.retained, vec![allocation(2, 100)]);

        let swept = spending(&[outpoint(0), outpoint(1), outpoint(2)]);
        assert_eq!(
            plan.accounts_for(&swept),
            Err(FundingRefusal::SpendsWhatItWasToldToKeep(outpoint(2))),
        );

        let planned = spending(&[outpoint(0), outpoint(1), outpoint(9)]);
        assert_eq!(plan.accounts_for(&planned), Ok(()));

        let short = spending(&[outpoint(0)]);
        assert_eq!(
            plan.accounts_for(&short),
            Err(FundingRefusal::MissingPlannedAllocation(outpoint(1))),
        );
    }

    #[test]
    fn a_url_no_counterparty_could_reach_is_refused_without_a_fetch() {
        for octets in [[192, 168, 1, 9], [172, 20, 0, 1], [169, 254, 1, 1]] {
            assert!(is_local(std::net::Ipv4Addr::from(octets).into()));
        }

        for url in [
            "http://consignments.example/abc",
            "https://localhost/abc",
            "https://ln.example.invalid/abc",
            "https://node.local/abc",
            "https://127.0.0.1/abc",
            "https://10.0.0.1/abc",
            "https://[::1]/abc",
            "https://[fd00::1]/abc",
            "https://[fe80::1]/abc",
        ] {
            let parsed = reqwest::Url::parse(url).unwrap();
            assert!(
                advertisable(&parsed, FetchPolicy::PublicNetwork).is_err(),
                "{url} must not be advertised",
            );
            assert!(
                advertisable(&parsed, FetchPolicy::SameHostOrPrivate).is_ok(),
                "{url} is fine on one host",
            );
        }

        for url in [
            "https://consignments.example/abc",
            "https://192.0.2.1/abc",
        ] {
            let parsed = reqwest::Url::parse(url).unwrap();
            assert!(
                advertisable(&parsed, FetchPolicy::PublicNetwork).is_ok(),
                "{url}"
            );
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_consignment_that_comes_back_whole_is_what_proves_the_url() {
        let consignment = b"a consignment, in full".to_vec();
        let served = consignment.clone();
        let (base, asked, _stop) = serve(move |path| match path {
            "/right" => Some(served.clone()),
            "/stale" => Some(b"a consignment, from the last channel".to_vec()),
            "/truncated" => Some(b"a consignment, in fu".to_vec()),
            "/overlong" => Some(b"a consignment, in full and then some more".to_vec()),
            "/flood" => Some(vec![b'x'; FLOOD]),
            _ => None,
        });

        let proof = confirm_counterparty_can_fetch(
            &format!("{base}/right"),
            &consignment,
            FetchPolicy::SameHostOrPrivate,
        )
        .await
        .expect("the loopback server serves exactly what was published");
        assert_eq!(proof.url(), format!("{base}/right"));
        assert_eq!(proof.bytes(), consignment.len());

        for path in ["stale", "truncated", "overlong"] {
            let refused = confirm_counterparty_can_fetch(
                &format!("{base}/{path}"),
                &consignment,
                FetchPolicy::SameHostOrPrivate,
            )
            .await;
            assert!(
                matches!(refused, Err(Unreachable::NotTheConsignment { .. })),
                "/{path} answered 200 and must still not be a proof: {refused:?}",
            );
        }

        let missing = confirm_counterparty_can_fetch(
            &format!("{base}/nothing-here"),
            &consignment,
            FetchPolicy::SameHostOrPrivate,
        )
        .await;
        assert_eq!(missing, Err(Unreachable::Status(404)));

        let flooded = confirm_counterparty_can_fetch(
            &format!("{base}/flood"),
            &consignment,
            FetchPolicy::SameHostOrPrivate,
        )
        .await;
        match flooded {
            Err(Unreachable::NotTheConsignment { served_bytes, .. }) => {
                assert!(
                    served_bytes < FLOOD,
                    "{served_bytes} bytes were read of {FLOOD}"
                );
            }
            other => panic!("a flood is not a proof: {other:?}"),
        }

        assert!(asked.lock().unwrap().contains(&"/right".to_owned()));
    }

    const FLOOD: usize = 4 * 1024 * 1024;

    #[tokio::test(flavor = "multi_thread")]
    async fn a_name_that_only_resolves_here_is_not_a_public_url() {
        let here = reqwest::Url::parse("https://localhost/consignment").unwrap();
        let refused = resolves_publicly(&here).await;
        assert!(
            matches!(refused, Err(Unreachable::NotRoutable(_))),
            "{refused:?}"
        );

        let literal = reqwest::Url::parse("https://192.0.2.1/consignment").unwrap();
        assert_eq!(resolves_publicly(&literal).await, Ok(()));
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_public_url_is_never_fetched_from_a_private_address() {
        let (base, asked, _stop) = serve(|_| Some(b"anything".to_vec()));

        let refused = confirm_counterparty_can_fetch(
            &format!("{base}/x"),
            b"anything",
            FetchPolicy::PublicNetwork,
        )
        .await;

        assert!(
            matches!(refused, Err(Unreachable::NotEncrypted(_))),
            "{refused:?}"
        );
        assert!(asked.lock().unwrap().is_empty(), "nothing was fetched");
    }

    fn pending(url: &str, plan: FundingPlan) -> PendingRgbOpen {
        let secret = bitcoin::secp256k1::SecretKey::from_slice(&[0x42; 32]).unwrap();
        PendingRgbOpen {
            channel_id: ChannelId::from_bytes([0x07; 32]),
            counterparty: PublicKey::from_secret_key(
                &bitcoin::secp256k1::Secp256k1::new(),
                &secret,
            ),
            plan,
            consignment: PublishedConsignment {
                token: "a".repeat(64),
                url: url.to_owned(),
            },
        }
    }

    #[test]
    fn rgb_open_cannot_activate_on_a_node_started_without_sweep_isolation() {
        for rgb_enabled in [false, true] {
            let dir = tempfile::tempdir().unwrap();
            let (components, bindings, _) = test_node(
                dir.path(),
                [0x21; 32],
                UserConfig {
                    advertise_rgb_channel: rgb_enabled,
                    ..UserConfig::default()
                },
            );
            let registry = ContractRegistry::load(components.store.clone()).unwrap();
            let plan = plan_funding(
                "rgb:c",
                8,
                &[allocation(0, 900), allocation(1, 400)],
                900,
                &FundingPolicy::default(),
            )
            .unwrap();
            let open = pending("https://ln.example/c/this-channel", plan);
            let proposed = propose_rgb_channel(
                &components,
                ChannelTerms {
                    counterparty: open.counterparty,
                    funding_satoshis: 100_000,
                    push_msat: 0,
                    user_channel_id: 1,
                    config: UserConfig::default(),
                },
                open.plan.clone(),
                open.consignment.clone(),
            );
            let released = release_funding(
                &components,
                &open,
                spending(&[outpoint(0)]),
                &ConsignmentReachable {
                    url: open.consignment.url.clone(),
                    bytes: 10,
                },
            );
            let settled = settle_base_amounts(
                &components,
                RgbRegistries {
                    bindings: &bindings,
                    contracts: &registry,
                },
                &open,
                &open.channel_id,
                900,
                0,
            );
            if rgb_enabled {
                assert!(
                    matches!(proposed, Err(FundingError::Api(_))),
                    "{proposed:?}"
                );
                assert!(
                    matches!(released, Err(FundingError::Api(_))),
                    "{released:?}"
                );
                assert!(matches!(settled, Err(FundingError::Api(_))), "{settled:?}");
            } else {
                assert!(matches!(
                    proposed,
                    Err(FundingError::RgbSweepSafetyRequired)
                ));
                assert!(matches!(
                    released,
                    Err(FundingError::RgbSweepSafetyRequired)
                ));
                assert!(matches!(settled, Err(FundingError::RgbSweepSafetyRequired)));
            }
            assert!(components.channel_manager.list_channels().is_empty());
            assert!(bindings.is_empty());
            assert!(registry.is_empty());
        }
    }

    #[test]
    fn a_proof_for_another_channel_does_not_release_this_one() {
        let available = [allocation(0, 900), allocation(1, 400)];
        let plan = plan_funding("rgb:c", 8, &available, 900, &FundingPolicy::default()).unwrap();
        let open = pending("https://ln.example/c/this-channel", plan);
        let funding = spending(&[outpoint(0)]);

        let elsewhere = ConsignmentReachable {
            url: "https://ln.example/c/another-channel".to_owned(),
            bytes: 10,
        };
        assert!(matches!(
            releasable(&open, &funding, &elsewhere),
            Err(FundingError::WrongConsignment { .. }),
        ));

        let ours = ConsignmentReachable {
            url: open.consignment.url.clone(),
            bytes: 10,
        };
        assert!(releasable(&open, &funding, &ours).is_ok());

        let swept = spending(&[outpoint(0), outpoint(1)]);
        assert!(matches!(
            releasable(&open, &swept, &ours),
            Err(FundingError::Refused(
                FundingRefusal::SpendsWhatItWasToldToKeep(_)
            )),
        ));
    }

    #[test]
    fn a_channel_is_never_told_it_holds_more_than_was_funded() {
        let dir = tempfile::tempdir().unwrap();
        let (components, bindings, _rgb) = test_node(
            dir.path(),
            [0x21; 32],
            UserConfig {
                advertise_rgb_channel: true,
                ..UserConfig::default()
            },
        );
        let registry = ContractRegistry::load(components.store.clone()).unwrap();
        let available = [allocation(0, 900), allocation(1, 400)];
        let plan = plan_funding("rgb:c", 8, &available, 900, &FundingPolicy::default()).unwrap();
        let open = pending("https://ln.example/c/this-channel", plan);
        let channel_id = ChannelId::from_bytes([0x09; 32]);

        let registries = RgbRegistries {
            bindings: &bindings,
            contracts: &registry,
        };
        let wrong = settle_base_amounts(&components, registries, &open, &channel_id, 800, 200);
        assert!(
            matches!(
                wrong,
                Err(FundingError::AmountsDoNotMatchThePlan {
                    funded: 900,
                    settled: 1_000
                }),
            ),
            "{wrong:?}",
        );
        assert!(registry.is_empty(), "and nothing was written down for it");

        let onward = settle_base_amounts(&components, registries, &open, &channel_id, 900, 0);
        assert!(matches!(onward, Err(FundingError::Api(_))), "{onward:?}");
    }
}
