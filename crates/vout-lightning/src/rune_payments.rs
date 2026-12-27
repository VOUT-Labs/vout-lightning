
use std::collections::{BTreeMap, HashMap};
use std::path::PathBuf;
use std::sync::Mutex;

use bitcoin::hex::{DisplayHex, FromHex};
use lightning::ln::channel_state::AssetChannelDetails;
use lightning::types::payment::PaymentHash;

pub type RuneId = (u64, u32);
pub type RuneAmount = (RuneId, u64);

pub const RUNE_REQUEST_TAG: &str = "VOUT-RUNES/1";

fn canonical_decimal<T: std::str::FromStr>(text: &str) -> Option<T> {
    let canonical = text == "0" || (!text.is_empty() && !text.starts_with('0'));
    if canonical && text.bytes().all(|byte| byte.is_ascii_digit()) { text.parse().ok() } else { None }
}

pub fn rune_request_description(rune: RuneId, amount: u64, memo: &str) -> String {
    let head = format!("{RUNE_REQUEST_TAG} {}:{} {amount}", rune.0, rune.1);
    let memo = memo.trim();
    if memo.is_empty() { head } else { format!("{head} {memo}") }
}

pub fn parse_rune_request_description(text: &str) -> Option<RuneAmount> {
    let mut parts = text.splitn(4, ' ');
    if parts.next()? != RUNE_REQUEST_TAG {
        return None;
    }
    let (block, tx) = parts.next()?.split_once(':')?;
    let rune = (canonical_decimal::<u64>(block)?, canonical_decimal::<u32>(tx)?);
    let amount = canonical_decimal::<u64>(parts.next()?)?;
    (amount > 0 && rune != (0, 0)).then_some((rune, amount))
}

pub fn looks_like_rune_request(text: &str) -> bool {
    text == RUNE_REQUEST_TAG || text.starts_with(&format!("{RUNE_REQUEST_TAG} "))
}

pub fn inbound_rune_parts(channels: &[AssetChannelDetails], hash: &PaymentHash) -> Vec<RuneAmount> {
    channels
        .iter()
        .flat_map(|channel| {
            let rune = channel.asset_open.rune_id();
            channel
                .pending_htlcs
                .iter()
                .filter(move |htlc| htlc.inbound && htlc.payment_hash == *hash)
                .map(move |htlc| (rune, htlc.asset_amount))
        })
        .map(|(rune, amount)| (rune.unwrap_or((0, 0)), amount))
        .collect()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClaimVerdict {
    Claim { runes: Option<RuneAmount> },
    Fail,
}

pub fn claim_verdict(spontaneous: bool, requested: Option<RuneAmount>, parts: &[RuneAmount]) -> ClaimVerdict {
    let Some(&(rune, _)) = parts.first() else {
        return if requested.is_some() { ClaimVerdict::Fail } else { ClaimVerdict::Claim { runes: None } };
    };
    if rune == (0, 0) || parts.iter().any(|(other, _)| *other != rune) {
        return ClaimVerdict::Fail;
    }
    let Some(total) = parts.iter().try_fold(0u64, |sum, (_, amount)| sum.checked_add(*amount)) else {
        return ClaimVerdict::Fail;
    };
    match requested {
        Some(asked) if asked == (rune, total) => ClaimVerdict::Claim { runes: Some(asked) },
        Some(_) => ClaimVerdict::Fail,
        None if spontaneous && total > 0 => ClaimVerdict::Claim { runes: Some((rune, total)) },
        None => ClaimVerdict::Fail,
    }
}

pub struct RunePayments {
    path: PathBuf,
    requests: Mutex<BTreeMap<[u8; 32], RuneAmount>>,
    claiming: Mutex<HashMap<[u8; 32], RuneAmount>>,
}

impl RunePayments {
    pub fn load(data_dir: &std::path::Path) -> Result<Self, String> {
        let path = data_dir.join("rune_requests");
        let mut requests = BTreeMap::new();
        match std::fs::read_to_string(&path) {
            Ok(text) => {
                for line in text.lines().filter(|line| !line.is_empty()) {
                    let invalid = || format!("rune_requests: unreadable line {line:?}");
                    let (hash, request) = line.split_once(' ').ok_or_else(invalid)?;
                    let hash = <[u8; 32]>::from_hex(hash).map_err(|_| invalid())?;
                    let parsed = parse_rune_request_description(&format!("{RUNE_REQUEST_TAG} {request}"))
                        .ok_or_else(invalid)?;
                    requests.insert(hash, parsed);
                }
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(format!("rune_requests: {error}")),
        }
        Ok(Self { path, requests: Mutex::new(requests), claiming: Mutex::new(HashMap::new()) })
    }

    fn write(&self, requests: &BTreeMap<[u8; 32], RuneAmount>) -> Result<(), String> {
        let text: String = requests
            .iter()
            .map(|(hash, ((block, tx), amount))| format!("{} {block}:{tx} {amount}\n", hash.to_lower_hex_string()))
            .collect();
        let temporary = self.path.with_extension("tmp");
        std::fs::write(&temporary, text)
            .and_then(|()| std::fs::File::open(&temporary)?.sync_all())
            .and_then(|()| std::fs::rename(&temporary, &self.path))
            .map_err(|error| format!("rune_requests: {error}"))
    }

    pub fn insert(&self, hash: [u8; 32], request: RuneAmount) -> Result<(), String> {
        let mut requests = self.requests.lock().map_err(|_| "rune_requests poisoned")?;
        let mut next = requests.clone();
        next.insert(hash, request);
        self.write(&next)?;
        *requests = next;
        Ok(())
    }

    pub fn requested(&self, hash: &[u8; 32]) -> Option<RuneAmount> {
        self.requests.lock().ok()?.get(hash).copied()
    }

    pub fn claiming(&self, hash: [u8; 32], runes: RuneAmount) {
        if let Ok(mut claiming) = self.claiming.lock() {
            claiming.insert(hash, runes);
        }
    }

    pub fn claimed(&self, hash: &[u8; 32]) -> Option<RuneAmount> {
        let noted = self.claiming.lock().ok().and_then(|mut claiming| claiming.remove(hash));
        let requested = self.requested(hash);
        if requested.is_some() {
            if let Ok(mut requests) = self.requests.lock() {
                let mut next = requests.clone();
                next.remove(hash);
                if self.write(&next).is_ok() {
                    *requests = next;
                }
            }
        }
        noted.or(requested)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const DOG: RuneId = (840000, 3);

    #[test]
    fn a_request_description_round_trips_and_nothing_loose_parses() {
        let text = rune_request_description(DOG, 400, " coffee ");
        assert_eq!(text, "VOUT-RUNES/1 840000:3 400 coffee");
        assert_eq!(parse_rune_request_description(&text), Some((DOG, 400)));
        assert_eq!(parse_rune_request_description(&rune_request_description(DOG, 1, "")), Some((DOG, 1)));
        for loose in [
            "VOUT-RUNES/1 840000:3 0",
            "VOUT-RUNES/1 840000:03 400",
            "VOUT-RUNES/1 840000:3 +400",
            "VOUT-RUNES/1 840000:3  400",
            "VOUT-RUNES/1 840000 400",
            "VOUT-RUNES/1 0:0 400",
            "VOUT-RUNES/1 840000:3 18446744073709551616",
            "VOUT-RUNES/2 840000:3 400",
            "vout-runes/1 840000:3 400",
            "coffee",
        ] {
            assert_eq!(parse_rune_request_description(loose), None, "{loose}");
        }
        assert!(looks_like_rune_request("VOUT-RUNES/1 junk"));
        assert!(!looks_like_rune_request("VOUT-RUNES/10 840000:3 1"));
    }

    #[test]
    fn the_payee_claims_exactly_what_it_asked_for() {
        use ClaimVerdict::*;
        let other = (840001, 1);
        assert_eq!(claim_verdict(true, None, &[]), Claim { runes: None });
        assert_eq!(claim_verdict(false, None, &[]), Claim { runes: None });
        assert_eq!(claim_verdict(false, Some((DOG, 400)), &[(DOG, 400)]), Claim { runes: Some((DOG, 400)) });
        assert_eq!(claim_verdict(false, Some((DOG, 400)), &[(DOG, 150), (DOG, 250)]), Claim { runes: Some((DOG, 400)) });
        assert_eq!(claim_verdict(false, Some((DOG, 400)), &[(DOG, 399)]), Fail);
        assert_eq!(claim_verdict(false, Some((DOG, 400)), &[(DOG, 401)]), Fail);
        assert_eq!(claim_verdict(false, Some((DOG, 400)), &[(other, 400)]), Fail);
        assert_eq!(claim_verdict(false, Some((DOG, 400)), &[]), Fail, "asked runes, got sats");
        assert_eq!(claim_verdict(true, None, &[(DOG, 7)]), Claim { runes: Some((DOG, 7)) });
        assert_eq!(claim_verdict(true, None, &[(DOG, 7), (other, 1)]), Fail, "two runes");
        assert_eq!(claim_verdict(true, None, &[((0, 0), 7)]), Fail, "not a Runes channel");
        assert_eq!(claim_verdict(true, None, &[(DOG, u64::MAX), (DOG, 1)]), Fail, "overflow");
        assert_eq!(claim_verdict(false, None, &[(DOG, 7)]), Fail);
    }

    #[test]
    fn requests_survive_a_restart_and_are_dropped_once_claimed() {
        let dir = tempfile::tempdir().unwrap();
        let store = RunePayments::load(dir.path()).unwrap();
        store.insert([1; 32], (DOG, 400)).unwrap();
        store.insert([2; 32], ((161132, 6), 2_500)).unwrap();
        let store = RunePayments::load(dir.path()).unwrap();
        assert_eq!(store.requested(&[1; 32]), Some((DOG, 400)));
        assert_eq!(store.requested(&[2; 32]), Some(((161132, 6), 2_500)));
        assert_eq!(store.claimed(&[1; 32]), Some((DOG, 400)));
        store.claiming([3; 32], (DOG, 9));
        assert_eq!(store.claimed(&[3; 32]), Some((DOG, 9)));
        assert_eq!(store.claimed(&[3; 32]), None);
        let store = RunePayments::load(dir.path()).unwrap();
        assert_eq!(store.requested(&[1; 32]), None);
        assert_eq!(store.requested(&[2; 32]), Some(((161132, 6), 2_500)));
        std::fs::write(dir.path().join("rune_requests"), "zz 840000:3 1\n").unwrap();
        assert!(RunePayments::load(dir.path()).is_err(), "a damaged store is not read as empty");
    }
}
