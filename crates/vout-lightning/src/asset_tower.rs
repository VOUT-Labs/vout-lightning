
use std::collections::BTreeSet;

use bitcoin::absolute::LockTime;
use bitcoin::hashes::Hash;
use bitcoin::secp256k1::{Message, PublicKey, Secp256k1, SecretKey};
use bitcoin::sighash::{EcdsaSighashType, SighashCache};
use bitcoin::transaction::Version;
use bitcoin::{
    Amount, CompressedPublicKey, OutPoint, ScriptBuf, Sequence, Transaction, TxIn, TxOut, Txid,
    Witness, consensus,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Seen {
    Unknown,
    Mempool,
    Confirmed,
}

pub trait TowerChain {
    fn seen(&self, txid: &Txid) -> Result<Seen, String>;
    fn confirmed_spender(&self, outpoint: &OutPoint) -> Result<Option<Txid>, String>;
    fn coins(&self, script: &ScriptBuf) -> Result<Vec<(OutPoint, Amount)>, String>;
    fn feerate(&self) -> Result<u64, String>;
    fn publish_package(&self, package: &[Transaction]) -> Result<(), String>;
}

pub struct FeeKey {
    secret: SecretKey,
    public: PublicKey,
}

impl FeeKey {
    pub fn new(secret: SecretKey) -> Self {
        let public = PublicKey::from_secret_key(&Secp256k1::signing_only(), &secret);
        Self { secret, public }
    }

    pub fn script(&self) -> ScriptBuf {
        ScriptBuf::new_p2wpkh(&CompressedPublicKey(self.public).wpubkey_hash())
    }
}

pub const MAX_CHILD_FEE: Amount = Amount::from_sat(100_000);

const P2WPKH_WITNESS_WEIGHT: u64 = 1 + 1 + 73 + 1 + 33;

pub fn fee_child(
    claim: &Transaction,
    coin: (OutPoint, Amount),
    key: &FeeKey,
    feerate: u64,
) -> Option<Transaction> {
    let input = |previous_output| TxIn {
        previous_output,
        script_sig: ScriptBuf::new(),
        sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
        witness: Witness::new(),
    };
    let anchor = OutPoint {
        txid: claim.compute_txid(),
        vout: 1,
    };
    let mut child = Transaction {
        version: Version::non_standard(3),
        lock_time: LockTime::ZERO,
        input: vec![input(anchor), input(coin.0)],
        output: vec![TxOut {
            value: Amount::ZERO,
            script_pubkey: key.script(),
        }],
    };
    let child_weight = child.weight().to_wu() + 2 + 1 + P2WPKH_WITNESS_WEIGHT;
    let vbytes = (claim.weight().to_wu() + child_weight).div_ceil(4);
    let fee = Amount::from_sat(feerate.saturating_mul(vbytes)).min(MAX_CHILD_FEE);
    let change = coin.1.checked_sub(fee)?;
    if change < key.script().minimal_non_dust() {
        return None;
    }
    child.output[0].value = change;

    let sighash = SighashCache::new(&child)
        .p2wpkh_signature_hash(1, &key.script(), coin.1, EcdsaSighashType::All)
        .ok()?;
    let message = Message::from_digest(sighash.to_byte_array());
    let signature = Secp256k1::signing_only().sign_ecdsa(&message, &key.secret);
    child.input[1].witness = Witness::p2wpkh(
        &bitcoin::ecdsa::Signature::sighash_all(signature),
        &key.public,
    );
    Some(child)
}

#[derive(Debug, Clone, PartialEq)]
struct Relayed {
    child: Transaction,
    coin: (OutPoint, Amount),
    feerate: u64,
    height: u32,
}

#[derive(Debug, Clone, PartialEq)]
struct Answer {
    claim: Transaction,
    rival: Option<OutPoint>,
    relayed: Option<Relayed>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    Relayed {
        claim: Txid,
        feerate: u64,
    },
    Confirmed {
        claim: Txid,
    },
    Moot {
        claim: Txid,
    },
    NoCoin {
        claim: Txid,
    },
    Failed {
        claim: Txid,
        error: String,
    },
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct AssetTower {
    answers: Vec<Answer>,
    allowed: BTreeSet<OutPoint>,
}

impl AssetTower {
    pub fn add(&mut self, revoked: &Txid, claims: Vec<Transaction>) -> usize {
        let (direct, second): (Vec<_>, Vec<_>) = claims
            .into_iter()
            .partition(|claim| claim.input[0].previous_output.txid == *revoked);
        let htlcs = &direct[direct.len().saturating_sub(second.len())..];
        let rivals = htlcs
            .iter()
            .map(|claim| Some(claim.input[0].previous_output))
            .chain(std::iter::repeat(None));
        let entries: Vec<_> = direct
            .iter()
            .map(|claim| (claim.clone(), None))
            .chain(second.into_iter().zip(rivals))
            .collect();
        let mut added = 0;
        for (claim, rival) in entries {
            let txid = claim.compute_txid();
            if self
                .answers
                .iter()
                .all(|answer| answer.claim.compute_txid() != txid)
            {
                self.answers.push(Answer {
                    claim,
                    rival,
                    relayed: None,
                });
                added += 1;
            }
        }
        added
    }

    pub fn allow(&mut self, coin: OutPoint) {
        self.allowed.insert(coin);
    }

    pub fn pending(&self) -> usize {
        self.answers.len()
    }

    pub fn step(&mut self, chain: &impl TowerChain, key: &FeeKey, tip: u32) -> Vec<Outcome> {
        let mut outcomes = Vec::new();
        let mut index = 0;
        while index < self.answers.len() {
            let claim = self.answers[index].claim.compute_txid();
            match self.advance(index, chain, key, tip) {
                Ok(Some(outcome)) => {
                    if matches!(outcome, Outcome::Confirmed { .. } | Outcome::Moot { .. }) {
                        self.answers.remove(index);
                    } else {
                        index += 1;
                    }
                    outcomes.push(outcome);
                }
                Ok(None) => index += 1,
                Err(error) => {
                    outcomes.push(Outcome::Failed { claim, error });
                    index += 1;
                }
            }
        }
        outcomes
    }

    fn advance(
        &mut self,
        index: usize,
        chain: &impl TowerChain,
        key: &FeeKey,
        tip: u32,
    ) -> Result<Option<Outcome>, String> {
        let answer = &self.answers[index];
        let claim = answer.claim.compute_txid();
        if chain.seen(&claim)? == Seen::Confirmed {
            if let Some(relayed) = &answer.relayed {
                let child = relayed.child.compute_txid();
                if chain.seen(&child)? == Seen::Confirmed {
                    self.allowed.insert(OutPoint {
                        txid: child,
                        vout: 0,
                    });
                }
            }
            return Ok(Some(Outcome::Confirmed { claim }));
        }
        let spends = answer.claim.input[0].previous_output;
        if chain.confirmed_spender(&spends)?.is_some() {
            return Ok(Some(Outcome::Moot { claim }));
        }
        if let Some(rival) = answer.rival {
            if chain
                .confirmed_spender(&rival)?
                .is_some_and(|spender| spender != spends.txid)
            {
                return Ok(Some(Outcome::Moot { claim }));
            }
        }
        if chain.seen(&spends.txid)? != Seen::Confirmed {
            return Ok(None);
        }

        let estimate = chain.feerate()?.max(1);
        let (coin, feerate) = match &answer.relayed {
            None => {
                let reserved: BTreeSet<OutPoint> = self
                    .answers
                    .iter()
                    .filter_map(|answer| answer.relayed.as_ref().map(|relayed| relayed.coin.0))
                    .collect();
                let coin = chain
                    .coins(&key.script())?
                    .into_iter()
                    .filter(|(outpoint, _)| {
                        self.allowed.contains(outpoint) && !reserved.contains(outpoint)
                    })
                    .max_by_key(|(_, value)| *value);
                match coin {
                    Some(coin) => (coin, estimate),
                    None => return Ok(Some(Outcome::NoCoin { claim })),
                }
            }
            Some(relayed) if tip > relayed.height => (
                relayed.coin,
                estimate.max(relayed.feerate + relayed.feerate / 4 + 1),
            ),
            Some(_) => return Ok(None),
        };
        let Some(child) = fee_child(&answer.claim, coin, key, feerate) else {
            return Ok(Some(Outcome::NoCoin { claim }));
        };
        chain.publish_package(&[answer.claim.clone(), child.clone()])?;
        self.answers[index].relayed = Some(Relayed {
            child,
            coin,
            feerate,
            height: tip,
        });
        Ok(Some(Outcome::Relayed { claim, feerate }))
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut out = STATE_MAGIC.to_vec();
        out.extend_from_slice(&(self.allowed.len() as u32).to_be_bytes());
        for coin in &self.allowed {
            out.extend(consensus::serialize(coin));
        }
        out.extend_from_slice(&(self.answers.len() as u32).to_be_bytes());
        for answer in &self.answers {
            put_tx(&mut out, &answer.claim);
            put_outpoint(&mut out, answer.rival.as_ref());
            match &answer.relayed {
                None => out.push(0),
                Some(relayed) => {
                    out.push(1);
                    put_tx(&mut out, &relayed.child);
                    out.extend(consensus::serialize(&relayed.coin.0));
                    out.extend_from_slice(&relayed.coin.1.to_sat().to_be_bytes());
                    out.extend_from_slice(&relayed.feerate.to_be_bytes());
                    out.extend_from_slice(&relayed.height.to_be_bytes());
                }
            }
        }
        out
    }

    pub fn decode(bytes: &[u8]) -> Option<Self> {
        let mut reader = Reader(bytes.strip_prefix(STATE_MAGIC.as_slice())?);
        let mut tower = Self::default();
        for _ in 0..reader.u32()? {
            tower.allowed.insert(reader.outpoint()?);
        }
        for _ in 0..reader.u32()? {
            let claim = reader.tx()?;
            let rival = match reader.byte()? {
                0 => None,
                1 => Some(reader.outpoint()?),
                _ => return None,
            };
            let relayed = match reader.byte()? {
                0 => None,
                1 => Some(Relayed {
                    child: reader.tx()?,
                    coin: (reader.outpoint()?, Amount::from_sat(reader.u64()?)),
                    feerate: reader.u64()?,
                    height: reader.u32()?,
                }),
                _ => return None,
            };
            tower.answers.push(Answer {
                claim,
                rival,
                relayed,
            });
        }
        reader.0.is_empty().then_some(tower)
    }
}

const STATE_MAGIC: &[u8; 8] = b"VOUTatq1";

fn put_tx(out: &mut Vec<u8>, tx: &Transaction) {
    let bytes = consensus::serialize(tx);
    out.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
    out.extend(bytes);
}

fn put_outpoint(out: &mut Vec<u8>, outpoint: Option<&OutPoint>) {
    match outpoint {
        None => out.push(0),
        Some(outpoint) => {
            out.push(1);
            out.extend(consensus::serialize(outpoint));
        }
    }
}

struct Reader<'a>(&'a [u8]);

impl Reader<'_> {
    fn take(&mut self, len: usize) -> Option<&[u8]> {
        let (head, rest) = (self.0.get(..len)?, self.0.get(len..)?);
        self.0 = rest;
        Some(head)
    }

    fn byte(&mut self) -> Option<u8> {
        Some(self.take(1)?[0])
    }

    fn u32(&mut self) -> Option<u32> {
        Some(u32::from_be_bytes(self.take(4)?.try_into().ok()?))
    }

    fn u64(&mut self) -> Option<u64> {
        Some(u64::from_be_bytes(self.take(8)?.try_into().ok()?))
    }

    fn outpoint(&mut self) -> Option<OutPoint> {
        consensus::deserialize(self.take(36)?).ok()
    }

    fn tx(&mut self) -> Option<Transaction> {
        let len = self.u32()? as usize;
        consensus::deserialize(self.take(len)?).ok()
    }
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;
    use std::collections::{BTreeMap, HashMap};

    use bitcoin::hashes::Hash;
    use lightning::ln::chan_utils::shared_anchor_script_pubkey;

    use super::*;

    #[derive(Default)]
    struct Chain {
        seen: RefCell<HashMap<Txid, Seen>>,
        spenders: RefCell<HashMap<OutPoint, Txid>>,
        coins: RefCell<BTreeMap<OutPoint, Amount>>,
        feerate: RefCell<u64>,
        relayed: RefCell<Vec<Vec<Transaction>>>,
    }

    impl Chain {
        fn confirm(&self, tx: &Transaction) {
            let txid = tx.compute_txid();
            self.seen.borrow_mut().insert(txid, Seen::Confirmed);
            for input in &tx.input {
                self.spenders
                    .borrow_mut()
                    .insert(input.previous_output, txid);
                self.coins.borrow_mut().remove(&input.previous_output);
            }
        }
    }

    impl TowerChain for Chain {
        fn seen(&self, txid: &Txid) -> Result<Seen, String> {
            Ok(*self.seen.borrow().get(txid).unwrap_or(&Seen::Unknown))
        }

        fn confirmed_spender(&self, outpoint: &OutPoint) -> Result<Option<Txid>, String> {
            Ok(self.spenders.borrow().get(outpoint).copied())
        }

        fn coins(&self, _: &ScriptBuf) -> Result<Vec<(OutPoint, Amount)>, String> {
            Ok(self.coins.borrow().iter().map(|(&o, &v)| (o, v)).collect())
        }

        fn feerate(&self) -> Result<u64, String> {
            Ok(*self.feerate.borrow())
        }

        fn publish_package(&self, package: &[Transaction]) -> Result<(), String> {
            self.relayed.borrow_mut().push(package.to_vec());
            Ok(())
        }
    }

    fn txid(n: u8) -> Txid {
        Txid::from_byte_array([n; 32])
    }

    fn outpoint(n: u8, vout: u32) -> OutPoint {
        OutPoint {
            txid: txid(n),
            vout,
        }
    }

    fn claim(spends: OutPoint) -> Transaction {
        Transaction {
            version: Version::non_standard(3),
            lock_time: LockTime::ZERO,
            input: vec![TxIn {
                previous_output: spends,
                witness: Witness::from_slice(&[vec![1; 72], vec![1], vec![1; 80]]),
                ..Default::default()
            }],
            output: vec![
                TxOut {
                    value: Amount::from_sat(354),
                    script_pubkey: ScriptBuf::new_p2wpkh(&bitcoin::WPubkeyHash::all_zeros()),
                },
                TxOut {
                    value: Amount::ZERO,
                    script_pubkey: shared_anchor_script_pubkey(),
                },
            ],
        }
    }

    fn key() -> FeeKey {
        FeeKey::new(SecretKey::from_slice(&[5; 32]).unwrap())
    }

    fn setup() -> (Chain, AssetTower, [Transaction; 3]) {
        let chain = Chain::default();
        *chain.feerate.borrow_mut() = 4;
        chain.seen.borrow_mut().insert(txid(1), Seen::Confirmed);
        chain
            .coins
            .borrow_mut()
            .insert(outpoint(50, 0), Amount::from_sat(50_000));
        chain
            .coins
            .borrow_mut()
            .insert(outpoint(60, 0), Amount::from_sat(900_000));
        let mut tower = AssetTower::default();
        tower.allow(outpoint(50, 0));
        let claims = [
            claim(outpoint(1, 0)),
            claim(outpoint(1, 1)),
            claim(outpoint(2, 0)),
        ];
        assert_eq!(tower.add(&txid(1), claims.to_vec()), 3);
        assert_eq!(tower.add(&txid(1), claims.to_vec()), 0, "held once");
        (chain, tower, claims)
    }

    #[test]
    fn a_child_spends_the_p2a_and_one_coin_and_pays_for_the_pair() {
        let key = key();
        let claim = claim(outpoint(1, 0));
        let coin = (outpoint(50, 0), Amount::from_sat(50_000));
        let child = fee_child(&claim, coin, &key, 10).unwrap();
        assert_eq!(child.version, Version::non_standard(3));
        assert_eq!(child.input[0].previous_output.txid, claim.compute_txid());
        assert_eq!(child.input[0].previous_output.vout, 1);
        assert!(child.input[0].witness.is_empty());
        assert_eq!(child.input[1].previous_output, coin.0);
        assert_eq!(child.output.len(), 1);
        assert_eq!(child.output[0].script_pubkey, key.script());

        let fee = coin.1 - child.output[0].value;
        let vbytes = (claim.weight() + child.weight()).to_wu().div_ceil(4);
        assert!(fee.to_sat() >= 10 * vbytes);
        assert!(fee.to_sat() <= 10 * (vbytes + 1));

        let sighash = SighashCache::new(&child)
            .p2wpkh_signature_hash(1, &key.script(), coin.1, EcdsaSighashType::All)
            .unwrap();
        let signature = bitcoin::ecdsa::Signature::from_slice(&child.input[1].witness[0]).unwrap();
        Secp256k1::verification_only()
            .verify_ecdsa(
                &Message::from_digest(sighash.to_byte_array()),
                &signature.signature,
                &key.public,
            )
            .unwrap();

        assert!(fee_child(&claim, (coin.0, Amount::from_sat(1_000)), &key, 10).is_none());
        let large = (coin.0, Amount::from_sat(200_000));
        let capped = fee_child(&claim, large, &key, 1_000_000).unwrap();
        assert_eq!(large.1 - capped.output[0].value, MAX_CHILD_FEE);
    }

    #[test]
    fn the_commitments_claims_go_out_at_once_and_the_second_stages_when_it_confirms() {
        let (chain, mut tower, claims) = setup();
        let key = key();
        chain
            .coins
            .borrow_mut()
            .insert(outpoint(51, 0), Amount::from_sat(40_000));
        tower.allow(outpoint(51, 0));

        let outcomes = tower.step(&chain, &key, 100);
        let relayed = chain.relayed.borrow().clone();
        assert_eq!(relayed.len(), 2, "{outcomes:?}");
        assert_eq!(relayed[0][0], claims[0]);
        assert_eq!(relayed[1][0], claims[1]);
        let coins: BTreeSet<_> = relayed
            .iter()
            .map(|p| p[1].input[1].previous_output)
            .collect();
        assert_eq!(coins, BTreeSet::from([outpoint(50, 0), outpoint(51, 0)]));

        tower.step(&chain, &key, 100);
        assert_eq!(chain.relayed.borrow().len(), 2);

        chain.seen.borrow_mut().insert(txid(2), Seen::Confirmed);
        chain.spenders.borrow_mut().insert(outpoint(1, 1), txid(2));
        let outcomes = tower.step(&chain, &key, 100);
        let htlc = claims[1].compute_txid();
        assert!(
            outcomes.contains(&Outcome::Moot { claim: htlc }),
            "{outcomes:?}"
        );
        let relayed = chain.relayed.borrow().clone();
        assert_eq!(relayed.len(), 3, "{outcomes:?}");
        assert_eq!(relayed[2][0], claims[2]);
        assert_eq!(
            relayed[2][1].input[1].previous_output,
            relayed[1][1].input[1].previous_output
        );
        assert_eq!(tower.pending(), 2);
    }

    #[test]
    fn an_unconfirmed_answer_is_bumped_on_its_coin_and_a_confirmed_one_returns_its_change() {
        let (chain, mut tower, claims) = setup();
        let key = key();
        tower.step(&chain, &key, 100);
        let first = chain.relayed.borrow()[0][1].clone();

        tower.step(&chain, &key, 101);
        let relayed = chain.relayed.borrow().clone();
        let bumped = relayed.last().unwrap()[1].clone();
        assert_eq!(
            bumped.input[1].previous_output,
            first.input[1].previous_output
        );
        assert!(bumped.output[0].value < first.output[0].value, "pays more");

        chain.confirm(&relayed.last().unwrap()[0]);
        chain.confirm(&bumped);
        let outcomes = tower.step(&chain, &key, 102);
        let claim = claims[0].compute_txid();
        assert!(
            outcomes.contains(&Outcome::Confirmed { claim }),
            "{outcomes:?}"
        );
        let change = OutPoint {
            txid: bumped.compute_txid(),
            vout: 0,
        };
        assert!(tower.allowed.contains(&change));
    }

    #[test]
    fn a_second_stages_claim_is_dropped_once_its_htlc_output_is_claimed_instead() {
        let (chain, mut tower, claims) = setup();
        let key = key();
        chain.confirm(&claims[1]);
        let outcomes = tower.step(&chain, &key, 100);
        let second = claims[2].compute_txid();
        assert!(
            outcomes.contains(&Outcome::Moot { claim: second }),
            "{outcomes:?}"
        );
    }

    #[test]
    fn the_state_survives_a_restart() {
        let (chain, mut tower, _) = setup();
        tower.step(&chain, &key(), 100);
        let decoded = AssetTower::decode(&tower.encode()).unwrap();
        assert_eq!(decoded, tower);
        assert!(AssetTower::decode(&tower.encode()[..20]).is_none());
    }
}
