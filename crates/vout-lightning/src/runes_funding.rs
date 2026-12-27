
use std::collections::BTreeMap;
use std::fmt;

use bitcoin::absolute::LockTime;
use bitcoin::transaction::Version;
use bitcoin::{
    Amount, FeeRate, OutPoint, ScriptBuf, Sequence, Transaction, TxIn, TxOut, Weight, Witness,
};
use lightning::events::bump_transaction::Utxo;
use lightning::ln::msgs::AssetChannelOpen;
use vout_runes::gate::{self, GateError};
use vout_runes::{Edict, RuneId, Runestone};

use crate::asset_funding::RuneOutputSource;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FundingInput {
    pub previous_output: OutPoint,
    pub value: Amount,
    pub runes: BTreeMap<RuneId, u128>,
    pub inscriptions: usize,
    pub satisfaction_weight: Weight,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FundingChange {
    pub runes: ScriptBuf,
    pub btc: ScriptBuf,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FundingTransaction {
    pub tx: Transaction,
    pub funding_output: u32,
    pub fee: Amount,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RunesFundingError {
    NotARune,
    Inscribed {
        input: usize,
    },
    ForeignRune {
        input: usize,
        id: RuneId,
    },
    InsufficientAsset {
        have: u128,
        need: u128,
    },
    InsufficientFunds {
        have: Amount,
        need: Amount,
    },
    Gate(GateError),
}

impl fmt::Display for RunesFundingError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotARune => write!(f, "the channel's asset is not a rune"),
            Self::Inscribed { input } => write!(f, "input {input} carries inscriptions"),
            Self::ForeignRune { input, id } => {
                write!(f, "input {input} carries rune {id}, not the channel's")
            }
            Self::InsufficientAsset { have, need } => {
                write!(
                    f,
                    "the inputs hold {have} of the rune, the channel takes {need}"
                )
            }
            Self::InsufficientFunds { have, need } => {
                write!(
                    f,
                    "the inputs hold {have}, the funding transaction needs {need}"
                )
            }
            Self::Gate(error) => write!(f, "gate refused: {error}"),
        }
    }
}

impl std::error::Error for RunesFundingError {}

pub fn funding_transaction(
    asset_open: &AssetChannelOpen,
    capacity: Amount,
    funding_script: ScriptBuf,
    inputs: &[FundingInput],
    change: &FundingChange,
    fee_rate: FeeRate,
) -> Result<FundingTransaction, RunesFundingError> {
    let (block, tx) = asset_open.rune_id().ok_or(RunesFundingError::NotARune)?;
    let id = RuneId::new(block, tx).ok_or(RunesFundingError::NotARune)?;

    let mut held: u128 = 0;
    for (index, input) in inputs.iter().enumerate() {
        if input.inscriptions > 0 {
            return Err(RunesFundingError::Inscribed { input: index });
        }
        if let Some(&foreign) = input.runes.keys().find(|&&rune| rune != id) {
            return Err(RunesFundingError::ForeignRune {
                input: index,
                id: foreign,
            });
        }
        held = held.saturating_add(input.runes.get(&id).copied().unwrap_or(0));
    }
    let need = u128::from(asset_open.funding_asset_amount);
    let rune_change = held
        .checked_sub(need)
        .ok_or(RunesFundingError::InsufficientAsset { have: held, need })?;

    let mut output = vec![TxOut {
        value: capacity,
        script_pubkey: funding_script,
    }];
    let runestone = if rune_change > 0 {
        output.push(TxOut {
            value: change.runes.minimal_non_dust(),
            script_pubkey: change.runes.clone(),
        });
        Runestone {
            edicts: vec![Edict {
                id,
                amount: need,
                output: 0,
            }],
            pointer: Some(1),
            ..Runestone::default()
        }
    } else {
        Runestone {
            pointer: Some(0),
            ..Runestone::default()
        }
    };
    let btc_change_index = output.len();
    output.push(TxOut {
        value: Amount::ZERO,
        script_pubkey: change.btc.clone(),
    });
    output.push(TxOut {
        value: Amount::ZERO,
        script_pubkey: runestone.encipher(),
    });

    let mut tx = Transaction {
        version: Version::TWO,
        lock_time: LockTime::ZERO,
        input: inputs
            .iter()
            .map(|input| TxIn {
                previous_output: input.previous_output,
                script_sig: ScriptBuf::new(),
                sequence: Sequence::ENABLE_LOCKTIME_NO_RBF,
                witness: Witness::new(),
            })
            .collect(),
        output,
    };

    let have = inputs.iter().map(|input| input.value).sum::<Amount>();
    let spent = tx.output.iter().map(|output| output.value).sum::<Amount>();
    let fee = fee(&tx, inputs, fee_rate);
    let btc_change = have
        .checked_sub(spent + fee)
        .ok_or(RunesFundingError::InsufficientFunds {
            have,
            need: spent + fee,
        })?;
    let fee = if btc_change >= change.btc.minimal_non_dust() {
        tx.output[btc_change_index].value = btc_change;
        fee
    } else {
        tx.output.remove(btc_change_index);
        fee + btc_change
    };

    let input_balances: Vec<_> = inputs.iter().map(|input| input.runes.clone()).collect();
    let mut expected = vec![BTreeMap::new(); tx.output.len()];
    expected[0].insert(id, need);
    if rune_change > 0 {
        expected[1].insert(id, rune_change);
    }
    gate::check(&input_balances, &tx, &expected).map_err(RunesFundingError::Gate)?;
    Ok(FundingTransaction {
        tx,
        funding_output: 0,
        fee,
    })
}

pub async fn fund_from(
    source: &impl RuneOutputSource,
    coins: &[Utxo],
    asset_open: &AssetChannelOpen,
    capacity: Amount,
    funding_script: ScriptBuf,
    change: &FundingChange,
    fee_rate: FeeRate,
) -> Result<FundingTransaction, RunesFundingError> {
    let (block, tx) = asset_open.rune_id().ok_or(RunesFundingError::NotARune)?;
    let id = RuneId::new(block, tx).ok_or(RunesFundingError::NotARune)?;

    let (mut rune_coins, mut btc_coins) = (Vec::new(), Vec::new());
    for coin in coins {
        let Ok(Some(mut held)) = source.output(coin.outpoint).await else {
            continue;
        };
        held.runes.retain(|_, amount| *amount > 0);
        if held.inscriptions > 0 || held.runes.keys().any(|&rune| rune != id) {
            continue;
        }
        let input = FundingInput {
            previous_output: coin.outpoint,
            value: coin.output.value,
            runes: held.runes,
            inscriptions: 0,
            satisfaction_weight: Weight::from_wu(coin.satisfaction_weight),
        };
        if input.runes.is_empty() {
            btc_coins.push(input);
        } else {
            rune_coins.push(input);
        }
    }
    rune_coins.sort_by_key(|input| std::cmp::Reverse(input.runes[&id]));
    btc_coins.sort_by_key(|input| std::cmp::Reverse(input.value));

    let need = u128::from(asset_open.funding_asset_amount);
    let mut inputs = Vec::new();
    let mut held: u128 = 0;
    for input in rune_coins {
        if held >= need {
            break;
        }
        held = held.saturating_add(input.runes[&id]);
        inputs.push(input);
    }
    let mut btc_coins = btc_coins.into_iter();
    loop {
        match funding_transaction(
            asset_open,
            capacity,
            funding_script.clone(),
            &inputs,
            change,
            fee_rate,
        ) {
            Err(RunesFundingError::InsufficientFunds { .. }) if btc_coins.len() > 0 => {
                inputs.extend(btc_coins.next());
            }
            built => return built,
        }
    }
}

fn fee(tx: &Transaction, inputs: &[FundingInput], fee_rate: FeeRate) -> Amount {
    let satisfaction = inputs
        .iter()
        .map(|input| input.satisfaction_weight)
        .sum::<Weight>();
    let weight = tx.weight() + satisfaction + Weight::from_wu(2);
    fee_rate.fee_wu(weight).unwrap_or(Amount::MAX_MONEY)
}

#[cfg(test)]
mod tests {
    use bitcoin::hashes::Hash;
    use bitcoin::{Txid, WPubkeyHash, WScriptHash};
    use vout_runes::Artifact;

    use super::*;

    const DOG: RuneId = RuneId {
        block: 840_000,
        tx: 3,
    };
    const CAPACITY: Amount = Amount::from_sat(100_000);
    const P2WPKH_SATISFACTION: Weight = Weight::from_wu(108);

    fn open(amount: u64) -> AssetChannelOpen {
        AssetChannelOpen::runes(DOG.block, DOG.tx, amount, 354)
    }

    fn input(n: u8, sat: u64, runes: &[(RuneId, u128)]) -> FundingInput {
        FundingInput {
            previous_output: OutPoint {
                txid: Txid::from_byte_array([n; 32]),
                vout: 0,
            },
            value: Amount::from_sat(sat),
            runes: runes.iter().copied().collect(),
            inscriptions: 0,
            satisfaction_weight: P2WPKH_SATISFACTION,
        }
    }

    fn change() -> FundingChange {
        FundingChange {
            runes: ScriptBuf::new_p2wpkh(&WPubkeyHash::from_byte_array([1; 20])),
            btc: ScriptBuf::new_p2wpkh(&WPubkeyHash::from_byte_array([2; 20])),
        }
    }

    fn funding_script() -> ScriptBuf {
        ScriptBuf::new_p2wsh(&WScriptHash::from_byte_array([9; 32]))
    }

    fn build(
        amount: u64,
        inputs: &[FundingInput],
    ) -> Result<FundingTransaction, RunesFundingError> {
        funding_transaction(
            &open(amount),
            CAPACITY,
            funding_script(),
            inputs,
            &change(),
            FeeRate::from_sat_per_vb_u32(2),
        )
    }

    fn runestone(tx: &Transaction) -> Runestone {
        match Runestone::decipher(tx) {
            Some(Artifact::Runestone(runestone)) => runestone,
            other => panic!("not a runestone: {other:?}"),
        }
    }

    #[test]
    fn leftover_rune_goes_to_rune_change_and_the_funding_output_takes_r() {
        let inputs = [input(1, 546, &[(DOG, 1_500)]), input(2, 200_000, &[])];
        let funding = build(1_000, &inputs).unwrap();
        let tx = &funding.tx;
        assert_eq!(tx.output.len(), 4);
        assert_eq!(tx.output[0].value, CAPACITY);
        assert_eq!(tx.output[0].script_pubkey, funding_script());
        assert_eq!(tx.output[1].script_pubkey, change().runes);
        assert_eq!(tx.output[2].script_pubkey, change().btc);
        let runestone = runestone(tx);
        assert_eq!(
            runestone.edicts,
            vec![Edict {
                id: DOG,
                amount: 1_000,
                output: 0
            }]
        );
        assert_eq!(runestone.pointer, Some(1));

        let out = tx.output.iter().map(|output| output.value).sum::<Amount>();
        assert_eq!(out + funding.fee, Amount::from_sat(200_546));
        assert!(funding.fee >= fee(tx, &inputs, FeeRate::from_sat_per_vb_u32(2)));
    }

    #[test]
    fn exactly_r_needs_no_edict_and_no_rune_change() {
        let inputs = [input(1, 546, &[(DOG, 1_000)]), input(2, 200_000, &[])];
        let tx = build(1_000, &inputs).unwrap().tx;
        assert_eq!(tx.output.len(), 3);
        let runestone = runestone(&tx);
        assert!(runestone.edicts.is_empty());
        assert_eq!(runestone.pointer, Some(0));
    }

    #[test]
    fn btc_change_below_dust_goes_to_the_fee() {
        let rich = build(
            1_000,
            &[input(1, 546, &[(DOG, 1_000)]), input(2, 200_000, &[])],
        )
        .unwrap();
        let btc_change = rich.tx.output[1].value;
        let short = Amount::from_sat(200_000) - btc_change + Amount::from_sat(100);
        let inputs = [
            input(1, 546, &[(DOG, 1_000)]),
            input(2, short.to_sat(), &[]),
        ];
        let funding = build(1_000, &inputs).unwrap();
        assert_eq!(funding.tx.output.len(), 2);
        let out = funding
            .tx
            .output
            .iter()
            .map(|output| output.value)
            .sum::<Amount>();
        assert_eq!(out + funding.fee, Amount::from_sat(546) + short);
    }

    #[test]
    fn inputs_that_cannot_fund_the_channel_are_refused() {
        assert_eq!(
            build(
                1_000,
                &[input(1, 546, &[(DOG, 999)]), input(2, 200_000, &[])]
            ),
            Err(RunesFundingError::InsufficientAsset {
                have: 999,
                need: 1_000
            })
        );
        assert!(matches!(
            build(
                1_000,
                &[input(1, 546, &[(DOG, 1_000)]), input(2, 50_000, &[])]
            ),
            Err(RunesFundingError::InsufficientFunds { .. })
        ));
    }

    #[test]
    fn foreign_runes_and_inscriptions_are_refused() {
        let other = RuneId {
            block: 840_000,
            tx: 4,
        };
        assert_eq!(
            build(
                1_000,
                &[
                    input(1, 546, &[(DOG, 1_000), (other, 5)]),
                    input(2, 200_000, &[])
                ]
            ),
            Err(RunesFundingError::ForeignRune {
                input: 0,
                id: other
            })
        );
        let mut inscribed = input(2, 200_000, &[]);
        inscribed.inscriptions = 1;
        assert_eq!(
            build(1_000, &[input(1, 546, &[(DOG, 1_000)]), inscribed]),
            Err(RunesFundingError::Inscribed { input: 1 })
        );
    }

    #[test]
    fn a_channel_of_another_protocol_is_refused() {
        let mut open = open(1_000);
        open.protocol = 2;
        let inputs = [input(1, 546, &[(DOG, 1_000)]), input(2, 200_000, &[])];
        assert_eq!(
            funding_transaction(
                &open,
                CAPACITY,
                funding_script(),
                &inputs,
                &change(),
                FeeRate::from_sat_per_vb_u32(2)
            ),
            Err(RunesFundingError::NotARune)
        );
    }

    struct Indexer(BTreeMap<u8, crate::asset_funding::IndexedOutput>);

    impl RuneOutputSource for Indexer {
        fn name(&self) -> &str {
            "indexer"
        }

        async fn output(
            &self,
            outpoint: OutPoint,
        ) -> Result<Option<crate::asset_funding::IndexedOutput>, String> {
            Ok(self.0.get(&outpoint.txid.to_byte_array()[0]).cloned())
        }
    }

    fn held(runes: &[(RuneId, u128)], inscriptions: usize) -> crate::asset_funding::IndexedOutput {
        crate::asset_funding::IndexedOutput {
            runes: runes.iter().copied().collect(),
            inscriptions,
        }
    }

    fn coin(n: u8, sat: u64) -> Utxo {
        Utxo {
            outpoint: input(n, sat, &[]).previous_output,
            output: TxOut {
                value: Amount::from_sat(sat),
                script_pubkey: ScriptBuf::new(),
            },
            satisfaction_weight: P2WPKH_SATISFACTION.to_wu(),
        }
    }

    async fn fund(
        amount: u64,
        indexer: &Indexer,
        coins: &[Utxo],
    ) -> Result<Transaction, RunesFundingError> {
        let funding = fund_from(
            indexer,
            coins,
            &open(amount),
            CAPACITY,
            funding_script(),
            &change(),
            FeeRate::from_sat_per_vb_u32(2),
        )
        .await?;
        Ok(funding.tx)
    }

    fn spent(tx: &Transaction) -> Vec<u8> {
        tx.input
            .iter()
            .map(|input| input.previous_output.txid.to_byte_array()[0])
            .collect()
    }

    #[tokio::test]
    async fn the_funder_takes_only_coins_its_indexer_vouches_for() {
        let other = RuneId { block: 1, tx: 1 };
        let indexer = Indexer(BTreeMap::from([
            (1, held(&[(DOG, 400)], 0)),
            (2, held(&[(DOG, 700)], 0)),
            (3, held(&[(DOG, 900)], 0)),
            (4, held(&[], 0)),
            (5, held(&[], 0)),
            (6, held(&[], 1)),
            (7, held(&[(DOG, 5), (other, 1)], 0)),
            (8, held(&[(other, 0)], 0)),
        ]));
        let coins = [
            coin(9, 900_000),
            coin(6, 800_000),
            coin(7, 700_000),
            coin(1, 546),
            coin(2, 546),
            coin(3, 546),
            coin(4, 60_000),
            coin(5, 70_000),
            coin(8, 80_000),
        ];

        let tx = fund(1_500, &indexer, &coins).await.unwrap();
        assert_eq!(spent(&tx), vec![3, 2, 8, 5]);

        assert_eq!(
            fund(2_001, &indexer, &coins).await,
            Err(RunesFundingError::InsufficientAsset {
                have: 2_000,
                need: 2_001
            })
        );
        assert!(matches!(
            fund(1_500, &indexer, &coins[..7]).await,
            Err(RunesFundingError::InsufficientFunds { .. })
        ));
    }
}
