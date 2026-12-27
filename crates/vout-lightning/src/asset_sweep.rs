
use std::collections::BTreeMap;
use std::fmt;

use bitcoin::absolute::LockTime;
use bitcoin::transaction::Version;
use bitcoin::{
    Amount, FeeRate, OutPoint, Psbt, ScriptBuf, Sequence, Transaction, TxIn, TxOut, Weight, Witness,
};
use lightning::events::bump_transaction::Utxo;
use lightning::sign::{DelayedPaymentOutputDescriptor, SpendableOutputDescriptor};
use vout_runes::RuneId;
use vout_runes::gate::{self, GateError};

pub use crate::asset_hold::AssetSweepHold;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HeldOutput {
    pub descriptor: SpendableOutputDescriptor,
    pub runes: BTreeMap<RuneId, u128>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct AssetSweep {
    pub psbt: Psbt,
    pub fee: Amount,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AssetSweepError {
    Empty,
    Duplicate(OutPoint),
    Overflow(RuneId),
    InsufficientFunds {
        have: Amount,
        need: Amount,
    },
    Gate(GateError),
}

impl fmt::Display for AssetSweepError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Empty => write!(f, "nothing to sweep"),
            Self::Duplicate(outpoint) => write!(f, "{outpoint} is spent twice"),
            Self::Overflow(id) => write!(f, "the swept balances of rune {id} overflow"),
            Self::InsufficientFunds { have, need } => {
                write!(f, "the sweep has {have} and needs {need}")
            }
            Self::Gate(error) => write!(f, "gate refused: {error}"),
        }
    }
}

impl std::error::Error for AssetSweepError {}

const P2WPKH_WITNESS_WEIGHT: u64 = 1 + 1 + 73 + 1 + 33;

fn held_input(descriptor: &SpendableOutputDescriptor) -> (TxIn, TxOut, u64) {
    let (outpoint, output, sequence, witness_weight) = match descriptor {
        SpendableOutputDescriptor::StaticPaymentOutput(descriptor) => {
            let sequence = if descriptor.needs_csv_1_for_spend() {
                Sequence::from_consensus(1)
            } else {
                Sequence::ZERO
            };
            (
                descriptor.outpoint,
                &descriptor.output,
                sequence,
                descriptor.max_witness_length(),
            )
        }
        SpendableOutputDescriptor::DelayedPaymentOutput(descriptor) => (
            descriptor.outpoint,
            &descriptor.output,
            Sequence(u32::from(descriptor.to_self_delay)),
            DelayedPaymentOutputDescriptor::MAX_WITNESS_LENGTH,
        ),
        SpendableOutputDescriptor::StaticOutput {
            outpoint, output, ..
        } => (*outpoint, output, Sequence::ZERO, P2WPKH_WITNESS_WEIGHT),
    };
    let input = TxIn {
        previous_output: outpoint.into_bitcoin_outpoint(),
        script_sig: ScriptBuf::new(),
        sequence,
        witness: Witness::new(),
    };
    (input, output.clone(), witness_weight)
}

pub fn sweep_transaction(
    held: &[HeldOutput],
    fee_coins: &[Utxo],
    rune_destination: ScriptBuf,
    change: ScriptBuf,
    fee_rate: FeeRate,
) -> Result<AssetSweep, AssetSweepError> {
    if held.is_empty() {
        return Err(AssetSweepError::Empty);
    }
    let mut runes: BTreeMap<RuneId, u128> = BTreeMap::new();
    for output in held {
        for (&id, &amount) in &output.runes {
            let total = runes.entry(id).or_default();
            *total = total
                .checked_add(amount)
                .ok_or(AssetSweepError::Overflow(id))?;
        }
    }
    runes.retain(|_, amount| *amount > 0);

    let mut inputs: Vec<(TxIn, TxOut, u64)> = held
        .iter()
        .map(|output| held_input(&output.descriptor))
        .collect();
    let mut output = Vec::new();
    if !runes.is_empty() {
        output.push(TxOut {
            value: rune_destination.minimal_non_dust(),
            script_pubkey: rune_destination,
        });
    }
    let change_index = output.len();
    output.push(TxOut {
        value: Amount::ZERO,
        script_pubkey: change.clone(),
    });

    let mut coins = fee_coins.iter();
    let (tx, fee) = loop {
        let mut tx = Transaction {
            version: Version::TWO,
            lock_time: LockTime::ZERO,
            input: inputs.iter().map(|(input, ..)| input.clone()).collect(),
            output: output.clone(),
        };
        let mut seen = std::collections::HashSet::new();
        if let Some(input) = tx
            .input
            .iter()
            .find(|input| !seen.insert(input.previous_output))
        {
            return Err(AssetSweepError::Duplicate(input.previous_output));
        }
        let have = inputs
            .iter()
            .map(|(_, spent, _)| spent.value)
            .sum::<Amount>();
        let carried = tx.output.iter().map(|output| output.value).sum::<Amount>();
        let satisfaction = inputs.iter().map(|&(.., weight)| weight).sum::<u64>();
        let weight = tx.weight() + Weight::from_wu(satisfaction + 2);
        let fee = fee_rate.fee_wu(weight).unwrap_or(Amount::MAX_MONEY);
        match have.checked_sub(carried + fee) {
            Some(left) if left >= change.minimal_non_dust() => {
                tx.output[change_index].value = left;
                break (tx, fee);
            }
            Some(left) if tx.output.len() > 1 => {
                tx.output.remove(change_index);
                break (tx, fee + left);
            }
            _ => match coins.next() {
                Some(coin) => inputs.push((
                    TxIn {
                        previous_output: coin.outpoint,
                        script_sig: ScriptBuf::new(),
                        sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
                        witness: Witness::new(),
                    },
                    coin.output.clone(),
                    coin.satisfaction_weight,
                )),
                None => {
                    return Err(AssetSweepError::InsufficientFunds {
                        have,
                        need: carried + fee,
                    });
                }
            },
        }
    };

    let input_runes: Vec<_> = (0..tx.input.len())
        .map(|index| {
            held.get(index)
                .map(|output| output.runes.clone())
                .unwrap_or_default()
        })
        .collect();
    let mut expected = vec![BTreeMap::new(); tx.output.len()];
    if !runes.is_empty() {
        expected[0] = runes;
    }
    gate::check(&input_runes, &tx, &expected).map_err(AssetSweepError::Gate)?;

    let mut psbt = Psbt::from_unsigned_tx(tx).expect("an unsigned transaction");
    for (input, (_, spent, _)) in psbt.inputs.iter_mut().zip(&inputs) {
        input.witness_utxo = Some(spent.clone());
    }
    Ok(AssetSweep { psbt, fee })
}

pub fn signed_sweep(
    psbt: Psbt,
    held: usize,
    sign_wallet: impl FnOnce(Psbt) -> Result<Transaction, ()>,
) -> Result<Transaction, String> {
    let node: Vec<Option<Witness>> = psbt
        .inputs
        .iter()
        .map(|input| input.final_script_witness.clone())
        .collect();
    let mut tx = if psbt.unsigned_tx.input.len() > held {
        sign_wallet(psbt).map_err(|()| "the wallet did not sign the fee inputs".to_owned())?
    } else {
        psbt.unsigned_tx
    };
    for (index, input) in tx.input.iter_mut().enumerate().take(held) {
        input.witness = node
            .get(index)
            .cloned()
            .flatten()
            .ok_or_else(|| format!("held input {index} is not signed"))?;
    }
    if let Some(index) = tx.input.iter().position(|input| input.witness.is_empty()) {
        return Err(format!("input {index} is not signed"));
    }
    Ok(tx)
}

#[cfg(test)]
mod tests {
    use bitcoin::hashes::Hash;
    use bitcoin::{Txid, WPubkeyHash};
    use lightning::chain::transaction::OutPoint as LdkOutPoint;
    use vout_runes::Runestone;

    use super::*;
    use std::sync::Arc;
    use lightning::ln::types::ChannelId;
    use lightning_persister::fs_store::FilesystemStore;

    const DOG: RuneId = RuneId {
        block: 840_000,
        tx: 3,
    };
    const FEE_RATE: FeeRate = FeeRate::from_sat_per_vb_u32(2);

    fn node_signed(inputs: u8, held: u8) -> Psbt {
        let tx = Transaction {
            version: Version::TWO,
            lock_time: LockTime::ZERO,
            input: (0..inputs)
                .map(|n| TxIn {
                    previous_output: OutPoint::new(Txid::from_byte_array([n; 32]), 0),
                    ..TxIn::default()
                })
                .collect(),
            output: vec![TxOut { value: Amount::from_sat(330), script_pubkey: ScriptBuf::new() }],
        };
        let mut psbt = Psbt::from_unsigned_tx(tx).unwrap();
        for (n, input) in psbt.inputs.iter_mut().enumerate().take(held.into()) {
            input.final_script_witness = Some(Witness::from_slice(&[vec![0xa0 + n as u8]]));
        }
        psbt
    }

    #[test]
    fn a_sweep_its_outputs_pay_for_never_asks_the_wallet() {
        let tx = signed_sweep(node_signed(1, 1), 1, |_| panic!("the wallet was asked")).unwrap();
        assert_eq!(tx.input[0].witness, Witness::from_slice(&[vec![0xa0]]));
    }

    #[test]
    fn a_sweep_with_fee_coins_keeps_the_node_witnesses_beside_the_wallet_ones() {
        let tx = signed_sweep(node_signed(3, 2), 2, |psbt| {
            let mut tx = psbt.unsigned_tx;
            tx.input[2].witness = Witness::from_slice(&[vec![0xb2]]);
            Ok(tx)
        })
        .unwrap();
        let witnesses: Vec<_> = tx.input.iter().map(|input| input.witness.to_vec()).collect();
        assert_eq!(witnesses, vec![vec![vec![0xa0]], vec![vec![0xa1]], vec![vec![0xb2]]]);
    }

    #[test]
    fn an_unsigned_input_is_never_broadcast() {
        assert!(signed_sweep(node_signed(2, 1), 2, |_| panic!("no fee coins")).is_err(), "held input unsigned");
        assert!(signed_sweep(node_signed(2, 1), 1, |psbt| Ok(psbt.unsigned_tx)).is_err(), "wallet input unsigned");
        assert!(signed_sweep(node_signed(2, 1), 1, |_| Err(())).is_err(), "wallet refused");
    }

    fn script(n: u8) -> ScriptBuf {
        ScriptBuf::new_p2wpkh(&WPubkeyHash::from_byte_array([n; 20]))
    }

    fn held(n: u8, sat: u64, runes: &[(RuneId, u128)]) -> HeldOutput {
        HeldOutput {
            descriptor: SpendableOutputDescriptor::StaticOutput {
                outpoint: LdkOutPoint {
                    txid: Txid::from_byte_array([n; 32]),
                    index: 0,
                },
                output: TxOut {
                    value: Amount::from_sat(sat),
                    script_pubkey: script(n),
                },
                channel_keys_id: Some([n; 32]),
            },
            runes: runes.iter().copied().collect(),
        }
    }

    fn coin(n: u8, sat: u64) -> Utxo {
        Utxo {
            outpoint: OutPoint {
                txid: Txid::from_byte_array([100 + n; 32]),
                vout: 1,
            },
            output: TxOut {
                value: Amount::from_sat(sat),
                script_pubkey: script(100 + n),
            },
            satisfaction_weight: 4 + 1 + P2WPKH_WITNESS_WEIGHT,
        }
    }

    fn sweep(held: &[HeldOutput], coins: &[Utxo]) -> Result<AssetSweep, AssetSweepError> {
        sweep_transaction(held, coins, script(1), script(2), FEE_RATE)
    }

    #[test]
    fn a_carrier_sized_claim_is_swept_with_a_fee_coin_and_keeps_its_runes_at_output_0() {
        let claim = held(7, 354, &[(DOG, 300)]);
        let sweep = sweep(&[claim], &[coin(1, 10_000), coin(2, 10_000)]).unwrap();
        let tx = &sweep.psbt.unsigned_tx;
        assert_eq!(tx.input.len(), 2, "one coin is enough");
        assert_eq!(tx.output.len(), 2);
        assert_eq!(tx.output[0].script_pubkey, script(1));
        assert_eq!(tx.output[0].value, script(1).minimal_non_dust());
        assert_eq!(tx.output[1].script_pubkey, script(2));
        assert!(Runestone::decipher(tx).is_none(), "no runestone");
        let out = tx.output.iter().map(|output| output.value).sum::<Amount>();
        assert_eq!(out + sweep.fee, Amount::from_sat(10_354));
        assert!(
            sweep
                .psbt
                .inputs
                .iter()
                .all(|input| input.witness_utxo.is_some())
        );
    }

    #[test]
    fn a_large_balance_pays_its_own_fee_and_several_outputs_share_one_destination() {
        let other = RuneId {
            block: 840_000,
            tx: 4,
        };
        let outputs = [
            held(7, 90_000, &[(DOG, 600)]),
            held(8, 354, &[(DOG, 400), (other, 5)]),
        ];
        let sweep = sweep(&outputs, &[coin(1, 10_000)]).unwrap();
        let tx = &sweep.psbt.unsigned_tx;
        assert_eq!(tx.input.len(), 2, "no coin needed");
        assert_eq!(tx.output.len(), 2);
        let out = tx.output.iter().map(|output| output.value).sum::<Amount>();
        assert_eq!(out + sweep.fee, Amount::from_sat(90_354));
    }

    #[test]
    fn outputs_without_runes_are_swept_to_change_alone() {
        let sweep = sweep(&[held(7, 50_000, &[])], &[]).unwrap();
        let tx = &sweep.psbt.unsigned_tx;
        assert_eq!(tx.output.len(), 1);
        assert_eq!(tx.output[0].script_pubkey, script(2));
    }

    #[test]
    fn a_sweep_that_cannot_pay_or_spends_an_outpoint_twice_is_refused() {
        let claim = held(7, 354, &[(DOG, 300)]);
        assert!(matches!(
            sweep(&[claim.clone()], &[coin(1, 300)]),
            Err(AssetSweepError::InsufficientFunds { .. })
        ));
        assert!(matches!(
            sweep(&[claim.clone(), claim], &[coin(1, 10_000)]),
            Err(AssetSweepError::Duplicate(_))
        ));
        assert_eq!(sweep(&[], &[]), Err(AssetSweepError::Empty));
    }

    #[test]
    fn held_outputs_survive_a_restart_until_released() {
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(FilesystemStore::new(dir.path().to_path_buf()));
        let hold = AssetSweepHold::new(store.clone());
        let claim = held(7, 354, &[(DOG, 300)]).descriptor;
        let channel_id = Some(ChannelId([3; 32]));
        hold.hold(&[claim.clone()], channel_id).unwrap();
        hold.hold(&[claim.clone()], channel_id).unwrap();

        let reopened = AssetSweepHold::new(store);
        let pending = reopened.pending().unwrap();
        assert_eq!(pending.len(), 1);
        assert_eq!(pending[0].descriptor, claim);
        assert_eq!(pending[0].channel_id, channel_id);

        let mut conflicting = claim.clone();
        if let SpendableOutputDescriptor::StaticOutput { output, .. } = &mut conflicting {
            output.value = Amount::from_sat(999);
        }
        assert!(reopened.hold(&[conflicting], channel_id).is_err());
        assert_eq!(reopened.pending().unwrap()[0].descriptor, claim);

        reopened
            .release(&claim.spendable_outpoint().into_bitcoin_outpoint())
            .unwrap();
        assert!(reopened.pending().unwrap().is_empty());
    }
}
