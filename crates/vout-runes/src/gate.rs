
use std::collections::BTreeMap;
use std::fmt;

use bitcoin::Transaction;

use crate::{BalanceOverflow, Flaw, RuneId, allocate};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GateError {
    InputCount { inputs: usize, tx_inputs: usize },
    OutputCount { expected: usize, tx_outputs: usize },
    BalanceOverflow(RuneId),
    Cenotaph(Flaw),
    Etching,
    Mint,
    Burned(BTreeMap<RuneId, u128>),
    Mismatch {
        output: usize,
        expected: BTreeMap<RuneId, u128>,
        actual: BTreeMap<RuneId, u128>,
    },
}

impl fmt::Display for GateError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InputCount { inputs, tx_inputs } => write!(
                f,
                "{inputs} input balances given for a transaction with {tx_inputs} inputs"
            ),
            Self::OutputCount {
                expected,
                tx_outputs,
            } => write!(
                f,
                "{expected} expected allocations given for a transaction with {tx_outputs} outputs"
            ),
            Self::BalanceOverflow(id) => write!(f, "input balances of rune {id} overflow u128"),
            Self::Cenotaph(flaw) => write!(f, "runestone is a cenotaph: {flaw}"),
            Self::Etching => write!(f, "runestone etches a rune"),
            Self::Mint => write!(f, "runestone mints a rune"),
            Self::Burned(burned) => write!(f, "runes would be burned: {burned:?}"),
            Self::Mismatch {
                output,
                expected,
                actual,
            } => write!(
                f,
                "output {output} would hold {actual:?} instead of {expected:?}"
            ),
        }
    }
}

impl std::error::Error for GateError {}

impl From<BalanceOverflow> for GateError {
    fn from(BalanceOverflow(id): BalanceOverflow) -> Self {
        Self::BalanceOverflow(id)
    }
}

pub fn check(
    inputs: &[BTreeMap<RuneId, u128>],
    tx: &Transaction,
    expected: &[BTreeMap<RuneId, u128>],
) -> Result<(), GateError> {
    if inputs.len() != tx.input.len() {
        return Err(GateError::InputCount {
            inputs: inputs.len(),
            tx_inputs: tx.input.len(),
        });
    }

    if expected.len() != tx.output.len() {
        return Err(GateError::OutputCount {
            expected: expected.len(),
            tx_outputs: tx.output.len(),
        });
    }

    let allocation = allocate(inputs, tx)?;

    if let Some(flaw) = allocation.cenotaph {
        return Err(GateError::Cenotaph(flaw));
    }

    if allocation.has_etching {
        return Err(GateError::Etching);
    }

    if allocation.has_mint {
        return Err(GateError::Mint);
    }

    if !allocation.burned.is_empty() {
        return Err(GateError::Burned(allocation.burned));
    }

    for (output, (actual, expected)) in allocation.outputs.into_iter().zip(expected).enumerate() {
        if actual != *expected {
            return Err(GateError::Mismatch {
                output,
                expected: expected.clone(),
                actual,
            });
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use bitcoin::absolute::LockTime;
    use bitcoin::transaction::Version;
    use bitcoin::{Amount, ScriptBuf, TxIn, TxOut};

    use super::*;
    use crate::{Edict, Etching, Runestone};

    const RUNE: RuneId = RuneId {
        block: 840_000,
        tx: 1,
    };

    const ANCHOR: u32 = 0;
    const TO_REMOTE: u32 = 1;
    const TO_LOCAL: u32 = 2;
    const HTLC_A: u32 = 3;
    const HTLC_B: u32 = 4;
    const RUNESTONE: u32 = 5;

    fn output(value: u64, script: Vec<u8>) -> TxOut {
        TxOut {
            value: Amount::from_sat(value),
            script_pubkey: ScriptBuf::from_bytes(script),
        }
    }

    fn p2wsh(n: u8) -> Vec<u8> {
        let mut script = vec![0x00, 0x20];
        script.extend([n; 32]);
        script
    }

    fn commitment(runestone: Option<Runestone>) -> Transaction {
        let mut outputs = vec![
            output(240, vec![0x51, 0x02, 0x4e, 0x73]),
            output(10_000, p2wsh(1)),
            output(20_000, p2wsh(2)),
            output(354, p2wsh(3)),
            output(354, p2wsh(4)),
        ];
        if let Some(runestone) = runestone {
            outputs.push(TxOut {
                value: Amount::ZERO,
                script_pubkey: runestone.encipher(),
            });
        }
        Transaction {
            version: Version(3),
            lock_time: LockTime::ZERO,
            input: vec![TxIn::default()],
            output: outputs,
        }
    }

    fn edict(amount: u128, output: u32) -> Edict {
        Edict {
            id: RUNE,
            amount,
            output,
        }
    }

    fn channel_runestone() -> Runestone {
        Runestone {
            edicts: vec![edict(300, TO_REMOTE), edict(60, HTLC_A), edict(40, HTLC_B)],
            pointer: Some(TO_LOCAL),
            ..Runestone::default()
        }
    }

    fn funding() -> Vec<BTreeMap<RuneId, u128>> {
        vec![BTreeMap::from([(RUNE, 1_000)])]
    }

    fn expected() -> Vec<BTreeMap<RuneId, u128>> {
        let mut expected = vec![BTreeMap::new(); 6];
        expected[TO_REMOTE as usize].insert(RUNE, 300);
        expected[TO_LOCAL as usize].insert(RUNE, 600);
        expected[HTLC_A as usize].insert(RUNE, 60);
        expected[HTLC_B as usize].insert(RUNE, 40);
        expected
    }

    #[test]
    fn anchor_first_commitment_with_edicts_and_pointer_is_accepted() {
        let tx = commitment(Some(channel_runestone()));
        assert_eq!(check(&funding(), &tx, &expected()), Ok(()));
    }

    #[test]
    fn relying_on_the_default_output_is_refused() {
        let runestone = Runestone {
            pointer: None,
            ..channel_runestone()
        };
        let tx = commitment(Some(runestone));
        assert_eq!(
            check(&funding(), &tx, &expected()),
            Err(GateError::Mismatch {
                output: ANCHOR as usize,
                expected: BTreeMap::new(),
                actual: BTreeMap::from([(RUNE, 600)]),
            })
        );
    }

    #[test]
    fn missing_runestone_is_refused() {
        let tx = commitment(None);
        let mut expected = expected();
        expected.pop();
        assert_eq!(
            check(&funding(), &tx, &expected),
            Err(GateError::Mismatch {
                output: ANCHOR as usize,
                expected: BTreeMap::new(),
                actual: BTreeMap::from([(RUNE, 1_000)]),
            })
        );
    }

    #[test]
    fn cenotaph_is_refused() {
        let mut runestone = channel_runestone();
        runestone.edicts.push(edict(1, RUNESTONE + 2));
        let tx = commitment(Some(runestone));
        assert_eq!(
            check(&funding(), &tx, &expected()),
            Err(GateError::Cenotaph(Flaw::EdictOutput))
        );
    }

    #[test]
    fn rune_sent_to_an_op_return_is_refused() {
        let mut runestone = channel_runestone();
        runestone.edicts[2] = edict(40, RUNESTONE);
        let tx = commitment(Some(runestone));
        assert_eq!(
            check(&funding(), &tx, &expected()),
            Err(GateError::Burned(BTreeMap::from([(RUNE, 40)])))
        );
    }

    #[test]
    fn pointer_to_the_runestone_is_refused() {
        let runestone = Runestone {
            pointer: Some(RUNESTONE),
            ..channel_runestone()
        };
        let tx = commitment(Some(runestone));
        assert_eq!(
            check(&funding(), &tx, &expected()),
            Err(GateError::Burned(BTreeMap::from([(RUNE, 600)])))
        );
    }

    #[test]
    fn etching_and_mint_are_refused() {
        let runestone = Runestone {
            etching: Some(Etching::default()),
            ..channel_runestone()
        };
        let tx = commitment(Some(runestone));
        assert_eq!(check(&funding(), &tx, &expected()), Err(GateError::Etching));

        let runestone = Runestone {
            mint: Some(RUNE),
            ..channel_runestone()
        };
        let tx = commitment(Some(runestone));
        assert_eq!(check(&funding(), &tx, &expected()), Err(GateError::Mint));
    }

    #[test]
    fn input_and_output_counts_must_match() {
        let tx = commitment(Some(channel_runestone()));
        assert_eq!(
            check(&[], &tx, &expected()),
            Err(GateError::InputCount {
                inputs: 0,
                tx_inputs: 1
            })
        );
        assert_eq!(
            check(&funding(), &tx, &expected()[..5]),
            Err(GateError::OutputCount {
                expected: 5,
                tx_outputs: 6
            })
        );
    }

    #[test]
    fn rune_free_transaction_with_empty_expectations_is_accepted() {
        let tx = commitment(None);
        let empty = vec![BTreeMap::new(); 5];
        assert_eq!(check(&[BTreeMap::new()], &tx, &empty), Ok(()));
    }
}
