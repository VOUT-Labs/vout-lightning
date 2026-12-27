
use std::collections::BTreeMap;
use std::fmt;

use bitcoin::Transaction;

use crate::{Artifact, Edict, Flaw, RuneId, Runestone};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Allocation {
    pub outputs: Vec<BTreeMap<RuneId, u128>>,
    pub burned: BTreeMap<RuneId, u128>,
    pub cenotaph: Option<Flaw>,
    pub has_etching: bool,
    pub has_mint: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BalanceOverflow(pub RuneId);

impl fmt::Display for BalanceOverflow {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "input balances of rune {} overflow u128", self.0)
    }
}

impl std::error::Error for BalanceOverflow {}

pub fn allocate(
    inputs: &[BTreeMap<RuneId, u128>],
    tx: &Transaction,
) -> Result<Allocation, BalanceOverflow> {
    let artifact = Runestone::decipher(tx);

    let mut unallocated = BTreeMap::<RuneId, u128>::new();
    for balances in inputs {
        for (&id, &amount) in balances {
            let balance = unallocated.entry(id).or_default();
            *balance = balance.checked_add(amount).ok_or(BalanceOverflow(id))?;
        }
    }

    let mut allocated = vec![BTreeMap::<RuneId, u128>::new(); tx.output.len()];

    if let Some(Artifact::Runestone(runestone)) = &artifact {
        for &Edict { id, amount, output } in &runestone.edicts {
            let output = usize::try_from(output).unwrap();

            if id == RuneId::default() {
                continue;
            }

            let Some(balance) = unallocated.get_mut(&id) else {
                continue;
            };

            let mut allocate = |balance: &mut u128, amount: u128, output: usize| {
                if amount > 0 {
                    *balance -= amount;
                    *allocated[output].entry(id).or_default() += amount;
                }
            };

            if output == tx.output.len() {
                let destinations = tx
                    .output
                    .iter()
                    .enumerate()
                    .filter_map(|(output, tx_out)| {
                        (!tx_out.script_pubkey.is_op_return()).then_some(output)
                    })
                    .collect::<Vec<usize>>();

                if !destinations.is_empty() {
                    if amount == 0 {
                        let amount = *balance / destinations.len() as u128;
                        let remainder =
                            usize::try_from(*balance % destinations.len() as u128).unwrap();

                        for (i, output) in destinations.iter().enumerate() {
                            allocate(
                                balance,
                                if i < remainder { amount + 1 } else { amount },
                                *output,
                            );
                        }
                    } else {
                        for output in destinations {
                            let amount = amount.min(*balance);
                            allocate(balance, amount, output);
                        }
                    }
                }
            } else {
                let amount = if amount == 0 {
                    *balance
                } else {
                    amount.min(*balance)
                };

                allocate(balance, amount, output);
            }
        }
    }

    let mut burned = BTreeMap::<RuneId, u128>::new();

    if let Some(Artifact::Cenotaph(_)) = artifact {
        for (id, balance) in unallocated {
            if balance > 0 {
                *burned.entry(id).or_default() += balance;
            }
        }
    } else {
        let pointer = match &artifact {
            Some(Artifact::Runestone(runestone)) => runestone.pointer,
            _ => None,
        };

        let vout = pointer
            .map(|pointer| usize::try_from(pointer).unwrap())
            .or_else(|| {
                tx.output
                    .iter()
                    .position(|tx_out| !tx_out.script_pubkey.is_op_return())
            });

        let destination = match vout {
            Some(vout) => &mut allocated[vout],
            None => &mut burned,
        };

        for (id, balance) in unallocated {
            if balance > 0 {
                *destination.entry(id).or_default() += balance;
            }
        }
    }

    for (balances, tx_out) in allocated.iter_mut().zip(&tx.output) {
        if tx_out.script_pubkey.is_op_return() {
            for (id, balance) in std::mem::take(balances) {
                *burned.entry(id).or_default() += balance;
            }
        }
    }

    let (has_etching, has_mint) = match &artifact {
        Some(Artifact::Runestone(runestone)) => {
            (runestone.etching.is_some(), runestone.mint.is_some())
        }
        Some(Artifact::Cenotaph(cenotaph)) => {
            (cenotaph.etching.is_some(), cenotaph.mint.is_some())
        }
        None => (false, false),
    };

    Ok(Allocation {
        outputs: allocated,
        burned,
        cenotaph: match artifact {
            Some(Artifact::Cenotaph(cenotaph)) => cenotaph.flaw,
            _ => None,
        },
        has_etching,
        has_mint,
    })
}

#[cfg(test)]
mod tests {
    use bitcoin::absolute::LockTime;
    use bitcoin::opcodes::all::OP_RETURN;
    use bitcoin::script::Builder;
    use bitcoin::transaction::Version;
    use bitcoin::{Amount, ScriptBuf, TxIn, TxOut};

    use super::*;

    const RUNE: RuneId = RuneId {
        block: 840_000,
        tx: 1,
    };
    const OTHER: RuneId = RuneId {
        block: 840_000,
        tx: 7,
    };

    fn payee(n: u8) -> TxOut {
        let mut script = vec![0x00, 0x14];
        script.extend([n; 20]);
        TxOut {
            value: Amount::from_sat(546),
            script_pubkey: ScriptBuf::from_bytes(script),
        }
    }

    fn op_return() -> TxOut {
        TxOut {
            value: Amount::ZERO,
            script_pubkey: Builder::new()
                .push_opcode(OP_RETURN)
                .push_slice(b"vout")
                .into_script(),
        }
    }

    fn stone(runestone: Runestone) -> TxOut {
        TxOut {
            value: Amount::ZERO,
            script_pubkey: runestone.encipher(),
        }
    }

    fn edicts(edicts: &[(RuneId, u128, u32)]) -> Runestone {
        Runestone {
            edicts: edicts
                .iter()
                .map(|&(id, amount, output)| Edict { id, amount, output })
                .collect(),
            ..Runestone::default()
        }
    }

    fn tx(output: Vec<TxOut>) -> Transaction {
        Transaction {
            version: Version(2),
            lock_time: LockTime::ZERO,
            input: vec![TxIn::default()],
            output,
        }
    }

    fn map(entries: &[(RuneId, u128)]) -> BTreeMap<RuneId, u128> {
        entries.iter().copied().collect()
    }

    fn run(inputs: &[(RuneId, u128)], tx: &Transaction) -> Allocation {
        allocate(&[map(inputs)], tx).unwrap()
    }

    #[track_caller]
    fn assert_outputs(allocation: &Allocation, expected: &[&[(RuneId, u128)]]) {
        let expected = expected
            .iter()
            .map(|entries| map(entries))
            .collect::<Vec<_>>();
        assert_eq!(allocation.outputs, expected);
    }

    #[test]
    fn no_runestone_goes_to_first_non_op_return_output() {
        let allocation = run(
            &[(RUNE, 100), (OTHER, 5)],
            &tx(vec![op_return(), payee(1), payee(2)]),
        );
        assert_outputs(&allocation, &[&[], &[(RUNE, 100), (OTHER, 5)], &[]]);
        assert!(allocation.burned.is_empty());
        assert_eq!(allocation.cenotaph, None);
    }

    #[test]
    fn no_runestone_and_only_op_returns_burns() {
        let allocation = run(&[(RUNE, 100)], &tx(vec![op_return(), op_return()]));
        assert_outputs(&allocation, &[&[], &[]]);
        assert_eq!(allocation.burned, map(&[(RUNE, 100)]));
    }

    #[test]
    fn inputs_are_summed() {
        let allocation = allocate(
            &[map(&[(RUNE, 60)]), map(&[]), map(&[(RUNE, 40), (OTHER, 1)])],
            &tx(vec![payee(0)]),
        )
        .unwrap();
        assert_outputs(&allocation, &[&[(RUNE, 100), (OTHER, 1)]]);
    }

    #[test]
    fn input_overflow_is_refused() {
        assert_eq!(
            allocate(
                &[map(&[(RUNE, u128::MAX)]), map(&[(RUNE, 1)])],
                &tx(vec![payee(0)]),
            ),
            Err(BalanceOverflow(RUNE)),
        );
    }

    #[test]
    fn edict_amount_is_capped_at_the_unallocated_balance() {
        let runestone = Runestone {
            pointer: Some(1),
            ..edicts(&[(RUNE, 150, 0)])
        };
        let allocation = run(&[(RUNE, 100)], &tx(vec![payee(0), payee(1), stone(runestone)]));
        assert_outputs(&allocation, &[&[(RUNE, 100)], &[], &[]]);
    }

    #[test]
    fn edicts_apply_in_order_and_zero_takes_the_rest() {
        let runestone = edicts(&[(RUNE, 30, 1), (RUNE, 0, 2), (RUNE, 10, 0)]);
        let allocation = run(
            &[(RUNE, 100)],
            &tx(vec![payee(0), payee(1), payee(2), stone(runestone)]),
        );
        assert_outputs(&allocation, &[&[], &[(RUNE, 30)], &[(RUNE, 70)], &[]]);
    }

    #[test]
    fn zero_amount_split_gives_the_remainder_to_the_first_outputs() {
        let runestone = edicts(&[(RUNE, 0, 5)]);
        let allocation = run(
            &[(RUNE, 11)],
            &tx(vec![payee(0), op_return(), payee(2), payee(3), stone(runestone)]),
        );
        assert_outputs(
            &allocation,
            &[&[(RUNE, 4)], &[], &[(RUNE, 4)], &[(RUNE, 3)], &[]],
        );
        assert!(allocation.burned.is_empty());
    }

    #[test]
    fn fixed_amount_split_gives_each_output_its_amount_until_exhausted() {
        let runestone = Runestone {
            pointer: Some(0),
            ..edicts(&[(RUNE, 4, 4)])
        };
        let allocation = run(
            &[(RUNE, 10)],
            &tx(vec![payee(0), payee(1), payee(2), stone(runestone)]),
        );
        assert_outputs(&allocation, &[&[(RUNE, 4)], &[(RUNE, 4)], &[(RUNE, 2)], &[]]);

        let runestone = edicts(&[(RUNE, 4, 4)]);
        let allocation = run(
            &[(RUNE, 5)],
            &tx(vec![payee(0), payee(1), payee(2), stone(runestone)]),
        );
        assert_outputs(&allocation, &[&[(RUNE, 4)], &[(RUNE, 1)], &[], &[]]);
    }

    #[test]
    fn split_with_only_op_return_outputs_does_nothing() {
        let runestone = edicts(&[(RUNE, 0, 2)]);
        let allocation = run(&[(RUNE, 10)], &tx(vec![op_return(), stone(runestone)]));
        assert_eq!(allocation.burned, map(&[(RUNE, 10)]));
    }

    #[test]
    fn pointer_overrides_the_default_output() {
        let runestone = Runestone {
            pointer: Some(1),
            ..Runestone::default()
        };
        let allocation = run(&[(RUNE, 100)], &tx(vec![payee(0), payee(1), stone(runestone)]));
        assert_outputs(&allocation, &[&[], &[(RUNE, 100)], &[]]);
    }

    #[test]
    fn pointer_to_an_op_return_burns() {
        let runestone = Runestone {
            pointer: Some(1),
            ..Runestone::default()
        };
        let allocation = run(&[(RUNE, 100)], &tx(vec![payee(0), stone(runestone)]));
        assert_outputs(&allocation, &[&[], &[]]);
        assert_eq!(allocation.burned, map(&[(RUNE, 100)]));
    }

    #[test]
    fn edict_to_an_op_return_burns() {
        let runestone = edicts(&[(RUNE, 40, 1)]);
        let allocation = run(&[(RUNE, 100)], &tx(vec![payee(0), stone(runestone)]));
        assert_outputs(&allocation, &[&[(RUNE, 60)], &[]]);
        assert_eq!(allocation.burned, map(&[(RUNE, 40)]));
    }

    #[test]
    fn cenotaph_burns_every_input_rune() {
        let runestone = edicts(&[(RUNE, 1, 3)]);
        let allocation = run(
            &[(RUNE, 100), (OTHER, 5)],
            &tx(vec![payee(0), stone(runestone)]),
        );
        assert_eq!(allocation.cenotaph, Some(Flaw::EdictOutput));
        assert_outputs(&allocation, &[&[], &[]]);
        assert_eq!(allocation.burned, map(&[(RUNE, 100), (OTHER, 5)]));
    }

    #[test]
    fn out_of_range_pointer_is_a_cenotaph() {
        let runestone = Runestone {
            pointer: Some(2),
            ..Runestone::default()
        };
        let allocation = run(&[(RUNE, 100)], &tx(vec![payee(0), stone(runestone)]));
        assert_eq!(allocation.cenotaph, Some(Flaw::UnrecognizedEvenTag));
        assert_eq!(allocation.burned, map(&[(RUNE, 100)]));
    }

    #[test]
    fn only_the_first_runestone_counts() {
        let broken = TxOut {
            value: Amount::ZERO,
            script_pubkey: ScriptBuf::from_bytes(vec![
                OP_RETURN.to_u8(),
                Runestone::MAGIC_NUMBER.to_u8(),
                bitcoin::opcodes::all::OP_VERIFY.to_u8(),
            ]),
        };
        let valid = stone(edicts(&[(RUNE, 100, 0)]));
        let allocation = run(&[(RUNE, 100)], &tx(vec![payee(0), broken, valid]));
        assert_eq!(allocation.cenotaph, Some(Flaw::Opcode));
        assert_eq!(allocation.burned, map(&[(RUNE, 100)]));
    }

    #[test]
    fn edict_for_0_0_without_an_etching_is_skipped() {
        let runestone = edicts(&[(RuneId::default(), 50, 1)]);
        let allocation = run(&[(RUNE, 100)], &tx(vec![payee(0), payee(1), stone(runestone)]));
        assert_outputs(&allocation, &[&[(RUNE, 100)], &[], &[]]);
    }

    #[test]
    fn edict_for_a_rune_not_in_the_inputs_is_skipped() {
        let runestone = edicts(&[(OTHER, 50, 1)]);
        let allocation = run(&[(RUNE, 100)], &tx(vec![payee(0), payee(1), stone(runestone)]));
        assert_outputs(&allocation, &[&[(RUNE, 100)], &[], &[]]);
        assert!(allocation.burned.is_empty());
    }

    #[test]
    fn edicts_for_different_runes_are_independent() {
        let runestone = Runestone {
            pointer: Some(0),
            ..edicts(&[(OTHER, 2, 1), (RUNE, 30, 1)])
        };
        let allocation = run(
            &[(RUNE, 100), (OTHER, 5)],
            &tx(vec![payee(0), payee(1), stone(runestone)]),
        );
        assert_outputs(
            &allocation,
            &[&[(RUNE, 70), (OTHER, 3)], &[(RUNE, 30), (OTHER, 2)], &[]],
        );
    }

    #[test]
    fn etching_and_mint_are_flagged() {
        let runestone = Runestone {
            mint: Some(OTHER),
            ..Runestone::default()
        };
        let allocation = run(&[(RUNE, 1)], &tx(vec![payee(0), stone(runestone)]));
        assert!(allocation.has_mint);
        assert!(!allocation.has_etching);

        let runestone = Runestone {
            etching: Some(crate::Etching::default()),
            ..Runestone::default()
        };
        let allocation = run(&[(RUNE, 1)], &tx(vec![payee(0), stone(runestone)]));
        assert!(allocation.has_etching);
        assert!(!allocation.has_mint);
    }
}
