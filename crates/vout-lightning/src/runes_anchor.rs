
use std::collections::BTreeMap;
use std::fmt;

use bitcoin::{Amount, ScriptBuf, Transaction, TxOut};
use lightning::ln::chan_utils::{AssetClosingRequest, AssetCommitmentRequest};
use lightning::ln::msgs::AssetChannelOpen;
use vout_runes::gate::{self, GateError};
use vout_runes::{Edict, RuneId, Runestone};

pub const MAX_RUNESTONE_LEN: usize = 83;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RunesAnchorError {
    NotARune,
    Unplaced {
        amount: u64,
    },
    BelowCarrier {
        output: u32,
        value_sat: u64,
    },
    TooLarge(usize),
    Gate(GateError),
}

impl fmt::Display for RunesAnchorError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotARune => write!(f, "the channel's asset is not a rune"),
            Self::Unplaced { amount } => write!(f, "{amount} of the asset has no output"),
            Self::BelowCarrier { output, value_sat } => write!(
                f,
                "output {output} holds {value_sat} sat, less than the carrier"
            ),
            Self::TooLarge(len) => write!(
                f,
                "runestone is {len} bytes, over the {MAX_RUNESTONE_LEN}-byte bound"
            ),
            Self::Gate(error) => write!(f, "gate refused: {error}"),
        }
    }
}

impl std::error::Error for RunesAnchorError {}

type Share = (Option<u32>, u64);

pub fn commitment_anchor(
    request: &AssetCommitmentRequest<'_>,
) -> Result<ScriptBuf, RunesAnchorError> {
    let balances = [
        (
            request.balances.to_broadcaster,
            request.broadcaster_asset_amount,
        ),
        (
            request.balances.to_countersignatory,
            request.countersignatory_asset_amount,
        ),
    ];
    let htlcs = request.nondust_htlcs.iter().map(|htlc| {
        (
            htlc.transaction_output_index,
            htlc.asset_amount.unwrap_or(0),
        )
    });
    let shares: Vec<Share> = balances.into_iter().chain(htlcs).collect();
    anchor(
        request.commitment,
        request.asset_open,
        pointer(&balances),
        &shares,
    )
}

pub fn closing_anchor(request: &AssetClosingRequest<'_>) -> Result<ScriptBuf, RunesAnchorError> {
    let mut balances = [
        (request.outputs.to_holder, request.holder_asset_amount),
        (
            request.outputs.to_counterparty,
            request.counterparty_asset_amount,
        ),
    ];
    balances.sort_unstable_by_key(|&(output, _)| output);
    anchor(
        request.closing,
        request.asset_open,
        pointer(&balances),
        &balances,
    )
}

fn pointer(candidates: &[Share]) -> Option<u32> {
    candidates
        .iter()
        .find(|&&(_, amount)| amount > 0)
        .and_then(|&(output, _)| output)
}

fn anchor(
    unanchored: &Transaction,
    asset_open: &AssetChannelOpen,
    pointer: Option<u32>,
    shares: &[Share],
) -> Result<ScriptBuf, RunesAnchorError> {
    let (block, tx) = asset_open.rune_id().ok_or(RunesAnchorError::NotARune)?;
    let id = RuneId::new(block, tx).ok_or(RunesAnchorError::NotARune)?;

    let mut placed = Vec::new();
    for &(output, amount) in shares.iter().filter(|&&(_, amount)| amount > 0) {
        let (output, txout) = output
            .and_then(|output| Some((output, unanchored.output.get(output as usize)?)))
            .ok_or(RunesAnchorError::Unplaced { amount })?;
        if txout.value.to_sat() < asset_open.carrier_sat {
            return Err(RunesAnchorError::BelowCarrier {
                output,
                value_sat: txout.value.to_sat(),
            });
        }
        placed.push((output, amount));
    }
    placed.sort_by_key(|&(output, _)| output);

    let edicts = placed
        .iter()
        .filter(|&&(output, _)| Some(output) != pointer)
        .map(|&(output, amount)| Edict {
            id,
            amount: amount.into(),
            output,
        })
        .collect();
    let script = Runestone {
        edicts,
        pointer,
        ..Runestone::default()
    }
    .encipher();
    if script.len() > MAX_RUNESTONE_LEN {
        return Err(RunesAnchorError::TooLarge(script.len()));
    }

    let mut anchored = unanchored.clone();
    anchored.output.push(TxOut {
        value: Amount::ZERO,
        script_pubkey: script.clone(),
    });
    let mut expected = vec![BTreeMap::new(); anchored.output.len()];
    for &(output, amount) in &placed {
        *expected[output as usize].entry(id).or_default() += u128::from(amount);
    }
    let inputs = vec![BTreeMap::from([(
        id,
        u128::from(asset_open.funding_asset_amount),
    )])];
    gate::check(&inputs, &anchored, &expected).map_err(RunesAnchorError::Gate)?;
    Ok(script)
}

#[cfg(test)]
mod tests {
    use bitcoin::absolute::LockTime;
    use bitcoin::hashes::Hash;
    use bitcoin::transaction::Version;
    use bitcoin::{OutPoint, Sequence, TxIn, WPubkeyHash, Witness};
    use lightning::ln::chan_utils::{HTLCOutputInCommitment, RgbClosingOutputs, max_htlcs};
    use lightning::ln::rgb::RgbBalanceOutputs;
    use lightning::types::features::ChannelTypeFeatures;
    use lightning::types::payment::PaymentHash;
    use vout_runes::Artifact;

    use super::*;

    const CARRIER: u64 = 354;
    const DOG: RuneId = RuneId {
        block: 840_000,
        tx: 3,
    };

    fn open(funding_asset_amount: u64) -> AssetChannelOpen {
        AssetChannelOpen::runes(DOG.block, DOG.tx, funding_asset_amount, CARRIER)
    }

    fn transaction(values: &[u64]) -> Transaction {
        Transaction {
            version: Version(3),
            lock_time: LockTime::ZERO,
            input: vec![TxIn {
                previous_output: OutPoint::null(),
                script_sig: ScriptBuf::new(),
                sequence: Sequence::MAX,
                witness: Witness::new(),
            }],
            output: values
                .iter()
                .enumerate()
                .map(|(i, &value)| TxOut {
                    value: Amount::from_sat(value),
                    script_pubkey: ScriptBuf::new_p2wpkh(&WPubkeyHash::from_byte_array(
                        [i as u8; 20],
                    )),
                })
                .collect(),
        }
    }

    fn htlc(output: u32, asset_amount: u64) -> HTLCOutputInCommitment {
        HTLCOutputInCommitment {
            offered: true,
            amount_msat: CARRIER * 1000,
            cltv_expiry: 500,
            payment_hash: PaymentHash([7; 32]),
            transaction_output_index: Some(output),
            rgb_amount: None,
            asset_amount: Some(asset_amount),
        }
    }

    struct Commitment {
        open: AssetChannelOpen,
        tx: Transaction,
        balances: RgbBalanceOutputs,
        htlcs: Vec<HTLCOutputInCommitment>,
        local: u64,
        remote: u64,
    }

    impl Commitment {
        fn anchor(&self) -> Result<ScriptBuf, RunesAnchorError> {
            commitment_anchor(&AssetCommitmentRequest {
                commitment_number: 7,
                asset_open: &self.open,
                for_counterparty: false,
                commitment: &self.tx,
                balances: &self.balances,
                nondust_htlcs: &self.htlcs,
                broadcaster_asset_amount: self.local,
                countersignatory_asset_amount: self.remote,
            })
        }
    }

    fn commitment(local: u64, remote: u64, htlc_amount: u64) -> Commitment {
        Commitment {
            open: open(local + remote + htlc_amount),
            tx: transaction(&[0, CARRIER, 1_000, 50_000]),
            balances: RgbBalanceOutputs {
                to_broadcaster: Some(3),
                to_countersignatory: Some(2),
            },
            htlcs: vec![htlc(1, htlc_amount)],
            local,
            remote,
        }
    }

    fn decipher(unanchored: &Transaction, script: &ScriptBuf) -> Runestone {
        let mut anchored = unanchored.clone();
        anchored.output.push(TxOut {
            value: Amount::ZERO,
            script_pubkey: script.clone(),
        });
        match Runestone::decipher(&anchored) {
            Some(Artifact::Runestone(runestone)) => runestone,
            other => panic!("not a runestone: {other:?}"),
        }
    }

    fn edict(amount: u128, output: u32) -> Edict {
        Edict {
            id: DOG,
            amount,
            output,
        }
    }

    #[test]
    fn a_commitment_points_at_to_local_and_edicts_every_other_share() {
        let commitment = commitment(600, 300, 100);
        let script = commitment.anchor().unwrap();
        assert!(script.len() <= MAX_RUNESTONE_LEN);
        let runestone = decipher(&commitment.tx, &script);
        assert_eq!(runestone.pointer, Some(3));
        assert_eq!(runestone.edicts, vec![edict(100, 1), edict(300, 2)]);
    }

    #[test]
    fn an_empty_local_side_points_at_to_remote_and_an_empty_channel_side_at_nothing() {
        let mut commitment = commitment(0, 300, 100);
        commitment.balances.to_broadcaster = None;
        let runestone = decipher(&commitment.tx, &commitment.anchor().unwrap());
        assert_eq!(runestone.pointer, Some(2));
        assert_eq!(runestone.edicts, vec![edict(100, 1)]);

        let commitment = self::commitment(0, 0, 100);
        let runestone = decipher(&commitment.tx, &commitment.anchor().unwrap());
        assert_eq!(runestone.pointer, None);
        assert_eq!(runestone.edicts, vec![edict(100, 1)]);
    }

    #[test]
    fn both_sides_reach_the_same_commitment_runestone() {
        let commitment = commitment(600, 300, 100);
        let ours = commitment.anchor().unwrap();
        let theirs = commitment_anchor(&AssetCommitmentRequest {
            commitment_number: 7,
            asset_open: &commitment.open,
            for_counterparty: true,
            commitment: &commitment.tx,
            balances: &commitment.balances,
            nondust_htlcs: &commitment.htlcs,
            broadcaster_asset_amount: 600,
            countersignatory_asset_amount: 300,
        })
        .unwrap();
        assert_eq!(ours, theirs);
    }

    #[test]
    fn a_share_without_an_output_or_below_the_carrier_is_refused() {
        let mut trimmed = commitment(600, 300, 100);
        trimmed.balances.to_broadcaster = None;
        assert_eq!(
            trimmed.anchor(),
            Err(RunesAnchorError::Unplaced { amount: 600 })
        );

        let mut out_of_range = commitment(600, 300, 100);
        out_of_range.htlcs[0].transaction_output_index = Some(9);
        assert_eq!(
            out_of_range.anchor(),
            Err(RunesAnchorError::Unplaced { amount: 100 })
        );

        let mut on_anchor = commitment(600, 300, 100);
        on_anchor.htlcs[0].transaction_output_index = Some(0);
        assert_eq!(
            on_anchor.anchor(),
            Err(RunesAnchorError::BelowCarrier {
                output: 0,
                value_sat: 0
            })
        );
    }

    #[test]
    fn shares_that_do_not_add_up_to_the_funding_amount_are_refused_by_the_gate() {
        for funding in [999, 1_001] {
            let mut commitment = commitment(600, 300, 100);
            commitment.open = open(funding);
            assert!(
                matches!(commitment.anchor(), Err(RunesAnchorError::Gate(_))),
                "funding {funding}"
            );
        }
    }

    fn full_commitment(block: u64, tx: u32, htlcs: u32, amount: u64) -> Commitment {
        let values: Vec<u64> = (0..htlcs).map(|_| CARRIER).chain([1_000, 50_000]).collect();
        Commitment {
            open: AssetChannelOpen::runes(block, tx, amount * (u64::from(htlcs) + 2), CARRIER),
            tx: transaction(&values),
            balances: RgbBalanceOutputs {
                to_broadcaster: Some(htlcs + 1),
                to_countersignatory: Some(htlcs),
            },
            htlcs: (0..htlcs).map(|output| htlc(output, amount)).collect(),
            local: amount,
            remote: amount,
        }
    }

    #[test]
    fn the_size_bound_holds_every_commitment_an_asset_channel_admits() {
        let mut channel_type = ChannelTypeFeatures::anchors_zero_fee_commitments();
        channel_type.set_asset_channel_required();
        let most = 2 * u32::from(max_htlcs(&channel_type));

        let dog = 1_000_000_000_000_000;
        assert!(
            full_commitment(DOG.block, DOG.tx, most, dog)
                .anchor()
                .is_ok()
        );
        assert!(
            full_commitment(10_000_000, 30_000, most, u64::MAX / 6)
                .anchor()
                .is_ok()
        );
        assert!(matches!(
            full_commitment(DOG.block, DOG.tx, 6, dog).anchor(),
            Err(RunesAnchorError::TooLarge(len)) if len > MAX_RUNESTONE_LEN
        ));
    }

    #[test]
    fn both_sides_of_a_close_reach_the_same_runestone() {
        let open = open(1_000);
        let closing = transaction(&[20_000, 30_000]);
        let anchor = |to_holder, to_counterparty, holder, counterparty| {
            closing_anchor(&AssetClosingRequest {
                asset_open: &open,
                closing: &closing,
                outputs: &RgbClosingOutputs {
                    anchor: 2,
                    to_holder: Some(to_holder),
                    to_counterparty: Some(to_counterparty),
                },
                holder_asset_amount: holder,
                counterparty_asset_amount: counterparty,
            })
        };
        let ours = anchor(0, 1, 700, 300).unwrap();
        let theirs = anchor(1, 0, 300, 700).unwrap();
        assert_eq!(ours, theirs);
        let runestone = decipher(&closing, &ours);
        assert_eq!(runestone.pointer, Some(0));
        assert_eq!(runestone.edicts, vec![edict(300, 1)]);

        let runestone = decipher(&closing, &anchor(0, 1, 0, 1_000).unwrap());
        assert_eq!(runestone.pointer, Some(1));
        assert!(runestone.edicts.is_empty());
    }

    #[test]
    fn a_channel_of_another_protocol_is_refused() {
        let mut commitment = commitment(600, 300, 100);
        commitment.open.protocol = 2;
        assert_eq!(commitment.anchor(), Err(RunesAnchorError::NotARune));
    }
}
