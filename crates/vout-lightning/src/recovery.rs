
use crate::QuarantinedSpendableOutput;
use bitcoin::absolute::LockTime;
use bitcoin::secp256k1::Secp256k1;
use bitcoin::{Amount, Psbt, ScriptBuf, Transaction, TxOut};
use lightning::chain::channelmonitor::ANTI_REORG_DELAY;
use lightning::sign::{KeysManager, SpendableOutputDescriptor};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RgbSweepError {
    UnsupportedDescriptor,
    InvalidDescriptor,
    InvalidDestination,
    InvalidFeeRate,
    InvalidConfirmation,
    ImmatureOutput,
    InsufficientFunds,
    InvalidAnchor,
    SigningFailed,
}

impl std::fmt::Display for RgbSweepError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::UnsupportedDescriptor => "unsupported RGB sweep descriptor",
            Self::InvalidDescriptor => "inconsistent RGB sweep descriptor",
            Self::InvalidDestination => "RGB sweep destination must be a standard segwit output",
            Self::InvalidFeeRate => "RGB sweep fee rate must be positive",
            Self::InvalidConfirmation => "invalid RGB sweep confirmation or block height",
            Self::ImmatureOutput => "RGB sweep output is not mature",
            Self::InsufficientFunds => "RGB sweep output cannot cover fees and a non-dust payout",
            Self::InvalidAnchor => "RGB sweep anchor is still the zero placeholder",
            Self::SigningFailed => "RGB sweep signing failed",
        })
    }
}

impl std::error::Error for RgbSweepError {}

pub struct RgbSweepPlan {
    descriptor: SpendableOutputDescriptor,
    psbt: Psbt,
    expected_max_weight: u64,
    confirmation_height: u32,
    required_confirmations: u32,
    fee_sats: u64,
}

impl RgbSweepPlan {
    pub fn prepare(
        retained: &QuarantinedSpendableOutput,
        destination: ScriptBuf,
        feerate_sat_per_1000_weight: u32,
        confirmation_height: u32,
        tip_height: u32,
    ) -> Result<Self, RgbSweepError> {
        if feerate_sat_per_1000_weight == 0 {
            return Err(RgbSweepError::InvalidFeeRate);
        }
        if !(destination.is_p2wpkh() || destination.is_p2wsh() || destination.is_p2tr()) {
            return Err(RgbSweepError::InvalidDestination);
        }
        let descriptor = retained.descriptor.clone();
        let (output, channel_value, params, csv) = match &descriptor {
            SpendableOutputDescriptor::DelayedPaymentOutput(d) => (
                &d.output,
                d.channel_value_satoshis,
                d.channel_transaction_parameters.as_ref(),
                u32::from(d.to_self_delay),
            ),
            SpendableOutputDescriptor::StaticPaymentOutput(d) => (
                &d.output,
                d.channel_value_satoshis,
                d.channel_transaction_parameters.as_ref(),
                u32::from(d.needs_csv_1_for_spend()),
            ),
            SpendableOutputDescriptor::StaticOutput { .. } => {
                return Err(RgbSweepError::UnsupportedDescriptor);
            }
        };
        let params = params.ok_or(RgbSweepError::UnsupportedDescriptor)?;
        if !params.is_populated()
            || params.channel_value_satoshis != channel_value
            || channel_value > Amount::MAX_MONEY.to_sat()
            || output.value == Amount::ZERO
            || output.value.to_sat() > channel_value
        {
            return Err(RgbSweepError::InvalidDescriptor);
        }
        let required_confirmations = ANTI_REORG_DELAY.max(csv);
        ensure_mature(confirmation_height, tip_height, required_confirmations)?;
        let locktime =
            LockTime::from_height(tip_height).map_err(|_| RgbSweepError::InvalidConfirmation)?;
        let secp = Secp256k1::new();
        let psbt_input = descriptor.to_psbt_input(&secp);
        match &descriptor {
            SpendableOutputDescriptor::DelayedPaymentOutput(d) => {
                if d.to_self_delay == 0
                    || params
                        .counterparty_parameters
                        .as_ref()
                        .unwrap()
                        .selected_contest_delay
                        != d.to_self_delay
                    || psbt_input
                        .witness_script
                        .as_ref()
                        .map(|script| script.to_p2wsh())
                        != Some(output.script_pubkey.clone())
                {
                    return Err(RgbSweepError::InvalidDescriptor);
                }
            }
            SpendableOutputDescriptor::StaticPaymentOutput(d) => {
                let expected_script = lightning::ln::chan_utils::get_countersigner_payment_script(
                    &params.channel_type_features,
                    &params.holder_pubkeys.payment_point,
                );
                if expected_script != d.output.script_pubkey {
                    return Err(RgbSweepError::InvalidDescriptor);
                }
            }
            SpendableOutputDescriptor::StaticOutput { .. } => unreachable!(),
        }
        let (mut psbt, expected_max_weight) =
            SpendableOutputDescriptor::create_spendable_outputs_psbt(
                &secp,
                &[&descriptor],
                vec![TxOut {
                    value: Amount::ZERO,
                    script_pubkey: ScriptBuf::new_op_return([0; 32]),
                }],
                destination.clone(),
                feerate_sat_per_1000_weight,
                Some(locktime),
            )
            .map_err(|_| RgbSweepError::InsufficientFunds)?;
        if psbt.unsigned_tx.output.len() != 2 {
            return Err(RgbSweepError::InsufficientFunds);
        }
        let fee_sats =
            (expected_max_weight * u64::from(feerate_sat_per_1000_weight)).div_ceil(1000);
        let payout = output
            .value
            .to_sat()
            .checked_sub(fee_sats)
            .ok_or(RgbSweepError::InsufficientFunds)?;
        if payout < destination.minimal_non_dust().to_sat() || fee_sats == 0 {
            return Err(RgbSweepError::InsufficientFunds);
        }
        psbt.unsigned_tx.output[1].value = Amount::from_sat(payout);
        Ok(Self {
            descriptor,
            psbt,
            expected_max_weight,
            confirmation_height,
            required_confirmations,
            fee_sats,
        })
    }

    pub fn unsigned_transaction(&self) -> Transaction {
        let mut tx = self.psbt.unsigned_tx.clone();
        tx.output.remove(0);
        tx
    }

    pub fn descriptor(&self) -> &SpendableOutputDescriptor {
        &self.descriptor
    }

    pub fn destination_vout(&self) -> u32 {
        1
    }

    pub fn fee_sats(&self) -> u64 {
        self.fee_sats
    }

    pub fn sign(
        &self,
        keys: &KeysManager,
        anchor: [u8; 32],
        confirmation_height: u32,
        tip_height: u32,
    ) -> Result<Transaction, RgbSweepError> {
        if anchor == [0; 32] {
            return Err(RgbSweepError::InvalidAnchor);
        }
        if confirmation_height != self.confirmation_height {
            return Err(RgbSweepError::InvalidConfirmation);
        }
        ensure_mature(confirmation_height, tip_height, self.required_confirmations)?;
        if tip_height < self.psbt.unsigned_tx.lock_time.to_consensus_u32() {
            return Err(RgbSweepError::InvalidConfirmation);
        }
        let mut psbt = self.psbt.clone();
        psbt.unsigned_tx.output[0].script_pubkey = ScriptBuf::new_op_return(anchor);
        let expected_tx = psbt.unsigned_tx.clone();
        let signed = keys
            .sign_spendable_outputs_psbt(&[&self.descriptor], psbt, &Secp256k1::new())
            .map_err(|_| RgbSweepError::SigningFailed)?;
        if signed.unsigned_tx != expected_tx
            || signed.inputs.len() != 1
            || signed.inputs[0]
                .final_script_witness
                .as_ref()
                .is_none_or(|w| w.is_empty())
        {
            return Err(RgbSweepError::SigningFailed);
        }
        let tx = signed.extract_tx_unchecked_fee_rate();
        let mut without_witness = tx.clone();
        without_witness.input[0].witness.clear();
        if without_witness != expected_tx || tx.weight().to_wu() > self.expected_max_weight {
            return Err(RgbSweepError::SigningFailed);
        }
        Ok(tx)
    }
}

fn ensure_mature(
    confirmation_height: u32,
    tip_height: u32,
    required_confirmations: u32,
) -> Result<(), RgbSweepError> {
    let confirmations = tip_height
        .checked_sub(confirmation_height)
        .and_then(|depth| depth.checked_add(1))
        .filter(|_| confirmation_height > 0)
        .ok_or(RgbSweepError::InvalidConfirmation)?;
    if confirmations < required_confirmations {
        return Err(RgbSweepError::ImmatureOutput);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use bitcoin::hashes::Hash;
    use bitcoin::secp256k1::{Message, PublicKey};
    use bitcoin::sighash::{EcdsaSighashType, SighashCache};
    use bitcoin::{Sequence, Txid};
    use lightning::chain::transaction::OutPoint;
    use lightning::ln::chan_utils::{
        ChannelTransactionParameters, CounterpartyChannelTransactionParameters,
        get_countersigner_payment_script, get_revokeable_redeemscript,
    };
    use lightning::ln::channel_keys::{DelayedPaymentKey, RevocationKey};
    use lightning::ln::types::ChannelId;
    use lightning::sign::{
        ChannelSigner, DelayedPaymentOutputDescriptor, SignerProvider,
        StaticPaymentOutputDescriptor,
    };
    use lightning::types::features::ChannelTypeFeatures;

    fn fixture(
        csv: Option<u16>,
        anchors: bool,
        value: u64,
    ) -> (KeysManager, QuarantinedSpendableOutput) {
        let keys = KeysManager::new(&[1; 32], 1, 0, true);
        let counterparty = KeysManager::new(&[2; 32], 1, 0, true);
        let secp = Secp256k1::new();
        let channel_keys_id = keys.generate_channel_keys_id(false, 1);
        let signer = keys.derive_channel_keys(&channel_keys_id);
        let remote = counterparty.derive_channel_keys(&channel_keys_id);
        let features = if anchors {
            ChannelTypeFeatures::anchors_zero_htlc_fee_and_dependencies()
        } else {
            ChannelTypeFeatures::only_static_remote_key()
        };
        let params = ChannelTransactionParameters {
            holder_pubkeys: signer.pubkeys(&secp),
            holder_selected_contest_delay: 18,
            is_outbound_from_holder: true,
            counterparty_parameters: Some(CounterpartyChannelTransactionParameters {
                pubkeys: remote.pubkeys(&secp),
                selected_contest_delay: csv.unwrap_or(18),
            }),
            funding_outpoint: Some(OutPoint {
                txid: Txid::from_byte_array([3; 32]),
                index: 0,
            }),
            splice_parent_funding_txid: None,
            channel_type_features: features,
            channel_value_satoshis: 100_000,
        };
        let outpoint = OutPoint {
            txid: Txid::from_byte_array([4; 32]),
            index: 1,
        };
        let descriptor = if let Some(to_self_delay) = csv {
            let per_commitment_point = signer.get_per_commitment_point(42, &secp).unwrap();
            let delayed = DelayedPaymentKey::from_basepoint(
                &secp,
                &params.holder_pubkeys.delayed_payment_basepoint,
                &per_commitment_point,
            );
            let revocation_pubkey = RevocationKey::from_basepoint(
                &secp,
                &remote.pubkeys(&secp).revocation_basepoint,
                &per_commitment_point,
            );
            let script_pubkey =
                get_revokeable_redeemscript(&revocation_pubkey, to_self_delay, &delayed).to_p2wsh();
            SpendableOutputDescriptor::DelayedPaymentOutput(DelayedPaymentOutputDescriptor {
                outpoint,
                per_commitment_point,
                to_self_delay,
                output: TxOut {
                    value: Amount::from_sat(value),
                    script_pubkey,
                },
                revocation_pubkey,
                channel_keys_id,
                channel_value_satoshis: 100_000,
                channel_transaction_parameters: Some(params),
            })
        } else {
            let script_pubkey = get_countersigner_payment_script(
                &params.channel_type_features,
                &params.holder_pubkeys.payment_point,
            );
            SpendableOutputDescriptor::StaticPaymentOutput(StaticPaymentOutputDescriptor {
                outpoint,
                output: TxOut {
                    value: Amount::from_sat(value),
                    script_pubkey,
                },
                channel_keys_id,
                channel_value_satoshis: 100_000,
                channel_transaction_parameters: Some(params),
            })
        };
        (
            keys,
            QuarantinedSpendableOutput {
                channel_id: Some(ChannelId::from_bytes([5; 32])),
                descriptor,
            },
        )
    }

    fn destination() -> ScriptBuf {
        ScriptBuf::new_p2wpkh(&bitcoin::WPubkeyHash::from_byte_array([6; 20]))
    }

    fn verify(tx: &Transaction, descriptor: &SpendableOutputDescriptor) -> bool {
        let secp = Secp256k1::new();
        let witness: Vec<_> = tx.input[0].witness.iter().collect();
        let signature = bitcoin::ecdsa::Signature::from_slice(witness[0]).unwrap();
        assert_eq!(signature.sighash_type, EcdsaSighashType::All);
        let (key, script, amount) = match descriptor {
            SpendableOutputDescriptor::DelayedPaymentOutput(d) => {
                let key = DelayedPaymentKey::from_basepoint(
                    &secp,
                    &d.channel_transaction_parameters
                        .as_ref()
                        .unwrap()
                        .holder_pubkeys
                        .delayed_payment_basepoint,
                    &d.per_commitment_point,
                );
                assert!(witness[1].is_empty());
                (
                    key.to_public_key(),
                    ScriptBuf::from_bytes(witness[2].to_vec()),
                    d.output.value,
                )
            }
            SpendableOutputDescriptor::StaticPaymentOutput(d) => {
                let key = d
                    .channel_transaction_parameters
                    .as_ref()
                    .unwrap()
                    .holder_pubkeys
                    .payment_point;
                let script = if d.needs_csv_1_for_spend() {
                    ScriptBuf::from_bytes(witness[1].to_vec())
                } else {
                    assert_eq!(PublicKey::from_slice(witness[1]).unwrap(), key);
                    ScriptBuf::new_p2pkh(&bitcoin::PublicKey::new(key).pubkey_hash())
                };
                (key, script, d.output.value)
            }
            _ => unreachable!(),
        };
        let hash = SighashCache::new(tx)
            .p2wsh_signature_hash(0, &script, amount, EcdsaSighashType::All)
            .unwrap();
        secp.verify_ecdsa(
            &Message::from_digest(hash.to_byte_array()),
            &signature.signature,
            &key,
        )
        .is_ok()
    }

    #[test]
    fn genuine_channel_keys_sign_exact_coloured_payout_for_all_supported_outputs() {
        for (csv, anchors) in [(Some(18), false), (None, false), (None, true)] {
            let (keys, retained) = fixture(csv, anchors, 20_000);
            let plan = RgbSweepPlan::prepare(&retained, destination(), 1001, 100, 117).unwrap();
            let mut exposed = plan.unsigned_transaction();
            let original = exposed.clone();
            exposed.output[0].value = Amount::ZERO;
            assert_eq!(plan.unsigned_transaction(), original);
            let tx = plan.sign(&keys, [7; 32], 100, 117).unwrap();
            assert_eq!(tx.input.len(), 1);
            assert_eq!(
                tx.input[0].previous_output,
                retained
                    .descriptor
                    .spendable_outpoint()
                    .into_bitcoin_outpoint()
            );
            assert_eq!(
                tx.input[0].sequence,
                Sequence(csv.map(u32::from).unwrap_or(u32::from(anchors)))
            );
            assert_eq!(tx.lock_time, LockTime::from_height(117).unwrap());
            assert_eq!(
                tx.output[0].script_pubkey,
                ScriptBuf::new_op_return([7; 32])
            );
            assert_eq!(tx.output[1], original.output[0]);
            assert_eq!(plan.destination_vout(), 1);
            assert_eq!(plan.fee_sats() + tx.output[1].value.to_sat(), 20_000);
            assert!(plan.fee_sats() * 1000 >= tx.weight().to_wu() * 1001);
            assert!(verify(&tx, &retained.descriptor));
            let mut changed = tx.clone();
            changed.output[1].value -= Amount::from_sat(1);
            assert!(!verify(&changed, &retained.descriptor));
            changed = tx.clone();
            changed.output[0].script_pubkey = ScriptBuf::new_op_return([8; 32]);
            assert!(!verify(&changed, &retained.descriptor));
            changed = tx.clone();
            changed.input[0].previous_output.vout += 1;
            assert!(!verify(&changed, &retained.descriptor));
            changed = tx.clone();
            changed.input[0].sequence = Sequence::MAX;
            assert!(!verify(&changed, &retained.descriptor));
        }
    }

    #[test]
    fn csv_maturity_and_reorg_observation_are_checked_again_before_signing() {
        let (keys, retained) = fixture(Some(18), false, 20_000);
        assert!(matches!(
            RgbSweepPlan::prepare(&retained, destination(), 1000, 100, 116),
            Err(RgbSweepError::ImmatureOutput)
        ));
        let plan = RgbSweepPlan::prepare(&retained, destination(), 1000, 100, 118).unwrap();
        assert_eq!(
            plan.sign(&keys, [7; 32], 100, 116),
            Err(RgbSweepError::ImmatureOutput)
        );
        assert_eq!(
            plan.sign(&keys, [7; 32], 101, 118),
            Err(RgbSweepError::InvalidConfirmation)
        );
        assert_eq!(
            plan.sign(&keys, [7; 32], 100, 117),
            Err(RgbSweepError::InvalidConfirmation)
        );
        assert!(plan.sign(&keys, [7; 32], 100, 119).is_ok());
        let (_, immediate) = fixture(None, true, 20_000);
        assert!(matches!(
            RgbSweepPlan::prepare(&immediate, destination(), 1000, 100, 104),
            Err(RgbSweepError::ImmatureOutput)
        ));
        assert!(RgbSweepPlan::prepare(&immediate, destination(), 1000, 100, 105).is_ok());
        assert!(matches!(
            RgbSweepPlan::prepare(&retained, destination(), 1000, 0, 117),
            Err(RgbSweepError::InvalidConfirmation)
        ));
        assert!(matches!(
            RgbSweepPlan::prepare(&retained, destination(), 1000, 118, 117),
            Err(RgbSweepError::InvalidConfirmation)
        ));
    }

    #[test]
    fn unavailable_fees_dust_and_invalid_destination_fail_without_signing() {
        let (_, retained) = fixture(Some(18), false, 20_000);
        assert!(matches!(
            RgbSweepPlan::prepare(&retained, destination(), 0, 100, 117),
            Err(RgbSweepError::InvalidFeeRate)
        ));
        assert!(matches!(
            RgbSweepPlan::prepare(&retained, ScriptBuf::new_op_return([0; 32]), 1000, 100, 117),
            Err(RgbSweepError::InvalidDestination)
        ));
        assert!(matches!(
            RgbSweepPlan::prepare(&retained, destination(), u32::MAX, 100, 117),
            Err(RgbSweepError::InsufficientFunds)
        ));
        let (_, dust) = fixture(Some(18), false, 300);
        assert!(matches!(
            RgbSweepPlan::prepare(&dust, destination(), 1000, 100, 117),
            Err(RgbSweepError::InsufficientFunds)
        ));
    }

    #[test]
    fn wrong_keys_corrupt_descriptors_and_placeholder_anchor_are_refused() {
        let (keys, mut retained) = fixture(Some(18), false, 20_000);
        let plan = RgbSweepPlan::prepare(&retained, destination(), 1000, 100, 117).unwrap();
        let foreign = KeysManager::new(&[9; 32], 1, 0, true);
        assert_eq!(
            plan.sign(&foreign, [7; 32], 100, 117),
            Err(RgbSweepError::SigningFailed)
        );
        assert_eq!(
            plan.sign(&keys, [0; 32], 100, 117),
            Err(RgbSweepError::InvalidAnchor)
        );
        let mut wrong_script = retained.clone();
        if let SpendableOutputDescriptor::DelayedPaymentOutput(d) = &mut wrong_script.descriptor {
            d.output.script_pubkey = destination();
        }
        assert!(matches!(
            RgbSweepPlan::prepare(&wrong_script, destination(), 1000, 100, 117),
            Err(RgbSweepError::InvalidDescriptor)
        ));
        let mut wrong_amount = retained.clone();
        if let SpendableOutputDescriptor::DelayedPaymentOutput(d) = &mut wrong_amount.descriptor {
            d.output.value = Amount::from_sat(u64::MAX);
        }
        assert!(matches!(
            RgbSweepPlan::prepare(&wrong_amount, destination(), 1000, 100, 117),
            Err(RgbSweepError::InvalidDescriptor)
        ));
        if let SpendableOutputDescriptor::DelayedPaymentOutput(d) = &mut retained.descriptor {
            d.to_self_delay += 1;
        }
        assert!(matches!(
            RgbSweepPlan::prepare(&retained, destination(), 1000, 100, 118),
            Err(RgbSweepError::InvalidDescriptor)
        ));
        retained.descriptor = SpendableOutputDescriptor::StaticOutput {
            outpoint: retained.descriptor.spendable_outpoint(),
            output: TxOut {
                value: Amount::from_sat(20_000),
                script_pubkey: destination(),
            },
            channel_keys_id: None,
        };
        assert!(matches!(
            RgbSweepPlan::prepare(&retained, destination(), 1000, 100, 117),
            Err(RgbSweepError::UnsupportedDescriptor)
        ));
    }
}
