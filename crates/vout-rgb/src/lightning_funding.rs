
use super::*;

use std::collections::BTreeSet;

use bpstd::psbt::TxParams;
use bpstd::{ConsensusEncode, ScriptPubkey};
use rgb::EitherSeal;
use rgb::invoice::bp::WitnessOut;
use rgb::invoice::{RgbBeneficiary, RgbInvoice};
use rgb::popls::bp::{Coinselect, OpRequestSet};
use rgb::{CellAddr, Outpoint as RgbOutpoint, OwnedState, StateCalc};

pub struct LightningFundingRequest {
    pub contract_id: ContractId,
    pub amount: RgbAmount,
    pub funding_script_pubkey: Vec<u8>,
    pub funding_sats: u64,
    pub fee_rate_sat_vb: u64,
    pub allocations: Vec<String>,
}

pub struct LightningFundingForReview {
    pub unsigned_psbt: bitcoin::Psbt,
    pub change_output_indices: BTreeSet<usize>,
    pub funding_vout: u32,
    pub consignment: Vec<u8>,
    pub spent_outpoints: Vec<String>,
    staging: IsolatedSdkState,
}

pub struct PreparedLightningFunding {
    pub funding_tx: Vec<u8>,
    pub funding_txid: String,
    pub funding_vout: u32,
    pub consignment: Vec<u8>,
    pub spent_outpoints: Vec<String>,
    staging: IsolatedSdkState,
}

impl PinnedRgbAdapter {
    pub fn prepare_lightning_funding(
        &mut self,
        operation_id: &OperationId,
        request: LightningFundingRequest,
    ) -> Result<PreparedLightningFunding, RgbAdapterError> {
        if self.network != WalletNetwork::Regtest {
            return Err(RgbAdapterError::InvalidRequest);
        }
        if request.funding_sats == 0 || request.amount.base_units() == 0 {
            return Err(RgbAdapterError::InvalidRequest);
        }
        let account = self
            .signing_account
            .as_ref()
            .ok_or(RgbAdapterError::SigningUnavailable)?;
        let rgb_contract_id = RgbContractId::from_str(request.contract_id.as_str())
            .map_err(|_| RgbAdapterError::InvalidRequest)?;

        let (script, wout) = funding_witness_out(&request)?;

        let (staging, mut runtime) = self.stage_runtime(operation_id)?;

        let prepared = (|| {
            let invoice = RgbInvoice::<RgbContractId>::new(
                rgb_contract_id,
                rgb::Consensus::Bitcoin,
                true,
                RgbBeneficiary::WitnessOut(wout),
                Some(StrictVal::num(request.amount.base_units())),
            );
            let params = TxParams::with(BpSats::from_sats(
                request.fee_rate_sat_vb.max(1).saturating_mul(250),
            ));
            let (mut psbt, payment) = compose_funding_psbt(
                &mut runtime, &invoice, wout, params, request.funding_sats, &request.allocations,
            )?;

            let spent_outpoints = psbt
                .inputs()
                .map(|input| input.previous_outpoint.to_string())
                .collect::<Vec<_>>();

            let signer = bpstd::signers::TestnetRefSigner::new(account);
            let signed = psbt.sign(&signer).map_err(|error| {
                eprintln!("VOUT_RGB_LN stage=funding_sign_failed failure={error:?}");
                RgbAdapterError::SigningUnavailable
            })?;
            psbt.finalize(runtime.wallet.descriptor());
            let tx = psbt.extract().map_err(|error| {
                let unfinalized = psbt
                    .inputs()
                    .filter(|input| !input.is_finalized())
                    .map(|input| input.previous_outpoint.to_string())
                    .collect::<Vec<_>>()
                    .join(",");
                eprintln!(
                    "VOUT_RGB_LN stage=funding_extract_failed signed={signed} \
                     unfinalized={unfinalized} failure={error:?}"
                );
                RgbAdapterError::SigningUnavailable
            })?;

            let funding_vout = tx
                .outputs()
                .position(|output| {
                    output.script_pubkey == script
                        && output.value.sats() == request.funding_sats
                })
                .ok_or(RgbAdapterError::ProtocolFailure)? as u32;

            let consignment =
                generate_recipient_consignment(&mut runtime, &request.contract_id, &payment)?;

            Ok::<_, RgbAdapterError>((
                tx.consensus_serialize(),
                tx.txid().to_string(),
                funding_vout,
                consignment.bytes_for_trusted_rgb_adapter().to_vec(),
                spent_outpoints,
            ))
        })();

        drop(runtime);
        let (funding_tx, funding_txid, funding_vout, consignment, spent_outpoints) = match prepared {
            Ok(prepared) => prepared,
            Err(error) => {
                remove_uncommitted_sdk_state(&staging)?;
                return Err(error);
            },
        };

        self.lightning_staging = Some(staging.data_dir.clone());

        Ok(PreparedLightningFunding {
            funding_tx,
            funding_txid,
            funding_vout,
            consignment,
            spent_outpoints,
            staging,
        })
    }

    pub fn prepare_lightning_funding_for_review(
        &mut self,
        operation_id: &OperationId,
        request: LightningFundingRequest,
    ) -> Result<LightningFundingForReview, RgbAdapterError> {
        self.require_lightning_network()?;
        if request.funding_sats == 0 || request.amount.base_units() == 0 {
            return Err(RgbAdapterError::InvalidRequest);
        }
        if self.network == WalletNetwork::Mainnet {
            if request.fee_rate_sat_vb > vout_domain::MAINNET_RGB_MAX_FEE_RATE_SAT_VB {
                return Err(RgbAdapterError::InvalidRequest);
            }
            enforce_rgb_asset_policy(
                self.network,
                &request.contract_id,
                request.amount,
                MainnetRgbAssetAction::Send,
            )?;
        }
        let rgb_contract_id = RgbContractId::from_str(request.contract_id.as_str())
            .map_err(|_| RgbAdapterError::InvalidRequest)?;
        let (script, wout) = funding_witness_out(&request)?;

        let (staging, mut runtime) = self.stage_runtime(operation_id)?;

        let prepared = (|| {
            let invoice = RgbInvoice::<RgbContractId>::new(
                rgb_contract_id,
                rgb::Consensus::Bitcoin,
                true,
                RgbBeneficiary::WitnessOut(wout),
                Some(StrictVal::num(request.amount.base_units())),
            );
            let params = TxParams::with(BpSats::from_sats(
                request.fee_rate_sat_vb.max(1).saturating_mul(250),
            ));
            let (psbt, payment) = compose_funding_psbt(
                &mut runtime, &invoice, wout, params, request.funding_sats, &request.allocations,
            )?;
            let unsigned = bitcoin::Psbt::deserialize(&psbt.serialize(PsbtVer::V0))
                .map_err(|_| RgbAdapterError::InvalidSdkResponse)?;

            let funding_script = bitcoin::ScriptBuf::from_bytes(script.to_vec());
            let mut funding_vout = None;
            let mut change_output_indices = BTreeSet::new();
            let mut anchors = 0;
            for (index, output) in unsigned.unsigned_tx.output.iter().enumerate() {
                let ours = !unsigned.outputs[index].bip32_derivation.is_empty()
                    || !unsigned.outputs[index].tap_key_origins.is_empty();
                if output.script_pubkey.is_op_return() {
                    anchors += 1;
                } else if output.script_pubkey == funding_script
                    && output.value.to_sat() == request.funding_sats
                    && !ours
                {
                    if funding_vout.replace(index as u32).is_some() {
                        return Err(RgbAdapterError::ProtocolFailure);
                    }
                } else if ours {
                    change_output_indices.insert(index);
                } else {
                    return Err(RgbAdapterError::ProtocolFailure);
                }
            }
            let funding_vout = funding_vout.ok_or(RgbAdapterError::ProtocolFailure)?;
            if anchors != 1 {
                return Err(RgbAdapterError::ProtocolFailure);
            }
            let spent_outpoints = unsigned
                .unsigned_tx
                .input
                .iter()
                .map(|input| input.previous_output.to_string())
                .collect::<Vec<_>>();
            let consignment =
                generate_recipient_consignment(&mut runtime, &request.contract_id, &payment)?;
            Ok::<_, RgbAdapterError>((
                unsigned,
                funding_vout,
                change_output_indices,
                spent_outpoints,
                consignment.bytes_for_trusted_rgb_adapter().to_vec(),
            ))
        })();

        drop(runtime);
        let (unsigned_psbt, funding_vout, change_output_indices, spent_outpoints, consignment) =
            match prepared {
                Ok(prepared) => prepared,
                Err(error) => {
                    remove_uncommitted_sdk_state(&staging)?;
                    return Err(error);
                },
            };
        self.lightning_staging = Some(staging.data_dir.clone());
        Ok(LightningFundingForReview {
            unsigned_psbt,
            change_output_indices,
            funding_vout,
            consignment,
            spent_outpoints,
            staging,
        })
    }

    pub fn complete_reviewed_lightning_funding(
        &mut self,
        reviewed: LightningFundingForReview,
        signed: &bitcoin::Psbt,
    ) -> Result<PreparedLightningFunding, RgbAdapterError> {
        if signed.unsigned_tx != reviewed.unsigned_psbt.unsigned_tx {
            self.abandon_lightning_funding_review(reviewed)?;
            return Err(RgbAdapterError::ProtocolFailure);
        }
        let tx = match signed.clone().extract_tx() {
            Ok(tx) => tx,
            Err(_) => {
                self.abandon_lightning_funding_review(reviewed)?;
                return Err(RgbAdapterError::SigningUnavailable);
            },
        };
        if tx.compute_txid() != reviewed.unsigned_psbt.unsigned_tx.compute_txid() {
            self.abandon_lightning_funding_review(reviewed)?;
            return Err(RgbAdapterError::ProtocolFailure);
        }
        Ok(PreparedLightningFunding {
            funding_tx: bitcoin::consensus::serialize(&tx),
            funding_txid: tx.compute_txid().to_string(),
            funding_vout: reviewed.funding_vout,
            consignment: reviewed.consignment,
            spent_outpoints: reviewed.spent_outpoints,
            staging: reviewed.staging,
        })
    }

    pub fn abandon_lightning_funding_review(
        &mut self,
        reviewed: LightningFundingForReview,
    ) -> Result<(), RgbAdapterError> {
        self.lightning_staging = None;
        remove_uncommitted_sdk_state(&reviewed.staging)
    }

    pub fn activate_lightning_funding(
        &mut self,
        prepared: &PreparedLightningFunding,
    ) -> Result<(), RgbAdapterError> {
        self.promote_lightning_generation(&prepared.staging)
    }

    pub fn abandon_lightning_funding(
        &mut self,
        prepared: &PreparedLightningFunding,
    ) -> Result<(), RgbAdapterError> {
        self.lightning_staging = None;
        remove_uncommitted_sdk_state(&prepared.staging)
    }
}

impl PinnedRgbAdapter {
    pub(crate) fn require_lightning_network(&self) -> Result<(), RgbAdapterError> {
        match self.network {
            WalletNetwork::Regtest | WalletNetwork::Testnet4 | WalletNetwork::Mainnet => Ok(()),
            WalletNetwork::FractalMainnet => Err(RgbAdapterError::NetworkMismatch),
        }
    }
}

pub struct BtcPaymentForReview {
    pub unsigned_psbt: bitcoin::Psbt,
    pub payment_vout: u32,
    pub change_output_indices: BTreeSet<usize>,
    pub spent_outpoints: Vec<String>,
}

impl PinnedRgbAdapter {
    pub fn prepare_btc_payment_for_review(
        &mut self,
        script_pubkey: &[u8],
        sats: u64,
        fee_rate_sat_vb: u64,
        taken: &std::collections::HashSet<String>,
    ) -> Result<BtcPaymentForReview, RgbAdapterError> {
        self.require_lightning_network()?;
        if sats == 0
            || fee_rate_sat_vb == 0
            || (self.network == WalletNetwork::Mainnet
                && fee_rate_sat_vb > vout_domain::MAINNET_RGB_MAX_FEE_RATE_SAT_VB)
        {
            return Err(RgbAdapterError::InvalidRequest);
        }
        let operation_id = rgb_sync_operation_id(&self.data_dir, self.network)?;
        let (copy, mut runtime) = self.stage_runtime(&operation_id)?;
        let built = btc_payment(&mut runtime, script_pubkey, sats, fee_rate_sat_vb, taken);
        drop(runtime);
        remove_uncommitted_sdk_state(&copy)?;
        built
    }
}

fn btc_payment(
    runtime: &mut Runtime,
    script_pubkey: &[u8],
    sats: u64,
    fee_rate_sat_vb: u64,
    taken: &std::collections::HashSet<String>,
) -> Result<BtcPaymentForReview, RgbAdapterError> {
    let script = ScriptPubkey::from_checked(script_pubkey.to_vec());
    let address = Address::with(&script, runtime.wallet.network())
        .map_err(|_| RgbAdapterError::InvalidRequest)?;

    let coloured = allocated_outpoints(runtime);
    let mut spare: Vec<(u64, Outpoint)> = runtime
        .wallet
        .utxos()
        .filter(|outpoint| !coloured.contains(outpoint) && !taken.contains(&outpoint.to_string()))
        .filter_map(|outpoint| {
            runtime.wallet.utxo(outpoint).map(|(utxo, _)| (utxo.value.sats(), outpoint))
        })
        .collect();
    spare.sort_unstable_by(|left, right| right.0.cmp(&left.0));
    let mut coins = Vec::new();
    let mut held: u64 = 0;
    let mut fee = 0;
    for (value, outpoint) in spare {
        coins.push(outpoint);
        held = held.saturating_add(value);
        fee = btc_payment_fee(coins.len(), fee_rate_sat_vb);
        if held >= sats.saturating_add(fee) {
            break;
        }
    }
    if coins.is_empty() || held < sats.saturating_add(fee) {
        eprintln!(
            "VOUT_RGB_LN stage=btc_payment_underfunded available={held} \
             needed={}",
            sats.saturating_add(fee)
        );
        return Err(RgbAdapterError::InsufficientFunds);
    }

    let params = TxParams { change_shift: false, ..TxParams::with(BpSats::from_sats(fee)) };
    let (psbt, _) = runtime
        .wallet
        .construct_psbt(coins, [Beneficiary::new(address, BpSats::from_sats(sats))], params)
        .map_err(|error| {
            eprintln!("VOUT_RGB_LN stage=btc_payment_psbt_refused error={error:?}");
            RgbAdapterError::InsufficientFunds
        })?;
    let unsigned = bitcoin::Psbt::deserialize(&psbt.serialize(PsbtVer::V0))
        .map_err(|_| RgbAdapterError::InvalidSdkResponse)?;

    let paid_script = bitcoin::ScriptBuf::from_bytes(script_pubkey.to_vec());
    let mut payment_vout = None;
    let mut change_output_indices = BTreeSet::new();
    for (index, output) in unsigned.unsigned_tx.output.iter().enumerate() {
        let ours = !unsigned.outputs[index].bip32_derivation.is_empty()
            || !unsigned.outputs[index].tap_key_origins.is_empty();
        if ours {
            change_output_indices.insert(index);
        } else if output.script_pubkey == paid_script
            && output.value.to_sat() == sats
            && payment_vout.is_none()
        {
            payment_vout = Some(index as u32);
        } else {
            return Err(RgbAdapterError::ProtocolFailure);
        }
    }
    let payment_vout = payment_vout.ok_or(RgbAdapterError::ProtocolFailure)?;
    let spent_outpoints = unsigned
        .unsigned_tx
        .input
        .iter()
        .map(|input| input.previous_output.to_string())
        .collect();
    Ok(BtcPaymentForReview {
        unsigned_psbt: unsigned,
        payment_vout,
        change_output_indices,
        spent_outpoints,
    })
}

fn btc_payment_fee(inputs: usize, fee_rate_sat_vb: u64) -> u64 {
    let vbytes = 11 + 58 * inputs as u64 + 43 * 2;
    fee_rate_sat_vb.saturating_mul(vbytes)
}

fn funding_witness_out(
    request: &LightningFundingRequest,
) -> Result<(ScriptPubkey, WitnessOut), RgbAdapterError> {
    let script = ScriptPubkey::from_checked(request.funding_script_pubkey.clone());
    let payload =
        bpstd::AddressPayload::from_script(&script).map_err(|_| RgbAdapterError::InvalidRequest)?;
    let wout = WitnessOut::new(payload, funding_seal_salt()?);
    if wout.script_pubkey() != script {
        return Err(RgbAdapterError::InvalidRequest);
    }
    Ok((script, wout))
}

fn funding_seal_salt() -> Result<u64, RgbAdapterError> {
    let mut bytes = [0u8; 8];
    getrandom::fill(&mut bytes).map_err(|_| RgbAdapterError::StateFailure)?;
    Ok(u64::from_le_bytes(bytes))
}

struct PlannedAllocations(Vec<RgbOutpoint>);

impl Coinselect for PlannedAllocations {
    fn coinselect<'a>(
        &mut self,
        invoiced_state: &StrictVal,
        calc: &mut StateCalc,
        owned_state: impl IntoIterator<
            Item = &'a OwnedState<RgbOutpoint>,
            IntoIter: DoubleEndedIterator<Item = &'a OwnedState<RgbOutpoint>>,
        >,
    ) -> Option<Vec<(CellAddr, RgbOutpoint)>> {
        let chosen: Vec<_> = owned_state
            .into_iter()
            .filter(|owned| self.0.contains(&owned.assignment.seal))
            .map(|owned| {
                calc.accumulate(&owned.assignment.data).ok()?;
                Some((owned.addr, owned.assignment.seal))
            })
            .collect::<Option<_>>()?;
        let covered = self.0.iter().all(|planned| chosen.iter().any(|(_, seal)| seal == planned));
        (covered && calc.is_satisfied(invoiced_state)).then_some(chosen)
    }
}

fn compose_funding_psbt(
    runtime: &mut Runtime,
    invoice: &RgbInvoice<RgbContractId>,
    wout: WitnessOut,
    params: TxParams,
    funding_sats: u64,
    allocations: &[String],
) -> Result<(bpstd::Psbt, rgbp::Payment), RgbAdapterError> {
    let planned = allocations
        .iter()
        .map(|outpoint| RgbOutpoint::from_str(outpoint))
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| RgbAdapterError::InvalidRequest)?;
    if planned.is_empty() {
        return Err(RgbAdapterError::InvalidRequest);
    }
    let request = runtime
        .fulfill(
            invoice,
            PlannedAllocations(planned),
            Some(BpSats::from_sats(funding_sats)),
        )
        .map_err(|error| {
            eprintln!("VOUT_RGB_LN stage=funding_refused error={error:?}");
            RgbAdapterError::InsufficientFunds
        })?;
    let script = OpRequestSet::with(request.clone());

    let network = runtime.wallet.network();
    let mut beneficiaries = Vec::new();
    let mut owed: u64 = 0;
    for assignment in script.iter().flat_map(|request| &request.owned) {
        let EitherSeal::Alt(Some(seal)) = &assignment.state.seal else {
            continue;
        };
        let address = Address::with(&seal.wout.script_pubkey(), network)
            .map_err(|_| RgbAdapterError::UnsupportedTransferMode)?;
        owed = owed.saturating_add(seal.sats.sats());
        beneficiaries.push(Beneficiary::new(address, seal.sats));
    }

    let mut coins: Vec<Outpoint> = script
        .iter()
        .flat_map(|request| &request.using)
        .map(|used| used.outpoint)
        .collect();
    let carried = |runtime: &Runtime, coins: &[Outpoint]| -> u64 {
        coins
            .iter()
            .filter_map(|outpoint| runtime.wallet.utxo(*outpoint))
            .map(|(utxo, _)| utxo.value.sats())
            .fold(0u64, u64::saturating_add)
    };
    let needed = owed
        .saturating_add(params.fee.sats())
        .saturating_add(RGB_CHANGE_SATS);
    let held = carried(runtime, &coins);
    if held < needed {
        let coloured = allocated_outpoints(runtime);
        let candidates: Vec<Outpoint> = runtime.wallet.utxos().collect();
        let spare: Vec<(u64, Outpoint)> = candidates
            .into_iter()
            .filter(|outpoint| !coins.contains(outpoint) && !coloured.contains(outpoint))
            .filter_map(|outpoint| {
                runtime.wallet.utxo(outpoint).map(|(utxo, _)| (utxo.value.sats(), outpoint))
            })
            .collect();
        match top_up(held, needed, spare) {
            Ok(extra) => coins.extend(extra),
            Err(available) => {
                eprintln!(
                    "VOUT_RGB_LN stage=funding_underfunded carried={held} needed={needed} \
                     available={available}"
                );
                return Err(RgbAdapterError::InsufficientFunds);
            }
        }
    }

    let (psbt, meta) = runtime
        .wallet
        .construct_psbt(coins, beneficiaries, params)
        .map_err(|error| {
            eprintln!("VOUT_RGB_LN stage=funding_psbt_refused error={error:?}");
            RgbAdapterError::InsufficientFunds
        })?;
    let mut payment = runtime.color_psbt(psbt, meta, script).map_err(|error| {
        eprintln!("VOUT_RGB_LN stage=funding_colour_failed error={error:?}");
        RgbAdapterError::ProtocolFailure
    })?;
    let psbt = runtime
        .complete(payment.uncomit_psbt.clone(), &payment.bundle)
        .map_err(|error| {
            eprintln!("VOUT_RGB_LN stage=funding_commit_failed error={error:?}");
            RgbAdapterError::ProtocolFailure
        })?;

    let placed = {
        let outputs = &psbt;
        move |script: &ScriptPubkey| -> Option<bpstd::Vout> {
            outputs
                .outputs()
                .find(|output| &output.script == script)
                .map(|output| bpstd::Vout::from_u32(output.index() as u32))
        }
    };
    let terminal = request
        .resolve_seal(wout, placed)
        .ok_or(RgbAdapterError::ProtocolFailure)?
        .auth_token();
    payment.terminals.insert(terminal);
    Ok((psbt, payment))
}

pub(super) fn allocated_outpoints(runtime: &Runtime) -> BTreeSet<Outpoint> {
    let contracts: Vec<_> = runtime.contracts.contract_ids().collect();
    let mut held = BTreeSet::new();
    for contract in contracts {
        held.extend(contract_outpoints(runtime, contract));
    }
    held
}

fn contract_outpoints(runtime: &Runtime, contract: RgbContractId) -> BTreeSet<Outpoint> {
    runtime
        .wallet_contract_state(contract)
        .owned
        .values()
        .flatten()
        .map(|owned| owned.assignment.seal)
        .collect()
}

fn top_up<T>(held: u64, needed: u64, mut spare: Vec<(u64, T)>) -> Result<Vec<T>, u64> {
    spare.sort_unstable_by(|left, right| right.0.cmp(&left.0));
    let mut total = held;
    let mut chosen = Vec::new();
    for (value, coin) in spare {
        if total >= needed {
            break;
        }
        total = total.saturating_add(value);
        chosen.push(coin);
    }
    if total < needed {
        Err(total)
    } else {
        Ok(chosen)
    }
}

const RGB_CHANGE_SATS: u64 = 331;

pub struct LightningFundingCapacity {
    pub asset_sats: u64,
    pub plain_sats: u64,
    pub reserved_sats: u64,
    pub fee_sats: u64,
    pub change_sats: u64,
    pub asset_units: u64,
    pub max_channel_sats: u64,
}

impl PinnedRgbAdapter {
    pub fn lightning_funding_capacity(
        &self,
        contract_id: &ContractId,
        fee_rate_sat_vb: u64,
    ) -> Result<LightningFundingCapacity, RgbAdapterError> {
        self.require_lightning_network()?;
        let rgb_contract_id = RgbContractId::from_str(contract_id.as_str())
            .map_err(|_| RgbAdapterError::InvalidRequest)?;
        let runtime = &self.runtime;
        if !runtime.contracts.has_contract(rgb_contract_id) {
            return Err(RgbAdapterError::UnknownContract);
        }

        let mine = contract_outpoints(runtime, rgb_contract_id);
        let coloured = allocated_outpoints(runtime);
        let mut asset_sats = 0u64;
        let mut plain_sats = 0u64;
        let mut reserved_sats = 0u64;
        for outpoint in runtime.wallet.utxos() {
            let Some((utxo, _)) = runtime.wallet.utxo(outpoint) else {
                continue;
            };
            let value = utxo.value.sats();
            if mine.contains(&outpoint) {
                asset_sats = asset_sats.saturating_add(value);
            } else if coloured.contains(&outpoint) {
                reserved_sats = reserved_sats.saturating_add(value);
            } else {
                plain_sats = plain_sats.saturating_add(value);
            }
        }

        let mut asset_units = 0u64;
        let state = runtime.wallet_contract_state(rgb_contract_id);
        if let Some(owners) = state.owned.get(&state_name("balance")) {
            for owned in owners {
                asset_units =
                    asset_units.saturating_add(owned.assignment.data.unwrap_uint::<u64>());
            }
        }

        let fee_sats = fee_rate_sat_vb.max(1).saturating_mul(250);
        let change_sats = RGB_CHANGE_SATS;
        let max_channel_sats = if asset_units == 0 {
            0
        } else {
            asset_sats
                .saturating_add(plain_sats)
                .saturating_sub(fee_sats)
                .saturating_sub(change_sats)
        };
        Ok(LightningFundingCapacity {
            asset_sats,
            plain_sats,
            reserved_sats,
            fee_sats,
            change_sats,
            asset_units,
            max_channel_sats,
        })
    }
}

pub struct AcceptedLightningFunding {
    pub contract_id: ContractId,
    pub precision: u8,
    pub amount: RgbAmount,
    staging: IsolatedSdkState,
}

impl PinnedRgbAdapter {
    pub fn accept_lightning_funding(
        &mut self,
        operation_id: &OperationId,
        consignment: &[u8],
        funding_outpoint: &str,
        admit_unknown_contract: bool,
    ) -> Result<AcceptedLightningFunding, RgbAdapterError> {
        self.require_lightning_network()?;
        if self.network == WalletNetwork::Mainnet && admit_unknown_contract {
            return Err(RgbAdapterError::InvalidRequest);
        }
        let funding = Outpoint::from_str(funding_outpoint)
            .map_err(|_| RgbAdapterError::InvalidRequest)?;
        let mut header = StrictReader::in_memory::<RGB_RECIPIENT_CONSIGNMENT_MAX_BYTES>(consignment);
        let rgb_contract_id =
            rgb::parse_consignment(&mut header).map_err(|_| RgbAdapterError::InvalidConsignment)?;
        let contract_id = ContractId::new(rgb_contract_id.to_string())
            .map_err(|_| RgbAdapterError::InvalidSdkResponse)?;

        let (staging, mut runtime) = self.stage_runtime(operation_id)?;

        let known = runtime.contracts.has_contract(rgb_contract_id);
        if !known && !admit_unknown_contract {
            drop(runtime);
            remove_uncommitted_sdk_state(&staging)?;
            eprintln!(
                "VOUT_RGB_LN stage=admission_unknown_contract contract={rgb_contract_id}"
            );
            return Err(RgbAdapterError::UnknownContract);
        }

        let accepted = (|| {
            let mut reader =
                StrictReader::in_memory::<RGB_RECIPIENT_CONSIGNMENT_MAX_BYTES>(consignment);
            runtime
                .consume(true, &mut reader, |_, _, _| -> Result<(), Infallible> { Ok(()) })
                .map_err(|error| {
                    eprintln!("VOUT_RGB_LN stage=admission_consume_rejected failure={error:?}");
                    RgbAdapterError::InvalidConsignment
                })?;
            if !known {
                let mut replay =
                    StrictReader::in_memory::<RGB_RECIPIENT_CONSIGNMENT_MAX_BYTES>(consignment);
                runtime
                    .consume(false, &mut replay, |_, _, _| -> Result<(), Infallible> { Ok(()) })
                    .map_err(|error| {
                        eprintln!(
                            "VOUT_RGB_LN stage=admission_replay_rejected failure={error:?}"
                        );
                        RgbAdapterError::InvalidConsignment
                    })?;
            }

            let state = runtime.contract_state_full(rgb_contract_id);
            let mut amount: u64 = 0;
            if let Some(owners) = state.owned.get(&state_name("balance")) {
                for owned in owners {
                    if owned.assignment.seal.primary == funding {
                        amount = amount
                            .saturating_add(owned.assignment.data.unwrap_uint::<u64>());
                    }
                }
            }
            if amount == 0 {
                return Err(RgbAdapterError::InvalidConsignment);
            }

            let articles = runtime.contracts.contract_articles(rgb_contract_id);
            let wallet_state = runtime.wallet_contract_state(rgb_contract_id);
            let precision = try_extract_immutable_uint(&wallet_state, &articles, "precision")?
                .unwrap_or(0);
            Ok::<_, RgbAdapterError>((amount, precision))
        })();

        let accepted = accepted.and_then(|(amount, precision)| {
            if self.network == WalletNetwork::Mainnet {
                enforce_rgb_asset_policy(
                    self.network,
                    &contract_id,
                    RgbAmount::from_base_units(amount),
                    MainnetRgbAssetAction::Receive,
                )?;
            }
            Ok((amount, precision))
        });
        let (amount, precision) = match accepted {
            Ok(accepted) => {
                drop(runtime);
                accepted
            },
            Err(error) => {
                std::mem::forget(runtime);
                eprintln!("VOUT_RGB_LN stage=admission_consume_failed error={error:?}");
                remove_uncommitted_sdk_state(&staging)?;
                return Err(error);
            },
        };

        self.lightning_staging = Some(staging.data_dir.clone());
        Ok(AcceptedLightningFunding {
            contract_id,
            precision,
            amount: RgbAmount::from_base_units(amount),
            staging,
        })
    }

    pub fn activate_accepted_funding(
        &mut self,
        accepted: &AcceptedLightningFunding,
    ) -> Result<(), RgbAdapterError> {
        self.promote_lightning_generation(&accepted.staging)
    }

    pub fn abandon_accepted_funding(
        &mut self,
        accepted: &AcceptedLightningFunding,
    ) -> Result<(), RgbAdapterError> {
        self.lightning_staging = None;
        remove_uncommitted_sdk_state(&accepted.staging)
    }

    pub(crate) fn promote_lightning_generation(
        &mut self,
        staging: &IsolatedSdkState,
    ) -> Result<(), RgbAdapterError> {
        self.lightning_staging = None;
        sync_tree(&staging.data_dir)?;
        activate_synchronized_generation(&self.data_dir, self.network, staging)?;
        self.runtime = build_runtime_from_generation_with_test_endpoint(
            &resolve_active_sdk_state(&self.data_dir, self.network, false)?.data_dir,
            self.network,
            self.test_resolver_endpoint.as_deref(),
        )?;
        remove_superseded_generation(&self.data_dir, self.network, staging);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::{RGB_CHANGE_SATS, top_up};

    #[test]
    fn the_largest_coins_are_added_until_the_need_is_met() {
        let spare = vec![(20_000, "small"), (400_000, "large"), (5_000, "dust")];
        assert_eq!(top_up(546, 400_500, spare), Ok(vec!["large"]));
    }

    #[test]
    fn a_need_that_counts_the_rgb_change_pulls_in_another_coin() {
        let spare = vec![(400_000, "large"), (20_000, "small")];
        let needed = 400_000 + 500 + RGB_CHANGE_SATS;
        assert_eq!(top_up(546, needed, spare), Ok(vec!["large", "small"]));
    }

    #[test]
    fn coins_already_held_need_no_top_up() {
        assert_eq!(
            top_up(500_000, 400_831, vec![(20_000, "small")]),
            Ok(vec![])
        );
    }

    #[test]
    fn a_wallet_short_of_the_need_reports_what_it_could_reach() {
        assert_eq!(top_up(546, 400_831, vec![(400_000, "large")]), Err(400_546));
    }
}
