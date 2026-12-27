use super::*;
use bitcoin::hashes::{sha256, Hash as _, HashEngine as _};
use bpstd::psbt::PsbtMeta;
use bpstd::seals::{TxoSealExt, WOutpoint, WTxoSeal};
use bpstd::{Sats as BpSats, ScriptPubkey};
use rgb::invoice::bp::WitnessOut;
use rgb::popls::bp::{OpRequest, OpRequestSet, WoutAssignment};
use rgb::{EitherSeal, NamedState};
use rgbp::resolvers::Resolver;

#[path = "lightning_recovery.rs"]
mod recovery;
pub use recovery::LightningRecoveryKey;

#[derive(Clone, Copy)]
pub(crate) enum LightningTransactionKind {
    Commitment,
    HolderHtlc,
    Htlc,
}

pub const RGB_COMMITMENT_OPRET_SIZE: usize = 43;

const COMMITMENT_STAGING_SUBDIR: &str = "ln-commitment-staging";
const SETTLEMENT_BURIAL_DEPTH: u64 = 6;

#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RgbCommitmentOutput {
    pub vout: u32,
    pub amount: u64,
}

pub struct RgbCommitmentAnchorRequest<'a> {
    pub contract: ContractId,
    pub precision: u8,
    pub funding_outpoint: &'a str,
    pub channel_amount: u64,
    pub commitment: &'a bitcoin::Transaction,
    pub anchor_vout: u32,
    pub outputs: &'a [RgbCommitmentOutput],
}

#[derive(Debug, Clone)]
pub struct RecoveredClose {
    pub contract_id: ContractId,
    pub precision: u8,
    pub allocations: Vec<(String, u64)>,
    pub amount: RgbAmount,
}

impl PinnedRgbAdapter {
    pub fn rgb_commitment_anchor(
        &self,
        request: &RgbCommitmentAnchorRequest<'_>,
    ) -> Result<[u8; 32], RgbAdapterError> {
        let opret_vout = validate_commitment_shape(request)?;
        self.lightning_anchor_with_validated_shape(request, opret_vout)
    }

    fn lightning_anchor_with_validated_shape(
        &self,
        request: &RgbCommitmentAnchorRequest<'_>,
        opret_vout: usize,
    ) -> Result<[u8; 32], RgbAdapterError> {

        let source = match self.lightning_staging.as_ref() {
            Some(generation) => generation.clone(),
            None => resolve_active_sdk_state(&self.data_dir, self.network, false)?.data_dir,
        };
        let staging = CommitmentStaging::create(&self.data_dir)?;
        for subdir in [WALLET_SUBDIR, CONTRACTS_SUBDIR] {
            copy_tree_exact(&source.join(subdir), &staging.path().join(subdir))?;
        }
        let mut runtime = build_runtime_from_generation(staging.path(), self.network)?;
        let payment = colour_channel_transaction(&mut runtime, request, opret_vout, self.network)?;

        let mut committed = payment.uncomit_psbt;
        opret_commit_at(&mut committed, opret_vout)?;

        read_opret_commitment(&committed, opret_vout)
    }

    pub fn rgb_htlc_anchor(
        &self,
        request: &RgbCommitmentAnchorRequest<'_>,
    ) -> Result<[u8; 32], RgbAdapterError> {
        let opret_vout = validate_lightning_shape(request, LightningTransactionKind::Htlc)?;
        let spent = bitcoin::OutPoint::from_str(request.funding_outpoint)
            .map_err(|_| RgbAdapterError::InvalidRequest)?;
        let parent = self.read_lightning_transition(spent.txid)?;
        if !matches!(parent.kind(), LightningTransactionKind::Commitment) {
            return Err(RgbAdapterError::InvalidRequest);
        }
        let parent_bare = parent.bare()?;
        let parent_request = parent.request(&parent_bare)?;
        if parent_request.contract != request.contract
            || parent_request.precision != request.precision
        {
            return Err(RgbAdapterError::InvalidRequest);
        }
        if !parent_request.outputs.iter().any(|output| {
            output.vout == spent.vout && output.amount == request.channel_amount
        }) {
            return Err(RgbAdapterError::AmountMismatch);
        }
        let parent_opret_vout = parent_request.anchor_vout as usize;
        self.lightning_htlc_anchor_in_staging(
            &parent_request,
            parent_opret_vout,
            request,
            opret_vout,
        )
    }

    fn lightning_htlc_anchor_in_staging(
        &self,
        parent_request: &RgbCommitmentAnchorRequest<'_>,
        parent_opret_vout: usize,
        request: &RgbCommitmentAnchorRequest<'_>,
        opret_vout: usize,
    ) -> Result<[u8; 32], RgbAdapterError> {
        let source = match self.lightning_staging.as_ref() {
            Some(generation) => generation.clone(),
            None => resolve_active_sdk_state(&self.data_dir, self.network, false)?.data_dir,
        };
        let staging = CommitmentStaging::create(&self.data_dir)?;
        for subdir in [WALLET_SUBDIR, CONTRACTS_SUBDIR] {
            copy_tree_exact(&source.join(subdir), &staging.path().join(subdir))?;
        }
        let mut runtime = build_runtime_from_generation(staging.path(), self.network)?;

        let payment =
            colour_channel_transaction(&mut runtime, parent_request, parent_opret_vout, self.network)?;
        let mut committed = payment.uncomit_psbt.clone();
        let mpc = opret_commit_at(&mut committed, parent_opret_vout)?;
        let prevouts = committed.inputs().map(|input| input.previous_outpoint).collect::<Vec<_>>();
        let witness = committed.to_unsigned_tx();
        runtime
            .include(&payment.bundle, &witness.into(), mpc, None, &prevouts)
            .map_err(|error| {
                eprintln!("VOUT_RGB_LN stage=htlc_parent_replay_failed failure={error:?}");
                RgbAdapterError::ProtocolFailure
            })?;

        let payment = colour_channel_transaction(&mut runtime, request, opret_vout, self.network)?;
        let mut committed = payment.uncomit_psbt;
        opret_commit_at(&mut committed, opret_vout)?;
        read_opret_commitment(&committed, opret_vout)
    }

    pub fn settle_lightning_close(
        &mut self,
        operation_id: &OperationId,
        request: &RgbCommitmentAnchorRequest<'_>,
        observed: &bitcoin::Transaction,
    ) -> Result<[u8; 32], RgbAdapterError> {
        self.settle_lightning_transaction(operation_id, request, observed, None, LightningTransactionKind::Commitment, false)
            .map(|(anchor, _)| anchor)
    }

    pub fn settle_lightning_close_with_consignment(
        &mut self,
        operation_id: &OperationId,
        request: &RgbCommitmentAnchorRequest<'_>,
        observed: &bitcoin::Transaction,
    ) -> Result<([u8; 32], Vec<u8>), RgbAdapterError> {
        let (anchor, consignment) = self.settle_lightning_transaction(
            operation_id,
            request,
            observed,
            None,
            LightningTransactionKind::Commitment,
            true,
        )?;
        Ok((anchor, consignment.ok_or(RgbAdapterError::ProtocolFailure)?))
    }

    pub fn import_recovered_close(
        &mut self,
        operation_id: &OperationId,
        consignment: &[u8],
        observed: &bitcoin::Transaction,
        vout: u32,
        destination_index: u32,
        admit_unknown_contract: bool,
    ) -> Result<RecoveredClose, RgbAdapterError> {
        self.require_lightning_network()?;
        let output = observed
            .output
            .get(vout as usize)
            .ok_or(RgbAdapterError::InvalidRequest)?;
        let terminal = recovery::lightning_recovery_terminal(destination_index)?;

        let mut header = StrictReader::in_memory::<RGB_RECIPIENT_CONSIGNMENT_MAX_BYTES>(consignment);
        let rgb_contract_id =
            rgb::parse_consignment(&mut header).map_err(|_| RgbAdapterError::InvalidConsignment)?;
        let contract_id = ContractId::new(rgb_contract_id.to_string())
            .map_err(|_| RgbAdapterError::InvalidSdkResponse)?;

        let txid = bpstd::Txid::from_str(&observed.compute_txid().to_string())
            .map_err(|_| RgbAdapterError::InvalidRequest)?;
        let resolver = rgb_sync_resolver(
            self.network,
            self.test_resolver_endpoint.as_deref(),
            RgbSyncKind::Maintenance,
        )?;
        let chain_tx = resolver
            .resolve_tx(txid)
            .map_err(|error| crate::esplora_resolver::adapter_resolver_error(&error))?
            .ok_or(RgbAdapterError::InvalidSdkResponse)?;
        let expected = bpstd::UnsignedTx::with_sigs_removed(
            <bpstd::Tx as bpstd::ConsensusDecode>::consensus_deserialize(
                bitcoin::consensus::serialize(observed),
            )
            .map_err(|_| RgbAdapterError::InvalidRequest)?,
        );
        if chain_tx != expected {
            return Err(RgbAdapterError::InvalidSdkResponse);
        }
        let confirmation = resolver
            .confirmed_transaction_block(txid)
            .map_err(|error| crate::esplora_resolver::adapter_resolver_error(&error))?;
        let Some((confirmed_height, _)) = confirmation else {
            return Err(RgbAdapterError::InvalidRequest);
        };
        let tip = resolver
            .last_block_height()
            .map_err(|error| crate::esplora_resolver::adapter_resolver_error(&error))?;
        let buried = u64::from(confirmed_height)
            .checked_add(SETTLEMENT_BURIAL_DEPTH - 1)
            .ok_or(RgbAdapterError::InvalidRequest)?;
        if confirmed_height == 0 || tip < buried {
            return Err(RgbAdapterError::ConfirmationMismatch);
        }

        let (staging, mut runtime) = self.stage_runtime(operation_id)?;

        let known = runtime.contracts.has_contract(rgb_contract_id);
        if !known && !admit_unknown_contract {
            drop(runtime);
            remove_uncommitted_sdk_state(&staging)?;
            eprintln!("VOUT_RGB_LN stage=recovery_unknown_contract contract={rgb_contract_id}");
            return Err(RgbAdapterError::UnknownContract);
        }

        let imported = (|| {
            let mut reader =
                StrictReader::in_memory::<RGB_RECIPIENT_CONSIGNMENT_MAX_BYTES>(consignment);
            runtime
                .consume(true, &mut reader, |_, _, _| -> Result<(), std::convert::Infallible> {
                    Ok(())
                })
                .map_err(|error| {
                    eprintln!("VOUT_RGB_LN stage=recovery_consume_rejected failure={error:?}");
                    RgbAdapterError::InvalidConsignment
                })?;
            if !known {
                let mut replay =
                    StrictReader::in_memory::<RGB_RECIPIENT_CONSIGNMENT_MAX_BYTES>(consignment);
                runtime
                    .consume(false, &mut replay, |_, _, _| -> Result<(), std::convert::Infallible> {
                        Ok(())
                    })
                    .map_err(|error| {
                        eprintln!("VOUT_RGB_LN stage=recovery_replay_rejected failure={error:?}");
                        RgbAdapterError::InvalidConsignment
                    })?;
            }

            use bpstd::Derive;
            use rgbp::UtxoSet;
            let script = runtime
                .wallet
                .descriptor()
                .derive(terminal.keychain, terminal.index)
                .next()
                .ok_or(RgbAdapterError::StateFailure)?
                .to_script_pubkey();
            if script.as_slice() != output.script_pubkey.as_bytes() {
                return Err(RgbAdapterError::InvalidRequest);
            }
            let recovered = Outpoint::from_str(&format!("{txid}:{vout}"))
                .map_err(|_| RgbAdapterError::InvalidRequest)?;
            runtime.wallet.utxos_mut().insert(
                recovered,
                BpSats::from_sats(output.value.to_sat()),
                terminal,
            );

            let state = runtime.contract_state_full(rgb_contract_id);
            let owners = state
                .owned
                .get(&state_name("balance"))
                .ok_or(RgbAdapterError::UnsupportedSchema)?;
            let mut totals: std::collections::BTreeMap<Outpoint, u64> =
                std::collections::BTreeMap::new();
            for owned in owners {
                let running = totals.entry(owned.assignment.seal.primary).or_default();
                *running = running.saturating_add(owned.assignment.data.unwrap_uint::<u64>());
            }
            let mut allocations = Vec::new();
            for index in 0..observed.output.len() as u32 {
                let outpoint = Outpoint::from_str(&format!("{txid}:{index}"))
                    .map_err(|_| RgbAdapterError::InvalidRequest)?;
                if let Some(amount) = totals.get(&outpoint) {
                    allocations.push((outpoint.to_string(), *amount));
                }
            }
            let amount = totals.get(&recovered).copied().unwrap_or(0);
            if amount == 0 {
                eprintln!("VOUT_RGB_LN stage=recovery_not_ours outpoint={recovered}");
                return Err(RgbAdapterError::InvalidConsignment);
            }

            let articles = runtime.contracts.contract_articles(rgb_contract_id);
            let wallet_state = runtime.wallet_contract_state(rgb_contract_id);
            let precision = try_extract_immutable_uint(&wallet_state, &articles, "precision")?
                .unwrap_or(0);

            let final_resolver = rgb_sync_resolver(
                self.network,
                self.test_resolver_endpoint.as_deref(),
                RgbSyncKind::Maintenance,
            )?;
            if final_resolver
                .confirmed_transaction_block(txid)
                .map_err(|error| crate::esplora_resolver::adapter_resolver_error(&error))?
                != confirmation
            {
                return Err(RgbAdapterError::InvalidSdkResponse);
            }
            Ok::<_, RgbAdapterError>((allocations, amount, precision))
        })();

        let (allocations, amount, precision) = match imported {
            Ok(imported) => {
                drop(runtime);
                imported
            },
            Err(error) => {
                std::mem::forget(runtime);
                eprintln!("VOUT_RGB_LN stage=recovery_import_failed error={error:?}");
                remove_uncommitted_sdk_state(&staging)?;
                return Err(error);
            },
        };
        self.promote_lightning_generation(&staging)?;
        eprintln!(
            "VOUT_RGB_LN stage=recovery_imported contract={rgb_contract_id} \
             outpoint={txid}:{vout} amount={amount}"
        );
        Ok(RecoveredClose {
            contract_id,
            precision,
            allocations,
            amount: RgbAmount::from_base_units(amount),
        })
    }

    fn settle_lightning_transaction(
        &mut self,
        operation_id: &OperationId,
        request: &RgbCommitmentAnchorRequest<'_>,
        observed: &bitcoin::Transaction,
        owned: Option<(u32, bpstd::Terminal)>,
        kind: LightningTransactionKind,
        consign: bool,
    ) -> Result<([u8; 32], Option<Vec<u8>>), RgbAdapterError> {
        let opret_vout = validate_lightning_shape(request, kind)?;
        let observed_anchor = validate_observed_lightning(request, observed, kind)?;
        let txid = bpstd::Txid::from_str(&observed.compute_txid().to_string())
            .map_err(|_| RgbAdapterError::InvalidRequest)?;
        let resolver = rgb_sync_resolver(
            self.network,
            self.test_resolver_endpoint.as_deref(),
            RgbSyncKind::Maintenance,
        )?;
        let chain_tx = resolver.resolve_tx(txid)
            .map_err(|error| crate::esplora_resolver::adapter_resolver_error(&error))?
            .ok_or(RgbAdapterError::InvalidSdkResponse)?;
        let expected = bpstd::UnsignedTx::with_sigs_removed(
            <bpstd::Tx as bpstd::ConsensusDecode>::consensus_deserialize(
                bitcoin::consensus::serialize(observed),
            ).map_err(|_| RgbAdapterError::InvalidRequest)?,
        );
        if chain_tx != expected {
            return Err(RgbAdapterError::InvalidSdkResponse);
        }
        let confirmation = resolver.confirmed_transaction_block(txid)
            .map_err(|error| crate::esplora_resolver::adapter_resolver_error(&error))?;
        let Some((confirmed_height, _)) = confirmation else {
            return Err(RgbAdapterError::InvalidRequest);
        };
        let tip = resolver.last_block_height()
            .map_err(|error| crate::esplora_resolver::adapter_resolver_error(&error))?;
        let buried = u64::from(confirmed_height)
            .checked_add(SETTLEMENT_BURIAL_DEPTH - 1)
            .ok_or(RgbAdapterError::InvalidRequest)?;
        if confirmed_height == 0 || tip < buried {
            return Err(RgbAdapterError::ConfirmationMismatch);
        }
        let (staging, mut runtime) = self.stage_runtime(operation_id)?;

        let settled = (|| {
            let payment =
                colour_channel_transaction(&mut runtime, request, opret_vout, self.network)?;
            let mut committed = payment.uncomit_psbt.clone();
            let mpc = opret_commit_at(&mut committed, opret_vout)?;
            let anchor = read_opret_commitment(&committed, opret_vout)?;
            if anchor != observed_anchor {
                return Err(RgbAdapterError::AmountMismatch);
            }
            let prevouts =
                committed.inputs().map(|input| input.previous_outpoint).collect::<Vec<_>>();
            let witness = committed.to_unsigned_tx();
            runtime
                .include(&payment.bundle, &witness.into(), mpc, None, &prevouts)
                .map_err(|error| {
                    eprintln!("VOUT_RGB_LN stage=close_settle_failed failure={error:?}");
                    RgbAdapterError::ProtocolFailure
                })?;
            if matches!(kind, LightningTransactionKind::HolderHtlc) {
                use rgbp::UtxoSet;
                runtime.wallet.utxos_mut().remove_all(prevouts.iter().copied());
            }
            if let Some((vout, terminal)) = owned {
                use bpstd::Derive;
                use rgbp::UtxoSet;
                let output = observed.output.get(vout as usize)
                    .ok_or(RgbAdapterError::InvalidRequest)?;
                let script = runtime.wallet.descriptor().derive(terminal.keychain, terminal.index)
                    .next().ok_or(RgbAdapterError::StateFailure)?.to_script_pubkey();
                if script.as_slice() != output.script_pubkey.as_bytes() {
                    return Err(RgbAdapterError::InvalidRequest);
                }
                let outpoint = Outpoint::from_str(&format!("{txid}:{vout}"))
                    .map_err(|_| RgbAdapterError::InvalidRequest)?;
                runtime.wallet.utxos_mut().insert(
                    outpoint, BpSats::from_sats(output.value.to_sat()), terminal,
                );
            }
            let final_resolver = rgb_sync_resolver(
                self.network,
                self.test_resolver_endpoint.as_deref(),
                RgbSyncKind::Maintenance,
            )?;
            if final_resolver.confirmed_transaction_block(txid)
                .map_err(|error| crate::esplora_resolver::adapter_resolver_error(&error))?
                != confirmation
            {
                return Err(RgbAdapterError::InvalidSdkResponse);
            }
            let consignment = match consign {
                false => None,
                true => Some(
                    generate_recipient_consignment(&mut runtime, &request.contract, &payment)?
                        .bytes_for_trusted_rgb_adapter()
                        .to_vec(),
                ),
            };
            Ok((anchor, consignment))
        })();

        drop(runtime);
        let settled = match settled {
            Ok(settled) => settled,
            Err(error) => {
                remove_uncommitted_sdk_state(&staging)?;
                return Err(error);
            },
        };
        self.promote_lightning_generation(&staging)?;
        Ok(settled)
    }
}

fn colour_channel_transaction(
    runtime: &mut Runtime,
    request: &RgbCommitmentAnchorRequest<'_>,
    opret_vout: usize,
    network: WalletNetwork,
) -> Result<rgbp::Payment, RgbAdapterError> {

    let contract = RgbContractId::from_str(request.contract.as_str())
        .map_err(|_| RgbAdapterError::InvalidRequest)?;
    let funding = Outpoint::from_str(request.funding_outpoint)
        .map_err(|_| RgbAdapterError::InvalidRequest)?;
    let using = exact_lot(
        runtime,
        contract,
        funding,
        request.channel_amount,
        request.precision,
    )?;

    let articles = runtime.contracts.contract_articles(contract);
    let call = articles
        .default_api()
        .default_call
        .as_ref()
        .ok_or(RgbAdapterError::UnsupportedSchema)?;
    if call.owned.as_ref() != Some(&state_name("balance")) {
        return Err(RgbAdapterError::UnsupportedSchema);
    }

    let mut anchored = request.commitment.clone();
    anchored.output.insert(
        opret_vout,
        bitcoin::TxOut {
            value: bitcoin::Amount::ZERO,
            script_pubkey: bitcoin::ScriptBuf::from_bytes(vec![
                bitcoin::opcodes::all::OP_RETURN.to_u8()
            ]),
        },
    );
    let salt = CommitmentSalt::derive(request, &anchored);

    let mut owned = Vec::with_capacity(request.outputs.len());
    let mut seals = Vec::with_capacity(request.outputs.len());
    for output in request.outputs {
        let txout = &anchored.output[output.vout as usize];
        let script = ScriptPubkey::from_checked(txout.script_pubkey.to_bytes());
        let payload = bpstd::AddressPayload::from_script(&script)
            .map_err(|_| RgbAdapterError::UnsupportedTransferMode)?;
        let wout = WitnessOut::new(payload, salt.seal_salt(output.vout));
        seals.push(WTxoSeal {
            primary: WOutpoint::Wout(output.vout.into()),
            secondary: TxoSealExt::Noise(wout.noise()),
        });
        owned.push(NamedState {
            name: state_name("balance"),
            state: rgb::Assignment {
                seal: EitherSeal::Alt(Some(WoutAssignment {
                    wout,
                    sats: BpSats::from_sats(txout.value.to_sat()),
                })),
                data: StrictVal::num(output.amount),
            },
        });
    }

    let mut psbt = bpstd::Psbt::deserialize(
        bitcoin::Psbt::from_unsigned_tx(anchored)
            .map_err(|_| RgbAdapterError::InvalidRequest)?
            .serialize(),
    )
    .map_err(|_| RgbAdapterError::InvalidRequest)?;
    let host = psbt.output_mut(opret_vout).ok_or(RgbAdapterError::InvalidRequest)?;
    host.set_opret_host().map_err(|_| RgbAdapterError::InvalidRequest)?;
    host.set_mpc_entropy(salt.mpc_entropy())
        .map_err(|_| RgbAdapterError::InvalidRequest)?;

    let op = OpRequest {
        contract_id: contract,
        method: call.method.clone(),
        reading: Vec::new(),
        using,
        global: Vec::new(),
        owned,
    };
    let meta = PsbtMeta {
        network: bp_network(network)?.into(),
        fee: BpSats::from_sats(0_u64),
        weight: 0,
        size: 0,
        change: None,
    };
    let mut payment = runtime
        .color_psbt(psbt, meta, OpRequestSet::with(op))
        .map_err(|error| {
            eprintln!("VOUT_RGB_LN stage=commitment_colour_failed failure={error:?}");
            RgbAdapterError::ProtocolFailure
        })?;
    for seal in seals {
        payment.terminals.insert(seal.auth_token());
    }

    Ok(payment)
}

struct CommitmentSalt([u8; 32]);

impl CommitmentSalt {
    const TAG: &'static [u8] = b"VOUT/blip-0070/commitment-salt/v1";

    fn derive(request: &RgbCommitmentAnchorRequest<'_>, anchored: &bitcoin::Transaction) -> Self {
        let mut engine = sha256::Hash::engine();
        engine.input(Self::TAG);
        let contract = request.contract.as_str().as_bytes();
        engine.input(&(contract.len() as u32).to_le_bytes());
        engine.input(contract);
        engine.input(anchored.compute_txid().as_byte_array());
        engine.input(&(request.outputs.len() as u32).to_le_bytes());
        for output in request.outputs {
            engine.input(&output.vout.to_le_bytes());
            engine.input(&output.amount.to_le_bytes());
        }
        Self(sha256::Hash::from_engine(engine).to_byte_array())
    }

    fn seal_salt(&self, vout: u32) -> u64 { self.mix(b"seal", vout) }

    fn mpc_entropy(&self) -> u64 { self.mix(b"mpc-entropy", 0) }

    fn mix(&self, domain: &[u8], index: u32) -> u64 {
        let mut engine = sha256::Hash::engine();
        engine.input(Self::TAG);
        engine.input(&self.0);
        engine.input(domain);
        engine.input(&index.to_le_bytes());
        let bytes = sha256::Hash::from_engine(engine).to_byte_array();
        u64::from_le_bytes(bytes[..8].try_into().expect("a digest is longer than 8 bytes"))
    }
}

struct CommitmentStaging {
    path: std::path::PathBuf,
}

impl CommitmentStaging {
    fn create(data_dir: &Path) -> Result<Self, RgbAdapterError> {
        static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let root = data_dir.join(COMMITMENT_STAGING_SUBDIR);
        fs::create_dir_all(&root).map_err(|_| RgbAdapterError::StateFailure)?;
        restrict_directory(&root).map_err(|_| RgbAdapterError::StateFailure)?;
        let ordinal = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let path = root.join(format!("{}-{ordinal}", std::process::id()));
        if path_entry_exists(&path)? {
            fs::remove_dir_all(&path).map_err(|_| RgbAdapterError::StateFailure)?;
        }
        fs::create_dir(&path).map_err(|_| RgbAdapterError::StateFailure)?;
        restrict_directory(&path).map_err(|_| RgbAdapterError::StateFailure)?;
        Ok(Self { path })
    }

    fn path(&self) -> &Path { &self.path }
}

impl Drop for CommitmentStaging {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn validate_commitment_shape(
    request: &RgbCommitmentAnchorRequest<'_>,
) -> Result<usize, RgbAdapterError> {
    validate_lightning_shape(request, LightningTransactionKind::Commitment)
}

fn validate_lightning_shape(
    request: &RgbCommitmentAnchorRequest<'_>,
    kind: LightningTransactionKind,
) -> Result<usize, RgbAdapterError> {
    let funding = bitcoin::OutPoint::from_str(request.funding_outpoint)
        .map_err(|_| RgbAdapterError::InvalidRequest)?;
    let inputs_allowed: &[usize] = match kind {
        LightningTransactionKind::Commitment => &[1],
        LightningTransactionKind::HolderHtlc => &[2],
        LightningTransactionKind::Htlc => &[1, 2],
    };
    if !inputs_allowed.contains(&request.commitment.input.len())
        || request.commitment.input[0].previous_output != funding
        || request.commitment.input.iter().any(|input| !input.script_sig.is_empty() || !input.witness.is_empty())
    {
        return Err(RgbAdapterError::InvalidRequest);
    }
    let outputs = &request.commitment.output;
    if outputs.is_empty() {
        return Err(RgbAdapterError::InvalidRequest);
    }
    if matches!(kind, LightningTransactionKind::HolderHtlc)
        && (request.commitment.input[1].previous_output == funding
            || request.anchor_vout != 1
            || !(1..=2).contains(&outputs.len())
            || !outputs[0].script_pubkey.is_p2wsh()
            || request.outputs != [RgbCommitmentOutput { vout: 0, amount: request.channel_amount }])
    {
        return Err(RgbAdapterError::InvalidRequest);
    }
    if matches!(kind, LightningTransactionKind::Htlc)
        && (request.anchor_vout != 1
            || !(1..=2).contains(&outputs.len())
            || !outputs[0].script_pubkey.is_p2wsh()
            || request.commitment.input.get(1).is_some_and(|input| input.previous_output == funding)
            || request.outputs != [RgbCommitmentOutput { vout: 0, amount: request.channel_amount }])
    {
        return Err(RgbAdapterError::InvalidRequest);
    }
    let opret_vout = request.anchor_vout as usize;
    if opret_vout > outputs.len() {
        return Err(RgbAdapterError::InvalidRequest);
    }
    if outputs.iter().any(|o| o.script_pubkey.is_op_return()) {
        return Err(RgbAdapterError::InvalidRequest);
    }
    if request.outputs.is_empty() || request.channel_amount == 0 {
        return Err(RgbAdapterError::InvalidAmount);
    }

    let mut seen = BTreeSet::new();
    let mut total = 0_u64;
    for output in request.outputs {
        let index = output.vout as usize;
        if index > outputs.len() || index == opret_vout || !seen.insert(index) {
            return Err(RgbAdapterError::InvalidRequest);
        }
        if output.amount == 0 {
            return Err(RgbAdapterError::InvalidAmount);
        }
        total = total.checked_add(output.amount).ok_or(RgbAdapterError::AmountOverflow)?;
    }
    if total != request.channel_amount {
        return Err(RgbAdapterError::AmountMismatch);
    }
    Ok(opret_vout)
}

fn validate_observed_close(
    request: &RgbCommitmentAnchorRequest<'_>,
    observed: &bitcoin::Transaction,
) -> Result<[u8; 32], RgbAdapterError> {
    validate_observed_lightning(request, observed, LightningTransactionKind::Commitment)
}

fn validate_observed_lightning(
    request: &RgbCommitmentAnchorRequest<'_>,
    observed: &bitcoin::Transaction,
    kind: LightningTransactionKind,
) -> Result<[u8; 32], RgbAdapterError> {
    let index = validate_lightning_shape(request, kind)?;
    let mut unsigned = observed.clone();
    if unsigned.input.iter().any(|input| !input.script_sig.is_empty()) {
        return Err(RgbAdapterError::InvalidRequest);
    }
    for input in &mut unsigned.input {
        input.witness = bitcoin::Witness::new();
    }
    if index >= unsigned.output.len() {
        return Err(RgbAdapterError::InvalidRequest);
    }
    let anchor = unsigned.output.remove(index);
    let script = anchor.script_pubkey.as_bytes();
    if anchor.value != bitcoin::Amount::ZERO
        || script.len() != 34
        || script[..2] != [0x6a, 0x20]
        || unsigned != *request.commitment
    {
        return Err(RgbAdapterError::InvalidRequest);
    }
    script[2..].try_into().map_err(|_| RgbAdapterError::InvalidRequest)
}

fn opret_commit_at(
    psbt: &mut bpstd::Psbt,
    opret_vout: usize,
) -> Result<commit_verify::mpc::MerkleBlock, RgbAdapterError> {
    if psbt.are_outputs_modifiable() {
        return Err(RgbAdapterError::InvalidRequest);
    }
    let map = psbt.mmb_complete().map_err(|error| {
        eprintln!("VOUT_RGB_LN stage=opret_mmb_failed failure={error:?}");
        RgbAdapterError::ProtocolFailure
    })?;
    let host = psbt.output_mut(opret_vout).ok_or(RgbAdapterError::InvalidRequest)?;
    if !host.script.is_op_return() || !host.is_opret_host() {
        return Err(RgbAdapterError::InvalidRequest);
    }
    for (id, message) in map {
        host.set_mpc_message(id, message).map_err(|error| {
            eprintln!("VOUT_RGB_LN stage=opret_mpc_message_failed failure={error:?}");
            RgbAdapterError::ProtocolFailure
        })?;
    }
    let (commitment, proof) = host.mpc_commit().map_err(|error| {
        eprintln!("VOUT_RGB_LN stage=opret_mpc_commit_failed failure={error:?}");
        RgbAdapterError::ProtocolFailure
    })?;
    host.opret_commit(commitment).map_err(|error| {
        eprintln!("VOUT_RGB_LN stage=opret_commit_failed failure={error:?}");
        RgbAdapterError::ProtocolFailure
    })?;
    Ok(proof)
}

fn read_opret_commitment(
    psbt: &bpstd::Psbt,
    opret_vout: usize,
) -> Result<[u8; 32], RgbAdapterError> {
    let script = psbt
        .output(opret_vout)
        .ok_or(RgbAdapterError::ProtocolFailure)?
        .script
        .as_slice()
        .to_vec();
    if script.len() != 34 || script[0] != 0x6a || script[1] != 0x20 {
        return Err(RgbAdapterError::ProtocolFailure);
    }
    let mut commitment = [0_u8; 32];
    commitment.copy_from_slice(&script[2..]);
    Ok(commitment)
}

#[cfg(test)]
mod tests {
    use crate::LightningFundingRequest;
    use super::*;
    use base64::Engine as _;
    use bpstd::{Derive, Keychain, Terminal};
    use rgbp::UtxoSet;
    use std::io::Write;

    const SUPPLY: u64 = 50_000_000_000;

    struct Channel {
        _temp: tempfile::TempDir,
        node: PinnedRgbAdapter,
        contract: ContractId,
        funding: String,
    }

    fn channel() -> Channel {
        channel_on(WalletNetwork::Testnet4)
    }

    fn channel_on(network: WalletNetwork) -> Channel {
        let temp = tempfile::tempdir().unwrap();
        let mnemonic = bip39::Mnemonic::from_entropy(&[0x7a; 16]).unwrap().to_string();
        let (mut node, _) = match network {
            WalletNetwork::Regtest => PinnedRgbAdapter::create_regtest_sdk_wallet(&temp.path().join("node"), &mnemonic),
            _ => PinnedRgbAdapter::create_public_sdk_wallet(&temp.path().join("node"), &mnemonic, network),
        }.unwrap();

        let next = node.runtime.wallet.utxos_mut().next_index(Keychain::OUTER, true);
        let terminal = Terminal::new(Keychain::OUTER, next);
        let script = node
            .runtime
            .wallet
            .descriptor()
            .derive(terminal.keychain, terminal.index)
            .next()
            .unwrap()
            .to_script_pubkey();
        let funding_tx = bitcoin::Transaction {
            version: bitcoin::transaction::Version::TWO,
            lock_time: bitcoin::absolute::LockTime::ZERO,
            input: vec![bitcoin::TxIn {
                previous_output: bitcoin::OutPoint::null(),
                script_sig: bitcoin::ScriptBuf::new(),
                sequence: bitcoin::Sequence::MAX,
                witness: bitcoin::Witness::new(),
            }],
            output: vec![bitcoin::TxOut {
                value: bitcoin::Amount::from_sat(200_000),
                script_pubkey: bitcoin::ScriptBuf::from_bytes(script.as_slice().to_vec()),
            }],
        };
        let funding = format!("{}:0", funding_tx.compute_txid());
        node.runtime.wallet.utxos_mut().insert(
            Outpoint::from_str(&funding).unwrap(),
            BpSats::from_sats(200_000_u64),
            terminal,
        );
        node.runtime.wallet.save().unwrap();

        let issuer_path = temp.path().join("fixture.issuer");
        let issuer_bytes = base64::engine::general_purpose::STANDARD
            .decode(include_str!("../assets/RGB20-FNA.issuer.b64").trim())
            .unwrap();
        let mut issuer_file = create_new_owner_only_file(&issuer_path).unwrap();
        issuer_file.write_all(&issuer_bytes).unwrap();
        node.import_issuer_from_file(&issuer_path).unwrap();
        let issued = node
            .issue_nia(NiaIssueRequest {
                ticker: "CHAN".into(),
                name: "Channel asset".into(),
                precision: AssetPrecision::new(8).unwrap(),
                amounts: vec![RgbAmount::from_base_units(SUPPLY)],
            })
            .unwrap();

        Channel { _temp: temp, node, contract: issued.contract_id, funding }
    }

    fn commitment(channel: &Channel, to_local: u64, to_remote: u64) -> bitcoin::Transaction {
        bitcoin::Transaction {
            version: bitcoin::transaction::Version::TWO,
            lock_time: bitcoin::absolute::LockTime::ZERO,
            input: vec![bitcoin::TxIn {
                previous_output: bitcoin::OutPoint::from_str(&channel.funding).unwrap(),
                script_sig: bitcoin::ScriptBuf::new(),
                sequence: bitcoin::Sequence::MAX,
                witness: bitcoin::Witness::new(),
            }],
            output: vec![
                bitcoin::TxOut {
                    value: bitcoin::Amount::from_sat(to_local),
                    script_pubkey: bitcoin::ScriptBuf::new_p2wsh(
                        &bitcoin::WScriptHash::from_raw_hash(
                            bitcoin::hashes::sha256::Hash::hash(b"to_local revokeable"),
                        ),
                    ),
                },
                bitcoin::TxOut {
                    value: bitcoin::Amount::from_sat(to_remote),
                    script_pubkey: bitcoin::ScriptBuf::new_p2wpkh(
                        &bitcoin::WPubkeyHash::from_raw_hash(
                            bitcoin::hashes::hash160::Hash::hash(b"to_remote payment"),
                        ),
                    ),
                },
            ],
        }
    }

    fn request<'a>(
        channel: &'a Channel, tx: &'a bitcoin::Transaction, outputs: &'a [RgbCommitmentOutput],
    ) -> RgbCommitmentAnchorRequest<'a> {
        RgbCommitmentAnchorRequest {
            contract: channel.contract.clone(),
            precision: 8,
            funding_outpoint: &channel.funding,
            channel_amount: SUPPLY,
            commitment: tx,
            anchor_vout: tx.output.len() as u32,
            outputs,
        }
    }

    #[test]
    fn mainnet_channels_answer_to_the_asset_policy() {
        let temp = tempfile::tempdir().unwrap();
        let mnemonic = bip39::Mnemonic::from_entropy(&[0x53; 16]).unwrap().to_string();
        let (mut wallet, _) = PinnedRgbAdapter::create_public_sdk_wallet(
            temp.path(), &mnemonic, WalletNetwork::Mainnet,
        ).unwrap();
        let request = |fee_rate_sat_vb| LightningFundingRequest {
            contract_id: ContractId::new("contract:CeSleWWK-tOojCgA-9UQx8d~-5KkTElM-36KMjCk-RRcRRYI".to_owned()).unwrap(),
            amount: RgbAmount::from_base_units(1_000),
            funding_sats: 30_000,
            funding_script_pubkey: vec![0x00, 0x20].into_iter().chain([7; 32]).collect(),
            fee_rate_sat_vb,
            allocations: vec![format!("{}:0", "11".repeat(32))],
        };
        let operation = OperationId::new("ln-open-mainnet-policy".to_owned()).unwrap();
        assert!(matches!(
            wallet.prepare_lightning_funding_for_review(&operation, request(vout_domain::MAINNET_RGB_MAX_FEE_RATE_SAT_VB + 1)),
            Err(RgbAdapterError::InvalidRequest)
        ));
        assert!(matches!(
            wallet.prepare_lightning_funding_for_review(&operation, request(2)),
            Err(RgbAdapterError::AssetPolicyUnavailable)
        ));
        assert!(matches!(
            wallet.accept_lightning_funding(&operation, CLOSE_CONSIGNMENT, "00".repeat(32).as_str(), true),
            Err(RgbAdapterError::InvalidRequest)
        ));
    }

    #[test]
    fn a_recovery_key_attaches_only_to_the_wallet_and_network_it_came_from() {
        let temp = tempfile::tempdir().unwrap();
        let mnemonic = bip39::Mnemonic::from_entropy(&[0x51; 16]).unwrap().to_string();
        let stranger = bip39::Mnemonic::from_entropy(&[0x52; 16]).unwrap().to_string();
        for network in [WalletNetwork::Mainnet, WalletNetwork::Testnet4] {
            let (mut wallet, _) = PinnedRgbAdapter::create_public_sdk_wallet(
                &temp.path().join(network.as_str()), &mnemonic, network,
            ).unwrap();
            let other = match network {
                WalletNetwork::Mainnet => WalletNetwork::Testnet4,
                _ => WalletNetwork::Mainnet,
            };
            assert!(wallet.attach_lightning_recovery_key(LightningRecoveryKey::from_mnemonic(&mnemonic, other).unwrap()).is_err());
            assert!(wallet.attach_lightning_recovery_key(LightningRecoveryKey::from_mnemonic(&stranger, network).unwrap()).is_err());
            wallet.attach_lightning_recovery_key(LightningRecoveryKey::from_mnemonic(&mnemonic, network).unwrap()).unwrap();
        }
    }

    #[test]
    fn a_commitment_gets_a_deterministic_thirty_two_byte_anchor() {
        let channel = channel();
        let tx = commitment(&channel, 100_000, 80_000);
        let split = [
            RgbCommitmentOutput { vout: 0, amount: SUPPLY - 690_000_000 },
            RgbCommitmentOutput { vout: 1, amount: 690_000_000 },
        ];

        let first = channel.node.rgb_commitment_anchor(&request(&channel, &tx, &split)).unwrap();
        let again = channel.node.rgb_commitment_anchor(&request(&channel, &tx, &split)).unwrap();

        assert_eq!(first, again);
        assert_ne!(first, [0_u8; 32]);
    }

    #[test]
    fn the_anchor_does_not_depend_on_wallet_local_state() {
        let mut channel = channel();
        let tx = commitment(&channel, 100_000, 80_000);
        let split = [
            RgbCommitmentOutput { vout: 0, amount: SUPPLY - 690_000_000 },
            RgbCommitmentOutput { vout: 1, amount: 690_000_000 },
        ];

        let before = channel.node.rgb_commitment_anchor(&request(&channel, &tx, &split)).unwrap();
        for _ in 0..7 {
            channel.node.runtime.wallet.next_nonce();
        }
        channel.node.runtime.wallet.save().unwrap();
        let after = channel.node.rgb_commitment_anchor(&request(&channel, &tx, &split)).unwrap();

        assert_eq!(before, after);
    }

    #[test]
    fn a_different_split_is_a_different_anchor() {
        let channel = channel();
        let tx = commitment(&channel, 100_000, 80_000);

        let before = channel
            .node
            .rgb_commitment_anchor(&request(
                &channel,
                &tx,
                &[
                    RgbCommitmentOutput { vout: 0, amount: SUPPLY - 690_000_000 },
                    RgbCommitmentOutput { vout: 1, amount: 690_000_000 },
                ],
            ))
            .unwrap();
        let after = channel
            .node
            .rgb_commitment_anchor(&request(
                &channel,
                &tx,
                &[
                    RgbCommitmentOutput { vout: 0, amount: SUPPLY - 813_456_789 },
                    RgbCommitmentOutput { vout: 1, amount: 813_456_789 },
                ],
            ))
            .unwrap();

        assert_ne!(before, after);
    }

    #[test]
    fn anchoring_leaves_the_contract_untouched() {
        let channel = channel();
        let tx = commitment(&channel, 100_000, 80_000);
        let split = [
            RgbCommitmentOutput { vout: 0, amount: SUPPLY - 1 },
            RgbCommitmentOutput { vout: 1, amount: 1 },
        ];

        let balance = |node: &PinnedRgbAdapter| {
            node.list_nia_assets()
                .unwrap()
                .into_iter()
                .map(|asset| {
                    (asset.contract_id.as_str().to_owned(), asset.balance.spendable.base_units())
                })
                .collect::<Vec<_>>()
        };

        let before = balance(&channel.node);
        assert_eq!(before, vec![(channel.contract.as_str().to_owned(), SUPPLY)]);
        for _ in 0..3 {
            channel.node.rgb_commitment_anchor(&request(&channel, &tx, &split)).unwrap();
        }
        assert_eq!(balance(&channel.node), before);

        let staging = channel.node.data_dir.join(COMMITMENT_STAGING_SUBDIR);
        if staging.exists() {
            assert_eq!(fs::read_dir(&staging).unwrap().count(), 0);
        }
    }

    #[test]
    fn an_allocation_that_does_not_conserve_the_total_is_refused() {
        let channel = channel();
        let tx = commitment(&channel, 100_000, 80_000);

        let short = [
            RgbCommitmentOutput { vout: 0, amount: SUPPLY - 690_000_000 },
            RgbCommitmentOutput { vout: 1, amount: 690_000_000 - 1 },
        ];
        assert!(matches!(
            channel.node.rgb_commitment_anchor(&request(&channel, &tx, &short)),
            Err(RgbAdapterError::AmountMismatch)
        ));

        let over = [
            RgbCommitmentOutput { vout: 0, amount: SUPPLY - 690_000_000 },
            RgbCommitmentOutput { vout: 1, amount: 690_000_000 + 1 },
        ];
        assert!(matches!(
            channel.node.rgb_commitment_anchor(&request(&channel, &tx, &over)),
            Err(RgbAdapterError::AmountMismatch)
        ));
    }

    #[test]
    fn a_transaction_that_already_has_an_op_return_is_refused() {
        let channel = channel();
        let mut tx = commitment(&channel, 100_000, 80_000);
        tx.output.push(bitcoin::TxOut {
            value: bitcoin::Amount::ZERO,
            script_pubkey: bitcoin::ScriptBuf::new_op_return([0_u8; 32]),
        });
        let split = [
            RgbCommitmentOutput { vout: 0, amount: SUPPLY - 1 },
            RgbCommitmentOutput { vout: 1, amount: 1 },
        ];
        assert!(matches!(
            channel.node.rgb_commitment_anchor(&request(&channel, &tx, &split)),
            Err(RgbAdapterError::InvalidRequest)
        ));
    }

    #[test]
    fn an_out_of_range_or_repeated_output_is_refused() {
        let channel = channel();
        let tx = commitment(&channel, 100_000, 80_000);

        let out_of_range =
            [RgbCommitmentOutput { vout: 9, amount: SUPPLY }];
        assert!(matches!(
            channel.node.rgb_commitment_anchor(&request(&channel, &tx, &out_of_range)),
            Err(RgbAdapterError::InvalidRequest)
        ));

        let repeated = [
            RgbCommitmentOutput { vout: 0, amount: SUPPLY - 1 },
            RgbCommitmentOutput { vout: 0, amount: 1 },
        ];
        assert!(matches!(
            channel.node.rgb_commitment_anchor(&request(&channel, &tx, &repeated)),
            Err(RgbAdapterError::InvalidRequest)
        ));
    }

    struct CloseChain {
        endpoint: String,
        stop: std::sync::Arc<std::sync::atomic::AtomicBool>,
        server: Option<std::thread::JoinHandle<()>>,
    }

    impl CloseChain {
        fn new(transaction: &bitcoin::Transaction, confirmations: Vec<bool>) -> Self {
            Self::with_blocks(transaction, confirmations.into_iter().map(|mined| mined.then_some(0xaa)).collect())
        }

        fn with_blocks(transaction: &bitcoin::Transaction, confirmations: Vec<Option<u8>>) -> Self {
            Self::with_blocks_at_tip(transaction, confirmations, 15)
        }

        fn with_blocks_at_tip(
            transaction: &bitcoin::Transaction,
            confirmations: Vec<Option<u8>>,
            tip: u64,
        ) -> Self {
            use std::net::TcpListener;
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let endpoint = format!("http://{}", listener.local_addr().unwrap());
            let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
            let stopped = stop.clone();
            let txid = transaction.compute_txid().to_string();
            let raw = bitcoin::consensus::serialize(transaction);
            let server = std::thread::spawn(move || {
                let mut statuses = confirmations.into_iter();
                for stream in listener.incoming() {
                    let mut stream = stream.unwrap();
                    if stopped.load(std::sync::atomic::Ordering::SeqCst) { break; }
                    stream.set_read_timeout(Some(std::time::Duration::from_secs(5))).unwrap();
                    let mut request = [0u8; 4096];
                    let read = stream.read(&mut request).unwrap();
                    let request = std::str::from_utf8(&request[..read]).unwrap();
                    let body = if request.starts_with(&format!("GET /tx/{txid}/raw ")) {
                        raw.clone()
                    } else if request.starts_with(&format!("GET /tx/{txid}/status ")) {
                        if let Some(block) = statuses.next().expect("only the planned confirmation reads") {
                            format!(r#"{{"confirmed":true,"block_height":10,"block_hash":"{}","block_time":1}}"#, format!("{block:02x}").repeat(32)).into_bytes()
                        } else {
                            br#"{"confirmed":false,"block_height":null,"block_hash":null,"block_time":null}"#.to_vec()
                        }
                    } else if request.starts_with("GET /block/") {
                        br#"{"in_best_chain":true,"height":10,"next_best":null}"#.to_vec()
                    } else if request.starts_with("GET /blocks/tip/height ") {
                        tip.to_string().into_bytes()
                    } else {
                        panic!("unexpected loopback resolver request: {request}");
                    };
                    write!(stream, "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", body.len()).unwrap();
                    stream.write_all(&body).unwrap();
                }
            });
            Self { endpoint, stop, server: Some(server) }
        }
    }

    impl Drop for CloseChain {
        fn drop(&mut self) {
            self.stop.store(true, std::sync::atomic::Ordering::SeqCst);
            let _ = std::net::TcpStream::connect(self.endpoint.trim_start_matches("http://"));
            self.server.take().unwrap().join().unwrap();
        }
    }

    struct HolderChain {
        server: CloseChain,
        transactions: std::sync::Arc<std::sync::Mutex<BTreeMap<String, bitcoin::Transaction>>>,
        unavailable: std::sync::Arc<std::sync::Mutex<BTreeSet<String>>>,
    }

    impl HolderChain {
        fn new(transactions: &[bitcoin::Transaction]) -> Self {
            let transactions = std::sync::Arc::new(std::sync::Mutex::new(transactions.iter().map(|tx| (tx.compute_txid().to_string(), tx.clone())).collect::<BTreeMap<_, _>>()));
            let unavailable = std::sync::Arc::new(std::sync::Mutex::new(BTreeSet::new()));
            let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let endpoint = format!("http://{}", listener.local_addr().unwrap());
            let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
            let stopped = stop.clone();
            let table = transactions.clone();
            let rejected = unavailable.clone();
            let worker = std::thread::spawn(move || {
                for stream in listener.incoming() {
                    let mut stream = stream.unwrap();
                    if stopped.load(std::sync::atomic::Ordering::SeqCst) { break; }
                    stream.set_read_timeout(Some(std::time::Duration::from_secs(5))).unwrap();
                    let mut buffer = [0u8; 4096];
                    let n = stream.read(&mut buffer).unwrap();
                    let request = std::str::from_utf8(&buffer[..n]).unwrap();
                    let path = request.split_whitespace().nth(1).unwrap();
                    let parts: Vec<_> = path.split('/').collect();
                    if path.starts_with("/blocks/tip/height") {
                        let body = b"15".to_vec();
                        write!(stream, "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", body.len()).unwrap();
                        stream.write_all(&body).unwrap();
                        continue;
                    }
                    if parts[1] == "block" {
                        let body = br#"{"in_best_chain":true,"height":10,"next_best":null}"#;
                        write!(stream, "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", body.len()).unwrap();
                        stream.write_all(body).unwrap();
                        continue;
                    }
                    assert_eq!(parts[1], "tx");
                    let tx = table.lock().unwrap().get(parts[2]).cloned();
                    let body = match parts[3] {
                        "raw" => bitcoin::consensus::serialize(&tx.expect("known fee or parent")),
                        "status" if tx.is_none() || rejected.lock().unwrap().contains(parts[2]) => br#"{"confirmed":false}"#.to_vec(),
                        "status" => format!(r#"{{"confirmed":true,"block_height":10,"block_hash":"{}","block_time":1}}"#, "aa".repeat(32)).into_bytes(),
                        "outspend" => format!(r#"{{"spent":{}}}"#, rejected.lock().unwrap().contains(&format!("{}:{}", parts[2], parts[4]))).into_bytes(),
                        _ => panic!("unexpected holder resolver resource"),
                    };
                    write!(stream, "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", body.len()).unwrap();
                    stream.write_all(&body).unwrap();
                }
            });
            Self { server: CloseChain { endpoint, stop, server: Some(worker) }, transactions, unavailable }
        }
    }

    #[test]
    fn holder_child_freezes_fee_authority_and_settles_only_after_confirmation_then_csv_sweeps() {
        let mut channel = channel_on(WalletNetwork::Regtest);
        let (parent_bare, outputs, parent) = published_close(&channel);
        channel.node.remember_lightning_commitment(&request(&channel, &parent_bare, &outputs)).unwrap();
        let (fee_source, fee_tx) = fund_fee_coin(&mut channel, &parent_bare, 20_000);
        let fee_bp = Outpoint::from_str(&fee_source.to_string()).unwrap();
        let chain = HolderChain::new(&[parent.clone(), fee_tx.clone()]);
        channel.node.test_resolver_endpoint = Some(chain.server.endpoint.clone());
        assert_eq!(channel.node.lightning_holder_fee_candidate(10_000).unwrap(), (fee_source, fee_tx.output[0].clone()));
        assert!(matches!(channel.node.lightning_holder_fee_candidate(30_000), Err(RgbAdapterError::InsufficientFunds)), "larger RGB-coloured coin must not fund fees");
        chain.unavailable.lock().unwrap().insert(fee_source.to_string());
        assert!(channel.node.lightning_holder_fee_candidate(10_000).is_err(), "mempool spend is not a fee candidate");
        chain.unavailable.lock().unwrap().clear();
        chain.unavailable.lock().unwrap().insert(fee_source.txid.to_string());
        assert!(channel.node.lightning_holder_fee_candidate(10_000).is_err(), "unconfirmed fee coin rejected");
        chain.unavailable.lock().unwrap().clear();
        channel.node.settle_recorded_lightning_transaction(&parent).unwrap();
        let source = bitcoin::OutPoint { txid: parent.compute_txid(), vout: 0 };
        let (change_index, change_script) = channel.node.lightning_recovery_destination().unwrap();
        let delayed = bitcoin::TxOut { value: parent.output[0].value,
            script_pubkey: bitcoin::ScriptBuf::new_p2wsh(&bitcoin::WScriptHash::hash(b"fixture delayed CSV output")) };
        let bare = bitcoin::Transaction {
            version: bitcoin::transaction::Version::TWO, lock_time: bitcoin::absolute::LockTime::ZERO,
            input: [source, fee_source].into_iter().map(|previous_output| bitcoin::TxIn { previous_output,
                script_sig: bitcoin::ScriptBuf::new(), sequence: bitcoin::Sequence::from_height(1), witness: bitcoin::Witness::new() }).collect(),
            output: vec![delayed.clone(), bitcoin::TxOut { value: bitcoin::Amount::from_sat(19_000), script_pubkey: change_script }],
        };
        assert!(channel.node.rgb_commitment_anchor(&request(&channel, &bare, &outputs)).is_err(), "public commitment API remains one-input only");
        let before = canonical_hash(&channel);
        let mut wrong = bare.clone();
        wrong.output[0].value = bitcoin::Amount::from_sat(1);
        assert!(channel.node.prepare_lightning_holder_htlc_anchor(source, &wrong, &wrong.output[0], Some(change_index)).is_err());
        wrong = bare.clone(); wrong.input[1].previous_output = bitcoin::OutPoint::null();
        assert!(channel.node.prepare_lightning_holder_htlc_anchor(source, &wrong, &delayed, Some(change_index)).is_err());
        wrong = bare.clone(); wrong.output[1].script_pubkey = bitcoin::ScriptBuf::new();
        assert!(channel.node.prepare_lightning_holder_htlc_anchor(source, &wrong, &delayed, Some(change_index)).is_err());
        let anchor = channel.node.prepare_lightning_holder_htlc_anchor(source, &bare, &delayed, Some(change_index)).unwrap();
        assert_eq!(canonical_hash(&channel), before, "prepare never mutates inventory");
        assert!(channel.node.lightning_holder_fee_candidate(10_000).is_err(), "fee reserved across other recovery sources");
        let other_source = bitcoin::OutPoint { txid: source.txid, vout: 1 };
        let mut conflicting = bare.clone();
        conflicting.input[0].previous_output = other_source;
        conflicting.output[0].value = parent.output[1].value;
        assert!(channel.node.prepare_lightning_holder_htlc_anchor(other_source, &conflicting, &conflicting.output[0], Some(change_index)).is_err(), "another source cannot reserve the same fee coin");
        assert!(channel.node.prepared_lightning_holder_htlc(other_source).unwrap().is_none(), "known reservation conflict does not publish an unrelated source plan");
        wrong = bare.clone(); wrong.output[1].value = bitcoin::Amount::from_sat(18_000);
        assert!(channel.node.prepare_lightning_holder_htlc_anchor(source, &wrong, &delayed, Some(change_index)).is_err(), "unsigned intent already frozen");
        let mut child = bare.clone(); child.output.insert(1, bitcoin::TxOut { value: bitcoin::Amount::ZERO, script_pubkey: bitcoin::ScriptBuf::new_op_return(anchor) });
        let root = channel.node.data_dir.clone();
        let mnemonic = bip39::Mnemonic::from_entropy(&[0x7a; 16]).unwrap().to_string();
        let journal = root.join("ln-recovery-v1");
        fs::remove_file(journal.join(format!("holder-fee-{}-0.json", fee_source.txid))).unwrap();
        fs::remove_file(journal.join(format!("tx-{}.json", child.compute_txid()))).unwrap();
        let restarted = PinnedRgbAdapter::load_regtest_sdk_state_with_endpoint(&root, mnemonic.clone(), &chain.server.endpoint).unwrap();
        assert_eq!(restarted.prepared_lightning_holder_htlc(source).unwrap(), Some((child.clone(), fee_tx.output[0].clone(), Some(change_index))));
        assert!(restarted.lightning_holder_fee_candidate(10_000).is_err());
        child.input[0].witness.push([1, 2, 3]);
        restarted.sign_lightning_holder_fee_input(source, &mut child).unwrap();
        assert_eq!(child.input[0].witness.to_vec(), vec![vec![1, 2, 3]], "fee signer cannot modify HTLC witness");
        assert_eq!(child.input[1].witness.len(), 1);
        let fee_sig = bitcoin::taproot::Signature::from_slice(child.input[1].witness.iter().next().unwrap()).unwrap();
        let prevouts = [parent.output[0].clone(), fee_tx.output[0].clone()];
        let digest = bitcoin::sighash::SighashCache::new(&child).taproot_key_spend_signature_hash(1, &bitcoin::sighash::Prevouts::All(&prevouts), fee_sig.sighash_type).unwrap();
        bitcoin::secp256k1::Secp256k1::verification_only().verify_schnorr(&fee_sig.signature,
            &bitcoin::secp256k1::Message::from_digest(digest.to_byte_array()),
            &bitcoin::secp256k1::XOnlyPublicKey::from_slice(&fee_tx.output[0].script_pubkey.as_bytes()[2..]).unwrap()).unwrap();
        let key = LightningRecoveryKey::from_mnemonic(&mnemonic, WalletNetwork::Regtest).unwrap();
        let mut keyed = child.clone();
        keyed.input[1].witness.clear();
        key.sign_input(&mut keyed, &prevouts, 1, restarted.holder_fee_authority(fee_source).unwrap().1).unwrap();
        let keyed_sig = bitcoin::taproot::Signature::from_slice(keyed.input[1].witness.iter().next().unwrap()).unwrap();
        bitcoin::secp256k1::Secp256k1::verification_only().verify_schnorr(&keyed_sig.signature,
            &bitcoin::secp256k1::Message::from_digest(digest.to_byte_array()),
            &bitcoin::secp256k1::XOnlyPublicKey::from_slice(&fee_tx.output[0].script_pubkey.as_bytes()[2..]).unwrap()).unwrap();
        let stranger = bip39::Mnemonic::from_entropy(&[0x3c; 16]).unwrap().to_string();
        let stranger = LightningRecoveryKey::from_mnemonic(&stranger, WalletNetwork::Regtest).unwrap();
        let mut refused = child.clone();
        refused.input[1].witness.clear();
        assert!(stranger.sign_input(&mut refused, &prevouts, 1, restarted.holder_fee_authority(fee_source).unwrap().1).is_err(), "a key that does not own the fee coin signs nothing");
        restarted.save_lightning_holder_htlc(source, &child).unwrap();
        let mut changed = child.clone(); changed.input[0].witness.push([4]);
        assert!(restarted.save_lightning_holder_htlc(source, &changed).is_err(), "signed bytes cannot be overwritten");
        drop(restarted);
        let mut restarted = PinnedRgbAdapter::load_regtest_sdk_state_with_endpoint(&root, mnemonic, &chain.server.endpoint).unwrap();
        assert_eq!(restarted.saved_lightning_holder_htlc(source).unwrap(), Some(child.clone()));
        chain.transactions.lock().unwrap().insert(child.compute_txid().to_string(), child.clone());
        chain.unavailable.lock().unwrap().insert(child.compute_txid().to_string());
        assert!(restarted.settle_recorded_lightning_transaction(&child).is_err(), "broadcast is not settlement");
        chain.unavailable.lock().unwrap().clear();
        restarted.settle_recorded_lightning_transaction(&child).unwrap();
        restarted.settle_recorded_lightning_transaction(&child).unwrap();
        let delayed_source = bitcoin::OutPoint { txid: child.compute_txid(), vout: 0 };
        let delayed_bp = Outpoint::from_str(&delayed_source.to_string()).unwrap();
        let rgb_contract = RgbContractId::from_str(channel.contract.as_str()).unwrap();
        exact_lot(&restarted.runtime, rgb_contract, delayed_bp, SUPPLY - 1, 8).unwrap();
        assert!(restarted.runtime.wallet.utxo(delayed_bp).is_none(), "CSV-locked delayed output is NOT wallet-owned available balance");
        assert!(restarted.runtime.wallet.utxo(fee_bp).is_none(), "spent fee coin removed atomically");
        assert!(restarted.runtime.wallet.utxo(Outpoint::from_str(&format!("{}:2", child.compute_txid())).unwrap()).is_some(), "owned fee change visible");
        let (index, target) = restarted.lightning_recovery_destination().unwrap();
        let mut sweep = bitcoin::Transaction { version: bitcoin::transaction::Version::TWO, lock_time: bitcoin::absolute::LockTime::ZERO,
            input: vec![bitcoin::TxIn { previous_output: delayed_source, script_sig: bitcoin::ScriptBuf::new(), sequence: bitcoin::Sequence::from_height(144), witness: bitcoin::Witness::new() }],
            output: vec![bitcoin::TxOut { value: bitcoin::Amount::from_sat(delayed.value.to_sat() - 1_000), script_pubkey: target }] };
        let sweep_anchor = restarted.prepare_lightning_sweep_anchor(delayed_source, &sweep, index).unwrap();
        sweep.output.insert(0, bitcoin::TxOut { value: bitcoin::Amount::ZERO, script_pubkey: bitcoin::ScriptBuf::new_op_return(sweep_anchor) });
        sweep.input[0].witness.push([1]);
        restarted.save_lightning_sweep(delayed_source, &sweep).unwrap();
        chain.transactions.lock().unwrap().insert(sweep.compute_txid().to_string(), sweep.clone());
        restarted.settle_recorded_lightning_transaction(&sweep).unwrap();
        let final_seal = Outpoint::from_str(&format!("{}:1", sweep.compute_txid())).unwrap();
        exact_lot(&restarted.runtime, rgb_contract, final_seal, SUPPLY - 1, 8).unwrap();
        assert!(restarted.runtime.wallet.utxo(final_seal).is_some());
    }

    fn fund_fee_coin(channel: &mut Channel, base: &bitcoin::Transaction, sats: u64) -> (bitcoin::OutPoint, bitcoin::Transaction) {
        let (fee_index, fee_script) = channel.node.lightning_recovery_destination().unwrap();
        let mut fee_tx = base.clone();
        fee_tx.lock_time = bitcoin::absolute::LockTime::from_consensus(1);
        fee_tx.output = vec![bitcoin::TxOut { value: bitcoin::Amount::from_sat(sats), script_pubkey: fee_script }];
        let fee_source = bitcoin::OutPoint { txid: fee_tx.compute_txid(), vout: 0 };
        let fixture_generation = create_isolated_sdk_state(&channel.node.data_dir, WalletNetwork::Regtest, &OperationId::new("holder-fee-fixture".to_owned()).unwrap()).unwrap();
        let mut fixture_runtime = build_runtime_from_generation(&fixture_generation.data_dir, WalletNetwork::Regtest).unwrap();
        fixture_runtime.wallet.utxos_mut().insert(Outpoint::from_str(&fee_source.to_string()).unwrap(), BpSats::from_sats(sats),
            Terminal::new(Keychain::OUTER, bpstd::NormalIndex::try_from_child_number(fee_index).unwrap()));
        fixture_runtime.wallet.save().unwrap();
        drop(fixture_runtime);
        channel.node.promote_lightning_generation(&fixture_generation).unwrap();
        (fee_source, fee_tx)
    }

    #[test]
    fn an_anchor_child_is_signed_only_as_a_recorded_commitments_own_fee_bump() {
        let mut channel = channel_on(WalletNetwork::Regtest);
        let mut bare = commitment(&channel, 100_000, 80_000);
        bare.output.push(bitcoin::TxOut { value: bitcoin::Amount::from_sat(330),
            script_pubkey: bitcoin::ScriptBuf::new_p2wsh(&bitcoin::WScriptHash::hash(b"fixture anchor output")) });
        let outputs = vec![RgbCommitmentOutput { vout: 0, amount: SUPPLY - 1 }, RgbCommitmentOutput { vout: 1, amount: 1 }];
        let opret = channel.node.remember_lightning_commitment(&request(&channel, &bare, &outputs)).unwrap();
        let mut recorded = bare.clone();
        recorded.output.push(bitcoin::TxOut { value: bitcoin::Amount::ZERO, script_pubkey: bitcoin::ScriptBuf::new_op_return(opret) });
        let (fee_source, fee_tx) = fund_fee_coin(&mut channel, &bare, 150_000);
        let chain = HolderChain::new(&[fee_tx.clone()]);
        channel.node.test_resolver_endpoint = Some(chain.server.endpoint.clone());
        assert_eq!(channel.node.lightning_fee_coins().unwrap(), vec![(fee_source, fee_tx.output[0].clone())]);

        let anchor = bitcoin::OutPoint { txid: recorded.compute_txid(), vout: 2 };
        let change = channel.node.lightning_anchor_change_script().unwrap();
        let child = |inputs: &[bitcoin::OutPoint], output: bitcoin::TxOut| bitcoin::Psbt::from_unsigned_tx(bitcoin::Transaction {
            version: bitcoin::transaction::Version::TWO, lock_time: bitcoin::absolute::LockTime::ZERO,
            input: inputs.iter().map(|&previous_output| bitcoin::TxIn { previous_output, script_sig: bitcoin::ScriptBuf::new(),
                sequence: bitcoin::Sequence::ZERO, witness: bitcoin::Witness::new() }).collect(),
            output: vec![output],
        }).unwrap();
        let paid = |sats: u64, script_pubkey: &bitcoin::ScriptBuf| bitcoin::TxOut { value: bitcoin::Amount::from_sat(sats), script_pubkey: script_pubkey.clone() };

        let signed = channel.node.sign_lightning_anchor_child(&child(&[anchor, fee_source], paid(149_000, &change))).unwrap();
        assert!(signed.input[0].witness.is_empty(), "the anchor input is LDK's to sign");
        let signature = bitcoin::taproot::Signature::from_slice(signed.input[1].witness.iter().next().unwrap()).unwrap();
        let prevouts = [recorded.output[2].clone(), fee_tx.output[0].clone()];
        let digest = bitcoin::sighash::SighashCache::new(&signed).taproot_key_spend_signature_hash(1, &bitcoin::sighash::Prevouts::All(&prevouts), signature.sighash_type).unwrap();
        bitcoin::secp256k1::Secp256k1::verification_only().verify_schnorr(&signature.signature,
            &bitcoin::secp256k1::Message::from_digest(digest.to_byte_array()),
            &bitcoin::secp256k1::XOnlyPublicKey::from_slice(&fee_tx.output[0].script_pubkey.as_bytes()[2..]).unwrap()).unwrap();
        let exact = child(&[anchor, fee_source], paid(0, &bitcoin::ScriptBuf::new_op_return([])));
        assert!(channel.node.sign_lightning_anchor_child(&exact).is_err(), "an exact match that burns 150,000 sats is over the cap");

        let refusals = [
            (child(&[bitcoin::OutPoint { vout: 0, ..anchor }, fee_source], paid(149_000, &change)), "the commitment's other outputs are not its anchor"),
            (child(&[bitcoin::OutPoint { txid: fee_tx.compute_txid(), vout: 0 }, fee_source], paid(149_000, &change)), "a transaction nobody recorded has no anchor"),
            (child(&[anchor], paid(0, &change)), "a child with no coin of this wallet signs nothing"),
            (child(&[anchor, fee_source], paid(149_000, &bitcoin::ScriptBuf::new_p2wsh(&bitcoin::WScriptHash::hash(b"elsewhere")))), "the change stays in this wallet"),
            (child(&[anchor, fee_source], paid(40_000, &change)), "the fee is capped"),
        ];
        for (psbt, why) in refusals {
            assert!(channel.node.sign_lightning_anchor_child(&psbt).is_err(), "{why}");
        }
        chain.unavailable.lock().unwrap().insert(fee_source.to_string());
        assert!(channel.node.sign_lightning_anchor_child(&child(&[anchor, fee_source], paid(149_000, &change))).is_err(), "a coin spent in the mempool is not spent again");
        assert!(channel.node.lightning_fee_coins().unwrap().is_empty());
    }

    fn settle_fixture(
        channel: &mut Channel,
        tx: &bitcoin::Transaction,
        outputs: &[RgbCommitmentOutput],
        observed: &bitcoin::Transaction,
    ) -> Result<[u8; 32], RgbAdapterError> {
        let request = RgbCommitmentAnchorRequest {
            contract: channel.contract.clone(), precision: 8,
            funding_outpoint: &channel.funding, channel_amount: SUPPLY,
            commitment: tx, anchor_vout: tx.output.len() as u32, outputs,
        };
        channel.node.settle_lightning_close(
            &OperationId::new("confirmed-close".to_owned()).unwrap(), &request, observed,
        )
    }

    fn published_close(channel: &Channel) -> (bitcoin::Transaction, Vec<RgbCommitmentOutput>, bitcoin::Transaction) {
        let tx = commitment(channel, 100_000, 80_000);
        let outputs = vec![
            RgbCommitmentOutput { vout: 0, amount: SUPPLY - 1 },
            RgbCommitmentOutput { vout: 1, amount: 1 },
        ];
        let anchor = channel.node.rgb_commitment_anchor(&request(channel, &tx, &outputs)).unwrap();
        let mut observed = tx.clone();
        observed.output.push(bitcoin::TxOut {
            value: bitcoin::Amount::ZERO,
            script_pubkey: bitcoin::ScriptBuf::new_op_return(anchor),
        });
        observed.input[0].witness.push([1, 2, 3]);
        (tx, outputs, observed)
    }

    fn canonical_hash(channel: &Channel) -> [u8; 32] {
        let active = resolve_active_sdk_state(&channel.node.data_dir, channel.node.network, false).unwrap();
        sdk_state_commitment(&active.data_dir).unwrap()
    }

    #[test]
    fn a_close_must_spend_the_bound_funding_and_match_the_observed_transaction() {
        let channel = channel();
        let (tx, outputs, observed) = published_close(&channel);
        let mut wrong_funding = tx.clone();
        wrong_funding.input[0].previous_output.vout += 1;
        assert!(validate_commitment_shape(&request(&channel, &wrong_funding, &outputs)).is_err());
        let mut changed = observed.clone();
        changed.output[0].value = bitcoin::Amount::from_sat(99_999);
        assert!(validate_observed_close(&request(&channel, &tx, &outputs), &changed).is_err());
        changed = observed.clone();
        changed.input[0].script_sig = bitcoin::ScriptBuf::from_bytes(vec![0]);
        assert!(validate_observed_close(&request(&channel, &tx, &outputs), &changed).is_err());
        changed = observed.clone();
        changed.output.last_mut().unwrap().script_pubkey = bitcoin::ScriptBuf::from_bytes(vec![0x6a]);
        assert!(validate_observed_close(&request(&channel, &tx, &outputs), &changed).is_err());
    }

    #[test]
    fn a_confirmed_close_with_the_wrong_rgb_anchor_never_changes_canonical_state() {
        let mut channel = channel();
        let (tx, outputs, mut observed) = published_close(&channel);
        observed.output.last_mut().unwrap().script_pubkey = bitcoin::ScriptBuf::new_op_return([0x42; 32]);
        let chain = CloseChain::new(&observed, vec![true]);
        channel.node.test_resolver_endpoint = Some(chain.endpoint.clone());
        let before = canonical_hash(&channel);
        assert!(matches!(settle_fixture(&mut channel, &tx, &outputs, &observed), Err(RgbAdapterError::AmountMismatch)));
        assert_eq!(canonical_hash(&channel), before);
    }

    #[test]
    fn a_confirmed_but_shallow_transaction_does_not_promote_until_it_is_buried() {
        for (tip, buried) in [(10, false), (14, false), (15, true)] {
            let mut channel = channel();
            let (tx, outputs, observed) = published_close(&channel);
            let chain =
                CloseChain::with_blocks_at_tip(&observed, vec![Some(0xaa); 12], tip);
            channel.node.test_resolver_endpoint = Some(chain.endpoint.clone());
            let before = canonical_hash(&channel);
            let settled = settle_fixture(&mut channel, &tx, &outputs, &observed);
            if buried {
                settled.expect("a buried transaction promotes");
                assert_ne!(canonical_hash(&channel), before);
            } else {
                assert!(
                    matches!(settled, Err(RgbAdapterError::ConfirmationMismatch)),
                    "tip {tip} promoted at depth {}",
                    tip - 10 + 1
                );
                assert_eq!(canonical_hash(&channel), before);
            }
        }
    }

    #[test]
    fn an_unconfirmed_close_never_changes_canonical_state() {
        let mut channel = channel();
        let (tx, outputs, observed) = published_close(&channel);
        let chain = CloseChain::new(&observed, vec![false]);
        channel.node.test_resolver_endpoint = Some(chain.endpoint.clone());
        let before = canonical_hash(&channel);
        assert!(settle_fixture(&mut channel, &tx, &outputs, &observed).is_err());
        assert_eq!(canonical_hash(&channel), before);
    }

    #[test]
    fn a_close_that_loses_confirmation_before_promotion_is_discarded() {
        let mut channel = channel();
        let (tx, outputs, observed) = published_close(&channel);
        let chain = CloseChain::new(&observed, vec![true, false]);
        channel.node.test_resolver_endpoint = Some(chain.endpoint.clone());
        let before = canonical_hash(&channel);
        assert!(settle_fixture(&mut channel, &tx, &outputs, &observed).is_err());
        assert_eq!(canonical_hash(&channel), before);
    }

    #[test]
    fn a_same_height_reorg_during_close_settlement_does_not_promote() {
        let mut channel = channel();
        let (tx, outputs, observed) = published_close(&channel);
        let chain = CloseChain::with_blocks(&observed, vec![Some(0xaa), Some(0xbb)]);
        channel.node.test_resolver_endpoint = Some(chain.endpoint.clone());
        let before = canonical_hash(&channel);
        assert!(settle_fixture(&mut channel, &tx, &outputs, &observed).is_err());
        assert_eq!(canonical_hash(&channel), before);
    }

    #[test]
    fn a_confirmed_matching_close_moves_the_exact_allocation_and_replay_does_not_mint() {
        let mut channel = channel();
        let (tx, outputs, observed) = published_close(&channel);
        let chain = CloseChain::new(&observed, vec![true, true, true, true]);
        channel.node.test_resolver_endpoint = Some(chain.endpoint.clone());
        settle_fixture(&mut channel, &tx, &outputs, &observed).unwrap();
        let contract = RgbContractId::from_str(channel.contract.as_str()).unwrap();
        assert!(exact_lot(&channel.node.runtime, contract, Outpoint::from_str(&channel.funding).unwrap(), SUPPLY, 8).is_err());
        let first = Outpoint::from_str(&format!("{}:0", observed.compute_txid())).unwrap();
        exact_lot(&channel.node.runtime, contract, first, SUPPLY - 1, 8).unwrap();
        let before = canonical_hash(&channel);
        assert!(settle_fixture(&mut channel, &tx, &outputs, &observed).is_err());
        assert_eq!(canonical_hash(&channel), before);

        let Channel { _temp, node, contract, funding } = channel;
        let root = node.data_dir.clone();
        drop(node);
        let mnemonic = bip39::Mnemonic::from_entropy(&[0x7a; 16]).unwrap().to_string();
        let mut node = PinnedRgbAdapter::load_public_sdk_state(&root, WalletNetwork::Testnet4, mnemonic).unwrap();
        node.test_resolver_endpoint = Some(chain.endpoint.clone());
        let mut reopened = Channel { _temp, node, contract, funding };
        assert_eq!(canonical_hash(&reopened), before);
        let contract = RgbContractId::from_str(reopened.contract.as_str()).unwrap();
        exact_lot(&reopened.node.runtime, contract, first, SUPPLY - 1, 8).unwrap();
        assert!(settle_fixture(&mut reopened, &tx, &outputs, &observed).is_err());
        assert_eq!(canonical_hash(&reopened), before);
    }

    #[test]
    fn recorded_balance_recovers_to_wallet_and_resumes_exact_bytes_after_restart() {
        recorded_single_input_recovers_to_wallet(false);
    }

    #[test]
    fn recorded_justice_recovers_exact_allocation_and_cannot_target_a_recovered_payout() {
        recorded_single_input_recovers_to_wallet(true);
    }

    fn recorded_single_input_recovers_to_wallet(justice: bool) {
        let mut channel = channel_on(WalletNetwork::Regtest);
        let (tx, outputs, observed) = published_close(&channel);
        let before = canonical_hash(&channel);
        assert!(channel.node.recorded_lightning_transaction_matches(&observed, &channel.contract, 8, SUPPLY).is_err());
        let anchor = channel.node.remember_lightning_commitment(&request(&channel, &tx, &outputs)).unwrap();
        channel.node.recorded_lightning_transaction_matches(&observed, &channel.contract, 8, SUPPLY).unwrap();
        assert!(channel.node.recorded_lightning_transaction_matches(&tx, &channel.contract, 8, SUPPLY).is_err());
        assert!(channel.node.recorded_lightning_transaction_matches(&observed, &channel.contract, 8, SUPPLY - 1).is_err());
        assert_eq!(channel.node.remember_lightning_commitment(&request(&channel, &tx, &outputs)).unwrap(), anchor);
        assert_eq!(canonical_hash(&channel), before, "recording is not settlement");
        let chain = CloseChain::new(&observed, vec![true; 12]);
        channel.node.test_resolver_endpoint = Some(chain.endpoint.clone());
        let interrupted = create_isolated_sdk_state(&channel.node.data_dir, WalletNetwork::Regtest, &OperationId::new(format!("ln-recovery-parent-{}", observed.compute_txid())).unwrap()).unwrap();
        let interrupted_hash = sdk_state_commitment(&interrupted.data_dir).unwrap();
        channel.node.settle_recorded_lightning_transaction(&observed).unwrap();
        assert_eq!(sdk_state_commitment(&interrupted.data_dir).unwrap(), interrupted_hash);
        let after_parent = canonical_hash(&channel);
        channel.node.settle_recorded_lightning_transaction(&observed).unwrap();
        assert_eq!(canonical_hash(&channel), after_parent);

        let source = bitcoin::OutPoint { txid: observed.compute_txid(), vout: 0 };
        let (index, destination) = channel.node.lightning_recovery_destination().unwrap();
        let mut sweep = bitcoin::Transaction {
            version: bitcoin::transaction::Version::TWO,
            lock_time: bitcoin::absolute::LockTime::ZERO,
            input: vec![bitcoin::TxIn { previous_output: source, script_sig: bitcoin::ScriptBuf::new(), sequence: bitcoin::Sequence::from_height(6), witness: bitcoin::Witness::new() }],
            output: vec![bitcoin::TxOut { value: bitcoin::Amount::from_sat(99_000), script_pubkey: destination }],
        };
        let mut wrong_target = sweep.clone();
        wrong_target.output[0].script_pubkey = tx.output[1].script_pubkey.clone();
        let prepare = if justice {
            PinnedRgbAdapter::prepare_lightning_justice_anchor
        } else {
            PinnedRgbAdapter::prepare_lightning_sweep_anchor
        };
        assert!(prepare(&channel.node, source, &wrong_target, index).is_err());
        let anchor = prepare(&channel.node, source, &sweep, index).unwrap();
        sweep.output.insert(0, bitcoin::TxOut { value: bitcoin::Amount::ZERO, script_pubkey: bitcoin::ScriptBuf::new_op_return(anchor) });
        sweep.input[0].witness.push([1, 2, 3]);
        channel.node.save_lightning_sweep(source, &sweep).unwrap();
        channel.node.save_lightning_sweep(source, &sweep).unwrap();
        let mut alternate = sweep.clone();
        alternate.output.remove(0);
        alternate.input[0].witness.clear();
        assert!(prepare(&channel.node, source, &alternate, index).is_err(), "a saved intent must be resumed, not recoloured");
        let mut changed = sweep.clone();
        changed.input[0].witness.push([4]);
        assert!(channel.node.save_lightning_sweep(source, &changed).is_err(), "cannot replace a signed intent even at the same txid");
        let checkpoint = canonical_hash(&channel);
        let Channel { _temp, node, contract, funding } = channel;
        let root = node.data_dir.clone();
        drop(node);
        let mnemonic = bip39::Mnemonic::from_entropy(&[0x7a; 16]).unwrap().to_string();
        let node = PinnedRgbAdapter::load_regtest_sdk_state_with_endpoint(&root, mnemonic, &chain.endpoint).unwrap();
        let mut reopened = Channel { _temp, node, contract, funding };
        assert_eq!(canonical_hash(&reopened), checkpoint);
        assert_eq!(reopened.node.saved_lightning_sweep(source).unwrap(), Some(sweep.clone()));
        let child_chain = CloseChain::new(&sweep, vec![true; 4]);
        reopened.node.test_resolver_endpoint = Some(child_chain.endpoint.clone());
        reopened.node.settle_recorded_lightning_transaction(&sweep).unwrap();
        let after = canonical_hash(&reopened);
        reopened.node.settle_recorded_lightning_transaction(&sweep).unwrap();
        assert_eq!(canonical_hash(&reopened), after);
        let rgb_contract = RgbContractId::from_str(reopened.contract.as_str()).unwrap();
        let source = Outpoint::from_str(&source.to_string()).unwrap();
        assert!(exact_lot(&reopened.node.runtime, rgb_contract, source, SUPPLY - 1, 8).is_err());
        let destination = Outpoint::from_str(&format!("{}:1", sweep.compute_txid())).unwrap();
        exact_lot(&reopened.node.runtime, rgb_contract, destination, SUPPLY - 1, 8).unwrap();
        assert!(reopened.node.runtime.wallet.utxo(destination).is_some(), "RGB state and wallet ownership promoted together");
        let peer = Outpoint::from_str(&format!("{}:1", observed.compute_txid())).unwrap();
        exact_lot(&reopened.node.runtime, rgb_contract, peer, 1, 8).unwrap();
        let root = reopened.node.data_dir.clone();
        drop(reopened.node);
        let mnemonic = bip39::Mnemonic::from_entropy(&[0x7a; 16]).unwrap().to_string();
        let mut after_restart = PinnedRgbAdapter::load_regtest_sdk_state_with_endpoint(&root, mnemonic, &child_chain.endpoint).unwrap();
        assert!(after_restart.runtime.wallet.utxo(destination).is_some());
        exact_lot(&after_restart.runtime, rgb_contract, destination, SUPPLY - 1, 8).unwrap();
        after_restart.settle_recorded_lightning_transaction(&sweep).unwrap();
        let recovered_source = bitcoin::OutPoint { txid: sweep.compute_txid(), vout: 1 };
        assert!(after_restart.prepare_lightning_justice_anchor(recovered_source, &alternate, index).is_err(),
            "a wallet payout is not a direct revoked commitment");
    }

    #[test]
    fn missing_wrong_network_or_unconfirmed_recovery_evidence_cannot_promote() {
        let mut channel = channel_on(WalletNetwork::Regtest);
        let (tx, outputs, observed) = published_close(&channel);
        let before = canonical_hash(&channel);
        assert!(channel.node.settle_recorded_lightning_transaction(&observed).is_err());
        channel.node.remember_lightning_commitment(&request(&channel, &tx, &outputs)).unwrap();
        let chain = CloseChain::new(&observed, vec![false]);
        channel.node.test_resolver_endpoint = Some(chain.endpoint.clone());
        assert!(channel.node.settle_recorded_lightning_transaction(&observed).is_err());
        assert_eq!(canonical_hash(&channel), before);
        let path = channel.node.data_dir.join("ln-recovery-v1").join(format!("tx-{}.json", observed.compute_txid()));
        let bytes = fs::read(&path).unwrap();
        let mut corrupted: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        corrupted["network"] = serde_json::json!("mainnet");
        fs::write(&path, serde_json::to_vec(&corrupted).unwrap()).unwrap();
        assert!(channel.node.settle_recorded_lightning_transaction(&observed).is_err());
        assert!(channel.node.remember_lightning_commitment(&request(&channel, &tx, &outputs)).is_err(), "corrupt record must not be overwritten");
        assert_eq!(canonical_hash(&channel), before);
        let public = channel_on(WalletNetwork::Testnet4);
        assert!(public.node.saved_lightning_sweep(bitcoin::OutPoint { txid: observed.compute_txid(), vout: 0 }).unwrap().is_none());
    }

    const CLOSE_CONSIGNMENT: &[u8] =
        include_bytes!(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/ln-close-consignment.rgb"));

    #[test]
    fn an_admitted_contract_with_nothing_for_this_channel_is_refused_rather_than_fatal() {
        let channel = channel_on(WalletNetwork::Regtest);
        let mut node = channel.node;

        let operation = OperationId::new("ln-accept-unverifiable".to_owned()).unwrap();
        let accepted = node.accept_lightning_funding(
            &operation,
            CLOSE_CONSIGNMENT,
            "9bd58e92ef0fa41f743f2fb07a72f523a554d819aa013270ee85e6a18d77c34a:1",
            true,
        );
        assert!(accepted.is_err(), "an unverifiable consignment must not be admitted");

        assert!(!node.data_dir.join("ln-accept-unverifiable").exists());
        let second = node.accept_lightning_funding(
            &OperationId::new("ln-accept-unverifiable-again".to_owned()).unwrap(),
            CLOSE_CONSIGNMENT,
            "9bd58e92ef0fa41f743f2fb07a72f523a554d819aa013270ee85e6a18d77c34a:1",
            true,
        );
        assert!(second.is_err(), "the refusal must be repeatable, not a one-shot poisoning");
    }

    const OTHER_CONSIGNMENT: &[u8] = include_bytes!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/ln-close-consignment-other-contract.rgb"
    ));

    #[test]
    fn operations_that_do_not_evaluate_return_an_error_rather_than_abort() {
        use rgb::Stockpile as _;
        use rgb_persist_fs::StockpileDir;
        use strict_encoding::StrictDecode as _;

        fn decode(bytes: &[u8]) -> rgb::Consignment<bpstd::seals::TxoSeal> {
            let mut reader =
                StrictReader::in_memory::<RGB_RECIPIENT_CONSIGNMENT_MAX_BYTES>(bytes);
            rgb::parse_consignment(&mut reader).unwrap();
            rgb::Consignment::strict_decode(&mut reader).unwrap()
        }

        let channel = channel_on(WalletNetwork::Regtest);
        let staging = create_isolated_sdk_state(
            &channel.node.data_dir,
            WalletNetwork::Regtest,
            &OperationId::new("rgb-std-abort-probe".to_owned()).unwrap(),
        )
        .unwrap();
        let mut stockpile = StockpileDir::<bpstd::seals::TxoSeal>::load(
            staging.data_dir.join("contracts"),
            rgb::Consensus::Bitcoin,
            true,
        )
        .unwrap();

        let theirs = decode(OTHER_CONSIGNMENT);
        let articles = theirs
            .articles(|_, _, _| Ok::<(), std::convert::Infallible>(()))
            .unwrap();
        let contract_id = articles.contract_id();
        let ours = decode(CLOSE_CONSIGNMENT);
        assert!(
            stockpile.import_contract(articles, ours).is_err(),
            "mismatched operations must be refused"
        );

        assert!(!stockpile.has_contract(contract_id));
    }

    #[test]
    fn an_unknown_contract_is_refused_before_any_transaction_begins() {
        let channel = channel_on(WalletNetwork::Regtest);
        let mut node = channel.node;
        let refused = node.accept_lightning_funding(
            &OperationId::new("ln-accept-unknown-contract".to_owned()).unwrap(),
            CLOSE_CONSIGNMENT,
            "9bd58e92ef0fa41f743f2fb07a72f523a554d819aa013270ee85e6a18d77c34a:1",
            false,
        );
        assert!(matches!(refused, Err(RgbAdapterError::UnknownContract)));
    }
}
