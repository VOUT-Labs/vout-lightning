
use super::{
    RecoveryError, RecoveryWallet, RgbChannelAdmission, RgbChannelBinding, RgbCommitmentSource,
};
use lightning::ln::rgb::{RgbChannelOpening, RgbClosingRequest, RgbCommitmentRequest, RgbHtlcRequest};
use vout_domain::OperationId;
use bitcoin::{OutPoint, Transaction};
use lightning::events::bump_transaction::BumpTransactionEvent;
use lightning::events::bump_transaction::Utxo;
use lightning::events::bump_transaction::sync::{
    BumpTransactionEventHandlerSync, WalletSourceSync, WalletSync,
};
use lightning::sign::KeysManager;
use vout_rgb::RgbAdapterError;
use vout_rgb::{
    AcceptedLightningFunding, PinnedRgbAdapter, RgbCommitmentAnchorRequest, RgbCommitmentOutput,
};

use std::path::PathBuf;
use std::sync::Arc;
use std::sync::Mutex;
use std::sync::mpsc::{Receiver, Sender, SyncSender, channel, sync_channel};
use std::thread;
use std::time::Duration;

type Work = Box<dyn FnOnce(&mut PinnedRgbAdapter) + Send>;

pub type ReopenWallet = Box<dyn Fn() -> Result<PinnedRgbAdapter, RgbAdapterError> + Send>;

enum Job {
    Run(Work),
    Release {
        released: SyncSender<()>,
        done: Receiver<()>,
        reopened: SyncSender<Result<(), RgbAdapterError>>,
    },
}

pub struct RgbRuntimeSource {
    work: Option<Sender<Job>>,
    thread: Option<thread::JoinHandle<()>>,
    accepted: Mutex<Option<AdmittedChannel>>,
    admit_unknown_contracts: bool,
}

struct AdmittedChannel {
    funding: String,
    admission: RgbChannelAdmission,
    accepted: AcceptedLightningFunding,
}

impl RgbRuntimeSource {
    pub fn new(adapter: PinnedRgbAdapter) -> Self {
        Self::spawn(adapter, None)
    }

    pub fn reopenable(adapter: PinnedRgbAdapter, reopen: ReopenWallet) -> Self {
        Self::spawn(adapter, Some(reopen))
    }

    fn spawn(adapter: PinnedRgbAdapter, reopen: Option<ReopenWallet>) -> Self {
        let (work, jobs) = channel::<Job>();
        let thread = thread::Builder::new()
            .name("vout-rgb".to_owned())
            .spawn(move || {
                let mut adapter = Some(adapter);
                while let Ok(job) = jobs.recv() {
                    match job {
                        Job::Run(work) => {
                            if let Some(adapter) = adapter.as_mut() {
                                work(adapter);
                            }
                        }
                        Job::Release { released, done, reopened } => {
                            let Some(reopen) = reopen.as_ref() else {
                                let _ = reopened.send(Err(RgbAdapterError::StateFailure));
                                continue;
                            };
                            drop(adapter.take());
                            let _ = released.send(());
                            let _ = done.recv();
                            let outcome = reopen().map(|reloaded| adapter = Some(reloaded));
                            let _ = reopened.send(outcome);
                        }
                    }
                }
            })
            .expect("a thread for the RGB runtime");
        Self {
            work: Some(work),
            thread: Some(thread),
            accepted: Mutex::new(None),
            admit_unknown_contracts: false,
        }
    }

    pub fn release_wallet(&self) -> Option<ReleasedWallet<'_>> {
        let (released, was_released) = sync_channel(1);
        let (done, finished) = sync_channel(1);
        let (reopened, was_reopened) = sync_channel(1);
        self.work.as_ref()?.send(Job::Release { released, done: finished, reopened }).ok()?;
        was_released.recv().ok()?;
        Some(ReleasedWallet { done: Some(done), reopened: was_reopened, _source: self })
    }

    #[must_use]
    pub fn admitting_unknown_contracts(mut self, admit: bool) -> Self {
        self.admit_unknown_contracts = admit;
        self
    }

    pub fn commit_accepted(
        &self,
    ) -> Result<Option<RgbChannelAdmission>, vout_rgb::RgbAdapterError> {
        let Some(admitted) = self.accepted.lock().ok().and_then(|mut held| held.take()) else {
            return Ok(None);
        };
        let AdmittedChannel { admission, accepted, .. } = admitted;
        match self.with_adapter(move |adapter| adapter.activate_accepted_funding(&accepted)) {
            Some(result) => result.map(|()| Some(admission)),
            None => Err(vout_rgb::RgbAdapterError::StateFailure),
        }
    }

    pub fn discard_accepted(&self) -> Result<bool, vout_rgb::RgbAdapterError> {
        let Some(admitted) = self.accepted.lock().ok().and_then(|mut held| held.take()) else {
            return Ok(false);
        };
        let accepted = admitted.accepted;
        match self.with_adapter(move |adapter| adapter.abandon_accepted_funding(&accepted)) {
            Some(result) => result.map(|()| true),
            None => Err(vout_rgb::RgbAdapterError::StateFailure),
        }
    }

    pub fn with_adapter<T: Send + 'static>(
        &self,
        work: impl FnOnce(&mut PinnedRgbAdapter) -> T + Send + 'static,
    ) -> Option<T> {
        let (answer, answered) = sync_channel(1);
        self.work
            .as_ref()?
            .send(Job::Run(Box::new(move |adapter| {
                let _ = answer.send(work(adapter));
            })))
            .ok()?;
        answered.recv().ok()
    }
}

pub struct ReleasedWallet<'a> {
    done: Option<SyncSender<()>>,
    reopened: Receiver<Result<(), RgbAdapterError>>,
    _source: &'a RgbRuntimeSource,
}

impl ReleasedWallet<'_> {
    pub fn finish(mut self) -> Result<(), RgbAdapterError> {
        self.reopen()
    }

    fn reopen(&mut self) -> Result<(), RgbAdapterError> {
        let Some(done) = self.done.take() else {
            return Ok(());
        };
        let _ = done.send(());
        self.reopened.recv().unwrap_or(Err(RgbAdapterError::StateFailure))
    }
}

impl Drop for ReleasedWallet<'_> {
    fn drop(&mut self) {
        let _ = self.reopen();
    }
}

impl Drop for RgbRuntimeSource {
    fn drop(&mut self) {
        self.work.take();
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

pub fn funding_outpoint(request: &RgbCommitmentRequest<'_>) -> Option<String> {
    Some(
        request
            .commitment
            .input
            .first()?
            .previous_output
            .to_string(),
    )
}

pub fn anchor_request<'a>(
    binding: &'a RgbChannelBinding,
    funding: &'a str,
    outputs: &'a [RgbCommitmentOutput],
    commitment: &'a bitcoin::Transaction,
    anchor_vout: u32,
) -> Option<RgbCommitmentAnchorRequest<'a>> {
    Some(RgbCommitmentAnchorRequest {
        contract: vout_domain::ContractId::new(&binding.contract).ok()?,
        precision: binding.precision,
        funding_outpoint: funding,
        channel_amount: binding.channel_amount,
        commitment,
        anchor_vout,
        outputs,
    })
}

pub fn htlc_anchor_request<'a>(
    binding: &'a RgbChannelBinding,
    htlc_outpoint: &'a str,
    outputs: &'a [RgbCommitmentOutput],
    htlc_transaction: &'a bitcoin::Transaction,
    amount: u64,
) -> Option<RgbCommitmentAnchorRequest<'a>> {
    Some(RgbCommitmentAnchorRequest {
        contract: vout_domain::ContractId::new(&binding.contract).ok()?,
        precision: binding.precision,
        funding_outpoint: htlc_outpoint,
        channel_amount: amount,
        commitment: htlc_transaction,
        anchor_vout: 1,
        outputs,
    })
}

pub fn anchor_outputs(request: &RgbCommitmentRequest<'_>) -> Vec<RgbCommitmentOutput> {
    request
        .outputs
        .iter()
        .map(|output| RgbCommitmentOutput {
            vout: output.vout,
            amount: output.amount,
        })
        .collect()
}

impl RgbCommitmentSource for RgbRuntimeSource {
    fn recorded_htlc_transaction_matches(
        &self,
        binding: &RgbChannelBinding,
        transaction: &bitcoin::Transaction,
        amount: u64,
    ) -> bool {
        let Ok(contract) = vout_domain::ContractId::new(&binding.contract) else {
            return false;
        };
        let precision = binding.precision;
        let transaction = transaction.clone();
        self.with_adapter(move |adapter| {
            adapter
                .recorded_lightning_transaction_matches(&transaction, &contract, precision, amount)
                .is_ok()
        })
        .unwrap_or(false)
    }

    fn recorded_transaction_matches(
        &self,
        binding: &RgbChannelBinding,
        transaction: &bitcoin::Transaction,
    ) -> bool {
        let Ok(contract) = vout_domain::ContractId::new(&binding.contract) else {
            return false;
        };
        let precision = binding.precision;
        let amount = binding.channel_amount;
        let transaction = transaction.clone();
        self.with_adapter(move |adapter| {
            adapter
                .recorded_lightning_transaction_matches(&transaction, &contract, precision, amount)
                .is_ok()
        })
        .unwrap_or(false)
    }

    fn commitment_anchor(
        &self,
        binding: &RgbChannelBinding,
        request: &RgbCommitmentRequest<'_>,
    ) -> Option<[u8; 32]> {
        let funding = funding_outpoint(request)?;
        let outputs = anchor_outputs(request);
        let binding = binding.clone();
        let commitment = request.commitment.clone();
        let commitment_number = request.commitment_number;
        let for_counterparty = request.for_counterparty;
        self.with_adapter(move |adapter| {
            let anchor_vout = commitment.output.len() as u32;
            let anchor_request =
                anchor_request(&binding, &funding, &outputs, &commitment, anchor_vout)?;
            match adapter.remember_lightning_commitment(&anchor_request) {
                Ok(anchor) => {
                    eprintln!(
                        "VOUT_RGB_LN stage=anchor commitment={commitment_number} \
                         for_counterparty={for_counterparty} anchor={} outputs={:?} tx={}",
                        anchor.iter().map(|byte| format!("{byte:02x}")).collect::<String>(),
                        outputs,
                        bitcoin::consensus::encode::serialize_hex(&commitment),
                    );
                    Some(anchor)
                }
                Err(error) => {
                    eprintln!(
                        "VOUT_RGB_LN stage=anchor_refused commitment={commitment_number} \
                         for_counterparty={for_counterparty} error={error:?}"
                    );
                    None
                }
            }
        })
        .flatten()
    }

    fn closing_anchor(
        &self,
        binding: &RgbChannelBinding,
        request: &RgbClosingRequest<'_>,
    ) -> Option<[u8; 32]> {
        let funding = request.closing.input.first()?.previous_output.to_string();
        let outputs: Vec<RgbCommitmentOutput> = request
            .outputs
            .iter()
            .map(|output| RgbCommitmentOutput { vout: output.vout, amount: output.amount })
            .collect();
        let binding = binding.clone();
        let closing = request.closing.clone();
        let anchor_vout = request.anchor_vout;
        self.with_adapter(move |adapter| {
            let anchor_request =
                anchor_request(&binding, &funding, &outputs, &closing, anchor_vout)?;
            match adapter.remember_lightning_commitment(&anchor_request) {
                Ok(anchor) => {
                    eprintln!(
                        "VOUT_RGB_LN stage=closing_anchor anchor={} outputs={:?} tx={}",
                        anchor.iter().map(|byte| format!("{byte:02x}")).collect::<String>(),
                        outputs,
                        bitcoin::consensus::encode::serialize_hex(&closing),
                    );
                    Some(anchor)
                }
                Err(error) => {
                    eprintln!("VOUT_RGB_LN stage=closing_anchor_refused error={error:?}");
                    None
                }
            }
        })
        .flatten()
    }

    fn htlc_anchor(
        &self,
        binding: &RgbChannelBinding,
        request: &RgbHtlcRequest<'_>,
    ) -> Option<[u8; 32]> {
        let amount = request.amount?;
        if amount == 0 || request.anchor_vout != 1 {
            return None;
        }
        let htlc_outpoint = request.htlc_transaction.input.first()?.previous_output.to_string();
        let binding = binding.clone();
        let htlc_transaction = request.htlc_transaction.clone();
        let commitment_number = request.commitment_number;
        let for_counterparty = request.for_counterparty;
        self.with_adapter(move |adapter| {
            let started = std::time::Instant::now();
            let outputs = [RgbCommitmentOutput { vout: 0, amount }];
            let anchor_request =
                htlc_anchor_request(&binding, &htlc_outpoint, &outputs, &htlc_transaction, amount)?;
            match adapter.remember_lightning_htlc(&anchor_request) {
                Ok(anchor) => {
                    eprintln!(
                        "VOUT_RGB_LN stage=htlc_anchor commitment={commitment_number} \
                         for_counterparty={for_counterparty} elapsed_ms={} anchor={} amount={amount} tx={}",
                        started.elapsed().as_millis(),
                        anchor.iter().map(|byte| format!("{byte:02x}")).collect::<String>(),
                        bitcoin::consensus::encode::serialize_hex(&htlc_transaction),
                    );
                    Some(anchor)
                }
                Err(error) => {
                    eprintln!(
                        "VOUT_RGB_LN stage=htlc_anchor_refused commitment={commitment_number} \
                         for_counterparty={for_counterparty} error={error:?} amount={amount} \
                         spends={htlc_outpoint}"
                    );
                    None
                }
            }
        })
        .flatten()
    }

    fn admit_channel(&self, opening: &RgbChannelOpening<'_>) -> Option<RgbChannelAdmission> {
        if opening.is_outbound {
            return None;
        }
        let url = core::str::from_utf8(opening.rgb_context_data).ok()?.to_owned();
        let funding = opening.funding_outpoint.to_string();
        if let Some(admitted) = self.accepted.lock().ok().and_then(|held| {
            held.as_ref()
                .filter(|admitted| admitted.funding == funding)
                .map(|admitted| admitted.admission.clone())
        }) {
            return Some(admitted);
        }
        let operation = OperationId::new(format!("ln-accept-{funding}")).ok()?;

        let admitting = funding.clone();
        let admit_unknown = self.admit_unknown_contracts;
        let admitted = self.with_adapter(move |adapter| {
            let funding = admitting;
            let consignment = fetch(&url)?;
            let accepted = adapter
                .accept_lightning_funding(&operation, &consignment, &funding, admit_unknown)
                .map_err(|error| format!("{error:?}"))?;
            Ok::<_, String>(accepted)
        })?;
        let accepted = match admitted {
            Ok(accepted) => accepted,
            Err(error) => {
                eprintln!("VOUT_RGB_LN stage=admission_refused funding={} error={error}", opening.funding_outpoint);
                return None;
            },
        };

        let admission = RgbChannelAdmission {
            binding: RgbChannelBinding {
                contract: accepted.contract_id.as_str().to_owned(),
                precision: accepted.precision,
                channel_amount: accepted.amount.base_units(),
            },
            local_amount: 0,
            remote_amount: accepted.amount.base_units(),
        };
        eprintln!(
            "VOUT_RGB_LN stage=admitted funding={} contract={} amount={}",
            opening.funding_outpoint,
            admission.binding.contract,
            admission.binding.channel_amount
        );
        *self.accepted.lock().ok()? = Some(AdmittedChannel {
            funding,
            admission: admission.clone(),
            accepted,
        });
        Some(admission)
    }
}

fn fetch(url: &str) -> Result<Vec<u8>, String> {
    let response = crate::http::blocking_client()?
        .get(url)
        .timeout(FETCH_TIMEOUT)
        .send()
        .map_err(|error| error.to_string())?;
    if !response.status().is_success() {
        return Err(format!("{} answered {}", url, response.status().as_u16()));
    }
    let mut bytes = Vec::new();
    std::io::Read::read_to_end(&mut std::io::Read::take(response, (MAX_CONSIGNMENT + 1) as u64), &mut bytes)
        .map_err(|error| error.to_string())?;
    if bytes.len() > MAX_CONSIGNMENT {
        return Err(format!("{} served {} bytes", url, bytes.len()));
    }
    Ok(bytes.to_vec())
}

const FETCH_TIMEOUT: Duration = Duration::from_secs(30);

const MAX_CONSIGNMENT: usize = 32 * 1024 * 1024;

#[cfg(test)]
mod tests {
    use super::*;
    use lightning::ln::rgb::RgbOutputAmount;

    fn binding() -> RgbChannelBinding {
        RgbChannelBinding {
            contract: "rgb:test-contract".into(),
            precision: 8,
            channel_amount: 1_000,
        }
    }

    fn commitment(funding: &str) -> bitcoin::Transaction {
        bitcoin::Transaction {
            version: bitcoin::transaction::Version::TWO,
            lock_time: bitcoin::absolute::LockTime::ZERO,
            input: vec![bitcoin::TxIn {
                previous_output: funding.parse().unwrap(),
                script_sig: bitcoin::ScriptBuf::new(),
                sequence: bitcoin::Sequence::MAX,
                witness: bitcoin::Witness::new(),
            }],
            output: Vec::new(),
        }
    }

    #[test]
    fn the_request_is_translated_whole() {
        const FUNDING: &str = "6d1f9b4e0a2c8f37d5b16e04a9c72f8b3e5d0a7c4f19b28e6a3d5c7f0b214e89:3";
        let tx = commitment(FUNDING);
        let outputs = [
            RgbOutputAmount {
                vout: 2,
                amount: 600,
            },
            RgbOutputAmount {
                vout: 0,
                amount: 400,
            },
        ];
        let request = RgbCommitmentRequest {
            commitment_number: 7,
            for_counterparty: true,
            commitment: &tx,
            outputs: &outputs,
        };

        let funding = funding_outpoint(&request).expect("the commitment spends the funding output");
        assert_eq!(funding, FUNDING);

        let translated = anchor_outputs(&request);
        assert_eq!(
            translated,
            vec![
                RgbCommitmentOutput {
                    vout: 2,
                    amount: 600
                },
                RgbCommitmentOutput {
                    vout: 0,
                    amount: 400
                },
            ]
        );

        let binding = binding();
        let anchor = anchor_request(
            &binding,
            &funding,
            &translated,
            request.commitment,
            request.commitment.output.len() as u32,
        )
        .expect("the contract id parses");
        assert_eq!(anchor.contract.as_str(), binding.contract);
        assert_eq!(anchor.precision, binding.precision);
        assert_eq!(anchor.funding_outpoint, FUNDING);
        assert_eq!(anchor.channel_amount, binding.channel_amount);
        assert_eq!(anchor.commitment, &tx);
    }

    const MNEMONIC: &str =
        "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";

    mod test_endpoints {
        include!("../../vout-rgb/src/test_endpoints.rs");
    }

    fn wallet(dir: &std::path::Path) -> PinnedRgbAdapter {
        static INIT: std::sync::Once = std::sync::Once::new();
        INIT.call_once(|| {
            if vout_rgb::rgb_endpoints().is_none() {
                vout_rgb::configure_rgb_endpoints(test_endpoints::FIXTURE).unwrap();
            }
        });
        let network = vout_domain::WalletNetwork::Testnet4;
        if !dir.join("wallet").exists() {
            PinnedRgbAdapter::create_public_sdk_wallet(dir, MNEMONIC, network).unwrap();
        }
        PinnedRgbAdapter::load_public_sdk_state(dir, network, MNEMONIC.into()).unwrap()
    }

    #[test]
    fn jobs_wait_while_the_wallet_is_put_down_and_run_after_it_is_reopened() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().to_owned();
        let reopened = Arc::new(Mutex::new(0));
        let counter = reopened.clone();
        let source = Arc::new(RgbRuntimeSource::reopenable(
            wallet(&path),
            Box::new(move || {
                *counter.lock().unwrap() += 1;
                Ok(wallet(&path))
            }),
        ));
        let released = source.release_wallet().unwrap();
        let waiting = {
            let source = source.clone();
            thread::spawn(move || source.with_adapter(|_| ()))
        };
        thread::sleep(Duration::from_millis(100));
        assert!(!waiting.is_finished());
        assert_eq!(*reopened.lock().unwrap(), 0);
        released.finish().unwrap();
        assert_eq!(waiting.join().unwrap(), Some(()));
        assert_eq!(*reopened.lock().unwrap(), 1);
    }

    #[test]
    fn a_dropped_release_reopens_the_wallet_too() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().to_owned();
        let source = RgbRuntimeSource::reopenable(wallet(&path), Box::new(move || Ok(wallet(&path))));
        drop(source.release_wallet().unwrap());
        assert_eq!(source.with_adapter(|_| 7), Some(7));
    }

    #[test]
    fn a_wallet_that_cannot_reopen_stops_answering() {
        let dir = tempfile::tempdir().unwrap();
        let source = RgbRuntimeSource::reopenable(
            wallet(dir.path()),
            Box::new(|| Err(RgbAdapterError::StateFailure)),
        );
        assert!(source.release_wallet().unwrap().finish().is_err());
        assert_eq!(source.with_adapter(|_| 7), None);
    }

    #[test]
    fn a_runtime_without_a_way_to_reopen_keeps_its_wallet() {
        let dir = tempfile::tempdir().unwrap();
        let source = RgbRuntimeSource::new(wallet(dir.path()));
        assert!(source.release_wallet().is_none());
        assert_eq!(source.with_adapter(|_| 7), Some(7));
    }

    #[test]
    fn a_commitment_that_spends_nothing_has_no_funding_outpoint() {
        let tx = bitcoin::Transaction {
            version: bitcoin::transaction::Version::TWO,
            lock_time: bitcoin::absolute::LockTime::ZERO,
            input: Vec::new(),
            output: Vec::new(),
        };
        let request = RgbCommitmentRequest {
            commitment_number: 0,
            for_counterparty: false,
            commitment: &tx,
            outputs: &[],
        };
        assert!(funding_outpoint(&request).is_none());
    }
}

pub struct AdapterRecoveryWallet<'a>(pub &'a mut PinnedRgbAdapter);

fn wallet_error(error: RgbAdapterError) -> RecoveryError {
    RecoveryError(format!("RGB adapter failure: {error:?}"))
}

impl RecoveryWallet for AdapterRecoveryWallet<'_> {
    fn holds(&self, source: OutPoint) -> Result<bool, RecoveryError> {
        self.0.lightning_wallet_holds(source).map_err(wallet_error)
    }

    fn saved_sweep(
        &self, source: OutPoint,
    ) -> Result<Option<Transaction>, RecoveryError> {
        self.0.saved_lightning_sweep(source).map_err(wallet_error)
    }

    fn recovery_destination(
        &mut self,
    ) -> Result<(u32, bitcoin::ScriptBuf), RecoveryError> {
        self.0.lightning_recovery_destination().map_err(wallet_error)
    }

    fn settle_recorded(
        &mut self, transaction: &Transaction,
    ) -> Result<(), RecoveryError> {
        self.0.settle_recorded_lightning_transaction(transaction).map_err(wallet_error)
    }

    fn settle_observed_htlc(
        &mut self, transaction: &Transaction,
    ) -> Result<(), RecoveryError> {
        self.0.settle_observed_lightning_htlc(transaction).map_err(wallet_error)
    }

    fn prepare_justice_anchor(
        &self, source: OutPoint, bare: &Transaction, destination_index: u32,
    ) -> Result<[u8; 32], RecoveryError> {
        self.0
            .prepare_lightning_justice_anchor(source, bare, destination_index)
            .map_err(wallet_error)
    }

    fn save_sweep(
        &self, source: OutPoint, signed: &Transaction,
    ) -> Result<(), RecoveryError> {
        self.0.save_lightning_sweep(source, signed).map_err(wallet_error)
    }

    fn prepare_sweep_anchor(
        &self, source: OutPoint, bare: &Transaction, destination_index: u32,
    ) -> Result<[u8; 32], RecoveryError> {
        self.0
            .prepare_lightning_sweep_anchor(source, bare, destination_index)
            .map_err(wallet_error)
    }

    fn saved_holder_htlc(
        &self, source: OutPoint,
    ) -> Result<Option<Transaction>, RecoveryError> {
        self.0.saved_lightning_holder_htlc(source).map_err(wallet_error)
    }

    fn prepared_holder_htlc(
        &self, source: OutPoint,
    ) -> Result<Option<(Transaction, bitcoin::TxOut, Option<u32>)>, RecoveryError> {
        self.0.prepared_lightning_holder_htlc(source).map_err(wallet_error)
    }

    fn holder_fee_candidate(
        &mut self, minimum: u64,
    ) -> Result<(OutPoint, bitcoin::TxOut), RecoveryError> {
        self.0.lightning_holder_fee_candidate(minimum).map_err(wallet_error)
    }

    fn prepare_holder_htlc_anchor(
        &self,
        source: OutPoint,
        bare: &Transaction,
        delayed: &bitcoin::TxOut,
        change_index: Option<u32>,
    ) -> Result<[u8; 32], RecoveryError> {
        self.0
            .prepare_lightning_holder_htlc_anchor(source, bare, delayed, change_index)
            .map_err(wallet_error)
    }

    fn sign_holder_fee_input(
        &self, source: OutPoint, signed: &mut Transaction,
    ) -> Result<(), RecoveryError> {
        self.0.sign_lightning_holder_fee_input(source, signed).map_err(wallet_error)
    }

    fn save_holder_htlc(
        &self, source: OutPoint, signed: &Transaction,
    ) -> Result<(), RecoveryError> {
        self.0.save_lightning_holder_htlc(source, signed).map_err(wallet_error)
    }

    fn synchronize(&mut self) -> Result<(), RecoveryError> {
        let session = self.0.go_online().map_err(wallet_error)?;
        self.0.synchronize(session).map_err(wallet_error)
    }
}

pub struct AnchorFeeWallet(pub Arc<RgbRuntimeSource>);

const P2TR_KEY_SPEND_SATISFACTION_WEIGHT: u64 = 4 + 1 + 1 + 64;

impl AnchorFeeWallet {
    fn ask<T: Send + 'static>(
        &self,
        step: &str,
        work: impl FnOnce(&mut PinnedRgbAdapter) -> Result<T, RgbAdapterError> + Send + 'static,
    ) -> Result<T, ()> {
        let answer = self.0.with_adapter(work);
        let error = match answer {
            Some(Ok(answer)) => return Ok(answer),
            Some(Err(error)) => format!("{error:?}"),
            None => "no_adapter".to_owned(),
        };
        eprintln!("VOUT_RGB_LN stage=anchor_child_refused step={step} error={error}");
        Err(())
    }
}

impl WalletSourceSync for AnchorFeeWallet {
    fn list_confirmed_utxos(&self) -> Result<Vec<Utxo>, ()> {
        let coins = self.ask("list", |adapter| adapter.lightning_fee_coins())?;
        Ok(coins
            .into_iter()
            .map(|(outpoint, output)| Utxo {
                outpoint,
                output,
                satisfaction_weight: P2TR_KEY_SPEND_SATISFACTION_WEIGHT,
            })
            .collect())
    }

    fn get_change_script(&self) -> Result<bitcoin::ScriptBuf, ()> {
        self.ask("change", |adapter| adapter.lightning_anchor_change_script())
    }

    fn sign_psbt(&self, psbt: bitcoin::Psbt) -> Result<Transaction, ()> {
        self.ask("sign", move |adapter| adapter.sign_lightning_anchor_child(&psbt))
    }
}

pub fn bump_rgb_channel_close<B: crate::RawTransactionSink>(
    source: Arc<RgbRuntimeSource>,
    components: &crate::NodeComponents<B>,
    event: &BumpTransactionEvent,
) {
    let coins = WalletSync::new(Arc::new(AnchorFeeWallet(source)), components.logger.clone());
    BumpTransactionEventHandlerSync::new(
        components.broadcaster.clone(),
        &coins,
        components.signer_provider.clone(),
        components.logger.clone(),
    )
    .handle_event(event);
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RecoveryKind {
    Justice,
    HolderHtlc,
    Balance,
    CounterpartyHtlc,
}

pub fn tick_recovery<C>(
    source: &RgbRuntimeSource,
    chain: Arc<C>,
    directory: PathBuf,
    fee_rate: u32,
    seed: [u8; 32],
) -> Vec<(RecoveryKind, OutPoint, crate::RecoveryProgress)>
where
    C: crate::RecoveryChain + Send + Sync + 'static,
{
    let mut progress = Vec::new();
    for (kind, pending) in [
        (RecoveryKind::HolderHtlc, crate::pending_holder_sources(&directory)),
        (RecoveryKind::CounterpartyHtlc, crate::pending_counterparty_htlc_sources(&directory)),
        (RecoveryKind::Justice, crate::pending_justice_sources(&directory)),
        (RecoveryKind::Balance, crate::pending_sweep_sources(&directory)),
    ] {
        let pending = match pending {
            Ok(pending) => pending,
            Err(error) => {
                eprintln!("VOUT_RGB_LN stage=recovery_worker_blocked kind={kind:?} reason={error}");
                continue;
            },
        };
        if !tick_sources(source, &chain, &directory, fee_rate, seed, kind, pending, &mut progress) {
            break;
        }
    }
    progress
}

#[allow(clippy::too_many_arguments)]
fn tick_sources<C>(
    source: &RgbRuntimeSource,
    chain: &Arc<C>,
    directory: &PathBuf,
    fee_rate: u32,
    seed: [u8; 32],
    kind: RecoveryKind,
    pending: Vec<OutPoint>,
    progress: &mut Vec<(RecoveryKind, OutPoint, crate::RecoveryProgress)>,
) -> bool
where
    C: crate::RecoveryChain + Send + Sync + 'static,
{
    for outpoint in pending {
        let chain = chain.clone();
        let directory = directory.clone();
        let answered = source.with_adapter(move |adapter| {
            let keys = KeysManager::new(&seed, 0, 0, true);
            let wallet = &mut AdapterRecoveryWallet(adapter);
            match kind {
                RecoveryKind::Justice => crate::recovery_driver::drive(
                    wallet, &*chain, &directory, outpoint, fee_rate, &keys,
                ),
                RecoveryKind::HolderHtlc => crate::recovery_driver::drive_holder(
                    wallet, &*chain, &directory, outpoint, fee_rate, &keys,
                ),
                RecoveryKind::Balance => crate::recovery_driver::drive_with(
                    wallet,
                    &*chain,
                    &directory,
                    outpoint,
                    fee_rate,
                    &keys,
                    crate::recovery_driver::prepare_sweep,
                ),
                RecoveryKind::CounterpartyHtlc => crate::recovery_driver::drive_with(
                    wallet,
                    &*chain,
                    &directory,
                    outpoint,
                    fee_rate,
                    &keys,
                    crate::recovery_driver::prepare_counterparty_htlc,
                ),
            }
        });
        let Some(step) = answered else {
            eprintln!("VOUT_RGB_LN stage=recovery_worker_blocked reason=no_adapter");
            return false;
        };
        eprintln!(
            "VOUT_RGB_LN stage=recovery_worker kind={kind:?} source={outpoint} progress={step:?}"
        );
        progress.push((kind, outpoint, step));
    }
    true
}
