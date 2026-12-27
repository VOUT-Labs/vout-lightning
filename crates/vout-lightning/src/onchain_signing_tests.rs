use super::*;
use bitcoin::hashes::Hash;
use bitcoin::secp256k1::Message;
use lightning::ln::chan_utils::{
    CounterpartyChannelTransactionParameters, TxCreationKeys, build_htlc_transaction,
};
use lightning::sign::{ChannelDerivationParameters, InMemorySigner, KeysManager, SignerProvider};
use lightning::types::features::ChannelTypeFeatures;
use lightning::types::payment::PaymentHash;
use std::path::Path;

struct Fixture {
    signer: RgbChannelSigner<InMemorySigner>,
    bindings: Arc<RgbChannelBindings>,
    descriptor: HTLCDescriptor,
    transaction: Transaction,
    commitment_secret: SecretKey,
}

fn provider(
    bindings: Arc<RgbChannelBindings>,
    directory: &Path,
) -> RgbSignerProvider<Arc<KeysManager>> {
    provider_with(
        bindings,
        directory,
        Arc::new(crate::test_support::Recording::new([42; 32])),
    )
}

fn provider_with(
    bindings: Arc<RgbChannelBindings>,
    directory: &Path,
    source: Arc<dyn RgbCommitmentSource>,
) -> RgbSignerProvider<Arc<KeysManager>> {
    RgbSignerProvider::new(Arc::new(KeysManager::new(&[41; 32], 1, 0, true)), bindings, source)
        .with_htlc_quarantine(Arc::new(RgbHtlcQuarantine::at(directory)))
        .with_justice_quarantine(Arc::new(RgbJusticeQuarantine::at(directory)))
}

struct RecordedHtlc {
    anchor: [u8; 32],
    recorded: std::sync::Mutex<Option<(Transaction, u64)>>,
}

impl RecordedHtlc {
    fn new() -> Self {
        Self {
            anchor: [0x5b; 32],
            recorded: std::sync::Mutex::new(None),
        }
    }

    fn remember(&self, transaction: Transaction, amount: u64) {
        *self.recorded.lock().unwrap() = Some((transaction, amount));
    }
}

impl RgbCommitmentSource for RecordedHtlc {
    fn commitment_anchor(
        &self,
        _binding: &RgbChannelBinding,
        _request: &RgbCommitmentRequest<'_>,
    ) -> Option<[u8; 32]> {
        Some(self.anchor)
    }

    fn htlc_anchor(
        &self,
        _binding: &RgbChannelBinding,
        _request: &lightning::ln::rgb::RgbHtlcRequest<'_>,
    ) -> Option<[u8; 32]> {
        Some(self.anchor)
    }

    fn recorded_htlc_transaction_matches(
        &self,
        _binding: &RgbChannelBinding,
        transaction: &Transaction,
        amount: u64,
    ) -> bool {
        matches!(
            self.recorded.lock().unwrap().as_ref(),
            Some((recorded, recorded_amount))
                if recorded == transaction && *recorded_amount == amount
        )
    }
}

impl Fixture {
    fn new(rgb: bool, directory: &Path) -> Self {
        Self::with_source(rgb, directory, None)
    }

    fn with_source(
        rgb: bool,
        directory: &Path,
        source: Option<Arc<dyn RgbCommitmentSource>>,
    ) -> Self {
        let secp = Secp256k1::new();
        let bindings = Arc::new(RgbChannelBindings::new());
        let provider = match source {
            Some(source) => provider_with(bindings.clone(), directory, source),
            None => provider(bindings.clone(), directory),
        };
        let id = provider.generate_channel_keys_id(false, 1);
        if rgb {
            bindings.bind(id, crate::test_support::binding());
        }
        let signer = provider.derive_channel_signer(id);
        let remote_keys = KeysManager::new(&[43; 32], 1, 0, true);
        let remote = remote_keys.derive_channel_keys(&id);
        let mut channel_type_features = ChannelTypeFeatures::only_static_remote_key();
        if rgb {
            channel_type_features.set_rgb_channel_required();
        }
        let parameters = ChannelTransactionParameters {
            holder_pubkeys: signer.pubkeys(&secp),
            holder_selected_contest_delay: 18,
            is_outbound_from_holder: true,
            counterparty_parameters: Some(CounterpartyChannelTransactionParameters {
                pubkeys: remote.pubkeys(&secp),
                selected_contest_delay: 18,
            }),
            funding_outpoint: Some(lightning::chain::transaction::OutPoint {
                txid: Txid::from_byte_array([44; 32]),
                index: 0,
            }),
            splice_parent_funding_txid: None,
            channel_type_features,
            channel_value_satoshis: 100_000,
        };
        let commitment_secret = SecretKey::from_slice(&[45; 32]).unwrap();
        let per_commitment_point = PublicKey::from_secret_key(&secp, &commitment_secret);
        let htlc = HTLCOutputInCommitment {
            offered: true,
            amount_msat: 50_000_000,
            cltv_expiry: 100,
            rgb_amount: rgb.then_some(1_000),
            asset_amount: None,
            payment_hash: PaymentHash([46; 32]),
            transaction_output_index: Some(2),
        };
        let keys = TxCreationKeys::from_channel_static_keys(
            &per_commitment_point,
            &parameters.holder_pubkeys,
            parameters.counterparty_pubkeys().unwrap(),
            &secp,
        );
        let commitment_txid = Txid::from_byte_array([47; 32]);
        let htlc_anchor = [0x5b; 32];
        let transaction = build_htlc_transaction(
            &commitment_txid,
            250,
            18,
            &htlc,
            &parameters.channel_type_features,
            &keys.broadcaster_delayed_payment_key,
            &keys.revocation_key,
            rgb.then_some(&htlc_anchor),
        );
        let descriptor = HTLCDescriptor {
            channel_derivation_parameters: ChannelDerivationParameters {
                value_satoshis: parameters.channel_value_satoshis,
                keys_id: id,
                transaction_parameters: parameters,
            },
            commitment_txid,
            per_commitment_number: 1,
            per_commitment_point,
            rgb_htlc_anchor: rgb.then_some(htlc_anchor),
            feerate_per_kw: 250,
            htlc,
            preimage: None,
            counterparty_sig: secp.sign_ecdsa(&Message::from_digest([48; 32]), &commitment_secret),
        };
        Self {
            signer,
            bindings,
            descriptor,
            transaction,
            commitment_secret,
        }
    }

    fn attempts(&self, signer: &impl EcdsaChannelSigner) -> [bool; 4] {
        let secp = Secp256k1::new();
        let parameters = &self
            .descriptor
            .channel_derivation_parameters
            .transaction_parameters;
        let htlc = &self.descriptor.htlc;
        [
            signer
                .sign_holder_htlc_transaction(&self.transaction, 0, &self.descriptor, &secp)
                .is_ok(),
            signer
                .sign_counterparty_htlc_transaction(
                    parameters,
                    &self.transaction,
                    0,
                    50_000,
                    &self.descriptor.per_commitment_point,
                    htlc,
                    &secp,
                )
                .is_ok(),
            signer
                .sign_justice_revoked_htlc(
                    parameters,
                    &self.transaction,
                    0,
                    50_000,
                    &self.commitment_secret,
                    htlc,
                    &secp,
                )
                .is_ok(),
            signer
                .sign_justice_revoked_output(
                    parameters,
                    &self.transaction,
                    0,
                    50_000,
                    &self.commitment_secret,
                    &secp,
                )
                .is_ok(),
        ]
    }
}

#[test]
fn automatic_rgb_htlc_and_justice_cannot_use_the_real_btc_signer() {
    let directory = tempfile::tempdir().unwrap();
    let fixture = Fixture::new(true, directory.path());
    assert_eq!(fixture.attempts(fixture.signer.inner()), [true; 4]);
    assert_eq!(fixture.attempts(&fixture.signer), [false; 4]);
    let records = RgbHtlcQuarantine::read_pending(directory.path()).unwrap();
    assert_eq!(records.len(), 1);
    assert_eq!(
        records[0].source,
        fixture.transaction.input[0].previous_output
    );
    assert_eq!(records[0].channel_keys_id, fixture.signer.channel_keys_id());
    assert_eq!(records[0].htlc, fixture.descriptor.htlc);
    assert_eq!(fixture.attempts(&fixture.signer), [false; 4]);
    assert_eq!(
        RgbHtlcQuarantine::read_pending(directory.path())
            .unwrap()
            .len(),
        1
    );
}

#[test]
fn btc_onchain_signatures_still_work_but_binding_and_htlc_downgrades_do_not() {
    let directory = tempfile::tempdir().unwrap();
    let mut fixture = Fixture::new(false, directory.path());
    assert_eq!(fixture.attempts(&fixture.signer), [true; 4]);
    assert!(
        RgbHtlcQuarantine::read_pending(directory.path())
            .unwrap()
            .is_empty()
    );

    fixture.bindings.bind(
        fixture.signer.channel_keys_id(),
        crate::test_support::binding(),
    );
    assert_eq!(fixture.attempts(&fixture.signer), [false; 4]);
    fixture.bindings.forget(&fixture.signer.channel_keys_id());
    fixture.descriptor.htlc.rgb_amount = Some(1_000);
    assert_eq!(
        fixture.attempts(&fixture.signer),
        [false, false, false, true]
    );
}

#[test]
fn restored_closed_channel_records_and_refuses_claim_without_a_live_binding() {
    let directory = tempfile::tempdir().unwrap();
    let mut fixture = Fixture::new(true, directory.path());
    fixture.signer = provider(Arc::new(RgbChannelBindings::new()), directory.path())
        .derive_channel_signer(fixture.signer.channel_keys_id());
    assert!(fixture.signer.binding().is_none());
    assert_eq!(fixture.attempts(&fixture.signer), [false; 4]);
    assert_eq!(
        RgbHtlcQuarantine::read_pending(directory.path())
            .unwrap()
            .len(),
        1
    );
}

#[test]
fn justice_callback_retains_real_revocation_material_without_signing_after_restart() {
    for htlc in [false, true] {
        let directory = tempfile::tempdir().unwrap();
        let fixture = Fixture::new(true, directory.path());
        let restored = provider(Arc::new(RgbChannelBindings::new()), directory.path())
            .derive_channel_signer(fixture.signer.channel_keys_id());
        let params = &fixture
            .descriptor
            .channel_derivation_parameters
            .transaction_parameters;
        let secp = Secp256k1::new();
        for signer in [&fixture.signer, &restored] {
            let result = if htlc {
                signer.sign_justice_revoked_htlc(
                    params,
                    &fixture.transaction,
                    0,
                    50_000,
                    &fixture.commitment_secret,
                    &fixture.descriptor.htlc,
                    &secp,
                )
            } else {
                signer.sign_justice_revoked_output(
                    params,
                    &fixture.transaction,
                    0,
                    50_000,
                    &fixture.commitment_secret,
                    &secp,
                )
            };
            assert!(result.is_err());
        }
        let records = RgbJusticeQuarantine::read_pending(directory.path()).unwrap();
        assert_eq!(records.len(), 1);
        let record = &records[0];
        assert_eq!(record.source, fixture.transaction.input[0].previous_output);
        assert_eq!(record.amount_sat, 50_000);
        assert_eq!(record.channel_keys_id, fixture.signer.channel_keys_id());
        assert!(record.per_commitment_secret == fixture.commitment_secret);
        assert!(record.channel_parameters == *params);
        assert_eq!(matches!(record.kind, JusticeOutputKind::Htlc(_)), htlc);
    }
}

#[test]
fn retained_justice_callback_material_proves_the_real_parent_script() {
    for kind in [None, Some(true), Some(false)] {
        let directory = tempfile::tempdir().unwrap();
        let (keys, record, parent) = crate::justice_recovery::test_justice_fixture(kind, true);
        let provider = RgbSignerProvider::new(
            Arc::new(keys),
            Arc::new(RgbChannelBindings::new()),
            Arc::new(crate::test_support::Recording::new([42; 32])),
        )
        .with_justice_quarantine(Arc::new(RgbJusticeQuarantine::at(directory.path())));
        let signer = provider.derive_channel_signer(record.channel_keys_id);
        let plan = RgbJusticePlan::prepare(
            &record,
            JusticeParent::Direct(&parent),
            bitcoin::ScriptBuf::new_p2wpkh(&bitcoin::WPubkeyHash::from_byte_array([49; 20])),
            500,
            100,
            105,
        )
        .unwrap();
        let bare = plan.unsigned_transaction();
        let secp = Secp256k1::new();
        let result = match &record.kind {
            JusticeOutputKind::ToLocal => signer.sign_justice_revoked_output(
                &record.channel_parameters,
                &bare,
                0,
                record.amount_sat,
                &record.per_commitment_secret,
                &secp,
            ),
            JusticeOutputKind::Htlc(htlc) => signer.sign_justice_revoked_htlc(
                &record.channel_parameters,
                &bare,
                0,
                record.amount_sat,
                &record.per_commitment_secret,
                htlc,
                &secp,
            ),
        };
        assert!(result.is_err());
        let retained = RgbJusticeQuarantine::read_pending(directory.path()).unwrap();
        assert_eq!(retained.len(), 1);
        retained[0].validate_parent(&parent, 100, 105).unwrap();
    }
}

#[test]
fn failed_recording_and_invalid_source_never_release_a_signature() {
    let directory = tempfile::tempdir().unwrap();
    let unusable = directory.path().join("not-a-directory");
    std::fs::write(&unusable, b"occupied by a regular file").unwrap();
    let fixture = Fixture::new(true, &unusable);
    assert_eq!(fixture.attempts(fixture.signer.inner()), [true; 4]);
    assert_eq!(fixture.attempts(&fixture.signer), [false; 4]);
    let without_store = RgbChannelSigner::rgb(
        fixture.signer.inner().clone(),
        fixture.bindings.clone(),
        fixture.signer.channel_keys_id(),
        Arc::new(crate::test_support::Recording::new([42; 32])),
    );
    assert_eq!(fixture.attempts(&without_store), [false; 4]);

    let empty = tempfile::tempdir().unwrap();
    let mut fixture = Fixture::new(true, empty.path());
    fixture.transaction.input[0].previous_output.vout += 1;
    assert_eq!(fixture.attempts(&fixture.signer), [false; 4]);
    fixture.transaction.input.clear();
    assert_eq!(fixture.attempts(&fixture.signer), [false; 4]);
    assert!(
        RgbHtlcQuarantine::read_pending(empty.path())
            .unwrap()
            .is_empty()
    );
}

#[test]
fn node_scaffold_attaches_its_own_quarantine_to_derived_signers() {
    let directory = tempfile::tempdir().unwrap();
    let fixture_directory = tempfile::tempdir().unwrap();
    let mut fixture = Fixture::new(true, fixture_directory.path());
    let (node, _, _) =
        crate::test_support::test_node(directory.path(), [41; 32], Default::default());
    fixture.signer = node
        .signer_provider
        .derive_channel_signer(fixture.signer.channel_keys_id());
    assert!(fixture.signer.binding().is_none());
    assert_eq!(fixture.attempts(&fixture.signer), [false; 4]);
    assert_eq!(
        RgbHtlcQuarantine::read_pending(directory.path())
            .unwrap()
            .len(),
        1
    );
    assert!(
        RgbHtlcQuarantine::read_pending(fixture_directory.path())
            .unwrap()
            .is_empty()
    );
}

#[test]
fn a_holder_htlc_transaction_is_signed_only_against_its_own_durable_record() {
    let directory = tempfile::tempdir().unwrap();
    let source = Arc::new(RecordedHtlc::new());
    let fixture = Fixture::with_source(true, directory.path(), Some(source.clone()));
    let secp = Secp256k1::new();
    let sign = |fixture: &Fixture, descriptor: &HTLCDescriptor| {
        fixture
            .signer
            .sign_holder_htlc_transaction(&fixture.transaction, 0, descriptor, &secp)
            .is_ok()
    };

    assert!(!sign(&fixture, &fixture.descriptor), "signed with no record at all");

    source.remember(fixture.transaction.clone(), fixture.descriptor.htlc.rgb_amount.unwrap());
    assert!(sign(&fixture, &fixture.descriptor), "refused its own recorded transaction");

    source.remember(fixture.transaction.clone(), fixture.descriptor.htlc.rgb_amount.unwrap() + 1);
    assert!(!sign(&fixture, &fixture.descriptor), "signed against a mismatched quantity");

    source.remember(fixture.transaction.clone(), fixture.descriptor.htlc.rgb_amount.unwrap());
    let mut unanchored = fixture.descriptor.clone();
    unanchored.rgb_htlc_anchor = None;
    assert!(!sign(&fixture, &unanchored), "signed an unanchored RGB template");

    let mut colourless = fixture.descriptor.clone();
    colourless.htlc.rgb_amount = None;
    assert!(!sign(&fixture, &colourless), "signed an HTLC carrying no quantity");
}
