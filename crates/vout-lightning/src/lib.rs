#![forbid(unsafe_code)]

use lightning::ln::chan_utils::{
    ChannelPublicKeys, ChannelTransactionParameters,
    ClosingTransaction, CommitmentTransaction, HTLCOutputInCommitment, HolderCommitmentTransaction,
};
use lightning::ln::msgs::UnsignedChannelAnnouncement;
use lightning::ln::rgb::{RgbChannelOpening, RgbClosingRequest, RgbCommitmentRequest, RgbHtlcRequest};
use lightning::sign::ecdsa::EcdsaChannelSigner;
use lightning::sign::{ChannelSigner, HTLCDescriptor};
use lightning::types::payment::PaymentPreimage;

use bitcoin::secp256k1::{self, PublicKey, Secp256k1, SecretKey, ecdsa::Signature};
use bitcoin::{Transaction, Txid};

use std::sync::Arc;

mod http;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RgbChannelBinding {
    pub contract: String,
    pub precision: u8,
    pub channel_amount: u64,
}

pub type RgbChannelRecord = ([u8; 32], Vec<u8>, Option<(u64, u64)>);

pub trait RgbCommitmentSource: Send + Sync {
    fn commitment_anchor(
        &self,
        binding: &RgbChannelBinding,
        request: &RgbCommitmentRequest<'_>,
    ) -> Option<[u8; 32]>;

    fn recorded_transaction_matches(
        &self,
        _binding: &RgbChannelBinding,
        _transaction: &Transaction,
    ) -> bool {
        false
    }

    fn recorded_htlc_transaction_matches(
        &self,
        _binding: &RgbChannelBinding,
        _transaction: &Transaction,
        _amount: u64,
    ) -> bool {
        false
    }

    fn admit_channel(&self, _opening: &RgbChannelOpening<'_>) -> Option<RgbChannelAdmission> {
        None
    }

    fn closing_anchor(
        &self,
        _binding: &RgbChannelBinding,
        _request: &RgbClosingRequest<'_>,
    ) -> Option<[u8; 32]> {
        None
    }

    fn htlc_anchor(
        &self,
        _binding: &RgbChannelBinding,
        _request: &RgbHtlcRequest<'_>,
    ) -> Option<[u8; 32]> {
        None
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RgbChannelAdmission {
    pub binding: RgbChannelBinding,
    pub local_amount: u64,
    pub remote_amount: u64,
}

#[derive(Clone)]
pub struct RgbChannelSigner<S> {
    inner: S,
    rgb: Option<RgbAnchoring>,
    htlc_quarantine: Option<Arc<RgbHtlcQuarantine>>,
    justice_quarantine: Option<Arc<RgbJusticeQuarantine>>,
}

#[derive(Clone)]
struct RgbAnchoring {
    bindings: Arc<RgbChannelBindings>,
    channel_keys_id: [u8; 32],
    source: Arc<dyn RgbCommitmentSource>,
}

impl<S> RgbChannelSigner<S> {
    pub fn btc(inner: S) -> Self {
        Self {
            inner,
            rgb: None,
            htlc_quarantine: None,
            justice_quarantine: None,
        }
    }

    pub fn rgb(
        inner: S,
        bindings: Arc<RgbChannelBindings>,
        channel_keys_id: [u8; 32],
        source: Arc<dyn RgbCommitmentSource>,
    ) -> Self {
        Self {
            inner,
            rgb: Some(RgbAnchoring {
                bindings,
                channel_keys_id,
                source,
            }),
            htlc_quarantine: None,
            justice_quarantine: None,
        }
    }

    pub(crate) fn with_htlc_quarantine(mut self, quarantine: Arc<RgbHtlcQuarantine>) -> Self {
        self.htlc_quarantine = Some(quarantine);
        self
    }

    pub(crate) fn with_justice_quarantine(mut self, quarantine: Arc<RgbJusticeQuarantine>) -> Self {
        self.justice_quarantine = Some(quarantine);
        self
    }

    pub fn binding(&self) -> Option<RgbChannelBinding> {
        let anchoring = self.rgb.as_ref()?;
        anchoring.bindings.get(&anchoring.channel_keys_id)
    }

    pub fn inner(&self) -> &S {
        &self.inner
    }

    fn needs_rgb_onchain_recovery(
        &self,
        parameters: &ChannelTransactionParameters,
        htlc: Option<&HTLCOutputInCommitment>,
    ) -> bool {
        parameters.channel_type_features.supports_rgb_channel()
            || self.binding().is_some()
            || htlc.is_some_and(|htlc| htlc.rgb_amount.is_some())
    }

    fn validate_rgb_transaction(
        &self,
        rgb_required: bool,
        transaction: &Transaction,
    ) -> Result<(), ()> {
        let binding = self.binding();
        if !rgb_required {
            return if binding.is_none() { Ok(()) } else { Err(()) };
        }
        let anchoring = self.rgb.as_ref().ok_or(())?;
        let binding = binding.ok_or(())?;
        if anchoring
            .source
            .recorded_transaction_matches(&binding, transaction)
        {
            Ok(())
        } else {
            Err(())
        }
    }

    fn validate_rgb_commitment(
        &self,
        commitment: &CommitmentTransaction,
        parameters: Option<&ChannelTransactionParameters>,
    ) -> Result<(), ()> {
        let trusted = commitment.trust();
        let rgb_required = trusted.channel_type_features().supports_rgb_channel();
        if parameters.is_some_and(|parameters| {
            parameters.channel_type_features.supports_rgb_channel() != rgb_required
        }) {
            return Err(());
        }
        self.validate_rgb_transaction(rgb_required, &trusted.built_transaction().transaction)
    }
}

impl<S: ChannelSigner> ChannelSigner for RgbChannelSigner<S> {
    fn get_per_commitment_point(
        &self,
        idx: u64,
        secp_ctx: &Secp256k1<secp256k1::All>,
    ) -> Result<PublicKey, ()> {
        self.inner.get_per_commitment_point(idx, secp_ctx)
    }

    fn release_commitment_secret(&self, idx: u64) -> Result<[u8; 32], ()> {
        self.inner.release_commitment_secret(idx)
    }

    fn validate_holder_commitment(
        &self,
        holder_tx: &HolderCommitmentTransaction,
        outbound_htlc_preimages: Vec<PaymentPreimage>,
    ) -> Result<(), ()> {
        self.validate_rgb_commitment(holder_tx, None)?;
        self.inner
            .validate_holder_commitment(holder_tx, outbound_htlc_preimages)
    }

    fn validate_counterparty_revocation(&self, idx: u64, secret: &SecretKey) -> Result<(), ()> {
        self.inner.validate_counterparty_revocation(idx, secret)
    }

    fn pubkeys(&self, secp_ctx: &Secp256k1<secp256k1::All>) -> ChannelPublicKeys {
        self.inner.pubkeys(secp_ctx)
    }

    fn new_funding_pubkey(
        &self,
        splice_parent_funding_txid: Txid,
        secp_ctx: &Secp256k1<secp256k1::All>,
    ) -> PublicKey {
        self.inner
            .new_funding_pubkey(splice_parent_funding_txid, secp_ctx)
    }

    fn channel_keys_id(&self) -> [u8; 32] {
        self.inner.channel_keys_id()
    }

    fn rgb_commitment_anchor(&self, request: &RgbCommitmentRequest<'_>) -> Option<[u8; 32]> {
        let anchoring = self.rgb.as_ref()?;
        let binding = anchoring.bindings.get(&anchoring.channel_keys_id)?;
        anchoring.source.commitment_anchor(&binding, request)
    }

    fn rgb_closing_anchor(&self, request: &RgbClosingRequest<'_>) -> Option<[u8; 32]> {
        let anchoring = self.rgb.as_ref()?;
        let binding = anchoring.bindings.get(&anchoring.channel_keys_id)?;
        anchoring.source.closing_anchor(&binding, request)
    }

    fn rgb_htlc_anchor(&self, request: &RgbHtlcRequest<'_>) -> Option<[u8; 32]> {
        let anchoring = self.rgb.as_ref()?;
        let binding = self.binding()?;
        anchoring.source.htlc_anchor(&binding, request)
    }

    fn rgb_channel_amounts(&self, opening: &RgbChannelOpening<'_>) -> Option<(u64, u64)> {
        let anchoring = self.rgb.as_ref()?;
        let admission = anchoring.source.admit_channel(opening)?;
        anchoring
            .bindings
            .bind(anchoring.channel_keys_id, admission.binding);
        Some((admission.local_amount, admission.remote_amount))
    }

    #[cfg(feature = "runes")]
    fn asset_commitment_anchor(&self, request: &AssetCommitmentRequest<'_>) -> Option<ScriptBuf> {
        runes_anchor::commitment_anchor(request)
            .inspect_err(|error| {
                eprintln!(
                    "VOUT_LN stage=asset_anchor_refused commitment={} for_counterparty={} why={error}",
                    request.commitment_number, request.for_counterparty
                )
            })
            .ok()
    }

    #[cfg(feature = "runes")]
    fn asset_closing_anchor(&self, request: &AssetClosingRequest<'_>) -> Option<ScriptBuf> {
        runes_anchor::closing_anchor(request)
            .inspect_err(|error| {
                eprintln!("VOUT_LN stage=asset_anchor_refused closing why={error}")
            })
            .ok()
    }
}

impl<S: EcdsaChannelSigner> EcdsaChannelSigner for RgbChannelSigner<S> {
    fn sign_counterparty_commitment(
        &self,
        channel_parameters: &ChannelTransactionParameters,
        commitment_tx: &CommitmentTransaction,
        inbound_htlc_preimages: Vec<PaymentPreimage>,
        outbound_htlc_preimages: Vec<PaymentPreimage>,
        secp_ctx: &Secp256k1<secp256k1::All>,
    ) -> Result<(Signature, Vec<Signature>), ()> {
        self.validate_rgb_commitment(commitment_tx, Some(channel_parameters))?;
        self.inner.sign_counterparty_commitment(
            channel_parameters,
            commitment_tx,
            inbound_htlc_preimages,
            outbound_htlc_preimages,
            secp_ctx,
        )
    }

    fn sign_holder_commitment(
        &self,
        channel_parameters: &ChannelTransactionParameters,
        commitment_tx: &HolderCommitmentTransaction,
        secp_ctx: &Secp256k1<secp256k1::All>,
    ) -> Result<Signature, ()> {
        self.validate_rgb_commitment(commitment_tx, Some(channel_parameters))?;
        self.inner
            .sign_holder_commitment(channel_parameters, commitment_tx, secp_ctx)
    }

    #[cfg(any(feature = "_test_utils", feature = "unsafe_revoked_tx_signing"))]
    fn unsafe_sign_holder_commitment(
        &self,
        channel_parameters: &ChannelTransactionParameters,
        commitment_tx: &HolderCommitmentTransaction,
        secp_ctx: &Secp256k1<secp256k1::All>,
    ) -> Result<Signature, ()> {
        self.validate_rgb_commitment(commitment_tx, Some(channel_parameters))?;
        self.inner
            .unsafe_sign_holder_commitment(channel_parameters, commitment_tx, secp_ctx)
    }

    fn sign_justice_revoked_output(
        &self,
        channel_parameters: &ChannelTransactionParameters,
        justice_tx: &Transaction,
        input: usize,
        amount: u64,
        per_commitment_key: &SecretKey,
        secp_ctx: &Secp256k1<secp256k1::All>,
    ) -> Result<Signature, ()> {
        if self.needs_rgb_onchain_recovery(channel_parameters, None) {
            if let Some(quarantine) = &self.justice_quarantine {
                quarantine
                    .hold(&QuarantinedJusticeOutput {
                        source: justice_tx.input.get(input).ok_or(())?.previous_output,
                        amount_sat: amount,
                        channel_keys_id: self.inner.channel_keys_id(),
                        channel_parameters: channel_parameters.clone(),
                        per_commitment_secret: *per_commitment_key,
                        kind: JusticeOutputKind::ToLocal,
                    })
                    .map_err(|_| ())?;
            }
            return Err(());
        }
        self.inner.sign_justice_revoked_output(
            channel_parameters,
            justice_tx,
            input,
            amount,
            per_commitment_key,
            secp_ctx,
        )
    }

    fn sign_justice_revoked_htlc(
        &self,
        channel_parameters: &ChannelTransactionParameters,
        justice_tx: &Transaction,
        input: usize,
        amount: u64,
        per_commitment_key: &SecretKey,
        htlc: &HTLCOutputInCommitment,
        secp_ctx: &Secp256k1<secp256k1::All>,
    ) -> Result<Signature, ()> {
        if self.needs_rgb_onchain_recovery(channel_parameters, Some(htlc)) {
            if let Some(quarantine) = &self.justice_quarantine {
                quarantine
                    .hold(&QuarantinedJusticeOutput {
                        source: justice_tx.input.get(input).ok_or(())?.previous_output,
                        amount_sat: amount,
                        channel_keys_id: self.inner.channel_keys_id(),
                        channel_parameters: channel_parameters.clone(),
                        per_commitment_secret: *per_commitment_key,
                        kind: JusticeOutputKind::Htlc(htlc.clone()),
                    })
                    .map_err(|_| ())?;
            }
            return Err(());
        }
        self.inner.sign_justice_revoked_htlc(
            channel_parameters,
            justice_tx,
            input,
            amount,
            per_commitment_key,
            htlc,
            secp_ctx,
        )
    }

    fn sign_holder_htlc_transaction(
        &self,
        htlc_tx: &Transaction,
        input: usize,
        htlc_descriptor: &HTLCDescriptor,
        secp_ctx: &Secp256k1<secp256k1::All>,
    ) -> Result<Signature, ()> {
        if self.needs_rgb_onchain_recovery(
            &htlc_descriptor
                .channel_derivation_parameters
                .transaction_parameters,
            Some(&htlc_descriptor.htlc),
        ) {
            let anchoring = self.rgb.as_ref().ok_or(())?;
            let binding = self.binding().ok_or(())?;
            let amount = htlc_descriptor.htlc.rgb_amount.ok_or(())?;
            htlc_descriptor.rgb_htlc_anchor.ok_or(())?;
            if !anchoring.source.recorded_htlc_transaction_matches(
                &binding,
                htlc_tx,
                amount,
            ) {
                return Err(());
            }
        }
        self.inner
            .sign_holder_htlc_transaction(htlc_tx, input, htlc_descriptor, secp_ctx)
    }

    fn sign_counterparty_htlc_transaction(
        &self,
        channel_parameters: &ChannelTransactionParameters,
        htlc_tx: &Transaction,
        input: usize,
        amount: u64,
        per_commitment_point: &PublicKey,
        htlc: &HTLCOutputInCommitment,
        secp_ctx: &Secp256k1<secp256k1::All>,
    ) -> Result<Signature, ()> {
        if self.needs_rgb_onchain_recovery(channel_parameters, Some(htlc)) {
            let source = htlc_tx.input.get(input).ok_or(())?.previous_output;
            if Some(source.vout) != htlc.transaction_output_index {
                return Err(());
            }
            if let Some(quarantine) = &self.htlc_quarantine {
                quarantine
                    .hold(&QuarantinedCounterpartyHtlc {
                        source,
                        channel_keys_id: self.inner.channel_keys_id(),
                        channel_parameters: channel_parameters.clone(),
                        per_commitment_point: *per_commitment_point,
                        htlc: htlc.clone(),
                    })
                    .map_err(|_| ())?;
            }
            return Err(());
        }
        self.inner.sign_counterparty_htlc_transaction(
            channel_parameters,
            htlc_tx,
            input,
            amount,
            per_commitment_point,
            htlc,
            secp_ctx,
        )
    }

    fn sign_closing_transaction(
        &self,
        channel_parameters: &ChannelTransactionParameters,
        closing_tx: &ClosingTransaction,
        secp_ctx: &Secp256k1<secp256k1::All>,
    ) -> Result<Signature, ()> {
        let rgb_required = channel_parameters
            .channel_type_features
            .supports_rgb_channel();
        if rgb_required != closing_tx.rgb_commitment().is_some() {
            return Err(());
        }
        self.validate_rgb_transaction(rgb_required, closing_tx.trust().built_transaction())?;
        self.inner
            .sign_closing_transaction(channel_parameters, closing_tx, secp_ctx)
    }

    fn sign_holder_keyed_anchor_input(
        &self,
        channel_parameters: &ChannelTransactionParameters,
        anchor_tx: &Transaction,
        input: usize,
        secp_ctx: &Secp256k1<secp256k1::All>,
    ) -> Result<Signature, ()> {
        self.inner
            .sign_holder_keyed_anchor_input(channel_parameters, anchor_tx, input, secp_ctx)
    }

    fn sign_channel_announcement_with_funding_key(
        &self,
        channel_parameters: &ChannelTransactionParameters,
        msg: &UnsignedChannelAnnouncement,
        secp_ctx: &Secp256k1<secp256k1::All>,
    ) -> Result<Signature, ()> {
        self.inner
            .sign_channel_announcement_with_funding_key(channel_parameters, msg, secp_ctx)
    }

    fn sign_splice_shared_input(
        &self,
        channel_parameters: &ChannelTransactionParameters,
        tx: &Transaction,
        input_index: usize,
        secp_ctx: &Secp256k1<secp256k1::All>,
    ) -> Signature {
        self.inner
            .sign_splice_shared_input(channel_parameters, tx, input_index, secp_ctx)
    }
}

mod chain;
pub use chain::*;

mod logging;
pub use logging::*;

mod node;
pub use node::*;

mod consignment;
pub use consignment::*;

mod contracts;
pub use contracts::*;

mod daemon;
pub use daemon::*;

mod funding;
pub use funding::*;

mod gossip;
pub use gossip::*;

mod custom_messages;
pub use custom_messages::*;
mod peers;
pub use peers::*;

mod sweep;
pub use sweep::*;

mod recovery;
pub use recovery::*;

mod htlc_recovery;
pub use htlc_recovery::*;

mod holder_recovery;
pub use holder_recovery::*;

mod justice_recovery;
pub use justice_recovery::*;

pub mod recovery_driver;
pub use recovery_driver::*;

pub mod recovery_protocol;
pub use recovery_protocol::*;

mod close_registry;
pub use close_registry::*;

mod sync;
pub use sync::*;

mod blockbook;
pub use blockbook::*;

mod phone;
pub use phone::*;


pub mod relay;
pub mod seed_recovery;
pub mod tower;
pub use relay::{RelayError, dial_via_relay, listen_via_relay};

mod provider;
pub use provider::*;

pub mod asset_hold;
#[cfg(feature = "runes")]
use bitcoin::ScriptBuf;
#[cfg(feature = "runes")]
use lightning::ln::chan_utils::{AssetClosingRequest, AssetCommitmentRequest};
#[cfg(feature = "runes")]
mod phone_node;
#[cfg(feature = "runes")]
pub use phone_node::*;
#[cfg(feature = "runes")]
pub mod asset_funding;
#[cfg(feature = "runes")]
pub mod asset_sweep;
#[cfg(feature = "runes")]
pub mod rune_free_wallet;
#[cfg(feature = "runes")]
pub mod runes_anchor;
#[cfg(feature = "runes")]
pub mod runes_funding;
pub mod asset_router;
pub mod rune_payments;
pub mod phone_assets;
pub mod asset_tower;
pub mod clean_first_wallet;

#[cfg(test)]
mod test_support;

#[cfg(test)]
mod onchain_signing_tests;

#[cfg(feature = "real-rgb")]
mod runtime;
#[cfg(feature = "real-rgb")]
pub use runtime::*;
#[cfg(feature = "real-rgb")]
mod rgb_lanes;
#[cfg(feature = "real-rgb")]
pub use rgb_lanes::{FundingSigner, FundingToSign, RgbLaneBalance, RgbLaneError, RgbLaneSettings, RgbLanes, rgb_user_config};

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::{Recording, binding, commitment};
    use lightning::ln::rgb::RgbOutputAmount;

    struct Stub;

    impl ChannelSigner for Stub {
        fn get_per_commitment_point(
            &self,
            _idx: u64,
            _secp_ctx: &Secp256k1<secp256k1::All>,
        ) -> Result<PublicKey, ()> {
            unimplemented!()
        }
        fn release_commitment_secret(&self, _idx: u64) -> Result<[u8; 32], ()> {
            unimplemented!()
        }
        fn validate_holder_commitment(
            &self,
            _holder_tx: &HolderCommitmentTransaction,
            _preimages: Vec<PaymentPreimage>,
        ) -> Result<(), ()> {
            unimplemented!()
        }
        fn validate_counterparty_revocation(
            &self,
            _idx: u64,
            _secret: &SecretKey,
        ) -> Result<(), ()> {
            unimplemented!()
        }
        fn pubkeys(&self, _secp_ctx: &Secp256k1<secp256k1::All>) -> ChannelPublicKeys {
            unimplemented!()
        }
        fn new_funding_pubkey(
            &self,
            _txid: Txid,
            _secp_ctx: &Secp256k1<secp256k1::All>,
        ) -> PublicKey {
            unimplemented!()
        }
        fn channel_keys_id(&self) -> [u8; 32] {
            [0x11; 32]
        }
    }

    #[test]
    fn a_btc_channels_signer_never_claims_to_anchor_rgb() {
        let signer = RgbChannelSigner::btc(Stub);
        let tx = commitment();
        let request = RgbCommitmentRequest {
            commitment_number: 1,
            for_counterparty: false,
            commitment: &tx,
            outputs: &[],
        };
        assert_eq!(signer.rgb_commitment_anchor(&request), None);
        assert!(signer.binding().is_none());
        assert_eq!(signer.channel_keys_id(), [0x11; 32]);
    }

    #[test]
    fn an_rgb_channels_signer_forwards_the_request_with_its_binding() {
        let source = Arc::new(Recording::new([0x5a; 32]));
        let bindings = Arc::new(RgbChannelBindings::new());
        bindings.bind([0x11; 32], binding());
        let signer = RgbChannelSigner::rgb(Stub, bindings, [0x11; 32], source.clone());

        let tx = commitment();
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

        assert_eq!(signer.rgb_commitment_anchor(&request), Some([0x5a; 32]));
        let (seen_binding, number, for_counterparty, seen_outputs) =
            source.taken().expect("the source was asked");
        assert_eq!(seen_binding, binding());
        assert_eq!(number, 7);
        assert!(for_counterparty);
        assert_eq!(seen_outputs, outputs.to_vec());
    }
}

#[cfg(test)]
mod signing_boundary_tests {
    use super::*;
    use bitcoin::hashes::Hash;
    use bitcoin::{Amount, ScriptBuf, TxOut};
    use lightning::ln::chan_utils::{
        CounterpartyChannelTransactionParameters, RgbClosingAnchor, RgbClosingOutputs,
        RgbCommitmentAnchor, make_funding_redeemscript,
    };
    use lightning::ln::rgb::RgbBalanceOutputs;
    use lightning::sign::{InMemorySigner, KeysManager, SignerProvider};
    use lightning::types::features::ChannelTypeFeatures;
    use std::io::Write;
    use std::path::PathBuf;

    struct FileProofSource {
        directory: PathBuf,
        anchor_available: bool,
        persist: bool,
    }

    impl FileProofSource {
        fn evidence(binding: &RgbChannelBinding, tx: &Transaction) -> Vec<u8> {
            let mut bytes = format!(
                "{}\n{}\n{}\n",
                binding.contract, binding.precision, binding.channel_amount
            )
            .into_bytes();
            bytes.extend(bitcoin::consensus::serialize(tx));
            bytes
        }

        fn anchor(
            &self,
            binding: &RgbChannelBinding,
            bare: &Transaction,
            index: usize,
        ) -> Option<[u8; 32]> {
            if !self.anchor_available {
                return None;
            }
            let anchor = [0x5a; 32];
            if self.persist {
                let mut transaction = bare.clone();
                transaction.output.insert(
                    index,
                    TxOut {
                        value: Amount::ZERO,
                        script_pubkey: ScriptBuf::new_op_return(anchor),
                    },
                );
                let mut file = std::fs::File::create(
                    self.directory.join(transaction.compute_txid().to_string()),
                )
                .ok()?;
                file.write_all(&Self::evidence(binding, &transaction))
                    .ok()?;
                file.sync_all().ok()?;
                std::fs::File::open(&self.directory).ok()?.sync_all().ok()?;
            }
            Some(anchor)
        }
    }

    impl RgbCommitmentSource for FileProofSource {
        fn commitment_anchor(
            &self,
            binding: &RgbChannelBinding,
            request: &RgbCommitmentRequest<'_>,
        ) -> Option<[u8; 32]> {
            self.anchor(binding, request.commitment, request.commitment.output.len())
        }

        fn closing_anchor(
            &self,
            binding: &RgbChannelBinding,
            request: &RgbClosingRequest<'_>,
        ) -> Option<[u8; 32]> {
            self.anchor(binding, request.closing, request.anchor_vout as usize)
        }

        fn recorded_transaction_matches(
            &self,
            binding: &RgbChannelBinding,
            transaction: &Transaction,
        ) -> bool {
            std::fs::read(self.directory.join(transaction.compute_txid().to_string()))
                .is_ok_and(|bytes| bytes == Self::evidence(binding, transaction))
        }
    }

    struct Callback<'a>(&'a RgbChannelSigner<InMemorySigner>);

    impl RgbCommitmentAnchor for Callback<'_> {
        fn anchor(
            &self,
            commitment_number: u64,
            commitment: &Transaction,
            _balances: &RgbBalanceOutputs,
            _htlcs: &[HTLCOutputInCommitment],
        ) -> Option<[u8; 32]> {
            self.0.rgb_commitment_anchor(&RgbCommitmentRequest {
                commitment_number,
                for_counterparty: false,
                commitment,
                outputs: &[],
            })
        }

        fn htlc_anchor(
            &self,
            commitment_number: u64,
            htlc_transaction: &Transaction,
            htlc: &HTLCOutputInCommitment,
        ) -> Option<[u8; 32]> {
            self.0.rgb_htlc_anchor(&RgbHtlcRequest {
                commitment_number,
                for_counterparty: false,
                htlc_transaction,
                anchor_vout: htlc_transaction.output.len() as u32,
                amount: htlc.rgb_amount,
            })
        }
    }

    impl RgbClosingAnchor for Callback<'_> {
        fn anchor(&self, closing: &Transaction, outputs: &RgbClosingOutputs) -> Option<[u8; 32]> {
            self.0.rgb_closing_anchor(&RgbClosingRequest {
                closing,
                anchor_vout: outputs.anchor,
                outputs: &[],
            })
        }
    }

    struct Fixture {
        signer: RgbChannelSigner<InMemorySigner>,
        remote: InMemorySigner,
        parameters: ChannelTransactionParameters,
        bindings: Arc<RgbChannelBindings>,
    }

    impl Fixture {
        fn new(rgb: bool, source: Arc<dyn RgbCommitmentSource>) -> Self {
            let secp = Secp256k1::new();
            let keys = KeysManager::new(&[11; 32], 1, 0, true);
            let remote_keys = KeysManager::new(&[12; 32], 1, 0, true);
            let id = keys.generate_channel_keys_id(false, 1);
            let signer = keys.derive_channel_keys(&id);
            let remote = remote_keys.derive_channel_keys(&id);
            let mut features = ChannelTypeFeatures::anchors_zero_htlc_fee_and_dependencies();
            if rgb {
                features.set_rgb_channel_required();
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
                    txid: Txid::from_byte_array([13; 32]),
                    index: 0,
                }),
                splice_parent_funding_txid: None,
                channel_type_features: features,
                channel_value_satoshis: 20_000,
            };
            let bindings = Arc::new(RgbChannelBindings::new());
            if rgb {
                bindings.bind(id, crate::test_support::binding());
            }
            let signer = RgbChannelSigner::rgb(signer, bindings.clone(), id, source);
            Self {
                signer,
                remote,
                parameters,
                bindings,
            }
        }

        fn commitment(&self, holder: bool) -> CommitmentTransaction {
            let secp = Secp256k1::new();
            let parameters = if holder {
                self.parameters.as_holder_broadcastable()
            } else {
                self.parameters.as_counterparty_broadcastable()
            };
            let anchor = Callback(&self.signer);
            let provider = self
                .parameters
                .channel_type_features
                .supports_rgb_channel()
                .then_some(&anchor as &dyn RgbCommitmentAnchor);
            CommitmentTransaction::new(
                42,
                &self.signer.get_per_commitment_point(42, &secp).unwrap(),
                9_000,
                9_000,
                250,
                vec![],
                &parameters,
                provider,
                &secp,
            )
        }

        fn holder(&self) -> HolderCommitmentTransaction {
            let secp = Secp256k1::new();
            let transaction = self.commitment(true);
            let local_key = self.parameters.holder_pubkeys.funding_pubkey;
            let remote_key = self.remote.pubkeys(&secp).funding_pubkey;
            let script = make_funding_redeemscript(&local_key, &remote_key);
            let signature = transaction
                .trust()
                .built_transaction()
                .sign_counterparty_commitment(
                    &self.remote.funding_key(None),
                    &script,
                    self.parameters.channel_value_satoshis,
                    &secp,
                );
            HolderCommitmentTransaction::new(
                transaction,
                signature,
                vec![],
                &local_key,
                &remote_key,
            )
        }

        fn close(&self) -> ClosingTransaction {
            let anchor = Callback(&self.signer);
            let provider = self
                .parameters
                .channel_type_features
                .supports_rgb_channel()
                .then_some(&anchor as &dyn RgbClosingAnchor);
            ClosingTransaction::new(
                9_000,
                9_000,
                ScriptBuf::new_p2wpkh(&bitcoin::WPubkeyHash::from_byte_array([14; 20])),
                ScriptBuf::new_p2wpkh(&bitcoin::WPubkeyHash::from_byte_array([15; 20])),
                self.parameters
                    .funding_outpoint
                    .unwrap()
                    .into_bitcoin_outpoint(),
                provider,
            )
        }

        fn check(
            &self,
            holder: &HolderCommitmentTransaction,
            counterparty: &CommitmentTransaction,
            close: &ClosingTransaction,
            accepted: bool,
        ) {
            let secp = Secp256k1::new();
            assert_eq!(
                self.signer
                    .validate_holder_commitment(holder, vec![])
                    .is_ok(),
                accepted
            );
            assert_eq!(
                self.signer
                    .sign_holder_commitment(&self.parameters, holder, &secp)
                    .is_ok(),
                accepted
            );
            assert_eq!(
                self.signer
                    .sign_counterparty_commitment(
                        &self.parameters,
                        counterparty,
                        vec![],
                        vec![],
                        &secp
                    )
                    .is_ok(),
                accepted
            );
            assert_eq!(
                self.signer
                    .sign_closing_transaction(&self.parameters, close, &secp)
                    .is_ok(),
                accepted
            );
            #[cfg(any(feature = "_test_utils", feature = "unsafe_revoked_tx_signing"))]
            assert_eq!(
                self.signer
                    .unsafe_sign_holder_commitment(&self.parameters, holder, &secp)
                    .is_ok(),
                accepted
            );
        }
    }

    #[test]
    fn real_signer_refuses_missing_anchor_or_missing_durable_record() {
        for anchor_available in [false, true] {
            let directory = tempfile::tempdir().unwrap();
            let source = Arc::new(FileProofSource {
                directory: directory.path().to_owned(),
                anchor_available,
                persist: false,
            });
            let fixture = Fixture::new(true, source);
            let holder = fixture.holder();
            let counterparty = fixture.commitment(false);
            let close = fixture.close();
            assert_eq!(
                holder
                    .trust()
                    .built_transaction()
                    .transaction
                    .output
                    .last()
                    .unwrap()
                    .script_pubkey
                    .is_op_return(),
                anchor_available
            );
            assert!(
                fixture
                    .signer
                    .inner()
                    .sign_holder_commitment(&fixture.parameters, &holder, &Secp256k1::new())
                    .is_ok()
            );
            fixture.check(&holder, &counterparty, &close, false);
        }
    }

    #[test]
    fn durable_record_allows_real_signing_after_restart_but_missing_binding_does_not() {
        let directory = tempfile::tempdir().unwrap();
        let source = Arc::new(FileProofSource {
            directory: directory.path().to_owned(),
            anchor_available: true,
            persist: true,
        });
        let fixture = Fixture::new(true, source);
        let holder = fixture.holder();
        let counterparty = fixture.commitment(false);
        let close = fixture.close();
        fixture.check(&holder, &counterparty, &close, true);
        drop(fixture);
        let source = Arc::new(FileProofSource {
            directory: directory.path().to_owned(),
            anchor_available: false,
            persist: false,
        });
        let fixture = Fixture::new(true, source);
        fixture.check(&holder, &counterparty, &close, true);
        let id = fixture.signer.channel_keys_id();
        let mut wrong = crate::test_support::binding();
        wrong.channel_amount += 1;
        fixture.bindings.bind(id, wrong);
        fixture.check(&holder, &counterparty, &close, false);
        fixture.bindings.forget(&id);
        fixture.check(&holder, &counterparty, &close, false);
    }

    #[test]
    fn btc_signing_stays_valid_and_cannot_be_used_to_downgrade_rgb() {
        let directory = tempfile::tempdir().unwrap();
        let source = Arc::new(FileProofSource {
            directory: directory.path().to_owned(),
            anchor_available: false,
            persist: false,
        });
        let mut fixture = Fixture::new(false, source);
        let holder = fixture.holder();
        let counterparty = fixture.commitment(false);
        let close = fixture.close();
        fixture.check(&holder, &counterparty, &close, true);
        fixture
            .parameters
            .channel_type_features
            .set_rgb_channel_required();
        assert!(
            fixture
                .signer
                .sign_holder_commitment(&fixture.parameters, &holder, &Secp256k1::new())
                .is_err()
        );
        assert!(
            fixture
                .signer
                .sign_counterparty_commitment(
                    &fixture.parameters,
                    &counterparty,
                    vec![],
                    vec![],
                    &Secp256k1::new()
                )
                .is_err()
        );
        fixture.bindings.bind(
            fixture.signer.channel_keys_id(),
            crate::test_support::binding(),
        );
        assert!(
            fixture
                .signer
                .validate_holder_commitment(&holder, vec![])
                .is_err()
        );
    }
}
