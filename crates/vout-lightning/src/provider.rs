
use super::{
    RgbChannelBinding, RgbChannelRecord, RgbChannelSigner, RgbCommitmentSource, RgbHtlcQuarantine,
    RgbJusticeQuarantine,
};
use lightning::ln::script::ShutdownScript;
use lightning::sign::SignerProvider;

use bitcoin::ScriptBuf;

use core::ops::Deref;
use std::collections::HashMap;
use std::sync::{Arc, RwLock};

#[derive(Default)]
pub struct RgbChannelBindings {
    by_keys_id: RwLock<HashMap<[u8; 32], RgbChannelBinding>>,
}

impl RgbChannelBindings {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn bind(&self, channel_keys_id: [u8; 32], binding: RgbChannelBinding) {
        if let Ok(mut bindings) = self.by_keys_id.write() {
            bindings.insert(channel_keys_id, binding);
        }
    }

    pub fn forget(&self, channel_keys_id: &[u8; 32]) {
        if let Ok(mut bindings) = self.by_keys_id.write() {
            bindings.remove(channel_keys_id);
        }
    }

    pub fn get(&self, channel_keys_id: &[u8; 32]) -> Option<RgbChannelBinding> {
        self.by_keys_id.read().ok()?.get(channel_keys_id).cloned()
    }

    pub fn restore(
        &self,
        channels: impl IntoIterator<Item = RgbChannelRecord>,
        contract_of: impl Fn(&[u8]) -> Option<(String, u8)>,
    ) -> usize {
        let mut bound = 0;
        for (channel_keys_id, context_data, base_amounts) in channels {
            let Some((local, remote)) = base_amounts else {
                continue;
            };
            let Some((contract, precision)) = contract_of(&context_data) else {
                continue;
            };
            let Some(channel_amount) = local.checked_add(remote) else {
                continue;
            };
            self.bind(
                channel_keys_id,
                RgbChannelBinding {
                    contract,
                    precision,
                    channel_amount,
                },
            );
            bound += 1;
        }
        bound
    }

    pub fn len(&self) -> usize {
        self.by_keys_id
            .read()
            .map(|bindings| bindings.len())
            .unwrap_or(0)
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

pub struct ShutdownTo {
    next: Box<dyn Fn() -> Result<ShutdownScript, ()> + Send + Sync>,
}

impl ShutdownTo {
    pub fn new(next: impl Fn() -> Result<ShutdownScript, ()> + Send + Sync + 'static) -> Self {
        Self {
            next: Box::new(next),
        }
    }

    fn script(&self) -> Result<ShutdownScript, ()> {
        (self.next)()
    }
}

pub struct RgbSignerProvider<P: Deref>
where
    P::Target: SignerProvider,
{
    inner: P,
    bindings: Arc<RgbChannelBindings>,
    source: Arc<dyn RgbCommitmentSource>,
    shutdown_to: Option<Arc<ShutdownTo>>,
    htlc_quarantine: Option<Arc<RgbHtlcQuarantine>>,
    justice_quarantine: Option<Arc<RgbJusticeQuarantine>>,
}

impl<P: Deref> RgbSignerProvider<P>
where
    P::Target: SignerProvider,
{
    pub fn new(
        inner: P,
        bindings: Arc<RgbChannelBindings>,
        source: Arc<dyn RgbCommitmentSource>,
    ) -> Self {
        Self {
            inner,
            bindings,
            source,
            shutdown_to: None,
            htlc_quarantine: None,
            justice_quarantine: None,
        }
    }

    pub fn shutting_down_to(mut self, to: Arc<ShutdownTo>) -> Self {
        self.shutdown_to = Some(to);
        self
    }

    pub fn with_htlc_quarantine(mut self, quarantine: Arc<RgbHtlcQuarantine>) -> Self {
        self.htlc_quarantine = Some(quarantine);
        self
    }

    pub fn with_justice_quarantine(mut self, quarantine: Arc<RgbJusticeQuarantine>) -> Self {
        self.justice_quarantine = Some(quarantine);
        self
    }

    pub fn bindings(&self) -> &Arc<RgbChannelBindings> {
        &self.bindings
    }

    pub fn inner(&self) -> &P {
        &self.inner
    }
}

impl<P: Deref> SignerProvider for RgbSignerProvider<P>
where
    P::Target: SignerProvider,
{
    type EcdsaSigner = RgbChannelSigner<<P::Target as SignerProvider>::EcdsaSigner>;

    fn generate_channel_keys_id(&self, inbound: bool, user_channel_id: u128) -> [u8; 32] {
        self.inner
            .generate_channel_keys_id(inbound, user_channel_id)
    }

    fn derive_channel_signer(&self, channel_keys_id: [u8; 32]) -> Self::EcdsaSigner {
        let inner = self.inner.derive_channel_signer(channel_keys_id);
        let signer = RgbChannelSigner::rgb(
            inner,
            self.bindings.clone(),
            channel_keys_id,
            self.source.clone(),
        );
        let signer = match &self.htlc_quarantine {
            Some(quarantine) => signer.with_htlc_quarantine(quarantine.clone()),
            None => signer,
        };
        match &self.justice_quarantine {
            Some(quarantine) => signer.with_justice_quarantine(quarantine.clone()),
            None => signer,
        }
    }

    fn get_destination_script(&self, channel_keys_id: [u8; 32]) -> Result<ScriptBuf, ()> {
        self.inner.get_destination_script(channel_keys_id)
    }

    fn get_shutdown_scriptpubkey(&self) -> Result<ShutdownScript, ()> {
        match self.shutdown_to.as_ref() {
            Some(to) => to.script(),
            None => self.inner.get_shutdown_scriptpubkey(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::{Recording, binding, commitment};
    use lightning::ln::rgb::{RgbCommitmentRequest, RgbOutputAmount};
    use lightning::sign::{ChannelSigner, KeysManager};

    fn provider(source: Arc<Recording>) -> RgbSignerProvider<Arc<KeysManager>> {
        let keys = Arc::new(KeysManager::new(&[0x2a; 32], 1_700_000_000, 0, true));
        RgbSignerProvider::new(keys, Arc::new(RgbChannelBindings::new()), source)
    }

    fn ask<S: ChannelSigner>(signer: &S) -> Option<[u8; 32]> {
        let tx = commitment();
        let outputs = [RgbOutputAmount {
            vout: 0,
            amount: 1_000,
        }];
        signer.rgb_commitment_anchor(&RgbCommitmentRequest {
            commitment_number: 3,
            for_counterparty: false,
            commitment: &tx,
            outputs: &outputs,
        })
    }

    #[test]
    fn a_node_that_holds_rgb_closes_to_its_wallet_rather_than_to_its_seed() {
        let source = Arc::new(Recording::new([0x5a; 32]));
        let from_seed = provider(source.clone())
            .get_shutdown_scriptpubkey()
            .expect("the key manager always has one");

        let wallet = ShutdownScript::try_from(ScriptBuf::from_bytes(
            [&[0x00u8, 0x14][..], &[0x77; 20][..]].concat(),
        ))
        .expect("a p2wpkh is a valid shutdown script");
        let expected = wallet.clone();
        let closing = provider(source)
            .shutting_down_to(Arc::new(ShutdownTo::new(move || Ok(wallet.clone()))));

        assert_eq!(
            closing.get_shutdown_scriptpubkey().unwrap().into_inner(),
            expected.into_inner()
        );
        assert_ne!(
            ScriptBuf::from_bytes([&[0x00u8, 0x14][..], &[0x77; 20][..]].concat()),
            from_seed.into_inner()
        );
    }

    #[test]
    fn a_channel_with_no_binding_gets_an_ordinary_btc_signer() {
        let source = Arc::new(Recording::new([0x5a; 32]));
        let provider = provider(source.clone());
        let keys_id = provider.generate_channel_keys_id(false, 1);

        let signer = provider.derive_channel_signer(keys_id);
        assert!(signer.binding().is_none());
        assert_eq!(ask(&signer), None);
        assert!(
            source.taken().is_none(),
            "a BTC channel must not reach the RGB runtime"
        );
        assert!(provider.bindings().is_empty());
    }

    #[test]
    fn a_bound_channel_gets_a_signer_that_anchors() {
        let source = Arc::new(Recording::new([0x5a; 32]));
        let provider = provider(source.clone());
        let keys_id = provider.generate_channel_keys_id(false, 1);
        provider.bindings().bind(keys_id, binding());

        let signer = provider.derive_channel_signer(keys_id);
        assert_eq!(signer.binding(), Some(binding()));
        assert_eq!(ask(&signer), Some([0x5a; 32]));
        let (seen, number, _, _) = source.taken().expect("the source was asked");
        assert_eq!(seen, binding());
        assert_eq!(number, 3);
    }

    #[test]
    fn a_binding_survives_re_derivation() {
        let source = Arc::new(Recording::new([0x5a; 32]));
        let provider = provider(source.clone());
        let keys_id = provider.generate_channel_keys_id(true, 7);
        provider.bindings().bind(keys_id, binding());

        let first = provider.derive_channel_signer(keys_id);
        let again = provider.derive_channel_signer(keys_id);
        assert_eq!(ask(&first), Some([0x5a; 32]));
        assert_eq!(ask(&again), Some([0x5a; 32]));
        assert_eq!(first.binding(), again.binding());
        assert_eq!(first.channel_keys_id(), again.channel_keys_id());
    }

    #[test]
    fn two_channels_do_not_share_a_binding() {
        let source = Arc::new(Recording::new([0x5a; 32]));
        let provider = provider(source);
        let rgb_channel = provider.generate_channel_keys_id(false, 1);
        let btc_channel = provider.generate_channel_keys_id(false, 2);
        assert_ne!(rgb_channel, btc_channel);
        provider.bindings().bind(rgb_channel, binding());

        assert!(
            provider
                .derive_channel_signer(rgb_channel)
                .binding()
                .is_some()
        );
        assert!(
            provider
                .derive_channel_signer(btc_channel)
                .binding()
                .is_none()
        );
        assert_eq!(provider.bindings().len(), 1);
    }

    #[test]
    fn forgetting_a_closed_channel_returns_it_to_btc() {
        let source = Arc::new(Recording::new([0x5a; 32]));
        let provider = provider(source);
        let keys_id = provider.generate_channel_keys_id(false, 1);
        provider.bindings().bind(keys_id, binding());
        assert!(provider.derive_channel_signer(keys_id).binding().is_some());

        provider.bindings().forget(&keys_id);
        assert!(provider.derive_channel_signer(keys_id).binding().is_none());
        assert!(provider.bindings().is_empty());
    }

    #[test]
    fn a_signer_derived_before_its_binding_still_anchors() {
        let source = Arc::new(Recording::new([0x5a; 32]));
        let provider = provider(source);
        let keys_id = provider.generate_channel_keys_id(false, 1);

        let signer = provider.derive_channel_signer(keys_id);
        assert!(signer.binding().is_none(), "nothing is bound yet");
        assert_eq!(ask(&signer), None);

        provider.bindings().bind(keys_id, binding());

        assert_eq!(
            signer.binding(),
            Some(binding()),
            "the signer follows the registry"
        );
        assert_eq!(ask(&signer), Some([0x5a; 32]));
    }
}

#[cfg(test)]
mod restore_tests {
    use super::*;
    use crate::test_support::binding;

    const RGB_CHANNEL: [u8; 32] = [1; 32];
    const UNFUNDED: [u8; 32] = [2; 32];
    const UNKNOWN_CONTRACT: [u8; 32] = [3; 32];

    fn contract_of(context_data: &[u8]) -> Option<(String, u8)> {
        (context_data == b"known").then(|| ("rgb:test-contract".to_owned(), 8))
    }

    #[test]
    fn a_restart_rebinds_every_channel_that_can_still_build_a_commitment() {
        let bindings = RgbChannelBindings::new();
        let bound = bindings.restore(
            [
                (RGB_CHANNEL, b"known".to_vec(), Some((600, 400))),
                (UNFUNDED, b"known".to_vec(), None),
                (UNKNOWN_CONTRACT, b"elsewhere".to_vec(), Some((1, 1))),
            ],
            contract_of,
        );

        assert_eq!(bound, 1);
        assert_eq!(bindings.len(), 1);
        assert_eq!(bindings.get(&RGB_CHANNEL), Some(binding()));
        assert!(bindings.get(&UNFUNDED).is_none());
        assert!(bindings.get(&UNKNOWN_CONTRACT).is_none());
    }

    #[test]
    fn base_amounts_that_cannot_be_added_bind_nothing() {
        let bindings = RgbChannelBindings::new();
        let bound = bindings.restore(
            [(RGB_CHANNEL, b"known".to_vec(), Some((u64::MAX, 1)))],
            contract_of,
        );
        assert_eq!(bound, 0);
        assert!(bindings.is_empty());
    }
}
