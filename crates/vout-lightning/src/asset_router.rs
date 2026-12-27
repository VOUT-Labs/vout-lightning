
use std::collections::HashMap;
use std::sync::Mutex;

use bitcoin::secp256k1::{PublicKey, Secp256k1, Signing, Verification};
use lightning::blinded_path::payment::{BlindedPaymentPath, ReceiveTlvs};
use lightning::ln::channel_state::ChannelDetails;
use lightning::ln::channelmanager::PaymentId;
use lightning::ln::types::ChannelId;
use lightning::routing::router::{
    InFlightHtlcs, Path, Payee, Route, RouteHop, RouteParameters, Router,
};
use lightning::types::features::ChannelFeatures;
use lightning::types::payment::PaymentHash;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RuneIntent {
    pub channel: ChannelId,
    pub payee: PublicKey,
    pub amount: u64,
    pub carrier_msat: u64,
}

pub struct AssetRouter<R> {
    inner: R,
    intents: Mutex<HashMap<PaymentId, RuneIntent>>,
}

pub fn is_asset_channel(details: &ChannelDetails) -> bool {
    details.channel_type.as_ref().is_some_and(|features| features.supports_asset_channel())
}

impl<R: Router> AssetRouter<R> {
    pub fn new(inner: R) -> Self {
        Self { inner, intents: Mutex::new(HashMap::new()) }
    }

    pub fn register(&self, id: PaymentId, intent: RuneIntent) -> Result<(), &'static str> {
        if intent.amount == 0 || intent.carrier_msat == 0 {
            return Err("a rune payment needs a nonzero amount and carrier");
        }
        let mut intents = self.intents.lock().map_err(|_| "rune intents poisoned")?;
        if intents.contains_key(&id) {
            return Err("this payment id already has a rune intent");
        }
        intents.insert(id, intent);
        Ok(())
    }

    pub fn forget(&self, id: &PaymentId) {
        if let Ok(mut intents) = self.intents.lock() {
            intents.remove(id);
        }
    }

    pub fn intent(&self, id: &PaymentId) -> Option<RuneIntent> {
        self.intents.lock().ok().and_then(|intents| intents.get(id).copied())
    }

    fn btc_route(
        &self,
        payer: &PublicKey,
        params: &RouteParameters,
        first_hops: Option<&[&ChannelDetails]>,
        inflight: InFlightHtlcs,
        ids: Option<(PaymentHash, PaymentId)>,
    ) -> Result<Route, &'static str> {
        let kept: Option<Vec<&ChannelDetails>> = first_hops
            .map(|hops| hops.iter().copied().filter(|details| !is_asset_channel(details)).collect());
        let kept = kept.as_deref();
        match ids {
            Some((hash, id)) => self.inner.find_route_with_id(payer, params, kept, inflight, hash, id),
            None => self.inner.find_route(payer, params, kept, inflight),
        }
    }
}

pub fn rune_route(
    intent: &RuneIntent,
    params: &RouteParameters,
    first_hops: Option<&[&ChannelDetails]>,
) -> Result<Route, &'static str> {
    let (payee, final_cltv) = match &params.payment_params.payee {
        Payee::Clear { node_id, final_cltv_expiry_delta, .. } => (*node_id, *final_cltv_expiry_delta),
        Payee::Blinded { .. } => return Err("a rune payment is not paid to a blinded payee"),
    };
    if payee != intent.payee {
        return Err("the payment's payee is not the rune intent's");
    }
    if params.final_value_msat != intent.carrier_msat {
        return Err("a rune payment must deliver exactly its carrier");
    }
    let details = first_hops
        .unwrap_or(&[])
        .iter()
        .find(|details| details.channel_id == intent.channel)
        .ok_or("the rune channel is not usable now")?;
    if !is_asset_channel(details) {
        return Err("the rune intent names a channel that carries no asset");
    }
    if details.counterparty.node_id != intent.payee {
        return Err("the rune channel's peer is not the payee");
    }
    if !details.is_usable {
        return Err("the rune channel is not usable now");
    }
    let short_channel_id =
        details.get_outbound_payment_scid().ok_or("the rune channel has no scid to pay over")?;
    let hop = RouteHop {
        pubkey: intent.payee,
        node_features: details.counterparty.features.to_context(),
        short_channel_id,
        channel_features: ChannelFeatures::empty(),
        fee_msat: intent.carrier_msat,
        cltv_expiry_delta: final_cltv,
        maybe_announced_channel: false,
        rgb_amount: None,
        asset_amount: Some(intent.amount),
    };
    Ok(Route {
        paths: vec![Path { hops: vec![hop], blinded_tail: None }],
        route_params: Some(params.clone()),
    })
}

impl<R: Router> Router for AssetRouter<R> {
    fn find_route(
        &self,
        payer: &PublicKey,
        params: &RouteParameters,
        first_hops: Option<&[&ChannelDetails]>,
        inflight: InFlightHtlcs,
    ) -> Result<Route, &'static str> {
        self.btc_route(payer, params, first_hops, inflight, None)
    }

    fn find_route_with_id(
        &self,
        payer: &PublicKey,
        params: &RouteParameters,
        first_hops: Option<&[&ChannelDetails]>,
        inflight: InFlightHtlcs,
        hash: PaymentHash,
        id: PaymentId,
    ) -> Result<Route, &'static str> {
        match self.intent(&id) {
            Some(intent) => rune_route(&intent, params, first_hops),
            None => self.btc_route(payer, params, first_hops, inflight, Some((hash, id))),
        }
    }

    fn create_blinded_payment_paths<T: Signing + Verification>(
        &self,
        recipient: PublicKey,
        first_hops: Vec<ChannelDetails>,
        tlvs: ReceiveTlvs,
        amount_msats: Option<u64>,
        secp_ctx: &Secp256k1<T>,
    ) -> Result<Vec<BlindedPaymentPath>, ()> {
        let first_hops = first_hops.into_iter().filter(|details| !is_asset_channel(details)).collect();
        self.inner.create_blinded_payment_paths(recipient, first_hops, tlvs, amount_msats, secp_ctx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use lightning::ln::channel_state::{ChannelCounterparty, ChannelShutdownState};
    use lightning::routing::router::PaymentParameters;
    use lightning::types::features::{ChannelTypeFeatures, InitFeatures};

    fn key(byte: u8) -> PublicKey {
        let secret = bitcoin::secp256k1::SecretKey::from_slice(&[byte; 32]).unwrap();
        PublicKey::from_secret_key(&Secp256k1::new(), &secret)
    }

    #[allow(deprecated)]
    fn channel(id: u8, peer: PublicKey, asset: bool) -> ChannelDetails {
        let mut channel_type = ChannelTypeFeatures::empty();
        if asset {
            channel_type.set_asset_channel_required();
        }
        ChannelDetails {
            channel_id: ChannelId([id; 32]),
            channel_keys_id: [0; 32],
            counterparty: ChannelCounterparty {
                features: InitFeatures::empty(),
                node_id: peer,
                unspendable_punishment_reserve: 0,
                forwarding_info: None,
                outbound_htlc_minimum_msat: None,
                outbound_htlc_maximum_msat: None,
            },
            funding_txo: None,
            funding_redeem_script: None,
            channel_type: Some(channel_type),
            short_channel_id: Some(u64::from(id)),
            outbound_scid_alias: None,
            inbound_scid_alias: None,
            channel_value_satoshis: 100_000,
            user_channel_id: 0,
            outbound_capacity_msat: 50_000_000,
            next_outbound_htlc_limit_msat: 50_000_000,
            next_outbound_htlc_minimum_msat: 0,
            inbound_capacity_msat: 0,
            unspendable_punishment_reserve: None,
            confirmations_required: None,
            confirmations: None,
            force_close_spend_delay: None,
            is_outbound: true,
            is_channel_ready: true,
            is_usable: true,
            is_announced: false,
            inbound_htlc_minimum_msat: None,
            inbound_htlc_maximum_msat: None,
            config: None,
            feerate_sat_per_1000_weight: None,
            channel_shutdown_state: Some(ChannelShutdownState::NotShuttingDown),
            pending_inbound_htlcs: Vec::new(),
            pending_outbound_htlcs: Vec::new(),
        }
    }

    #[derive(Default)]
    struct Recorder(Mutex<Vec<Vec<ChannelId>>>);

    impl Router for Recorder {
        fn find_route(
            &self,
            _payer: &PublicKey,
            _params: &RouteParameters,
            first_hops: Option<&[&ChannelDetails]>,
            _inflight: InFlightHtlcs,
        ) -> Result<Route, &'static str> {
            let ids = first_hops.unwrap_or(&[]).iter().map(|details| details.channel_id).collect();
            self.0.lock().unwrap().push(ids);
            Err("recorded")
        }

        fn create_blinded_payment_paths<T: Signing + Verification>(
            &self,
            _recipient: PublicKey,
            first_hops: Vec<ChannelDetails>,
            _tlvs: ReceiveTlvs,
            _amount_msats: Option<u64>,
            _secp_ctx: &Secp256k1<T>,
        ) -> Result<Vec<BlindedPaymentPath>, ()> {
            self.0.lock().unwrap().push(first_hops.iter().map(|details| details.channel_id).collect());
            Err(())
        }
    }

    fn params(payee: PublicKey, value_msat: u64) -> RouteParameters {
        RouteParameters::from_payment_params_and_value(
            PaymentParameters::for_keysend(payee, 42, false),
            value_msat,
        )
    }

    const CARRIER_MSAT: u64 = 546_000;

    #[test]
    fn a_payment_without_an_intent_never_sees_an_asset_channel() {
        let peer = key(2);
        let router = AssetRouter::new(Recorder::default());
        let (btc, rune) = (channel(1, peer, false), channel(2, peer, true));
        let hops = [&btc, &rune];
        let payer = key(1);
        let _ = router.find_route(&payer, &params(peer, 1_000), Some(&hops), InFlightHtlcs::new());
        let _ = router.find_route_with_id(
            &payer,
            &params(peer, 1_000),
            Some(&hops),
            InFlightHtlcs::new(),
            PaymentHash([7; 32]),
            PaymentId([7; 32]),
        );
        assert_eq!(*router.inner.0.lock().unwrap(), vec![vec![ChannelId([1; 32])]; 2]);
    }

    #[test]
    fn an_intent_gets_one_hop_with_the_rune_amount_and_its_retries_keep_it() {
        let peer = key(2);
        let router = AssetRouter::new(Recorder::default());
        let (btc, rune) = (channel(1, peer, false), channel(2, peer, true));
        let hops = [&btc, &rune];
        let id = PaymentId([9; 32]);
        let intent =
            RuneIntent { channel: ChannelId([2; 32]), payee: peer, amount: 400, carrier_msat: CARRIER_MSAT };
        router.register(id, intent).unwrap();
        assert!(router.register(id, intent).is_err(), "one intent per payment");
        for _attempt in 0..2 {
            let route = router
                .find_route_with_id(
                    &key(1),
                    &params(peer, CARRIER_MSAT),
                    Some(&hops),
                    InFlightHtlcs::new(),
                    PaymentHash([9; 32]),
                    id,
                )
                .unwrap();
            let [path] = route.paths.as_slice() else { panic!("one path") };
            let [hop] = path.hops.as_slice() else { panic!("one hop") };
            assert_eq!((hop.pubkey, hop.short_channel_id), (peer, 2));
            assert_eq!((hop.fee_msat, hop.asset_amount, hop.rgb_amount), (CARRIER_MSAT, Some(400), None));
            assert_eq!(hop.cltv_expiry_delta, 42);
        }
        assert!(router.inner.0.lock().unwrap().is_empty(), "an intent never reaches the inner router");
        router.forget(&id);
        assert_eq!(router.intent(&id), None);
    }

    #[test]
    fn an_intent_that_does_not_fit_its_channel_or_payment_is_refused() {
        let (peer, other) = (key(2), key(3));
        let rune = channel(2, peer, true);
        let btc = channel(1, peer, false);
        let intent =
            RuneIntent { channel: ChannelId([2; 32]), payee: peer, amount: 400, carrier_msat: CARRIER_MSAT };
        let fits = |intent: &RuneIntent, value, hops: &[&ChannelDetails]| {
            rune_route(intent, &params(peer, value), Some(hops)).map(|_| ())
        };
        assert_eq!(fits(&intent, CARRIER_MSAT, &[&rune]), Ok(()));
        assert!(fits(&intent, CARRIER_MSAT + 1, &[&rune]).is_err(), "carrier must be exact");
        assert!(fits(&intent, CARRIER_MSAT, &[&btc]).is_err(), "channel not offered");
        assert!(fits(&RuneIntent { payee: other, ..intent }, CARRIER_MSAT, &[&rune]).is_err(), "payee");
        let btc_named = RuneIntent { channel: ChannelId([1; 32]), ..intent };
        assert!(fits(&btc_named, CARRIER_MSAT, &[&btc]).is_err(), "not an asset channel");
        let mut unusable = channel(2, peer, true);
        unusable.is_usable = false;
        assert!(fits(&intent, CARRIER_MSAT, &[&unusable]).is_err(), "unusable");
        let router = AssetRouter::new(Recorder::default());
        assert!(router.register(PaymentId([1; 32]), RuneIntent { amount: 0, ..intent }).is_err());
    }
}
