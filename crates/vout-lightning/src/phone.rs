
use crate::node::{NodeComponents, NodeSignerProvider};
use crate::{RawTransactionSink, StderrLogger, UnattendedBroadcaster};

use lightning::events::bump_transaction::BumpTransactionEvent;
use lightning::events::bump_transaction::sync::BumpTransactionEventHandlerSync;

use crate::clean_first_wallet::{CleanCoinSource, CleanFirstWallet};
use lightning::events::{Event, ReplayEvent};
use lightning::ln::types::ChannelId;
use lightning::util::config::UserConfig;

use bitcoin::secp256k1::PublicKey;
use bitcoin::{ScriptBuf, Transaction};

use std::sync::Arc;

pub const PRIVATE_CHANNEL_CONFIRMATIONS: u32 = 3;

pub const PRIVATE_CHANNEL_TO_SELF_DELAY: u16 = 1008;

pub fn phone_user_config() -> UserConfig {
    let mut config = UserConfig::default();
    let handshake = &mut config.channel_handshake_config;
    handshake.minimum_depth = PRIVATE_CHANNEL_CONFIRMATIONS;
    handshake.announce_for_forwarding = false;
    handshake.negotiate_anchors_zero_fee_htlc_tx = true;
    handshake.max_inbound_htlc_value_in_flight_percent_of_channel = 100;
    handshake.our_to_self_delay = PRIVATE_CHANNEL_TO_SELF_DELAY;
    let limits = &mut config.channel_handshake_limits;
    limits.force_announced_channel_preference = true;
    limits.max_minimum_depth = 6;
    limits.their_to_self_delay = PRIVATE_CHANNEL_TO_SELF_DELAY;
    config.manually_accept_inbound_channels = true;
    config.accept_forwards_to_priv_channels = false;
    config.accept_intercept_htlcs = false;
    config
}

pub trait PrivateChannelPolicy: Send + Sync {
    fn expects_channel(&self, from: &PublicKey, funding_sats: u64, asset: bool) -> bool;
}

pub fn phone_asset_user_config() -> UserConfig {
    let mut config = phone_user_config();
    config.channel_handshake_config.negotiate_anchor_zero_fee_commitments = true;
    config.advertise_asset_channel = true;
    config
}

pub fn phone_btc_open_config() -> UserConfig {
    let mut config = phone_asset_user_config();
    config.channel_handshake_config.negotiate_anchor_zero_fee_commitments = false;
    config
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PrivateChannelEvent {
    FundingNeeded {
        temporary_channel_id: ChannelId,
        counterparty: PublicKey,
        user_channel_id: u128,
        value_sats: u64,
        output_script: ScriptBuf,
    },
    Pending { channel_id: ChannelId, counterparty: PublicKey },
    Ready { channel_id: ChannelId, counterparty: PublicKey },
    Closed { channel_id: ChannelId, reason: String },
    Received { payment_hash: [u8; 32], amount_msat: u64, runes: Option<crate::rune_payments::RuneAmount> },
    Sent { payment_hash: [u8; 32], fee_msat: u64, runes: Option<crate::rune_payments::RuneAmount> },
    Failed { payment_hash: Option<[u8; 32]> },
    FundingDiscarded { channel_id: ChannelId, transaction: Option<Transaction> },
}

pub trait PrivateChannelSink: Send + Sync {
    fn note(&self, event: PrivateChannelEvent);
}

pub type PhoneFeeBumper<B, W> = BumpTransactionEventHandlerSync<
    Arc<UnattendedBroadcaster<B>>,
    Arc<CleanFirstWallet<W, Arc<StderrLogger>>>,
    Arc<NodeSignerProvider>,
    Arc<StderrLogger>,
>;

pub fn phone_fee_bumper<B: RawTransactionSink, W: CleanCoinSource + Send + Sync>(
    components: &NodeComponents<B>,
    wallet: Arc<W>,
) -> PhoneFeeBumper<B, W> {
    BumpTransactionEventHandlerSync::new(
        components.broadcaster.clone(),
        Arc::new(CleanFirstWallet::new(wallet, components.logger.clone())),
        components.signer_provider.clone(),
        components.logger.clone(),
    )
}

pub fn handle_phone_event<B: RawTransactionSink>(
    components: &NodeComponents<B>,
    policy: &dyn PrivateChannelPolicy,
    sink: &dyn PrivateChannelSink,
    runes: &crate::rune_payments::RunePayments,
    bump: &dyn Fn(&BumpTransactionEvent),
    event: Event,
) -> Result<(), ReplayEvent> {
    let manager = &components.channel_manager;
    match event {
        Event::OpenChannelRequest { temporary_channel_id, counterparty_node_id, funding_satoshis, channel_type, is_announced, .. } => {
            let asset = channel_type.supports_asset_channel();
            let right_type = if asset {
                channel_type.supports_anchor_zero_fee_commitments()
            } else {
                channel_type.supports_anchors_zero_fee_htlc_tx()
            };
            let wanted = !is_announced && right_type && policy.expects_channel(&counterparty_node_id, funding_satoshis, asset);
            if wanted {
                let _ = manager.accept_inbound_channel(&temporary_channel_id, &counterparty_node_id, 0, None);
            } else {
                let _ = manager.force_close_broadcasting_latest_txn(
                    &temporary_channel_id,
                    &counterparty_node_id,
                    "this channel was not invited".to_owned(),
                );
            }
        }
        Event::FundingGenerationReady { temporary_channel_id, counterparty_node_id, channel_value_satoshis, output_script, user_channel_id, .. } => {
            sink.note(PrivateChannelEvent::FundingNeeded {
                temporary_channel_id,
                counterparty: counterparty_node_id,
                user_channel_id,
                value_sats: channel_value_satoshis,
                output_script,
            });
        }
        Event::DiscardFunding { channel_id, funding_info } => {
            let transaction = match funding_info {
                lightning::events::FundingInfo::Tx { transaction } => Some(transaction),
                lightning::events::FundingInfo::OutPoint { .. } => None,
            };
            sink.note(PrivateChannelEvent::FundingDiscarded { channel_id, transaction });
        }
        Event::ChannelPending { channel_id, counterparty_node_id, .. } => {
            sink.note(PrivateChannelEvent::Pending { channel_id, counterparty: counterparty_node_id });
        }
        Event::ChannelReady { channel_id, counterparty_node_id, .. } => {
            sink.note(PrivateChannelEvent::Ready { channel_id, counterparty: counterparty_node_id });
        }
        Event::ChannelClosed { channel_id, reason, .. } => {
            sink.note(PrivateChannelEvent::Closed { channel_id, reason: reason.to_string() });
        }
        Event::PaymentClaimable { payment_hash, purpose, .. } => {
            if let Some(preimage) = purpose.preimage() {
                use crate::rune_payments::{ClaimVerdict, claim_verdict, inbound_rune_parts};
                let parts = inbound_rune_parts(&manager.asset_channels(), &payment_hash);
                let spontaneous = matches!(purpose, lightning::events::PaymentPurpose::SpontaneousPayment(_));
                match claim_verdict(spontaneous, runes.requested(&payment_hash.0), &parts) {
                    ClaimVerdict::Claim { runes: carried } => {
                        if let Some(carried) = carried {
                            runes.claiming(payment_hash.0, carried);
                        }
                        manager.claim_funds(preimage);
                    }
                    ClaimVerdict::Fail => manager.fail_htlc_backwards(&payment_hash),
                }
            }
        }
        Event::PaymentClaimed { payment_hash, amount_msat, .. } => {
            let carried = runes.claimed(&payment_hash.0);
            sink.note(PrivateChannelEvent::Received { payment_hash: payment_hash.0, amount_msat, runes: carried });
        }
        Event::PaymentSent { payment_id, payment_hash, fee_paid_msat, .. } => {
            let intent = payment_id.and_then(|id| components.router.intent(&id));
            if let Some(id) = payment_id {
                components.router.forget(&id);
            }
            let carried = intent.and_then(|intent| {
                let rune = manager.asset_channels().into_iter().find(|c| c.channel_id == intent.channel)?.asset_open.rune_id()?;
                Some((rune, intent.amount))
            });
            sink.note(PrivateChannelEvent::Sent { payment_hash: payment_hash.0, fee_msat: fee_paid_msat.unwrap_or(0), runes: carried });
        }
        Event::PaymentFailed { payment_id, payment_hash, .. } => {
            components.router.forget(&payment_id);
            sink.note(PrivateChannelEvent::Failed { payment_hash: payment_hash.map(|hash| hash.0) });
        }
        Event::BumpTransaction(event) => bump(&event),
        _ => {}
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::relay::server::{RelayPolicy, serve};
    use crate::relay::{RelayError, dial_via_relay, listen_via_relay};
    use crate::test_support::NoNetwork;
    use crate::{NodeNetwork, connection_layer, run_on_phone};

    use lightning::chain::Confirm;
    use lightning::ln::channelmanager::{PaymentId, RecipientOnionFields, Retry};
    use lightning::routing::router::{PaymentParameters, RouteParameters};

    use lightning::events::bump_transaction::Utxo;
    use lightning::events::bump_transaction::sync::WalletSourceSync;

    use bitcoin::block::{Header, Version as BlockVersion};
    use bitcoin::hashes::Hash;
    use bitcoin::{Amount, BlockHash, CompactTarget, OutPoint, Psbt, Sequence, TxIn, TxMerkleNode, TxOut, WPubkeyHash, Witness};

    use std::collections::BTreeMap;
    use std::net::SocketAddr;
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::{Duration, Instant};

    const NOW: u32 = 1_700_000_000;
    const CAPACITY: u64 = 100_000;

    struct Invited(PublicKey);
    impl PrivateChannelPolicy for Invited {
        fn expects_channel(&self, from: &PublicKey, funding_sats: u64, asset: bool) -> bool {
            *from == self.0 && funding_sats == CAPACITY && !asset
        }
    }

    fn invented_funding(value: u64, script: &ScriptBuf) -> Transaction {
            Transaction {
                version: bitcoin::transaction::Version::TWO,
                lock_time: bitcoin::absolute::LockTime::ZERO,
                input: vec![TxIn {
                    previous_output: OutPoint { txid: bitcoin::Txid::from_byte_array([7; 32]), vout: 0 },
                    script_sig: ScriptBuf::new(),
                    sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
                    witness: Witness::from_slice(&[[1u8; 72].to_vec(), [2u8; 33].to_vec()]),
                }],
                output: vec![TxOut { value: Amount::from_sat(value), script_pubkey: script.clone() }],
            }
    }

    #[derive(Default)]
    struct Seen(Mutex<Vec<PrivateChannelEvent>>);
    impl PrivateChannelSink for Seen {
        fn note(&self, event: PrivateChannelEvent) {
            self.0.lock().unwrap().push(event);
        }
    }
    impl Seen {
        async fn until(&self, what: &str, test: impl Fn(&PrivateChannelEvent) -> bool) {
            let deadline = Instant::now() + Duration::from_secs(20);
            while !self.0.lock().unwrap().iter().any(&test) {
                assert!(Instant::now() < deadline, "never saw {what}: {:?}", self.0.lock().unwrap());
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        }
    }

    #[derive(Default)]
    struct TestWallet {
        signed: AtomicUsize,
    }
    impl CleanCoinSource for TestWallet {
        fn list_clean_confirmed_utxos(&self) -> Result<Vec<Utxo>, crate::clean_first_wallet::CoinsUnavailable> {
            self.list_confirmed_utxos().map_err(|()| crate::clean_first_wallet::CoinsUnavailable)
        }
    }
    impl WalletSourceSync for TestWallet {
        fn list_confirmed_utxos(&self) -> Result<Vec<Utxo>, ()> {
            let outpoint = OutPoint { txid: bitcoin::Txid::from_byte_array([8; 32]), vout: 0 };
            Ok(vec![Utxo::new_v0_p2wpkh(outpoint, Amount::from_sat(200_000), &WPubkeyHash::from_byte_array([3; 20]))])
        }
        fn get_change_script(&self) -> Result<ScriptBuf, ()> {
            Ok(ScriptBuf::new_p2wpkh(&WPubkeyHash::from_byte_array([4; 20])))
        }
        fn sign_psbt(&self, psbt: Psbt) -> Result<Transaction, ()> {
            self.signed.fetch_add(1, Ordering::SeqCst);
            let mut transaction = psbt.unsigned_tx;
            for input in &mut transaction.input {
                if input.witness.is_empty() {
                    input.witness = Witness::from_slice(&[[1u8; 72].to_vec(), [2u8; 33].to_vec()]);
                }
            }
            Ok(transaction)
        }
    }

    struct Phone {
        wallet: Arc<TestWallet>,
        components: Arc<NodeComponents<NoNetwork>>,
        network: Arc<NodeNetwork<NoNetwork>>,
        seen: Arc<Seen>,
        _stop: tokio::sync::watch::Sender<bool>,
        _dir: tempfile::TempDir,
    }

    fn phone(seed: u8, expects: Option<PublicKey>) -> Phone {
        let dir = tempfile::tempdir().unwrap();
        let bindings = Arc::new(crate::RgbChannelBindings::new());
        let rgb = Arc::new(crate::test_support::Recording::new([0x5a; 32]));
        let mut infrastructure = crate::test_support::infrastructure(&bindings, &rgb);
        infrastructure.justice_destination = Some(justice_destination(seed));
        let components = crate::fresh_node(
            crate::test_support::test_config(dir.path(), [seed; 32], phone_user_config()),
            infrastructure,
        );
        let components = Arc::new(components);
        let network = Arc::new(connection_layer(&components, None, NOW, None));
        let seen = Arc::new(Seen::default());
        let runes = Arc::new(crate::rune_payments::RunePayments::load(dir.path()).unwrap());
        let wallet = Arc::new(TestWallet::default());
        let bumper = Arc::new(phone_fee_bumper(&components, wallet.clone()));
        let policy: Arc<dyn PrivateChannelPolicy> = Arc::new(Invited(expects.unwrap_or(components.channel_manager.get_our_node_id())));
        let (stop, stopped) = tokio::sync::watch::channel(false);
        let handler = {
            let (components, seen) = (components.clone(), seen.clone());
            move |event| {
                let bump = |event: &BumpTransactionEvent| bumper.handle_event(event);
                let outcome = handle_phone_event(&components, policy.as_ref(), seen.as_ref(), &runes, &bump, event);
                async move { outcome }
            }
        };
        tokio::spawn(run_on_phone(components.clone(), network.clone(), handler, stopped));
        Phone { wallet, components, network, seen, _stop: stop, _dir: dir }
    }

    fn justice_destination(seed: u8) -> ScriptBuf {
        ScriptBuf::new_p2wpkh(&WPubkeyHash::from_byte_array([seed; 20]))
    }

    struct Everyone;
    impl RelayPolicy for Everyone {
        fn admits(&self, _node: &PublicKey, _probe: Option<&crate::relay::ProbeCertificate>) -> bool { true }
        fn may_pair(&self, _a: &crate::relay::server::Party, _b: &crate::relay::server::Party) -> bool { true }
    }

    async fn join(alice: &Phone, bob: &Phone) {
        let socket = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let relay: SocketAddr = socket.local_addr().unwrap();
        tokio::spawn(serve(socket, Arc::new(Everyone)));
        let (bob_peers, bob_secret) = (bob.network.peers.clone(), bob.components.keys.get_node_secret_key());
        let waiting = tokio::spawn(async move { listen_via_relay(bob_peers, relay, bob_secret).await });
        let bob_id = bob.components.channel_manager.get_our_node_id();
        let driving = loop {
            match dial_via_relay(alice.network.peers.clone(), relay, alice.components.keys.get_node_secret_key(), bob_id).await {
                Ok(driving) => break driving,
                Err(RelayError::Unavailable) => tokio::time::sleep(Duration::from_millis(20)).await,
                Err(other) => panic!("dial failed: {other:?}"),
            }
        };
        tokio::spawn(driving);
        tokio::spawn(waiting.await.unwrap().expect("joined").1);
        let deadline = Instant::now() + Duration::from_secs(10);
        while alice.network.peers.list_peers().is_empty() || bob.network.peers.list_peers().is_empty() {
            assert!(Instant::now() < deadline, "no handshake");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }

    fn confirm(phones: [&Phone; 2], funding: &Transaction) {
        let mut previous = BlockHash::all_zeros();
        for height in 1..=PRIVATE_CHANNEL_CONFIRMATIONS {
            let header = Header {
                version: BlockVersion::TWO,
                prev_blockhash: previous,
                merkle_root: TxMerkleNode::all_zeros(),
                time: NOW + height,
                bits: CompactTarget::from_consensus(0x207fffff),
                nonce: height,
            };
            for phone in phones {
                let confirmables: [&dyn Confirm; 2] = [&*phone.components.channel_manager, &*phone.components.chain_monitor];
                for confirmable in confirmables {
                    if height == 1 {
                        confirmable.transactions_confirmed(&header, &[(0, funding)], height);
                    }
                    confirmable.best_block_updated(&header, height);
                }
            }
            previous = header.block_hash();
        }
    }

    async fn opened(seeds: (u8, u8)) -> (Phone, Phone, lightning::ln::channel_state::ChannelDetails) {
        let alice = phone(seeds.0, None);
        let bob = phone(seeds.1, Some(alice.components.channel_manager.get_our_node_id()));
        join(&alice, &bob).await;
        let (alice_id, bob_id) = (alice.components.channel_manager.get_our_node_id(), bob.components.channel_manager.get_our_node_id());

        alice.components.channel_manager.create_channel(bob_id, CAPACITY, 0, 1, None, None).expect("open requested");
        alice.seen.until("funding needed", |e| matches!(e, PrivateChannelEvent::FundingNeeded { .. })).await;
        let funding = alice.seen.0.lock().unwrap().iter().find_map(|event| match event {
            PrivateChannelEvent::FundingNeeded { temporary_channel_id, value_sats, output_script, .. } => {
                Some((*temporary_channel_id, invented_funding(*value_sats, output_script)))
            }
            _ => None,
        });
        let (temporary, funding) = funding.expect("a funding request");
        assert_eq!(funding.output[0].value.to_sat(), CAPACITY);
        alice.components.channel_manager.funding_transaction_generated(temporary, bob_id, funding.clone()).expect("funding accepted");
        alice.seen.until("pending at alice", |e| matches!(e, PrivateChannelEvent::Pending { .. })).await;
        bob.seen.until("pending at bob", |e| matches!(e, PrivateChannelEvent::Pending { .. })).await;

        confirm([&alice, &bob], &funding);
        alice.seen.until("ready at alice", |e| matches!(e, PrivateChannelEvent::Ready { counterparty, .. } if *counterparty == bob_id)).await;
        bob.seen.until("ready at bob", |e| matches!(e, PrivateChannelEvent::Ready { counterparty, .. } if *counterparty == alice_id)).await;
        let channel = alice.components.channel_manager.list_usable_channels().pop().expect("usable");
        (alice, bob, channel)
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn two_phones_open_pay_and_cooperatively_close_a_private_channel() {
        let (alice, bob, channel) = opened((0x71, 0x72)).await;
        let bob_id = bob.components.channel_manager.get_our_node_id();
        assert!(channel.channel_type.unwrap().supports_anchors_zero_fee_htlc_tx(), "an anchor channel");
        assert!(!channel.is_announced, "a private channel");

        let params = RouteParameters::from_payment_params_and_value(PaymentParameters::for_keysend(bob_id, 40, false), 20_000_000);
        alice
            .components
            .channel_manager
            .send_spontaneous_payment(None, RecipientOnionFields::spontaneous_empty(), PaymentId([9; 32]), params, Retry::Attempts(0))
            .expect("keysend sent");
        bob.seen.until("bob received", |e| matches!(e, PrivateChannelEvent::Received { amount_msat: 20_000_000, .. })).await;
        alice.seen.until("alice sent", |e| matches!(e, PrivateChannelEvent::Sent { fee_msat: 0, .. })).await;

        alice.components.channel_manager.close_channel(&channel.channel_id, &bob_id).expect("close requested");
        alice.seen.until("closed at alice", |e| matches!(e, PrivateChannelEvent::Closed { .. })).await;
        bob.seen.until("closed at bob", |e| matches!(e, PrivateChannelEvent::Closed { .. })).await;
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn each_revoked_state_leaves_a_sealed_justice_for_the_tower() {
        let (alice, bob, _) = opened((0x91, 0x92)).await;
        let bob_id = bob.components.channel_manager.get_our_node_id();
        for (round, amount) in [(1u8, 20_000_000u64), (2, 30_000_000)] {
            let params = RouteParameters::from_payment_params_and_value(PaymentParameters::for_keysend(bob_id, 40, false), amount);
            alice
                .components
                .channel_manager
                .send_spontaneous_payment(None, RecipientOnionFields::spontaneous_empty(), PaymentId([round; 32]), params, Retry::Attempts(0))
                .expect("keysend sent");
            bob.seen.until("bob received", |e| matches!(e, PrivateChannelEvent::Received { amount_msat, .. } if *amount_msat == amount)).await;
            alice.seen.until("alice sent", |e| matches!(e, PrivateChannelEvent::Sent { .. })).await;
        }
        let deadline = Instant::now() + Duration::from_secs(10);
        let outbox = loop {
            let outbox = alice.components.tower.outbox();
            if !outbox.is_empty() {
                break outbox;
            }
            assert!(Instant::now() < deadline, "no justice transaction was sealed");
            tokio::time::sleep(Duration::from_millis(20)).await;
        };
        for sealed in &outbox {
            let revoked: bitcoin::Txid = sealed.key.parse().expect("keyed by the revoked txid");
            assert_eq!(sealed.hint, crate::tower::tower_hint(&revoked));
            let justice = crate::tower::open_justice(&revoked, &sealed.sealed).expect("opens once the txid is known");
            assert_eq!(justice.output.len(), 1);
            assert_eq!(justice.output[0].script_pubkey, justice_destination(0x91), "the punished funds come to the wallet");
            assert!(justice.input.iter().all(|input| !input.witness.is_empty()), "signed, ready to publish");
        }
        alice.components.tower.uploaded(&outbox[0].key);
        assert_eq!(alice.components.tower.outbox().len(), outbox.len() - 1, "an acknowledged copy leaves the outbox");
        assert!(!bob.components.tower.outbox().is_empty());
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_peers_close_pays_us_where_the_seed_alone_can_sweep() {
        let (alice, bob, channel) = opened((0xa1, 0xa2)).await;
        let bobs = alice
            .components
            .chain_monitor
            .get_monitor(channel.channel_id)
            .expect("alice's monitor")
            .initial_counterparty_commitment_tx()
            .expect("bob's first commitment");
        let bobs = bobs.trust().built_transaction().transaction.clone();
        let alice_keys = crate::seed_recovery::StaticCloseKeys::derive(&[0xa1; 32]);
        let bob_keys = crate::seed_recovery::StaticCloseKeys::derive(&[0xa2; 32]);
        let ours: Vec<_> = bobs.output.iter().filter(|output| alice_keys.owns(&output.script_pubkey)).collect();
        assert_eq!(ours.len(), 1, "Bob's close pays Alice where her seed can sweep");
        assert!(ours[0].value.to_sat() > CAPACITY / 2);
        assert!(bobs.output.iter().all(|output| !bob_keys.owns(&output.script_pubkey)), "Bob holds nothing yet");
        let output = ours[0].clone();
        drop(bob);
        let sweep = alice_keys
            .sweep(&[(OutPoint { txid: bitcoin::Txid::all_zeros(), vout: 0 }, output)], justice_destination(0xa1), 2)
            .expect("Alice sweeps it with her seed");
        assert_eq!(sweep.output[0].script_pubkey, justice_destination(0xa1));
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_force_close_is_fee_bumped_from_the_wallet() {
        let (alice, bob, channel) = opened((0x81, 0x82)).await;
        alice.components.fee_estimator.refresh(BTreeMap::from([(1u16, 80u64)]));
        alice
            .components
            .channel_manager
            .force_close_broadcasting_latest_txn(&channel.channel_id, &bob.components.channel_manager.get_our_node_id(), "peer gone".to_owned())
            .expect("force close");
        alice.seen.until("closed at alice", |e| matches!(e, PrivateChannelEvent::Closed { .. })).await;
        let deadline = Instant::now() + Duration::from_secs(20);
        while alice.wallet.signed.load(Ordering::SeqCst) == 0 {
            assert!(Instant::now() < deadline, "the wallet was never asked to pay for the anchor child");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_channel_nobody_invited_is_refused() {
        let carol = phone(0x73, None);
        let bob = phone(0x74, None);
        join(&carol, &bob).await;
        let bob_id = bob.components.channel_manager.get_our_node_id();
        carol.components.channel_manager.create_channel(bob_id, CAPACITY, 0, 1, None, None).expect("open requested");
        let deadline = Instant::now() + Duration::from_secs(10);
        while !carol.components.channel_manager.list_channels().is_empty() {
            assert!(Instant::now() < deadline, "bob should have refused the channel");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(
            !carol.seen.0.lock().unwrap().iter().any(|e| matches!(e, PrivateChannelEvent::FundingNeeded { .. })),
            "nothing was asked of the wallet"
        );
    }

}
