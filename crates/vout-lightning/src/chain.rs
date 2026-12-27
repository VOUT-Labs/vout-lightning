
use lightning::chain::chaininterface::{
    BroadcasterInterface, ConfirmationTarget, FEERATE_FLOOR_SATS_PER_KW, FeeEstimator,
};

use bitcoin::Transaction;

use std::collections::BTreeMap;
use std::sync::RwLock;

const SATS_PER_KW_PER_SAT_PER_VB: u64 = 250;

mod target {
    pub const MAXIMUM: u16 = 1;
    pub const URGENT_SWEEP: u16 = 3;
    pub const CHANNEL: u16 = 6;
    pub const CLOSE_MINIMUM: u16 = 144;
    pub const LONG_TERM: u16 = 1008;
}

pub struct SnapshotFeeEstimator {
    estimates: RwLock<BTreeMap<u16, u64>>,
}

impl SnapshotFeeEstimator {
    pub fn empty() -> Self {
        Self {
            estimates: RwLock::new(BTreeMap::new()),
        }
    }

    pub fn refresh(&self, estimates: BTreeMap<u16, u64>) {
        if let Ok(mut held) = self.estimates.write() {
            *held = estimates;
        }
    }

    pub fn is_ready(&self) -> bool {
        self.estimates
            .read()
            .map(|e| !e.is_empty())
            .unwrap_or(false)
    }

    fn sat_per_vb(&self, blocks: u16) -> Option<u64> {
        let estimates = self.estimates.read().ok()?;
        estimates
            .range(..=blocks)
            .next_back()
            .or_else(|| estimates.iter().next())
            .map(|(_, rate)| *rate)
            .filter(|rate| *rate > 0)
    }

    fn sat_per_kw(&self, blocks: u16) -> u32 {
        let rate = self
            .sat_per_vb(blocks)
            .map(|sat_vb| sat_vb.saturating_mul(SATS_PER_KW_PER_SAT_PER_VB))
            .unwrap_or(0);
        u32::try_from(rate)
            .unwrap_or(u32::MAX)
            .max(FEERATE_FLOOR_SATS_PER_KW)
    }
}

impl FeeEstimator for SnapshotFeeEstimator {
    fn get_est_sat_per_1000_weight(&self, confirmation_target: ConfirmationTarget) -> u32 {
        match confirmation_target {
            ConfirmationTarget::MaximumFeeEstimate => {
                self.sat_per_kw(target::MAXIMUM).saturating_add(2_000)
            }
            ConfirmationTarget::UrgentOnChainSweep => self.sat_per_kw(target::URGENT_SWEEP),
            ConfirmationTarget::OutputSpendingFee => self.sat_per_kw(target::CHANNEL),
            ConfirmationTarget::AnchorChannelFee
            | ConfirmationTarget::MinAllowedAnchorChannelRemoteFee => {
                self.sat_per_kw(target::LONG_TERM)
            }
            ConfirmationTarget::NonAnchorChannelFee => self.sat_per_kw(target::CHANNEL),
            ConfirmationTarget::MinAllowedNonAnchorChannelRemoteFee => self
                .sat_per_kw(target::LONG_TERM)
                .saturating_sub(SATS_PER_KW_PER_SAT_PER_VB as u32)
                .max(FEERATE_FLOOR_SATS_PER_KW),
            ConfirmationTarget::ChannelCloseMinimum => self.sat_per_kw(target::CLOSE_MINIMUM),
        }
    }
}

pub trait RawTransactionSink: Send + Sync {
    fn publish(&self, raw_transaction: &[u8]) -> Result<(), String>;

    fn publish_package(&self, raw_transactions: &[Vec<u8>]) -> Result<(), String> {
        let errors: Vec<String> = raw_transactions
            .iter()
            .filter_map(|raw| self.publish(raw).err())
            .collect();
        if errors.is_empty() {
            Ok(())
        } else {
            Err(errors.join("; "))
        }
    }
}

pub struct UnattendedBroadcaster<S> {
    sink: S,
}

impl<S> UnattendedBroadcaster<S> {
    pub fn new(sink: S) -> Self {
        Self { sink }
    }
}

impl<S: RawTransactionSink> BroadcasterInterface for UnattendedBroadcaster<S> {
    fn broadcast_transactions(&self, txs: &[&Transaction]) {
        let txids = txs
            .iter()
            .map(|tx| tx.compute_txid().to_string())
            .collect::<Vec<_>>()
            .join(",");
        let published = match txs {
            [] => return,
            [tx] => self
                .sink
                .publish(&bitcoin::consensus::encode::serialize(tx)),
            _ => self.sink.publish_package(
                &txs.iter()
                    .map(|tx| bitcoin::consensus::encode::serialize(tx))
                    .collect::<Vec<_>>(),
            ),
        };
        match published {
            Err(error) => eprintln!("VOUT_RGB_LN stage=broadcast_failed txid={txids} {error}"),
            Ok(()) => eprintln!("VOUT_RGB_LN stage=broadcast txid={txids}"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn estimates() -> BTreeMap<u16, u64> {
        BTreeMap::from([(1, 40), (2, 30), (3, 20), (6, 10), (144, 2), (1008, 1)])
    }

    fn ready() -> SnapshotFeeEstimator {
        let estimator = SnapshotFeeEstimator::empty();
        estimator.refresh(estimates());
        estimator
    }

    #[test]
    fn an_estimator_with_no_snapshot_answers_the_floor() {
        let estimator = SnapshotFeeEstimator::empty();
        assert!(!estimator.is_ready());
        for target in [
            ConfirmationTarget::UrgentOnChainSweep,
            ConfirmationTarget::AnchorChannelFee,
            ConfirmationTarget::ChannelCloseMinimum,
            ConfirmationTarget::NonAnchorChannelFee,
            ConfirmationTarget::OutputSpendingFee,
            ConfirmationTarget::MinAllowedAnchorChannelRemoteFee,
            ConfirmationTarget::MinAllowedNonAnchorChannelRemoteFee,
        ] {
            assert_eq!(
                estimator.get_est_sat_per_1000_weight(target),
                FEERATE_FLOOR_SATS_PER_KW,
                "{target:?}"
            );
        }
    }

    #[test]
    fn urgency_orders_the_targets() {
        let estimator = ready();
        let at = |t| estimator.get_est_sat_per_1000_weight(t);

        assert!(
            at(ConfirmationTarget::MaximumFeeEstimate) > at(ConfirmationTarget::UrgentOnChainSweep)
        );
        assert!(
            at(ConfirmationTarget::UrgentOnChainSweep)
                > at(ConfirmationTarget::NonAnchorChannelFee)
        );
        assert!(
            at(ConfirmationTarget::NonAnchorChannelFee)
                > at(ConfirmationTarget::ChannelCloseMinimum)
        );
        assert!(
            at(ConfirmationTarget::ChannelCloseMinimum) > at(ConfirmationTarget::AnchorChannelFee)
        );

        assert_eq!(at(ConfirmationTarget::UrgentOnChainSweep), 20 * 250);
        assert_eq!(
            at(ConfirmationTarget::AnchorChannelFee),
            250.max(FEERATE_FLOOR_SATS_PER_KW)
        );
    }

    #[test]
    fn what_we_allow_a_counterparty_brackets_what_we_would_pay() {
        let estimator = ready();
        let maximum = estimator.get_est_sat_per_1000_weight(ConfirmationTarget::MaximumFeeEstimate);
        let anchor_minimum = estimator
            .get_est_sat_per_1000_weight(ConfirmationTarget::MinAllowedAnchorChannelRemoteFee);
        let non_anchor_minimum = estimator
            .get_est_sat_per_1000_weight(ConfirmationTarget::MinAllowedNonAnchorChannelRemoteFee);

        assert!(
            maximum
                > estimator.get_est_sat_per_1000_weight(ConfirmationTarget::NonAnchorChannelFee)
        );
        assert!(
            anchor_minimum
                <= estimator.get_est_sat_per_1000_weight(ConfirmationTarget::AnchorChannelFee)
        );
        assert!(non_anchor_minimum <= anchor_minimum);
        assert!(non_anchor_minimum >= FEERATE_FLOOR_SATS_PER_KW);
    }

    #[test]
    fn a_missing_block_target_takes_the_nearest_more_urgent_one() {
        let estimator = SnapshotFeeEstimator::empty();
        estimator.refresh(BTreeMap::from([(1, 40), (10, 5)]));
        assert_eq!(
            estimator.get_est_sat_per_1000_weight(ConfirmationTarget::NonAnchorChannelFee),
            40 * 250
        );
        assert_eq!(
            estimator.get_est_sat_per_1000_weight(ConfirmationTarget::AnchorChannelFee),
            5 * 250
        );
    }

    #[test]
    fn a_target_below_every_key_still_answers() {
        let estimator = SnapshotFeeEstimator::empty();
        estimator.refresh(BTreeMap::from([(144, 7), (1008, 3)]));
        assert_eq!(
            estimator.get_est_sat_per_1000_weight(ConfirmationTarget::UrgentOnChainSweep),
            7 * 250,
            "the most urgent rate on offer, not the floor"
        );
    }

    #[test]
    fn every_transaction_reaches_the_sink() {
        use std::sync::Mutex;
        struct Recording(Mutex<Vec<usize>>);
        impl RawTransactionSink for Recording {
            fn publish(&self, raw: &[u8]) -> Result<(), String> {
                self.0.lock().unwrap().push(raw.len());
                Ok(())
            }
        }
        let sink = Recording(Mutex::new(Vec::new()));
        let broadcaster = UnattendedBroadcaster::new(sink);
        let tx = |lock_time: u32| bitcoin::Transaction {
            version: bitcoin::transaction::Version::TWO,
            lock_time: bitcoin::absolute::LockTime::from_consensus(lock_time),
            input: Vec::new(),
            output: Vec::new(),
        };
        let (parent, child) = (tx(1), tx(2));
        broadcaster.broadcast_transactions(&[&parent, &child]);
        assert_eq!(broadcaster.sink.0.lock().unwrap().len(), 2);
    }

    #[test]
    fn a_refused_transaction_does_not_stop_the_rest() {
        use std::sync::Mutex;
        struct Failing(Mutex<usize>);
        impl RawTransactionSink for Failing {
            fn publish(&self, _raw: &[u8]) -> Result<(), String> {
                let mut seen = self.0.lock().unwrap();
                *seen += 1;
                if *seen == 1 {
                    Err("txn-mempool-conflict".into())
                } else {
                    Ok(())
                }
            }
        }
        let broadcaster = UnattendedBroadcaster::new(Failing(Mutex::new(0)));
        let tx = bitcoin::Transaction {
            version: bitcoin::transaction::Version::TWO,
            lock_time: bitcoin::absolute::LockTime::ZERO,
            input: Vec::new(),
            output: Vec::new(),
        };
        broadcaster.broadcast_transactions(&[&tx, &tx]);
        assert_eq!(*broadcaster.sink.0.lock().unwrap(), 2);
    }

    #[test]
    fn a_package_reaches_a_package_sink_whole() {
        use std::sync::Mutex;
        #[derive(Default)]
        struct Packages {
            single: Mutex<usize>,
            packages: Mutex<Vec<usize>>,
        }
        impl RawTransactionSink for Packages {
            fn publish(&self, _raw: &[u8]) -> Result<(), String> {
                *self.single.lock().unwrap() += 1;
                Ok(())
            }
            fn publish_package(&self, raw: &[Vec<u8>]) -> Result<(), String> {
                self.packages.lock().unwrap().push(raw.len());
                Ok(())
            }
        }
        let broadcaster = UnattendedBroadcaster::new(Packages::default());
        let tx = |lock_time: u32| bitcoin::Transaction {
            version: bitcoin::transaction::Version(3),
            lock_time: bitcoin::absolute::LockTime::from_consensus(lock_time),
            input: Vec::new(),
            output: Vec::new(),
        };
        let (parent, child) = (tx(1), tx(2));
        broadcaster.broadcast_transactions(&[&child, &parent]);
        assert_eq!(*broadcaster.sink.packages.lock().unwrap(), vec![2]);
        assert_eq!(*broadcaster.sink.single.lock().unwrap(), 0);
        broadcaster.broadcast_transactions(&[&parent]);
        assert_eq!(
            *broadcaster.sink.single.lock().unwrap(),
            1,
            "one transaction is not a package"
        );
    }
}
