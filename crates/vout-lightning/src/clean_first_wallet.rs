
use std::ops::Deref;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use bitcoin::{Psbt, ScriptBuf, Transaction, TxOut};
use lightning::chain::ClaimId;
use lightning::events::bump_transaction::sync::{
    CoinSelectionSourceSync, WalletSourceSync, WalletSync,
};
use lightning::events::bump_transaction::{CoinSelection, Input, Utxo};
use lightning::util::logger::Logger;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CoinsUnavailable;

pub trait CleanCoinSource: WalletSourceSync {
    fn list_clean_confirmed_utxos(&self) -> Result<Vec<Utxo>, CoinsUnavailable>;
}

struct CleanFirstView<W> {
    wallet: Arc<W>,
    clean_only: AtomicBool,
}

impl<W: CleanCoinSource> WalletSourceSync for CleanFirstView<W> {
    fn list_confirmed_utxos(&self) -> Result<Vec<Utxo>, ()> {
        if self.clean_only.load(Ordering::SeqCst) {
            self.wallet
                .list_clean_confirmed_utxos()
                .map_err(|CoinsUnavailable| ())
        } else {
            self.wallet.list_confirmed_utxos()
        }
    }

    fn get_change_script(&self) -> Result<ScriptBuf, ()> {
        self.wallet.get_change_script()
    }

    fn sign_psbt(&self, psbt: Psbt) -> Result<Transaction, ()> {
        self.wallet.sign_psbt(psbt)
    }
}

pub struct CleanFirstWallet<W, L>
where
    W: CleanCoinSource + Send + Sync,
    L: Deref + Send + Sync,
    L::Target: Logger + Send + Sync,
{
    view: Arc<CleanFirstView<W>>,
    wallet: WalletSync<Arc<CleanFirstView<W>>, L>,
    selecting: Mutex<()>,
}

impl<W, L> CleanFirstWallet<W, L>
where
    W: CleanCoinSource + Send + Sync,
    L: Deref + Send + Sync,
    L::Target: Logger + Send + Sync,
{
    pub fn new(wallet: Arc<W>, logger: L) -> Self {
        let view = Arc::new(CleanFirstView {
            wallet,
            clean_only: AtomicBool::new(false),
        });
        Self {
            wallet: WalletSync::new(view.clone(), logger),
            view,
            selecting: Mutex::new(()),
        }
    }

    fn select(
        &self,
        clean_only: bool,
        claim_id: ClaimId,
        must_spend: Vec<Input>,
        must_pay_to: &[TxOut],
        target_feerate_sat_per_1000_weight: u32,
        max_tx_weight: u64,
    ) -> Result<CoinSelection, ()> {
        self.view.clean_only.store(clean_only, Ordering::SeqCst);
        let selection = self.wallet.select_confirmed_utxos(
            claim_id,
            must_spend,
            must_pay_to,
            target_feerate_sat_per_1000_weight,
            max_tx_weight,
        );
        self.view.clean_only.store(false, Ordering::SeqCst);
        selection
    }
}

impl<W, L> CoinSelectionSourceSync for CleanFirstWallet<W, L>
where
    W: CleanCoinSource + Send + Sync,
    L: Deref + Send + Sync,
    L::Target: Logger + Send + Sync,
{
    fn select_confirmed_utxos(
        &self,
        claim_id: ClaimId,
        must_spend: Vec<Input>,
        must_pay_to: &[TxOut],
        target_feerate_sat_per_1000_weight: u32,
        max_tx_weight: u64,
    ) -> Result<CoinSelection, ()> {
        let _selecting = self.selecting.lock().map_err(|_| ())?;
        self.select(
            true,
            claim_id,
            must_spend.clone(),
            must_pay_to,
            target_feerate_sat_per_1000_weight,
            max_tx_weight,
        )
        .or_else(|()| {
            self.select(
                false,
                claim_id,
                must_spend,
                must_pay_to,
                target_feerate_sat_per_1000_weight,
                max_tx_weight,
            )
        })
    }

    fn sign_psbt(&self, psbt: Psbt) -> Result<Transaction, ()> {
        self.wallet.sign_psbt(psbt)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bitcoin::hashes::Hash;
    use bitcoin::{Amount, OutPoint, WPubkeyHash};

    use crate::StderrLogger;

    struct TwoCoins {
        clean_sats: u64,
    }

    fn coin(byte: u8, sats: u64) -> Utxo {
        let outpoint = OutPoint {
            txid: bitcoin::Txid::from_byte_array([byte; 32]),
            vout: 0,
        };
        Utxo::new_v0_p2wpkh(
            outpoint,
            Amount::from_sat(sats),
            &WPubkeyHash::from_byte_array([byte; 20]),
        )
    }

    impl WalletSourceSync for TwoCoins {
        fn list_confirmed_utxos(&self) -> Result<Vec<Utxo>, ()> {
            Ok(vec![coin(1, self.clean_sats), coin(2, 500_000)])
        }
        fn get_change_script(&self) -> Result<ScriptBuf, ()> {
            Ok(ScriptBuf::new_p2wpkh(&WPubkeyHash::from_byte_array(
                [9; 20],
            )))
        }
        fn sign_psbt(&self, psbt: Psbt) -> Result<Transaction, ()> {
            Ok(psbt.unsigned_tx)
        }
    }

    impl CleanCoinSource for TwoCoins {
        fn list_clean_confirmed_utxos(&self) -> Result<Vec<Utxo>, CoinsUnavailable> {
            Ok(vec![coin(1, self.clean_sats)])
        }
    }

    fn selected(clean_sats: u64, target_sats: u64) -> Vec<OutPoint> {
        let wallet = CleanFirstWallet::new(
            Arc::new(TwoCoins { clean_sats }),
            Arc::new(StderrLogger::new()),
        );
        let pay = TxOut {
            value: Amount::from_sat(target_sats),
            script_pubkey: ScriptBuf::new_p2wpkh(&WPubkeyHash::from_byte_array([7; 20])),
        };
        wallet
            .select_confirmed_utxos(ClaimId([5; 32]), Vec::new(), &[pay], 1_000, 400_000)
            .unwrap()
            .confirmed_utxos
            .into_iter()
            .map(|utxo| utxo.outpoint)
            .collect()
    }

    #[test]
    fn a_fee_is_paid_from_clean_coins_while_they_cover_it() {
        assert_eq!(selected(200_000, 50_000), vec![coin(1, 200_000).outpoint]);
    }

    #[test]
    fn a_coin_carrying_assets_pays_only_when_clean_coins_fall_short() {
        assert!(selected(20_000, 300_000).contains(&coin(2, 500_000).outpoint));
    }
}
