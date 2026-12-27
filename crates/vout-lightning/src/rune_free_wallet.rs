
use std::collections::HashMap;
use std::ops::Deref;
use std::sync::Mutex;

use bitcoin::{OutPoint, Psbt, ScriptBuf, Transaction};
use lightning::events::bump_transaction::Utxo;
use lightning::events::bump_transaction::sync::WalletSourceSync;

use crate::asset_funding::RuneOutputSource;

pub struct RuneFreeWallet<W: Deref>
where
    W::Target: WalletSourceSync,
{
    wallet: W,
    seen: Mutex<HashMap<OutPoint, bool>>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Refreshed {
    pub free: usize,
    pub holding: usize,
    pub unknown: usize,
}

impl<W: Deref> RuneFreeWallet<W>
where
    W::Target: WalletSourceSync,
{
    pub fn new(wallet: W) -> Self {
        Self {
            wallet,
            seen: Mutex::new(HashMap::new()),
        }
    }

    pub async fn refresh(&self, source: &impl RuneOutputSource) -> Result<Refreshed, ()> {
        let coins: Vec<OutPoint> = self
            .wallet
            .list_confirmed_utxos()?
            .into_iter()
            .map(|utxo| utxo.outpoint)
            .collect();
        let unseen: Vec<OutPoint> = {
            let mut seen = self.seen.lock().map_err(|_| ())?;
            seen.retain(|outpoint, _| coins.contains(outpoint));
            coins
                .iter()
                .filter(|outpoint| !seen.contains_key(outpoint))
                .copied()
                .collect()
        };
        let mut answers = Vec::with_capacity(unseen.len());
        for outpoint in unseen {
            if let Ok(Some(output)) = source.output(outpoint).await {
                answers.push((
                    outpoint,
                    output.runes.values().all(|&amount| amount == 0) && output.inscriptions == 0,
                ));
            }
        }

        let mut seen = self.seen.lock().map_err(|_| ())?;
        seen.extend(answers);
        let mut refreshed = Refreshed::default();
        for outpoint in &coins {
            match seen.get(outpoint) {
                Some(true) => refreshed.free += 1,
                Some(false) => refreshed.holding += 1,
                None => refreshed.unknown += 1,
            }
        }
        Ok(refreshed)
    }
}

impl<W: Deref> WalletSourceSync for RuneFreeWallet<W>
where
    W::Target: WalletSourceSync,
{
    fn list_confirmed_utxos(&self) -> Result<Vec<Utxo>, ()> {
        let seen = self.seen.lock().map_err(|_| ())?;
        let mut coins = self.wallet.list_confirmed_utxos()?;
        coins.retain(|utxo| seen.get(&utxo.outpoint) == Some(&true));
        Ok(coins)
    }

    fn get_change_script(&self) -> Result<ScriptBuf, ()> {
        self.wallet.get_change_script()
    }

    fn sign_psbt(&self, psbt: Psbt) -> Result<Transaction, ()> {
        self.wallet.sign_psbt(psbt)
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use bitcoin::hashes::Hash;
    use bitcoin::{Amount, TxOut, Txid};
    use vout_runes::RuneId;

    use super::*;
    use crate::asset_funding::IndexedOutput;

    struct Coins(Mutex<Vec<OutPoint>>);

    impl WalletSourceSync for Coins {
        fn list_confirmed_utxos(&self) -> Result<Vec<Utxo>, ()> {
            let coins = self.0.lock().unwrap();
            Ok(coins
                .iter()
                .map(|&outpoint| Utxo {
                    outpoint,
                    output: TxOut {
                        value: Amount::from_sat(10_000),
                        script_pubkey: ScriptBuf::new(),
                    },
                    satisfaction_weight: 272,
                })
                .collect())
        }

        fn get_change_script(&self) -> Result<ScriptBuf, ()> {
            Ok(ScriptBuf::new())
        }

        fn sign_psbt(&self, _: Psbt) -> Result<Transaction, ()> {
            Err(())
        }
    }

    struct Indexer(Mutex<usize>);

    impl RuneOutputSource for Indexer {
        fn name(&self) -> &str {
            "indexer"
        }

        async fn output(&self, outpoint: OutPoint) -> Result<Option<IndexedOutput>, String> {
            *self.0.lock().unwrap() += 1;
            let output = |runes: &[(RuneId, u128)], inscriptions| {
                Ok(Some(IndexedOutput {
                    runes: runes.iter().copied().collect::<BTreeMap<_, _>>(),
                    inscriptions,
                }))
            };
            let dog = RuneId {
                block: 840_000,
                tx: 3,
            };
            match outpoint.txid.to_byte_array()[0] {
                1 => output(&[], 0),
                2 => output(&[(dog, 5)], 0),
                3 => output(&[], 1),
                4 => Ok(None),
                _ => Err("unreachable".to_owned()),
            }
        }
    }

    fn coin(kind: u8, n: u8) -> OutPoint {
        let mut txid = [n; 32];
        txid[0] = kind;
        OutPoint {
            txid: Txid::from_byte_array(txid),
            vout: 0,
        }
    }

    fn listed(wallet: &RuneFreeWallet<&Coins>) -> Vec<OutPoint> {
        let coins = wallet.list_confirmed_utxos().unwrap();
        coins.into_iter().map(|utxo| utxo.outpoint).collect()
    }

    #[tokio::test]
    async fn only_coins_seen_holding_nothing_are_offered() {
        let all = vec![coin(1, 1), coin(2, 1), coin(3, 1), coin(4, 1), coin(5, 1)];
        let coins = Coins(Mutex::new(all));
        let wallet = RuneFreeWallet::new(&coins);
        assert!(
            listed(&wallet).is_empty(),
            "nothing before the first refresh"
        );

        let indexer = Indexer(Mutex::new(0));
        let refreshed = wallet.refresh(&indexer).await.unwrap();
        assert_eq!(
            refreshed,
            Refreshed {
                free: 1,
                holding: 2,
                unknown: 2
            }
        );
        assert_eq!(listed(&wallet), vec![coin(1, 1)]);
        assert_eq!(wallet.get_change_script(), Ok(ScriptBuf::new()));
    }

    #[tokio::test]
    async fn answers_are_kept_until_the_coin_is_spent_and_new_coins_are_asked_about() {
        let coins = Coins(Mutex::new(vec![coin(1, 1), coin(2, 1), coin(4, 1)]));
        let wallet = RuneFreeWallet::new(&coins);
        let indexer = Indexer(Mutex::new(0));
        wallet.refresh(&indexer).await.unwrap();
        assert_eq!(*indexer.0.lock().unwrap(), 3);

        coins.0.lock().unwrap().push(coin(1, 2));
        wallet.refresh(&indexer).await.unwrap();
        assert_eq!(*indexer.0.lock().unwrap(), 5);
        assert_eq!(listed(&wallet), vec![coin(1, 1), coin(1, 2)]);

        coins
            .0
            .lock()
            .unwrap()
            .retain(|outpoint| *outpoint != coin(1, 1));
        wallet.refresh(&indexer).await.unwrap();
        assert_eq!(wallet.seen.lock().unwrap().len(), 2);
        assert_eq!(listed(&wallet), vec![coin(1, 2)]);
    }
}
