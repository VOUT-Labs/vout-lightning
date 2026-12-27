
use lightning::ln::chan_utils::get_to_countersigner_keyed_anchor_redeemscript;
use lightning::sign::STATIC_PAYMENT_KEY_COUNT;

use bitcoin::absolute::LockTime;
use bitcoin::bip32::{ChildNumber, Xpriv};
use bitcoin::secp256k1::{Message, PublicKey, Secp256k1, SecretKey};
use bitcoin::sighash::{EcdsaSighashType, SighashCache};
use bitcoin::{Amount, Network, OutPoint, ScriptBuf, Sequence, Transaction, TxIn, TxOut, WPubkeyHash, Witness, transaction};

struct StaticKey {
    secret: SecretKey,
    public: PublicKey,
    anchor_redeem: ScriptBuf,
    anchor: ScriptBuf,
    plain: ScriptBuf,
}

pub struct StaticCloseKeys {
    keys: Vec<StaticKey>,
}

impl StaticCloseKeys {
    pub fn derive(seed: &[u8; 32]) -> Self {
        let secp = Secp256k1::new();
        let master = Xpriv::new_master(Network::Testnet, seed).expect("a 32-byte seed is a valid master key");
        let base = master
            .derive_priv(&secp, &[ChildNumber::Hardened { index: 8 }])
            .expect("hardened derivation from a valid key");
        let keys = (0..u32::from(STATIC_PAYMENT_KEY_COUNT))
            .map(|index| {
                let secret = base
                    .derive_priv(&secp, &[ChildNumber::Hardened { index }])
                    .expect("hardened derivation from a valid key")
                    .private_key;
                let public = PublicKey::from_secret_key(&secp, &secret);
                let anchor_redeem = get_to_countersigner_keyed_anchor_redeemscript(&public);
                StaticKey {
                    secret,
                    public,
                    anchor: anchor_redeem.to_p2wsh(),
                    anchor_redeem,
                    plain: ScriptBuf::new_p2wpkh(&WPubkeyHash::hash(&public.serialize())),
                }
            })
            .collect();
        Self { keys }
    }

    pub fn owns(&self, script: &ScriptBuf) -> bool {
        self.keys.iter().any(|key| key.anchor == *script || key.plain == *script)
    }

    fn key_for(&self, script: &ScriptBuf) -> Option<&StaticKey> {
        self.keys.iter().find(|key| key.anchor == *script || key.plain == *script)
    }

    pub fn sweep(&self, outputs: &[(OutPoint, TxOut)], destination: ScriptBuf, feerate_sat_vb: u64) -> Option<Transaction> {
        let mut transaction = Transaction {
            version: transaction::Version::TWO,
            lock_time: LockTime::ZERO,
            input: outputs
                .iter()
                .map(|(outpoint, _)| TxIn {
                    previous_output: *outpoint,
                    script_sig: ScriptBuf::new(),
                    sequence: Sequence::from_height(1),
                    witness: Witness::new(),
                })
                .collect(),
            output: vec![TxOut { value: Amount::ZERO, script_pubkey: destination }],
        };
        let keys = outputs.iter().map(|(_, output)| self.key_for(&output.script_pubkey)).collect::<Option<Vec<_>>>()?;
        let total: u64 = outputs.iter().map(|(_, output)| output.value.to_sat()).sum();
        let weight = transaction.weight().to_wu() + outputs.len() as u64 * (1 + 1 + 73 + 1 + 37);
        let fee = weight.div_ceil(4).checked_mul(feerate_sat_vb)?;
        let value = total.checked_sub(fee).filter(|value| *value >= 330)?;
        transaction.output[0].value = Amount::from_sat(value);

        let secp = Secp256k1::signing_only();
        let mut witnesses = Vec::with_capacity(outputs.len());
        let mut cache = SighashCache::new(&transaction);
        for (index, ((_, output), key)) in outputs.iter().zip(&keys).enumerate() {
            let anchor = output.script_pubkey == key.anchor;
            let hash = if anchor {
                cache.p2wsh_signature_hash(index, &key.anchor_redeem, output.value, EcdsaSighashType::All).ok()?
            } else {
                cache.p2wpkh_signature_hash(index, &output.script_pubkey, output.value, EcdsaSighashType::All).ok()?
            };
            let signature = bitcoin::ecdsa::Signature::sighash_all(
                secp.sign_ecdsa(&Message::from_digest(hash.to_raw_hash().to_byte_array()), &key.secret),
            );
            witnesses.push(if anchor {
                Witness::from_slice(&[signature.to_vec(), key.anchor_redeem.to_bytes()])
            } else {
                Witness::p2wpkh(&signature, &key.public)
            });
        }
        for (input, witness) in transaction.input.iter_mut().zip(witnesses) {
            input.witness = witness;
        }
        Some(transaction)
    }
}

use bitcoin::hashes::Hash as _;

#[cfg(test)]
mod tests {
    use super::*;
    use lightning::sign::KeysManager;

    #[test]
    fn the_scripts_are_exactly_ldks() {
        let seed = [0x42; 32];
        let ours = StaticCloseKeys::derive(&seed);
        let ldk = KeysManager::new(&seed, 1, 0, true).possible_v2_counterparty_closed_balance_spks(&Secp256k1::new());
        assert_eq!(ldk.len(), ours.keys.len() * 2);
        assert!(ldk.iter().all(|script| ours.owns(script)), "every script LDK may be paid at is one we can sweep");
    }

    #[test]
    fn a_sweep_signs_each_static_output_for_the_wallet() {
        let keys = StaticCloseKeys::derive(&[0x43; 32]);
        let destination = ScriptBuf::new_p2wpkh(&WPubkeyHash::from_byte_array([1; 20]));
        let outputs = [
            (OutPoint { txid: bitcoin::Txid::from_byte_array([2; 32]), vout: 1 }, TxOut {
                value: Amount::from_sat(40_000),
                script_pubkey: keys.keys[7].anchor.clone(),
            }),
            (OutPoint { txid: bitcoin::Txid::from_byte_array([3; 32]), vout: 0 }, TxOut {
                value: Amount::from_sat(10_000),
                script_pubkey: keys.keys[999].plain.clone(),
            }),
        ];
        let sweep = keys.sweep(&outputs, destination.clone(), 2).expect("sweeps");
        assert_eq!(sweep.output[0].script_pubkey, destination);
        assert!(sweep.output[0].value.to_sat() < 50_000 && sweep.output[0].value.to_sat() > 49_000);

        let mut cache = SighashCache::new(&sweep);
        let hash = cache
            .p2wsh_signature_hash(0, &keys.keys[7].anchor_redeem, Amount::from_sat(40_000), EcdsaSighashType::All)
            .unwrap();
        let signature = bitcoin::ecdsa::Signature::from_slice(&sweep.input[0].witness.to_vec()[0]).unwrap();
        Secp256k1::verification_only()
            .verify_ecdsa(&Message::from_digest(hash.to_byte_array()), &signature.signature, &keys.keys[7].public)
            .expect("a valid signature");
        assert_eq!(sweep.input[0].witness.to_vec()[1], keys.keys[7].anchor_redeem.to_bytes());
        assert_eq!(sweep.input[1].witness.len(), 2, "P2WPKH: signature and key");

        let stranger = [(outputs[0].0, TxOut { value: Amount::from_sat(40_000), script_pubkey: destination.clone() })];
        assert!(keys.sweep(&stranger, destination, 2).is_none(), "only our static outputs");
    }
}
