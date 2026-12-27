use super::*;
use bpstd::ConsensusEncode;

#[derive(serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct HolderRecovery {
    fee_source: String,
    fee_prevout: String,
    fee_terminal: String,
    change_index: Option<u32>,
}

impl HolderRecovery {
    fn prevout(&self) -> Result<bitcoin::TxOut, RgbAdapterError> {
        let bytes =
            Vec::<u8>::from_hex(&self.fee_prevout).map_err(|_| RgbAdapterError::InvalidRequest)?;
        bitcoin::consensus::deserialize(&bytes).map_err(|_| RgbAdapterError::InvalidRequest)
    }

    fn terminal(&self) -> Result<Terminal, RgbAdapterError> {
        Terminal::from_str(&self.fee_terminal).map_err(|_| RgbAdapterError::InvalidRequest)
    }
}

pub struct LightningRecoveryKey {
    account: bitcoin::bip32::Xpriv,
    secp: bitcoin::secp256k1::Secp256k1<bitcoin::secp256k1::All>,
}

impl LightningRecoveryKey {
    pub fn from_mnemonic(mnemonic: &str, network: WalletNetwork) -> Result<Self, RgbAdapterError> {
        let parsed =
            bip39::Mnemonic::from_str(mnemonic).map_err(|_| RgbAdapterError::InvalidRequest)?;
        let seed = zeroize::Zeroizing::new(parsed.to_seed(""));
        let kind = match network {
            WalletNetwork::FractalMainnet => return Err(RgbAdapterError::NetworkMismatch),
            WalletNetwork::Mainnet => bitcoin::NetworkKind::Main,
            WalletNetwork::Testnet4 | WalletNetwork::Regtest => bitcoin::NetworkKind::Test,
        };
        let master = bitcoin::bip32::Xpriv::new_master(kind, &*seed)
            .map_err(|_| RgbAdapterError::InvalidRequest)?;
        let path = rgb_bip86_path(network)?
            .iter()
            .map(|step| bitcoin::bip32::ChildNumber::from_hardened_idx(step.child_number()))
            .collect::<Result<Vec<_>, _>>()
            .map_err(|_| RgbAdapterError::InvalidRequest)?;
        let secp = bitcoin::secp256k1::Secp256k1::new();
        let account = master
            .derive_priv(&secp, &path)
            .map_err(|_| RgbAdapterError::InvalidRequest)?;
        Ok(Self { account, secp })
    }

    fn keypair(&self, terminal: Terminal) -> Result<bitcoin::secp256k1::Keypair, RgbAdapterError> {
        let path = [
            bitcoin::bip32::ChildNumber::from_normal_idx(NormalIndex::from(terminal.keychain).child_number()),
            bitcoin::bip32::ChildNumber::from_normal_idx(terminal.index.child_number()),
        ]
        .into_iter()
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| RgbAdapterError::InvalidRequest)?;
        let child = self
            .account
            .derive_priv(&self.secp, &path)
            .map_err(|_| RgbAdapterError::SigningUnavailable)?;
        Ok(child.to_keypair(&self.secp))
    }

    fn script_at(&self, terminal: Terminal) -> Result<bitcoin::ScriptBuf, RgbAdapterError> {
        let (internal, _) = self.keypair(terminal)?.x_only_public_key();
        Ok(bitcoin::ScriptBuf::new_p2tr(&self.secp, internal, None))
    }

    pub(crate) fn sign_input(
        &self,
        tx: &mut bitcoin::Transaction,
        prevouts: &[bitcoin::TxOut],
        index: usize,
        terminal: Terminal,
    ) -> Result<(), RgbAdapterError> {
        use bitcoin::hashes::Hash as _;
        use bitcoin::key::TapTweak as _;
        let owned = prevouts.get(index).ok_or(RgbAdapterError::InvalidRequest)?;
        if self.script_at(terminal)? != owned.script_pubkey {
            return Err(RgbAdapterError::SigningUnavailable);
        }
        let digest = bitcoin::sighash::SighashCache::new(&*tx)
            .taproot_key_spend_signature_hash(
                index,
                &bitcoin::sighash::Prevouts::All(prevouts),
                bitcoin::TapSighashType::Default,
            )
            .map_err(|_| RgbAdapterError::SigningUnavailable)?;
        let tweaked = self
            .keypair(terminal)?
            .tap_tweak(&self.secp, None)
            .to_keypair();
        let signature = self.secp.sign_schnorr_no_aux_rand(
            &bitcoin::secp256k1::Message::from_digest(digest.to_byte_array()),
            &tweaked,
        );
        tx.input[index].witness = bitcoin::Witness::p2tr_key_spend(&bitcoin::taproot::Signature {
            signature,
            sighash_type: bitcoin::TapSighashType::Default,
        });
        Ok(())
    }
}

impl PinnedRgbAdapter {
    pub fn attach_lightning_recovery_key(
        &mut self,
        key: LightningRecoveryKey,
    ) -> Result<(), RgbAdapterError> {
        self.require_lightning_recovery_network()?;
        if key.script_at(first_receive())? != self.first_receive_script()? {
            return Err(RgbAdapterError::InvalidRequest);
        }
        self.lightning_recovery_key = Some(key);
        Ok(())
    }

    pub fn lightning_holder_fee_candidate(
        &self,
        min_sats: u64,
    ) -> Result<(bitcoin::OutPoint, bitcoin::TxOut), RgbAdapterError> {
        self.lightning_fee_coins()?
            .into_iter()
            .find(|(_, output)| output.value.to_sat() >= min_sats)
            .ok_or(RgbAdapterError::InsufficientFunds)
    }

    pub fn lightning_fee_coins(
        &self,
    ) -> Result<Vec<(bitcoin::OutPoint, bitcoin::TxOut)>, RgbAdapterError> {
        self.require_lightning_recovery_network()?;
        let mut coins = Vec::new();
        for coin in self.runtime.wallet.utxos() {
            let source = bitcoin::OutPoint::from_str(&coin.to_string())
                .map_err(|_| RgbAdapterError::StateFailure)?;
            match self.fee_coin(source) {
                Ok((previous, _)) => coins.push((source, previous)),
                Err(RgbAdapterError::InvalidRequest) => continue,
                Err(error) => return Err(error),
            }
        }
        Ok(coins)
    }

    pub(crate) fn fee_coin(
        &self,
        coin: bitcoin::OutPoint,
    ) -> Result<(bitcoin::TxOut, Terminal), RgbAdapterError> {
        if path_entry_exists(&self.recovery_directory()?.join(fee_key(coin)))? {
            return Err(RgbAdapterError::InvalidRequest);
        }
        self.holder_fee_authority(coin)
    }

    pub(crate) fn first_receive_script(&self) -> Result<bitcoin::ScriptBuf, RgbAdapterError> {
        let first = first_receive();
        let script = self
            .runtime
            .wallet
            .descriptor()
            .derive(first.keychain, first.index)
            .next()
            .ok_or(RgbAdapterError::StateFailure)?
            .to_script_pubkey();
        Ok(bitcoin::ScriptBuf::from_bytes(script.as_slice().to_vec()))
    }

    pub fn prepare_lightning_holder_htlc_anchor(
        &self,
        source: bitcoin::OutPoint,
        bare: &bitcoin::Transaction,
        delayed_output: &bitcoin::TxOut,
        change_index: Option<u32>,
    ) -> Result<[u8; 32], RgbAdapterError> {
        self.require_lightning_recovery_network()?;
        if self.saved_lightning_sweep(source)?.is_some() {
            return Err(RgbAdapterError::InvalidRequest);
        }
        if let Some((prior, _, prior_change)) = self.prepared_lightning_holder_htlc(source)? {
            let mut expected = prior.clone();
            let anchor = expected.output.remove(1);
            if expected != *bare
                || prior_change != change_index
                || expected.output[0] != *delayed_output
            {
                return Err(RgbAdapterError::InvalidRequest);
            }
            return anchor.script_pubkey.as_bytes()[2..]
                .try_into()
                .map_err(|_| RgbAdapterError::InvalidRequest);
        }
        if bare.input.len() != 2 || bare.output.first() != Some(delayed_output) {
            return Err(RgbAdapterError::InvalidRequest);
        }
        let parent = self.read_lightning_transition(source.txid)?;
        let parent_tx = parent.transaction()?;
        let contract =
            ContractId::new(&parent.contract).map_err(|_| RgbAdapterError::InvalidRequest)?;
        if !self.has_lightning_witness(&contract, source.txid)?
            || parent_tx
                .output
                .get(source.vout as usize)
                .map(|output| output.value)
                != Some(delayed_output.value)
        {
            return Err(RgbAdapterError::InvalidRequest);
        }
        self.verify_lightning_confirmation(&parent_tx)?;
        self.holder_confirmed_unspent(source)?;
        let amount = parent
            .outputs
            .iter()
            .find(|output| output.vout == source.vout)
            .ok_or(RgbAdapterError::InvalidRequest)?
            .amount;
        let fee_source = bare.input[1].previous_output;
        let (fee_prevout, terminal) = self.holder_fee_authority(fee_source)?;
        let funding = source.to_string();
        let outputs = [RgbCommitmentOutput { vout: 0, amount }];
        let request = RgbCommitmentAnchorRequest {
            contract,
            precision: parent.precision,
            funding_outpoint: &funding,
            channel_amount: amount,
            commitment: bare,
            anchor_vout: 1,
            outputs: &outputs,
        };
        let index = validate_lightning_shape(&request, LightningTransactionKind::HolderHtlc)?;
        let anchor = self.lightning_anchor_with_validated_shape(&request, index)?;
        let mut tx = bare.clone();
        tx.output.insert(
            1,
            bitcoin::TxOut {
                value: bitcoin::Amount::ZERO,
                script_pubkey: bitcoin::ScriptBuf::new_op_return(anchor),
            },
        );
        let record = RecordedTransition {
            version: 1,
            network: self.network.as_str().to_owned(),
            contract: parent.contract,
            precision: parent.precision,
            funding,
            amount,
            transaction: bitcoin::consensus::encode::serialize_hex(&tx),
            anchor_vout: 1,
            outputs: outputs.to_vec(),
            destination_index: None,
            holder: Some(HolderRecovery {
                fee_source: fee_source.to_string(),
                fee_prevout: bitcoin::consensus::encode::serialize_hex(&fee_prevout),
                fee_terminal: terminal.to_string(),
                change_index,
            }),
            htlc_of: None,
        };
        self.validate_holder_record(&record)?;
        self.publish_holder_plan(source, &record)?;
        Ok(anchor)
    }

    pub fn prepared_lightning_holder_htlc(
        &self,
        source: bitcoin::OutPoint,
    ) -> Result<Option<(bitcoin::Transaction, bitcoin::TxOut, Option<u32>)>, RgbAdapterError> {
        self.require_lightning_recovery_network()?;
        let path = self.data_dir.join(JOURNAL).join(plan_key(source));
        if !path_entry_exists(&path)? {
            return Ok(None);
        }
        let record: RecordedTransition = serde_json::from_slice(&read_record(&path)?)
            .map_err(|_| RgbAdapterError::StateFailure)?;
        if record.funding != source.to_string() {
            return Err(RgbAdapterError::InvalidRequest);
        }
        self.validate_holder_record(&record)?;
        self.publish_holder_plan(source, &record)?;
        let holder = record
            .holder
            .as_ref()
            .ok_or(RgbAdapterError::InvalidRequest)?;
        Ok(Some((
            record.transaction()?,
            holder.prevout()?,
            holder.change_index,
        )))
    }

    fn publish_holder_plan(
        &self,
        source: bitcoin::OutPoint,
        record: &RecordedTransition,
    ) -> Result<(), RgbAdapterError> {
        let bytes = serde_json::to_vec(record).map_err(|_| RgbAdapterError::StateFailure)?;
        let root = self.recovery_directory()?;
        let holder = record
            .holder
            .as_ref()
            .ok_or(RgbAdapterError::InvalidRequest)?;
        let fee_source = bitcoin::OutPoint::from_str(&holder.fee_source)
            .map_err(|_| RgbAdapterError::InvalidRequest)?;
        let fee_path = root.join(fee_key(fee_source));
        if path_entry_exists(&fee_path)? && read_record(&fee_path)? != bytes {
            return Err(RgbAdapterError::StateFailure);
        }
        write_immutable(&root, &plan_key(source), &bytes)?;
        write_immutable(&root, &fee_key(fee_source), &bytes)?;
        write_immutable(
            &root,
            &format!("tx-{}.json", record.transaction()?.compute_txid()),
            &bytes,
        )
    }

    fn holder_fee_to_sign(
        &self,
        source: bitcoin::OutPoint,
        tx: &bitcoin::Transaction,
    ) -> Result<(bitcoin::TxOut, bitcoin::TxOut, Terminal), RgbAdapterError> {
        self.require_lightning_recovery_network()?;
        let record = self.read_lightning_transition(tx.compute_txid())?;
        self.validate_holder_record(&record)?;
        if record.funding != source.to_string()
            || tx.input[0].witness.is_empty()
            || !tx.input[1].witness.is_empty()
        {
            return Err(RgbAdapterError::InvalidRequest);
        }
        validate_observed_lightning(&record.request(&record.bare()?)?, tx, record.kind())?;
        self.publish_holder_plan(source, &record)?;
        let holder = record
            .holder
            .as_ref()
            .ok_or(RgbAdapterError::InvalidRequest)?;
        let (fee_prevout, terminal) = self.holder_fee_authority(tx.input[1].previous_output)?;
        if fee_prevout != holder.prevout()? || terminal != holder.terminal()? {
            return Err(RgbAdapterError::InvalidRequest);
        }
        self.holder_confirmed_unspent(source)?;
        let parent = self.read_lightning_transition(source.txid)?.transaction()?;
        let source_prevout = parent
            .output
            .get(source.vout as usize)
            .ok_or(RgbAdapterError::InvalidRequest)?;
        Ok((source_prevout.clone(), fee_prevout, terminal))
    }

    pub fn sign_lightning_holder_fee_input(
        &self,
        source: bitcoin::OutPoint,
        tx: &mut bitcoin::Transaction,
    ) -> Result<(), RgbAdapterError> {
        let (source_prevout, fee_prevout, terminal) = self.holder_fee_to_sign(source, tx)?;
        self.sign_owned_input(tx, &[source_prevout, fee_prevout], 1, terminal)
    }

    pub(crate) fn sign_owned_input(
        &self,
        tx: &mut bitcoin::Transaction,
        prevouts: &[bitcoin::TxOut],
        index: usize,
        terminal: Terminal,
    ) -> Result<(), RgbAdapterError> {
        if prevouts.len() != tx.input.len() {
            return Err(RgbAdapterError::InvalidRequest);
        }
        let Some(account) = self.signing_account.as_ref() else {
            let key = self
                .lightning_recovery_key
                .as_ref()
                .ok_or(RgbAdapterError::SigningUnavailable)?;
            return key.sign_input(tx, prevouts, index, terminal);
        };
        let mut unsigned = tx.clone();
        for input in &mut unsigned.input {
            input.witness.clear();
        }
        let mut bitcoin_psbt = bitcoin::Psbt::from_unsigned_tx(unsigned)
            .map_err(|_| RgbAdapterError::InvalidRequest)?;
        for (input, prevout) in bitcoin_psbt.inputs.iter_mut().zip(prevouts) {
            input.witness_utxo = Some(prevout.clone());
        }
        let mut psbt = bpstd::Psbt::deserialize(bitcoin_psbt.serialize())
            .map_err(|_| RgbAdapterError::InvalidRequest)?;
        let descriptor = self.runtime.wallet.descriptor();
        let script = descriptor
            .derive(terminal.keychain, terminal.index)
            .next()
            .ok_or(RgbAdapterError::StateFailure)?;
        let input = psbt.input_mut(index).ok_or(RgbAdapterError::InvalidRequest)?;
        input.tap_bip32_derivation = descriptor.xonly_keyset(terminal);
        input.tap_internal_key = script.to_internal_pk();
        input.tap_merkle_root = script.to_tap_root();
        let signer = bpstd::signers::TestnetRefSigner::new(account);
        if psbt
            .sign(&signer)
            .map_err(|_| RgbAdapterError::SigningUnavailable)?
            != 1
        {
            return Err(RgbAdapterError::SigningUnavailable);
        }
        if !psbt
            .input_mut(index)
            .ok_or(RgbAdapterError::InvalidRequest)?
            .finalize(descriptor)
        {
            return Err(RgbAdapterError::SigningUnavailable);
        }
        let signed = bitcoin::Psbt::deserialize(&psbt.serialize(PsbtVer::V0))
            .map_err(|_| RgbAdapterError::SigningUnavailable)?;
        if signed.inputs.iter().enumerate().any(|(other, input)| {
            other != index && (input.tap_key_sig.is_some() || input.final_script_witness.is_some())
        }) {
            return Err(RgbAdapterError::SigningUnavailable);
        }
        tx.input[index].witness = signed.inputs[index]
            .final_script_witness
            .clone()
            .ok_or(RgbAdapterError::SigningUnavailable)?;
        Ok(())
    }

    pub fn save_lightning_holder_htlc(
        &self,
        source: bitcoin::OutPoint,
        tx: &bitcoin::Transaction,
    ) -> Result<(), RgbAdapterError> {
        self.require_lightning_recovery_network()?;
        self.validate_signed_holder(source, tx)?;
        let record = SignedSweep {
            version: 1,
            network: self.network.as_str().to_owned(),
            source: source.to_string(),
            transaction: bitcoin::consensus::encode::serialize_hex(tx),
        };
        write_immutable(
            &self.recovery_directory()?,
            &holder_signed_key(source),
            &serde_json::to_vec(&record).map_err(|_| RgbAdapterError::StateFailure)?,
        )
    }

    pub fn saved_lightning_holder_htlc(
        &self,
        source: bitcoin::OutPoint,
    ) -> Result<Option<bitcoin::Transaction>, RgbAdapterError> {
        self.require_lightning_recovery_network()?;
        let path = self.data_dir.join(JOURNAL).join(holder_signed_key(source));
        if !path_entry_exists(&path)? {
            return Ok(None);
        }
        let record: SignedSweep = serde_json::from_slice(&read_record(&path)?)
            .map_err(|_| RgbAdapterError::StateFailure)?;
        if record.version != 1
            || record.network != self.network.as_str()
            || record.source != source.to_string()
        {
            return Err(RgbAdapterError::InvalidRequest);
        }
        let tx = decode_transaction(&record.transaction)?;
        self.validate_signed_holder(source, &tx)?;
        write_immutable(
            &self.recovery_directory()?,
            &holder_signed_key(source),
            &read_record(&path)?,
        )?;
        Ok(Some(tx))
    }

    fn validate_signed_holder(
        &self,
        source: bitcoin::OutPoint,
        tx: &bitcoin::Transaction,
    ) -> Result<(), RgbAdapterError> {
        let record = self.read_lightning_transition(tx.compute_txid())?;
        if record.funding != source.to_string()
            || record.holder.is_none()
            || tx.input.iter().any(|input| input.witness.is_empty())
        {
            return Err(RgbAdapterError::InvalidRequest);
        }
        validate_observed_lightning(&record.request(&record.bare()?)?, tx, record.kind())?;
        self.publish_holder_plan(source, &record)?;
        Ok(())
    }

    pub(super) fn validate_holder_record(
        &self,
        record: &RecordedTransition,
    ) -> Result<(), RgbAdapterError> {
        self.require_lightning_recovery_network()?;
        if record.version != 1
            || record.network != self.network.as_str()
            || record.destination_index.is_some()
        {
            return Err(RgbAdapterError::InvalidRequest);
        }
        let holder = record
            .holder
            .as_ref()
            .ok_or(RgbAdapterError::InvalidRequest)?;
        let tx = record.transaction()?;
        validate_observed_lightning(
            &record.request(&record.bare()?)?,
            &tx,
            LightningTransactionKind::HolderHtlc,
        )?;
        if tx.input[1].previous_output.to_string() != holder.fee_source {
            return Err(RgbAdapterError::InvalidRequest);
        }
        let source = tx.input[0].previous_output;
        let parent = self.read_lightning_transition(source.txid)?;
        if parent.contract != record.contract
            || parent.precision != record.precision
            || parent
                .outputs
                .iter()
                .find(|output| output.vout == source.vout)
                .map(|output| output.amount)
                != Some(record.amount)
            || parent
                .transaction()?
                .output
                .get(source.vout as usize)
                .map(|output| output.value)
                != Some(tx.output[0].value)
        {
            return Err(RgbAdapterError::InvalidRequest);
        }
        let previous = holder.prevout()?;
        let terminal = holder.terminal()?;
        let script = self
            .runtime
            .wallet
            .descriptor()
            .derive(terminal.keychain, terminal.index)
            .next()
            .ok_or(RgbAdapterError::StateFailure)?
            .to_script_pubkey();
        if !previous.script_pubkey.is_p2tr()
            || previous.script_pubkey.as_bytes() != script.as_slice()
        {
            return Err(RgbAdapterError::InvalidRequest);
        }
        let owned = self.holder_change_terminal(record)?;
        let change = if owned.is_some() {
            tx.output[2].value.to_sat()
        } else {
            0
        };
        if previous.value.to_sat() <= change || previous.value.to_sat() - change > 100_000 {
            return Err(RgbAdapterError::InvalidRequest);
        }
        Ok(())
    }

    pub(super) fn holder_change_terminal(
        &self,
        record: &RecordedTransition,
    ) -> Result<Option<(u32, Terminal)>, RgbAdapterError> {
        let holder = record
            .holder
            .as_ref()
            .ok_or(RgbAdapterError::InvalidRequest)?;
        let tx = record.transaction()?;
        let Some(index) = holder.change_index else {
            return if tx.output.len() == 2 {
                Ok(None)
            } else {
                Err(RgbAdapterError::InvalidRequest)
            };
        };
        let terminal = self.reserved_recovery_terminal(index)?;
        let script = self
            .runtime
            .wallet
            .descriptor()
            .derive(terminal.keychain, terminal.index)
            .next()
            .ok_or(RgbAdapterError::StateFailure)?
            .to_script_pubkey();
        if tx.output.len() != 3
            || tx.output[2].script_pubkey.as_bytes() != script.as_slice()
            || tx.output[2].value.to_sat() < 330
        {
            return Err(RgbAdapterError::InvalidRequest);
        }
        Ok(Some((2, terminal)))
    }

    fn holder_confirmed_unspent(&self, source: bitcoin::OutPoint) -> Result<(), RgbAdapterError> {
        let resolver = rgb_sync_resolver(
            self.network,
            self.test_resolver_endpoint.as_deref(),
            RgbSyncKind::Maintenance,
        )?;
        if resolver
            .confirmed_unspent_height(
                Outpoint::from_str(&source.to_string())
                    .map_err(|_| RgbAdapterError::InvalidRequest)?,
            )
            .map_err(|error| crate::esplora_resolver::adapter_resolver_error(&error))?
            .is_none()
        {
            return Err(RgbAdapterError::InvalidRequest);
        }
        Ok(())
    }

    pub(crate) fn holder_fee_authority(
        &self,
        source: bitcoin::OutPoint,
    ) -> Result<(bitcoin::TxOut, Terminal), RgbAdapterError> {
        let outpoint =
            Outpoint::from_str(&source.to_string()).map_err(|_| RgbAdapterError::InvalidRequest)?;
        if super::super::super::lightning_funding::allocated_outpoints(&self.runtime)
            .contains(&outpoint)
        {
            return Err(RgbAdapterError::InvalidRequest);
        }
        let (utxo, script) = self
            .runtime
            .wallet
            .utxo(outpoint)
            .ok_or(RgbAdapterError::InsufficientFunds)?;
        if !script.is_p2tr() {
            return Err(RgbAdapterError::InvalidRequest);
        }
        let derived = self
            .runtime
            .wallet
            .descriptor()
            .derive(utxo.terminal.keychain, utxo.terminal.index)
            .next()
            .ok_or(RgbAdapterError::StateFailure)?
            .to_script_pubkey();
        if derived != script {
            return Err(RgbAdapterError::InvalidRequest);
        }
        self.holder_confirmed_unspent(source)?;
        let resolver = rgb_sync_resolver(
            self.network,
            self.test_resolver_endpoint.as_deref(),
            RgbSyncKind::Maintenance,
        )?;
        let observed: bpstd::Tx = resolver
            .resolve_tx(outpoint.txid)
            .map_err(|error| crate::esplora_resolver::adapter_resolver_error(&error))?
            .ok_or(RgbAdapterError::InvalidSdkResponse)?
            .into();
        let observed: bitcoin::Transaction =
            bitcoin::consensus::deserialize(&observed.consensus_serialize())
                .map_err(|_| RgbAdapterError::InvalidSdkResponse)?;
        let output = observed
            .output
            .get(source.vout as usize)
            .ok_or(RgbAdapterError::InvalidRequest)?;
        if observed.compute_txid() != source.txid
            || output.value.to_sat() != utxo.value.sats()
            || output.script_pubkey.as_bytes() != script.as_slice()
        {
            return Err(RgbAdapterError::InvalidRequest);
        }
        Ok((output.clone(), utxo.terminal))
    }
}

fn plan_key(source: bitcoin::OutPoint) -> String {
    format!("holder-plan-{}-{}.json", source.txid, source.vout)
}
fn first_receive() -> Terminal {
    Terminal::new(Keychain::OUTER, NormalIndex::ZERO)
}

fn fee_key(source: bitcoin::OutPoint) -> String {
    format!("holder-fee-{}-{}.json", source.txid, source.vout)
}
fn holder_signed_key(source: bitcoin::OutPoint) -> String {
    format!("holder-signed-{}-{}.json", source.txid, source.vout)
}
