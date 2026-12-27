use super::*;

const ANCHOR_OUTPUT_SATS: u64 = 330;

const ANCHOR_CHILD_FEE_CAP_SATS: u64 = 100_000;

impl PinnedRgbAdapter {
    pub fn lightning_anchor_change_script(&self) -> Result<bitcoin::ScriptBuf, RgbAdapterError> {
        self.require_lightning_recovery_network()?;
        self.first_receive_script()
    }

    pub fn sign_lightning_anchor_child(
        &self,
        psbt: &bitcoin::Psbt,
    ) -> Result<bitcoin::Transaction, RgbAdapterError> {
        self.require_lightning_recovery_network()?;
        let unsigned = &psbt.unsigned_tx;
        let (anchor, fees) = unsigned.input.split_first().ok_or(RgbAdapterError::InvalidRequest)?;
        let record = self.read_lightning_transition(anchor.previous_output.txid)?;
        if !matches!(record.kind(), LightningTransactionKind::Commitment) || fees.is_empty() {
            return Err(RgbAdapterError::InvalidRequest);
        }
        let anchor_prevout = record
            .transaction()?
            .output
            .get(anchor.previous_output.vout as usize)
            .cloned()
            .filter(|output| {
                output.value.to_sat() == ANCHOR_OUTPUT_SATS && output.script_pubkey.is_p2wsh()
            })
            .ok_or(RgbAdapterError::InvalidRequest)?;
        let mut prevouts = vec![anchor_prevout];
        let mut terminals = Vec::new();
        for fee in fees {
            let (prevout, terminal) = self.fee_coin(fee.previous_output)?;
            prevouts.push(prevout);
            terminals.push(terminal);
        }
        let change = self.lightning_anchor_change_script()?;
        let [output] = unsigned.output.as_slice() else {
            return Err(RgbAdapterError::InvalidRequest);
        };
        if output.script_pubkey != change
            && !(output.value.to_sat() == 0 && output.script_pubkey.is_op_return())
        {
            return Err(RgbAdapterError::InvalidRequest);
        }
        let spent: u64 = prevouts.iter().map(|prevout| prevout.value.to_sat()).sum();
        let fee = spent
            .checked_sub(output.value.to_sat())
            .ok_or(RgbAdapterError::InvalidRequest)?;
        if fee > ANCHOR_CHILD_FEE_CAP_SATS {
            return Err(RgbAdapterError::InvalidRequest);
        }
        let mut signed = unsigned.clone();
        for (index, terminal) in terminals.into_iter().enumerate() {
            self.sign_owned_input(&mut signed, &prevouts, index + 1, terminal)?;
        }
        Ok(signed)
    }
}
