
use crate::{
    JusticeParent, QuarantinedJusticeOutput, RgbJusticePlan, RgbJusticeQuarantine,
};
use bitcoin::{BlockHash, OutPoint, Transaction, Txid};
use lightning::chain::channelmonitor::ANTI_REORG_DELAY;
use lightning::sign::{KeysManager, SpendableOutputDescriptor};
use std::path::Path;

#[derive(Clone)]
pub struct ObservedTransaction {
    pub transaction: Transaction,
    pub height: u32,
    pub block_hash: BlockHash,
    pub tip_height: u32,
}

#[derive(Debug, Clone)]
pub struct RecoveryError(pub String);

impl std::fmt::Display for RecoveryError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(&self.0)
    }
}

impl std::error::Error for RecoveryError {}

impl From<&str> for RecoveryError {
    fn from(reason: &str) -> Self {
        Self(reason.to_owned())
    }
}

impl From<String> for RecoveryError {
    fn from(reason: String) -> Self {
        Self(reason)
    }
}

impl From<crate::RgbSweepError> for RecoveryError {
    fn from(error: crate::RgbSweepError) -> Self {
        Self(format!("RGB sweep refused: {error:?}"))
    }
}

impl From<crate::RgbHtlcClaimError> for RecoveryError {
    fn from(error: crate::RgbHtlcClaimError) -> Self {
        Self(format!("RGB HTLC claim refused: {error:?}"))
    }
}

impl From<crate::RgbHolderHtlcError> for RecoveryError {
    fn from(error: crate::RgbHolderHtlcError) -> Self {
        Self(format!("RGB holder HTLC recovery refused: {error:?}"))
    }
}

impl From<crate::RgbJusticeError> for RecoveryError {
    fn from(error: crate::RgbJusticeError) -> Self {
        Self(format!("RGB justice recovery refused: {error:?}"))
    }
}

type Result<T> = std::result::Result<T, RecoveryError>;

pub trait RecoveryChain {
    fn observe_confirmed(&self, txid: Txid) -> Result<ObservedTransaction>;
    fn transaction(&self, txid: Txid) -> Result<Transaction>;
    fn spender(&self, source: OutPoint) -> Result<Option<(Txid, u32)>>;
    fn publish(&self, transaction: &Transaction) -> Result<()>;
}

pub trait RecoveryWallet {
    fn holds(&self, source: OutPoint) -> Result<bool>;
    fn saved_sweep(&self, source: OutPoint) -> Result<Option<Transaction>>;
    fn recovery_destination(&mut self) -> Result<(u32, bitcoin::ScriptBuf)>;
    fn settle_recorded(&mut self, transaction: &Transaction) -> Result<()>;
    fn settle_observed_htlc(&mut self, transaction: &Transaction) -> Result<()>;
    fn prepare_justice_anchor(
        &self,
        source: OutPoint,
        bare: &Transaction,
        destination_index: u32,
    ) -> Result<[u8; 32]>;
    fn save_sweep(&self, source: OutPoint, signed: &Transaction) -> Result<()>;
    fn prepare_sweep_anchor(
        &self,
        source: OutPoint,
        bare: &Transaction,
        destination_index: u32,
    ) -> Result<[u8; 32]>;

    fn saved_holder_htlc(&self, source: OutPoint) -> Result<Option<Transaction>>;
    fn prepared_holder_htlc(
        &self,
        source: OutPoint,
    ) -> Result<Option<(Transaction, bitcoin::TxOut, Option<u32>)>>;
    fn holder_fee_candidate(&mut self, minimum: u64) -> Result<(OutPoint, bitcoin::TxOut)>;
    fn prepare_holder_htlc_anchor(
        &self,
        source: OutPoint,
        bare: &Transaction,
        delayed: &bitcoin::TxOut,
        change_index: Option<u32>,
    ) -> Result<[u8; 32]>;
    fn sign_holder_fee_input(&self, source: OutPoint, signed: &mut Transaction) -> Result<()>;
    fn save_holder_htlc(&self, source: OutPoint, signed: &Transaction) -> Result<()>;
    fn synchronize(&mut self) -> Result<()>;
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RecoveryProgress {
    Prepared(Txid),
    Broadcast(Txid),
    Settled(Txid),
    Waiting(String),
}

pub const MINIMUM_FEE_RATE_SAT_PER_KW: u32 = 250;

pub fn fee_rate_from_sat_per_vbyte(value: &str) -> Result<u32> {
    value
        .parse::<u32>()
        .ok()
        .and_then(|rate| rate.checked_mul(250))
        .filter(|rate| *rate >= MINIMUM_FEE_RATE_SAT_PER_KW)
        .ok_or_else(|| {
            RecoveryError(
                "fee rate must be a positive integer sat/vB within u32 sat/kw".to_owned(),
            )
        })
}

pub fn retained_justice(
    directory: &Path,
    source: OutPoint,
) -> Result<QuarantinedJusticeOutput> {
    let mut matches = RgbJusticeQuarantine::read_pending(&directory.join("ln"))
        .map_err(|error| RecoveryError(format!("cannot read retained justice records: {error}")))?
        .into_iter()
        .filter(|record| record.source == source);
    let retained = matches.next().ok_or("source is not retained for justice recovery")?;
    if matches.next().is_some() {
        return Err("ambiguous retained justice recovery source".into());
    }
    Ok(retained)
}

pub fn second_stage_commitment(
    chain: &dyn RecoveryChain,
    retained: &QuarantinedJusticeOutput,
    parent: &ObservedTransaction,
) -> Result<Option<ObservedTransaction>> {
    let funding = retained
        .channel_parameters
        .funding_outpoint
        .ok_or("the retained record has no funding outpoint")?
        .into_bitcoin_outpoint();
    let spent = parent
        .transaction
        .input
        .first()
        .ok_or("a revoked channel transaction has no input")?
        .previous_output;
    if spent == funding {
        return Ok(None);
    }
    Ok(Some(chain.observe_confirmed(spent.txid)?))
}

pub fn observed_proof<'a>(
    parent: &'a ObservedTransaction,
    commitment: &'a Option<ObservedTransaction>,
) -> JusticeParent<'a> {
    match commitment {
        Some(commitment) => JusticeParent::SecondStage {
            htlc_transaction: &parent.transaction,
            commitment: &commitment.transaction,
        },
        None => JusticeParent::Direct(&parent.transaction),
    }
}

pub fn require_same_confirmation(
    before: &ObservedTransaction,
    after: &ObservedTransaction,
) -> Result<()> {
    if before.height != after.height
        || before.block_hash != after.block_hash
        || before.transaction != after.transaction
    {
        return Err("the parent's confirmation changed while preparing".into());
    }
    Ok(())
}

pub fn require_available(spender: Option<(Txid, u32)>, saved: Option<Txid>) -> Result<bool> {
    match spender {
        None => Ok(false),
        Some((txid, 0)) if Some(txid) == saved => Ok(true),
        Some((txid, _)) => {
            Err(format!("the recovery source is already spent by {txid}").into())
        },
    }
}

pub fn prepare(
    wallet: &mut dyn RecoveryWallet,
    chain: &dyn RecoveryChain,
    directory: &Path,
    source: OutPoint,
    fee_rate_sat_per_kw: u32,
    keys: &KeysManager,
) -> Result<RecoveryProgress> {
    if fee_rate_sat_per_kw < MINIMUM_FEE_RATE_SAT_PER_KW {
        return Err(RecoveryError(format!(
            "fee rate {fee_rate_sat_per_kw} sat/kw is below the relay floor of \
             {MINIMUM_FEE_RATE_SAT_PER_KW}; a claim signed at it could never be broadcast \
             and would strand this source"
        )));
    }
    let retained = retained_justice(directory, source)?;
    let parent = chain.observe_confirmed(source.txid)?;
    let commitment = second_stage_commitment(chain, &retained, &parent)?;
    retained.validate_proof(
        observed_proof(&parent, &commitment),
        parent.height,
        parent.tip_height,
    )?;
    if let Some(saved) = wallet.saved_sweep(source)? {
        retained.validate_saved(
            observed_proof(&parent, &commitment),
            &saved,
            parent.height,
            parent.tip_height,
        )?;
        require_available(chain.spender(source)?, Some(saved.compute_txid()))?;
        return Ok(RecoveryProgress::Prepared(saved.compute_txid()));
    }
    require_available(chain.spender(source)?, None)?;
    match commitment.as_ref() {
        Some(commitment) => {
            wallet.settle_recorded(&commitment.transaction)?;
            wallet.settle_observed_htlc(&parent.transaction)?;
        },
        None => wallet.settle_recorded(&parent.transaction)?,
    }
    let (index, destination) = wallet.recovery_destination()?;
    let plan = RgbJusticePlan::prepare(
        &retained,
        observed_proof(&parent, &commitment),
        destination,
        fee_rate_sat_per_kw,
        parent.height,
        parent.tip_height,
    )?;
    let anchor = wallet.prepare_justice_anchor(source, &plan.unsigned_transaction(), index)?;
    RgbJusticeQuarantine::at(&directory.join("ln"))
        .hold(&retained)
        .map_err(|error| RecoveryError(format!("cannot retain the justice record: {error}")))?;
    let fresh = chain.observe_confirmed(source.txid)?;
    require_same_confirmation(&parent, &fresh)?;
    let fresh_commitment = second_stage_commitment(chain, &retained, &fresh)?;
    if fresh_commitment.is_some() != commitment.is_some() {
        return Err("the parent changed shape between observations".into());
    }
    retained.validate_proof(
        observed_proof(&fresh, &fresh_commitment),
        fresh.height,
        fresh.tip_height,
    )?;
    require_available(chain.spender(source)?, None)?;
    let signed = plan.sign(keys, anchor, fresh.height, fresh.tip_height)?;
    retained.validate_saved(
        observed_proof(&fresh, &fresh_commitment),
        &signed,
        fresh.height,
        fresh.tip_height,
    )?;
    wallet.save_sweep(source, &signed)?;
    Ok(RecoveryProgress::Prepared(signed.compute_txid()))
}

pub fn broadcast(
    wallet: &dyn RecoveryWallet,
    chain: &dyn RecoveryChain,
    directory: &Path,
    source: OutPoint,
) -> Result<RecoveryProgress> {
    let saved = wallet.saved_sweep(source)?.ok_or("no saved sweep; prepare it first")?;
    let parent = chain.observe_confirmed(source.txid)?;
    saved_retained_source(directory, chain, source, &parent, &saved)?;
    let txid = saved.compute_txid();
    if require_available(chain.spender(source)?, Some(txid))? {
        if chain.transaction(txid)? != saved {
            return Err("the spending transaction differs from the exact saved sweep".into());
        }
    } else {
        chain.publish(&saved)?;
    }
    Ok(RecoveryProgress::Broadcast(txid))
}

pub fn settle(
    wallet: &mut dyn RecoveryWallet,
    chain: &dyn RecoveryChain,
    directory: &Path,
    source: OutPoint,
) -> Result<RecoveryProgress> {
    let saved = wallet.saved_sweep(source)?.ok_or("no saved sweep to settle")?;
    let parent = chain.observe_confirmed(source.txid)?;
    saved_retained_source(directory, chain, source, &parent, &saved)?;
    let txid = saved.compute_txid();
    if !require_available(chain.spender(source)?, Some(txid))? {
        return Err("the saved sweep has not spent its source".into());
    }
    let observed = chain.observe_confirmed(txid)?;
    if observed.transaction != saved {
        return Err("the confirmed transaction differs from the exact saved sweep".into());
    }
    wallet.settle_recorded(&observed.transaction)?;
    Ok(RecoveryProgress::Settled(txid))
}

pub fn drive(
    wallet: &mut dyn RecoveryWallet,
    chain: &dyn RecoveryChain,
    directory: &Path,
    source: OutPoint,
    fee_rate_sat_per_kw: u32,
    keys: &KeysManager,
) -> RecoveryProgress {
    if wallet.saved_sweep(source).ok().flatten().is_none() {
        match prepare(wallet, chain, directory, source, fee_rate_sat_per_kw, keys) {
            Ok(progress) => progress,
            Err(reason) => return RecoveryProgress::Waiting(reason.0),
        };
    }
    match broadcast(wallet, chain, directory, source) {
        Ok(_) => {},
        Err(reason) => return RecoveryProgress::Waiting(reason.0),
    }
    match settle(wallet, chain, directory, source) {
        Ok(progress) => progress,
        Err(reason) => RecoveryProgress::Waiting(reason.0),
    }
}

pub fn pending_justice_sources(directory: &Path) -> Result<Vec<OutPoint>> {
    Ok(RgbJusticeQuarantine::read_pending(&directory.join("ln"))
        .map_err(|error| RecoveryError(format!("cannot read retained justice records: {error}")))?
        .into_iter()
        .map(|record| record.source)
        .collect())
}


pub fn retained_holder(
    directory: &Path,
    source: OutPoint,
) -> Result<crate::QuarantinedHolderHtlc> {
    let mut matches = crate::RgbHolderHtlcQuarantine::read_pending(&directory.join("ln"))
        .map_err(|error| RecoveryError(format!("cannot read retained holder records: {error}")))?
        .into_iter()
        .filter(|record| record.source().ok() == Some(source));
    let record = matches.next().ok_or("no retained holder HTLC for this source")?;
    if matches.next().is_some() {
        return Err("ambiguous retained holder HTLC".into());
    }
    Ok(record)
}

pub fn pending_holder_sources(directory: &Path) -> Result<Vec<OutPoint>> {
    Ok(crate::RgbHolderHtlcQuarantine::read_pending(&directory.join("ln"))
        .map_err(|error| RecoveryError(format!("cannot read retained holder records: {error}")))?
        .into_iter()
        .filter_map(|record| record.source().ok())
        .collect())
}

fn unsigned(transaction: &Transaction) -> Transaction {
    let mut result = transaction.clone();
    for input in &mut result.input {
        input.witness.clear();
    }
    result
}

fn validate_holder_saved(
    record: &crate::QuarantinedHolderHtlc,
    parent: &ObservedTransaction,
    signed: &Transaction,
    fee: &bitcoin::TxOut,
) -> Result<()> {
    let fee_outpoint = signed.input.get(1).ok_or("missing fee input")?.previous_output;
    let change: bitcoin::ScriptBuf = signed
        .output
        .get(2)
        .map(|output| output.script_pubkey.clone())
        .unwrap_or_else(|| fee.script_pubkey.clone());
    record.validate_saved(
        &parent.transaction,
        signed,
        fee_outpoint,
        fee,
        &change,
        parent.height,
        parent.tip_height,
    )?;
    Ok(())
}

fn check_fee_prevout(
    chain: &dyn RecoveryChain,
    transaction: &Transaction,
    expected: &bitcoin::TxOut,
) -> Result<()> {
    let source = transaction.input.get(1).ok_or("missing fee input")?.previous_output;
    let actual = chain.observe_confirmed(source.txid)?;
    if actual.transaction.output.get(source.vout as usize) != Some(expected) {
        return Err("fee prevout differs from its confirmed transaction".into());
    }
    Ok(())
}

fn require_inputs(
    chain: &dyn RecoveryChain,
    transaction: &Transaction,
    saved: Option<Txid>,
) -> Result<bool> {
    if transaction.input.len() != 2 {
        return Err("holder claim requires exactly two inputs".into());
    }
    let spenders = [
        chain.spender(transaction.input[0].previous_output)?,
        chain.spender(transaction.input[1].previous_output)?,
    ];
    require_pair(spenders, saved)
}

fn require_pair(spenders: [Option<(Txid, u32)>; 2], saved: Option<Txid>) -> Result<bool> {
    match (spenders, saved) {
        ([None, None], _) => Ok(false),
        ([Some((first, 0)), Some((second, 1))], Some(saved))
            if first == saved && second == saved =>
        {
            Ok(true)
        },
        _ => Err("holder claim inputs are spent or have inconsistent observations".into()),
    }
}

fn anchor_of(transaction: &Transaction) -> Result<[u8; 32]> {
    let output = transaction.output.get(1).ok_or("missing holder RGB anchor")?;
    let script = output.script_pubkey.as_bytes();
    if output.value != bitcoin::Amount::ZERO || script.len() != 34 || script[..2] != [0x6a, 0x20] {
        return Err("invalid holder RGB anchor".into());
    }
    script[2..].try_into().map_err(|_| RecoveryError("invalid holder RGB anchor".to_owned()))
}

pub fn prepare_holder(
    wallet: &mut dyn RecoveryWallet,
    chain: &dyn RecoveryChain,
    directory: &Path,
    source: OutPoint,
    fee_rate_sat_per_kw: u32,
    keys: &KeysManager,
) -> Result<RecoveryProgress> {
    if fee_rate_sat_per_kw < MINIMUM_FEE_RATE_SAT_PER_KW {
        return Err(RecoveryError(format!(
            "fee rate {fee_rate_sat_per_kw} sat/kw is below the relay floor of \
             {MINIMUM_FEE_RATE_SAT_PER_KW}; a claim signed at it could never be broadcast \
             and would strand this source"
        )));
    }
    let record = retained_holder(directory, source)?;
    if let Some(saved) = wallet.saved_holder_htlc(source)? {
        return Ok(RecoveryProgress::Prepared(saved.compute_txid()));
    }
    let parent = chain.observe_confirmed(source.txid)?;
    record.validate_parent(&parent.transaction, parent.height, parent.tip_height)?;
    let (plan, anchor, fee_prevout) = match wallet.prepared_holder_htlc(source)? {
        Some((prepared, fee_prevout, _)) => {
            require_inputs(chain, &prepared, None)?;
            check_fee_prevout(chain, &prepared, &fee_prevout)?;
            let plan = crate::RgbHolderHtlcPlan::resume(
                &record,
                &parent.transaction,
                &prepared,
                fee_prevout.clone(),
                parent.height,
                parent.tip_height,
            )?;
            (plan, anchor_of(&prepared)?, fee_prevout)
        },
        None => {
            if chain.spender(source)?.is_some() {
                return Err("holder HTLC source has already been spent".into());
            }
            wallet.settle_recorded(&parent.transaction)?;
            wallet.synchronize()?;
            let (fee_outpoint, fee_prevout) =
                wallet.holder_fee_candidate(u64::from(fee_rate_sat_per_kw) + 330)?;
            let (change_index, change) = wallet.recovery_destination()?;
            let plan = crate::RgbHolderHtlcPlan::prepare(
                &record,
                &parent.transaction,
                fee_outpoint,
                fee_prevout.clone(),
                change,
                fee_rate_sat_per_kw,
                parent.height,
                parent.tip_height,
            )?;
            let bare = plan.unsigned_transaction();
            require_inputs(chain, &bare, None)?;
            check_fee_prevout(chain, &bare, &fee_prevout)?;
            let delayed = record.descriptor.tx_output(&bitcoin::secp256k1::Secp256k1::new());
            let index = (bare.output.len() == 2).then_some(change_index);
            let anchor = wallet.prepare_holder_htlc_anchor(source, &bare, &delayed, index)?;
            (plan, anchor, fee_prevout)
        },
    };
    let fresh = chain.observe_confirmed(source.txid)?;
    require_same_confirmation(&parent, &fresh)?;
    require_inputs(chain, &plan.unsigned_transaction(), None)?;
    check_fee_prevout(chain, &plan.unsigned_transaction(), &fee_prevout)?;
    crate::RgbHolderHtlcQuarantine::at(&directory.join("ln"))
        .hold(&record)
        .map_err(|error| RecoveryError(format!("cannot retain the holder record: {error}")))?;
    let mut signed = plan.sign(keys, anchor, fresh.height, fresh.tip_height)?;
    wallet.sign_holder_fee_input(source, &mut signed)?;
    validate_holder_saved(&record, &fresh, &signed, &fee_prevout)?;
    wallet.save_holder_htlc(source, &signed)?;
    Ok(RecoveryProgress::Prepared(signed.compute_txid()))
}

pub fn broadcast_holder(
    wallet: &dyn RecoveryWallet,
    chain: &dyn RecoveryChain,
    directory: &Path,
    source: OutPoint,
) -> Result<RecoveryProgress> {
    let record = retained_holder(directory, source)?;
    let signed = wallet.saved_holder_htlc(source)?.ok_or("no saved holder claim")?;
    let (_, fee, _) = wallet.prepared_holder_htlc(source)?.ok_or("no prepared holder claim")?;
    let parent = chain.observe_confirmed(source.txid)?;
    check_fee_prevout(chain, &signed, &fee)?;
    validate_holder_saved(&record, &parent, &signed, &fee)?;
    let txid = signed.compute_txid();
    if require_inputs(chain, &signed, Some(txid))? {
        if chain.transaction(txid)? != signed {
            return Err("observed holder claim differs from saved transaction".into());
        }
    } else {
        chain.publish(&signed)?;
    }
    Ok(RecoveryProgress::Broadcast(txid))
}

pub fn settle_holder(
    wallet: &mut dyn RecoveryWallet,
    chain: &dyn RecoveryChain,
    directory: &Path,
    source: OutPoint,
) -> Result<RecoveryProgress> {
    let record = retained_holder(directory, source)?;
    let signed = wallet.saved_holder_htlc(source)?.ok_or("no saved holder claim")?;
    let (_, fee, _) = wallet.prepared_holder_htlc(source)?.ok_or("no prepared holder claim")?;
    let parent = chain.observe_confirmed(source.txid)?;
    check_fee_prevout(chain, &signed, &fee)?;
    validate_holder_saved(&record, &parent, &signed, &fee)?;
    let txid = signed.compute_txid();
    if !require_inputs(chain, &signed, Some(txid))? {
        return Err("holder claim has not spent its inputs".into());
    }
    let child = chain.observe_confirmed(txid)?;
    if child.transaction != signed {
        return Err("confirmed child differs from saved intent".into());
    }
    wallet.settle_recorded(&signed)?;
    let plan = crate::RgbHolderHtlcPlan::resume(
        &record,
        &parent.transaction,
        &unsigned(&signed),
        fee,
        parent.height,
        parent.tip_height,
    )?;
    let descriptor = plan.delayed_descriptor(&signed)?;
    crate::RgbSweepQuarantine::hold_recovered(
        &directory.join("ln"),
        &[crate::QuarantinedSpendableOutput {
            descriptor,
            channel_id: Some(lightning::ln::types::ChannelId::v1_from_funding_outpoint(
                record
                    .descriptor
                    .channel_derivation_parameters
                    .transaction_parameters
                    .funding_outpoint
                    .ok_or("missing holder funding outpoint")?,
            )),
        }],
    )
    .map_err(|error| RecoveryError(format!("cannot retain the delayed output: {error}")))?;
    Ok(RecoveryProgress::Settled(txid))
}

pub fn drive_holder(
    wallet: &mut dyn RecoveryWallet,
    chain: &dyn RecoveryChain,
    directory: &Path,
    source: OutPoint,
    fee_rate_sat_per_kw: u32,
    keys: &KeysManager,
) -> RecoveryProgress {
    if wallet.saved_holder_htlc(source).ok().flatten().is_none() {
        if let Err(reason) =
            prepare_holder(wallet, chain, directory, source, fee_rate_sat_per_kw, keys)
        {
            return RecoveryProgress::Waiting(reason.0);
        }
    }
    if let Err(reason) = broadcast_holder(wallet, chain, directory, source) {
        return RecoveryProgress::Waiting(reason.0);
    }
    match settle_holder(wallet, chain, directory, source) {
        Ok(progress) => progress,
        Err(reason) => RecoveryProgress::Waiting(reason.0),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bitcoin::hashes::Hash;

    #[test]
    fn only_the_exact_saved_claim_may_resume_both_inputs() {
        let id = Txid::from_byte_array([1; 32]);
        assert!(!require_pair([None, None], None).unwrap());
        assert!(require_pair([Some((id, 0)), Some((id, 1))], Some(id)).unwrap());
        for bad in [
            [Some((id, 0)), None],
            [None, Some((id, 1))],
            [Some((id, 1)), Some((id, 0))],
            [Some((id, 0)), Some((Txid::all_zeros(), 1))],
        ] {
            assert!(require_pair(bad, Some(id)).is_err());
        }
        assert!(require_pair([Some((id, 0)), Some((id, 1))], None).is_err());
    }

    #[test]
    fn a_fee_rate_below_the_relay_floor_is_refused_before_anything_is_signed() {
        assert!(fee_rate_from_sat_per_vbyte("0").is_err());
        assert_eq!(fee_rate_from_sat_per_vbyte("1").unwrap(), MINIMUM_FEE_RATE_SAT_PER_KW);
        assert_eq!(fee_rate_from_sat_per_vbyte("2").unwrap(), 500);
        assert!(fee_rate_from_sat_per_vbyte("not a number").is_err());
        assert!(fee_rate_from_sat_per_vbyte("4294967295").is_err(), "overflow must not wrap");
    }

    struct CloseWallet {
        holds: bool,
    }

    impl RecoveryWallet for CloseWallet {
        fn holds(&self, _: OutPoint) -> Result<bool> { Ok(self.holds) }
        fn saved_sweep(&self, _: OutPoint) -> Result<Option<Transaction>> { Ok(None) }
        fn recovery_destination(&mut self) -> Result<(u32, bitcoin::ScriptBuf)> { unreachable!() }
        fn settle_recorded(&mut self, _: &Transaction) -> Result<()> { unreachable!() }
        fn settle_observed_htlc(&mut self, _: &Transaction) -> Result<()> { unreachable!() }
        fn prepare_justice_anchor(&self, _: OutPoint, _: &Transaction, _: u32) -> Result<[u8; 32]> { unreachable!() }
        fn save_sweep(&self, _: OutPoint, _: &Transaction) -> Result<()> { unreachable!() }
        fn prepare_sweep_anchor(&self, _: OutPoint, _: &Transaction, _: u32) -> Result<[u8; 32]> { unreachable!() }
        fn saved_holder_htlc(&self, _: OutPoint) -> Result<Option<Transaction>> { unreachable!() }
        fn prepared_holder_htlc(&self, _: OutPoint) -> Result<Option<(Transaction, bitcoin::TxOut, Option<u32>)>> { unreachable!() }
        fn holder_fee_candidate(&mut self, _: u64) -> Result<(OutPoint, bitcoin::TxOut)> { unreachable!() }
        fn prepare_holder_htlc_anchor(&self, _: OutPoint, _: &Transaction, _: &bitcoin::TxOut, _: Option<u32>) -> Result<[u8; 32]> { unreachable!() }
        fn sign_holder_fee_input(&self, _: OutPoint, _: &mut Transaction) -> Result<()> { unreachable!() }
        fn save_holder_htlc(&self, _: OutPoint, _: &Transaction) -> Result<()> { unreachable!() }
        fn synchronize(&mut self) -> Result<()> { unreachable!() }
    }

    struct CloseChain {
        spender: Option<(Txid, u32)>,
    }

    impl RecoveryChain for CloseChain {
        fn observe_confirmed(&self, _: Txid) -> Result<ObservedTransaction> { Err("not a sweepable source".into()) }
        fn transaction(&self, _: Txid) -> Result<Transaction> { unreachable!() }
        fn spender(&self, _: OutPoint) -> Result<Option<(Txid, u32)>> { Ok(self.spender) }
        fn publish(&self, _: &Transaction) -> Result<()> { unreachable!() }
    }

    #[test]
    fn a_cooperative_close_output_in_the_wallet_needs_no_recovery() {
        let directory = tempfile::tempdir().unwrap();
        let store = std::sync::Arc::new(lightning_persister::fs_store::FilesystemStore::new(
            directory.path().join("ln"),
        ));
        let close = Txid::from_byte_array([7; 32]);
        let source = OutPoint { txid: close, vout: 2 };
        crate::RgbSweepQuarantine::open(store, true).unwrap().unwrap().hold(
            &[SpendableOutputDescriptor::StaticOutput {
                outpoint: lightning::chain::transaction::OutPoint { txid: close, index: 2 },
                output: bitcoin::TxOut {
                    value: bitcoin::Amount::from_sat(24_616),
                    script_pubkey: bitcoin::ScriptBuf::new(),
                },
                channel_keys_id: Some([1; 32]),
            }],
            None,
        ).unwrap();
        let keys = KeysManager::new(&[3; 32], 0, 0, true);
        let drive = |holds, spender| drive_with(
            &mut CloseWallet { holds }, &CloseChain { spender }, directory.path(), source,
            MINIMUM_FEE_RATE_SAT_PER_KW, &keys, prepare_sweep,
        );
        assert_eq!(drive(true, None), RecoveryProgress::Settled(close));
        assert_eq!(drive(false, Some((Txid::from_byte_array([8; 32]), 0))), RecoveryProgress::Settled(close));
        assert!(matches!(drive(false, None), RecoveryProgress::Waiting(_)));
    }
}


pub fn retained_output(
    directory: &Path,
    source: OutPoint,
) -> Result<crate::QuarantinedSpendableOutput> {
    let mut matches = crate::RgbSweepQuarantine::read_pending(&directory.join("ln"))
        .map_err(|error| RecoveryError(format!("cannot read retained sweep records: {error}")))?
        .into_iter()
        .filter(|retained| {
            retained.descriptor.spendable_outpoint().into_bitcoin_outpoint() == source
        });
    let retained = matches.next().ok_or("source is not in the RGB sweep quarantine")?;
    if matches.next().is_some() {
        return Err("duplicate quarantined source".into());
    }
    Ok(retained)
}

pub fn pending_sweep_sources(directory: &Path) -> Result<Vec<OutPoint>> {
    Ok(crate::RgbSweepQuarantine::read_pending(&directory.join("ln"))
        .map_err(|error| RecoveryError(format!("cannot read retained sweep records: {error}")))?
        .into_iter()
        .map(|retained| retained.descriptor.spendable_outpoint().into_bitcoin_outpoint())
        .collect())
}

pub fn pending_counterparty_htlc_sources(directory: &Path) -> Result<Vec<OutPoint>> {
    Ok(crate::RgbHtlcQuarantine::read_pending(&directory.join("ln"))
        .map_err(|error| RecoveryError(format!("cannot read retained HTLC records: {error}")))?
        .into_iter()
        .map(|retained| retained.source)
        .collect())
}

fn descriptor_output(
    descriptor: &SpendableOutputDescriptor,
) -> Result<(&bitcoin::TxOut, u32)> {
    match descriptor {
        SpendableOutputDescriptor::DelayedPaymentOutput(output) => {
            Ok((&output.output, u32::from(output.to_self_delay)))
        },
        SpendableOutputDescriptor::StaticPaymentOutput(output) => {
            Ok((&output.output, u32::from(output.needs_csv_1_for_spend())))
        },
        SpendableOutputDescriptor::StaticOutput { .. } => {
            Err("static/HTLC/justice recovery is unsupported".into())
        },
    }
}

pub fn validate_source(
    descriptor: &SpendableOutputDescriptor,
    observed: &ObservedTransaction,
) -> Result<()> {
    let source = descriptor.spendable_outpoint().into_bitcoin_outpoint();
    let (output, csv) = descriptor_output(descriptor)?;
    if observed.transaction.compute_txid() != source.txid
        || observed.transaction.output.get(source.vout as usize) != Some(output)
    {
        return Err("descriptor does not match the exact parent transaction output".into());
    }
    let confirmations = observed
        .tip_height
        .checked_sub(observed.height)
        .and_then(|depth| depth.checked_add(1))
        .filter(|_| observed.height > 0)
        .ok_or("invalid source confirmation")?;
    if confirmations < ANTI_REORG_DELAY.max(csv) {
        return Err("source is not mature for sweeping".into());
    }
    Ok(())
}

pub fn validate_saved_sweep(
    saved: &Transaction,
    descriptor: &SpendableOutputDescriptor,
    tip: u32,
) -> Result<()> {
    let (output, sequence) = descriptor_output(descriptor)?;
    if saved.version != bitcoin::transaction::Version::TWO
        || saved.input.len() != 1
        || saved.output.len() != 2
    {
        return Err("saved sweep has an unsupported transaction shape".into());
    }
    let input = &saved.input[0];
    let anchor = &saved.output[0];
    let target = &saved.output[1];
    if input.previous_output != descriptor.spendable_outpoint().into_bitcoin_outpoint()
        || input.sequence.to_consensus_u32() != sequence
        || !input.script_sig.is_empty()
        || input.witness.is_empty()
        || !saved.lock_time.is_block_height()
        || saved.lock_time.to_consensus_u32() > tip
        || anchor.value != bitcoin::Amount::ZERO
        || anchor.script_pubkey.len() != 34
        || anchor.script_pubkey.as_bytes()[..2] != [0x6a, 0x20]
        || !(target.script_pubkey.is_p2wpkh()
            || target.script_pubkey.is_p2wsh()
            || target.script_pubkey.is_p2tr())
        || target.value < target.script_pubkey.minimal_non_dust()
        || target.value >= output.value
    {
        return Err("saved sweep no longer satisfies its descriptor, payout or locktime".into());
    }
    Ok(())
}

pub enum RetainedSource {
    Balance(crate::QuarantinedSpendableOutput),
    Htlc(crate::QuarantinedCounterpartyHtlc),
    Justice(crate::QuarantinedJusticeOutput),
}

impl RetainedSource {
    fn validate_parent(
        &self, chain: &dyn RecoveryChain, observed: &ObservedTransaction,
    ) -> Result<()> {
        match self {
            Self::Balance(retained) => validate_source(&retained.descriptor, observed),
            Self::Htlc(retained) => Ok(retained.validate_parent(
                &observed.transaction,
                observed.height,
                observed.tip_height,
            )?),
            Self::Justice(retained) => {
                let commitment = second_stage_commitment(chain, retained, observed)?;
                Ok(retained.validate_proof(
                    observed_proof(observed, &commitment),
                    observed.height,
                    observed.tip_height,
                )?)
            },
        }
    }

    fn validate_saved(
        &self, chain: &dyn RecoveryChain, parent: &ObservedTransaction, saved: &Transaction,
    ) -> Result<()> {
        match self {
            Self::Balance(retained) => {
                validate_saved_sweep(saved, &retained.descriptor, parent.tip_height)
            },
            Self::Htlc(retained) => Ok(retained.validate_saved(
                &parent.transaction,
                saved,
                parent.height,
                parent.tip_height,
            )?),
            Self::Justice(retained) => {
                let commitment = second_stage_commitment(chain, retained, parent)?;
                Ok(retained.validate_saved(
                    observed_proof(parent, &commitment),
                    saved,
                    parent.height,
                    parent.tip_height,
                )?)
            },
        }
    }
}

pub fn retained_sources(directory: &Path, source: OutPoint) -> Result<Vec<RetainedSource>> {
    let node = directory.join("ln");
    let read = |error: lightning::io::Error| {
        RecoveryError(format!("cannot read retained records: {error}"))
    };
    let matches = crate::RgbSweepQuarantine::read_pending(&node)
        .map_err(read)?
        .into_iter()
        .filter(|record| {
            record.descriptor.spendable_outpoint().into_bitcoin_outpoint() == source
        })
        .map(RetainedSource::Balance)
        .chain(
            crate::RgbHtlcQuarantine::read_pending(&node)
                .map_err(read)?
                .into_iter()
                .filter(|record| record.source == source)
                .map(RetainedSource::Htlc),
        )
        .chain(
            crate::RgbJusticeQuarantine::read_pending(&node)
                .map_err(read)?
                .into_iter()
                .filter(|record| record.source == source)
                .map(RetainedSource::Justice),
        );
    Ok(matches.collect())
}

pub fn saved_retained_source(
    directory: &Path,
    chain: &dyn RecoveryChain,
    source: OutPoint,
    parent: &ObservedTransaction,
    saved: &Transaction,
) -> Result<RetainedSource> {
    let mut matches = retained_sources(directory, source)?.into_iter().filter(|record| {
        record.validate_parent(chain, parent).is_ok()
            && record.validate_saved(chain, parent, saved).is_ok()
    });
    let retained = matches.next().ok_or("saved transaction has no matching retained recovery evidence")?;
    if matches.next().is_some() {
        return Err("ambiguous retained RGB recovery source".into());
    }
    Ok(retained)
}

pub fn prepare_sweep(
    wallet: &mut dyn RecoveryWallet,
    chain: &dyn RecoveryChain,
    directory: &Path,
    source: OutPoint,
    fee_rate_sat_per_kw: u32,
    keys: &KeysManager,
) -> Result<RecoveryProgress> {
    if fee_rate_sat_per_kw < MINIMUM_FEE_RATE_SAT_PER_KW {
        return Err(RecoveryError(format!(
            "fee rate {fee_rate_sat_per_kw} sat/kw is below the relay floor of \
             {MINIMUM_FEE_RATE_SAT_PER_KW}; a claim signed at it could never be broadcast \
             and would strand this source"
        )));
    }
    let retained = retained_output(directory, source)?;
    if let Some(saved) = wallet.saved_sweep(source)? {
        return Ok(RecoveryProgress::Prepared(saved.compute_txid()));
    }
    if matches!(retained.descriptor, SpendableOutputDescriptor::StaticOutput { .. })
        && (wallet.holds(source)? || chain.spender(source)?.is_some())
    {
        return Ok(RecoveryProgress::Settled(source.txid));
    }
    let parent = chain.observe_confirmed(source.txid)?;
    validate_source(&retained.descriptor, &parent)?;
    require_available(chain.spender(source)?, None)?;
    wallet.settle_recorded(&parent.transaction)?;
    let (index, destination) = wallet.recovery_destination()?;
    let plan = crate::RgbSweepPlan::prepare(
        &retained,
        destination,
        fee_rate_sat_per_kw,
        parent.height,
        parent.tip_height,
    )?;
    let anchor = wallet.prepare_sweep_anchor(source, &plan.unsigned_transaction(), index)?;
    let fresh = chain.observe_confirmed(source.txid)?;
    require_same_confirmation(&parent, &fresh)?;
    validate_source(&retained.descriptor, &fresh)?;
    require_available(chain.spender(source)?, None)?;
    let signed = plan.sign(keys, anchor, fresh.height, fresh.tip_height)?;
    wallet.save_sweep(source, &signed)?;
    Ok(RecoveryProgress::Prepared(signed.compute_txid()))
}

pub fn prepare_counterparty_htlc(
    wallet: &mut dyn RecoveryWallet,
    chain: &dyn RecoveryChain,
    directory: &Path,
    source: OutPoint,
    fee_rate_sat_per_kw: u32,
    keys: &KeysManager,
) -> Result<RecoveryProgress> {
    if fee_rate_sat_per_kw < MINIMUM_FEE_RATE_SAT_PER_KW {
        return Err(RecoveryError(format!(
            "fee rate {fee_rate_sat_per_kw} sat/kw is below the relay floor of \
             {MINIMUM_FEE_RATE_SAT_PER_KW}; a claim signed at it could never be broadcast \
             and would strand this source"
        )));
    }
    let mut matches = crate::RgbHtlcQuarantine::read_pending(&directory.join("ln"))
        .map_err(|error| RecoveryError(format!("cannot read retained HTLC records: {error}")))?
        .into_iter()
        .filter(|record| record.source == source);
    let retained = matches.next().ok_or("source is not retained as a counterparty HTLC")?;
    if matches.next().is_some() {
        return Err("ambiguous retained counterparty HTLC".into());
    }
    if let Some(saved) = wallet.saved_sweep(source)? {
        return Ok(RecoveryProgress::Prepared(saved.compute_txid()));
    }
    let parent = chain.observe_confirmed(source.txid)?;
    retained.validate_parent(&parent.transaction, parent.height, parent.tip_height)?;
    require_available(chain.spender(source)?, None)?;
    wallet.settle_recorded(&parent.transaction)?;
    let (index, destination) = wallet.recovery_destination()?;
    let plan = crate::RgbHtlcClaimPlan::prepare(
        &retained,
        &parent.transaction,
        destination,
        fee_rate_sat_per_kw,
        parent.height,
        parent.tip_height,
        None,
    )?;
    let anchor = wallet.prepare_sweep_anchor(source, &plan.unsigned_transaction(), index)?;
    crate::RgbHtlcQuarantine::at(&directory.join("ln"))
        .hold(&retained)
        .map_err(|error| RecoveryError(format!("cannot retain the HTLC record: {error}")))?;
    let fresh = chain.observe_confirmed(source.txid)?;
    require_same_confirmation(&parent, &fresh)?;
    retained.validate_parent(&fresh.transaction, fresh.height, fresh.tip_height)?;
    require_available(chain.spender(source)?, None)?;
    let signed = plan.sign(keys, anchor, fresh.height, fresh.tip_height)?;
    retained.validate_saved(&fresh.transaction, &signed, fresh.height, fresh.tip_height)?;
    wallet.save_sweep(source, &signed)?;
    Ok(RecoveryProgress::Prepared(signed.compute_txid()))
}

pub fn drive_with(
    wallet: &mut dyn RecoveryWallet,
    chain: &dyn RecoveryChain,
    directory: &Path,
    source: OutPoint,
    fee_rate_sat_per_kw: u32,
    keys: &KeysManager,
    prepare_claim: fn(
        &mut dyn RecoveryWallet,
        &dyn RecoveryChain,
        &Path,
        OutPoint,
        u32,
        &KeysManager,
    ) -> Result<RecoveryProgress>,
) -> RecoveryProgress {
    if wallet.saved_sweep(source).ok().flatten().is_none() {
        match prepare_claim(wallet, chain, directory, source, fee_rate_sat_per_kw, keys) {
            Err(reason) => return RecoveryProgress::Waiting(reason.0),
            Ok(settled @ RecoveryProgress::Settled(_)) => return settled,
            Ok(_) => {},
        }
    }
    if let Err(reason) = broadcast(wallet, chain, directory, source) {
        return RecoveryProgress::Waiting(reason.0);
    }
    match settle(wallet, chain, directory, source) {
        Ok(progress) => progress,
        Err(reason) => RecoveryProgress::Waiting(reason.0),
    }
}
