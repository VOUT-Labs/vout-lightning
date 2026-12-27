#![forbid(unsafe_code)]

#[cfg(feature = "real-rgb")]
mod asset_policy;

#[cfg(feature = "real-rgb")]
pub use asset_policy::*;

#[cfg(feature = "real-rgb")]
mod integration;
#[cfg(feature = "real-rgb")]
mod endpoints;
#[cfg(feature = "real-rgb")]
pub use endpoints::*;
#[cfg(feature = "real-rgb")]
mod proof_transport;

#[cfg(feature = "real-rgb")]
pub use proof_transport::*;

static ROUTINE_RESOLUTION_CANCELLED: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);

pub fn cancel_routine_rgb_resolution() {
    ROUTINE_RESOLUTION_CANCELLED.store(true, std::sync::atomic::Ordering::Relaxed);
}

pub fn reset_routine_rgb_resolution_cancellation() {
    ROUTINE_RESOLUTION_CANCELLED.store(false, std::sync::atomic::Ordering::Relaxed);
}

#[must_use]
pub fn routine_rgb_resolution_cancelled() -> bool {
    ROUTINE_RESOLUTION_CANCELLED.load(std::sync::atomic::Ordering::Relaxed)
}

#[cfg(all(test, feature = "real-rgb"))]
pub(crate) fn yield_flag_test_lock() -> std::sync::MutexGuard<'static, ()> {
    static LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
    LOCK.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
}

#[cfg(feature = "real-rgb")]
mod esplora_resolver;

#[cfg(feature = "real-rgb")]
pub use esplora_resolver::VoutEsploraResolver;

#[cfg(feature = "real-rgb")]
mod real;

#[cfg(feature = "real-rgb")]
pub use real::{
    RgbActiveGenerationRepairOutcome, repair_sync_only_active_generation, PinnedRgbAdapter,
    SdkNiaAsset, RgbOnlineSession,
    NiaIssueRequest, IssuedNia, BlindInvoiceRequest,
    CreatedInvoice, ValidatedRgbBalance, InspectedInvoice,
    SdkAllocation, SdkUnspentOutput, SdkAssignment,
    SdkTransferStage, SdkRefreshUpdate, SdkTransferStatus,
    SdkBtcBalance, SdkBtcTransactionKind, SdkBtcTransaction,
    SdkTransferKind, SdkTransferHistoryEntry, MAX_INVOICE_LENGTH,
    rgb_receive_mailbox_ids, inspect_invoice, is_rgb_contract_id,
    rgb_contract_id_bytes, inspect_invoice_for_network, rgb_send_pipeline_available,
    rgb_send_pipeline_available_for_network, RgbAdapterError, issuance::*,
    lightning::*, lightning_funding::*, rwp_address::*,
    compact_generation_history, RgbGenerationCompaction,
};

pub const SELECTED_RGB_SDK: &str = "rgb-runtime";
pub const SELECTED_RGB_SDK_VERSION: &str = "0.12.0-rc.3";

