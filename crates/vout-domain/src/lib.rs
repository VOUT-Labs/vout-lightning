#![forbid(unsafe_code)]

mod amount;
mod edge;
mod identifiers;
mod rgb;
mod state;
pub use rgb::*;

pub use amount::{AmountParseError, AssetPrecision, PrecisionError, RgbAmount, Sats};
pub use edge::is_edge_challenge;
pub use identifiers::{
    ContractId, IdentifierError, OperationId, TransferId, WalletId, WalletNetwork,
};
pub use state::{
    BitcoinTransactionState, BitcoinTransitionError, TransferState, TransitionError,
    TransitionOutcome, ValidationState, validate_bitcoin_transition,
    validate_never_broadcast_abandonment, validate_transition,
};
