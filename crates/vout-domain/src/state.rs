use std::fmt;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TransferState {
    Draft,
    Preparing,
    AwaitingConfirmation,
    Signed,
    Broadcast,
    ConsignmentDelivered,
    AnchorSeen,
    Settled,
    Failed,
    Expired,
    Cancelled,
    Replaced,
    Reorged,
    RequiresRepair,
}

impl TransferState {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Draft => "draft",
            Self::Preparing => "preparing",
            Self::AwaitingConfirmation => "awaiting_confirmation",
            Self::Signed => "signed",
            Self::Broadcast => "broadcast",
            Self::ConsignmentDelivered => "consignment_delivered",
            Self::AnchorSeen => "anchor_seen",
            Self::Settled => "settled",
            Self::Failed => "failed",
            Self::Expired => "expired",
            Self::Cancelled => "cancelled",
            Self::Replaced => "replaced",
            Self::Reorged => "reorged",
            Self::RequiresRepair => "requires_repair",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ValidationState {
    Unverified,
    Validating,
    Valid,
    Invalid,
    RequiresRepair,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum BitcoinTransactionState {
    Preparing,
    AwaitingApproval,
    Signed,
    BroadcastUnknown,
    Pending,
    Confirmed,
    Rejected,
    Evicted,
    Replaced,
    Reorged,
    RequiresRepair,
}

impl BitcoinTransactionState {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Preparing => "preparing",
            Self::AwaitingApproval => "awaiting_approval",
            Self::Signed => "signed",
            Self::BroadcastUnknown => "broadcast_unknown",
            Self::Pending => "pending",
            Self::Confirmed => "confirmed",
            Self::Rejected => "rejected",
            Self::Evicted => "evicted",
            Self::Replaced => "replaced",
            Self::Reorged => "reorged",
            Self::RequiresRepair => "requires_repair",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransitionOutcome {
    Applied,
    AlreadyApplied,
}

pub fn validate_bitcoin_transition(
    from: BitcoinTransactionState,
    to: BitcoinTransactionState,
) -> Result<TransitionOutcome, BitcoinTransitionError> {
    if from == to {
        return Ok(TransitionOutcome::AlreadyApplied);
    }
    let allowed = match from {
        BitcoinTransactionState::Preparing => matches!(
            to,
            BitcoinTransactionState::AwaitingApproval
                | BitcoinTransactionState::Rejected
                | BitcoinTransactionState::RequiresRepair
        ),
        BitcoinTransactionState::AwaitingApproval => matches!(
            to,
            BitcoinTransactionState::Signed
                | BitcoinTransactionState::Rejected
                | BitcoinTransactionState::RequiresRepair
        ),
        BitcoinTransactionState::Signed => matches!(
            to,
            BitcoinTransactionState::BroadcastUnknown | BitcoinTransactionState::RequiresRepair
        ),
        BitcoinTransactionState::BroadcastUnknown => matches!(
            to,
            BitcoinTransactionState::Pending
                | BitcoinTransactionState::Confirmed
                | BitcoinTransactionState::Rejected
                | BitcoinTransactionState::Evicted
                | BitcoinTransactionState::RequiresRepair
        ),
        BitcoinTransactionState::Pending => matches!(
            to,
            BitcoinTransactionState::BroadcastUnknown
                | BitcoinTransactionState::Confirmed
                | BitcoinTransactionState::Replaced
                | BitcoinTransactionState::Evicted
                | BitcoinTransactionState::RequiresRepair
        ),
        BitcoinTransactionState::Evicted => matches!(
            to,
            BitcoinTransactionState::BroadcastUnknown
                | BitcoinTransactionState::Pending
                | BitcoinTransactionState::Confirmed
                | BitcoinTransactionState::Replaced
                | BitcoinTransactionState::RequiresRepair
        ),
        BitcoinTransactionState::Reorged => matches!(
            to,
            BitcoinTransactionState::Pending
                | BitcoinTransactionState::Confirmed
                | BitcoinTransactionState::Replaced
                | BitcoinTransactionState::Evicted
                | BitcoinTransactionState::RequiresRepair
        ),
        BitcoinTransactionState::Confirmed => matches!(
            to,
            BitcoinTransactionState::Reorged | BitcoinTransactionState::RequiresRepair
        ),
        BitcoinTransactionState::Rejected | BitcoinTransactionState::Replaced => {
            to == BitcoinTransactionState::RequiresRepair
        }
        BitcoinTransactionState::RequiresRepair => false,
    };
    if allowed {
        Ok(TransitionOutcome::Applied)
    } else {
        Err(BitcoinTransitionError { from, to })
    }
}

pub fn validate_never_broadcast_abandonment(
    from: BitcoinTransactionState,
) -> Result<TransitionOutcome, BitcoinTransitionError> {
    match from {
        BitcoinTransactionState::Pending | BitcoinTransactionState::BroadcastUnknown => {
            Ok(TransitionOutcome::Applied)
        }
        BitcoinTransactionState::Rejected => Ok(TransitionOutcome::AlreadyApplied),
        _ => Err(BitcoinTransitionError {
            from,
            to: BitcoinTransactionState::Rejected,
        }),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BitcoinTransitionError {
    pub from: BitcoinTransactionState,
    pub to: BitcoinTransactionState,
}

impl fmt::Display for BitcoinTransitionError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "Bitcoin transaction transition from {} to {} is not allowed",
            self.from.as_str(),
            self.to.as_str()
        )
    }
}

impl std::error::Error for BitcoinTransitionError {}

pub fn validate_transition(
    from: TransferState,
    to: TransferState,
) -> Result<TransitionOutcome, TransitionError> {
    if from == to {
        return Ok(TransitionOutcome::AlreadyApplied);
    }

    let allowed = match from {
        TransferState::Draft => matches!(to, TransferState::Preparing | TransferState::Cancelled),
        TransferState::Preparing => matches!(
            to,
            TransferState::AwaitingConfirmation
                | TransferState::Failed
                | TransferState::Expired
                | TransferState::Cancelled
                | TransferState::RequiresRepair
        ),
        TransferState::AwaitingConfirmation => matches!(
            to,
            TransferState::Signed
                | TransferState::Failed
                | TransferState::Expired
                | TransferState::Cancelled
                | TransferState::RequiresRepair
        ),
        TransferState::Signed => matches!(
            to,
            TransferState::Broadcast
                | TransferState::ConsignmentDelivered
                | TransferState::Failed
                | TransferState::Cancelled
                | TransferState::RequiresRepair
        ),
        TransferState::Broadcast => matches!(
            to,
            TransferState::ConsignmentDelivered
                | TransferState::AnchorSeen
                | TransferState::Failed
                | TransferState::Replaced
                | TransferState::Reorged
                | TransferState::RequiresRepair
        ),
        TransferState::ConsignmentDelivered => matches!(
            to,
            TransferState::Broadcast
                | TransferState::AnchorSeen
                | TransferState::Failed
                | TransferState::Expired
                | TransferState::Reorged
                | TransferState::RequiresRepair
        ),
        TransferState::AnchorSeen => matches!(
            to,
            TransferState::Settled
                | TransferState::Failed
                | TransferState::Reorged
                | TransferState::RequiresRepair
        ),
        TransferState::Settled => {
            matches!(to, TransferState::Reorged | TransferState::RequiresRepair)
        }
        TransferState::Reorged => matches!(
            to,
            TransferState::AnchorSeen
                | TransferState::Replaced
                | TransferState::Failed
                | TransferState::RequiresRepair
        ),
        TransferState::Failed
        | TransferState::Expired
        | TransferState::Cancelled
        | TransferState::Replaced
        | TransferState::RequiresRepair => false,
    };

    if allowed {
        Ok(TransitionOutcome::Applied)
    } else {
        Err(TransitionError { from, to })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TransitionError {
    pub from: TransferState,
    pub to: TransferState,
}

impl fmt::Display for TransitionError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "transfer transition from {} to {} is not allowed",
            self.from.as_str(),
            self.to.as_str()
        )
    }
}

impl std::error::Error for TransitionError {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn broadcast_or_delivery_cannot_skip_to_settled() {
        assert!(validate_transition(TransferState::Broadcast, TransferState::Settled).is_err());
        assert!(
            validate_transition(TransferState::ConsignmentDelivered, TransferState::Settled)
                .is_err()
        );
    }

    #[test]
    fn ack_before_broadcast_flow_is_explicitly_supported() {
        assert_eq!(
            validate_transition(TransferState::Signed, TransferState::ConsignmentDelivered),
            Ok(TransitionOutcome::Applied)
        );
        assert_eq!(
            validate_transition(
                TransferState::ConsignmentDelivered,
                TransferState::Broadcast
            ),
            Ok(TransitionOutcome::Applied)
        );
    }

    #[test]
    fn duplicate_transition_is_idempotent() {
        assert_eq!(
            validate_transition(TransferState::AnchorSeen, TransferState::AnchorSeen),
            Ok(TransitionOutcome::AlreadyApplied)
        );
    }

    #[test]
    fn reorg_rolls_settled_state_back() {
        assert_eq!(
            validate_transition(TransferState::Settled, TransferState::Reorged),
            Ok(TransitionOutcome::Applied)
        );
        assert_eq!(
            validate_transition(TransferState::Reorged, TransferState::AnchorSeen),
            Ok(TransitionOutcome::Applied)
        );
    }

    #[test]
    fn terminal_state_cannot_restart_silently() {
        assert!(validate_transition(TransferState::Failed, TransferState::Preparing).is_err());
        assert!(
            validate_transition(TransferState::RequiresRepair, TransferState::Settled).is_err()
        );
    }

    #[test]
    fn preparing_invoice_can_expire_before_signing() {
        assert_eq!(
            validate_transition(TransferState::Preparing, TransferState::Expired),
            Ok(TransitionOutcome::Applied)
        );
    }

    #[test]
    fn bitcoin_broadcast_is_persisted_as_unknown_before_pending() {
        assert_eq!(
            validate_bitcoin_transition(
                BitcoinTransactionState::Signed,
                BitcoinTransactionState::BroadcastUnknown
            ),
            Ok(TransitionOutcome::Applied)
        );
        assert_eq!(
            validate_bitcoin_transition(
                BitcoinTransactionState::BroadcastUnknown,
                BitcoinTransactionState::Pending
            ),
            Ok(TransitionOutcome::Applied)
        );
        assert!(
            validate_bitcoin_transition(
                BitcoinTransactionState::Signed,
                BitcoinTransactionState::Pending
            )
            .is_err()
        );
    }

    #[test]
    fn bitcoin_reorg_and_replacement_are_explicit() {
        assert_eq!(
            validate_bitcoin_transition(
                BitcoinTransactionState::Confirmed,
                BitcoinTransactionState::Reorged
            ),
            Ok(TransitionOutcome::Applied)
        );
        assert_eq!(
            validate_bitcoin_transition(
                BitcoinTransactionState::Reorged,
                BitcoinTransactionState::Pending
            ),
            Ok(TransitionOutcome::Applied)
        );
        assert_eq!(
            validate_bitcoin_transition(
                BitcoinTransactionState::Pending,
                BitcoinTransactionState::Replaced
            ),
            Ok(TransitionOutcome::Applied)
        );
        assert!(
            validate_bitcoin_transition(
                BitcoinTransactionState::Pending,
                BitcoinTransactionState::Reorged
            )
            .is_err()
        );
    }

    #[test]
    fn bitcoin_terminal_or_repair_state_never_restarts_silently() {
        for terminal in [
            BitcoinTransactionState::Rejected,
            BitcoinTransactionState::Replaced,
            BitcoinTransactionState::RequiresRepair,
        ] {
            assert!(
                validate_bitcoin_transition(terminal, BitcoinTransactionState::Preparing).is_err()
            );
        }
        for contradictory in [
            BitcoinTransactionState::Rejected,
            BitcoinTransactionState::Replaced,
        ] {
            assert_eq!(
                validate_bitcoin_transition(contradictory, BitcoinTransactionState::RequiresRepair),
                Ok(TransitionOutcome::Applied)
            );
        }
    }

    #[test]
    fn only_proven_never_broadcast_abandonment_rejects_a_pending_send() {
        assert!(
            validate_bitcoin_transition(
                BitcoinTransactionState::Pending,
                BitcoinTransactionState::Rejected
            )
            .is_err()
        );
        for from in [
            BitcoinTransactionState::Pending,
            BitcoinTransactionState::BroadcastUnknown,
        ] {
            assert_eq!(
                validate_never_broadcast_abandonment(from),
                Ok(TransitionOutcome::Applied)
            );
        }
        assert_eq!(
            validate_never_broadcast_abandonment(BitcoinTransactionState::Rejected),
            Ok(TransitionOutcome::AlreadyApplied)
        );
        for from in [
            BitcoinTransactionState::Preparing,
            BitcoinTransactionState::AwaitingApproval,
            BitcoinTransactionState::Signed,
            BitcoinTransactionState::Confirmed,
            BitcoinTransactionState::Evicted,
            BitcoinTransactionState::Replaced,
            BitcoinTransactionState::Reorged,
            BitcoinTransactionState::RequiresRepair,
        ] {
            assert_eq!(
                validate_never_broadcast_abandonment(from),
                Err(BitcoinTransitionError {
                    from,
                    to: BitcoinTransactionState::Rejected
                })
            );
        }
    }
}
