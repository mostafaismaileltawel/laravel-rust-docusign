//! Generic multi-attempt envelope, artifact handoff, and webhook receipt state machines.
//!
//! Designed so signing completion (`signing_completed`) is strictly separated from
//! authoritative external storage confirmation (`stored_confirmed`), and ambiguous
//! create timeouts (`dispatch_unknown`) block duplicate envelope creation.

use std::fmt;

use serde::{Deserialize, Serialize};

use crate::error::{DocuSignError, Result};

/// Lifecycle state of a single DocuSign envelope dispatch attempt.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AttemptState {
    /// Attempt row created locally; vendor call not yet started.
    PendingDispatch,
    /// Outbound `POST .../envelopes` request is in flight.
    Dispatching,
    /// Envelope created and accepted by DocuSign (`envelope_id` assigned).
    Sent,
    /// Envelope delivered to at least one recipient.
    Delivered,
    /// All required signers finished signing on DocuSign.
    ///
    /// Note: Signed PDFs are **not** confirmed stored until `HandoffState::StoredConfirmed`.
    SigningCompleted,
    /// A recipient declined the envelope (terminal for this attempt).
    Declined,
    /// The envelope was voided (terminal for this attempt).
    Voided,
    /// Envelope creation definitely failed (no vendor envelope created).
    DispatchFailed,
    /// Envelope creation outcome is unknown (timeout / connection / 5xx).
    ///
    /// Counts as **active/blocking** so no duplicate envelope is dispatched before
    /// reconciling via `GET .../envelopes?transaction_ids=...`.
    DispatchUnknown,
    /// A terminal or voided attempt that has been explicitly replaced by a newer attempt.
    Superseded,
}

impl AttemptState {
    /// Stable snake_case database representation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::PendingDispatch => "pending_dispatch",
            Self::Dispatching => "dispatching",
            Self::Sent => "sent",
            Self::Delivered => "delivered",
            Self::SigningCompleted => "signing_completed",
            Self::Declined => "declined",
            Self::Voided => "voided",
            Self::DispatchFailed => "dispatch_failed",
            Self::DispatchUnknown => "dispatch_unknown",
            Self::Superseded => "superseded",
        }
    }

    /// Parse a snake_case state string stored in the database.
    #[must_use]
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "pending_dispatch" => Some(Self::PendingDispatch),
            "dispatching" => Some(Self::Dispatching),
            "sent" => Some(Self::Sent),
            "delivered" => Some(Self::Delivered),
            "signing_completed" => Some(Self::SigningCompleted),
            "declined" => Some(Self::Declined),
            "voided" => Some(Self::Voided),
            "dispatch_failed" => Some(Self::DispatchFailed),
            "dispatch_unknown" => Some(Self::DispatchUnknown),
            "superseded" => Some(Self::Superseded),
            _ => None,
        }
    }

    /// Map a DocuSign envelope status string into [`AttemptState`].
    #[must_use]
    pub fn from_vendor_status(status: &str) -> Option<Self> {
        match status.trim().to_ascii_lowercase().as_str() {
            "sent" => Some(Self::Sent),
            "delivered" => Some(Self::Delivered),
            "completed" => Some(Self::SigningCompleted),
            "declined" => Some(Self::Declined),
            "voided" => Some(Self::Voided),
            _ => None,
        }
    }

    /// Returns `true` for terminal attempt states that never regress.
    #[must_use]
    pub const fn is_terminal(self) -> bool {
        matches!(
            self,
            Self::SigningCompleted
                | Self::Declined
                | Self::Voided
                | Self::DispatchFailed
                | Self::Superseded
        )
    }

    /// Returns `true` when this attempt blocks creating another active attempt
    /// for the same `request_ref` (`dispatch_unknown` intentionally returns `true`).
    #[must_use]
    pub const fn blocks_new_attempt(self) -> bool {
        matches!(
            self,
            Self::PendingDispatch
                | Self::Dispatching
                | Self::DispatchUnknown
                | Self::Sent
                | Self::Delivered
        )
    }

    /// Monotonic progression rank used to reject out-of-order regressions.
    #[must_use]
    pub const fn rank(self) -> u8 {
        match self {
            Self::PendingDispatch => 0,
            Self::Dispatching => 1,
            Self::DispatchUnknown => 2,
            Self::Sent => 3,
            Self::Delivered => 4,
            Self::SigningCompleted | Self::Declined | Self::Voided | Self::DispatchFailed => 5,
            Self::Superseded => 6,
        }
    }

    /// Returns `true` when transitioning from `self` to `target` is permitted.
    #[must_use]
    pub const fn can_transition_to(self, target: Self) -> bool {
        use AttemptState::*;

        matches!(
            (self, target),
            (
                PendingDispatch,
                Dispatching | DispatchFailed | Voided | Superseded
            ) | (Dispatching, Sent | DispatchFailed | DispatchUnknown)
                | (
                    DispatchUnknown,
                    Sent | Delivered | SigningCompleted | Declined | Voided | DispatchFailed
                )
                | (Sent, Delivered | SigningCompleted | Declined | Voided)
                | (Delivered, SigningCompleted | Declined | Voided)
                | (Declined | Voided | DispatchFailed, Superseded)
        )
    }

    /// Validate a transition, returning [`DocuSignError::AttemptStateViolation`] on invalid moves.
    pub fn ensure_transition(self, target: Self) -> Result<()> {
        if self.can_transition_to(target) {
            Ok(())
        } else {
            Err(DocuSignError::AttemptStateViolation {
                from: self.as_str().to_owned(),
                to: target.as_str().to_owned(),
            })
        }
    }
}

impl fmt::Display for AttemptState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Lifecycle state of completed-artifact retrieval and handoff to external storage.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HandoffState {
    /// Signing completed; document retrieval has not started yet.
    AwaitingRetrieval,
    /// Downloading combined PDF + certificate transiently from DocuSign.
    Retrieving,
    /// Retrieval hit a transient error and is eligible for capped backoff retry.
    RetrievalFailedRetryable,
    /// Pushing transient bytes to the configured `DocumentHandoffSink`.
    PushingToStore,
    /// Downstream storage push hit a transient error and may be retried with the same idempotency key.
    StorageFailedRetryable,
    /// Downstream storage confirmed authoritative persistence with a non-empty reference.
    StoredConfirmed,
    /// Retry cap exhausted or permanent failure (requires manual replay).
    HandoffFailedTerminal,
}

impl HandoffState {
    /// Stable snake_case database representation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::AwaitingRetrieval => "awaiting_retrieval",
            Self::Retrieving => "retrieving",
            Self::RetrievalFailedRetryable => "retrieval_failed_retryable",
            Self::PushingToStore => "pushing_to_store",
            Self::StorageFailedRetryable => "storage_failed_retryable",
            Self::StoredConfirmed => "stored_confirmed",
            Self::HandoffFailedTerminal => "handoff_failed_terminal",
        }
    }

    /// Parse a snake_case handoff state string stored in the database.
    #[must_use]
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "awaiting_retrieval" => Some(Self::AwaitingRetrieval),
            "retrieving" => Some(Self::Retrieving),
            "retrieval_failed_retryable" => Some(Self::RetrievalFailedRetryable),
            "pushing_to_store" => Some(Self::PushingToStore),
            "storage_failed_retryable" => Some(Self::StorageFailedRetryable),
            "stored_confirmed" => Some(Self::StoredConfirmed),
            "handoff_failed_terminal" => Some(Self::HandoffFailedTerminal),
            _ => None,
        }
    }
}

impl fmt::Display for HandoffState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Durable outbox processing state for an inbound Connect webhook receipt.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReceiptState {
    /// Durably committed to DB; queue dispatch has not yet succeeded.
    PendingEnqueue,
    /// Successfully pushed onto the async webhook processing queue.
    Enqueued,
    /// Atomically leased by a worker process.
    Processing,
    /// Processed and applied to attempt/recipient state.
    Processed,
    /// Duplicate delivery of an already-handled canonical event.
    IgnoredDuplicate,
    /// Valid event arrived out of order and did not regress monotonic state.
    IgnoredStale,
    /// Valid HMAC + JSON, but no matching local envelope attempt was found yet.
    Unresolved,
    /// Processing failed permanently after reaching the attempt cap.
    Failed,
}

impl ReceiptState {
    /// Stable snake_case database representation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::PendingEnqueue => "pending_enqueue",
            Self::Enqueued => "enqueued",
            Self::Processing => "processing",
            Self::Processed => "processed",
            Self::IgnoredDuplicate => "ignored_duplicate",
            Self::IgnoredStale => "ignored_stale",
            Self::Unresolved => "unresolved",
            Self::Failed => "failed",
        }
    }

    /// Parse a snake_case receipt state string stored in the database.
    #[must_use]
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "pending_enqueue" => Some(Self::PendingEnqueue),
            "enqueued" => Some(Self::Enqueued),
            "processing" => Some(Self::Processing),
            "processed" => Some(Self::Processed),
            "ignored_duplicate" => Some(Self::IgnoredDuplicate),
            "ignored_stale" => Some(Self::IgnoredStale),
            "unresolved" => Some(Self::Unresolved),
            "failed" => Some(Self::Failed),
            _ => None,
        }
    }
}

impl fmt::Display for ReceiptState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Source label written into `docusign_attempt_events` audit entries.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TransitionSource {
    /// Direct outbound envelope dispatch.
    Dispatch,
    /// Inbound Connect webhook event.
    Webhook,
    /// Create-timeout reconciliation via `transaction_ids`.
    ReconcileTx,
    /// Optional periodic status polling.
    ReconcilePoll,
    /// Manual operations action.
    Ops,
    /// Document handoff pipeline.
    Handoff,
}

impl TransitionSource {
    /// Stable snake_case database representation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Dispatch => "dispatch",
            Self::Webhook => "webhook",
            Self::ReconcileTx => "reconcile_tx",
            Self::ReconcilePoll => "reconcile_poll",
            Self::Ops => "ops",
            Self::Handoff => "handoff",
        }
    }
}

impl fmt::Display for TransitionSource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}
