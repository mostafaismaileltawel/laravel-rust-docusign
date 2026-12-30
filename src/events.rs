//! Framework events emitted by `laravel-docusign` (strictly PHI-free metadata only).

use laravel::event::Event;
use serde::{Deserialize, Serialize};

use crate::models::lifecycle::AttemptState;
use crate::webhooks::payload::ConnectEventKind;

/// Emitted when a verified DocuSign Connect webhook is received.
///
/// Contains only correlation metadata — never raw payload bytes, signatures, or signer data.
#[derive(Debug, Clone, Event, Serialize, Deserialize)]
pub struct DocuSignWebhookReceived {
    /// Local receipt row ID when database persistence is enabled.
    pub receipt_id: Option<i64>,
    /// Mapped Connect event kind.
    pub event_kind: ConnectEventKind,
    /// DocuSign envelope ID, if present in the payload.
    pub envelope_id: Option<String>,
    /// Local envelope attempt ID if already matched.
    pub attempt_id: Option<i64>,
    /// Whether this delivery matched an existing receipt deduplication hash.
    pub duplicate: bool,
}

/// Emitted whenever an envelope attempt advances to a new lifecycle state.
#[derive(Debug, Clone, Event, Serialize, Deserialize)]
pub struct DocuSignEnvelopeStatusChanged {
    /// Local envelope attempt ID.
    pub attempt_id: i64,
    /// Consuming application's logical request reference.
    pub request_ref: String,
    /// Previous state before this transition.
    pub from_state: AttemptState,
    /// New state after this transition.
    pub to_state: AttemptState,
    /// Source of the transition (`dispatch`, `webhook`, `reconcile_tx`, `reconcile_poll`, `ops`).
    pub source: String,
    /// DocuSign vendor envelope ID, if assigned.
    pub vendor_envelope_id: Option<String>,
}

/// Emitted only after a downstream [`DocumentHandoffSink`](crate::DocumentHandoffSink)
/// confirms authoritative storage and returns a non-empty document reference.
#[derive(Debug, Clone, Event, Serialize, Deserialize)]
pub struct DocuSignDocumentsStored {
    /// Local envelope attempt ID.
    pub attempt_id: i64,
    /// Consuming application's logical request reference.
    pub request_ref: String,
    /// Authoritative external storage / Records document reference.
    pub external_document_ref: String,
}

/// Emitted when retrieving or handing off completed signed artifacts fails.
#[derive(Debug, Clone, Event, Serialize, Deserialize)]
pub struct DocuSignDocumentsHandoffFailed {
    /// Local envelope attempt ID.
    pub attempt_id: i64,
    /// Consuming application's logical request reference.
    pub request_ref: String,
    /// `true` when retries are exhausted or the failure is permanent.
    pub terminal: bool,
    /// Non-sensitive error code classification.
    pub safe_error_code: String,
}
