//! Durable database models, multi-attempt lifecycle engine, encrypted receipt outbox,
//! and stale-lease recovery (enabled with the `database` feature).

use std::fmt;

use laravel::crypt;
use laravel::db;
use laravel::event;
use laravel::model::{create, model, update};
use laravel::time::Timestamp;

use crate::error::{DocuSignError, Result};
use crate::events::DocuSignEnvelopeStatusChanged;
use crate::models::lifecycle::{AttemptState, HandoffState, ReceiptState, TransitionSource};
use crate::security::{
    generate_client_user_id, generate_correlation_ref, generate_transaction_id, sha256_hex,
};
use crate::webhooks::payload::ConnectWebhookPayload;

/// Persistent record for one DocuSign envelope dispatch attempt.
///
/// Multiple attempts may share a single `request_ref` (for declines, voids, corrections,
/// or authorized re-signing), while a partial unique index enforces at most one active
/// attempt per `request_ref` (`dispatch_unknown` stays active/blocking).
#[model(table = "docusign_envelope_attempts")]
pub struct DocuSignEnvelopeAttempt {
    /// Internal `BIGINT` identity primary key.
    pub id: i64,
    /// Consuming application's logical request reference (not globally unique).
    pub request_ref: String,
    /// Monotonic attempt counter per `request_ref` (1, 2, ...).
    #[default]
    pub attempt_number: i32,
    /// CSPRNG opaque non-PHI correlation reference safe for vendor custom fields.
    pub external_correlation_ref: String,
    /// Unique sender-generated UUID v4 `transactionId` (7-day DocuSign lookup window).
    pub transaction_id: String,
    /// Nullable DocuSign vendor envelope ID (alternate unique once assigned).
    pub envelope_id: Option<String>,
    /// Nullable DocuSign account ID (GUID).
    pub account_id: Option<String>,
    /// Self-FK linking a voided/declined/failed attempt to its replacement.
    pub superseded_by_attempt_id: Option<i64>,
    /// Mapped internal [`AttemptState`] string.
    #[default]
    pub state: String,
    /// Sanitized terminal/failure reason code (never PHI).
    pub terminal_reason_code: Option<String>,
    /// Mapped internal [`HandoffState`] string (populated after `signing_completed`).
    pub handoff_state: Option<String>,
    /// Authoritative external storage reference returned by `DocumentHandoffSink`.
    pub external_document_ref: Option<String>,
    /// Number of handoff retrieval/push attempts.
    #[default]
    pub handoff_attempt_count: i32,
    /// Whether this attempt currently blocks creating a new attempt for `request_ref`.
    #[default]
    pub is_active: bool,
    /// Latest vendor event timestamp applied to this attempt (UTC).
    pub last_vendor_event_at: Option<Timestamp>,
    /// Record creation timestamp (UTC).
    pub created_at: Timestamp,
    /// Record update timestamp (UTC).
    pub updated_at: Timestamp,
}

/// Minimal signer-lifecycle record belonging to a [`DocuSignEnvelopeAttempt`].
///
/// Intentionally stores no signer names or email addresses — consuming applications resolve
/// signer PII dynamically when creating envelopes or generating on-demand signing views.
#[model(table = "docusign_envelope_recipients")]
pub struct DocuSignEnvelopeRecipient {
    /// Internal `BIGINT` identity primary key.
    pub id: i64,
    /// FK → `docusign_envelope_attempts.id`.
    pub envelope_attempt_id: i64,
    /// DocuSign recipient ID (e.g. `"1"`).
    pub recipient_id: String,
    /// Consuming application's role label (e.g. `"provider"`, `"signer"`).
    pub recipient_role: String,
    /// Signing mode (`"embedded"` or `"email"`).
    #[default]
    pub signing_mode: String,
    /// Routing order (1, 2, ...).
    #[default]
    pub routing_order: i32,
    /// Opaque `clientUserId` when embedded (routing key only, never an auth credential).
    pub client_user_id: Option<String>,
    /// Per-recipient signing status (`created`, `sent`, `delivered`, `completed`, `declined`).
    #[default]
    pub status: String,
    /// Timestamp when recipient completed signing (UTC).
    pub signed_at: Option<Timestamp>,
    /// Timestamp when recipient declined (UTC).
    pub declined_at: Option<Timestamp>,
    /// Record creation timestamp (UTC).
    pub created_at: Timestamp,
    /// Record update timestamp (UTC).
    pub updated_at: Timestamp,
}

/// Encrypted durable outbox receipt for an HMAC-verified DocuSign Connect webhook.
///
/// Raw payloads are encrypted at rest with `APP_KEY` via `laravel::crypt` and are omitted
/// from the custom `Debug` representation.
#[model(table = "docusign_event_receipts")]
pub struct DocuSignEventReceipt {
    /// Internal `BIGINT` identity primary key.
    pub id: i64,
    /// SHA-256 of canonical event identity (excludes `retryCount`).
    pub dedupe_key_hash: String,
    /// SHA-256 of exact raw HTTP body bytes.
    pub payload_hash: String,
    /// Nullable FK → `docusign_envelope_attempts.id` (null when `unresolved`).
    pub envelope_attempt_id: Option<i64>,
    /// DocuSign envelope ID from payload (used to re-resolve `unresolved` rows).
    pub vendor_envelope_id: Option<String>,
    /// Mapped Connect event kind string.
    pub event_kind: String,
    /// AES-256 + MAC encrypted raw JSON body (never returned by normal APIs or logged).
    #[serde(skip)]
    pub encrypted_payload: String,
    /// Timestamp reported by DocuSign (`generatedDateTime`, UTC).
    pub vendor_generated_at: Option<Timestamp>,
    /// Outbox state string ([`ReceiptState`]).
    #[default]
    pub state: String,
    /// Lease timestamp stamped when claimed as `processing` (UTC).
    pub processing_started_at: Option<Timestamp>,
    /// Number of processing claims attempted.
    #[default]
    pub processing_attempt_count: i32,
    /// Non-sensitive error code if failed or stalled.
    pub safe_error_code: Option<String>,
    /// Receipt ingestion timestamp (UTC).
    pub received_at: Timestamp,
    /// Receipt completion timestamp (UTC).
    pub processed_at: Option<Timestamp>,
    /// Record creation timestamp (UTC).
    pub created_at: Timestamp,
    /// Record update timestamp (UTC).
    pub updated_at: Timestamp,
}

/// Immutable, PHI-free audit log entry for every envelope attempt transition.
#[model(table = "docusign_attempt_events")]
pub struct DocuSignAttemptEvent {
    /// Internal `BIGINT` identity primary key.
    pub id: i64,
    /// FK → `docusign_envelope_attempts.id`.
    pub envelope_attempt_id: i64,
    /// Optional HTTP request / trace correlation ID.
    pub request_id: Option<String>,
    /// Previous state string (null for initial creation).
    pub from_state: Option<String>,
    /// Target state string.
    pub to_state: String,
    /// Transition source ([`TransitionSource`]).
    pub source: String,
    /// Optional safe reason code (never PHI, never URLs).
    pub reason_code: Option<String>,
    /// UTC timestamp when the transition occurred.
    pub occurred_at: Timestamp,
    /// Record creation timestamp (UTC).
    pub created_at: Timestamp,
    /// Record update timestamp (UTC).
    pub updated_at: Timestamp,
}

/// Outcome returned when committing a verified Connect webhook receipt.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CommitOutcome {
    /// New receipt committed as `pending_enqueue` for a known attempt.
    Inserted {
        /// Local receipt row ID.
        receipt_id: i64,
        /// Matched envelope attempt ID.
        attempt_id: i64,
    },
    /// Existing receipt is still stuck in `pending_enqueue` and should be enqueued.
    NeedsEnqueue {
        /// Local receipt row ID.
        receipt_id: i64,
        /// Matched envelope attempt ID.
        attempt_id: i64,
    },
    /// Existing receipt was already enqueued or handled; caller should return HTTP 200.
    DuplicateHandled {
        /// Existing receipt row ID.
        receipt_id: i64,
        /// Matched envelope attempt ID, if any.
        attempt_id: Option<i64>,
    },
    /// Valid HMAC + JSON, but no matching local attempt row exists yet (stored safely as `unresolved`).
    Unresolved {
        /// Stored receipt row ID.
        receipt_id: i64,
    },
}

/// Outcome returned when applying a monotonic state transition.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TransitionOutcome {
    /// Attempt advanced to `target`.
    Advanced {
        /// Previous state.
        from: AttemptState,
        /// New state.
        to: AttemptState,
    },
    /// Transition ignored because the attempt is already at or past `target` (or out-of-order).
    IgnoredStale {
        /// Current state preserved unchanged.
        current: AttemptState,
    },
}

/// Recipient registration input for [`create_attempt`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewAttemptRecipient {
    /// DocuSign recipient ID (`"1"`, `"2"`, etc.).
    pub recipient_id: String,
    /// Domain role label (e.g. `"provider"`, `"signer"`).
    pub recipient_role: String,
    /// Signing mode (`"embedded"` or `"email"`).
    pub signing_mode: String,
    /// Routing order (1, 2, ...).
    pub routing_order: i32,
}

/// Summary counts returned by [`status_counts`] for CLI/ops observability.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct StoreStatusCounts {
    /// Attempts awaiting dispatch.
    pub attempts_pending_dispatch: i64,
    /// Attempts stuck in `dispatch_unknown` requiring `transaction_ids` reconciliation.
    pub attempts_dispatch_unknown: i64,
    /// Active sent/delivered attempts.
    pub attempts_in_flight: i64,
    /// Attempts where signing completed.
    pub attempts_signing_completed: i64,
    /// Receipts stuck in `pending_enqueue`.
    pub receipts_pending_enqueue: i64,
    /// Receipts currently leased in `processing`.
    pub receipts_processing: i64,
    /// Receipts stored as `unresolved`.
    pub receipts_unresolved: i64,
    /// Receipts permanently `failed`.
    pub receipts_failed: i64,
}

/// Report returned by [`sweep_stale_receipts`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SweepReport {
    /// Receipt IDs ready to be re-enqueued (`pending_enqueue`).
    pub ready_to_enqueue: Vec<i64>,
    /// Expired `processing` leases reset to `pending_enqueue`.
    pub leases_rearmed: usize,
    /// Receipts moved to `failed` after exceeding `max_attempts`.
    pub moved_to_failed: usize,
    /// `unresolved` receipts matched to newly committed attempts and moved to `pending_enqueue`.
    pub unresolved_resolved: usize,
}

impl fmt::Display for SweepReport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "ready_to_enqueue={} leases_rearmed={} moved_to_failed={} unresolved_resolved={}",
            self.ready_to_enqueue.len(),
            self.leases_rearmed,
            self.moved_to_failed,
            self.unresolved_resolved
        )
    }
}

/// Create a new envelope attempt row guarded against duplicate active attempts.
///
/// Generates opaque CSPRNG `external_correlation_ref`, UUID v4 `transaction_id`, and
/// (for `"embedded"` recipients) opaque `client_user_id` values.
pub async fn create_attempt(
    request_ref: &str,
    recipients: &[NewAttemptRecipient],
    request_id: Option<&str>,
) -> Result<(DocuSignEnvelopeAttempt, Vec<DocuSignEnvelopeRecipient>)> {
    let trimmed_ref = request_ref.trim();
    if trimmed_ref.is_empty() {
        return Err(DocuSignError::InvalidInput {
            reason: "request_ref cannot be empty".into(),
        });
    }

    let existing = DocuSignEnvelopeAttempt::query()
        .filter(DocuSignEnvelopeAttempt::request_ref.eq(trimmed_ref))
        .order_by(DocuSignEnvelopeAttempt::attempt_number.desc())
        .get()
        .await
        .map_err(map_db_err)?;

    if let Some(active) = existing.iter().find(|row| row.is_active) {
        return Err(DocuSignError::Conflict {
            reason: format!(
                "request_ref already has active attempt {} in state `{}`",
                active.id, active.state
            ),
        });
    }

    let next_number = existing
        .first()
        .map_or(1, |row| row.attempt_number.saturating_add(1));

    let correlation_ref = generate_correlation_ref("ds");
    let transaction_id = generate_transaction_id();
    let now = Timestamp::now();

    let attempt = create!(DocuSignEnvelopeAttempt {
        request_ref: trimmed_ref.to_owned(),
        attempt_number: next_number,
        external_correlation_ref: correlation_ref,
        transaction_id,
        envelope_id: None,
        account_id: None,
        superseded_by_attempt_id: None,
        state: AttemptState::PendingDispatch.as_str().to_owned(),
        terminal_reason_code: None,
        handoff_state: None,
        external_document_ref: None,
        handoff_attempt_count: 0,
        is_active: true,
        last_vendor_event_at: None,
        created_at: now,
        updated_at: now,
    })
    .await
    .map_err(|err| {
        if is_unique_violation(&err) {
            DocuSignError::Conflict {
                reason: "concurrent active attempt already exists for request_ref".into(),
            }
        } else {
            map_db_err(err)
        }
    })?;

    let mut created_recipients = Vec::with_capacity(recipients.len());
    for rec in recipients {
        let client_user_id = if rec.signing_mode == "embedded" {
            Some(generate_client_user_id())
        } else {
            None
        };

        let row = create!(DocuSignEnvelopeRecipient {
            envelope_attempt_id: attempt.id,
            recipient_id: rec.recipient_id.clone(),
            recipient_role: rec.recipient_role.clone(),
            signing_mode: rec.signing_mode.clone(),
            routing_order: rec.routing_order,
            client_user_id,
            status: "created".to_owned(),
            signed_at: None,
            declined_at: None,
            created_at: now,
            updated_at: now,
        })
        .await
        .map_err(map_db_err)?;

        created_recipients.push(row);
    }

    record_audit_event(
        attempt.id,
        request_id,
        None,
        AttemptState::PendingDispatch,
        TransitionSource::Dispatch,
        None,
    )
    .await?;

    Ok((attempt, created_recipients))
}

/// Mark a `pending_dispatch` attempt as `dispatching` immediately before `POST .../envelopes`.
pub async fn mark_dispatching(
    attempt_id: i64,
    request_id: Option<&str>,
) -> Result<DocuSignEnvelopeAttempt> {
    let mut attempt = find_attempt(attempt_id).await?;
    let current = parse_attempt_state(&attempt.state)?;
    current.ensure_transition(AttemptState::Dispatching)?;

    let now = Timestamp::now();
    update!(attempt {
        state: AttemptState::Dispatching.as_str().to_owned(),
        is_active: true,
        updated_at: now,
    })
    .await
    .map_err(map_db_err)?;

    record_audit_event(
        attempt.id,
        request_id,
        Some(current),
        AttemptState::Dispatching,
        TransitionSource::Dispatch,
        None,
    )
    .await?;

    emit_status_changed(
        &attempt,
        current,
        AttemptState::Dispatching,
        TransitionSource::Dispatch,
    )
    .await;
    Ok(attempt)
}

/// Attach a DocuSign `envelope_id` and transition to `sent`.
pub async fn mark_sent(
    attempt_id: i64,
    vendor_envelope_id: &str,
    account_id: Option<&str>,
    source: TransitionSource,
    request_id: Option<&str>,
) -> Result<DocuSignEnvelopeAttempt> {
    let mut attempt = find_attempt(attempt_id).await?;
    let current = parse_attempt_state(&attempt.state)?;
    current.ensure_transition(AttemptState::Sent)?;

    let now = Timestamp::now();
    update!(attempt {
        envelope_id: Some(vendor_envelope_id.to_owned()),
        account_id: account_id.map(str::to_owned),
        state: AttemptState::Sent.as_str().to_owned(),
        is_active: true,
        updated_at: now,
    })
    .await
    .map_err(map_db_err)?;

    record_audit_event(
        attempt.id,
        request_id,
        Some(current),
        AttemptState::Sent,
        source,
        None,
    )
    .await?;

    emit_status_changed(&attempt, current, AttemptState::Sent, source).await;
    Ok(attempt)
}

/// Record a definite create failure (no vendor envelope created) and release the active guard.
pub async fn mark_dispatch_failed(
    attempt_id: i64,
    reason_code: &str,
    source: TransitionSource,
    request_id: Option<&str>,
) -> Result<DocuSignEnvelopeAttempt> {
    let mut attempt = find_attempt(attempt_id).await?;
    let current = parse_attempt_state(&attempt.state)?;
    current.ensure_transition(AttemptState::DispatchFailed)?;

    let now = Timestamp::now();
    update!(attempt {
        state: AttemptState::DispatchFailed.as_str().to_owned(),
        terminal_reason_code: Some(reason_code.to_owned()),
        is_active: false,
        updated_at: now,
    })
    .await
    .map_err(map_db_err)?;

    record_audit_event(
        attempt.id,
        request_id,
        Some(current),
        AttemptState::DispatchFailed,
        source,
        Some(reason_code),
    )
    .await?;

    emit_status_changed(&attempt, current, AttemptState::DispatchFailed, source).await;
    Ok(attempt)
}

/// Record an ambiguous create timeout/error while keeping `is_active = true` to block duplicate sends.
pub async fn mark_dispatch_unknown(
    attempt_id: i64,
    reason_code: &str,
    request_id: Option<&str>,
) -> Result<DocuSignEnvelopeAttempt> {
    let mut attempt = find_attempt(attempt_id).await?;
    let current = parse_attempt_state(&attempt.state)?;
    current.ensure_transition(AttemptState::DispatchUnknown)?;

    let now = Timestamp::now();
    update!(attempt {
        state: AttemptState::DispatchUnknown.as_str().to_owned(),
        terminal_reason_code: Some(reason_code.to_owned()),
        is_active: true,
        updated_at: now,
    })
    .await
    .map_err(map_db_err)?;

    record_audit_event(
        attempt.id,
        request_id,
        Some(current),
        AttemptState::DispatchUnknown,
        TransitionSource::Dispatch,
        Some(reason_code),
    )
    .await?;

    emit_status_changed(
        &attempt,
        current,
        AttemptState::DispatchUnknown,
        TransitionSource::Dispatch,
    )
    .await;
    Ok(attempt)
}

/// Apply a monotonic state transition (never regressing terminal states or earlier timestamps).
pub async fn transition_attempt_monotonic(
    attempt_id: i64,
    target: AttemptState,
    vendor_generated_at: Option<Timestamp>,
    source: TransitionSource,
    reason_code: Option<&str>,
    request_id: Option<&str>,
) -> Result<TransitionOutcome> {
    let mut attempt = find_attempt(attempt_id).await?;
    let current = parse_attempt_state(&attempt.state)?;

    if current == target || current.is_terminal() || target.rank() < current.rank() {
        return Ok(TransitionOutcome::IgnoredStale { current });
    }

    if let (Some(prev_ts), Some(incoming_ts)) = (attempt.last_vendor_event_at, vendor_generated_at)
        && incoming_ts < prev_ts
    {
        return Ok(TransitionOutcome::IgnoredStale { current });
    }

    if !current.can_transition_to(target) {
        return Ok(TransitionOutcome::IgnoredStale { current });
    }

    let now = Timestamp::now();
    let new_active = target.blocks_new_attempt();
    let new_handoff = if target == AttemptState::SigningCompleted && attempt.handoff_state.is_none()
    {
        Some(HandoffState::AwaitingRetrieval.as_str().to_owned())
    } else {
        attempt.handoff_state.clone()
    };

    let last_ts = vendor_generated_at.or(attempt.last_vendor_event_at);
    let reason_owned = reason_code
        .map(str::to_owned)
        .or_else(|| attempt.terminal_reason_code.clone());

    update!(attempt {
        state: target.as_str().to_owned(),
        is_active: new_active,
        handoff_state: new_handoff,
        terminal_reason_code: reason_owned,
        last_vendor_event_at: last_ts,
        updated_at: now,
    })
    .await
    .map_err(map_db_err)?;

    record_audit_event(
        attempt.id,
        request_id,
        Some(current),
        target,
        source,
        reason_code,
    )
    .await?;

    emit_status_changed(&attempt, current, target, source).await;
    Ok(TransitionOutcome::Advanced {
        from: current,
        to: target,
    })
}

/// Mark a terminal/voided/declined/failed attempt as `superseded` by `replacement_attempt_id`.
pub async fn supersede_attempt(
    old_attempt_id: i64,
    replacement_attempt_id: i64,
    reason_code: &str,
    request_id: Option<&str>,
) -> Result<DocuSignEnvelopeAttempt> {
    let mut attempt = find_attempt(old_attempt_id).await?;
    let current = parse_attempt_state(&attempt.state)?;
    current.ensure_transition(AttemptState::Superseded)?;

    let now = Timestamp::now();
    update!(attempt {
        state: AttemptState::Superseded.as_str().to_owned(),
        superseded_by_attempt_id: Some(replacement_attempt_id),
        terminal_reason_code: Some(reason_code.to_owned()),
        is_active: false,
        updated_at: now,
    })
    .await
    .map_err(map_db_err)?;

    record_audit_event(
        attempt.id,
        request_id,
        Some(current),
        AttemptState::Superseded,
        TransitionSource::Ops,
        Some(reason_code),
    )
    .await?;

    Ok(attempt)
}

/// Update an attempt's artifact handoff state.
///
/// Enforces the hard invariant that `HandoffState::StoredConfirmed` requires a non-empty
/// authoritative `external_document_ref`.
pub async fn record_handoff_state(
    attempt_id: i64,
    state: HandoffState,
    external_document_ref: Option<&str>,
    increment_attempt: bool,
) -> Result<DocuSignEnvelopeAttempt> {
    if state == HandoffState::StoredConfirmed {
        let valid_ref = external_document_ref
            .map(str::trim)
            .is_some_and(|r| !r.is_empty());
        if !valid_ref {
            return Err(DocuSignError::InvalidInput {
                reason: "stored_confirmed requires a non-empty external_document_ref".into(),
            });
        }
    }

    let mut attempt = find_attempt(attempt_id).await?;
    let now = Timestamp::now();
    let count = if increment_attempt {
        attempt.handoff_attempt_count.saturating_add(1)
    } else {
        attempt.handoff_attempt_count
    };
    let doc_ref = external_document_ref
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .or_else(|| attempt.external_document_ref.clone());

    update!(attempt {
        handoff_state: Some(state.as_str().to_owned()),
        external_document_ref: doc_ref,
        handoff_attempt_count: count,
        updated_at: now,
    })
    .await
    .map_err(map_db_err)?;

    Ok(attempt)
}

/// Update a recipient's status from a recipient-level Connect event.
pub async fn update_recipient_status(
    attempt_id: i64,
    recipient_id: &str,
    status: &str,
    vendor_generated_at: Option<Timestamp>,
) -> Result<bool> {
    let maybe = DocuSignEnvelopeRecipient::query()
        .filter(DocuSignEnvelopeRecipient::envelope_attempt_id.eq(attempt_id))
        .filter(DocuSignEnvelopeRecipient::recipient_id.eq(recipient_id))
        .first()
        .await
        .map_err(map_db_err)?;

    let Some(mut rec) = maybe else {
        return Ok(false);
    };

    let now = Timestamp::now();
    let ts = vendor_generated_at.unwrap_or(now);
    let signed_at = if status == "completed" {
        rec.signed_at.or(Some(ts))
    } else {
        rec.signed_at
    };
    let declined_at = if status == "declined" {
        rec.declined_at.or(Some(ts))
    } else {
        rec.declined_at
    };

    update!(rec {
        status: status.to_owned(),
        signed_at: signed_at,
        declined_at: declined_at,
        updated_at: now,
    })
    .await
    .map_err(map_db_err)?;

    Ok(true)
}

/// Durably commit an HMAC-verified webhook receipt (raw payload encrypted at rest with `APP_KEY`).
pub async fn commit_receipt(
    raw_body: &[u8],
    payload: &ConnectWebhookPayload,
) -> Result<CommitOutcome> {
    let dedupe_key_hash = payload.dedupe_key_hash();
    let payload_hash = sha256_hex(raw_body);

    if let Some(existing) = DocuSignEventReceipt::query()
        .filter(DocuSignEventReceipt::dedupe_key_hash.eq(&dedupe_key_hash))
        .first()
        .await
        .map_err(map_db_err)?
    {
        if existing.state == ReceiptState::PendingEnqueue.as_str()
            && let Some(attempt_id) = existing.envelope_attempt_id
        {
            return Ok(CommitOutcome::NeedsEnqueue {
                receipt_id: existing.id,
                attempt_id,
            });
        }
        return Ok(CommitOutcome::DuplicateHandled {
            receipt_id: existing.id,
            attempt_id: existing.envelope_attempt_id,
        });
    }

    let raw_text =
        std::str::from_utf8(raw_body).map_err(|_| DocuSignError::InvalidWebhookPayload {
            reason: "webhook body is not valid UTF-8",
        })?;
    let encrypted_payload = crypt::encrypt_string(raw_text).map_err(|err| {
        DocuSignError::Crypto(format!("failed to encrypt webhook receipt: {err}"))
    })?;

    let vendor_envelope_id = payload
        .data
        .envelope_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);

    let matched_attempt = match vendor_envelope_id.as_deref() {
        Some(env_id) => find_attempt_by_envelope_id(env_id).await?,
        None => None,
    };

    let vendor_generated_at = payload
        .generated_date_time
        .as_deref()
        .and_then(parse_iso_timestamp);
    let event_kind = payload.event_kind().as_str().to_owned();
    let now = Timestamp::now();

    let (attempt_id_opt, initial_state) = match matched_attempt {
        Some(ref attempt) => (Some(attempt.id), ReceiptState::PendingEnqueue),
        None => (None, ReceiptState::Unresolved),
    };

    let created = create!(DocuSignEventReceipt {
        dedupe_key_hash: dedupe_key_hash.clone(),
        payload_hash,
        envelope_attempt_id: attempt_id_opt,
        vendor_envelope_id,
        event_kind,
        encrypted_payload,
        vendor_generated_at,
        state: initial_state.as_str().to_owned(),
        processing_started_at: None,
        processing_attempt_count: 0,
        safe_error_code: None,
        received_at: now,
        processed_at: None,
        created_at: now,
        updated_at: now,
    })
    .await;

    let receipt = match created {
        Ok(row) => row,
        Err(err) => {
            if is_unique_violation(&err)
                && let Some(existing) = DocuSignEventReceipt::query()
                    .filter(DocuSignEventReceipt::dedupe_key_hash.eq(&dedupe_key_hash))
                    .first()
                    .await
                    .map_err(map_db_err)?
            {
                return Ok(CommitOutcome::DuplicateHandled {
                    receipt_id: existing.id,
                    attempt_id: existing.envelope_attempt_id,
                });
            }
            return Err(map_db_err(err));
        }
    };

    match attempt_id_opt {
        Some(attempt_id) => Ok(CommitOutcome::Inserted {
            receipt_id: receipt.id,
            attempt_id,
        }),
        None => Ok(CommitOutcome::Unresolved {
            receipt_id: receipt.id,
        }),
    }
}

/// Atomically claim a receipt for processing with lease protection.
///
/// Returns `Ok(Some(receipt))` when this worker won the claim, or `Ok(None)` when another
/// worker already owns an active lease, the receipt is already terminal, or the attempt cap
/// was reached.
pub async fn claim_receipt_for_processing(
    receipt_id: i64,
    lease_seconds: u64,
    max_attempts: i64,
) -> Result<Option<DocuSignEventReceipt>> {
    let now = Timestamp::now();
    let lease_cutoff =
        Timestamp::from_second(now.as_second().saturating_sub(lease_seconds as i64)).unwrap_or(now);

    let claimed_rows = db::query!(
        "UPDATE docusign_event_receipts \
         SET state = 'processing', \
             processing_started_at = {now}, \
             processing_attempt_count = processing_attempt_count + 1, \
             updated_at = {now} \
         WHERE id = {receipt_id} \
           AND processing_attempt_count < {max_attempts} \
           AND ( \
             state IN ('pending_enqueue', 'enqueued') \
             OR (state = 'processing' AND (processing_started_at IS NULL OR processing_started_at <= {lease_cutoff})) \
           )"
    )
    .update()
    .await
    .map_err(map_db_err)?;

    if claimed_rows == 0 {
        return Ok(None);
    }

    DocuSignEventReceipt::find(receipt_id)
        .await
        .map_err(map_db_err)
}

/// Decrypt a stored receipt's raw JSON payload in memory (never log the returned payload).
pub fn decrypt_receipt_payload(receipt: &DocuSignEventReceipt) -> Result<ConnectWebhookPayload> {
    let raw_json = crypt::decrypt_string(&receipt.encrypted_payload).map_err(|err| {
        DocuSignError::Crypto(format!("failed to decrypt webhook receipt: {err}"))
    })?;
    ConnectWebhookPayload::parse(raw_json.as_bytes())
}

/// Update a receipt's outbox state and optional sanitized error code.
pub async fn mark_receipt_state(
    receipt_id: i64,
    state: ReceiptState,
    safe_error_code: Option<&str>,
) -> Result<()> {
    let Some(mut receipt) = DocuSignEventReceipt::find(receipt_id)
        .await
        .map_err(map_db_err)?
    else {
        return Err(DocuSignError::NotFound {
            resource: "webhook receipt",
        });
    };

    let now = Timestamp::now();
    let processed_at = if matches!(
        state,
        ReceiptState::Processed
            | ReceiptState::IgnoredDuplicate
            | ReceiptState::IgnoredStale
            | ReceiptState::Failed
    ) {
        Some(now)
    } else {
        receipt.processed_at
    };

    update!(receipt {
        state: state.as_str().to_owned(),
        safe_error_code: safe_error_code.map(str::to_owned),
        processed_at: processed_at,
        updated_at: now,
    })
    .await
    .map_err(map_db_err)?;

    Ok(())
}

/// Recover expired `processing` leases, move exhausted receipts to `failed`, optionally
/// re-resolve `unresolved` receipts against newly committed attempts, and list receipts
/// ready to be re-enqueued.
pub async fn sweep_stale_receipts(
    lease_seconds: u64,
    max_attempts: i64,
    resolve_unresolved: bool,
    dry_run: bool,
) -> Result<SweepReport> {
    let mut report = SweepReport::default();
    let now = Timestamp::now();
    let lease_cutoff =
        Timestamp::from_second(now.as_second().saturating_sub(lease_seconds as i64)).unwrap_or(now);

    let all_processing = DocuSignEventReceipt::query()
        .filter(DocuSignEventReceipt::state.eq(ReceiptState::Processing.as_str()))
        .get()
        .await
        .map_err(map_db_err)?;

    for mut row in all_processing {
        let expired = row
            .processing_started_at
            .is_none_or(|started| started <= lease_cutoff);
        if !expired {
            continue;
        }

        if i64::from(row.processing_attempt_count) >= max_attempts {
            report.moved_to_failed += 1;
            if !dry_run {
                update!(row {
                    state: ReceiptState::Failed.as_str().to_owned(),
                    safe_error_code: Some("lease_attempts_exhausted".to_owned()),
                    processed_at: Some(now),
                    updated_at: now,
                })
                .await
                .map_err(map_db_err)?;
            }
        } else {
            report.leases_rearmed += 1;
            report.ready_to_enqueue.push(row.id);
            if !dry_run {
                update!(row {
                    state: ReceiptState::PendingEnqueue.as_str().to_owned(),
                    processing_started_at: None,
                    safe_error_code: Some("lease_expired_rearmed".to_owned()),
                    updated_at: now,
                })
                .await
                .map_err(map_db_err)?;
            }
        }
    }

    if resolve_unresolved {
        let unresolved = DocuSignEventReceipt::query()
            .filter(DocuSignEventReceipt::state.eq(ReceiptState::Unresolved.as_str()))
            .filter(DocuSignEventReceipt::safe_error_code.is_null())
            .get()
            .await
            .map_err(map_db_err)?;

        for mut row in unresolved {
            let Some(env_id) = row.vendor_envelope_id.as_deref() else {
                continue;
            };
            if let Some(attempt) = find_attempt_by_envelope_id(env_id).await? {
                report.unresolved_resolved += 1;
                report.ready_to_enqueue.push(row.id);
                if !dry_run {
                    update!(row {
                        envelope_attempt_id: Some(attempt.id),
                        state: ReceiptState::PendingEnqueue.as_str().to_owned(),
                        safe_error_code: None,
                        updated_at: now,
                    })
                    .await
                    .map_err(map_db_err)?;
                }
            }
        }
    }

    let pending = DocuSignEventReceipt::query()
        .filter(DocuSignEventReceipt::state.eq(ReceiptState::PendingEnqueue.as_str()))
        .get()
        .await
        .map_err(map_db_err)?;

    for row in pending {
        if !report.ready_to_enqueue.contains(&row.id) {
            report.ready_to_enqueue.push(row.id);
        }
    }

    Ok(report)
}

/// Find an attempt by its internal `id`.
pub async fn find_attempt(attempt_id: i64) -> Result<DocuSignEnvelopeAttempt> {
    DocuSignEnvelopeAttempt::find(attempt_id)
        .await
        .map_err(map_db_err)?
        .ok_or(DocuSignError::NotFound {
            resource: "envelope attempt",
        })
}

/// Find an attempt by DocuSign vendor `envelope_id`.
pub async fn find_attempt_by_envelope_id(
    vendor_envelope_id: &str,
) -> Result<Option<DocuSignEnvelopeAttempt>> {
    DocuSignEnvelopeAttempt::query()
        .filter(DocuSignEnvelopeAttempt::envelope_id.eq(vendor_envelope_id))
        .first()
        .await
        .map_err(map_db_err)
}

/// Return attempts currently stuck in `dispatch_unknown`.
pub async fn list_unknown_attempts() -> Result<Vec<DocuSignEnvelopeAttempt>> {
    DocuSignEnvelopeAttempt::query()
        .filter(DocuSignEnvelopeAttempt::state.eq(AttemptState::DispatchUnknown.as_str()))
        .order_by(DocuSignEnvelopeAttempt::id.asc())
        .get()
        .await
        .map_err(map_db_err)
}

/// Return non-terminal dispatched attempts (`sent` or `delivered`) for optional AD-14 status polling.
pub async fn list_active_dispatched_attempts() -> Result<Vec<DocuSignEnvelopeAttempt>> {
    DocuSignEnvelopeAttempt::query()
        .filter(DocuSignEnvelopeAttempt::state.is_in([
            AttemptState::Sent.as_str(),
            AttemptState::Delivered.as_str(),
        ]))
        .order_by(DocuSignEnvelopeAttempt::id.asc())
        .get()
        .await
        .map_err(map_db_err)
}

/// Collect summary counts for CLI/ops status inspection.
pub async fn status_counts() -> Result<StoreStatusCounts> {
    let attempts_pending_dispatch = DocuSignEnvelopeAttempt::query()
        .filter(DocuSignEnvelopeAttempt::state.eq(AttemptState::PendingDispatch.as_str()))
        .count()
        .await
        .map_err(map_db_err)? as i64;
    let attempts_dispatch_unknown = DocuSignEnvelopeAttempt::query()
        .filter(DocuSignEnvelopeAttempt::state.eq(AttemptState::DispatchUnknown.as_str()))
        .count()
        .await
        .map_err(map_db_err)? as i64;
    let attempts_in_flight = DocuSignEnvelopeAttempt::query()
        .filter(DocuSignEnvelopeAttempt::state.is_in([
            AttemptState::Sent.as_str(),
            AttemptState::Delivered.as_str(),
        ]))
        .count()
        .await
        .map_err(map_db_err)? as i64;
    let attempts_signing_completed = DocuSignEnvelopeAttempt::query()
        .filter(DocuSignEnvelopeAttempt::state.eq(AttemptState::SigningCompleted.as_str()))
        .count()
        .await
        .map_err(map_db_err)? as i64;
    let receipts_pending_enqueue = DocuSignEventReceipt::query()
        .filter(DocuSignEventReceipt::state.eq(ReceiptState::PendingEnqueue.as_str()))
        .count()
        .await
        .map_err(map_db_err)? as i64;
    let receipts_processing = DocuSignEventReceipt::query()
        .filter(DocuSignEventReceipt::state.eq(ReceiptState::Processing.as_str()))
        .count()
        .await
        .map_err(map_db_err)? as i64;
    let receipts_unresolved = DocuSignEventReceipt::query()
        .filter(DocuSignEventReceipt::state.eq(ReceiptState::Unresolved.as_str()))
        .count()
        .await
        .map_err(map_db_err)? as i64;
    let receipts_failed = DocuSignEventReceipt::query()
        .filter(DocuSignEventReceipt::state.eq(ReceiptState::Failed.as_str()))
        .count()
        .await
        .map_err(map_db_err)? as i64;

    Ok(StoreStatusCounts {
        attempts_pending_dispatch,
        attempts_dispatch_unknown,
        attempts_in_flight,
        attempts_signing_completed,
        receipts_pending_enqueue,
        receipts_processing,
        receipts_unresolved,
        receipts_failed,
    })
}

async fn record_audit_event(
    envelope_attempt_id: i64,
    request_id: Option<&str>,
    from_state: Option<AttemptState>,
    to_state: AttemptState,
    source: TransitionSource,
    reason_code: Option<&str>,
) -> Result<()> {
    let now = Timestamp::now();
    create!(DocuSignAttemptEvent {
        envelope_attempt_id,
        request_id: request_id.map(str::to_owned),
        from_state: from_state.map(|s| s.as_str().to_owned()),
        to_state: to_state.as_str().to_owned(),
        source: source.as_str().to_owned(),
        reason_code: reason_code.map(str::to_owned),
        occurred_at: now,
        created_at: now,
        updated_at: now,
    })
    .await
    .map_err(map_db_err)?;

    Ok(())
}

async fn emit_status_changed(
    attempt: &DocuSignEnvelopeAttempt,
    from_state: AttemptState,
    to_state: AttemptState,
    source: TransitionSource,
) {
    let _ = event::dispatch(DocuSignEnvelopeStatusChanged {
        attempt_id: attempt.id,
        request_ref: attempt.request_ref.clone(),
        from_state,
        to_state,
        source: source.as_str().to_owned(),
        vendor_envelope_id: attempt.envelope_id.clone(),
    })
    .await;
}

fn parse_attempt_state(raw: &str) -> Result<AttemptState> {
    AttemptState::parse(raw)
        .ok_or_else(|| DocuSignError::Internal(format!("unknown attempt state `{raw}`")))
}

fn parse_iso_timestamp(raw: &str) -> Option<Timestamp> {
    raw.trim().parse::<Timestamp>().ok()
}

fn is_unique_violation(err: &laravel::Error) -> bool {
    let msg = err.to_string().to_ascii_lowercase();
    msg.contains("unique")
        || msg.contains("duplicate key")
        || msg.contains("duplicate entry")
        || msg.contains("23505")
        || msg.contains("1062")
        || msg.contains("2067")
}

fn map_db_err(err: laravel::Error) -> DocuSignError {
    DocuSignError::Internal(err.to_string())
}
