//! Built-in queued jobs for webhook processing, `dispatch_unknown` reconciliation,
//! and transient completed-artifact retrieval + handoff (requires `database` feature).

use laravel::config::Section;
use laravel::container::Inject;
use laravel::event;
use laravel::queue::{Queueable, job};

use crate::client::DocuSignClient;
use crate::config::DocuSignConfig;
use crate::error::{DocuSignError, Result};
use crate::events::{DocuSignDocumentsHandoffFailed, DocuSignDocumentsStored};
use crate::handoff::{CompletedArtifact, HandoffSinkHolder};
use crate::models::lifecycle::{AttemptState, HandoffState, ReceiptState, TransitionSource};
use crate::store::{
    TransitionOutcome, claim_receipt_for_processing, decrypt_receipt_payload, find_attempt,
    mark_dispatch_failed, mark_receipt_state, mark_sent, record_handoff_state,
    transition_attempt_monotonic, update_recipient_status,
};

/// Optional envelope custom field name checked for defense-in-depth correlation verification.
pub const CORRELATION_CUSTOM_FIELD_NAME: &str = "external_correlation_ref";

/// Asynchronously processes a durably committed DocuSign Connect webhook receipt.
#[derive(Debug, Clone, Queueable)]
pub struct ProcessDocuSignWebhookJob {
    /// Local `docusign_event_receipts.id` to claim and process.
    pub receipt_id: i64,
}

#[job(
    name = "docusign.process_webhook",
    queue = "docusign_webhooks",
    tries = 5,
    backoff = [10.seconds(), 30.seconds(), 2.minutes()],
    timeout = 60.seconds(),
)]
impl ProcessDocuSignWebhookJob {
    async fn handle(self, config: Section<DocuSignConfig>) -> laravel::Result<()> {
        let Some(receipt) = claim_receipt_for_processing(
            self.receipt_id,
            config.receipt_lease_seconds,
            config.receipt_max_attempts,
        )
        .await?
        else {
            return Ok(());
        };

        let result = process_claimed_receipt(&receipt, &config).await;
        if let Err(err) = result {
            let terminal =
                i64::from(receipt.processing_attempt_count) >= config.receipt_max_attempts;
            let next_state = if terminal {
                ReceiptState::Failed
            } else {
                ReceiptState::PendingEnqueue
            };
            let _ = mark_receipt_state(receipt.id, next_state, Some(err.safe_code())).await;
            return Err(err.into());
        }

        Ok(())
    }
}

async fn process_claimed_receipt(
    receipt: &crate::store::DocuSignEventReceipt,
    config: &DocuSignConfig,
) -> Result<()> {
    let payload = decrypt_receipt_payload(receipt)?;
    let event_kind = payload.event_kind();

    let Some(attempt_id) = receipt.envelope_attempt_id else {
        mark_receipt_state(
            receipt.id,
            ReceiptState::Unresolved,
            Some("missing_attempt_link"),
        )
        .await?;
        return Ok(());
    };

    let attempt = find_attempt(attempt_id).await?;

    // Defense-in-depth correlation check: if the payload echoes our opaque custom field
    // and it disagrees with the matched attempt, quarantine as `unresolved` rather than rebinding.
    if let Some(echoed) = payload.text_custom_field(CORRELATION_CUSTOM_FIELD_NAME)
        && echoed.trim() != attempt.external_correlation_ref
    {
        tracing::warn!(
            receipt_id = receipt.id,
            attempt_id = attempt.id,
            "Webhook external_correlation_ref mismatch; quarantining as unresolved"
        );
        mark_receipt_state(
            receipt.id,
            ReceiptState::Unresolved,
            Some("correlation_mismatch"),
        )
        .await?;
        return Ok(());
    }

    if let (Some(recipient_id), Some(recipient_status)) = (
        payload.data.recipient_id.as_deref(),
        event_kind.to_recipient_status(),
    ) {
        let _ = update_recipient_status(
            attempt.id,
            recipient_id,
            recipient_status,
            receipt.vendor_generated_at,
        )
        .await?;
    }

    let Some(target_state) = event_kind.to_attempt_state() else {
        mark_receipt_state(receipt.id, ReceiptState::Processed, None).await?;
        return Ok(());
    };

    let outcome = transition_attempt_monotonic(
        attempt.id,
        target_state,
        receipt.vendor_generated_at,
        TransitionSource::Webhook,
        Some(event_kind.as_str()),
        None,
    )
    .await?;

    match outcome {
        TransitionOutcome::Advanced { to, .. } => {
            mark_receipt_state(receipt.id, ReceiptState::Processed, None).await?;

            if to == AttemptState::SigningCompleted && config.auto_handoff_documents {
                let _ = RetrieveCompletedDocumentsJob {
                    attempt_id: attempt.id,
                }
                .dispatch()
                .on_queue(config.documents_queue.clone())
                .await;
            }
        }
        TransitionOutcome::IgnoredStale { .. } => {
            mark_receipt_state(receipt.id, ReceiptState::IgnoredStale, None).await?;
        }
    }

    Ok(())
}

/// Reconciles an ambiguous `dispatch_unknown` attempt via `GET .../envelopes?transaction_ids=...`.
#[derive(Debug, Clone, Queueable)]
pub struct ReconcileUnknownAttemptJob {
    /// Local `docusign_envelope_attempts.id` to reconcile.
    pub attempt_id: i64,
}

#[job(
    name = "docusign.reconcile_unknown",
    queue = "docusign_dispatch",
    tries = 3,
    backoff = [15.seconds(), 60.seconds()],
    timeout = 60.seconds(),
)]
impl ReconcileUnknownAttemptJob {
    async fn handle(self, client: Inject<DocuSignClient>) -> laravel::Result<()> {
        let attempt = find_attempt(self.attempt_id).await?;
        if attempt.state != AttemptState::DispatchUnknown.as_str() {
            return Ok(());
        }

        let found = client
            .envelopes()
            .reconcile_by_transaction_id(&attempt.transaction_id)
            .await?;

        match found {
            Some(envelope) => {
                if let Some(env_id) = envelope.envelope_id.as_deref() {
                    let _ = mark_sent(
                        attempt.id,
                        env_id,
                        client.config().account_id.as_deref(),
                        TransitionSource::ReconcileTx,
                        None,
                    )
                    .await?;
                    if let Some(vendor_state) = envelope
                        .status
                        .as_deref()
                        .and_then(AttemptState::from_vendor_status)
                    {
                        let _ = transition_attempt_monotonic(
                            attempt.id,
                            vendor_state,
                            None,
                            TransitionSource::ReconcileTx,
                            envelope.status.as_deref(),
                            None,
                        )
                        .await?;
                    }
                }
            }
            None => {
                let _ = mark_dispatch_failed(
                    attempt.id,
                    "reconciled_absent",
                    TransitionSource::ReconcileTx,
                    None,
                )
                .await?;
            }
        }

        Ok(())
    }
}

/// Downloads completed PDF + certificate transiently and pushes them to the registered
/// [`DocumentHandoffSink`](crate::DocumentHandoffSink).
///
/// Only marks `handoff_state = stored_confirmed` after the sink returns a non-empty
/// authoritative document reference.
#[derive(Debug, Clone, Queueable)]
pub struct RetrieveCompletedDocumentsJob {
    /// Local `docusign_envelope_attempts.id` whose signing completed.
    pub attempt_id: i64,
}

#[job(
    name = "docusign.retrieve_documents",
    queue = "docusign_documents",
    tries = 3,
    backoff = [15.seconds(), 60.seconds()],
    timeout = 120.seconds(),
)]
impl RetrieveCompletedDocumentsJob {
    async fn handle(
        self,
        client: Inject<DocuSignClient>,
        sink_holder: Inject<HandoffSinkHolder>,
    ) -> laravel::Result<()> {
        let attempt = find_attempt(self.attempt_id).await?;

        if attempt.handoff_state.as_deref() == Some(HandoffState::StoredConfirmed.as_str())
            && attempt
                .external_document_ref
                .as_deref()
                .is_some_and(|r| !r.is_empty())
        {
            return Ok(());
        }

        let Some(vendor_envelope_id) = attempt.envelope_id.clone() else {
            return Err(DocuSignError::InvalidInput {
                reason: "attempt has no vendor envelope_id for document retrieval".into(),
            }
            .into());
        };

        let Some(sink) = sink_holder.get() else {
            let _ = record_handoff_state(attempt.id, HandoffState::AwaitingRetrieval, None, false)
                .await;
            return Ok(());
        };

        let _ = record_handoff_state(attempt.id, HandoffState::Retrieving, None, true).await?;

        let bundle = match client
            .documents()
            .download_completed_bundle(&vendor_envelope_id)
            .await
        {
            Ok(bundle) => bundle,
            Err(err) => {
                let next = if err.is_retryable_read() {
                    HandoffState::RetrievalFailedRetryable
                } else {
                    HandoffState::HandoffFailedTerminal
                };
                let _ = record_handoff_state(attempt.id, next, None, false).await;
                let _ = event::dispatch(DocuSignDocumentsHandoffFailed {
                    attempt_id: attempt.id,
                    request_ref: attempt.request_ref.clone(),
                    terminal: next == HandoffState::HandoffFailedTerminal,
                    safe_error_code: err.safe_code().to_owned(),
                })
                .await;
                return Err(err.into());
            }
        };

        let _ = record_handoff_state(attempt.id, HandoffState::PushingToStore, None, false).await?;

        let artifact = CompletedArtifact {
            attempt_id: attempt.id,
            request_ref: attempt.request_ref.clone(),
            vendor_envelope_id,
            idempotency_key: format!("{}:{}", attempt.request_ref, attempt.id),
            combined_pdf: bundle.combined_pdf.bytes,
            certificate_pdf: Some(bundle.certificate_pdf.bytes),
        };

        match sink.store_completed_artifact(artifact).await {
            Ok(stored_ref) if !stored_ref.reference.trim().is_empty() => {
                let _ = record_handoff_state(
                    attempt.id,
                    HandoffState::StoredConfirmed,
                    Some(&stored_ref.reference),
                    false,
                )
                .await?;
                let _ = event::dispatch(DocuSignDocumentsStored {
                    attempt_id: attempt.id,
                    request_ref: attempt.request_ref,
                    external_document_ref: stored_ref.reference,
                })
                .await;
                Ok(())
            }
            Ok(_) => {
                let err = DocuSignError::HandoffFailed {
                    retryable: true,
                    kind: "empty_document_reference",
                };
                let _ = record_handoff_state(
                    attempt.id,
                    HandoffState::StorageFailedRetryable,
                    None,
                    false,
                )
                .await;
                let _ = event::dispatch(DocuSignDocumentsHandoffFailed {
                    attempt_id: attempt.id,
                    request_ref: attempt.request_ref,
                    terminal: false,
                    safe_error_code: err.safe_code().to_owned(),
                })
                .await;
                Err(err.into())
            }
            Err(err) => {
                let next = if err.is_retryable_read() {
                    HandoffState::StorageFailedRetryable
                } else {
                    HandoffState::HandoffFailedTerminal
                };
                let _ = record_handoff_state(attempt.id, next, None, false).await;
                let _ = event::dispatch(DocuSignDocumentsHandoffFailed {
                    attempt_id: attempt.id,
                    request_ref: attempt.request_ref,
                    terminal: next == HandoffState::HandoffFailedTerminal,
                    safe_error_code: err.safe_code().to_owned(),
                })
                .await;
                Err(err.into())
            }
        }
    }
}
