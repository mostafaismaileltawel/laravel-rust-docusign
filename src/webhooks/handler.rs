//! Built-in DocuSign Connect webhook route handler.
//!
//! Security and reliability guarantees:
//! 1. Raw-body byte cap enforced **before** JSON parsing.
//! 2. Exact raw bytes verified constant-time against `X-DocuSign-Signature-1..N`
//!    across all configured HMAC secrets (fails closed when zero keys are configured).
//! 3. Invalid-HMAC requests are rejected immediately (`401`) and are **never** stored
//!    in `docusign_event_receipts`.
//! 4. When the `database` feature is enabled, valid receipts are committed encrypted
//!    at rest (`APP_KEY` via `laravel::crypt`) **before** dispatching the async queue job.
//! 5. Fast locked JSON envelope acknowledgment (`{ "data": { "received": true, ... } }`).

use laravel::config::Section;
use laravel::event;
use laravel::http::{Json, Response, StatusCode};
use laravel::prelude::*;
use serde_json::json;

use crate::config::DocuSignConfig;
use crate::error::DocuSignError;
use crate::events::DocuSignWebhookReceived;
use crate::webhooks::hmac::verify_request_signatures;
use crate::webhooks::payload::ConnectWebhookPayload;

/// `POST` handler for inbound DocuSign Connect 2.0 JSON SIM webhooks.
pub async fn webhook_handler(config: Section<DocuSignConfig>, request: Request) -> Response {
    let raw_bytes = match request.content() {
        Some(bytes) => bytes,
        None => {
            return error_response(
                StatusCode::BAD_REQUEST,
                "invalid_webhook_payload",
                "Expected raw request body for DocuSign webhook.",
            );
        }
    };

    if raw_bytes.len() > config.webhook_max_body_bytes {
        let err = DocuSignError::PayloadTooLarge {
            limit_bytes: config.webhook_max_body_bytes,
            actual_bytes: raw_bytes.len(),
        };
        return error_response(err.status(), err.safe_code(), &err.to_string());
    }

    let hmac_keys = config.hmac_keys();
    let sig_valid = verify_request_signatures(raw_bytes, request.headers(), &hmac_keys);

    if !sig_valid {
        tracing::warn!(
            hmac_valid = false,
            "Rejected DocuSign webhook with invalid signature"
        );
        return error_response(
            StatusCode::UNAUTHORIZED,
            "invalid_webhook_signature",
            "Invalid DocuSign webhook signature.",
        );
    }

    let payload = match ConnectWebhookPayload::parse(raw_bytes) {
        Ok(parsed) => parsed,
        Err(err) => {
            tracing::warn!(
                hmac_valid = true,
                error_code = err.safe_code(),
                "Rejected invalid DocuSign webhook payload"
            );
            return error_response(err.status(), err.safe_code(), &err.to_string());
        }
    };

    let event_kind = payload.event_kind();

    #[cfg(feature = "database")]
    {
        return handle_with_database(&config, raw_bytes, payload, event_kind).await;
    }

    #[cfg(not(feature = "database"))]
    {
        let _ = event::dispatch(DocuSignWebhookReceived {
            receipt_id: None,
            event_kind,
            envelope_id: payload.data.envelope_id,
            attempt_id: None,
            duplicate: false,
        })
        .await;

        (
            StatusCode::OK,
            Json(json!({
                "data": {
                    "received": true,
                    "duplicate": false
                }
            })),
        )
            .into_response()
    }
}

#[cfg(feature = "database")]
async fn handle_with_database(
    config: &DocuSignConfig,
    raw_bytes: &[u8],
    payload: ConnectWebhookPayload,
    event_kind: crate::webhooks::payload::ConnectEventKind,
) -> Response {
    use crate::jobs::ProcessDocuSignWebhookJob;
    use crate::models::lifecycle::ReceiptState;
    use crate::store::{CommitOutcome, commit_receipt, mark_receipt_state};

    let outcome = match commit_receipt(raw_bytes, &payload).await {
        Ok(out) => out,
        Err(err) => {
            tracing::error!(
                error_code = err.safe_code(),
                "Failed to durably commit DocuSign webhook receipt"
            );
            return error_response(
                StatusCode::SERVICE_UNAVAILABLE,
                "receipt_commit_failed",
                "Temporary failure persisting webhook receipt.",
            );
        }
    };

    match outcome {
        CommitOutcome::DuplicateHandled {
            receipt_id,
            attempt_id,
        } => {
            tracing::info!(
                receipt_id,
                hmac_valid = true,
                duplicate = true,
                "Duplicate DocuSign webhook ignored"
            );
            let _ = event::dispatch(DocuSignWebhookReceived {
                receipt_id: Some(receipt_id),
                event_kind,
                envelope_id: payload.data.envelope_id,
                attempt_id,
                duplicate: true,
            })
            .await;

            (
                StatusCode::OK,
                Json(json!({
                    "data": {
                        "received": true,
                        "duplicate": true
                    }
                })),
            )
                .into_response()
        }
        CommitOutcome::Unresolved { receipt_id } => {
            tracing::warn!(
                receipt_id,
                hmac_valid = true,
                duplicate = false,
                "Received DocuSign webhook for unknown envelope attempt"
            );
            let _ = event::dispatch(DocuSignWebhookReceived {
                receipt_id: Some(receipt_id),
                event_kind,
                envelope_id: payload.data.envelope_id,
                attempt_id: None,
                duplicate: false,
            })
            .await;

            let status = if config.webhook_unknown_envelope_status == 503 {
                StatusCode::SERVICE_UNAVAILABLE
            } else {
                StatusCode::OK
            };

            if status == StatusCode::SERVICE_UNAVAILABLE {
                error_response(
                    status,
                    "unresolved_envelope",
                    "Envelope attempt not yet registered.",
                )
            } else {
                (
                    status,
                    Json(json!({
                        "data": {
                            "received": true,
                            "duplicate": false,
                            "unresolved": true
                        }
                    })),
                )
                    .into_response()
            }
        }
        CommitOutcome::Inserted {
            receipt_id,
            attempt_id,
        }
        | CommitOutcome::NeedsEnqueue {
            receipt_id,
            attempt_id,
        } => {
            let dispatch_result = ProcessDocuSignWebhookJob { receipt_id }
                .dispatch()
                .on_queue(config.webhook_queue.clone())
                .await;

            if dispatch_result.is_err() {
                tracing::error!(
                    receipt_id,
                    "Failed to enqueue DocuSign webhook processing job; receipt stays pending_enqueue"
                );
                return error_response(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "queue_unavailable",
                    "Webhook receipt persisted; queue temporarily unavailable.",
                );
            }

            // Receipt row is the source of truth: even if marking `enqueued` fails,
            // the queued job still claims it atomically or the outbox sweep re-enqueues it.
            if let Err(err) = mark_receipt_state(receipt_id, ReceiptState::Enqueued, None).await {
                tracing::warn!(
                    receipt_id,
                    error_code = err.safe_code(),
                    "Failed to mark DocuSign receipt as enqueued after dispatch"
                );
            }

            let _ = event::dispatch(DocuSignWebhookReceived {
                receipt_id: Some(receipt_id),
                event_kind,
                envelope_id: payload.data.envelope_id,
                attempt_id: Some(attempt_id),
                duplicate: false,
            })
            .await;

            (
                StatusCode::OK,
                Json(json!({
                    "data": {
                        "received": true,
                        "duplicate": false
                    }
                })),
            )
                .into_response()
        }
    }
}

fn error_response(status: StatusCode, code: &str, message: &str) -> Response {
    (
        status,
        Json(json!({
            "error": {
                "code": code,
                "message": message,
                "details": {}
            }
        })),
    )
        .into_response()
}
