//! Testing helpers and fakes for applications integrating `laravel-docusign`.

use std::sync::{Arc, Mutex};

use laravel::http::header;
use serde_json::{Value, json};

use crate::handoff::{CompletedArtifact, DocumentHandoffSink, HandoffFuture, StoredArtifactRef};
use crate::webhooks::hmac::compute_signature;

/// Build a sample DocuSign Connect 2.0 JSON SIM webhook payload.
#[must_use]
pub fn sample_connect_payload(
    envelope_id: &str,
    event: &str,
    configuration_id: &str,
    generated_date_time: &str,
    retry_count: i64,
    correlation_ref: Option<&str>,
) -> Value {
    let mut data = json!({
        "accountId": "11111111-1111-1111-1111-111111111111",
        "userId": "22222222-2222-2222-2222-222222222222",
        "envelopeId": envelope_id,
    });

    if let Some(corr) = correlation_ref {
        data["envelopeSummary"] = json!({
            "customFields": {
                "textCustomFields": [
                    {
                        "name": "external_correlation_ref",
                        "value": corr
                    }
                ]
            }
        });
    }

    json!({
        "event": event,
        "apiVersion": "v2.1",
        "uri": format!("/restapi/v2.1/accounts/11111111-1111-1111-1111-111111111111/envelopes/{envelope_id}"),
        "retryCount": retry_count,
        "configurationId": configuration_id,
        "generatedDateTime": generated_date_time,
        "data": data
    })
}

/// Build an `(X-DocuSign-Signature-1, value)` pair for `raw_body`.
#[must_use]
pub fn signed_webhook_header(raw_body: &[u8], secret: &str) -> (&'static str, String) {
    (
        "x-docusign-signature-1",
        compute_signature(raw_body, secret),
    )
}

/// Convenience header name constant for `Content-Type: application/json`.
pub const JSON_CONTENT_TYPE: (header::HeaderName, &str) =
    (header::CONTENT_TYPE, "application/json");

/// Sample OAuth `/oauth/token` JSON response body.
#[must_use]
pub fn fake_oauth_token_response(access_token: &str, expires_in: u64) -> Value {
    json!({
        "access_token": access_token,
        "token_type": "Bearer",
        "expires_in": expires_in
    })
}

/// Sample OAuth `/oauth/userinfo` JSON response body.
#[must_use]
pub fn fake_userinfo_response(account_id: &str, base_uri: &str) -> Value {
    json!({
        "sub": "22222222-2222-2222-2222-222222222222",
        "name": "Synthetic Test User",
        "email": "test@example.invalid",
        "accounts": [
            {
                "account_id": account_id,
                "is_default": true,
                "account_name": "Test Sandbox",
                "base_uri": base_uri
            }
        ]
    })
}

/// Sample `POST /envelopes` summary JSON response.
#[must_use]
pub fn fake_envelope_summary(envelope_id: &str, status: &str) -> Value {
    json!({
        "envelopeId": envelope_id,
        "status": status,
        "statusDateTime": "2026-12-30T12:00:00Z",
        "uri": format!("/envelopes/{envelope_id}")
    })
}

/// In-memory fake [`DocumentHandoffSink`] that records received artifacts for test assertions.
#[derive(Debug, Clone, Default)]
pub struct FakeHandoffSink {
    recorded: Arc<Mutex<Vec<CompletedArtifact>>>,
    next_error: Arc<Mutex<Option<crate::error::DocuSignError>>>,
    prefix: String,
    return_empty_ref: Arc<Mutex<bool>>,
}

impl FakeHandoffSink {
    /// Create a new fake sink returning references prefixed with `prefix`.
    #[must_use]
    pub fn new(prefix: impl Into<String>) -> Self {
        Self {
            recorded: Arc::new(Mutex::new(Vec::new())),
            next_error: Arc::new(Mutex::new(None)),
            prefix: prefix.into(),
            return_empty_ref: Arc::new(Mutex::new(false)),
        }
    }

    /// Force the next storage call to fail with `err`.
    pub fn fail_next(&self, err: crate::error::DocuSignError) {
        if let Ok(mut slot) = self.next_error.lock() {
            *slot = Some(err);
        }
    }

    /// Toggle returning an empty reference to verify strict confirmation gating.
    pub fn set_return_empty_ref(&self, empty: bool) {
        if let Ok(mut flag) = self.return_empty_ref.lock() {
            *flag = empty;
        }
    }

    /// Return a snapshot of all stored artifacts.
    #[must_use]
    pub fn recorded(&self) -> Vec<CompletedArtifact> {
        self.recorded
            .lock()
            .map(|guard| guard.clone())
            .unwrap_or_default()
    }
}

impl DocumentHandoffSink for FakeHandoffSink {
    fn store_completed_artifact<'a>(&'a self, artifact: CompletedArtifact) -> HandoffFuture<'a> {
        let recorded = self.recorded.clone();
        let next_error = self.next_error.clone();
        let prefix = self.prefix.clone();
        let return_empty_ref = self.return_empty_ref.clone();

        Box::pin(async move {
            if let Ok(mut slot) = next_error.lock()
                && let Some(err) = slot.take()
            {
                return Err(err);
            }

            let empty = return_empty_ref.lock().is_ok_and(|flag| *flag);
            if empty {
                return Ok(StoredArtifactRef::new(""));
            }

            let reference = format!("{prefix}-{}", artifact.idempotency_key);
            if let Ok(mut guard) = recorded.lock() {
                guard.push(artifact);
            }
            Ok(StoredArtifactRef::new(reference))
        })
    }
}
