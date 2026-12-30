//! DocuSign eSignature REST API v2.1 Envelopes endpoints.

use serde_json::{Value, json};

use crate::client::DocuSignClient;
use crate::error::{DocuSignError, Result};
use crate::models::envelope::{
    AuditEventsResponse, DocumentVisibilityList, EmailSettings, Envelope, EnvelopeDefinition,
    EnvelopeSummary, EnvelopeUpdateRequest, EnvelopeUpdateSummary, EnvelopesInformation,
    FormDataResponse, ListStatusChangesParams, LockInformation, LockRequest, Notification,
};
use crate::models::lifecycle::AttemptState;

/// Client facade for `/v2.1/accounts/{accountId}/envelopes` endpoints.
#[derive(Debug)]
pub struct EnvelopesApi<'a> {
    client: &'a DocuSignClient,
}

impl<'a> EnvelopesApi<'a> {
    pub(crate) fn new(client: &'a DocuSignClient) -> Self {
        Self { client }
    }

    /// Create a draft (`status = "created"`) or send (`status = "sent"`) an envelope.
    ///
    /// **Never auto-retried.** On [`DocuSignError::Timeout`], [`DocuSignError::Connection`],
    /// or 5xx responses (`err.is_ambiguous_outcome()`), callers MUST treat the outcome as
    /// `dispatch_unknown` and call [`Self::reconcile_by_transaction_id`] instead of re-posting.
    pub async fn create(&self, definition: &EnvelopeDefinition) -> Result<EnvelopeSummary> {
        self.client
            .post_json("/envelopes", definition, "envelopes.create")
            .await
    }

    /// Retrieve a single envelope by DocuSign `envelope_id`, optionally expanding `include` sections
    /// (e.g. `"recipients,documents,tabs,custom_fields,workflow"`).
    pub async fn get(&self, envelope_id: &str, include: Option<&str>) -> Result<Envelope> {
        let path = format!("/envelopes/{}", DocuSignClient::encode_segment(envelope_id));
        if let Some(inc) = include {
            self.client
                .get_json_query(&path, &[("include", inc)], "envelopes.get")
                .await
        } else {
            self.client.get_json(&path, "envelopes.get").await
        }
    }

    /// Query envelopes and status changes (`GET .../envelopes`).
    pub async fn list_status_changes(
        &self,
        params: &ListStatusChangesParams,
    ) -> Result<EnvelopesInformation> {
        self.client
            .get_json_query("/envelopes", params, "envelopes.list_status_changes")
            .await
    }

    /// Reconcile an ambiguous envelope-creation attempt using the sender-generated `transactionId`.
    ///
    /// DocuSign retains `transactionId` lookups for 7 days. Returns `Some(Envelope)` if the
    /// envelope was created, or `None` if DocuSign reports zero matches.
    pub async fn reconcile_by_transaction_id(
        &self,
        transaction_id: &str,
    ) -> Result<Option<Envelope>> {
        if transaction_id.trim().is_empty() {
            return Err(DocuSignError::InvalidInput {
                reason: "transaction_id cannot be empty".into(),
            });
        }

        let params = ListStatusChangesParams {
            transaction_ids: Some(transaction_id.to_owned()),
            include: Some("custom_fields,recipients".into()),
            ..ListStatusChangesParams::default()
        };

        let result = self.list_status_changes(&params).await?;
        Ok(result.envelopes.into_iter().next())
    }

    /// Update an envelope (`PUT .../envelopes/{envelopeId}`).
    pub async fn update(
        &self,
        envelope_id: &str,
        request: &EnvelopeUpdateRequest,
        resend_envelope: bool,
        advanced_update: bool,
    ) -> Result<EnvelopeUpdateSummary> {
        let path = format!("/envelopes/{}", DocuSignClient::encode_segment(envelope_id));
        let mut query = Vec::new();
        if resend_envelope {
            query.push(("resend_envelope", "true"));
        }
        if advanced_update {
            query.push(("advanced_update", "true"));
        }

        self.client
            .put_json(
                &path,
                if query.is_empty() { None } else { Some(&query) },
                request,
                "envelopes.update",
            )
            .await
    }

    /// Void an active (non-terminal) envelope with a mandatory non-empty `voided_reason`.
    pub async fn void(
        &self,
        envelope_id: &str,
        voided_reason: &str,
    ) -> Result<EnvelopeUpdateSummary> {
        let reason = voided_reason.trim();
        if reason.is_empty() {
            return Err(DocuSignError::InvalidInput {
                reason: "voided_reason is required by DocuSign when voiding an envelope".into(),
            });
        }

        self.update(
            envelope_id,
            &EnvelopeUpdateRequest {
                status: Some("voided".into()),
                voided_reason: Some(reason.to_owned()),
                ..EnvelopeUpdateRequest::default()
            },
            false,
            false,
        )
        .await
    }

    /// Transition a draft envelope (`status = "created"`) to `"sent"`.
    pub async fn send_draft(&self, envelope_id: &str) -> Result<EnvelopeUpdateSummary> {
        self.update(
            envelope_id,
            &EnvelopeUpdateRequest {
                status: Some("sent".into()),
                ..EnvelopeUpdateRequest::default()
            },
            false,
            false,
        )
        .await
    }

    /// Resend email notifications for an active remote (email-signing) envelope.
    ///
    /// Does not create a new billed envelope.
    pub async fn resend(&self, envelope_id: &str) -> Result<EnvelopeUpdateSummary> {
        self.update(envelope_id, &EnvelopeUpdateRequest::default(), true, false)
            .await
    }

    /// Map a retrieved envelope's status string into [`AttemptState`].
    #[must_use]
    pub fn map_status(envelope: &Envelope) -> Option<AttemptState> {
        envelope
            .status
            .as_deref()
            .and_then(AttemptState::from_vendor_status)
    }

    /// Move an envelope to the recycle bin folder.
    pub async fn delete_to_recyclebin(&self, envelope_id: &str) -> Result<Value> {
        let body = json!({ "envelopeIds": [envelope_id] });
        self.client
            .put_json(
                "/folders/recyclebin",
                None::<&()>,
                &body,
                "envelopes.delete",
            )
            .await
    }

    /// Fetch the envelope audit event log (`GET .../audit_events`).
    pub async fn get_audit_events(&self, envelope_id: &str) -> Result<AuditEventsResponse> {
        let path = format!(
            "/envelopes/{}/audit_events",
            DocuSignClient::encode_segment(envelope_id)
        );
        self.client
            .get_json(&path, "envelopes.get_audit_events")
            .await
    }

    /// Fetch submitted form-data values (`GET .../form_data`).
    pub async fn get_form_data(&self, envelope_id: &str) -> Result<FormDataResponse> {
        let path = format!(
            "/envelopes/{}/form_data",
            DocuSignClient::encode_segment(envelope_id)
        );
        self.client.get_json(&path, "envelopes.get_form_data").await
    }

    /// Fetch the comments transcript PDF transiently in memory.
    pub async fn get_comments_transcript(&self, envelope_id: &str) -> Result<Vec<u8>> {
        let path = format!(
            "/envelopes/{}/comments/transcript",
            DocuSignClient::encode_segment(envelope_id)
        );
        let (bytes, _) = self
            .client
            .get_bytes_capped(&path, None::<&()>, "envelopes.comments_transcript")
            .await?;
        Ok(bytes)
    }

    /// Acquire an edit lock on an envelope (`POST .../lock`).
    pub async fn create_lock(
        &self,
        envelope_id: &str,
        request: &LockRequest,
    ) -> Result<LockInformation> {
        let path = format!(
            "/envelopes/{}/lock",
            DocuSignClient::encode_segment(envelope_id)
        );
        self.client
            .post_json(&path, request, "envelopes.create_lock")
            .await
    }

    /// Read current lock status for an envelope (`GET .../lock`).
    pub async fn get_lock(&self, envelope_id: &str) -> Result<LockInformation> {
        let path = format!(
            "/envelopes/{}/lock",
            DocuSignClient::encode_segment(envelope_id)
        );
        self.client.get_json(&path, "envelopes.get_lock").await
    }

    /// Update an existing envelope lock (`PUT .../lock`).
    ///
    /// DocuSign requires the `X-DocuSign-Edit` header containing the `lock_token` returned by
    /// [`Self::create_lock`].
    pub async fn update_lock(
        &self,
        envelope_id: &str,
        lock_token: &str,
        request: &LockRequest,
    ) -> Result<LockInformation> {
        let path = format!(
            "/envelopes/{}/lock",
            DocuSignClient::encode_segment(envelope_id)
        );
        let edit_header = DocuSignClient::format_edit_lock_header(
            lock_token,
            request.lock_duration_in_seconds.as_deref(),
        )?;
        self.client
            .put_json_with_headers(
                &path,
                None::<&()>,
                request,
                &[("X-DocuSign-Edit", edit_header.as_str())],
                "envelopes.update_lock",
            )
            .await
    }

    /// Release an envelope lock (`DELETE .../lock`).
    ///
    /// DocuSign requires the `X-DocuSign-Edit` header containing the `lock_token` returned by
    /// [`Self::create_lock`].
    pub async fn delete_lock(
        &self,
        envelope_id: &str,
        lock_token: &str,
        lock_duration_in_seconds: Option<&str>,
    ) -> Result<()> {
        let path = format!(
            "/envelopes/{}/lock",
            DocuSignClient::encode_segment(envelope_id)
        );
        let edit_header =
            DocuSignClient::format_edit_lock_header(lock_token, lock_duration_in_seconds)?;
        self.client
            .delete_empty_with_headers(
                &path,
                None::<&()>,
                &[("X-DocuSign-Edit", edit_header.as_str())],
                "envelopes.delete_lock",
            )
            .await
    }

    /// Get envelope reminder/expiration settings (`GET .../notification`).
    pub async fn get_notification_settings(&self, envelope_id: &str) -> Result<Notification> {
        let path = format!(
            "/envelopes/{}/notification",
            DocuSignClient::encode_segment(envelope_id)
        );
        self.client
            .get_json(&path, "envelopes.get_notification")
            .await
    }

    /// Update envelope reminder/expiration settings (`PUT .../notification`).
    pub async fn update_notification_settings(
        &self,
        envelope_id: &str,
        notification: &Notification,
    ) -> Result<Notification> {
        let path = format!(
            "/envelopes/{}/notification",
            DocuSignClient::encode_segment(envelope_id)
        );
        self.client
            .put_json(
                &path,
                None::<&()>,
                notification,
                "envelopes.update_notification",
            )
            .await
    }

    /// Get envelope email override settings (`GET .../email_settings`).
    pub async fn get_email_settings(&self, envelope_id: &str) -> Result<EmailSettings> {
        let path = format!(
            "/envelopes/{}/email_settings",
            DocuSignClient::encode_segment(envelope_id)
        );
        self.client
            .get_json(&path, "envelopes.get_email_settings")
            .await
    }

    /// Create envelope email override settings (`POST .../email_settings`).
    pub async fn create_email_settings(
        &self,
        envelope_id: &str,
        settings: &EmailSettings,
    ) -> Result<EmailSettings> {
        let path = format!(
            "/envelopes/{}/email_settings",
            DocuSignClient::encode_segment(envelope_id)
        );
        self.client
            .post_json(&path, settings, "envelopes.create_email_settings")
            .await
    }

    /// Update envelope email override settings (`PUT .../email_settings`).
    pub async fn update_email_settings(
        &self,
        envelope_id: &str,
        settings: &EmailSettings,
    ) -> Result<EmailSettings> {
        let path = format!(
            "/envelopes/{}/email_settings",
            DocuSignClient::encode_segment(envelope_id)
        );
        self.client
            .put_json(
                &path,
                None::<&()>,
                settings,
                "envelopes.update_email_settings",
            )
            .await
    }

    /// Delete envelope email override settings (`DELETE .../email_settings`).
    pub async fn delete_email_settings(&self, envelope_id: &str) -> Result<()> {
        let path = format!(
            "/envelopes/{}/email_settings",
            DocuSignClient::encode_segment(envelope_id)
        );
        self.client
            .delete_empty(&path, "envelopes.delete_email_settings")
            .await
    }

    /// Get per-recipient document visibility rules (`GET .../recipients/{recipientId}/document_visibility`).
    ///
    /// DocuSign eSignature REST v2.1 exposes document visibility reads per recipient rather than
    /// across the whole envelope; this delegates to [`crate::api::RecipientsApi::get_document_visibility`].
    pub async fn get_document_visibility(
        &self,
        envelope_id: &str,
        recipient_id: &str,
    ) -> Result<DocumentVisibilityList> {
        self.client
            .recipients()
            .get_document_visibility(envelope_id, recipient_id)
            .await
    }

    /// Update document visibility rules for one or more recipients
    /// (`PUT .../recipients/document_visibility`).
    pub async fn update_document_visibility(
        &self,
        envelope_id: &str,
        rules: &DocumentVisibilityList,
    ) -> Result<DocumentVisibilityList> {
        let path = format!(
            "/envelopes/{}/recipients/document_visibility",
            DocuSignClient::encode_segment(envelope_id)
        );
        self.client
            .put_json(
                &path,
                None::<&()>,
                rules,
                "envelopes.update_document_visibility",
            )
            .await
    }
}
