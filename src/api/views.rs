//! DocuSign eSignature REST API v2.1 Embedded Views endpoints.
//!
//! Every method returns a redacted [`SigningUrl`] wrapper whose `Debug` output hides the URL
//! and which does not implement `Display` or `Serialize`. Always return view URLs directly over
//! TLS with `Cache-Control: no-store, private` and never persist or log them.

use crate::client::DocuSignClient;
use crate::error::Result;
use crate::models::recipient::{
    ConsoleViewRequest, CorrectViewRequest, EditViewRequest, RawViewUrl, RecipientPreviewRequest,
    RecipientViewRequest, SenderViewRequest,
};
use crate::security::SigningUrl;

/// Client facade for embedded signing, sending, correction, console, edit, and preview views.
#[derive(Debug)]
pub struct ViewsApi<'a> {
    client: &'a DocuSignClient,
}

impl<'a> ViewsApi<'a> {
    pub(crate) fn new(client: &'a DocuSignClient) -> Self {
        Self { client }
    }

    /// Generate an ephemeral embedded signing URL (`POST .../views/recipient`).
    ///
    /// DocuSign recipient view URLs are one-time use and expire ~300 seconds **pre-open**.
    /// Always verify caller authentication and domain authorization before calling this method.
    pub async fn create_recipient_view(
        &self,
        envelope_id: &str,
        request: &RecipientViewRequest,
    ) -> Result<SigningUrl> {
        let path = format!(
            "/envelopes/{}/views/recipient",
            DocuSignClient::encode_segment(envelope_id)
        );
        let raw: RawViewUrl = self
            .client
            .post_json(&path, request, "views.create_recipient_view")
            .await?;
        Ok(SigningUrl::new(raw.url))
    }

    /// Generate an embedded tagging/sending URL for a draft envelope (`POST .../views/sender`).
    pub async fn create_sender_view(
        &self,
        envelope_id: &str,
        request: &SenderViewRequest,
    ) -> Result<SigningUrl> {
        let path = format!(
            "/envelopes/{}/views/sender",
            DocuSignClient::encode_segment(envelope_id)
        );
        let raw: RawViewUrl = self
            .client
            .post_json(&path, request, "views.create_sender_view")
            .await?;
        Ok(SigningUrl::new(raw.url))
    }

    /// Generate an embedded envelope correction URL (`POST .../views/correct`).
    pub async fn create_correct_view(
        &self,
        envelope_id: &str,
        request: &CorrectViewRequest,
    ) -> Result<SigningUrl> {
        let path = format!(
            "/envelopes/{}/views/correct",
            DocuSignClient::encode_segment(envelope_id)
        );
        let raw: RawViewUrl = self
            .client
            .post_json(&path, request, "views.create_correct_view")
            .await?;
        Ok(SigningUrl::new(raw.url))
    }

    /// Generate an embedded DocuSign console URL (`POST .../views/console`).
    pub async fn create_console_view(&self, request: &ConsoleViewRequest) -> Result<SigningUrl> {
        let raw: RawViewUrl = self
            .client
            .post_json("/views/console", request, "views.create_console_view")
            .await?;
        Ok(SigningUrl::new(raw.url))
    }

    /// Generate an embedded template editor URL (`POST .../templates/{templateId}/views/edit`).
    pub async fn create_template_edit_view(
        &self,
        template_id: &str,
        request: &EditViewRequest,
    ) -> Result<SigningUrl> {
        let path = format!(
            "/templates/{}/views/edit",
            DocuSignClient::encode_segment(template_id)
        );
        let raw: RawViewUrl = self
            .client
            .post_json(&path, request, "views.create_template_edit_view")
            .await?;
        Ok(SigningUrl::new(raw.url))
    }

    /// Generate a recipient preview URL for an envelope (`POST .../views/recipient_preview`).
    pub async fn create_recipient_preview(
        &self,
        envelope_id: &str,
        request: &RecipientPreviewRequest,
    ) -> Result<SigningUrl> {
        let path = format!(
            "/envelopes/{}/views/recipient_preview",
            DocuSignClient::encode_segment(envelope_id)
        );
        let raw: RawViewUrl = self
            .client
            .post_json(&path, request, "views.create_recipient_preview")
            .await?;
        Ok(SigningUrl::new(raw.url))
    }

    /// Generate a recipient preview URL for a template (`POST .../templates/{templateId}/views/recipient_preview`).
    pub async fn create_template_recipient_preview(
        &self,
        template_id: &str,
        request: &RecipientPreviewRequest,
    ) -> Result<SigningUrl> {
        let path = format!(
            "/templates/{}/views/recipient_preview",
            DocuSignClient::encode_segment(template_id)
        );
        let raw: RawViewUrl = self
            .client
            .post_json(&path, request, "views.create_template_recipient_preview")
            .await?;
        Ok(SigningUrl::new(raw.url))
    }

    /// Generate an envelope recipient shared view URL (`POST .../views/recipient_shared`).
    pub async fn create_shared_recipient_view(
        &self,
        envelope_id: &str,
        request: &RecipientViewRequest,
    ) -> Result<SigningUrl> {
        let path = format!(
            "/envelopes/{}/views/recipient_shared",
            DocuSignClient::encode_segment(envelope_id)
        );
        let raw: RawViewUrl = self
            .client
            .post_json(&path, request, "views.create_shared_recipient_view")
            .await?;
        Ok(SigningUrl::new(raw.url))
    }
}
