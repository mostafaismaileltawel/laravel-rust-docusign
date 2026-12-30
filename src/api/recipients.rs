//! DocuSign eSignature REST API v2.1 Recipients and Tabs endpoints.

use crate::client::DocuSignClient;
use crate::error::Result;
use crate::models::envelope::DocumentVisibilityList;
use crate::models::recipient::{Recipients, RecipientsUpdateSummary};
use crate::models::tabs::Tabs;

/// Client facade for `/v2.1/accounts/{accountId}/envelopes/{envelopeId}/recipients` endpoints.
#[derive(Debug)]
pub struct RecipientsApi<'a> {
    client: &'a DocuSignClient,
}

impl<'a> RecipientsApi<'a> {
    pub(crate) fn new(client: &'a DocuSignClient) -> Self {
        Self { client }
    }

    /// List recipients on an envelope (`include_tabs` expands each recipient's tabs).
    pub async fn list(&self, envelope_id: &str, include_tabs: bool) -> Result<Recipients> {
        let path = format!(
            "/envelopes/{}/recipients",
            DocuSignClient::encode_segment(envelope_id)
        );
        self.client
            .get_json_query(
                &path,
                &[("include_tabs", if include_tabs { "true" } else { "false" })],
                "recipients.list",
            )
            .await
    }

    /// Add recipients to an envelope.
    pub async fn create(
        &self,
        envelope_id: &str,
        recipients: &Recipients,
    ) -> Result<RecipientsUpdateSummary> {
        let path = format!(
            "/envelopes/{}/recipients",
            DocuSignClient::encode_segment(envelope_id)
        );
        self.client
            .post_json(&path, recipients, "recipients.create")
            .await
    }

    /// Update existing recipients on an envelope.
    pub async fn update(
        &self,
        envelope_id: &str,
        recipients: &Recipients,
        resend_envelope: bool,
    ) -> Result<RecipientsUpdateSummary> {
        let path = format!(
            "/envelopes/{}/recipients",
            DocuSignClient::encode_segment(envelope_id)
        );
        let query = resend_envelope.then_some([("resend_envelope", "true")]);
        self.client
            .put_json(&path, query.as_ref(), recipients, "recipients.update")
            .await
    }

    /// Delete multiple recipients from an envelope.
    pub async fn delete(
        &self,
        envelope_id: &str,
        recipients: &Recipients,
    ) -> Result<RecipientsUpdateSummary> {
        let path = format!(
            "/envelopes/{}/recipients",
            DocuSignClient::encode_segment(envelope_id)
        );
        self.client
            .delete_json(&path, Some(recipients), "recipients.delete")
            .await
    }

    /// Delete a single recipient by ID.
    pub async fn delete_one(
        &self,
        envelope_id: &str,
        recipient_id: &str,
    ) -> Result<RecipientsUpdateSummary> {
        let path = format!(
            "/envelopes/{}/recipients/{}",
            DocuSignClient::encode_segment(envelope_id),
            DocuSignClient::encode_segment(recipient_id)
        );
        self.client
            .delete_json(&path, None::<&Recipients>, "recipients.delete_one")
            .await
    }

    /// Get document visibility rules for a single recipient.
    pub async fn get_document_visibility(
        &self,
        envelope_id: &str,
        recipient_id: &str,
    ) -> Result<DocumentVisibilityList> {
        let path = format!(
            "/envelopes/{}/recipients/{}/document_visibility",
            DocuSignClient::encode_segment(envelope_id),
            DocuSignClient::encode_segment(recipient_id)
        );
        self.client
            .get_json(&path, "recipients.get_document_visibility")
            .await
    }

    /// Update document visibility rules for a single recipient.
    pub async fn update_document_visibility(
        &self,
        envelope_id: &str,
        recipient_id: &str,
        rules: &DocumentVisibilityList,
    ) -> Result<DocumentVisibilityList> {
        let path = format!(
            "/envelopes/{}/recipients/{}/document_visibility",
            DocuSignClient::encode_segment(envelope_id),
            DocuSignClient::encode_segment(recipient_id)
        );
        self.client
            .put_json(
                &path,
                None::<&()>,
                rules,
                "recipients.update_document_visibility",
            )
            .await
    }
}

/// Client facade for `/v2.1/accounts/{accountId}/envelopes/{envelopeId}/recipients/{recipientId}/tabs`.
#[derive(Debug)]
pub struct TabsApi<'a> {
    client: &'a DocuSignClient,
}

impl<'a> TabsApi<'a> {
    pub(crate) fn new(client: &'a DocuSignClient) -> Self {
        Self { client }
    }

    /// List all tabs assigned to a recipient.
    pub async fn list(&self, envelope_id: &str, recipient_id: &str) -> Result<Tabs> {
        let path = self.base_path(envelope_id, recipient_id);
        self.client.get_json(&path, "tabs.list").await
    }

    /// Add tabs to a recipient.
    pub async fn create(&self, envelope_id: &str, recipient_id: &str, tabs: &Tabs) -> Result<Tabs> {
        let path = self.base_path(envelope_id, recipient_id);
        self.client.post_json(&path, tabs, "tabs.create").await
    }

    /// Update tabs on a recipient.
    pub async fn update(&self, envelope_id: &str, recipient_id: &str, tabs: &Tabs) -> Result<Tabs> {
        let path = self.base_path(envelope_id, recipient_id);
        self.client
            .put_json(&path, None::<&()>, tabs, "tabs.update")
            .await
    }

    /// Delete tabs from a recipient.
    pub async fn delete(&self, envelope_id: &str, recipient_id: &str, tabs: &Tabs) -> Result<Tabs> {
        let path = self.base_path(envelope_id, recipient_id);
        self.client
            .delete_json(&path, Some(tabs), "tabs.delete")
            .await
    }

    fn base_path(&self, envelope_id: &str, recipient_id: &str) -> String {
        format!(
            "/envelopes/{}/recipients/{}/tabs",
            DocuSignClient::encode_segment(envelope_id),
            DocuSignClient::encode_segment(recipient_id)
        )
    }
}
