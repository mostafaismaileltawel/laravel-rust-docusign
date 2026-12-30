//! DocuSign eSignature REST API v2.1 Templates and Composite Templates endpoints.

use serde_json::json;

use crate::client::DocuSignClient;
use crate::error::Result;
use crate::models::document::{Document, DownloadedDocument, EnvelopeDocumentsResult};
use crate::models::envelope::{
    CustomFields, EnvelopeDefinition, EnvelopeSummary, LockInformation, LockRequest, Notification,
    TemplateRole,
};
use crate::models::recipient::{Recipients, RecipientsUpdateSummary};
use crate::models::tabs::Tabs;
use crate::models::template::{
    CompositeTemplate, EnvelopeTemplate, EnvelopeTemplateResults, ListTemplatesParams,
    TemplateSummary,
};

/// Client facade for `/v2.1/accounts/{accountId}/templates` endpoints.
#[derive(Debug)]
pub struct TemplatesApi<'a> {
    client: &'a DocuSignClient,
}

impl<'a> TemplatesApi<'a> {
    pub(crate) fn new(client: &'a DocuSignClient) -> Self {
        Self { client }
    }

    /// List templates matching optional filters.
    pub async fn list(&self, params: &ListTemplatesParams) -> Result<EnvelopeTemplateResults> {
        self.client
            .get_json_query("/templates", params, "templates.list")
            .await
    }

    /// Fetch a template definition by ID.
    pub async fn get(&self, template_id: &str, include: Option<&str>) -> Result<EnvelopeTemplate> {
        let path = format!("/templates/{}", DocuSignClient::encode_segment(template_id));
        if let Some(inc) = include {
            self.client
                .get_json_query(&path, &[("include", inc)], "templates.get")
                .await
        } else {
            self.client.get_json(&path, "templates.get").await
        }
    }

    /// Create a new template (`POST .../templates`).
    pub async fn create(&self, template: &EnvelopeTemplate) -> Result<TemplateSummary> {
        self.client
            .post_json("/templates", template, "templates.create")
            .await
    }

    /// Update an existing template (`PUT .../templates/{templateId}`).
    pub async fn update(
        &self,
        template_id: &str,
        template: &EnvelopeTemplate,
    ) -> Result<TemplateSummary> {
        let path = format!("/templates/{}", DocuSignClient::encode_segment(template_id));
        self.client
            .put_json(&path, None::<&()>, template, "templates.update")
            .await
    }

    /// Move a template to the Recycle Bin folder (`PUT .../folders/recyclebin`).
    ///
    /// DocuSign eSignature REST v2.1 has no `DELETE /templates/{templateId}` endpoint; moving a
    /// template to `recyclebin` marks it deleted and DocuSign purges it after 24 hours.
    pub async fn delete(&self, template_id: &str) -> Result<()> {
        let body = json!({ "envelopeIds": [template_id] });
        let _ = self
            .client
            .put_json::<(), _, serde_json::Value>(
                "/folders/recyclebin",
                None,
                &body,
                "templates.delete",
            )
            .await?;
        Ok(())
    }

    /// List documents attached to a template.
    pub async fn list_documents(&self, template_id: &str) -> Result<EnvelopeDocumentsResult> {
        let path = format!(
            "/templates/{}/documents",
            DocuSignClient::encode_segment(template_id)
        );
        self.client
            .get_json(&path, "templates.list_documents")
            .await
    }

    /// Download a template document transiently with byte-cap enforcement.
    pub async fn get_document(
        &self,
        template_id: &str,
        document_id: &str,
    ) -> Result<DownloadedDocument> {
        let path = format!(
            "/templates/{}/documents/{}",
            DocuSignClient::encode_segment(template_id),
            DocuSignClient::encode_segment(document_id)
        );
        let (bytes, content_type) = self
            .client
            .get_bytes_capped(&path, None::<&()>, "templates.get_document")
            .await?;
        Ok(DownloadedDocument {
            bytes,
            content_type,
            document_id: document_id.to_owned(),
        })
    }

    /// Add or update documents on a template.
    pub async fn add_documents(
        &self,
        template_id: &str,
        documents: &[Document],
    ) -> Result<EnvelopeDocumentsResult> {
        let path = format!(
            "/templates/{}/documents",
            DocuSignClient::encode_segment(template_id)
        );
        let body = json!({ "documents": documents });
        self.client
            .put_json(&path, None::<&()>, &body, "templates.add_documents")
            .await
    }

    /// Remove documents from a template.
    pub async fn delete_documents(
        &self,
        template_id: &str,
        document_ids: &[&str],
    ) -> Result<EnvelopeDocumentsResult> {
        let path = format!(
            "/templates/{}/documents",
            DocuSignClient::encode_segment(template_id)
        );
        let docs: Vec<_> = document_ids
            .iter()
            .map(|id| json!({ "documentId": id }))
            .collect();
        let body = json!({ "documents": docs });
        self.client
            .delete_json(&path, Some(&body), "templates.delete_documents")
            .await
    }

    /// List template recipients.
    pub async fn list_recipients(
        &self,
        template_id: &str,
        include_tabs: bool,
    ) -> Result<Recipients> {
        let path = format!(
            "/templates/{}/recipients",
            DocuSignClient::encode_segment(template_id)
        );
        self.client
            .get_json_query(
                &path,
                &[("include_tabs", if include_tabs { "true" } else { "false" })],
                "templates.list_recipients",
            )
            .await
    }

    /// Add recipients to a template.
    pub async fn create_recipients(
        &self,
        template_id: &str,
        recipients: &Recipients,
    ) -> Result<RecipientsUpdateSummary> {
        let path = format!(
            "/templates/{}/recipients",
            DocuSignClient::encode_segment(template_id)
        );
        self.client
            .post_json(&path, recipients, "templates.create_recipients")
            .await
    }

    /// Update template recipients.
    pub async fn update_recipients(
        &self,
        template_id: &str,
        recipients: &Recipients,
    ) -> Result<RecipientsUpdateSummary> {
        let path = format!(
            "/templates/{}/recipients",
            DocuSignClient::encode_segment(template_id)
        );
        self.client
            .put_json(
                &path,
                None::<&()>,
                recipients,
                "templates.update_recipients",
            )
            .await
    }

    /// Delete template recipients.
    pub async fn delete_recipients(
        &self,
        template_id: &str,
        recipients: &Recipients,
    ) -> Result<RecipientsUpdateSummary> {
        let path = format!(
            "/templates/{}/recipients",
            DocuSignClient::encode_segment(template_id)
        );
        self.client
            .delete_json(&path, Some(recipients), "templates.delete_recipients")
            .await
    }

    /// List tabs for a template recipient.
    pub async fn list_recipient_tabs(&self, template_id: &str, recipient_id: &str) -> Result<Tabs> {
        let path = format!(
            "/templates/{}/recipients/{}/tabs",
            DocuSignClient::encode_segment(template_id),
            DocuSignClient::encode_segment(recipient_id)
        );
        self.client
            .get_json(&path, "templates.list_recipient_tabs")
            .await
    }

    /// Add tabs to a template recipient.
    pub async fn create_recipient_tabs(
        &self,
        template_id: &str,
        recipient_id: &str,
        tabs: &Tabs,
    ) -> Result<Tabs> {
        let path = format!(
            "/templates/{}/recipients/{}/tabs",
            DocuSignClient::encode_segment(template_id),
            DocuSignClient::encode_segment(recipient_id)
        );
        self.client
            .post_json(&path, tabs, "templates.create_recipient_tabs")
            .await
    }

    /// Update tabs on a template recipient.
    pub async fn update_recipient_tabs(
        &self,
        template_id: &str,
        recipient_id: &str,
        tabs: &Tabs,
    ) -> Result<Tabs> {
        let path = format!(
            "/templates/{}/recipients/{}/tabs",
            DocuSignClient::encode_segment(template_id),
            DocuSignClient::encode_segment(recipient_id)
        );
        self.client
            .put_json(&path, None::<&()>, tabs, "templates.update_recipient_tabs")
            .await
    }

    /// Delete tabs on a template recipient.
    pub async fn delete_recipient_tabs(
        &self,
        template_id: &str,
        recipient_id: &str,
        tabs: &Tabs,
    ) -> Result<Tabs> {
        let path = format!(
            "/templates/{}/recipients/{}/tabs",
            DocuSignClient::encode_segment(template_id),
            DocuSignClient::encode_segment(recipient_id)
        );
        self.client
            .delete_json(&path, Some(tabs), "templates.delete_recipient_tabs")
            .await
    }

    /// Get template custom fields.
    pub async fn get_custom_fields(&self, template_id: &str) -> Result<CustomFields> {
        let path = format!(
            "/templates/{}/custom_fields",
            DocuSignClient::encode_segment(template_id)
        );
        self.client
            .get_json(&path, "templates.get_custom_fields")
            .await
    }

    /// Create template custom fields.
    pub async fn create_custom_fields(
        &self,
        template_id: &str,
        fields: &CustomFields,
    ) -> Result<CustomFields> {
        let path = format!(
            "/templates/{}/custom_fields",
            DocuSignClient::encode_segment(template_id)
        );
        self.client
            .post_json(&path, fields, "templates.create_custom_fields")
            .await
    }

    /// Update template custom fields.
    pub async fn update_custom_fields(
        &self,
        template_id: &str,
        fields: &CustomFields,
    ) -> Result<CustomFields> {
        let path = format!(
            "/templates/{}/custom_fields",
            DocuSignClient::encode_segment(template_id)
        );
        self.client
            .put_json(&path, None::<&()>, fields, "templates.update_custom_fields")
            .await
    }

    /// Delete template custom fields.
    pub async fn delete_custom_fields(
        &self,
        template_id: &str,
        fields: &CustomFields,
    ) -> Result<CustomFields> {
        let path = format!(
            "/templates/{}/custom_fields",
            DocuSignClient::encode_segment(template_id)
        );
        self.client
            .delete_json(&path, Some(fields), "templates.delete_custom_fields")
            .await
    }

    /// Get template notification settings.
    pub async fn get_notification_settings(&self, template_id: &str) -> Result<Notification> {
        let path = format!(
            "/templates/{}/notification",
            DocuSignClient::encode_segment(template_id)
        );
        self.client
            .get_json(&path, "templates.get_notification")
            .await
    }

    /// Update template notification settings.
    pub async fn update_notification_settings(
        &self,
        template_id: &str,
        notification: &Notification,
    ) -> Result<Notification> {
        let path = format!(
            "/templates/{}/notification",
            DocuSignClient::encode_segment(template_id)
        );
        self.client
            .put_json(
                &path,
                None::<&()>,
                notification,
                "templates.update_notification",
            )
            .await
    }

    /// Acquire a template lock.
    pub async fn create_lock(
        &self,
        template_id: &str,
        request: &LockRequest,
    ) -> Result<LockInformation> {
        let path = format!(
            "/templates/{}/lock",
            DocuSignClient::encode_segment(template_id)
        );
        self.client
            .post_json(&path, request, "templates.create_lock")
            .await
    }

    /// Get current template lock.
    pub async fn get_lock(&self, template_id: &str) -> Result<LockInformation> {
        let path = format!(
            "/templates/{}/lock",
            DocuSignClient::encode_segment(template_id)
        );
        self.client.get_json(&path, "templates.get_lock").await
    }

    /// Update template lock (`PUT .../lock`).
    ///
    /// DocuSign requires the `X-DocuSign-Edit` header containing the `lock_token` returned by
    /// [`Self::create_lock`].
    pub async fn update_lock(
        &self,
        template_id: &str,
        lock_token: &str,
        request: &LockRequest,
    ) -> Result<LockInformation> {
        let path = format!(
            "/templates/{}/lock",
            DocuSignClient::encode_segment(template_id)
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
                "templates.update_lock",
            )
            .await
    }

    /// Release template lock (`DELETE .../lock`).
    ///
    /// DocuSign requires both the `X-DocuSign-Edit` header containing `lock_token` and a JSON
    /// `lockRequest` body on `DELETE /templates/{templateId}/lock`.
    pub async fn delete_lock(
        &self,
        template_id: &str,
        lock_token: &str,
        lock_duration_in_seconds: Option<&str>,
    ) -> Result<()> {
        let path = format!(
            "/templates/{}/lock",
            DocuSignClient::encode_segment(template_id)
        );
        let edit_header =
            DocuSignClient::format_edit_lock_header(lock_token, lock_duration_in_seconds)?;
        let body = LockRequest {
            lock_duration_in_seconds: lock_duration_in_seconds.map(str::to_owned),
            lock_type: Some("edit".into()),
            ..LockRequest::default()
        };
        self.client
            .delete_with_json_and_headers(
                &path,
                &body,
                &[("X-DocuSign-Edit", edit_header.as_str())],
                "templates.delete_lock",
            )
            .await
    }

    /// Convenience helper creating a draft or sent envelope directly from a server template.
    pub async fn create_envelope_from_template(
        &self,
        template_id: &str,
        roles: Vec<TemplateRole>,
        status: &str,
        email_subject: Option<&str>,
        transaction_id: Option<&str>,
    ) -> Result<EnvelopeSummary> {
        let definition = EnvelopeDefinition {
            template_id: Some(template_id.to_owned()),
            template_roles: roles,
            status: Some(status.to_owned()),
            email_subject: email_subject.map(str::to_owned),
            transaction_id: transaction_id.map(str::to_owned),
            ..EnvelopeDefinition::default()
        };
        self.client.envelopes().create(&definition).await
    }

    /// Convenience helper creating an envelope from composite templates.
    pub async fn create_envelope_from_composite_templates(
        &self,
        composite_templates: Vec<CompositeTemplate>,
        status: &str,
        email_subject: Option<&str>,
        transaction_id: Option<&str>,
    ) -> Result<EnvelopeSummary> {
        let definition = EnvelopeDefinition {
            composite_templates,
            status: Some(status.to_owned()),
            email_subject: email_subject.map(str::to_owned),
            transaction_id: transaction_id.map(str::to_owned),
            ..EnvelopeDefinition::default()
        };
        self.client.envelopes().create(&definition).await
    }
}
