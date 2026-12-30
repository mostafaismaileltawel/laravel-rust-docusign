//! DocuSign eSignature REST API v2.1 Documents, fields, attachments, and page-image endpoints.

use serde_json::json;

use crate::client::DocuSignClient;
use crate::error::Result;
use crate::models::document::{
    Document, DocumentCertificateBundle, DocumentFieldsInformation, DownloadedDocument,
    EnvelopeAttachmentsResult, EnvelopeDocumentsResult,
};

/// Client facade for `/v2.1/accounts/{accountId}/envelopes/{envelopeId}/documents` endpoints.
#[derive(Debug)]
pub struct DocumentsApi<'a> {
    client: &'a DocuSignClient,
}

impl<'a> DocumentsApi<'a> {
    pub(crate) fn new(client: &'a DocuSignClient) -> Self {
        Self { client }
    }

    /// List documents belonging to an envelope.
    pub async fn list(&self, envelope_id: &str) -> Result<EnvelopeDocumentsResult> {
        let path = format!(
            "/envelopes/{}/documents",
            DocuSignClient::encode_segment(envelope_id)
        );
        self.client.get_json(&path, "documents.list").await
    }

    /// Download a document transiently into memory using streaming byte-cap enforcement.
    ///
    /// Pass `"combined"`, `"certificate"`, `"archive"`, `"portfolio"`, or a numeric `document_id`.
    pub async fn download(
        &self,
        envelope_id: &str,
        document_id: &str,
    ) -> Result<DownloadedDocument> {
        self.download_with_query(envelope_id, document_id, None::<&()>)
            .await
    }

    /// Download the combined signed PDF (`documentId = "combined"`).
    pub async fn download_combined(
        &self,
        envelope_id: &str,
        include_certificate: bool,
        watermark: bool,
    ) -> Result<DownloadedDocument> {
        let query = [
            (
                "certificate",
                if include_certificate { "true" } else { "false" },
            ),
            ("watermark", if watermark { "true" } else { "false" }),
        ];
        self.download_with_query(envelope_id, "combined", Some(&query))
            .await
    }

    /// Download the Certificate of Completion PDF (`documentId = "certificate"`).
    pub async fn download_certificate(&self, envelope_id: &str) -> Result<DownloadedDocument> {
        self.download(envelope_id, "certificate").await
    }

    /// Download a ZIP archive containing all documents and the certificate (`documentId = "archive"`).
    pub async fn download_archive(&self, envelope_id: &str) -> Result<DownloadedDocument> {
        self.download(envelope_id, "archive").await
    }

    /// Download the PDF portfolio (`documentId = "portfolio"`).
    pub async fn download_portfolio(&self, envelope_id: &str) -> Result<DownloadedDocument> {
        self.download(envelope_id, "portfolio").await
    }

    /// Retrieve both the combined signed PDF and separate Certificate of Completion transiently.
    pub async fn download_completed_bundle(
        &self,
        envelope_id: &str,
    ) -> Result<DocumentCertificateBundle> {
        let combined_pdf = self.download_combined(envelope_id, true, false).await?;
        let certificate_pdf = self.download_certificate(envelope_id).await?;
        Ok(DocumentCertificateBundle {
            combined_pdf,
            certificate_pdf,
        })
    }

    /// Add or replace multiple documents on a draft envelope (`PUT .../documents`).
    pub async fn add_documents(
        &self,
        envelope_id: &str,
        documents: &[Document],
    ) -> Result<EnvelopeDocumentsResult> {
        let path = format!(
            "/envelopes/{}/documents",
            DocuSignClient::encode_segment(envelope_id)
        );
        let body = json!({ "documents": documents });
        self.client
            .put_json(&path, None::<&()>, &body, "documents.add")
            .await
    }

    /// Remove documents from a draft envelope (`DELETE .../documents`).
    pub async fn delete_documents(
        &self,
        envelope_id: &str,
        document_ids: &[&str],
    ) -> Result<EnvelopeDocumentsResult> {
        let path = format!(
            "/envelopes/{}/documents",
            DocuSignClient::encode_segment(envelope_id)
        );
        let docs: Vec<_> = document_ids
            .iter()
            .map(|id| json!({ "documentId": id }))
            .collect();
        let body = json!({ "documents": docs });
        self.client
            .delete_json(&path, Some(&body), "documents.delete")
            .await
    }

    /// Upload or replace raw bytes for a single document (`PUT .../documents/{documentId}`).
    pub async fn upload_raw(
        &self,
        envelope_id: &str,
        document_id: &str,
        bytes: Vec<u8>,
        content_type: &str,
    ) -> Result<serde_json::Value> {
        let path = format!(
            "/envelopes/{}/documents/{}",
            DocuSignClient::encode_segment(envelope_id),
            DocuSignClient::encode_segment(document_id)
        );
        self.client
            .put_bytes(&path, bytes, content_type, "documents.upload_raw")
            .await
    }

    /// Fetch a rendered page image for a document (`GET .../pages/{pageNumber}/page_image`).
    pub async fn get_page_image(
        &self,
        envelope_id: &str,
        document_id: &str,
        page_number: u32,
        max_width: Option<u32>,
    ) -> Result<DownloadedDocument> {
        let path = format!(
            "/envelopes/{}/documents/{}/pages/{page_number}/page_image",
            DocuSignClient::encode_segment(envelope_id),
            DocuSignClient::encode_segment(document_id)
        );
        let query = max_width.map(|w| [("max_width", w.to_string())]);
        let (bytes, content_type) = self
            .client
            .get_bytes_capped(&path, query.as_ref(), "documents.get_page_image")
            .await?;
        Ok(DownloadedDocument {
            bytes,
            content_type,
            document_id: format!("{document_id}:p{page_number}"),
        })
    }

    /// List custom fields attached to a document.
    pub async fn list_fields(
        &self,
        envelope_id: &str,
        document_id: &str,
    ) -> Result<DocumentFieldsInformation> {
        let path = format!(
            "/envelopes/{}/documents/{}/fields",
            DocuSignClient::encode_segment(envelope_id),
            DocuSignClient::encode_segment(document_id)
        );
        self.client.get_json(&path, "documents.list_fields").await
    }

    /// Create custom fields on a document.
    pub async fn create_fields(
        &self,
        envelope_id: &str,
        document_id: &str,
        fields: &DocumentFieldsInformation,
    ) -> Result<DocumentFieldsInformation> {
        let path = format!(
            "/envelopes/{}/documents/{}/fields",
            DocuSignClient::encode_segment(envelope_id),
            DocuSignClient::encode_segment(document_id)
        );
        self.client
            .post_json(&path, fields, "documents.create_fields")
            .await
    }

    /// Update custom fields on a document.
    pub async fn update_fields(
        &self,
        envelope_id: &str,
        document_id: &str,
        fields: &DocumentFieldsInformation,
    ) -> Result<DocumentFieldsInformation> {
        let path = format!(
            "/envelopes/{}/documents/{}/fields",
            DocuSignClient::encode_segment(envelope_id),
            DocuSignClient::encode_segment(document_id)
        );
        self.client
            .put_json(&path, None::<&()>, fields, "documents.update_fields")
            .await
    }

    /// Delete custom fields from a document.
    pub async fn delete_fields(
        &self,
        envelope_id: &str,
        document_id: &str,
        fields: &DocumentFieldsInformation,
    ) -> Result<DocumentFieldsInformation> {
        let path = format!(
            "/envelopes/{}/documents/{}/fields",
            DocuSignClient::encode_segment(envelope_id),
            DocuSignClient::encode_segment(document_id)
        );
        self.client
            .delete_json(&path, Some(fields), "documents.delete_fields")
            .await
    }

    /// List envelope attachments.
    pub async fn list_attachments(&self, envelope_id: &str) -> Result<EnvelopeAttachmentsResult> {
        let path = format!(
            "/envelopes/{}/attachments",
            DocuSignClient::encode_segment(envelope_id)
        );
        self.client
            .get_json(&path, "documents.list_attachments")
            .await
    }

    /// Add attachments to an envelope.
    pub async fn add_attachments(
        &self,
        envelope_id: &str,
        attachments: &EnvelopeAttachmentsResult,
    ) -> Result<EnvelopeAttachmentsResult> {
        let path = format!(
            "/envelopes/{}/attachments",
            DocuSignClient::encode_segment(envelope_id)
        );
        self.client
            .put_json(&path, None::<&()>, attachments, "documents.add_attachments")
            .await
    }

    /// Delete attachments from an envelope.
    pub async fn delete_attachments(
        &self,
        envelope_id: &str,
        attachments: &EnvelopeAttachmentsResult,
    ) -> Result<EnvelopeAttachmentsResult> {
        let path = format!(
            "/envelopes/{}/attachments",
            DocuSignClient::encode_segment(envelope_id)
        );
        self.client
            .delete_json(&path, Some(attachments), "documents.delete_attachments")
            .await
    }

    async fn download_with_query<Q: serde::Serialize>(
        &self,
        envelope_id: &str,
        document_id: &str,
        query: Option<&Q>,
    ) -> Result<DownloadedDocument> {
        let path = format!(
            "/envelopes/{}/documents/{}",
            DocuSignClient::encode_segment(envelope_id),
            DocuSignClient::encode_segment(document_id)
        );
        let (bytes, content_type) = self
            .client
            .get_bytes_capped(&path, query, "documents.download")
            .await?;

        Ok(DownloadedDocument {
            bytes,
            content_type,
            document_id: document_id.to_owned(),
        })
    }
}
