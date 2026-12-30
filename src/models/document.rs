//! DocuSign eSignature REST API v2.1 document, field, and attachment DTOs.

use std::collections::BTreeMap;
use std::fmt;

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::models::envelope::NameValue;

/// Document attached to an envelope or template definition.
#[derive(Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Document {
    /// Envelope-unique document ID (e.g. `"1"`).
    pub document_id: String,
    /// Display name of the document.
    pub name: String,
    /// File extension without leading dot (e.g. `"pdf"`, `"docx"`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub file_extension: Option<String>,
    /// Base64-encoded document bytes.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub document_base64: Option<String>,
    /// Optional order index.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub order: Option<String>,
    /// Optional custom document fields.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub document_fields: Vec<NameValue>,
    /// Enable PDF form field transformation (`"true"` / `"false"`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub transform_pdf_fields: Option<String>,
    /// Optional remote URL or HTML definition for responsive signing.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub html_definition: Option<Value>,
    /// Forward-compatible unknown fields.
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
}

impl Document {
    /// Build a [`Document`] by base64-encoding raw bytes.
    #[must_use]
    pub fn from_bytes(
        document_id: impl Into<String>,
        name: impl Into<String>,
        file_extension: impl Into<String>,
        bytes: &[u8],
    ) -> Self {
        Self {
            document_id: document_id.into(),
            name: name.into(),
            file_extension: Some(file_extension.into()),
            document_base64: Some(BASE64_STANDARD.encode(bytes)),
            ..Self::default()
        }
    }
}

impl fmt::Debug for Document {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Document")
            .field("document_id", &self.document_id)
            .field("name", &self.name)
            .field("file_extension", &self.file_extension)
            .field(
                "document_base64_len",
                &self.document_base64.as_ref().map(String::len),
            )
            .field("order", &self.order)
            .finish()
    }
}

/// Response listing documents inside an envelope or template.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EnvelopeDocumentsResult {
    /// Parent envelope ID.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub envelope_id: Option<String>,
    /// Documents contained in the envelope.
    #[serde(default)]
    pub envelope_documents: Vec<EnvelopeDocument>,
}

/// Metadata for a document stored inside an envelope.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EnvelopeDocument {
    /// Document ID (`"1"`, `"certificate"`, etc.).
    pub document_id: String,
    /// Document display name.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// Document type (`content`, `summary`, `zip`, etc.).
    #[serde(rename = "type", skip_serializing_if = "Option::is_none")]
    pub doc_type: Option<String>,
    /// Relative download URI.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub uri: Option<String>,
    /// Ordering index.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub order: Option<String>,
    /// Total pages.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub pages: Vec<Value>,
    /// Custom document fields.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub document_fields: Vec<NameValue>,
    /// Forward-compatible unknown fields.
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
}

/// Transient in-memory downloaded document bytes.
///
/// The custom `Debug` implementation omits all raw bytes.
#[derive(Clone, PartialEq, Eq)]
pub struct DownloadedDocument {
    /// Raw document bytes held transiently in memory.
    pub bytes: Vec<u8>,
    /// HTTP `Content-Type` header returned by DocuSign.
    pub content_type: Option<String>,
    /// Requested document identifier (`"combined"`, `"certificate"`, `"1"`, etc.).
    pub document_id: String,
}

impl fmt::Debug for DownloadedDocument {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DownloadedDocument")
            .field("document_id", &self.document_id)
            .field("content_type", &self.content_type)
            .field("byte_len", &self.bytes.len())
            .finish()
    }
}

/// Completed artifact bundle containing combined signed PDF and certificate of completion.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DocumentCertificateBundle {
    /// Combined signed PDF (`document_id = "combined"`).
    pub combined_pdf: DownloadedDocument,
    /// Certificate of completion (`document_id = "certificate"`).
    pub certificate_pdf: DownloadedDocument,
}

/// Request/response wrapper for document custom fields.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DocumentFieldsInformation {
    /// Document field entries.
    #[serde(default)]
    pub document_fields: Vec<NameValue>,
}

/// Envelope attachment entry.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EnvelopeAttachment {
    /// Attachment ID.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub attachment_id: Option<String>,
    /// Attachment name.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// Attachment label.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    /// Attachment type.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub attachment_type: Option<String>,
    /// Base64 payload when uploading.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub data: Option<String>,
}

/// Wrapper for listing or mutating envelope attachments.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EnvelopeAttachmentsResult {
    /// Attachments collection.
    #[serde(default)]
    pub attachments: Vec<EnvelopeAttachment>,
}
