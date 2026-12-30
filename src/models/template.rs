//! DocuSign eSignature REST API v2.1 template and composite-template DTOs.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::models::document::Document;
use crate::models::envelope::{CustomFields, Notification};
use crate::models::recipient::Recipients;

/// Full template definition (`GET`/`POST`/`PUT .../templates`).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EnvelopeTemplate {
    /// Template ID (GUID).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub template_id: Option<String>,
    /// Template name.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// Template description.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// Whether the template is shared with account users (`"true"` / `"false"`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub shared: Option<String>,
    /// Default email subject.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub email_subject: Option<String>,
    /// Default email blurb.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub email_blurb: Option<String>,
    /// Template documents.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub documents: Vec<Document>,
    /// Template role recipients and tabs.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub recipients: Option<Recipients>,
    /// Template custom fields.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub custom_fields: Option<CustomFields>,
    /// Reminder and expiration defaults.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub notification: Option<Notification>,
    /// Forward-compatible unknown fields.
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
}

/// Paginated list response for `GET /v2.1/accounts/{accountId}/templates`.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EnvelopeTemplateResults {
    /// Matching templates.
    #[serde(default)]
    pub envelope_templates: Vec<EnvelopeTemplate>,
    /// Returned count.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub result_set_size: Option<String>,
    /// Starting offset.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub start_position: Option<String>,
    /// Ending offset.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub end_position: Option<String>,
    /// Total matching templates.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub total_set_size: Option<String>,
}

/// Summary returned after creating a template.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TemplateSummary {
    /// Created template ID.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub template_id: Option<String>,
    /// Template name.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// Relative template URI.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub uri: Option<String>,
    /// Forward-compatible unknown fields.
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
}

/// Query parameters for listing templates.
#[derive(Debug, Clone, Default, PartialEq, Serialize)]
pub struct ListTemplatesParams {
    /// Search text matching template name/description.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub search_text: Option<String>,
    /// Folder IDs filter.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub folder_ids: Option<String>,
    /// Folder types filter (`normal`, `recyclebin`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub folder_types: Option<String>,
    /// Include extra sections (`custom_fields,documents,recipients,tabs`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub include: Option<String>,
    /// Only shared templates (`"true"` / `"false"`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub shared_by_me: Option<String>,
    /// Starting offset.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub start_position: Option<usize>,
    /// Maximum results.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub count: Option<usize>,
    /// Sort field (`name`, `modified`, `used`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub order_by: Option<String>,
    /// Sort direction (`asc`, `desc`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub order: Option<String>,
}

/// Composite template combining server templates, inline templates, and an optional document.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CompositeTemplate {
    /// Ordering identifier within the envelope.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub composite_template_id: Option<String>,
    /// Server-stored templates to layer in.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub server_templates: Vec<ServerTemplate>,
    /// Inline template overrides to layer in.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub inline_templates: Vec<InlineTemplate>,
    /// Optional document overriding template document bytes.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub document: Option<Document>,
}

/// Reference to a server-stored DocuSign template inside a [`CompositeTemplate`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ServerTemplate {
    /// Layer sequence number (`"1"`, `"2"`, etc.).
    pub sequence: String,
    /// Server template GUID.
    pub template_id: String,
}

/// Inline template definition inside a [`CompositeTemplate`].
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct InlineTemplate {
    /// Layer sequence number (`"1"`, `"2"`, etc.).
    pub sequence: String,
    /// Inline recipients and tabs.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub recipients: Option<Recipients>,
    /// Inline custom fields.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub custom_fields: Option<CustomFields>,
    /// Inline documents.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub documents: Vec<Document>,
}
