//! DocuSign eSignature REST API v2.1 Bulk Send v2 DTOs.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::models::tabs::Tabs;

/// Bulk sending list resource containing recipient copy rows.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BulkSendingList {
    /// Assigned list ID (GUID).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub list_id: Option<String>,
    /// Human-readable list name.
    pub name: String,
    /// Individual envelope copies to send.
    #[serde(default)]
    pub bulk_copies: Vec<BulkSendingCopy>,
}

/// Single envelope copy entry inside a [`BulkSendingList`].
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BulkSendingCopy {
    /// Recipients for this envelope copy.
    #[serde(default)]
    pub recipients: Vec<BulkSendingCopyRecipient>,
    /// Custom fields for this envelope copy.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub custom_fields: Vec<BulkSendingCopyCustomField>,
    /// Optional email subject override.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub email_subject: Option<String>,
    /// Optional email blurb override.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub email_blurb: Option<String>,
    /// Optional note override.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
    /// Forward-compatible unknown fields.
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
}

/// Recipient entry in a bulk-send copy.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BulkSendingCopyRecipient {
    /// Template/draft role name.
    pub role_name: String,
    /// Recipient full name.
    pub name: String,
    /// Recipient email address.
    pub email: String,
    /// Optional recipient note.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
    /// Optional pre-filled tabs for this recipient copy.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tabs: Option<Tabs>,
    /// Forward-compatible unknown fields.
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
}

/// Custom field override in a bulk-send copy.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BulkSendingCopyCustomField {
    /// Custom field name.
    pub name: String,
    /// Custom field value.
    pub value: String,
}

/// List summary returned from `GET .../bulk_send_lists`.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BulkSendingListSummaries {
    /// Available sending list summaries.
    #[serde(default)]
    pub bulk_list_summaries: Vec<Value>,
}

/// Request payload for starting or testing a bulk send.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BulkSendRequest {
    /// Draft envelope ID or template ID to send from.
    pub envelope_or_template_id: String,
    /// Optional batch name.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub batch_name: Option<String>,
}

/// Response returned after triggering a bulk send.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BulkSendResponse {
    /// Assigned bulk send batch ID.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub batch_id: Option<String>,
    /// Error details if submission failed.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error_details: Option<Vec<String>>,
    /// Queue status.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub queue_limit: Option<String>,
    /// Forward-compatible unknown fields.
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
}

/// Response returned by `POST .../bulk_send_lists/{listId}/test`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BulkSendTestResponse {
    /// Whether the list passed validation for the target draft/template.
    pub can_be_sent: bool,
    /// Validation error details if `can_be_sent` is `false`.
    #[serde(default)]
    pub validation_errors: Vec<String>,
    /// Detailed error summaries.
    #[serde(default)]
    pub validation_error_details: Vec<String>,
}

/// Summary list of bulk-send batches.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BulkSendBatchSummaries {
    /// Batch status summaries.
    #[serde(default)]
    pub batch_summaries: Vec<BulkSendBatchStatus>,
    /// Result count.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub result_set_size: Option<String>,
    /// Total batches.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub total_set_size: Option<String>,
}

/// Status details of a single bulk-send batch.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BulkSendBatchStatus {
    /// Batch ID.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub batch_id: Option<String>,
    /// Batch name.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub batch_name: Option<String>,
    /// Queued count.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub queued: Option<String>,
    /// Sent count.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sent: Option<String>,
    /// Failed count.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub failed: Option<String>,
    /// Forward-compatible unknown fields.
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
}
