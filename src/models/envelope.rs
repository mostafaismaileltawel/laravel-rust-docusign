//! DocuSign eSignature REST API v2.1 envelope, event notification, lock, and audit DTOs.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::models::document::Document;
use crate::models::recipient::Recipients;
use crate::models::template::CompositeTemplate;

/// Envelope creation / definition payload (`POST /v2.1/accounts/{accountId}/envelopes`).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EnvelopeDefinition {
    /// Envelope status (`"created"` for draft, `"sent"` to send immediately).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub status: Option<String>,
    /// Email subject shown to remote recipients.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub email_subject: Option<String>,
    /// Email body blurb shown to remote recipients.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub email_blurb: Option<String>,
    /// Documents attached to the envelope.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub documents: Vec<Document>,
    /// Recipients and tabs assigned to the envelope.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub recipients: Option<Recipients>,
    /// Single server template ID to create from.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub template_id: Option<String>,
    /// Role mappings when creating from `template_id`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub template_roles: Vec<TemplateRole>,
    /// Composite templates combining multiple server and inline templates.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub composite_templates: Vec<CompositeTemplate>,
    /// Custom metadata fields attached to the envelope.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub custom_fields: Option<CustomFields>,
    /// Per-envelope Connect webhook notification config.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub event_notification: Option<EventNotification>,
    /// Reminder and expiration policy.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub notification: Option<Notification>,
    /// Email override settings (reply-to, BCC, etc.).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub email_settings: Option<EmailSettings>,
    /// Optional sender-generated lookup ID valid for 7 days via `GET .../envelopes?transaction_ids=...`.
    ///
    /// Note: DocuSign `transactionId` is **not** a strict idempotency lock preventing duplicate creates.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub transaction_id: Option<String>,
    /// Optional brand ID applied to the envelope UI and emails.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub brand_id: Option<String>,
    /// Optional workflow definition (scheduled sending, paused workflow, etc.).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub workflow: Option<Workflow>,
    /// Enforce document visibility per recipient (`"true"` / `"false"`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub enforce_signer_visibility: Option<String>,
    /// Allow recipient reassignment (`"true"` / `"false"`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub allow_reassign: Option<String>,
    /// Allow envelope markup (`"true"` / `"false"`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub allow_markup: Option<String>,
    /// Allow recipients to view history (`"true"` / `"false"`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub allow_view_history: Option<String>,
    /// Enable comment threads (`"true"` / `"false"`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub allow_comments: Option<String>,
    /// Optional HTML email/responsive signing definition.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub enable_wet_sign: Option<String>,
    /// Forward-compatible unknown fields.
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
}

/// Role assignment used when creating an envelope from a server template.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TemplateRole {
    /// Template role name (must match the template definition).
    pub role_name: String,
    /// Recipient full name.
    pub name: String,
    /// Recipient email address.
    pub email: String,
    /// Optional opaque `clientUserId` enabling embedded signing.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub client_user_id: Option<String>,
    /// Optional routing order override.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub routing_order: Option<String>,
    /// Optional tab overrides/pre-fills.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tabs: Option<crate::models::tabs::Tabs>,
    /// Optional access code.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub access_code: Option<String>,
    /// Optional delivery method.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub delivery_method: Option<String>,
    /// Optional note.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
    /// Forward-compatible unknown fields.
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
}

/// Summary returned after creating an envelope.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EnvelopeSummary {
    /// Assigned DocuSign envelope ID (GUID).
    pub envelope_id: String,
    /// Envelope status (`created`, `sent`, etc.).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub status: Option<String>,
    /// ISO-8601 timestamp when status changed.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub status_date_time: Option<String>,
    /// Relative envelope resource URI.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub uri: Option<String>,
    /// Bulk batch ID when created via bulk send.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bulk_batch_id: Option<String>,
    /// Forward-compatible unknown fields.
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
}

/// Full envelope resource returned by `GET /v2.1/accounts/{accountId}/envelopes/{envelopeId}`.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Envelope {
    /// DocuSign envelope ID.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub envelope_id: Option<String>,
    /// Current envelope status.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub status: Option<String>,
    /// Email subject.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub email_subject: Option<String>,
    /// Email blurb.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub email_blurb: Option<String>,
    /// Sender transaction ID (if supplied at creation).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub transaction_id: Option<String>,
    /// Envelope documents (when requested via `include`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub envelope_documents: Vec<crate::models::document::EnvelopeDocument>,
    /// Recipients (when requested via `include`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub recipients: Option<Recipients>,
    /// Custom fields (when requested via `include`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub custom_fields: Option<CustomFields>,
    /// Voided reason if status is `voided`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub voided_reason: Option<String>,
    /// Timestamp envelope was created (ISO-8601 UTC).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub created_date_time: Option<String>,
    /// Timestamp envelope was sent (ISO-8601 UTC).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sent_date_time: Option<String>,
    /// Timestamp envelope was delivered (ISO-8601 UTC).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub delivered_date_time: Option<String>,
    /// Timestamp envelope was completed (ISO-8601 UTC).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub completed_date_time: Option<String>,
    /// Timestamp envelope was declined (ISO-8601 UTC).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub declined_date_time: Option<String>,
    /// Timestamp envelope was voided (ISO-8601 UTC).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub voided_date_time: Option<String>,
    /// Timestamp of last status change (ISO-8601 UTC).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub status_changed_date_time: Option<String>,
    /// Forward-compatible unknown fields.
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
}

/// Paginated response returned by `GET /v2.1/accounts/{accountId}/envelopes`.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EnvelopesInformation {
    /// Matching envelopes.
    #[serde(default)]
    pub envelopes: Vec<Envelope>,
    /// Number of returned rows.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub result_set_size: Option<String>,
    /// Starting offset.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub start_position: Option<String>,
    /// Ending offset.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub end_position: Option<String>,
    /// Total matching rows.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub total_set_size: Option<String>,
    /// Continuation token URI if present.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub next_uri: Option<String>,
    /// Forward-compatible unknown fields.
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
}

/// Query parameters for `list_status_changes` (`GET .../envelopes`).
#[derive(Debug, Clone, Default, PartialEq, Serialize)]
pub struct ListStatusChangesParams {
    /// Start date filter (ISO-8601).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub from_date: Option<String>,
    /// End date filter (ISO-8601).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub to_date: Option<String>,
    /// Comma-separated envelope statuses (e.g. `"sent,delivered"`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub status: Option<String>,
    /// Comma-separated DocuSign envelope IDs.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub envelope_ids: Option<String>,
    /// Comma-separated sender `transactionId` values (valid for 7 days).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub transaction_ids: Option<String>,
    /// Comma-separated folder IDs.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub folder_ids: Option<String>,
    /// Full-text search string.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub search_text: Option<String>,
    /// Comma-separated extra sections (`recipients,documents,custom_fields,tabs,workflow`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub include: Option<String>,
    /// Zero-based start position.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub start_position: Option<usize>,
    /// Page size.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub count: Option<usize>,
    /// Sort order (`asc` or `desc`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub order: Option<String>,
    /// Sort field (`status_changed`, `last_modified`, `sent`, `completed`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub order_by: Option<String>,
}

/// Request body for `PUT /v2.1/accounts/{accountId}/envelopes/{envelopeId}`.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EnvelopeUpdateRequest {
    /// New status (e.g. `"sent"` to send a draft, `"voided"` to void).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub status: Option<String>,
    /// Mandatory reason when setting `status` to `"voided"`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub voided_reason: Option<String>,
    /// Updated email subject.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub email_subject: Option<String>,
    /// Updated email blurb.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub email_blurb: Option<String>,
    /// Updated notification settings.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub notification: Option<Notification>,
    /// Updated workflow state.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub workflow: Option<Workflow>,
    /// Forward-compatible unknown fields.
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
}

/// Response returned after updating an envelope.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EnvelopeUpdateSummary {
    /// Updated envelope ID.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub envelope_id: Option<String>,
    /// Error details if an operation failed.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error_details: Option<Value>,
    /// Lock information if requested.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub lock_information: Option<LockInformation>,
    /// Forward-compatible unknown fields.
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
}

/// Per-envelope DocuSign Connect webhook configuration.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EventNotification {
    /// HTTPS destination URL receiving Connect webhook POSTs.
    pub url: String,
    /// Enable server-side Connect delivery logs (`"true"` / `"false"`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub logging_enabled: Option<String>,
    /// Require 2xx acknowledgment and retry on failure (`"true"` / `"false"`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub require_acknowledgment: Option<String>,
    /// Sign webhook payloads with configured Connect HMAC keys (`"true"` / `"false"`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub include_hmac: Option<String>,
    /// Include base64 PDFs inline (strongly recommended `"false"` — download on demand instead).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub include_documents: Option<String>,
    /// Envelope-level event subscriptions.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub envelope_events: Vec<EnvelopeEvent>,
    /// Recipient-level event subscriptions.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub recipient_events: Vec<RecipientEvent>,
    /// Connect payload delivery settings (e.g. `version: "restv2.1"`, `format: "json"`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub event_data: Option<ConnectEventDataConfig>,
    /// Include envelope custom fields (`"true"` / `"false"`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub include_envelope_void_reason: Option<String>,
    /// Include UTC timestamps (`"true"` / `"false"`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub include_time_zone: Option<String>,
    /// Forward-compatible unknown fields.
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
}

/// Connect JSON SIM `eventData` configuration block.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ConnectEventDataConfig {
    /// Payload version (typically `"restv2.1"`).
    pub version: String,
    /// Payload format (typically `"json"`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub format: Option<String>,
    /// Included data sections (e.g. `["recipients", "custom_fields"]`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub include_data: Vec<String>,
}

/// Envelope-level event subscription entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EnvelopeEvent {
    /// Status code (`sent`, `delivered`, `completed`, `declined`, `voided`).
    pub envelope_event_status_code: String,
    /// Include documents on this event (`"true"` / `"false"`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub include_documents: Option<String>,
}

/// Recipient-level event subscription entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RecipientEvent {
    /// Status code (`Sent`, `Delivered`, `Completed`, `Declined`, `AuthenticationFailed`, `AutoResponded`).
    pub recipient_event_status_code: String,
    /// Include documents on this event (`"true"` / `"false"`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub include_documents: Option<String>,
}

/// Custom fields attached to an envelope or template.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CustomFields {
    /// Free-text custom fields.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub text_custom_fields: Vec<TextCustomField>,
    /// List-based custom fields.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub list_custom_fields: Vec<ListCustomField>,
}

/// Free-text custom field entry.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TextCustomField {
    /// Field ID (returned by DocuSign).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub field_id: Option<String>,
    /// Field name.
    pub name: String,
    /// Field value.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub value: Option<String>,
    /// Required flag (`"true"` / `"false"`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub required: Option<String>,
    /// Show in envelope details (`"true"` / `"false"`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub show: Option<String>,
}

/// List-based custom field entry.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ListCustomField {
    /// Field ID.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub field_id: Option<String>,
    /// Field name.
    pub name: String,
    /// Selected value.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub value: Option<String>,
    /// Allowed values.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub list_items: Vec<String>,
    /// Required flag (`"true"` / `"false"`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub required: Option<String>,
    /// Show flag (`"true"` / `"false"`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub show: Option<String>,
}

/// Envelope reminder and expiration notification settings.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Notification {
    /// Override account defaults (`"true"` / `"false"`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub use_account_defaults: Option<String>,
    /// Reminder schedule.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reminders: Option<Reminders>,
    /// Expiration schedule.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expirations: Option<Expirations>,
}

/// Reminder schedule configuration.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Reminders {
    /// Enable reminders (`"true"` / `"false"`).
    pub reminder_enabled: String,
    /// Days after sending before first reminder.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reminder_delay: Option<String>,
    /// Days between subsequent reminders.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reminder_frequency: Option<String>,
}

/// Expiration schedule configuration.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Expirations {
    /// Enable expiration (`"true"` / `"false"`).
    pub expire_enabled: String,
    /// Days after sending until envelope expires.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expire_after: Option<String>,
    /// Days before expiration to send warning.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expire_warn: Option<String>,
}

/// Email reply-to and BCC override settings.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EmailSettings {
    /// Override reply-to email address.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reply_email_address_override: Option<String>,
    /// Override reply-to display name.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reply_email_name_override: Option<String>,
    /// BCC email addresses receiving archive copies.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub bcc_email_addresses: Vec<BccEmailAddress>,
}

/// BCC email archive entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BccEmailAddress {
    /// Optional ID.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bcc_email_address_id: Option<String>,
    /// Email address.
    pub email: String,
}

/// Workflow definition for pausing or scheduling envelope progression.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Workflow {
    /// Current step ID.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub current_workflow_step_id: Option<String>,
    /// Overall workflow status (`in_progress`, `paused`, `completed`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub workflow_status: Option<String>,
    /// Workflow steps.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub workflow_steps: Vec<WorkflowStep>,
}

/// Single step in an envelope workflow.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WorkflowStep {
    /// Action (`pause_before`, `delayed_routing`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub action: Option<String>,
    /// Item ID (e.g. routing order).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub item_id: Option<String>,
    /// Trigger event (`routing_order`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub trigger_on_item: Option<String>,
    /// Forward-compatible unknown fields.
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
}

/// Request payload for creating or updating an envelope or template lock.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LockRequest {
    /// Lock duration in seconds.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub lock_duration_in_seconds: Option<String>,
    /// Lock type (`edit`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub lock_type: Option<String>,
    /// Locked-by application label.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub locked_by_app: Option<String>,
    /// Allow other users to access while locked (`"true"` / `"false"`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub use_scratch_pad: Option<String>,
}

/// Envelope or template lock information returned by DocuSign.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LockInformation {
    /// Lock token needed to mutate or delete the lock.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub lock_token: Option<String>,
    /// Lock duration in seconds.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub lock_duration_in_seconds: Option<String>,
    /// Lock type.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub lock_type: Option<String>,
    /// App holding the lock.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub locked_by_app: Option<String>,
    /// Lock expiration timestamp.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub locked_until_date_time: Option<String>,
    /// Forward-compatible unknown fields.
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
}

/// Envelope audit events response (`GET .../audit_events`).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AuditEventsResponse {
    /// Recorded audit events.
    #[serde(default)]
    pub audit_events: Vec<Value>,
}

/// Envelope form-data response (`GET .../form_data`).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FormDataResponse {
    /// Envelope ID.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub envelope_id: Option<String>,
    /// Envelope status.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub status: Option<String>,
    /// Envelope-level form fields.
    #[serde(default)]
    pub form_data: Vec<NameValue>,
    /// Per-recipient form data entries.
    #[serde(default)]
    pub recipient_form_data: Vec<Value>,
    /// Forward-compatible unknown fields.
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
}

/// Simple key/value pair used in DocuSign form data and document fields.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NameValue {
    /// Field name.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// Field value.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub value: Option<String>,
}

/// Document visibility rule per recipient.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DocumentVisibilityList {
    /// Visibility entries.
    #[serde(default)]
    pub document_visibility: Vec<DocumentVisibility>,
}

/// Individual document visibility entry.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DocumentVisibility {
    /// Document ID.
    pub document_id: String,
    /// Recipient ID.
    pub recipient_id: String,
    /// Visible flag (`"true"` / `"false"`).
    pub visible: String,
    /// Rights (`view`, `sign`, etc.).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rights: Option<String>,
}
