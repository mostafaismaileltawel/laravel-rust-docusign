//! DocuSign eSignature REST API v2.1 recipient and embedded-view request/response DTOs.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::models::tabs::Tabs;

/// Envelope or template recipients collection covering all DocuSign recipient roles.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Recipients {
    /// Signer recipients.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub signers: Vec<Signer>,
    /// Carbon-copy (receive a copy) recipients.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub carbon_copies: Vec<CarbonCopy>,
    /// Certified delivery recipients.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub certified_deliveries: Vec<CertifiedDelivery>,
    /// In-person signer recipients (hosted signing).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub in_person_signers: Vec<InPersonSigner>,
    /// Editor recipients.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub editors: Vec<GenericRecipient>,
    /// Intermediary recipients.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub intermediaries: Vec<GenericRecipient>,
    /// Agent recipients.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub agents: Vec<GenericRecipient>,
    /// Witness recipients.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub witnesses: Vec<GenericRecipient>,
    /// Notary host recipients.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub notary_hosts: Vec<GenericRecipient>,
    /// Total recipient count returned on list endpoints.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub recipient_count: Option<String>,
    /// Current routing order reported by DocuSign.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub current_routing_order: Option<String>,
    /// Forward-compatible unknown fields.
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
}

/// Primary signer recipient definition.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Signer {
    /// Signer email address.
    pub email: String,
    /// Signer full name.
    pub name: String,
    /// Envelope-unique recipient ID (e.g. `"1"`).
    pub recipient_id: String,
    /// Signing order (`"1"`, `"2"`, etc.; equal values sign in parallel).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub routing_order: Option<String>,
    /// Opaque `clientUserId` enabling embedded signing.
    ///
    /// Never place sequential internal IDs or PHI here; use
    /// [`generate_client_user_id`](crate::security::generate_client_user_id).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub client_user_id: Option<String>,
    /// Optional template role name.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub role_name: Option<String>,
    /// Optional note shown to the signer.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
    /// Tabs assigned to this signer.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tabs: Option<Tabs>,
    /// Current recipient status returned by DocuSign (`created`, `sent`, `delivered`, `completed`, `declined`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub status: Option<String>,
    /// Delivery method (`email`, `SMS`, `whatsapp`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub delivery_method: Option<String>,
    /// Optional access code required before opening the envelope.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub access_code: Option<String>,
    /// Optional SMS authentication settings.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sms_authentication: Option<RecipientSmsAuthentication>,
    /// Optional phone number for SMS delivery/auth.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub phone_number: Option<RecipientPhoneNumber>,
    /// Optional identity verification workflow config.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub identity_verification: Option<RecipientIdentityVerification>,
    /// Optional recipient-level email notification language/subject.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub email_notification: Option<RecipientEmailNotification>,
    /// Optional signature providers (e.g. QES / AES providers).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub recipient_signature_providers: Vec<RecipientSignatureProvider>,
    /// Optional timestamp when signer finished signing (ISO-8601 UTC).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub signed_date_time: Option<String>,
    /// Optional timestamp when signer declined (ISO-8601 UTC).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub declined_date_time: Option<String>,
    /// Optional reason provided on decline.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub declined_reason: Option<String>,
    /// Forward-compatible unknown fields.
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
}

/// Carbon-copy recipient.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CarbonCopy {
    /// Recipient email address.
    pub email: String,
    /// Recipient name.
    pub name: String,
    /// Recipient ID.
    pub recipient_id: String,
    /// Routing order.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub routing_order: Option<String>,
    /// Optional template role name.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub role_name: Option<String>,
    /// Optional note.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
    /// Current status.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub status: Option<String>,
    /// Forward-compatible unknown fields.
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
}

/// Certified-delivery recipient.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CertifiedDelivery {
    /// Recipient email address.
    pub email: String,
    /// Recipient name.
    pub name: String,
    /// Recipient ID.
    pub recipient_id: String,
    /// Routing order.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub routing_order: Option<String>,
    /// Optional opaque `clientUserId` for embedded viewing.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub client_user_id: Option<String>,
    /// Optional template role name.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub role_name: Option<String>,
    /// Current status.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub status: Option<String>,
    /// Forward-compatible unknown fields.
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
}

/// In-person hosted signer recipient.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct InPersonSigner {
    /// Host email address.
    pub host_email: String,
    /// Host full name.
    pub host_name: String,
    /// Signer full name.
    pub signer_name: String,
    /// Optional signer email.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub signer_email: Option<String>,
    /// Recipient ID.
    pub recipient_id: String,
    /// Routing order.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub routing_order: Option<String>,
    /// Tabs assigned to this signer.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tabs: Option<Tabs>,
    /// Current status.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub status: Option<String>,
    /// Forward-compatible unknown fields.
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
}

/// Recipient definition for editor, intermediary, agent, witness, and notary-host roles.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GenericRecipient {
    /// Recipient email address.
    pub email: String,
    /// Recipient full name.
    pub name: String,
    /// Recipient ID.
    pub recipient_id: String,
    /// Routing order.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub routing_order: Option<String>,
    /// Optional template role name.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub role_name: Option<String>,
    /// Optional note.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
    /// Current status.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub status: Option<String>,
    /// Forward-compatible unknown fields.
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
}

/// SMS authentication numbers for a recipient.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RecipientSmsAuthentication {
    /// E.164 phone numbers allowed to receive SMS codes.
    pub sender_provided_numbers: Vec<String>,
}

/// Phone number used for SMS or WhatsApp delivery.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RecipientPhoneNumber {
    /// Country calling code (e.g. `"1"`).
    pub country_code: String,
    /// Subscriber number without country code.
    pub number: String,
}

/// Identity verification configuration referencing an account workflow ID.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RecipientIdentityVerification {
    /// DocuSign IDV workflow GUID.
    pub workflow_id: String,
    /// Optional input options (phone/address/etc.).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub input_options: Vec<Value>,
}

/// Custom email subject/body/language override for a single recipient.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RecipientEmailNotification {
    /// Custom email subject.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub email_subject: Option<String>,
    /// Custom email body.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub email_blurb: Option<String>,
    /// Supported language code (e.g. `"en"`, `"ar"`, `"fr"`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub supported_language: Option<String>,
}

/// Electronic signature provider entry (AES/QES).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RecipientSignatureProvider {
    /// Signature provider name.
    pub signature_provider_name: String,
    /// Optional provider options.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub signature_provider_options: Option<Value>,
}

/// Response returned after adding, updating, or deleting recipients.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RecipientsUpdateSummary {
    /// Updated recipient summary entries.
    #[serde(default)]
    pub recipient_update_results: Vec<RecipientUpdateResponse>,
}

/// Per-recipient status entry returned from recipient mutations.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RecipientUpdateResponse {
    /// Recipient ID.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub recipient_id: Option<String>,
    /// GUID assigned by DocuSign.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub recipient_id_guid: Option<String>,
    /// Error details if updating this recipient failed.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error_details: Option<Value>,
}

/// Request payload for `createRecipientView` (embedded signing ceremony).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RecipientViewRequest {
    /// URL DocuSign redirects to after signing completes, cancels, or declines.
    pub return_url: String,
    /// Authentication method asserted by the host app (e.g. `"none"`, `"password"`, `"email"`, `"single_sign_on_cas"`).
    pub authentication_method: String,
    /// Must match the recipient's email on the envelope.
    pub email: String,
    /// Must match the recipient's name on the envelope.
    pub user_name: String,
    /// Must match the opaque `clientUserId` set on the embedded recipient.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub client_user_id: Option<String>,
    /// Optional recipient ID.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub recipient_id: Option<String>,
    /// Optional ping frequency in seconds (`600..=1200`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ping_frequency: Option<String>,
    /// Optional ping URL to keep host sessions alive.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ping_url: Option<String>,
    /// Optional allowed frame ancestors for focused/iframe embedding.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub frame_ancestors: Vec<String>,
    /// Optional message origins for `postMessage` notifications.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub message_origins: Vec<String>,
    /// Optional assertion ID.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub assertion_id: Option<String>,
    /// Optional authentication instant (ISO-8601).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub authentication_instant: Option<String>,
    /// Optional security domain.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub security_domain: Option<String>,
}

/// Request payload for `createSenderView` (embedded tagging/sending UI).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SenderViewRequest {
    /// Redirect URL when sender finishes or cancels.
    pub return_url: String,
    /// Optional view access token.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub view_access_token: Option<String>,
    /// Optional UI settings.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub settings: Option<Value>,
}

/// Request payload for `createCorrectView` (embedded envelope correction UI).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CorrectViewRequest {
    /// Redirect URL when correction finishes.
    pub return_url: String,
    /// Suppress navigation chrome when embedding.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub suppress_navigation: Option<String>,
}

/// Request payload for `createConsoleView` (embedded DocuSign web console).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ConsoleViewRequest {
    /// Optional envelope ID to open directly.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub envelope_id: Option<String>,
    /// Redirect URL when leaving console.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub return_url: Option<String>,
}

/// Request payload for `createEditView` (embedded template editor).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EditViewRequest {
    /// Redirect URL after editing.
    pub return_url: String,
}

/// Request payload for `createRecipientPreview`.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RecipientPreviewRequest {
    /// Optional recipient ID to preview as.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub recipient_id: Option<String>,
    /// Return URL when exiting preview.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub return_url: Option<String>,
    /// Optional assertion ID.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub assertion_id: Option<String>,
    /// Authentication method label.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub authentication_method: Option<String>,
}

/// Raw JSON view URL response decoded from DocuSign view endpoints.
///
/// Internal helper — public APIs wrap the URL in [`SigningUrl`](crate::security::SigningUrl)
/// so it cannot be accidentally logged or serialized.
#[derive(Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct RawViewUrl {
    pub url: String,
}
