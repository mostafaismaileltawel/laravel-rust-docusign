//! DocuSign Connect 2.0 JSON SIM payload parsing, canonical dedupe hashing, and event mapping.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::error::{DocuSignError, Result};
use crate::models::envelope::{ConnectEventDataConfig, EnvelopeEvent, EventNotification};
use crate::models::lifecycle::AttemptState;
use crate::security::sha256_hex;

/// Known DocuSign Connect 2.0 JSON SIM event types.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ConnectEventKind {
    /// Envelope dispatched to recipients.
    EnvelopeSent,
    /// Envelope resent.
    EnvelopeResent,
    /// Envelope delivered to recipients.
    EnvelopeDelivered,
    /// All required recipients completed signing.
    EnvelopeCompleted,
    /// A recipient declined the envelope.
    EnvelopeDeclined,
    /// Envelope was voided.
    EnvelopeVoided,
    /// Envelope was corrected.
    EnvelopeCorrected,
    /// Envelope was purged.
    EnvelopePurged,
    /// Envelope was removed from view.
    EnvelopeRemoved,
    /// Recipient was sent the envelope.
    RecipientSent,
    /// Recipient was resent the envelope.
    RecipientResent,
    /// Recipient viewed/received the envelope.
    RecipientDelivered,
    /// Recipient finished signing/action.
    RecipientCompleted,
    /// Recipient declined.
    RecipientDeclined,
    /// Recipient failed authentication.
    RecipientAuthenticationFailed,
    /// Recipient auto-responded.
    RecipientAutoResponded,
    /// Recipient reassigned signing responsibility.
    RecipientReassign,
    /// Recipient finished later.
    RecipientFinishLater,
    /// Unrecognized future or custom event name (preserved verbatim).
    #[serde(untagged)]
    Other(String),
}

impl ConnectEventKind {
    /// Parse a Connect JSON SIM event string into [`ConnectEventKind`].
    #[must_use]
    pub fn from_vendor_event(event: &str) -> Self {
        match event.trim().to_ascii_lowercase().as_str() {
            "envelope-sent" => Self::EnvelopeSent,
            "envelope-resent" => Self::EnvelopeResent,
            "envelope-delivered" => Self::EnvelopeDelivered,
            "envelope-completed" => Self::EnvelopeCompleted,
            "envelope-declined" => Self::EnvelopeDeclined,
            "envelope-voided" => Self::EnvelopeVoided,
            "envelope-corrected" => Self::EnvelopeCorrected,
            "envelope-purge" | "envelope-purged" => Self::EnvelopePurged,
            "envelope-removed" => Self::EnvelopeRemoved,
            "recipient-sent" => Self::RecipientSent,
            "recipient-resent" => Self::RecipientResent,
            "recipient-delivered" => Self::RecipientDelivered,
            "recipient-completed" => Self::RecipientCompleted,
            "recipient-declined" => Self::RecipientDeclined,
            "recipient-authenticationfailed" => Self::RecipientAuthenticationFailed,
            "recipient-autoresponded" => Self::RecipientAutoResponded,
            "recipient-reassign" => Self::RecipientReassign,
            "recipient-finish-later" => Self::RecipientFinishLater,
            other => Self::Other(other.to_owned()),
        }
    }

    /// Stable string representation.
    #[must_use]
    pub fn as_str(&self) -> &str {
        match self {
            Self::EnvelopeSent => "envelope-sent",
            Self::EnvelopeResent => "envelope-resent",
            Self::EnvelopeDelivered => "envelope-delivered",
            Self::EnvelopeCompleted => "envelope-completed",
            Self::EnvelopeDeclined => "envelope-declined",
            Self::EnvelopeVoided => "envelope-voided",
            Self::EnvelopeCorrected => "envelope-corrected",
            Self::EnvelopePurged => "envelope-purged",
            Self::EnvelopeRemoved => "envelope-removed",
            Self::RecipientSent => "recipient-sent",
            Self::RecipientResent => "recipient-resent",
            Self::RecipientDelivered => "recipient-delivered",
            Self::RecipientCompleted => "recipient-completed",
            Self::RecipientDeclined => "recipient-declined",
            Self::RecipientAuthenticationFailed => "recipient-authenticationfailed",
            Self::RecipientAutoResponded => "recipient-autoresponded",
            Self::RecipientReassign => "recipient-reassign",
            Self::RecipientFinishLater => "recipient-finish-later",
            Self::Other(val) => val.as_str(),
        }
    }

    /// Map envelope-level Connect events into the corresponding [`AttemptState`].
    #[must_use]
    pub const fn to_attempt_state(&self) -> Option<AttemptState> {
        match self {
            Self::EnvelopeSent => Some(AttemptState::Sent),
            Self::EnvelopeDelivered => Some(AttemptState::Delivered),
            Self::EnvelopeCompleted => Some(AttemptState::SigningCompleted),
            Self::EnvelopeDeclined => Some(AttemptState::Declined),
            Self::EnvelopeVoided => Some(AttemptState::Voided),
            _ => None,
        }
    }

    /// Map recipient-level Connect events into a recipient status string.
    #[must_use]
    pub const fn to_recipient_status(&self) -> Option<&'static str> {
        match self {
            Self::RecipientSent | Self::RecipientResent => Some("sent"),
            Self::RecipientDelivered => Some("delivered"),
            Self::RecipientCompleted => Some("completed"),
            Self::RecipientDeclined => Some("declined"),
            Self::RecipientAuthenticationFailed => Some("authentication_failed"),
            Self::RecipientAutoResponded => Some("auto_responded"),
            Self::RecipientReassign => Some("reassigned"),
            Self::RecipientFinishLater => Some("finish_later"),
            _ => None,
        }
    }
}

/// DocuSign Connect 2.0 JSON SIM envelope event payload.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ConnectWebhookPayload {
    /// Event identifier (e.g. `"envelope-completed"`).
    pub event: String,
    /// Payload schema version (e.g. `"v2.1"`).
    #[serde(default)]
    pub api_version: Option<String>,
    /// Resource URI.
    #[serde(default)]
    pub uri: Option<String>,
    /// Connect retry count (changes on retry — intentionally excluded from `dedupe_key_hash`!).
    #[serde(default)]
    pub retry_count: i64,
    /// Connect configuration ID.
    #[serde(default)]
    pub configuration_id: Option<Value>,
    /// Timestamp generated by DocuSign (ISO-8601 UTC).
    #[serde(default)]
    pub generated_date_time: Option<String>,
    /// Event data object containing `accountId`, `envelopeId`, optional `recipientId`, and optional summary.
    #[serde(default)]
    pub data: ConnectEventData,
}

/// Inner `data` payload block inside a Connect 2.0 JSON SIM event.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ConnectEventData {
    /// DocuSign account ID (GUID).
    #[serde(default)]
    pub account_id: Option<String>,
    /// Sender user ID (GUID).
    #[serde(default)]
    pub user_id: Option<String>,
    /// DocuSign envelope ID (GUID).
    #[serde(default)]
    pub envelope_id: Option<String>,
    /// Recipient ID for recipient-level events.
    #[serde(default)]
    pub recipient_id: Option<String>,
    /// Optional embedded `envelopeSummary` when `includeData` is enabled.
    #[serde(default)]
    pub envelope_summary: Option<Value>,
    /// Forward-compatible unknown fields.
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
}

impl ConnectWebhookPayload {
    /// Parse raw JSON webhook bytes into [`ConnectWebhookPayload`].
    pub fn parse(raw_body: &[u8]) -> Result<Self> {
        let payload: Self =
            serde_json::from_slice(raw_body).map_err(|_| DocuSignError::InvalidWebhookPayload {
                reason: "body is not valid Connect JSON SIM payload",
            })?;

        if payload.event.trim().is_empty() {
            return Err(DocuSignError::InvalidWebhookPayload {
                reason: "missing `event` field",
            });
        }

        Ok(payload)
    }

    /// Return the parsed [`ConnectEventKind`].
    #[must_use]
    pub fn event_kind(&self) -> ConnectEventKind {
        ConnectEventKind::from_vendor_event(&self.event)
    }

    /// Compute the canonical SHA-256 deduplication key hash.
    ///
    /// Built strictly from stable event identity fields (`configurationId`, `envelopeId`,
    /// `event`, `generatedDateTime`, `recipientId`) and intentionally **excludes**
    /// `retryCount` so Connect retries deduplicate cleanly even though `retryCount` increments.
    #[must_use]
    pub fn dedupe_key_hash(&self) -> String {
        let config_id = self
            .configuration_id
            .as_ref()
            .map(|v| match v {
                Value::String(s) => s.clone(),
                Value::Number(n) => n.to_string(),
                other => other.to_string(),
            })
            .unwrap_or_default();

        let canonical = format!(
            "{config_id}|{}|{}|{}|{}",
            self.data.envelope_id.as_deref().unwrap_or_default().trim(),
            self.event.trim().to_ascii_lowercase(),
            self.generated_date_time
                .as_deref()
                .unwrap_or_default()
                .trim(),
            self.data.recipient_id.as_deref().unwrap_or_default().trim(),
        );

        sha256_hex(canonical.as_bytes())
    }

    /// Extract a named text custom field from `data.envelopeSummary.customFields.textCustomFields`
    /// if present (useful for optional defense-in-depth correlation checks).
    #[must_use]
    pub fn text_custom_field(&self, field_name: &str) -> Option<&str> {
        let fields = self
            .data
            .envelope_summary
            .as_ref()?
            .get("customFields")?
            .get("textCustomFields")?
            .as_array()?;

        for item in fields {
            if item.get("name").and_then(Value::as_str) == Some(field_name) {
                return item.get("value").and_then(Value::as_str);
            }
        }

        None
    }
}

/// Build a safe default per-envelope [`EventNotification`] using Connect JSON SIM (`restv2.1`),
/// HMAC signatures enabled, acknowledgment required, and inline documents disabled.
#[must_use]
pub fn build_event_notification(
    webhook_url: impl Into<String>,
    events: &[&str],
    include_data: &[&str],
) -> EventNotification {
    EventNotification {
        url: webhook_url.into(),
        logging_enabled: Some("true".into()),
        require_acknowledgment: Some("true".into()),
        include_hmac: Some("true".into()),
        include_documents: Some("false".into()),
        envelope_events: events
            .iter()
            .map(|status| EnvelopeEvent {
                envelope_event_status_code: (*status).to_owned(),
                include_documents: Some("false".into()),
            })
            .collect(),
        event_data: Some(ConnectEventDataConfig {
            version: "restv2.1".into(),
            format: Some("json".into()),
            include_data: include_data.iter().map(|s| (*s).to_owned()).collect(),
        }),
        ..EventNotification::default()
    }
}
