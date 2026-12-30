//! Security, redaction, opaque correlation reference, and sanitization primitives.

use std::fmt;

use rand::RngExt;
use sha2::{Digest, Sha256};
use uuid::Uuid;

/// Recommended `Cache-Control` response header value when returning an ephemeral signing URL.
pub const CACHE_CONTROL_NO_STORE: &str = "no-store, private";

/// Ephemeral one-time DocuSign view URL (recipient signing, sender, correct, or console).
///
/// This type intentionally does **not** implement `Display` or `Serialize`, and its `Debug`
/// implementation always redacts the URL so it cannot accidentally leak into application logs,
/// tracing spans, error payloads, or queued job data.
///
/// DocuSign recipient-view URLs expire quickly (~300 seconds pre-open) and must be generated
/// on-demand immediately after authenticating and authorizing the caller.
#[derive(Clone, PartialEq, Eq)]
pub struct SigningUrl {
    inner: String,
}

impl SigningUrl {
    /// Wrap a freshly issued DocuSign view URL.
    #[must_use]
    pub fn new(url: String) -> Self {
        Self { inner: url }
    }

    /// Consume the wrapper and expose the raw URL to return directly over TLS to an
    /// authorized caller. Do not persist or log the returned value.
    #[must_use]
    pub fn into_url(self) -> String {
        self.inner
    }

    /// Borrow the raw URL explicitly at the HTTP response boundary.
    /// Do not persist or log the returned slice.
    #[must_use]
    pub fn expose_url(&self) -> &str {
        &self.inner
    }
}

impl fmt::Debug for SigningUrl {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SigningUrl([REDACTED])")
    }
}

/// OAuth bearer access token whose `Debug` output is always redacted.
#[derive(Clone, PartialEq, Eq)]
pub struct AccessToken {
    inner: String,
}

impl AccessToken {
    /// Wrap a raw OAuth access token.
    #[must_use]
    pub fn new(token: String) -> Self {
        Self { inner: token }
    }

    /// Explicitly expose the secret bearer token for attaching an `Authorization` header.
    #[must_use]
    pub fn expose_secret(&self) -> &str {
        &self.inner
    }
}

impl fmt::Debug for AccessToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("AccessToken([REDACTED])")
    }
}

/// Generate a CSPRNG opaque, non-PHI external correlation reference.
///
/// Uses 128 bits of random entropy encoded as lowercase hex so vendor-visible correlation
/// fields never expose sequential internal database IDs or personal data.
#[must_use]
pub fn generate_correlation_ref(prefix: &str) -> String {
    let mut bytes = [0u8; 16];
    rand::rng().fill(&mut bytes);
    let encoded = hex::encode(bytes);
    if prefix.is_empty() {
        encoded
    } else {
        format!("{prefix}_{encoded}")
    }
}

/// Generate an opaque, non-PHI `clientUserId` for an embedded recipient.
///
/// Note: `clientUserId` is strictly a routing/matching key required by DocuSign for embedded
/// signing views. It is **never** an authentication or authorization credential.
#[must_use]
pub fn generate_client_user_id() -> String {
    generate_correlation_ref("cu")
}

/// Generate a unique sender `transactionId` (UUID v4) for DocuSign envelope creation.
///
/// DocuSign allows querying envelopes created with a `transactionId` for 7 days via
/// `GET .../envelopes?transaction_ids=...` to reconcile ambiguous network timeouts.
#[must_use]
pub fn generate_transaction_id() -> String {
    Uuid::new_v4().to_string()
}

/// Compute a lowercase hex-encoded SHA-256 digest of `bytes`.
#[must_use]
pub fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hex::encode(hasher.finalize())
}

/// Sanitize a vendor `errorCode` so only safe identifier characters are kept.
///
/// Keeps ASCII alphanumeric characters plus `_`, `-`, and `.`, capped at 64 bytes.
#[must_use]
pub fn sanitize_vendor_error_code(raw: Option<&str>) -> Option<String> {
    let trimmed = raw?.trim();
    if trimmed.is_empty() {
        return None;
    }

    let cleaned: String = trimmed
        .chars()
        .filter(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '_' | '-' | '.'))
        .take(64)
        .collect();

    if cleaned.is_empty() {
        None
    } else {
        Some(cleaned)
    }
}

/// Sanitize a vendor error message.
///
/// When `log_safe_mode` is `true`, returns `None` to guarantee echoed recipient names,
/// emails, or clinical document details from upstream error bodies never leak into logs.
#[must_use]
pub fn sanitize_vendor_message(raw: Option<&str>, log_safe_mode: bool) -> Option<String> {
    if log_safe_mode {
        return None;
    }

    let trimmed = raw?.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.chars().take(512).collect())
    }
}
