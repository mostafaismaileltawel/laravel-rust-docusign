//! Typed error definitions for DocuSign operations.

use laravel::errors::Status;
use laravel::http::StatusCode;
use thiserror::Error;

/// Error type returned across all `laravel-docusign` operations.
///
/// Vendor response bodies, access tokens, signing URLs, private keys, and HMAC secrets
/// are intentionally excluded from every error variant so failures remain safe to log
/// and return in structured API responses.
#[derive(Debug, Error, Status, Clone, PartialEq, Eq)]
pub enum DocuSignError {
    /// The fail-closed kill switch (`DOCUSIGN_API_ENABLED`) is disabled.
    #[error("DocuSign API integration is disabled.")]
    #[status(503)]
    Disabled,

    /// Required configuration is missing or invalid.
    #[error("DocuSign configuration is invalid: {0}")]
    #[status(500)]
    Misconfigured(String),

    /// OAuth token acquisition, refresh, or UserInfo failed.
    #[error("DocuSign authentication failed.")]
    #[status(401)]
    AuthFailed {
        /// HTTP status code returned by the OAuth endpoint, if any.
        status: Option<u16>,
        /// Sanitized vendor error code (e.g. `invalid_grant`).
        code: Option<String>,
    },

    /// The impersonated user has not yet granted JWT consent.
    #[error("DocuSign user consent is required before JWT authentication can succeed.")]
    #[status(403)]
    ConsentRequired {
        /// Administrator or individual consent URL to open in a browser.
        consent_url: String,
    },

    /// DocuSign returned a non-2xx REST API error response.
    #[error("DocuSign API request failed with HTTP {status}.")]
    #[status(502)]
    ApiError {
        /// HTTP status code returned by DocuSign.
        status: u16,
        /// Sanitized DocuSign `errorCode`, if present.
        error_code: Option<String>,
        /// Sanitized message (omitted when `log_safe_mode` is enabled).
        message: Option<String>,
    },

    /// DocuSign returned HTTP 429 Too Many Requests.
    #[error("DocuSign API rate limit exceeded.")]
    #[status(429)]
    RateLimited {
        /// Suggested delay before retrying, parsed from `Retry-After` if present.
        retry_after_seconds: Option<u64>,
        /// Sanitized DocuSign `errorCode`, if present.
        error_code: Option<String>,
    },

    /// An outbound HTTP request timed out.
    ///
    /// For non-idempotent `POST` calls such as envelope creation, callers must treat
    /// this as an ambiguous outcome (`dispatch_unknown`) and reconcile via
    /// `transaction_ids` instead of blindly retrying.
    #[error("DocuSign request timed out during {operation}.")]
    #[status(504)]
    Timeout {
        /// Static operation label (never contains URLs or PHI).
        operation: &'static str,
    },

    /// A network or TLS connection failure occurred before a complete response arrived.
    #[error("DocuSign connection error during {operation}.")]
    #[status(502)]
    Connection {
        /// Static operation label (never contains URLs or PHI).
        operation: &'static str,
    },

    /// A response body exceeded the configured maximum byte cap.
    #[error(
        "DocuSign response exceeded the configured limit of {limit_bytes} bytes (read {actual_bytes} bytes)."
    )]
    #[status(502)]
    ResponseTooLarge {
        /// Configured byte cap.
        limit_bytes: usize,
        /// Observed byte count (or `Content-Length`) when aborted.
        actual_bytes: usize,
    },

    /// An inbound webhook payload exceeded the configured maximum byte cap.
    #[error(
        "DocuSign webhook payload exceeded the configured limit of {limit_bytes} bytes (received {actual_bytes} bytes)."
    )]
    #[status(413)]
    PayloadTooLarge {
        /// Configured byte cap.
        limit_bytes: usize,
        /// Received byte length.
        actual_bytes: usize,
    },

    /// An inbound Connect webhook failed HMAC-SHA256 verification.
    #[error("Invalid DocuSign webhook signature.")]
    #[status(401)]
    InvalidWebhookSignature,

    /// An inbound Connect webhook payload could not be parsed or missed required fields.
    #[error("Invalid DocuSign webhook payload: {reason}.")]
    #[status(400)]
    InvalidWebhookPayload {
        /// Static failure reason.
        reason: &'static str,
    },

    /// Caller-supplied input failed validation before contacting DocuSign.
    #[error("Invalid DocuSign input: {reason}")]
    #[status(422)]
    InvalidInput {
        /// Human-readable validation reason (without echoing sensitive values).
        reason: String,
    },

    /// A requested local or remote resource was not found.
    #[error("DocuSign {resource} was not found.")]
    #[status(404)]
    NotFound {
        /// Static resource label.
        resource: &'static str,
    },

    /// A conflict prevented the operation (for example, an active attempt already exists).
    #[error("DocuSign conflict: {reason}")]
    #[status(409)]
    Conflict {
        /// Non-sensitive conflict explanation.
        reason: String,
    },

    /// A response body could not be decoded into the expected schema.
    #[error("Failed to decode DocuSign response for {context}.")]
    #[status(502)]
    Decode {
        /// Static operation context.
        context: &'static str,
    },

    /// An attempted lifecycle state transition violated the monotonic state machine.
    #[error("Invalid DocuSign attempt state transition from `{from}` to `{to}`.")]
    #[status(409)]
    AttemptStateViolation {
        /// Current state string.
        from: String,
        /// Requested target state string.
        to: String,
    },

    /// A cryptographic operation (PEM parsing, JWT signing, or encryption) failed.
    #[error("DocuSign cryptographic error: {0}")]
    #[status(500)]
    Crypto(String),

    /// A downstream document handoff sink failed to confirm authoritative storage.
    #[error("DocuSign document handoff failed ({kind}).")]
    #[status(502)]
    HandoffFailed {
        /// Whether retrying with the same idempotency key is safe.
        retryable: bool,
        /// Safe failure classification label.
        kind: &'static str,
    },

    /// Unexpected internal error (for example, database or cache failure).
    #[error("DocuSign internal error: {0}")]
    #[status(500)]
    Internal(String),
}

impl DocuSignError {
    /// Return the recommended HTTP status code for this error.
    #[must_use]
    pub fn status(&self) -> StatusCode {
        match self {
            Self::Disabled => StatusCode::SERVICE_UNAVAILABLE,
            Self::Misconfigured(_) | Self::Crypto(_) | Self::Internal(_) => {
                StatusCode::INTERNAL_SERVER_ERROR
            }
            Self::AuthFailed { .. } | Self::InvalidWebhookSignature => StatusCode::UNAUTHORIZED,
            Self::ConsentRequired { .. } => StatusCode::FORBIDDEN,
            Self::ApiError { status, .. } => {
                StatusCode::from_u16(*status).unwrap_or(StatusCode::BAD_GATEWAY)
            }
            Self::RateLimited { .. } => StatusCode::TOO_MANY_REQUESTS,
            Self::Timeout { .. } => StatusCode::GATEWAY_TIMEOUT,
            Self::Connection { .. }
            | Self::ResponseTooLarge { .. }
            | Self::Decode { .. }
            | Self::HandoffFailed { .. } => StatusCode::BAD_GATEWAY,
            Self::PayloadTooLarge { .. } => StatusCode::PAYLOAD_TOO_LARGE,
            Self::InvalidWebhookPayload { .. } => StatusCode::BAD_REQUEST,
            Self::InvalidInput { .. } => StatusCode::UNPROCESSABLE_ENTITY,
            Self::NotFound { .. } => StatusCode::NOT_FOUND,
            Self::Conflict { .. } | Self::AttemptStateViolation { .. } => StatusCode::CONFLICT,
        }
    }

    /// Returns `true` when an outbound non-idempotent operation (such as envelope creation)
    /// may or may not have succeeded on DocuSign's side and MUST be reconciled instead of retried.
    #[must_use]
    pub fn is_ambiguous_outcome(&self) -> bool {
        match self {
            Self::Timeout { .. } | Self::Connection { .. } => true,
            Self::ApiError { status, .. } => (500..=599).contains(status),
            Self::Decode { .. } => true,
            _ => false,
        }
    }

    /// Returns `true` when an idempotent read operation (`GET` / `HEAD`) is safe to retry.
    #[must_use]
    pub fn is_retryable_read(&self) -> bool {
        match self {
            Self::Timeout { .. } | Self::Connection { .. } | Self::RateLimited { .. } => true,
            Self::ApiError { status, .. } => *status == 429 || (500..=599).contains(status),
            Self::HandoffFailed { retryable, .. } => *retryable,
            _ => false,
        }
    }

    /// Returns a stable, non-sensitive snake_case error code suitable for audit tables and metrics.
    #[must_use]
    pub fn safe_code(&self) -> &'static str {
        match self {
            Self::Disabled => "disabled",
            Self::Misconfigured(_) => "misconfigured",
            Self::AuthFailed { .. } => "auth_failed",
            Self::ConsentRequired { .. } => "consent_required",
            Self::ApiError { .. } => "api_error",
            Self::RateLimited { .. } => "rate_limited",
            Self::Timeout { .. } => "timeout",
            Self::Connection { .. } => "connection",
            Self::ResponseTooLarge { .. } => "response_too_large",
            Self::PayloadTooLarge { .. } => "payload_too_large",
            Self::InvalidWebhookSignature => "invalid_webhook_signature",
            Self::InvalidWebhookPayload { .. } => "invalid_webhook_payload",
            Self::InvalidInput { .. } => "invalid_input",
            Self::NotFound { .. } => "not_found",
            Self::Conflict { .. } => "conflict",
            Self::Decode { .. } => "decode",
            Self::AttemptStateViolation { .. } => "attempt_state_violation",
            Self::Crypto(_) => "crypto",
            Self::HandoffFailed { .. } => "handoff_failed",
            Self::Internal(_) => "internal",
        }
    }
}

/// Convenient result alias using [`DocuSignError`].
pub type Result<T> = std::result::Result<T, DocuSignError>;
