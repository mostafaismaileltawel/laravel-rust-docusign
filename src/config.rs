//! Configuration section for `laravel-docusign`.

use std::fmt;
use std::path::Path;

use laravel::config::Section;
use laravel::time::ExactDuration;
use url::Url;

use crate::error::{DocuSignError, Result};

/// Default DocuSign demo OAuth host.
pub const DEFAULT_OAUTH_HOST: &str = "https://account-d.docusign.com";

/// Default DocuSign OAuth scopes for server-to-server JWT Grant.
pub const DEFAULT_AUTH_SCOPES: &str = "signature impersonation";

/// Default inbound Connect webhook path.
pub const DEFAULT_WEBHOOK_PATH: &str = "/webhooks/docusign";

/// Default cache key used for the cached JWT access token.
pub const DEFAULT_TOKEN_CACHE_KEY: &str = "laravel_docusign:access_token";

/// Default cache key used for cached UserInfo account resolution.
pub const DEFAULT_USERINFO_CACHE_KEY: &str = "laravel_docusign:userinfo";

/// Environment-backed configuration section for DocuSign eSignature REST API v2.1.
///
/// Register via `DocuSignServiceProvider` and override fields in `with_config` if needed.
/// The custom `Debug` implementation redacts private keys, client secrets, and HMAC keys.
#[derive(Clone, Section)]
pub struct DocuSignConfig {
    /// Fail-closed kill switch for all outbound DocuSign HTTP calls.
    #[env("DOCUSIGN_API_ENABLED", default = false)]
    pub enabled: bool,

    /// DocuSign Integration Key (OAuth client ID).
    #[env("DOCUSIGN_INTEGRATION_KEY")]
    pub integration_key: Option<String>,

    /// Optional OAuth client secret (required for Authorization Code Grant).
    #[env("DOCUSIGN_CLIENT_SECRET")]
    pub client_secret: Option<String>,

    /// DocuSign User ID (GUID) to impersonate when using JWT Grant.
    #[env("DOCUSIGN_IMPERSONATED_USER_ID")]
    pub impersonated_user_id: Option<String>,

    /// DocuSign API Account ID (GUID).
    #[env("DOCUSIGN_ACCOUNT_ID")]
    pub account_id: Option<String>,

    /// Inline RSA private key PEM (literal newlines or `\n` escapes) for JWT Grant.
    #[env("DOCUSIGN_RSA_PRIVATE_KEY")]
    pub rsa_private_key: Option<String>,

    /// Filesystem path to an RSA private key PEM file (used if inline key is unset).
    #[env("DOCUSIGN_RSA_PRIVATE_KEY_PATH")]
    pub rsa_private_key_path: Option<String>,

    /// OAuth host (`https://account-d.docusign.com` for demo, `https://account.docusign.com` for production).
    #[env("DOCUSIGN_OAUTH_HOST", default = "https://account-d.docusign.com")]
    pub oauth_host: String,

    /// Optional REST API base path override (e.g. `https://demo.docusign.net/restapi`).
    /// When omitted, resolved dynamically from `/oauth/userinfo`.
    #[env("DOCUSIGN_BASE_PATH")]
    pub base_path: Option<String>,

    /// Space-separated OAuth scopes requested for JWT Grant.
    #[env("DOCUSIGN_AUTH_SCOPES", default = "signature impersonation")]
    pub auth_scopes: String,

    /// Cache key storing the current JWT access token.
    #[env("DOCUSIGN_TOKEN_CACHE_KEY", default = "laravel_docusign:access_token")]
    pub token_cache_key: String,

    /// Seconds before token expiry at which the cached token is proactively renewed.
    #[env("DOCUSIGN_TOKEN_REFRESH_BUFFER_SECONDS", default = 600)]
    pub token_refresh_buffer_seconds: u64,

    /// Comma-separated Connect HMAC-SHA256 secrets (supports multiple active keys for rotation).
    #[env("DOCUSIGN_CONNECT_HMAC_KEYS", separator = ",")]
    pub connect_hmac_keys: Vec<String>,

    /// Enable automatic registration of the Connect webhook route.
    #[env("DOCUSIGN_WEBHOOK_ENABLED", default = false)]
    pub webhook_enabled: bool,

    /// Route path registered when `webhook_enabled` is `true`.
    #[env("DOCUSIGN_WEBHOOK_PATH", default = "/webhooks/docusign")]
    pub webhook_path: String,

    /// Route group used for the webhook endpoint (`api` recommended to avoid CSRF middleware, or `web`).
    #[env("DOCUSIGN_WEBHOOK_GROUP", default = "api")]
    pub webhook_group: String,

    /// Maximum allowed raw webhook body size in bytes before rejecting with HTTP 413.
    #[env("DOCUSIGN_WEBHOOK_MAX_BODY_BYTES", default = 2097152)]
    pub webhook_max_body_bytes: usize,

    /// HTTP status code returned for valid-HMAC webhooks whose envelope is not yet known (`200` or `503`).
    #[env("DOCUSIGN_WEBHOOK_UNKNOWN_ENVELOPE_STATUS", default = 200)]
    pub webhook_unknown_envelope_status: u16,

    /// Named queue used for asynchronous webhook receipt processing.
    #[env("DOCUSIGN_WEBHOOK_QUEUE", default = "docusign_webhooks")]
    pub webhook_queue: String,

    /// Named queue used for asynchronous envelope reconciliation jobs.
    #[env("DOCUSIGN_DISPATCH_QUEUE", default = "docusign_dispatch")]
    pub dispatch_queue: String,

    /// Named queue used for asynchronous completed-document retrieval and handoff jobs.
    #[env("DOCUSIGN_DOCUMENTS_QUEUE", default = "docusign_documents")]
    pub documents_queue: String,

    /// Outbound HTTP connect timeout.
    #[env("DOCUSIGN_CONNECT_TIMEOUT_SECONDS", seconds, default = 10)]
    pub connect_timeout: ExactDuration,

    /// Outbound HTTP request timeout.
    #[env("DOCUSIGN_REQUEST_TIMEOUT_SECONDS", seconds, default = 30)]
    pub request_timeout: ExactDuration,

    /// Maximum byte size allowed when streaming completed PDF/certificate downloads into memory.
    #[env("DOCUSIGN_MAX_DOCUMENT_BYTES", default = 26214400)]
    pub max_document_bytes: usize,

    /// Maximum retry attempts for idempotent read (`GET` / `HEAD`) requests.
    /// Non-idempotent `POST` requests (such as envelope creation) are never auto-retried.
    #[env("DOCUSIGN_MAX_RETRIES", default = 3)]
    pub max_retries: usize,

    /// Base delay in milliseconds for exponential backoff on idempotent read retries.
    #[env("DOCUSIGN_RETRY_BASE_DELAY_MS", default = 200)]
    pub retry_base_delay_ms: u64,

    /// Lease duration in seconds before a stuck `processing` webhook receipt may be recovered.
    #[env("DOCUSIGN_RECEIPT_LEASE_SECONDS", default = 300)]
    pub receipt_lease_seconds: u64,

    /// Maximum processing attempts per webhook receipt before transitioning to `failed`.
    #[env("DOCUSIGN_RECEIPT_MAX_ATTEMPTS", default = 5)]
    pub receipt_max_attempts: i64,

    /// Strip upstream vendor error message text from returned errors to avoid leaking echoed PHI.
    #[env("DOCUSIGN_LOG_SAFE_MODE", default = true)]
    pub log_safe_mode: bool,

    /// Automatically dispatch `RetrieveCompletedDocumentsJob` when a webhook marks an attempt `signing_completed`.
    #[env("DOCUSIGN_AUTO_HANDOFF_DOCUMENTS", default = true)]
    pub auto_handoff_documents: bool,
}

impl fmt::Debug for DocuSignConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DocuSignConfig")
            .field("enabled", &self.enabled)
            .field(
                "integration_key_configured",
                &self.non_empty(self.integration_key.as_deref()).is_some(),
            )
            .field(
                "client_secret",
                &self
                    .non_empty(self.client_secret.as_deref())
                    .map(|_| "[REDACTED]"),
            )
            .field(
                "impersonated_user_id_configured",
                &self
                    .non_empty(self.impersonated_user_id.as_deref())
                    .is_some(),
            )
            .field(
                "account_id_configured",
                &self.non_empty(self.account_id.as_deref()).is_some(),
            )
            .field(
                "rsa_private_key",
                &self
                    .non_empty(self.rsa_private_key.as_deref())
                    .map(|_| "[REDACTED]"),
            )
            .field(
                "rsa_private_key_path_configured",
                &self
                    .non_empty(self.rsa_private_key_path.as_deref())
                    .is_some(),
            )
            .field("oauth_host", &self.oauth_host)
            .field("base_path", &self.base_path)
            .field("auth_scopes", &self.auth_scopes)
            .field("connect_hmac_key_count", &self.hmac_keys().len())
            .field("webhook_enabled", &self.webhook_enabled)
            .field("webhook_path", &self.webhook_path)
            .field("webhook_group", &self.webhook_group)
            .field("webhook_max_body_bytes", &self.webhook_max_body_bytes)
            .field(
                "webhook_unknown_envelope_status",
                &self.webhook_unknown_envelope_status,
            )
            .field("webhook_queue", &self.webhook_queue)
            .field("dispatch_queue", &self.dispatch_queue)
            .field("documents_queue", &self.documents_queue)
            .field("max_document_bytes", &self.max_document_bytes)
            .field("max_retries", &self.max_retries)
            .field("receipt_lease_seconds", &self.receipt_lease_seconds)
            .field("receipt_max_attempts", &self.receipt_max_attempts)
            .field("log_safe_mode", &self.log_safe_mode)
            .field("auto_handoff_documents", &self.auto_handoff_documents)
            .finish()
    }
}

impl DocuSignConfig {
    /// Return trimmed non-empty HMAC secrets configured for Connect webhook verification.
    #[must_use]
    pub fn hmac_keys(&self) -> Vec<String> {
        self.connect_hmac_keys
            .iter()
            .map(|key| key.trim())
            .filter(|key| !key.is_empty())
            .map(str::to_owned)
            .collect()
    }

    /// Return the normalized OAuth origin URL (scheme + host + optional port, no trailing slash).
    pub fn oauth_origin(&self) -> Result<String> {
        let trimmed = self.oauth_host.trim().trim_end_matches('/');
        let with_scheme = if trimmed.starts_with("http://") || trimmed.starts_with("https://") {
            trimmed.to_owned()
        } else {
            format!("https://{trimmed}")
        };

        let parsed = Url::parse(&with_scheme).map_err(|_| {
            DocuSignError::Misconfigured("DOCUSIGN_OAUTH_HOST is not a valid URL".into())
        })?;

        let host = parsed.host_str().ok_or_else(|| {
            DocuSignError::Misconfigured("DOCUSIGN_OAUTH_HOST has no host".into())
        })?;

        if parsed.scheme() != "https" && !is_loopback_host(host) {
            return Err(DocuSignError::Misconfigured(
                "DOCUSIGN_OAUTH_HOST must use HTTPS for non-loopback hosts".into(),
            ));
        }

        let mut origin = format!("{}://{host}", parsed.scheme());
        if let Some(port) = parsed.port() {
            origin.push(':');
            origin.push_str(&port.to_string());
        }

        Ok(origin)
    }

    /// Return the bare OAuth host name (for JWT `aud` claim).
    pub fn oauth_audience(&self) -> Result<String> {
        let origin = self.oauth_origin()?;
        let parsed = Url::parse(&origin).map_err(|_| {
            DocuSignError::Misconfigured("DOCUSIGN_OAUTH_HOST is not a valid URL".into())
        })?;
        parsed
            .host_str()
            .map(str::to_owned)
            .ok_or_else(|| DocuSignError::Misconfigured("DOCUSIGN_OAUTH_HOST has no host".into()))
    }

    /// Normalize a configured REST base path override (`https://{host}/restapi`).
    pub fn normalized_base_path(&self) -> Option<String> {
        let raw = self.non_empty(self.base_path.as_deref())?;
        let trimmed = raw.trim_end_matches('/');
        if trimmed.ends_with("/restapi") {
            Some(trimmed.to_owned())
        } else {
            Some(format!("{trimmed}/restapi"))
        }
    }

    /// Resolve the RSA private key PEM bytes from `rsa_private_key` or `rsa_private_key_path`.
    pub async fn resolve_private_key_pem(&self) -> Result<Vec<u8>> {
        if let Some(inline) = self.non_empty(self.rsa_private_key.as_deref()) {
            let normalized = inline.replace("\\n", "\n");
            return Ok(normalized.into_bytes());
        }

        if let Some(path) = self.non_empty(self.rsa_private_key_path.as_deref()) {
            let path = Path::new(path);
            let bytes = tokio::fs::read(path).await.map_err(|_| {
                DocuSignError::Misconfigured("failed to read DOCUSIGN_RSA_PRIVATE_KEY_PATH".into())
            })?;
            return Ok(bytes);
        }

        Err(DocuSignError::Misconfigured(
            "DOCUSIGN_RSA_PRIVATE_KEY or DOCUSIGN_RSA_PRIVATE_KEY_PATH is required".into(),
        ))
    }

    /// Validate required settings during application boot.
    ///
    /// When both `enabled` and `webhook_enabled` are `false`, boot succeeds cleanly so
    /// applications can install the package before provisioning vendor credentials.
    pub fn validate_for_boot(&self) -> Result<()> {
        if !self.webhook_path.starts_with('/') {
            return Err(DocuSignError::Misconfigured(
                "DOCUSIGN_WEBHOOK_PATH must start with `/`".into(),
            ));
        }

        if !matches!(self.webhook_group.as_str(), "api" | "web") {
            return Err(DocuSignError::Misconfigured(
                "DOCUSIGN_WEBHOOK_GROUP must be `api` or `web`".into(),
            ));
        }

        if !matches!(self.webhook_unknown_envelope_status, 200 | 503) {
            return Err(DocuSignError::Misconfigured(
                "DOCUSIGN_WEBHOOK_UNKNOWN_ENVELOPE_STATUS must be 200 or 503".into(),
            ));
        }

        if self.webhook_max_body_bytes == 0 {
            return Err(DocuSignError::Misconfigured(
                "DOCUSIGN_WEBHOOK_MAX_BODY_BYTES must be greater than zero".into(),
            ));
        }

        if self.max_document_bytes == 0 {
            return Err(DocuSignError::Misconfigured(
                "DOCUSIGN_MAX_DOCUMENT_BYTES must be greater than zero".into(),
            ));
        }

        if self.receipt_lease_seconds == 0 {
            return Err(DocuSignError::Misconfigured(
                "DOCUSIGN_RECEIPT_LEASE_SECONDS must be greater than zero".into(),
            ));
        }

        if self.receipt_max_attempts <= 0 {
            return Err(DocuSignError::Misconfigured(
                "DOCUSIGN_RECEIPT_MAX_ATTEMPTS must be greater than zero".into(),
            ));
        }

        if self.webhook_enabled && self.hmac_keys().is_empty() {
            return Err(DocuSignError::Misconfigured(
                "DOCUSIGN_CONNECT_HMAC_KEYS must configure at least one secret when DOCUSIGN_WEBHOOK_ENABLED=true".into(),
            ));
        }

        if self.enabled {
            let _ = self.oauth_origin()?;

            if let Some(base_path) = self.normalized_base_path() {
                validate_https_or_loopback(&base_path, "DOCUSIGN_BASE_PATH")?;
            }

            if self.auth_scopes.trim().is_empty() {
                return Err(DocuSignError::Misconfigured(
                    "DOCUSIGN_AUTH_SCOPES cannot be empty when DOCUSIGN_API_ENABLED=true".into(),
                ));
            }

            if self.non_empty(self.integration_key.as_deref()).is_none() {
                return Err(DocuSignError::Misconfigured(
                    "DOCUSIGN_INTEGRATION_KEY is required when DOCUSIGN_API_ENABLED=true".into(),
                ));
            }
        }

        Ok(())
    }

    /// Require `integration_key` or return `Misconfigured`.
    pub fn require_integration_key(&self) -> Result<&str> {
        self.non_empty(self.integration_key.as_deref())
            .ok_or_else(|| {
                DocuSignError::Misconfigured("DOCUSIGN_INTEGRATION_KEY is required".into())
            })
    }

    /// Require `impersonated_user_id` or return `Misconfigured`.
    pub fn require_impersonated_user_id(&self) -> Result<&str> {
        self.non_empty(self.impersonated_user_id.as_deref())
            .ok_or_else(|| {
                DocuSignError::Misconfigured("DOCUSIGN_IMPERSONATED_USER_ID is required".into())
            })
    }

    /// Require `client_secret` (for Authorization Code Grant) or return `Misconfigured`.
    pub fn require_client_secret(&self) -> Result<&str> {
        self.non_empty(self.client_secret.as_deref())
            .ok_or_else(|| {
                DocuSignError::Misconfigured("DOCUSIGN_CLIENT_SECRET is required".into())
            })
    }

    /// Require `account_id` or return `Misconfigured`.
    pub fn require_account_id(&self) -> Result<&str> {
        self.non_empty(self.account_id.as_deref())
            .ok_or_else(|| DocuSignError::Misconfigured("DOCUSIGN_ACCOUNT_ID is required".into()))
    }

    fn non_empty<'a>(&self, value: Option<&'a str>) -> Option<&'a str> {
        value.map(str::trim).filter(|s| !s.is_empty())
    }
}

fn is_loopback_host(host: &str) -> bool {
    matches!(host, "localhost" | "127.0.0.1" | "::1" | "[::1]")
}

fn validate_https_or_loopback(raw: &str, var_name: &str) -> Result<()> {
    let parsed = Url::parse(raw)
        .map_err(|_| DocuSignError::Misconfigured(format!("{var_name} is not a valid URL")))?;
    let host = parsed
        .host_str()
        .ok_or_else(|| DocuSignError::Misconfigured(format!("{var_name} has no host")))?;
    if parsed.scheme() != "https" && !is_loopback_host(host) {
        return Err(DocuSignError::Misconfigured(format!(
            "{var_name} must use HTTPS for non-loopback hosts"
        )));
    }
    Ok(())
}
