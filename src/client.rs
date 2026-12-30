//! Core HTTP transport and unified sub-API client for DocuSign eSignature REST API v2.1.

use std::time::Duration;

use laravel::http::Method;
use laravel::http::client::{self, Error as HttpError, Response};
use laravel::stream::TryStreamExt;
use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::Value;

use crate::api::{
    AccountsApi, BrandsApi, BulkSendApi, ConnectApi, CustomFieldsApi, DocumentsApi, EnvelopesApi,
    FoldersApi, GroupsApi, PowerFormsApi, RecipientsApi, TabsApi, TemplatesApi, UsersApi, ViewsApi,
};
use crate::auth::{OAuthClient, ResolvedAccount};
use crate::config::DocuSignConfig;
use crate::error::{DocuSignError, Result};
use crate::security::{AccessToken, sanitize_vendor_error_code, sanitize_vendor_message};

/// Raw DocuSign REST error payload shape.
#[derive(serde::Deserialize)]
#[serde(rename_all = "camelCase")]
struct RestErrorBody {
    #[serde(default)]
    error_code: Option<String>,
    #[serde(default)]
    message: Option<String>,
}

/// Primary client for DocuSign eSignature REST API v2.1.
///
/// Built on `laravel::http::client`, so `client::fake()` intercepts every outbound request
/// in tests automatically.
///
/// Enforces:
/// - fail-closed kill switch (`DOCUSIGN_API_ENABLED`)
/// - explicit request timeouts
/// - exponential backoff + `Retry-After` retries on **idempotent `GET` / `HEAD` reads only**
///   (non-idempotent `POST` / `PUT` / `DELETE` are **never** auto-retried!)
/// - bounded streaming byte caps on binary downloads
/// - PHI-safe error sanitization
#[derive(Debug, Clone)]
pub struct DocuSignClient {
    config: DocuSignConfig,
    oauth: OAuthClient,
    token_override: Option<AccessToken>,
    account_override: Option<ResolvedAccount>,
}

impl DocuSignClient {
    /// Construct a new client from [`DocuSignConfig`].
    #[must_use]
    pub fn new(config: DocuSignConfig) -> Self {
        let oauth = OAuthClient::new(config.clone());
        Self {
            config,
            oauth,
            token_override: None,
            account_override: None,
        }
    }

    /// Return a cloned client configured with an explicit bearer token (e.g. from Authorization Code Grant).
    #[must_use]
    pub fn with_access_token(&self, token: AccessToken) -> Self {
        let mut cloned = self.clone();
        cloned.token_override = Some(token);
        cloned
    }

    /// Return a cloned client targeting an explicit account ID and REST base path.
    #[must_use]
    pub fn with_account(
        &self,
        account_id: impl Into<String>,
        base_path: impl Into<String>,
    ) -> Self {
        let raw_base = base_path.into();
        let trimmed = raw_base.trim_end_matches('/');
        let normalized = if trimmed.ends_with("/restapi") {
            trimmed.to_owned()
        } else {
            format!("{trimmed}/restapi")
        };

        let mut cloned = self.clone();
        cloned.account_override = Some(ResolvedAccount {
            account_id: account_id.into(),
            base_path: normalized,
        });
        cloned
    }

    /// Inspect the client's configuration.
    #[must_use]
    pub fn config(&self) -> &DocuSignConfig {
        &self.config
    }

    /// Access OAuth 2.0 flows (JWT Grant, Auth Code + PKCE, Refresh, UserInfo).
    #[must_use]
    pub fn oauth(&self) -> &OAuthClient {
        &self.oauth
    }

    /// Envelopes REST API (`create`, `get`, `list_status_changes`, `reconcile_by_transaction_id`, `void`, `resend`, locks, audit, form data).
    #[must_use]
    pub fn envelopes(&self) -> EnvelopesApi<'_> {
        EnvelopesApi::new(self)
    }

    /// Documents REST API (list, size-capped streaming download, combined, certificate, archive, upload, fields, attachments, page images).
    #[must_use]
    pub fn documents(&self) -> DocumentsApi<'_> {
        DocumentsApi::new(self)
    }

    /// Recipients REST API (list, create, update, delete, visibility).
    #[must_use]
    pub fn recipients(&self) -> RecipientsApi<'_> {
        RecipientsApi::new(self)
    }

    /// Recipient Tabs REST API (list, create, update, delete).
    #[must_use]
    pub fn tabs(&self) -> TabsApi<'_> {
        TabsApi::new(self)
    }

    /// Embedded Views REST API (recipient signing, sender, correct, console, edit, preview).
    #[must_use]
    pub fn views(&self) -> ViewsApi<'_> {
        ViewsApi::new(self)
    }

    /// Templates & Composite Templates REST API.
    #[must_use]
    pub fn templates(&self) -> TemplatesApi<'_> {
        TemplatesApi::new(self)
    }

    /// Bulk Send v2 REST API (lists, test, send, batches, batch actions).
    #[must_use]
    pub fn bulk_send(&self) -> BulkSendApi<'_> {
        BulkSendApi::new(self)
    }

    /// PowerForms REST API.
    #[must_use]
    pub fn powerforms(&self) -> PowerFormsApi<'_> {
        PowerFormsApi::new(self)
    }

    /// Account metadata, settings, signature providers, and consumer disclosure API.
    #[must_use]
    pub fn accounts(&self) -> AccountsApi<'_> {
        AccountsApi::new(self)
    }

    /// Account Branding REST API.
    #[must_use]
    pub fn brands(&self) -> BrandsApi<'_> {
        BrandsApi::new(self)
    }

    /// Envelope Folders REST API (list, items, move, search).
    #[must_use]
    pub fn folders(&self) -> FoldersApi<'_> {
        FoldersApi::new(self)
    }

    /// Envelope and Account Custom Fields REST API.
    #[must_use]
    pub fn custom_fields(&self) -> CustomFieldsApi<'_> {
        CustomFieldsApi::new(self)
    }

    /// Account-level Connect webhook configuration, logs, and failure retry API.
    #[must_use]
    pub fn connect(&self) -> ConnectApi<'_> {
        ConnectApi::new(self)
    }

    /// Account Users REST API.
    #[must_use]
    pub fn users(&self) -> UsersApi<'_> {
        UsersApi::new(self)
    }

    /// Groups, Signing Groups, and Permission Profiles REST API.
    #[must_use]
    pub fn groups(&self) -> GroupsApi<'_> {
        GroupsApi::new(self)
    }

    /// Resolve the active bearer token and target account + base URI.
    pub(crate) async fn resolve_auth(&self) -> Result<(AccessToken, ResolvedAccount)> {
        self.ensure_enabled()?;

        let token = match &self.token_override {
            Some(tok) => tok.clone(),
            None => self.oauth.access_token().await?,
        };

        let account = match &self.account_override {
            Some(acct) => acct.clone(),
            None => self.oauth.resolve_account(&token).await?,
        };

        Ok((token, account))
    }

    /// Percent-encode a single path segment to prevent path traversal injection.
    #[must_use]
    pub(crate) fn encode_segment(segment: &str) -> String {
        urlencoding::encode(segment).into_owned()
    }

    /// Send an idempotent `GET` request returning decoded JSON (with capped backoff retry).
    pub(crate) async fn get_json<T: DeserializeOwned>(
        &self,
        relative_path: &str,
        operation: &'static str,
    ) -> Result<T> {
        let response = self.get_raw(relative_path, None::<&()>, operation).await?;
        response
            .json::<T>()
            .map_err(|_| DocuSignError::Decode { context: operation })
    }

    /// Send an idempotent `GET` request with typed query parameters returning decoded JSON.
    pub(crate) async fn get_json_query<Q: Serialize, T: DeserializeOwned>(
        &self,
        relative_path: &str,
        query: &Q,
        operation: &'static str,
    ) -> Result<T> {
        let response = self.get_raw(relative_path, Some(query), operation).await?;
        response
            .json::<T>()
            .map_err(|_| DocuSignError::Decode { context: operation })
    }

    /// Stream an idempotent `GET` response into memory with an explicit byte cap.
    pub(crate) async fn get_bytes_capped<Q: Serialize>(
        &self,
        relative_path: &str,
        query: Option<&Q>,
        operation: &'static str,
    ) -> Result<(Vec<u8>, Option<String>)> {
        let max_bytes = self.config.max_document_bytes;
        let (token, account) = self.resolve_auth().await?;
        let url = format!(
            "{}/v2.1/accounts/{}{}",
            account.base_path.trim_end_matches('/'),
            Self::encode_segment(&account.account_id),
            relative_path
        );

        let mut attempt = 0usize;
        loop {
            let mut req = client::get(&url)
                .token(token.expose_secret())
                .timeout(self.config.request_timeout);

            if let Some(q) = query {
                req = req.query(q);
            }

            let result = req.stream().await;
            let streamed = match result {
                Ok(resp) => resp,
                Err(err) => {
                    let mapped = self.map_http_error(err, operation);
                    if attempt < self.config.max_retries && mapped.is_retryable_read() {
                        attempt += 1;
                        self.sleep_backoff(attempt, None).await;
                        continue;
                    }
                    return Err(mapped);
                }
            };

            if !streamed.successful() {
                let status = streamed.status().as_u16();
                let retry_after = parse_retry_after(streamed.header("retry-after"));
                let buffered = streamed
                    .into_response()
                    .await
                    .map_err(|err| self.map_http_error(err, operation))?;
                let mapped = self.map_status_error(buffered, status, retry_after);
                if attempt < self.config.max_retries && mapped.is_retryable_read() {
                    attempt += 1;
                    self.sleep_backoff(attempt, retry_after).await;
                    continue;
                }
                return Err(mapped);
            }

            if let Some(cl) = streamed
                .header("content-length")
                .and_then(|v| v.parse::<usize>().ok())
                && cl > max_bytes
            {
                return Err(DocuSignError::ResponseTooLarge {
                    limit_bytes: max_bytes,
                    actual_bytes: cl,
                });
            }

            let content_type = streamed.header("content-type").map(str::to_owned);
            let mut chunks = streamed.chunks();
            let mut buffer = Vec::new();

            while let Some(chunk) = chunks
                .try_next()
                .await
                .map_err(|err| self.map_http_error(err, operation))?
            {
                let new_len = buffer.len().saturating_add(chunk.len());
                if new_len > max_bytes {
                    return Err(DocuSignError::ResponseTooLarge {
                        limit_bytes: max_bytes,
                        actual_bytes: new_len,
                    });
                }
                buffer.extend_from_slice(&chunk);
            }

            return Ok((buffer, content_type));
        }
    }

    /// Format the `X-DocuSign-Edit` header JSON required by DocuSign to update or release locks.
    pub(crate) fn format_edit_lock_header(
        lock_token: &str,
        lock_duration_in_seconds: Option<&str>,
    ) -> Result<String> {
        let token = lock_token.trim();
        if token.is_empty() {
            return Err(DocuSignError::InvalidInput {
                reason: "lock_token is required for X-DocuSign-Edit header".into(),
            });
        }

        let mut obj = serde_json::Map::new();
        obj.insert("LockToken".to_owned(), Value::String(token.to_owned()));
        if let Some(duration) = lock_duration_in_seconds
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            obj.insert(
                "LockDurationInSeconds".to_owned(),
                Value::String(duration.to_owned()),
            );
        }

        serde_json::to_string(&Value::Object(obj)).map_err(|_| DocuSignError::InvalidInput {
            reason: "failed to encode X-DocuSign-Edit header".into(),
        })
    }

    /// Send a **non-retried** `POST` JSON request returning decoded JSON.
    pub(crate) async fn post_json<B: Serialize, T: DeserializeOwned>(
        &self,
        relative_path: &str,
        body: &B,
        operation: &'static str,
    ) -> Result<T> {
        let response = self
            .send_mutating_json(
                Method::POST,
                relative_path,
                None::<&()>,
                Some(body),
                &[],
                operation,
            )
            .await?;
        response
            .json::<T>()
            .map_err(|_| DocuSignError::Decode { context: operation })
    }

    /// Send a **non-retried** `PUT` JSON request with optional query parameters returning decoded JSON.
    pub(crate) async fn put_json<Q: Serialize, B: Serialize, T: DeserializeOwned>(
        &self,
        relative_path: &str,
        query: Option<&Q>,
        body: &B,
        operation: &'static str,
    ) -> Result<T> {
        self.put_json_with_headers(relative_path, query, body, &[], operation)
            .await
    }

    /// Send a **non-retried** `PUT` JSON request with optional query parameters and extra headers.
    pub(crate) async fn put_json_with_headers<Q: Serialize, B: Serialize, T: DeserializeOwned>(
        &self,
        relative_path: &str,
        query: Option<&Q>,
        body: &B,
        headers: &[(&str, &str)],
        operation: &'static str,
    ) -> Result<T> {
        let response = self
            .send_mutating_json(
                Method::PUT,
                relative_path,
                query,
                Some(body),
                headers,
                operation,
            )
            .await?;
        response
            .json::<T>()
            .map_err(|_| DocuSignError::Decode { context: operation })
    }

    /// Send a **non-retried** `PUT` raw bytes request (e.g. brand logo or document upload).
    pub(crate) async fn put_bytes(
        &self,
        relative_path: &str,
        bytes: Vec<u8>,
        content_type: &str,
        operation: &'static str,
    ) -> Result<Value> {
        let (token, account) = self.resolve_auth().await?;
        let url = format!(
            "{}/v2.1/accounts/{}{}",
            account.base_path.trim_end_matches('/'),
            Self::encode_segment(&account.account_id),
            relative_path
        );

        let response = client::put(&url)
            .token(token.expose_secret())
            .timeout(self.config.request_timeout)
            .accept_json()
            .body(bytes, content_type)
            .await
            .map_err(|err| self.map_http_error(err, operation))?;

        if !response.successful() {
            let status = response.status().as_u16();
            let retry_after = parse_retry_after(response.header("retry-after"));
            return Err(self.map_status_error(response, status, retry_after));
        }

        if response.text().trim().is_empty() {
            return Ok(Value::Null);
        }

        response
            .json::<Value>()
            .map_err(|_| DocuSignError::Decode { context: operation })
    }

    /// Send a **non-retried** `DELETE` request with optional JSON body returning decoded JSON.
    pub(crate) async fn delete_json<B: Serialize, T: DeserializeOwned>(
        &self,
        relative_path: &str,
        body: Option<&B>,
        operation: &'static str,
    ) -> Result<T> {
        let response = self
            .send_mutating_json(
                Method::DELETE,
                relative_path,
                None::<&()>,
                body,
                &[],
                operation,
            )
            .await?;
        response
            .json::<T>()
            .map_err(|_| DocuSignError::Decode { context: operation })
    }

    /// Send a **non-retried** `DELETE` request expecting an empty 2xx response.
    pub(crate) async fn delete_empty(
        &self,
        relative_path: &str,
        operation: &'static str,
    ) -> Result<()> {
        self.delete_empty_with_headers(relative_path, None::<&()>, &[], operation)
            .await
    }

    /// Send a **non-retried** `DELETE` request with optional query params and extra headers expecting an empty 2xx response.
    pub(crate) async fn delete_empty_with_headers<Q: Serialize>(
        &self,
        relative_path: &str,
        query: Option<&Q>,
        headers: &[(&str, &str)],
        operation: &'static str,
    ) -> Result<()> {
        let _ = self
            .send_mutating_json(
                Method::DELETE,
                relative_path,
                query,
                None::<&Value>,
                headers,
                operation,
            )
            .await?;
        Ok(())
    }

    /// Send a **non-retried** `DELETE` request with a JSON body and extra headers, ignoring the 2xx response body.
    pub(crate) async fn delete_with_json_and_headers<B: Serialize>(
        &self,
        relative_path: &str,
        body: &B,
        headers: &[(&str, &str)],
        operation: &'static str,
    ) -> Result<()> {
        let _ = self
            .send_mutating_json(
                Method::DELETE,
                relative_path,
                None::<&()>,
                Some(body),
                headers,
                operation,
            )
            .await?;
        Ok(())
    }

    async fn get_raw<Q: Serialize>(
        &self,
        relative_path: &str,
        query: Option<&Q>,
        operation: &'static str,
    ) -> Result<Response> {
        let (token, account) = self.resolve_auth().await?;
        let url = format!(
            "{}/v2.1/accounts/{}{}",
            account.base_path.trim_end_matches('/'),
            Self::encode_segment(&account.account_id),
            relative_path
        );

        let mut attempt = 0usize;
        loop {
            let mut req = client::get(&url)
                .token(token.expose_secret())
                .timeout(self.config.request_timeout)
                .accept_json();

            if let Some(q) = query {
                req = req.query(q);
            }

            let response = match req.await {
                Ok(resp) => resp,
                Err(err) => {
                    let mapped = self.map_http_error(err, operation);
                    if attempt < self.config.max_retries && mapped.is_retryable_read() {
                        attempt += 1;
                        self.sleep_backoff(attempt, None).await;
                        continue;
                    }
                    return Err(mapped);
                }
            };

            if !response.successful() {
                let status = response.status().as_u16();
                let retry_after = parse_retry_after(response.header("retry-after"));
                let mapped = self.map_status_error(response, status, retry_after);
                if attempt < self.config.max_retries && mapped.is_retryable_read() {
                    attempt += 1;
                    self.sleep_backoff(attempt, retry_after).await;
                    continue;
                }
                return Err(mapped);
            }

            return Ok(response);
        }
    }

    async fn send_mutating_json<Q: Serialize, B: Serialize>(
        &self,
        method: Method,
        relative_path: &str,
        query: Option<&Q>,
        body: Option<&B>,
        headers: &[(&str, &str)],
        operation: &'static str,
    ) -> Result<Response> {
        let (token, account) = self.resolve_auth().await?;
        let url = format!(
            "{}/v2.1/accounts/{}{}",
            account.base_path.trim_end_matches('/'),
            Self::encode_segment(&account.account_id),
            relative_path
        );

        let mut req = match method {
            Method::POST => client::post(&url),
            Method::PUT => client::put(&url),
            Method::DELETE => client::delete(&url),
            Method::PATCH => client::patch(&url),
            _ => client::post(&url),
        }
        .token(token.expose_secret())
        .timeout(self.config.request_timeout)
        .accept_json();

        for (name, value) in headers {
            req = req.header(name, *value);
        }

        if let Some(q) = query {
            req = req.query(q);
        }
        if let Some(b) = body {
            req = req.json(b);
        }

        let response = req
            .await
            .map_err(|err| self.map_http_error(err, operation))?;

        if !response.successful() {
            let status = response.status().as_u16();
            let retry_after = parse_retry_after(response.header("retry-after"));
            return Err(self.map_status_error(response, status, retry_after));
        }

        Ok(response)
    }

    fn ensure_enabled(&self) -> Result<()> {
        if self.config.enabled {
            Ok(())
        } else {
            Err(DocuSignError::Disabled)
        }
    }

    fn map_http_error(&self, error: HttpError, operation: &'static str) -> DocuSignError {
        match error {
            HttpError::Connection(inner) if inner.is_timeout() => {
                DocuSignError::Timeout { operation }
            }
            HttpError::Connection(_) => DocuSignError::Connection { operation },
            HttpError::Status(resp) => {
                let status = resp.status().as_u16();
                let retry_after = parse_retry_after(resp.header("retry-after"));
                self.map_status_error(*resp, status, retry_after)
            }
            HttpError::Decode(_) => DocuSignError::Decode { context: operation },
            HttpError::Invalid(_) => DocuSignError::InvalidInput {
                reason: format!("invalid request for {operation}"),
            },
            _ => DocuSignError::Connection { operation },
        }
    }

    fn map_status_error(
        &self,
        response: Response,
        status: u16,
        retry_after_seconds: Option<u64>,
    ) -> DocuSignError {
        let parsed = response.json::<RestErrorBody>().ok();
        let error_code = parsed
            .as_ref()
            .and_then(|body| sanitize_vendor_error_code(body.error_code.as_deref()));
        let message = parsed.as_ref().and_then(|body| {
            sanitize_vendor_message(body.message.as_deref(), self.config.log_safe_mode)
        });

        if status == 429 {
            return DocuSignError::RateLimited {
                retry_after_seconds,
                error_code,
            };
        }

        if status == 401 {
            return DocuSignError::AuthFailed {
                status: Some(401),
                code: error_code,
            };
        }

        tracing::warn!(
            http_status = status,
            error_code = error_code.as_deref().unwrap_or("unknown"),
            "DocuSign API request failed"
        );

        DocuSignError::ApiError {
            status,
            error_code,
            message,
        }
    }

    async fn sleep_backoff(&self, attempt: usize, retry_after_seconds: Option<u64>) {
        // In test mode (`testing` env) keep retry delays minimal unless explicitly exercising backoff.
        let delay = if let Some(secs) = retry_after_seconds {
            Duration::from_secs(secs.min(5))
        } else {
            let factor = 1u64 << attempt.saturating_sub(1).min(5);
            let ms = self
                .config
                .retry_base_delay_ms
                .saturating_mul(factor)
                .min(5_000);
            Duration::from_millis(ms)
        };

        tokio::time::sleep(delay).await;
    }
}

fn parse_retry_after(header: Option<&str>) -> Option<u64> {
    header.and_then(|v| v.trim().parse::<u64>().ok())
}
