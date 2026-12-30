//! DocuSign OAuth 2.0 authentication (JWT Grant, Authorization Code + PKCE, Refresh, and UserInfo).

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use jsonwebtoken::{Algorithm, EncodingKey, Header, encode};
use laravel::cache;
use laravel::http::client::{self, Error as HttpError};
use laravel::prelude::ToSpan;
use laravel::time::Timestamp;
use rand::RngExt;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use url::Url;

use crate::config::{DEFAULT_USERINFO_CACHE_KEY, DocuSignConfig};
use crate::error::{DocuSignError, Result};
use crate::models::account::{UserInfo, UserInfoAccount};
use crate::security::{AccessToken, sanitize_vendor_error_code};

/// OAuth token response returned by `/oauth/token`.
///
/// The custom `Debug` implementation omits both access and refresh tokens.
#[derive(Clone, Deserialize)]
pub struct TokenResponse {
    /// Raw bearer access token (access via [`Self::access_token`]).
    access_token: String,
    /// Optional refresh token (issued on Authorization Code Grant).
    #[serde(default)]
    refresh_token: Option<String>,
    /// Token type (typically `"Bearer"`).
    #[serde(default)]
    pub token_type: Option<String>,
    /// Lifetime in seconds.
    #[serde(default = "default_expires_in")]
    pub expires_in: u64,
}

fn default_expires_in() -> u64 {
    3600
}

impl std::fmt::Debug for TokenResponse {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TokenResponse")
            .field("token_type", &self.token_type)
            .field("expires_in", &self.expires_in)
            .field("has_refresh_token", &self.refresh_token.is_some())
            .field("access_token", &"[REDACTED]")
            .finish()
    }
}

impl TokenResponse {
    /// Borrow the redacted access token wrapper.
    #[must_use]
    pub fn access_token(&self) -> AccessToken {
        AccessToken::new(self.access_token.clone())
    }

    /// Borrow the raw refresh token if issued (do not log).
    #[must_use]
    pub fn refresh_token(&self) -> Option<&str> {
        self.refresh_token.as_deref()
    }
}

/// PKCE verifier and S256 challenge pair for Authorization Code Grant.
#[derive(Clone)]
pub struct PkcePair {
    /// High-entropy code verifier (keep server-side in session; never log).
    verifier: String,
    /// Base64url-encoded SHA-256 challenge sent to `/oauth/auth`.
    pub challenge: String,
}

impl std::fmt::Debug for PkcePair {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PkcePair")
            .field("verifier", &"[REDACTED]")
            .field("challenge", &self.challenge)
            .finish()
    }
}

impl PkcePair {
    /// Explicitly expose the verifier when exchanging the authorization code.
    #[must_use]
    pub fn verifier(&self) -> &str {
        &self.verifier
    }
}

/// Resolved DocuSign account target combining `account_id` and normalized `/restapi` base URI.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResolvedAccount {
    /// DocuSign account ID (GUID).
    pub account_id: String,
    /// Normalized REST API base path ending in `/restapi`.
    pub base_path: String,
}

#[derive(Debug, Serialize)]
struct JwtClaims<'a> {
    iss: &'a str,
    sub: &'a str,
    aud: &'a str,
    iat: i64,
    exp: i64,
    scope: &'a str,
}

#[derive(Debug, Deserialize)]
struct OAuthErrorBody {
    #[serde(default)]
    error: Option<String>,
    #[serde(default)]
    error_description: Option<String>,
}

/// Generate a fresh PKCE verifier and S256 challenge pair.
#[must_use]
pub fn generate_pkce_pair() -> PkcePair {
    let mut raw = [0u8; 32];
    rand::rng().fill(&mut raw);
    let verifier = URL_SAFE_NO_PAD.encode(raw);
    let digest = Sha256::digest(verifier.as_bytes());
    let challenge = URL_SAFE_NO_PAD.encode(digest);
    PkcePair {
        verifier,
        challenge,
    }
}

/// Build an RS256-signed JWT assertion for DocuSign JWT User Grant.
pub fn sign_jwt_assertion(
    integration_key: &str,
    impersonated_user_id: &str,
    oauth_audience: &str,
    scopes: &str,
    private_key_pem: &[u8],
    lifetime_seconds: i64,
) -> Result<String> {
    let now = Timestamp::now().as_second();
    let claims = JwtClaims {
        iss: integration_key,
        sub: impersonated_user_id,
        aud: oauth_audience,
        iat: now,
        exp: now + lifetime_seconds,
        scope: scopes,
    };

    let key = EncodingKey::from_rsa_pem(private_key_pem)
        .map_err(|_| DocuSignError::Crypto("invalid RSA private key PEM".into()))?;

    encode(&Header::new(Algorithm::RS256), &claims, &key)
        .map_err(|_| DocuSignError::Crypto("failed to sign JWT assertion".into()))
}

/// OAuth 2.0 client bound to a [`DocuSignConfig`].
#[derive(Debug, Clone)]
pub struct OAuthClient {
    config: DocuSignConfig,
}

impl OAuthClient {
    /// Create a new OAuth helper using `config`.
    #[must_use]
    pub fn new(config: DocuSignConfig) -> Self {
        Self { config }
    }

    /// Return the individual or organization admin consent URL for JWT Grant.
    pub fn consent_url(&self, redirect_uri: &str, scopes: Option<&str>) -> Result<String> {
        let origin = self.config.oauth_origin()?;
        let integration_key = self.config.require_integration_key()?;
        let scope = scopes.unwrap_or(&self.config.auth_scopes);

        let mut url = Url::parse(&format!("{origin}/oauth/auth"))
            .map_err(|_| DocuSignError::Misconfigured("invalid OAuth URL".into()))?;

        url.query_pairs_mut()
            .append_pair("response_type", "code")
            .append_pair("scope", scope)
            .append_pair("client_id", integration_key)
            .append_pair("redirect_uri", redirect_uri);

        Ok(url.into())
    }

    /// Build the Authorization Code Grant consent URL with optional CSRF `state` and PKCE S256 challenge.
    pub fn authorization_url(
        &self,
        redirect_uri: &str,
        scopes: Option<&str>,
        state: Option<&str>,
        code_challenge_s256: Option<&str>,
    ) -> Result<String> {
        let origin = self.config.oauth_origin()?;
        let integration_key = self.config.require_integration_key()?;
        let scope = scopes.unwrap_or("signature");

        let mut url = Url::parse(&format!("{origin}/oauth/auth"))
            .map_err(|_| DocuSignError::Misconfigured("invalid OAuth URL".into()))?;

        {
            let mut pairs = url.query_pairs_mut();
            pairs
                .append_pair("response_type", "code")
                .append_pair("scope", scope)
                .append_pair("client_id", integration_key)
                .append_pair("redirect_uri", redirect_uri);

            if let Some(state) = state {
                pairs.append_pair("state", state);
            }

            if let Some(challenge) = code_challenge_s256 {
                pairs
                    .append_pair("code_challenge", challenge)
                    .append_pair("code_challenge_method", "S256");
            }
        }

        Ok(url.into())
    }

    /// Acquire a fresh JWT access token directly (bypassing cache).
    pub async fn request_jwt_token(&self) -> Result<TokenResponse> {
        self.ensure_enabled()?;

        let origin = self.config.oauth_origin()?;
        let audience = self.config.oauth_audience()?;
        let integration_key = self.config.require_integration_key()?;
        let user_id = self.config.require_impersonated_user_id()?;
        let pem = self.config.resolve_private_key_pem().await?;

        let assertion = sign_jwt_assertion(
            integration_key,
            user_id,
            &audience,
            &self.config.auth_scopes,
            &pem,
            3600,
        )?;

        let url = format!("{origin}/oauth/token");
        let response = client::post(&url)
            .timeout(self.config.request_timeout)
            .accept_json()
            .form([
                ("grant_type", "urn:ietf:params:oauth:grant-type:jwt-bearer"),
                ("assertion", assertion.as_str()),
            ])
            .await
            .map_err(|err| map_oauth_http_error(err, "oauth_jwt_token"))?;

        if !response.successful() {
            let status = response.status().as_u16();
            let parsed = response.json::<OAuthErrorBody>().ok();
            let err_code = parsed
                .as_ref()
                .and_then(|body| sanitize_vendor_error_code(body.error.as_deref()));
            let err_desc = parsed
                .as_ref()
                .and_then(|body| sanitize_vendor_error_code(body.error_description.as_deref()));

            if err_code.as_deref() == Some("consent_required") {
                let consent_url = self
                    .consent_url(&format!("{origin}/"), None)
                    .unwrap_or_else(|_| format!("{origin}/oauth/auth"));
                return Err(DocuSignError::ConsentRequired { consent_url });
            }

            let combined_code = match (err_code, err_desc) {
                (Some(code), Some(desc)) if code != desc => Some(format!("{code}:{desc}")),
                (Some(code), _) => Some(code),
                (None, Some(desc)) => Some(desc),
                (None, None) => None,
            };

            return Err(DocuSignError::AuthFailed {
                status: Some(status),
                code: combined_code,
            });
        }

        response
            .json::<TokenResponse>()
            .map_err(|_| DocuSignError::Decode {
                context: "oauth_jwt_token",
            })
    }

    /// Return a cached JWT access token, refreshing proactively `token_refresh_buffer_seconds` before expiry.
    pub async fn access_token(&self) -> Result<AccessToken> {
        self.ensure_enabled()?;

        if let Some(cached) = cache::get::<String>(&self.config.token_cache_key)
            .await
            .ok()
            .flatten()
            && !cached.is_empty()
        {
            return Ok(AccessToken::new(cached));
        }

        let fresh = self.request_jwt_token().await?;
        let ttl_secs = fresh
            .expires_in
            .saturating_sub(self.config.token_refresh_buffer_seconds)
            .max(60);

        let token = fresh.access_token();
        let _ = cache::put(
            &self.config.token_cache_key,
            token.expose_secret().to_owned(),
            (ttl_secs as i64).seconds(),
        )
        .await;

        Ok(token)
    }

    /// Evict the cached JWT access token (and cached UserInfo entry).
    pub async fn clear_cache(&self) {
        let _ = cache::forget(&self.config.token_cache_key).await;
        let _ = cache::forget(&self.userinfo_cache_key()).await;
    }

    fn userinfo_cache_key(&self) -> String {
        format!(
            "{DEFAULT_USERINFO_CACHE_KEY}:{}",
            self.config.token_cache_key
        )
    }

    /// Exchange an Authorization Code for access and refresh tokens.
    pub async fn exchange_authorization_code(
        &self,
        code: &str,
        redirect_uri: &str,
        code_verifier: Option<&str>,
    ) -> Result<TokenResponse> {
        self.ensure_enabled()?;

        let origin = self.config.oauth_origin()?;
        let integration_key = self.config.require_integration_key()?;
        let client_secret = self.config.require_client_secret()?;

        let mut form = vec![
            ("grant_type", "authorization_code"),
            ("code", code),
            ("redirect_uri", redirect_uri),
        ];
        if let Some(verifier) = code_verifier {
            form.push(("code_verifier", verifier));
        }

        let response = client::post(format!("{origin}/oauth/token"))
            .timeout(self.config.request_timeout)
            .basic_auth(integration_key, client_secret)
            .accept_json()
            .form(form)
            .await
            .map_err(|err| map_oauth_http_error(err, "oauth_exchange_code"))?;

        decode_oauth_token_response(response, "oauth_exchange_code")
    }

    /// Exchange a refresh token for a new access token.
    pub async fn refresh_access_token(&self, refresh_token: &str) -> Result<TokenResponse> {
        self.ensure_enabled()?;

        let origin = self.config.oauth_origin()?;
        let integration_key = self.config.require_integration_key()?;
        let client_secret = self.config.require_client_secret()?;

        let response = client::post(format!("{origin}/oauth/token"))
            .timeout(self.config.request_timeout)
            .basic_auth(integration_key, client_secret)
            .accept_json()
            .form([
                ("grant_type", "refresh_token"),
                ("refresh_token", refresh_token),
            ])
            .await
            .map_err(|err| map_oauth_http_error(err, "oauth_refresh_token"))?;

        decode_oauth_token_response(response, "oauth_refresh_token")
    }

    /// Call `GET /oauth/userinfo` using the provided access token.
    pub async fn get_user_info(&self, token: &AccessToken) -> Result<UserInfo> {
        self.ensure_enabled()?;

        let origin = self.config.oauth_origin()?;
        let response = client::get(format!("{origin}/oauth/userinfo"))
            .timeout(self.config.request_timeout)
            .token(token.expose_secret())
            .accept_json()
            .await
            .map_err(|err| map_oauth_http_error(err, "oauth_userinfo"))?;

        if !response.successful() {
            let status = response.status().as_u16();
            return Err(DocuSignError::AuthFailed {
                status: Some(status),
                code: None,
            });
        }

        response
            .json::<UserInfo>()
            .map_err(|_| DocuSignError::Decode {
                context: "oauth_userinfo",
            })
    }

    /// Resolve the active account ID and REST `/restapi` base URI.
    ///
    /// Uses `DOCUSIGN_BASE_PATH` and `DOCUSIGN_ACCOUNT_ID` directly when both are configured;
    /// otherwise calls `/oauth/userinfo` and caches the resolved mapping.
    pub async fn resolve_account(&self, token: &AccessToken) -> Result<ResolvedAccount> {
        self.ensure_enabled()?;

        if let (Some(account_id), Some(base_path)) = (
            self.config
                .account_id
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty()),
            self.config.normalized_base_path(),
        ) {
            return Ok(ResolvedAccount {
                account_id: account_id.to_owned(),
                base_path,
            });
        }

        let userinfo_key = self.userinfo_cache_key();
        if let Some(cached) = cache::get::<ResolvedAccount>(&userinfo_key)
            .await
            .ok()
            .flatten()
        {
            return Ok(cached);
        }

        let user_info = self.get_user_info(token).await?;
        let target = select_account(&user_info.accounts, self.config.account_id.as_deref())?;

        let resolved = ResolvedAccount {
            account_id: target.account_id.clone(),
            base_path: self
                .config
                .normalized_base_path()
                .unwrap_or_else(|| format!("{}/restapi", target.base_uri.trim_end_matches('/'))),
        };

        let _ = cache::put(&userinfo_key, resolved.clone(), 3600_i32.seconds()).await;

        Ok(resolved)
    }

    fn ensure_enabled(&self) -> Result<()> {
        if self.config.enabled {
            Ok(())
        } else {
            Err(DocuSignError::Disabled)
        }
    }
}

fn select_account<'a>(
    accounts: &'a [UserInfoAccount],
    preferred_id: Option<&str>,
) -> Result<&'a UserInfoAccount> {
    if let Some(id) = preferred_id.map(str::trim).filter(|s| !s.is_empty()) {
        return accounts
            .iter()
            .find(|acct| acct.account_id == id)
            .ok_or_else(|| {
                DocuSignError::Misconfigured(
                    "configured DOCUSIGN_ACCOUNT_ID was not found in /oauth/userinfo".into(),
                )
            });
    }

    accounts
        .iter()
        .find(|acct| acct.is_default)
        .or_else(|| accounts.first())
        .ok_or_else(|| {
            DocuSignError::Misconfigured("no DocuSign accounts returned by /oauth/userinfo".into())
        })
}

fn decode_oauth_token_response(
    response: client::Response,
    context: &'static str,
) -> Result<TokenResponse> {
    if !response.successful() {
        let status = response.status().as_u16();
        let err_code = response
            .json::<OAuthErrorBody>()
            .ok()
            .and_then(|body| sanitize_vendor_error_code(body.error.as_deref()));

        return Err(DocuSignError::AuthFailed {
            status: Some(status),
            code: err_code,
        });
    }

    response
        .json::<TokenResponse>()
        .map_err(|_| DocuSignError::Decode { context })
}

fn map_oauth_http_error(error: HttpError, operation: &'static str) -> DocuSignError {
    match error {
        HttpError::Connection(inner) if inner.is_timeout() => DocuSignError::Timeout { operation },
        HttpError::Connection(_) => DocuSignError::Connection { operation },
        HttpError::Status(resp) => DocuSignError::AuthFailed {
            status: Some(resp.status().as_u16()),
            code: None,
        },
        HttpError::Decode(_) => DocuSignError::Decode { context: operation },
        HttpError::Invalid(_) => DocuSignError::InvalidInput {
            reason: format!("invalid OAuth request for {operation}"),
        },
        _ => DocuSignError::Connection { operation },
    }
}
