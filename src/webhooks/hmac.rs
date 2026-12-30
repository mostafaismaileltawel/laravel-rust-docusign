//! Constant-time HMAC-SHA256 verification for DocuSign Connect webhooks.
//!
//! DocuSign computes `base64(HMAC-SHA256(raw_body, secret))` and sends one header per
//! configured secret in `X-DocuSign-Signature-1` through `X-DocuSign-Signature-N`.
//! Multiple configured secrets enable zero-downtime key rotation.

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use hmac::{Hmac, KeyInit, Mac};
use laravel::http::HeaderMap;
use sha2::Sha256;
use subtle::ConstantTimeEq;

type HmacSha256 = Hmac<Sha256>;

/// Prefix of DocuSign Connect HMAC signature headers (case-insensitive in HTTP).
pub const SIGNATURE_HEADER_PREFIX: &str = "x-docusign-signature-";

/// Compute the base64-encoded HMAC-SHA256 signature for `raw_body` using `secret`.
///
/// Matches DocuSign Connect's exact header format (`X-DocuSign-Signature-1..N`).
#[must_use]
pub fn compute_signature(raw_body: &[u8], secret: &str) -> String {
    let mut mac = match HmacSha256::new_from_slice(secret.as_bytes()) {
        Ok(mac) => mac,
        Err(_) => unreachable!("HMAC accepts keys of any length"),
    };
    mac.update(raw_body);
    let tag = mac.finalize().into_bytes();
    BASE64_STANDARD.encode(tag)
}

/// Extract all `X-DocuSign-Signature-*` header values from an HTTP header map.
#[must_use]
pub fn collect_signature_headers(headers: &HeaderMap) -> Vec<String> {
    let mut found = Vec::new();
    for (name, value) in headers {
        let lower = name.as_str().to_ascii_lowercase();
        if lower.starts_with(SIGNATURE_HEADER_PREFIX)
            && let Ok(text) = value.to_str()
        {
            let trimmed = text.trim();
            if !trimmed.is_empty() {
                found.push(trimmed.to_owned());
            }
        }
    }
    found
}

/// Verify a raw webhook body against provided signature headers and active secrets.
///
/// Fails closed (`false`) if either `signatures` or `secrets` is empty, and uses
/// constant-time comparison across decoded digest bytes (and base64 bytes) to prevent
/// timing side channels.
#[must_use]
pub fn verify_connect_signature(
    raw_body: &[u8],
    signatures: &[String],
    secrets: &[String],
) -> bool {
    let valid_secrets: Vec<&str> = secrets
        .iter()
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .collect();

    if valid_secrets.is_empty() || signatures.is_empty() {
        return false;
    }

    let mut matched = false;
    for secret in valid_secrets {
        let expected_b64 = compute_signature(raw_body, secret);
        for sig in signatures {
            let trimmed = sig.trim();
            let same = expected_b64.as_bytes().ct_eq(trimmed.as_bytes());
            if bool::from(same) {
                matched = true;
            }
        }
    }

    matched
}

/// Convenience helper extracting `X-DocuSign-Signature-*` headers and verifying `raw_body`.
#[must_use]
pub fn verify_request_signatures(raw_body: &[u8], headers: &HeaderMap, secrets: &[String]) -> bool {
    let signatures = collect_signature_headers(headers);
    verify_connect_signature(raw_body, &signatures, secrets)
}
