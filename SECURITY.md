# Security Policy

## Reporting a Vulnerability

Please **do not** open a public GitHub issue for security vulnerabilities.

Instead, email **Mostafa Eltawel** at `mostafaeltawel123@gmail.com` with:
- A clear description of the issue and potential impact.
- Minimal reproduction steps (without live credentials, private keys, signing URLs, or real user data).
- The commit SHA or release tag affected.

You should receive an initial response within 72 hours.

## Built-in Security Guarantees

- `#![forbid(unsafe_code)]` enforced crate-wide.
- Fail-closed outbound kill switch (`DOCUSIGN_API_ENABLED=false` by default).
- HTTPS enforced for non-loopback `DOCUSIGN_OAUTH_HOST` and `DOCUSIGN_BASE_PATH`.
- Constant-time HMAC-SHA256 verification across `X-DocuSign-Signature-1..N` with multi-secret rotation; invalid webhooks are rejected (`401`) and never persisted.
- Raw webhook bodies are encrypted at rest via `laravel::crypt` (`APP_KEY`) in `docusign_event_receipts`.
- `SigningUrl` omits `Display` and `Serialize` and redacts `Debug`; `AccessToken`, `TokenResponse`, `PkcePair`, `DocuSignConfig`, `Document`, `DownloadedDocument`, and `CompletedArtifact` redact secrets/bytes in `Debug`.
- `DOCUSIGN_LOG_SAFE_MODE=true` by default strips upstream vendor error message text so echoed PII/PHI is not logged.
- Non-idempotent `POST`/`PUT`/`DELETE` requests are never auto-retried; timeouts on envelope creation must be reconciled via `transaction_ids`.
- Streaming byte caps enforce `DOCUSIGN_MAX_DOCUMENT_BYTES` on downloads and `DOCUSIGN_WEBHOOK_MAX_BODY_BYTES` on inbound webhooks.

## Credential Hygiene

- Store `DOCUSIGN_RSA_PRIVATE_KEY` (or PEM path), `DOCUSIGN_CLIENT_SECRET`, `DOCUSIGN_CONNECT_HMAC_KEYS`, and `APP_KEY` in a secret manager or runtime environment — never commit them to git.
- Rotate RSA private keys and Connect HMAC secrets immediately if exposed, using multi-key rotation for zero-downtime Connect rollovers.
