# Changelog

All notable changes to `laravel-docusign` are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.0] - 2026-12-30

### Added
- Standalone `laravel-rust` `0.7` package (`DocuSignServiceProvider`, `RegistersDocuSign::docusign_handoff`, `DocuSignConfig`).
- OAuth 2.0 support: JWT User Grant (RS256 via `jsonwebtoken` 12 + `aws_lc_rs`, cached via `laravel::cache` with proactive refresh buffer and `consent_required` detection), Authorization Code + PKCE S256, token refresh, and scoped `/oauth/userinfo` caching.
- Full DocuSign eSignature REST API v2.1 facades: `envelopes()`, `documents()`, `recipients()`, `tabs()`, `views()`, `templates()`, `bulk_send()`, `powerforms()`, `accounts()`, `brands()`, `folders()`, `custom_fields()`, `connect()`, `users()`, and `groups()`.
- Redacted `SigningUrl`, `AccessToken`, `TokenResponse`, `PkcePair`, `DocuSignConfig`, `Document`, `DownloadedDocument`, and `CompletedArtifact` wrappers.
- Connect 2.0 JSON SIM webhook handler with byte-cap check, constant-time multi-secret HMAC-SHA256 verification, canonical `dedupe_key_hash` excluding `retryCount`, and durable DB-first encrypted receipt outbox (`laravel::crypt`).
- Multi-database migrations & store supporting **PostgreSQL**, **SQLite**, **MySQL 8.0**, and **MariaDB 11** (`default = []` pure SDK + Connect HMAC mode; opt into `database`, `database-postgres`, `database-sqlite`, `database-mysql`, and `redis`).
- `[package.metadata.docs.rs]` configured with `features = ["database-postgres"]` so `cargo package` and `docs.rs` build cleanly on crates.io.
- Generic multi-attempt lifecycle engine (`dispatch_unknown` active blocking guard, monotonic state transitions, strict separation of `signing_completed` from `HandoffState::StoredConfirmed`).
- Queued jobs: `ProcessDocuSignWebhookJob`, `ReconcileUnknownAttemptJob`, `RetrieveCompletedDocumentsJob`.
- Console commands: `docusign:verify [--live]` (with PEM parsing, `APP_KEY` encryption probe, safe-mode and HMAC entropy warnings), `docusign:status`, `docusign:webhook:sign`, `docusign:receipts:sweep`, and `docusign:reconcile` (now advances matched `dispatch_unknown` attempts to current vendor status and triggers document handoff when completed).
- Testing utilities (`FakeHandoffSink`, `sample_connect_payload`, `signed_webhook_header`, OAuth/envelope fixtures), offline unit/HTTP suites, PostgreSQL/SQLite/MySQL/MariaDB live integration tests, and live DocuSign demo sandbox suites (`tests/live_sandbox.rs`, `tests/live_sandbox_full.rs`).
- GitHub Pages landing page and searchable documentation hub (`docs/index.html`, `docs/docs.html`), `SECURITY.md`, and `docs/production-checklist.md`.

### Fixed
- `accounts.list_signature_providers`: use camelCase `/signatureProviders`.
- `envelopes.get_document_visibility` / `update_document_visibility`: read per recipient at `/envelopes/{id}/recipients/{recipientId}/document_visibility` and bulk-update at `PUT /envelopes/{id}/recipients/document_visibility`.
- Envelope and template locks (`update_lock`, `delete_lock`): send required `X-DocuSign-Edit` header JSON with `lock_token`, and include the required `lockRequest` JSON body on `DELETE /templates/{templateId}/lock`.
- `powerforms.list` / `PowerForm.uses_remaining`: accept numeric or string values via `opt_string_or_number`.
- `templates.delete`: move templates to Recycle Bin via `PUT /folders/recyclebin` with `envelopeIds`.
- `store::sweep_stale_receipts`: skip quarantined `unresolved` rows that have a non-null `safe_error_code`.
- Migration `2026_12_30_000002`: explicit index/unique constraint names within MySQL/MariaDB 64-character identifier limit.
- Boot validation: enforce HTTPS for non-loopback `DOCUSIGN_OAUTH_HOST` / `DOCUSIGN_BASE_PATH`, leading `/` on `DOCUSIGN_WEBHOOK_PATH`, positive `receipt_lease_seconds` / `receipt_max_attempts`, and non-empty `auth_scopes`.
