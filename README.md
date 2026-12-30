# laravel-docusign

Full-featured **DocuSign eSignature REST API v2.1** package for [`laravel-rust`](https://github.com/laravel/rust-framework) (`0.7`).

- **Crates.io:** https://crates.io/crates/laravel-docusign
- **Docs.rs:** https://docs.rs/laravel-docusign
- **Landing Page:** https://mostafaismaileltawel.github.io/laravel-rust-docusign/
- **Documentation:** https://mostafaismaileltawel.github.io/laravel-rust-docusign/docs.html
- **Production Go-Live Checklist:** [docs/production-checklist.md](docs/production-checklist.md)
- **Security Policy:** [SECURITY.md](SECURITY.md)
- **Changelog:** [CHANGELOG.md](CHANGELOG.md)

## Features

- **OAuth 2.0**: JWT User Grant (RS256 via `jsonwebtoken` + `aws-lc-rs`, cached via `laravel::cache` with proactive refresh buffer, `consent_required` detection), Authorization Code Grant + PKCE S256, token refresh, and dynamic `/oauth/userinfo` base URI resolution.
- **Full eSignature REST API v2.1**:
  - `envelopes()`: create (never auto-retried), get, `list_status_changes`, `reconcile_by_transaction_id` (7-day lookup window), update, void (requires `voided_reason`), `send_draft`, resend (email-only), recycle bin, audit events, form data, comments transcript, locks, notifications, email settings, document visibility.
  - `documents()`: list, streaming byte-capped download (`combined`, `certificate`, `archive`, `portfolio`, single document), `download_completed_bundle`, add/delete/upload raw, page images, document fields, attachments.
  - `recipients()` & `tabs()`: full CRUD across Signers, Carbon Copies, Certified Deliveries, In-Person Signers, Editors, Intermediaries, Agents, Witnesses, Notary Hosts, and all v2.1 tab types.
  - `views()`: embedded recipient signing, sender, correct, console, template edit, recipient preview, and shared recipient view — all returning redacted `SigningUrl` (no `Display`, no `Serialize`, redacted `Debug`).
  - `templates()`: CRUD, documents, recipients, tabs, custom fields, notifications, locks, `create_envelope_from_template`, and `create_envelope_from_composite_templates`.
  - `bulk_send()`: lists CRUD, test send, send, batches, batch envelopes, and actions (`resend`, `void`, `pause`, `resume`).
  - `powerforms()`: CRUD, senders, and submitted form data.
  - `accounts()`, `brands()`, `folders()`, `custom_fields()`, `connect()`, `users()`, and `groups()` (including signing groups & permission profiles).
- **Connect 2.0 JSON SIM Webhooks**:
  - Raw-body byte-cap check before parsing.
  - Constant-time HMAC-SHA256 verification across `X-DocuSign-Signature-1..N` with multi-secret rotation (fail-closed if zero secrets are configured).
  - Invalid-HMAC payloads are rejected immediately (`401`) and **never** persisted.
  - Canonical `dedupe_key_hash` excludes `retryCount` so retries deduplicate cleanly.
  - Durable DB-first encrypted receipt outbox (`laravel::crypt`, `APP_KEY`), atomic lease-based claims, and stale-lease recovery sweep.
- **Generic Multi-Attempt Lifecycle & Authoritative Storage Gate**:
  - Separates `request_ref` from `envelope_attempt` and nullable vendor `envelope_id`.
  - `dispatch_unknown` keeps `is_active = true` (partial unique index on PostgreSQL & SQLite) to block duplicate envelopes until reconciled via `transaction_ids`.
  - Strictly separates `signing_completed` from `HandoffState::StoredConfirmed` — only a non-empty `StoredArtifactRef` from your `DocumentHandoffSink` confirms storage.
  - Minimal signer retention (no signer name/email persisted in package tables).
- **Built-in Console Commands**:
  - `docusign:verify [--live]`
  - `docusign:status`
  - `docusign:webhook:sign <payload_path> [--secret <secret>]`
  - `docusign:receipts:sweep [--resolve-unresolved] [--dry-run]` (`database` feature)
  - `docusign:reconcile [--poll-active]` (`database` feature)
- **Built-in Queued Jobs** (`database` feature):
  - `ProcessDocuSignWebhookJob` (`docusign_webhooks` queue)
  - `ReconcileUnknownAttemptJob` (`docusign_dispatch` queue)
  - `RetrieveCompletedDocumentsJob` (`docusign_documents` queue)
- **Testing Fakes**:
  - Built on `laravel::http::client`, so `client::fake()` intercepts every outbound call automatically.
  - Includes `FakeHandoffSink`, `sample_connect_payload`, `signed_webhook_header`, and OAuth/envelope fixtures.

## Multi-Database Driver Support

Works across **PostgreSQL**, **SQLite**, **MySQL**, and **MariaDB** using portable migrations, driver-agnostic `db::query!` SQL, and cross-driver unique-violation detection (`23505`, `1062`, `2067`, `UNIQUE`, `Duplicate entry`).

| Feature Flag | Enables | Single Active Attempt Guard |
| --- | --- | --- |
| `default` (empty) | Pure HTTP SDK + Connect HMAC verification (no DB required) | N/A |
| `database` | Migrations, models, outbox store, jobs, DB commands | Driver-agnostic (matches consuming app's driver) |
| `database-postgres` | PostgreSQL driver + `database` | Partial unique index (`WHERE is_active = true`) — **live verified** |
| `database-sqlite` | SQLite driver + `database` | Partial unique index (`WHERE is_active = 1`) — **live verified** |
| `database-mysql` | MySQL / MariaDB driver + `database` | Stored generated column `active_request_ref` + `UNIQUE INDEX` — **live verified (MySQL 8.0 & MariaDB 11 CI)** |
| `redis` | Redis feature passthrough (`laravel/redis`) | N/A |

## Installation

```toml
[dependencies]
laravel-docusign = "0.1"
```

Pick an explicit database driver feature for migrations, outbox, models, jobs, and DB commands:

```toml
laravel-docusign = { version = "0.1", features = ["database-postgres"] }
# or: features = ["database-sqlite"]
# or: features = ["database-mysql"]
```

Or for a local path checkout:

```toml
[dependencies]
laravel-docusign = { path = "../laravel-docusign" }
```

Default features include only the HTTP SDK + Connect HMAC verification (no database tables/jobs):

```toml
[dependencies]
laravel-docusign = { path = "../laravel-docusign" }
```

Register `DocuSignServiceProvider` in `src/app.rs`:

```rust
use laravel::Application;
use laravel_docusign::{DocuSignServiceProvider, RegistersDocuSign};

Application::configure()
    .with_providers(|providers| {
        providers.add(DocuSignServiceProvider);
    })
    .with_services(|app| {
        app.docusign_handoff(MyRecordsSink);
    });
```

## Environment Variables

| Variable | Default | Notes |
| --- | --- | --- |
| `DOCUSIGN_API_ENABLED` | `false` | Fail-closed kill switch |
| `DOCUSIGN_INTEGRATION_KEY` | — | OAuth client ID |
| `DOCUSIGN_CLIENT_SECRET` | — | Required for Auth Code Grant only |
| `DOCUSIGN_IMPERSONATED_USER_ID` | — | User GUID for JWT Grant |
| `DOCUSIGN_ACCOUNT_ID` | — | Account GUID (or resolved via `/oauth/userinfo`) |
| `DOCUSIGN_RSA_PRIVATE_KEY` | — | Inline PEM (supports `\n` escapes) |
| `DOCUSIGN_RSA_PRIVATE_KEY_PATH` | — | PEM file path fallback |
| `DOCUSIGN_OAUTH_HOST` | `https://account-d.docusign.com` | Demo or prod OAuth host |
| `DOCUSIGN_BASE_PATH` | — | Optional `/restapi` override |
| `DOCUSIGN_AUTH_SCOPES` | `signature impersonation` | JWT scopes |
| `DOCUSIGN_CONNECT_HMAC_KEYS` | — | Comma-separated active HMAC secrets (supports rotation) |
| `DOCUSIGN_WEBHOOK_ENABLED` | `false` | Registers built-in webhook route |
| `DOCUSIGN_WEBHOOK_PATH` | `/webhooks/docusign` | Route path (mounted as `/api/webhooks/docusign` under `api` group; or mount `webhook_handler` manually on a custom host/domain router) |
| `DOCUSIGN_WEBHOOK_GROUP` | `api` | `api` (no CSRF, `/api` prefix) or `web` |
| `DOCUSIGN_WEBHOOK_MAX_BODY_BYTES` | `2097152` | Raw-body cap (2 MiB) |
| `DOCUSIGN_WEBHOOK_UNKNOWN_ENVELOPE_STATUS` | `200` | `200` or `503` |
| `DOCUSIGN_WEBHOOK_QUEUE` | `docusign_webhooks` | Named queue |
| `DOCUSIGN_DISPATCH_QUEUE` | `docusign_dispatch` | Named queue |
| `DOCUSIGN_DOCUMENTS_QUEUE` | `docusign_documents` | Named queue |
| `DOCUSIGN_MAX_DOCUMENT_BYTES` | `26214400` | Streaming download cap (25 MiB) |
| `DOCUSIGN_MAX_RETRIES` | `3` | Idempotent `GET`/`HEAD` retries only |
| `DOCUSIGN_RECEIPT_LEASE_SECONDS` | `300` | Stale `processing` lease TTL |
| `DOCUSIGN_RECEIPT_MAX_ATTEMPTS` | `5` | Max receipt claim attempts |
| `DOCUSIGN_LOG_SAFE_MODE` | `true` | Suppresses raw vendor error messages |
| `DOCUSIGN_AUTO_HANDOFF_DOCUMENTS` | `true` | Auto-dispatch document retrieval on `signing_completed` |

## Testing

```shell
cargo test
cargo test --features database-postgres
cargo test --test db_sqlite_integration --features database-sqlite
DOCUSIGN_TEST_DATABASE_URL="postgres://user:pass@127.0.0.1:5432/scratch_db" \
  cargo test --test db_postgres_integration -- --ignored --nocapture --test-threads=1
DOCUSIGN_LIVE_TEST_DRAFT=true DOCUSIGN_LIVE_TEST_SENT=true \
  cargo test --test live_sandbox -- --ignored --nocapture
cargo test --test live_sandbox_full -- --ignored --nocapture
cargo clippy --all-targets -- -D warnings
cargo fmt --check
```

## Author

**Mostafa Eltawel** — [@mostafaismaileltawel](https://github.com/mostafaismaileltawel) · [mostafaeltawel123@gmail.com](mailto:mostafaeltawel123@gmail.com)

## License

MIT
