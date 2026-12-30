# Production Go-Live & Operations Checklist

This runbook lists every configuration, verification, and operational step required to run `laravel-docusign` safely in production.

## 1. Dependency Pinning

Pin `laravel-docusign` to a release tag (recommended: `v0.1.0`):

```toml
[dependencies]
laravel-docusign = { git = "https://github.com/mostafaismaileltawel/laravel-rust-docusign", tag = "v0.1.0", features = ["database-postgres"] }
```

Supported database features: `database-postgres`, `database-sqlite`, `database-mysql` (covers both MySQL 8.0 and MariaDB 11). Add `redis` if your app uses Redis queues/cache.

## 2. DocuSign Production Onboarding

1. Complete **DocuSign Go-Live** review for your Integration Key in your developer account.
2. Promote the Integration Key to your production DocuSign account.
3. Generate a **fresh production RSA keypair** (never reuse any demo key or key shared in chat/logs).
4. Grant OAuth JWT consent (`signature impersonation`) for the impersonated service user (or organization-wide via DocuSign Admin).
5. Create a **DocuSign Connect** configuration:
   - Event format: **JSON (SIM v2.1 / restv2.1)**
   - Include: `recipients`, `custom_fields` (do **not** inline PDFs — let `RetrieveCompletedDocumentsJob` stream them with byte caps)
   - Enable **HMAC Security** and copy the generated secret into `DOCUSIGN_CONNECT_HMAC_KEYS`
   - Events: envelope `sent`, `delivered`, `completed`, `declined`, `voided` (plus recipient events as needed)
   - Target URL: `https://your-domain.example/api/webhooks/docusign` (or your custom router path mounting `webhook_handler`)

## 3. Required Production Environment Variables

```env
APP_KEY=... # strong key used by laravel::crypt for docusign_event_receipts

DOCUSIGN_API_ENABLED=true
DOCUSIGN_OAUTH_HOST=https://account.docusign.com
# Optional override; omit to auto-resolve regional base URI via /oauth/userinfo
# DOCUSIGN_BASE_PATH=https://na4.docusign.net/restapi
DOCUSIGN_INTEGRATION_KEY=<prod-integration-key-guid>
DOCUSIGN_IMPERSONATED_USER_ID=<prod-service-user-guid>
DOCUSIGN_ACCOUNT_ID=<prod-account-id-guid>
DOCUSIGN_RSA_PRIVATE_KEY_PATH=/run/secrets/docusign_rsa_private.pem

DOCUSIGN_WEBHOOK_ENABLED=true
DOCUSIGN_WEBHOOK_PATH=/webhooks/docusign
DOCUSIGN_WEBHOOK_GROUP=api
DOCUSIGN_CONNECT_HMAC_KEYS=<prod-hmac-secret>
DOCUSIGN_WEBHOOK_MAX_BODY_BYTES=2097152
DOCUSIGN_WEBHOOK_UNKNOWN_ENVELOPE_STATUS=200

DOCUSIGN_LOG_SAFE_MODE=true
DOCUSIGN_AUTO_HANDOFF_DOCUMENTS=true
DOCUSIGN_MAX_DOCUMENT_BYTES=26214400
```

## 4. Deploy & Pre-Traffic Smoke Checks

1. Run database migrations:
   ```shell
   laravel migrate --force
   ```
2. Verify configuration, RSA PEM parsing, `APP_KEY` encryption round-trip, and live OAuth + `/oauth/userinfo`:
   ```shell
   laravel docusign:verify --live
   ```
   Confirm zero warnings about `DOCUSIGN_LOG_SAFE_MODE=false` or short HMAC keys.
3. Verify status & counts:
   ```shell
   laravel docusign:status
   ```
4. Send a synthetic **wrong-signature** POST to your public HTTPS webhook URL and confirm HTTP `401` and `0` new rows in `docusign_event_receipts`.

## 5. Queue Workers & Scheduled Recovery

Run dedicated workers for all three queues:
- `docusign_webhooks` (`ProcessDocuSignWebhookJob`)
- `docusign_dispatch` (`ReconcileUnknownAttemptJob`)
- `docusign_documents` (`RetrieveCompletedDocumentsJob`)

Schedule periodic recovery commands:
- Every 2–5 minutes: `laravel docusign:receipts:sweep --resolve-unresolved`
- Every 5–15 minutes: `laravel docusign:reconcile` (add `--poll-active` if you want a backup GET sweep alongside Connect webhooks)

Alert when `laravel docusign:status` reports sustained non-zero values for:
- `attempts_dispatch_unknown` (investigate network/timeout and reconcile via `transaction_ids`)
- `receipts_failed` (max attempts exhausted)
- `receipts_unresolved` with `safe_error_code = 'correlation_mismatch'` (quarantined; inspect manually)

## 6. Authoritative Storage Handoff (`DocumentHandoffSink`)

Implement `DocumentHandoffSink::store_completed_artifact` to:
- Treat `artifact.idempotency_key` (`{request_ref}:{attempt_id}`) as idempotent.
- Persist `combined_pdf` and `certificate_pdf` to your durable object store (e.g. S3/GCS with encryption at rest).
- Return `Ok(StoredArtifactRef { reference })` **only after** storage confirms durability; never return an empty reference.

## 7. Ephemeral Signing URLs

- Return `SigningUrl::expose_url()` directly over TLS with `Cache-Control: no-store, private` (`laravel_docusign::CACHE_CONTROL_NO_STORE`).
- Authenticate and authorize the caller **before** calling `views().create_recipient_view(...)`.
- Never log, cache, queue, or store signing URLs.

## 8. Zero-Downtime Key Rotation

- **Connect HMAC secret:**
  1. Add the new secret in DocuSign Connect (keeping the old one active).
  2. Set `DOCUSIGN_CONNECT_HMAC_KEYS=<old>,<new>` and roll servers.
  3. Remove `<old>` in DocuSign, wait for in-flight retries to drain, then remove `<old>` from env.
- **RSA private key:**
  1. Add a new RSA keypair in DocuSign Apps and Keys.
  2. Deploy the new PEM and restart workers (clear cached token if needed; existing JWTs expire within 1 hour).
  3. Delete the old RSA key from DocuSign.

## 9. Staging End-to-End Acceptance Checklist

- [ ] Trigger real DocuSign Connect webhook delivery (`sent`, `delivered`, `completed`, `declined`, `voided`) over public HTTPS and confirm `200` + encrypted receipt + status transition.
- [ ] Complete a real embedded signing ceremony in a browser and confirm `signing_completed` → `stored_confirmed` with your real `DocumentHandoffSink`.
- [ ] Confirm Connect retries deduplicate cleanly (single transition, single storage upload).
- [ ] Confirm `DOCUSIGN_API_ENABLED=false` kill switch immediately halts outbound calls without crashing boot.
- [ ] If using **Auth Code + PKCE**, verify interactive browser redirect and refresh token flow.
- [ ] If using **Brands**, verify `brands.list` on your production plan (restricted on some demo plans).
- [ ] If using **Bulk Send v2**, verify a real batch in staging before production launch.
