//! Live PostgreSQL integration tests for all 4 migrations, `store.rs`, webhook HTTP route,
//! encrypted outbox receipts, atomic lease claims, stale-lease sweep, and all 3 queued jobs.
//!
//! Run against a dedicated scratch PostgreSQL database (never a production or shared DB):
//!
//! ```shell
//! DOCUSIGN_TEST_DATABASE_URL="postgres://postgres:postgres@127.0.0.1:5432/laravel_docusign_test" \
//!   cargo test --test db_postgres_integration --features database-postgres -- --ignored --nocapture --test-threads=1
//! ```

#![cfg(feature = "database-postgres")]

mod common;

use laravel::db;
use laravel::http::client;
use laravel::testing::prelude::*;
use laravel::time::Timestamp;
use laravel_docusign::jobs::{
    ProcessDocuSignWebhookJob, ReconcileUnknownAttemptJob, RetrieveCompletedDocumentsJob,
};
use laravel_docusign::models::lifecycle::{
    AttemptState, HandoffState, ReceiptState, TransitionSource,
};
use laravel_docusign::store::{
    CommitOutcome, DocuSignAttemptEvent, DocuSignEnvelopeAttempt, DocuSignEnvelopeRecipient,
    DocuSignEventReceipt, NewAttemptRecipient, TransitionOutcome, claim_receipt_for_processing,
    commit_receipt, create_attempt, decrypt_receipt_payload, find_attempt, mark_dispatch_failed,
    mark_dispatch_unknown, mark_dispatching, mark_receipt_state, mark_sent, record_handoff_state,
    status_counts, supersede_attempt, sweep_stale_receipts, transition_attempt_monotonic,
};
use laravel_docusign::testing::{
    FakeHandoffSink, fake_oauth_token_response, sample_connect_payload, signed_webhook_header,
};
use laravel_docusign::{ConnectWebhookPayload, DocuSignError, RegistersDocuSign};
use serde_json::json;

fn pg_url() -> String {
    std::env::var("DOCUSIGN_TEST_DATABASE_URL")
        .expect("set DOCUSIGN_TEST_DATABASE_URL to a dedicated scratch PostgreSQL URL")
}

fn pg_app_with_sink(sink: FakeHandoffSink) -> Application {
    common::configure()
        .with_envs([
            ("DB_CONNECTION", "postgres"),
            ("DATABASE_URL", pg_url().as_str()),
            ("QUEUE_CONNECTION", "sync"),
            ("CACHE_STORE", "memory"),
            ("DOCUSIGN_API_ENABLED", "true"),
            (
                "DOCUSIGN_INTEGRATION_KEY",
                "11111111-aaaa-bbbb-cccc-000000000001",
            ),
            (
                "DOCUSIGN_IMPERSONATED_USER_ID",
                "22222222-aaaa-bbbb-cccc-000000000002",
            ),
            (
                "DOCUSIGN_ACCOUNT_ID",
                "33333333-aaaa-bbbb-cccc-000000000003",
            ),
            ("DOCUSIGN_BASE_PATH", "https://demo.docusign.net/restapi"),
            (
                "DOCUSIGN_RSA_PRIVATE_KEY_PATH",
                "tests/fixtures/test_rsa_key.pem",
            ),
            ("DOCUSIGN_WEBHOOK_ENABLED", "true"),
            ("DOCUSIGN_WEBHOOK_PATH", "/webhooks/docusign"),
            ("DOCUSIGN_WEBHOOK_GROUP", "api"),
            ("DOCUSIGN_CONNECT_HMAC_KEYS", "pg-secret-old,pg-secret-new"),
            ("DOCUSIGN_RECEIPT_LEASE_SECONDS", "60"),
            ("DOCUSIGN_RECEIPT_MAX_ATTEMPTS", "2"),
            ("DOCUSIGN_AUTO_HANDOFF_DOCUMENTS", "true"),
        ])
        .with_services(move |app| {
            app.docusign_handoff(sink);
        })
        .create()
}

#[laravel::test]
#[ignore = "requires live PostgreSQL via DOCUSIGN_TEST_DATABASE_URL"]
async fn postgres_full_lifecycle_outbox_leases_webhooks_and_jobs() {
    let sink = FakeHandoffSink::new("records");
    let app = pg_app_with_sink(sink.clone());

    app.scope(async || {
        // Fresh migrations run via Laravel migrator.
        app.command("migrate --force").await.assert_exit_code(0);

        // Ensure clean slate if re-run against the same scratch DB.
        db::query!("DELETE FROM docusign_attempt_events").delete().await.expect("clean events");
        db::query!("DELETE FROM docusign_event_receipts").delete().await.expect("clean receipts");
        db::query!("DELETE FROM docusign_envelope_recipients").delete().await.expect("clean recipients");
        db::query!("DELETE FROM docusign_envelope_attempts").delete().await.expect("clean attempts");

        let _http = client::fake()
            .with(
                "account-d.docusign.com/oauth/token",
                fake_oauth_token_response("pg-tok", 3600),
            )
            .with(
                "demo.docusign.net/restapi/v2.1/accounts/*/envelopes?transaction_ids=tx-found*",
                json!({ "envelopes": [{ "envelopeId": "env-reconciled-1", "status": "sent" }] }),
            )
            .with(
                "demo.docusign.net/restapi/v2.1/accounts/*/envelopes?transaction_ids=tx-missing*",
                json!({ "envelopes": [] }),
            )
            .with(
                "demo.docusign.net/restapi/v2.1/accounts/*/envelopes/env-pg-1/documents/combined*",
                client::response()
                    .header("content-type", "application/pdf")
                    .body("%PDF-signed-combined"),
            )
            .with(
                "demo.docusign.net/restapi/v2.1/accounts/*/envelopes/env-pg-1/documents/certificate*",
                client::response()
                    .header("content-type", "application/pdf")
                    .body("%PDF-cert"),
            );

        // 1. Create attempt #1 with minimal recipient (no name/email stored).
        let (attempt1, recipients) = create_attempt(
            "req-pg-1",
            &[NewAttemptRecipient {
                recipient_id: "1".into(),
                recipient_role: "signer".into(),
                signing_mode: "embedded".into(),
                routing_order: 1,
            }],
            Some("trace-1"),
        )
        .await
        .expect("create attempt 1");
        assert_eq!(attempt1.attempt_number, 1);
        assert!(attempt1.is_active);
        assert_eq!(recipients.len(), 1);
        assert!(recipients[0].client_user_id.as_deref().is_some_and(|s| s.starts_with("cu_")));

        // 2. Partial unique index & app guard block a second active attempt (including dispatch_unknown!).
        mark_dispatching(attempt1.id, Some("trace-1")).await.expect("dispatching");
        let unknown = mark_dispatch_unknown(attempt1.id, "timeout", Some("trace-1"))
            .await
            .expect("dispatch_unknown");
        assert!(unknown.is_active);

        let dup_err = create_attempt("req-pg-1", &[], None)
            .await
            .expect_err("dispatch_unknown must block new attempt");
        assert!(matches!(dup_err, DocuSignError::Conflict { .. }));

        // Verify the PostgreSQL partial unique index itself rejects a direct duplicate active row!
        let direct_insert = db::query!(
            "INSERT INTO docusign_envelope_attempts \
             (request_ref, attempt_number, external_correlation_ref, transaction_id, state, is_active, created_at, updated_at) \
             VALUES ('req-pg-1', 99, 'ds_direct_dup', '00000000-0000-0000-0000-000000000099', 'pending_dispatch', true, NOW(), NOW())"
        )
        .statement()
        .await;
        assert!(direct_insert.is_err(), "PostgreSQL partial unique index must reject duplicate active attempt");

        // 3. Transition dispatch_unknown -> sent -> declined releases active guard; allow attempt #2 & supersede #1.
        let _ = mark_sent(attempt1.id, "env-old-1", Some("acct-1"), TransitionSource::ReconcileTx, None)
            .await
            .expect("mark sent");
        let declined = transition_attempt_monotonic(
            attempt1.id,
            AttemptState::Declined,
            None,
            TransitionSource::Webhook,
            Some("envelope-declined"),
            None,
        )
        .await
        .expect("decline");
        assert!(matches!(declined, TransitionOutcome::Advanced { to: AttemptState::Declined, .. }));

        // Terminal state never regresses!
        let stale = transition_attempt_monotonic(
            attempt1.id,
            AttemptState::Delivered,
            None,
            TransitionSource::Webhook,
            Some("late-delivered"),
            None,
        )
        .await
        .expect("stale ignored");
        assert!(matches!(stale, TransitionOutcome::IgnoredStale { current: AttemptState::Declined }));

        let (attempt2, _) = create_attempt("req-pg-1", &[], Some("trace-2"))
            .await
            .expect("attempt 2 after decline");
        assert_eq!(attempt2.attempt_number, 2);
        let superseded = supersede_attempt(attempt1.id, attempt2.id, "re_signed", Some("trace-2"))
            .await
            .expect("supersede attempt 1");
        assert_eq!(superseded.superseded_by_attempt_id, Some(attempt2.id));

        mark_dispatching(attempt2.id, None).await.expect("dispatching 2");
        let attempt2 = mark_sent(attempt2.id, "env-pg-1", Some("acct-1"), TransitionSource::Dispatch, None)
            .await
            .expect("sent 2");

        // 4. Webhook HTTP route WITH database: invalid HMAC rejected & NOT stored!
        let completed_payload = serde_json::to_vec(&sample_connect_payload(
            "env-pg-1",
            "envelope-completed",
            "cfg-1",
            "2026-12-30T12:00:00Z",
            0,
            Some(&attempt2.external_correlation_ref),
        ))
        .expect("serialize");

        let bad_resp = app
            .post("/api/webhooks/docusign")
            .header("content-type", "application/json")
            .header("x-docusign-signature-1", "forged")
            .body(completed_payload.clone())
            .await;
        bad_resp.assert_status(401);
        assert_eq!(
            DocuSignEventReceipt::query().count().await.expect("count receipts"),
            0,
            "invalid HMAC payload must NEVER be persisted"
        );

        // 5. Valid webhook with rotated secondary key -> 200, encrypted receipt, sync job advances to signing_completed + stored_confirmed!
        let (hdr, sig_new) = signed_webhook_header(&completed_payload, "pg-secret-new");
        let ok_resp = app
            .post("/api/webhooks/docusign")
            .header("content-type", "application/json")
            .header(hdr, sig_new)
            .body(completed_payload.clone())
            .await;
        ok_resp.assert_ok();
        ok_resp.assert_json_path("data.received", true);
        ok_resp.assert_json_path("data.duplicate", false);

        // Confirm encrypted raw payload is NOT plaintext in PostgreSQL.
        let stored_receipt = DocuSignEventReceipt::query()
            .first()
            .await
            .expect("query")
            .expect("receipt exists");
        assert!(!stored_receipt.encrypted_payload.contains("env-pg-1"));
        assert!(!stored_receipt.encrypted_payload.contains("envelope-completed"));
        let decrypted = decrypt_receipt_payload(&stored_receipt).expect("decrypt payload");
        assert_eq!(decrypted.data.envelope_id.as_deref(), Some("env-pg-1"));

        // Attempt 2 reached signing_completed AND stored_confirmed via FakeHandoffSink!
        let reloaded = find_attempt(attempt2.id).await.expect("reload attempt2");
        assert_eq!(reloaded.state, AttemptState::SigningCompleted.as_str());
        assert_eq!(reloaded.handoff_state.as_deref(), Some(HandoffState::StoredConfirmed.as_str()));
        assert_eq!(
            reloaded.external_document_ref.as_deref(),
            Some(format!("records-req-pg-1:{}", attempt2.id).as_str())
        );
        assert_eq!(sink.recorded().len(), 1);

        // Re-running RetrieveCompletedDocumentsJob is idempotent (sink still called only once).
        RetrieveCompletedDocumentsJob { attempt_id: attempt2.id }
            .dispatch_sync()
            .await
            .expect("idempotent re-run");
        assert_eq!(sink.recorded().len(), 1);

        // 6. Duplicate Connect retry (retryCount = 4) deduplicates cleanly -> HTTP 200 duplicate=true!
        let retry_payload = serde_json::to_vec(&sample_connect_payload(
            "env-pg-1",
            "envelope-completed",
            "cfg-1",
            "2026-12-30T12:00:00Z",
            4,
            Some(&attempt2.external_correlation_ref),
        ))
        .expect("serialize retry");
        let (rhdr, rsig) = signed_webhook_header(&retry_payload, "pg-secret-old");
        let dup_resp = app
            .post("/api/webhooks/docusign")
            .header("content-type", "application/json")
            .header(rhdr, rsig)
            .body(retry_payload)
            .await;
        dup_resp.assert_ok();
        dup_resp.assert_json_path("data.duplicate", true);
        assert_eq!(DocuSignEventReceipt::query().count().await.expect("count"), 1);

        // 7. Correlation mismatch is quarantined as `unresolved`.
        let mismatch_raw = serde_json::to_vec(&sample_connect_payload(
            "env-pg-1",
            "envelope-delivered",
            "cfg-1",
            "2026-12-30T12:01:00Z",
            0,
            Some("ds_wrong_ref"),
        ))
        .expect("serialize mismatch");
        let mismatch_parsed = ConnectWebhookPayload::parse(&mismatch_raw).expect("parse");
        let out = commit_receipt(&mismatch_raw, &mismatch_parsed).await.expect("commit mismatch");
        let CommitOutcome::Inserted { receipt_id: mismatch_id, .. } = out else {
            panic!("expected Inserted, got {out:?}");
        };
        ProcessDocuSignWebhookJob { receipt_id: mismatch_id }
            .dispatch_sync()
            .await
            .expect("process mismatch");
        let mismatch_row = DocuSignEventReceipt::find(mismatch_id).await.expect("find").expect("row");
        assert_eq!(mismatch_row.state, ReceiptState::Unresolved.as_str());
        assert_eq!(mismatch_row.safe_error_code.as_deref(), Some("correlation_mismatch"));

        // 8. Unknown envelope -> Unresolved, then later resolved by sweep_stale_receipts!
        let (attempt3, _) = create_attempt("req-pg-late", &[], None).await.expect("attempt 3");
        let late_raw = serde_json::to_vec(&sample_connect_payload(
            "env-late-1",
            "envelope-delivered",
            "cfg-1",
            "2026-12-30T12:02:00Z",
            0,
            None,
        ))
        .expect("serialize late");
        let late_parsed = ConnectWebhookPayload::parse(&late_raw).expect("parse late");
        let late_outcome = commit_receipt(&late_raw, &late_parsed).await.expect("commit late");
        let CommitOutcome::Unresolved { receipt_id: late_id } = late_outcome else {
            panic!("expected Unresolved, got {late_outcome:?}");
        };

        mark_dispatching(attempt3.id, None).await.expect("dispatching 3");
        mark_sent(attempt3.id, "env-late-1", Some("acct-1"), TransitionSource::Dispatch, None)
            .await
            .expect("sent 3");

        let dry = sweep_stale_receipts(60, 2, true, true).await.expect("dry sweep");
        assert_eq!(dry.unresolved_resolved, 1);
        let live_sweep = sweep_stale_receipts(60, 2, true, false).await.expect("real sweep");
        assert_eq!(live_sweep.unresolved_resolved, 1);
        assert!(live_sweep.ready_to_enqueue.contains(&late_id));
        // Quarantined correlation mismatch receipt must remain unresolved!
        let still_quarantined = DocuSignEventReceipt::find(mismatch_id).await.expect("find").expect("row");
        assert_eq!(still_quarantined.state, ReceiptState::Unresolved.as_str());
        assert_eq!(still_quarantined.safe_error_code.as_deref(), Some("correlation_mismatch"));

        // 9. Atomic lease claims + stale processing recovery + max_attempts cap.
        let claim1 = claim_receipt_for_processing(late_id, 60, 2)
            .await
            .expect("claim 1")
            .expect("must win claim");
        assert_eq!(claim1.processing_attempt_count, 1);
        let claim_concurrent = claim_receipt_for_processing(late_id, 60, 2)
            .await
            .expect("concurrent claim");
        assert!(claim_concurrent.is_none(), "active lease must block concurrent worker");

        // Backdate lease past TTL -> sweep re-arms -> claim #2 succeeds -> cap reached!
        let old_ts = Timestamp::from_second(Timestamp::now().as_second() - 120).expect("ts");
        db::query!(
            "UPDATE docusign_event_receipts SET processing_started_at = {old_ts} WHERE id = {late_id}"
        )
        .update()
        .await
        .expect("backdate lease");
        let rearmed = sweep_stale_receipts(60, 2, false, false).await.expect("rearm sweep");
        assert_eq!(rearmed.leases_rearmed, 1);
        let claim2 = claim_receipt_for_processing(late_id, 60, 2)
            .await
            .expect("claim 2")
            .expect("must reclaim expired lease");
        assert_eq!(claim2.processing_attempt_count, 2);

        // Now lease expires at max_attempts (2) -> sweep moves receipt to failed!
        db::query!(
            "UPDATE docusign_event_receipts SET processing_started_at = {old_ts} WHERE id = {late_id}"
        )
        .update()
        .await
        .expect("backdate lease again");
        let exhausted = sweep_stale_receipts(60, 2, false, false).await.expect("exhaust sweep");
        assert_eq!(exhausted.moved_to_failed, 1);
        let failed_row = DocuSignEventReceipt::find(late_id).await.expect("find").expect("row");
        assert_eq!(failed_row.state, ReceiptState::Failed.as_str());

        // 10. Empty StoredArtifactRef MUST NOT confirm storage!
        let (attempt4, _) = create_attempt("req-pg-empty-ref", &[], None).await.expect("attempt 4");
        let err_empty = record_handoff_state(attempt4.id, HandoffState::StoredConfirmed, Some("   "), false)
            .await
            .expect_err("empty ref must be rejected");
        assert!(matches!(err_empty, DocuSignError::InvalidInput { .. }));

        // 11. ReconcileUnknownAttemptJob (found & missing).
        mark_dispatching(attempt4.id, None).await.expect("dispatching 4");
        mark_dispatch_unknown(attempt4.id, "timeout", None).await.expect("unknown 4");
        let a4_id = attempt4.id;
        db::query!(
            "UPDATE docusign_envelope_attempts SET transaction_id = 'tx-found' WHERE id = {a4_id}"
        )
        .update()
        .await
        .expect("set tx-found");
        ReconcileUnknownAttemptJob { attempt_id: attempt4.id }
            .dispatch_sync()
            .await
            .expect("reconcile found");
        let rec4 = find_attempt(attempt4.id).await.expect("reload 4");
        assert_eq!(rec4.state, AttemptState::Sent.as_str());
        assert_eq!(rec4.envelope_id.as_deref(), Some("env-reconciled-1"));

        let (attempt5, _) = create_attempt("req-pg-missing", &[], None).await.expect("attempt 5");
        mark_dispatching(attempt5.id, None).await.expect("dispatching 5");
        mark_dispatch_unknown(attempt5.id, "timeout", None).await.expect("unknown 5");
        let a5_id = attempt5.id;
        db::query!(
            "UPDATE docusign_envelope_attempts SET transaction_id = 'tx-missing' WHERE id = {a5_id}"
        )
        .update()
        .await
        .expect("set tx-missing");
        ReconcileUnknownAttemptJob { attempt_id: attempt5.id }
            .dispatch_sync()
            .await
            .expect("reconcile missing");
        let rec5 = find_attempt(attempt5.id).await.expect("reload 5");
        assert_eq!(rec5.state, AttemptState::DispatchFailed.as_str());
        assert!(!rec5.is_active);
        assert_eq!(rec5.terminal_reason_code.as_deref(), Some("reconciled_absent"));

        // 12. Audit events & status counts sanity.
        let audit_count = DocuSignAttemptEvent::query().count().await.expect("audit count");
        assert!(audit_count >= 10);
        assert_eq!(DocuSignEnvelopeRecipient::query().count().await.expect("rec count"), 1);
        let counts = status_counts().await.expect("status counts");
        assert_eq!(counts.attempts_signing_completed, 1);
        assert_eq!(counts.receipts_unresolved, 1);
        assert_eq!(counts.receipts_failed, 1);

        // Clean check on mark_receipt_state + mark_dispatch_failed direct helper.
        mark_receipt_state(late_id, ReceiptState::IgnoredDuplicate, None).await.expect("mark state");
        let (attempt6, _) = create_attempt("req-pg-fail", &[], None).await.expect("attempt 6");
        mark_dispatch_failed(attempt6.id, "bad_pdf", TransitionSource::Dispatch, None)
            .await
            .expect("direct fail");

        let _ = DocuSignEnvelopeAttempt::query().count().await.expect("attempts count");
    })
    .await;
}
