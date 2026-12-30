//! Live SQLite integration test covering all 4 migrations, partial unique index enforcement,
//! encrypted receipts, atomic lease claims, stale-lease recovery, correlation-mismatch quarantine,
//! webhook HTTP route, and all 3 queued jobs on SQLite.
//!
//! Run with:
//! ```shell
//! cargo test --test db_sqlite_integration --features database-sqlite
//! ```

#![cfg(feature = "database-sqlite")]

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
    CommitOutcome, DocuSignAttemptEvent, DocuSignEventReceipt, NewAttemptRecipient,
    TransitionOutcome, claim_receipt_for_processing, commit_receipt, create_attempt,
    decrypt_receipt_payload, find_attempt, mark_dispatch_unknown, mark_dispatching, mark_sent,
    record_handoff_state, status_counts, supersede_attempt, sweep_stale_receipts,
    transition_attempt_monotonic,
};
use laravel_docusign::testing::{
    FakeHandoffSink, fake_oauth_token_response, sample_connect_payload, signed_webhook_header,
};
use laravel_docusign::{ConnectWebhookPayload, DocuSignError, RegistersDocuSign};
use serde_json::json;

fn sqlite_app_with_sink(sink: FakeHandoffSink) -> Application {
    common::configure()
        .with_envs([
            ("DB_CONNECTION", "sqlite"),
            ("DATABASE_URL", "sqlite::memory:"),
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
            ("DOCUSIGN_CONNECT_HMAC_KEYS", "sq-secret-old,sq-secret-new"),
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
async fn sqlite_full_lifecycle_outbox_leases_webhooks_and_jobs() {
    let sink = FakeHandoffSink::new("sq-records");
    let app = sqlite_app_with_sink(sink.clone());

    app.scope(async || {
        app.command("migrate --force").await.assert_exit_code(0);

        let _http = client::fake()
            .with(
                "account-d.docusign.com/oauth/token",
                fake_oauth_token_response("sq-tok", 3600),
            )
            .with(
                "demo.docusign.net/restapi/v2.1/accounts/*/envelopes?transaction_ids=sq-found*",
                json!({ "envelopes": [{ "envelopeId": "env-sq-rec", "status": "sent" }] }),
            )
            .with(
                "demo.docusign.net/restapi/v2.1/accounts/*/envelopes?transaction_ids=sq-missing*",
                json!({ "envelopes": [] }),
            )
            .with(
                "demo.docusign.net/restapi/v2.1/accounts/*/envelopes/env-sq-1/documents/combined*",
                client::response()
                    .header("content-type", "application/pdf")
                    .body("%PDF-sq-combined"),
            )
            .with(
                "demo.docusign.net/restapi/v2.1/accounts/*/envelopes/env-sq-1/documents/certificate*",
                client::response()
                    .header("content-type", "application/pdf")
                    .body("%PDF-sq-cert"),
            );

        // 1. Create attempt #1 with minimal recipient.
        let (attempt1, recipients) = create_attempt(
            "req-sq-1",
            &[NewAttemptRecipient {
                recipient_id: "1".into(),
                recipient_role: "signer".into(),
                signing_mode: "embedded".into(),
                routing_order: 1,
            }],
            Some("trace-sq-1"),
        )
        .await
        .expect("create attempt 1");
        assert!(recipients[0].client_user_id.is_some());

        // 2. Partial unique index blocks duplicate active attempt on SQLite (incl. dispatch_unknown).
        mark_dispatching(attempt1.id, None).await.expect("dispatching");
        mark_dispatch_unknown(attempt1.id, "timeout", None).await.expect("unknown");
        assert!(matches!(
            create_attempt("req-sq-1", &[], None).await,
            Err(DocuSignError::Conflict { .. })
        ));
        let direct_insert = db::query!(
            "INSERT INTO docusign_envelope_attempts \
             (request_ref, attempt_number, external_correlation_ref, transaction_id, state, is_active, created_at, updated_at) \
             VALUES ('req-sq-1', 99, 'ds_sq_dup', '00000000-0000-0000-0000-000000000088', 'pending_dispatch', 1, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP)"
        )
        .statement()
        .await;
        assert!(direct_insert.is_err(), "SQLite partial unique index must reject duplicate active attempt");

        // 3. Decline -> create attempt #2 -> supersede #1.
        mark_sent(attempt1.id, "env-sq-old", Some("acct-1"), TransitionSource::ReconcileTx, None)
            .await
            .expect("sent");
        let declined = transition_attempt_monotonic(
            attempt1.id,
            AttemptState::Declined,
            None,
            TransitionSource::Webhook,
            Some("envelope-declined"),
            None,
        )
        .await
        .expect("declined");
        assert!(matches!(declined, TransitionOutcome::Advanced { to: AttemptState::Declined, .. }));

        let (attempt2, _) = create_attempt("req-sq-1", &[], None).await.expect("attempt 2");
        supersede_attempt(attempt1.id, attempt2.id, "re_signed", None).await.expect("supersede");
        mark_dispatching(attempt2.id, None).await.expect("dispatching 2");
        let attempt2 = mark_sent(attempt2.id, "env-sq-1", Some("acct-1"), TransitionSource::Dispatch, None)
            .await
            .expect("sent 2");

        // 4. Webhook: invalid HMAC rejected & never stored.
        let body = serde_json::to_vec(&sample_connect_payload(
            "env-sq-1",
            "envelope-completed",
            "cfg-1",
            "2026-12-30T12:00:00Z",
            0,
            Some(&attempt2.external_correlation_ref),
        ))
        .expect("serialize");
        app.post("/api/webhooks/docusign")
            .header("content-type", "application/json")
            .header("x-docusign-signature-1", "bad")
            .body(body.clone())
            .await
            .assert_status(401);
        assert_eq!(DocuSignEventReceipt::query().count().await.expect("count"), 0);

        // 5. Valid webhook -> encrypted receipt -> sync processing -> stored_confirmed.
        let (hdr, sig) = signed_webhook_header(&body, "sq-secret-new");
        app.post("/api/webhooks/docusign")
            .header("content-type", "application/json")
            .header(hdr, sig)
            .body(body)
            .await
            .assert_ok()
            .assert_json_path("data.received", true);

        let receipt = DocuSignEventReceipt::query().first().await.expect("q").expect("row");
        assert!(!receipt.encrypted_payload.contains("env-sq-1"));
        assert_eq!(decrypt_receipt_payload(&receipt).expect("dec").data.envelope_id.as_deref(), Some("env-sq-1"));
        let reloaded = find_attempt(attempt2.id).await.expect("reload");
        assert_eq!(reloaded.state, AttemptState::SigningCompleted.as_str());
        assert_eq!(reloaded.handoff_state.as_deref(), Some(HandoffState::StoredConfirmed.as_str()));
        assert_eq!(sink.recorded().len(), 1);

        // Idempotent re-run does not re-upload.
        RetrieveCompletedDocumentsJob { attempt_id: attempt2.id }
            .dispatch_sync()
            .await
            .expect("rerun");
        assert_eq!(sink.recorded().len(), 1);

        // 6. Quarantined correlation mismatch stays untouched by sweep_stale_receipts!
        let mismatch_raw = serde_json::to_vec(&sample_connect_payload(
            "env-sq-1",
            "envelope-delivered",
            "cfg-1",
            "2026-12-30T12:01:00Z",
            0,
            Some("ds_wrong"),
        ))
        .expect("ser");
        let mismatch_parsed = ConnectWebhookPayload::parse(&mismatch_raw).expect("parse");
        let CommitOutcome::Inserted { receipt_id: mismatch_id, .. } =
            commit_receipt(&mismatch_raw, &mismatch_parsed).await.expect("commit")
        else {
            panic!("expected Inserted");
        };
        ProcessDocuSignWebhookJob { receipt_id: mismatch_id }
            .dispatch_sync()
            .await
            .expect("process");
        let sweep = sweep_stale_receipts(60, 2, true, false).await.expect("sweep");
        assert_eq!(sweep.unresolved_resolved, 0);
        let q_row = DocuSignEventReceipt::find(mismatch_id).await.expect("f").expect("r");
        assert_eq!(q_row.state, ReceiptState::Unresolved.as_str());

        // 7. Atomic lease claim + stale expiry + max_attempts cap.
        let (attempt3, _) = create_attempt("req-sq-late", &[], None).await.expect("a3");
        let late_raw = serde_json::to_vec(&sample_connect_payload(
            "env-sq-late",
            "envelope-delivered",
            "cfg-1",
            "2026-12-30T12:02:00Z",
            0,
            None,
        ))
        .expect("ser");
        let late_parsed = ConnectWebhookPayload::parse(&late_raw).expect("parse");
        let CommitOutcome::Unresolved { receipt_id: late_id } =
            commit_receipt(&late_raw, &late_parsed).await.expect("commit")
        else {
            panic!("expected Unresolved");
        };
        mark_dispatching(attempt3.id, None).await.expect("d3");
        mark_sent(attempt3.id, "env-sq-late", Some("acct-1"), TransitionSource::Dispatch, None).await.expect("s3");
        assert_eq!(sweep_stale_receipts(60, 2, true, false).await.expect("s").unresolved_resolved, 1);

        assert!(claim_receipt_for_processing(late_id, 60, 2).await.expect("c1").is_some());
        assert!(claim_receipt_for_processing(late_id, 60, 2).await.expect("c2").is_none());
        let old_ts = Timestamp::from_second(Timestamp::now().as_second() - 120).expect("ts");
        db::query!("UPDATE docusign_event_receipts SET processing_started_at = {old_ts} WHERE id = {late_id}")
            .update()
            .await
            .expect("backdate");
        assert_eq!(sweep_stale_receipts(60, 2, false, false).await.expect("rearm").leases_rearmed, 1);
        assert!(claim_receipt_for_processing(late_id, 60, 2).await.expect("c3").is_some());
        db::query!("UPDATE docusign_event_receipts SET processing_started_at = {old_ts} WHERE id = {late_id}")
            .update()
            .await
            .expect("backdate2");
        assert_eq!(sweep_stale_receipts(60, 2, false, false).await.expect("exhaust").moved_to_failed, 1);

        // 8. ReconcileUnknownAttemptJob (found & missing) + empty ref rejected.
        let (attempt4, _) = create_attempt("req-sq-found", &[], None).await.expect("a4");
        assert!(record_handoff_state(attempt4.id, HandoffState::StoredConfirmed, Some(""), false).await.is_err());
        mark_dispatching(attempt4.id, None).await.expect("d4");
        mark_dispatch_unknown(attempt4.id, "timeout", None).await.expect("u4");
        let a4_id = attempt4.id;
        db::query!("UPDATE docusign_envelope_attempts SET transaction_id = 'sq-found' WHERE id = {a4_id}")
            .update()
            .await
            .expect("tx");
        ReconcileUnknownAttemptJob { attempt_id: a4_id }.dispatch_sync().await.expect("rec");
        assert_eq!(find_attempt(a4_id).await.expect("f").envelope_id.as_deref(), Some("env-sq-rec"));

        let (attempt5, _) = create_attempt("req-sq-missing", &[], None).await.expect("a5");
        mark_dispatching(attempt5.id, None).await.expect("d5");
        mark_dispatch_unknown(attempt5.id, "timeout", None).await.expect("u5");
        let a5_id = attempt5.id;
        db::query!("UPDATE docusign_envelope_attempts SET transaction_id = 'sq-missing' WHERE id = {a5_id}")
            .update()
            .await
            .expect("tx");
        ReconcileUnknownAttemptJob { attempt_id: a5_id }.dispatch_sync().await.expect("rec");
        assert!(!find_attempt(a5_id).await.expect("f").is_active);

        assert!(DocuSignAttemptEvent::query().count().await.expect("audit") >= 9);
        let counts = status_counts().await.expect("counts");
        assert_eq!(counts.attempts_signing_completed, 1);
        assert_eq!(counts.receipts_unresolved, 1);
        assert_eq!(counts.receipts_failed, 1);
    })
    .await;
}
