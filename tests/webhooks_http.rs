//! Integration tests for the Connect webhook route handler and fake handoff sink.

mod common;

use laravel::testing::prelude::*;
use laravel_docusign::handoff::{CompletedArtifact, DocumentHandoffSink};
use laravel_docusign::testing::{FakeHandoffSink, sample_connect_payload, signed_webhook_header};
use laravel_docusign::{DocuSignConfig, DocuSignError};

fn webhook_app() -> Application {
    common::configure()
        .with_envs([
            ("DOCUSIGN_WEBHOOK_ENABLED", "true"),
            ("DOCUSIGN_WEBHOOK_PATH", "/webhooks/docusign"),
            ("DOCUSIGN_WEBHOOK_GROUP", "api"),
            ("DOCUSIGN_CONNECT_HMAC_KEYS", "old-key,new-key"),
            ("DOCUSIGN_WEBHOOK_MAX_BODY_BYTES", "1024"),
        ])
        .create()
}

#[laravel::test]
async fn webhook_route_rejects_invalid_hmac_and_oversized_body() {
    let app = webhook_app();
    let payload = serde_json::to_vec(&sample_connect_payload(
        "env-99",
        "envelope-completed",
        "cfg-1",
        "2026-12-30T12:00:00Z",
        0,
        None,
    ))
    .expect("serialize");

    // Missing signature -> 401
    let resp_missing = app
        .post("/api/webhooks/docusign")
        .header("content-type", "application/json")
        .body(payload.clone())
        .await;
    resp_missing.assert_status(401);

    // Wrong signature -> 401
    let resp_wrong = app
        .post("/api/webhooks/docusign")
        .header("content-type", "application/json")
        .header("x-docusign-signature-1", "invalid-signature")
        .body(payload.clone())
        .await;
    resp_wrong.assert_status(401);

    // Oversized valid JSON body (> 1024 bytes) -> 413
    let huge = format!(
        "{{\"event\":\"envelope-completed\",\"pad\":\"{}\"}}",
        "a".repeat(1500)
    )
    .into_bytes();
    let (hdr, sig) = signed_webhook_header(&huge, "new-key");
    let resp_huge = app
        .post("/api/webhooks/docusign")
        .header("content-type", "application/json")
        .header(hdr, sig)
        .body(huge)
        .await;
    resp_huge.assert_status(413);
}

#[cfg(not(feature = "database"))]
#[laravel::test]
async fn webhook_route_accepts_valid_rotated_hmac_without_database() {
    let app = webhook_app();
    let payload = serde_json::to_vec(&sample_connect_payload(
        "env-99",
        "envelope-completed",
        "cfg-1",
        "2026-12-30T12:00:00Z",
        0,
        None,
    ))
    .expect("serialize");

    // Old key still accepted during rotation.
    let (hdr, sig_old) = signed_webhook_header(&payload, "old-key");
    let resp = app
        .post("/api/webhooks/docusign")
        .header("content-type", "application/json")
        .header(hdr, sig_old)
        .body(payload.clone())
        .await;
    resp.assert_ok();
    resp.assert_json_path("data.received", true);

    // Invalid JSON with valid HMAC -> 400
    let bad_json = b"{not-json";
    let (hdr2, sig_bad) = signed_webhook_header(bad_json, "new-key");
    let resp_bad = app
        .post("/api/webhooks/docusign")
        .header("content-type", "application/json")
        .header(hdr2, sig_bad)
        .body(bad_json.to_vec())
        .await;
    resp_bad.assert_status(400);
}

#[laravel::test]
async fn fake_handoff_sink_records_and_supports_failure_injection() {
    let sink = FakeHandoffSink::new("rec");
    let artifact = CompletedArtifact {
        attempt_id: 1,
        request_ref: "req-1".into(),
        vendor_envelope_id: "env-1".into(),
        idempotency_key: "req-1:1".into(),
        combined_pdf: b"%PDF".to_vec(),
        certificate_pdf: Some(b"%CERT".to_vec()),
    };

    let stored = sink
        .store_completed_artifact(artifact.clone())
        .await
        .expect("store ok");
    assert_eq!(stored.reference, "rec-req-1:1");
    assert_eq!(sink.recorded().len(), 1);

    sink.fail_next(DocuSignError::HandoffFailed {
        retryable: true,
        kind: "transient_store_down",
    });
    assert!(
        sink.store_completed_artifact(artifact.clone())
            .await
            .is_err()
    );

    sink.set_return_empty_ref(true);
    let empty_ref = sink
        .store_completed_artifact(artifact)
        .await
        .expect("returns empty");
    assert!(empty_ref.reference.is_empty());

    let cfg = DocuSignConfig {
        webhook_group: "invalid".into(),
        ..DocuSignConfig::default()
    };
    assert!(cfg.validate_for_boot().is_err());
}
