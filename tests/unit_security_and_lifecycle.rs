//! Unit tests for security redaction, opaque refs, state machine, HMAC, dedupe, and JWT/PKCE.

mod common;

use laravel::http::{HeaderMap, HeaderValue, StatusCode};
use laravel_docusign::auth::{generate_pkce_pair, sign_jwt_assertion};
use laravel_docusign::handoff::CompletedArtifact;
use laravel_docusign::models::document::DownloadedDocument;
use laravel_docusign::models::lifecycle::{AttemptState, HandoffState, ReceiptState};
use laravel_docusign::security::{
    AccessToken, SigningUrl, generate_client_user_id, generate_correlation_ref,
    generate_transaction_id, sanitize_vendor_error_code, sanitize_vendor_message,
};
use laravel_docusign::testing::sample_connect_payload;
use laravel_docusign::{
    ConnectEventKind, ConnectWebhookPayload, DocuSignConfig, DocuSignError, compute_signature,
    verify_connect_signature, verify_request_signatures,
};

#[test]
fn sensitive_wrappers_redact_debug_output() {
    let secret_url = "https://demo.docusign.net/Signing/StartInSession.aspx?t=super-secret-token";
    let signing_url = SigningUrl::new(secret_url.to_owned());
    let debug_url = format!("{signing_url:?}");
    assert!(!debug_url.contains("super-secret-token"));
    assert!(!debug_url.contains("StartInSession"));
    assert!(debug_url.contains("REDACTED"));

    let token = AccessToken::new("eyJhbGciOiJSUzI1NiJ9.secret-payload.sig".to_owned());
    let debug_token = format!("{token:?}");
    assert!(!debug_token.contains("secret-payload"));
    assert!(debug_token.contains("REDACTED"));

    let cfg = DocuSignConfig {
        client_secret: Some("my-secret-client-val".into()),
        rsa_private_key: Some(
            "-----BEGIN PRIVATE KEY-----\nSECRET\n-----END PRIVATE KEY-----".into(),
        ),
        connect_hmac_keys: vec!["hmac-key-1".into(), "hmac-key-2".into()],
        ..DocuSignConfig::default()
    };
    let debug_cfg = format!("{cfg:?}");
    assert!(!debug_cfg.contains("my-secret-client-val"));
    assert!(!debug_cfg.contains("BEGIN PRIVATE KEY"));
    assert!(!debug_cfg.contains("hmac-key-1"));
    assert!(debug_cfg.contains("connect_hmac_key_count: 2"));

    let doc = DownloadedDocument {
        bytes: b"%PDF-1.7-SENSITIVE-CONTENT".to_vec(),
        content_type: Some("application/pdf".into()),
        document_id: "combined".into(),
    };
    let debug_doc = format!("{doc:?}");
    assert!(!debug_doc.contains("SENSITIVE-CONTENT"));
    assert!(debug_doc.contains("byte_len: 26"));

    let artifact = CompletedArtifact {
        attempt_id: 7,
        request_ref: "req-1".into(),
        vendor_envelope_id: "env-1".into(),
        idempotency_key: "req-1:7".into(),
        combined_pdf: b"%PDF-COMBINED-SECRET".to_vec(),
        certificate_pdf: Some(b"%PDF-CERT-SECRET".to_vec()),
    };
    let debug_artifact = format!("{artifact:?}");
    assert!(!debug_artifact.contains("COMBINED-SECRET"));
    assert!(!debug_artifact.contains("CERT-SECRET"));
    assert!(debug_artifact.contains("combined_pdf_bytes: 20"));
}

#[test]
fn opaque_references_are_unique_and_non_empty() {
    let r1 = generate_correlation_ref("ds");
    let r2 = generate_correlation_ref("ds");
    assert_ne!(r1, r2);
    assert!(r1.starts_with("ds_"));

    let c1 = generate_client_user_id();
    let c2 = generate_client_user_id();
    assert_ne!(c1, c2);
    assert!(c1.starts_with("cu_"));

    let t1 = generate_transaction_id();
    let t2 = generate_transaction_id();
    assert_ne!(t1, t2);
    assert_eq!(t1.len(), 36);
}

#[test]
fn sanitization_strips_unsafe_codes_and_hides_vendor_messages_in_safe_mode() {
    assert_eq!(
        sanitize_vendor_error_code(Some("ENVELOPE_DOES_NOT_EXIST")),
        Some("ENVELOPE_DOES_NOT_EXIST".into())
    );
    assert_eq!(
        sanitize_vendor_error_code(Some("bad code! <john@example.com>")),
        Some("badcodejohnexample.com".into())
    );
    assert_eq!(sanitize_vendor_error_code(Some("   ")), None);
    assert_eq!(
        sanitize_vendor_message(Some("Recipient John Doe failed"), true),
        None
    );
    assert_eq!(
        sanitize_vendor_message(Some("Safe dev message"), false),
        Some("Safe dev message".into())
    );
}

#[test]
fn lifecycle_state_machine_enforces_monotonic_and_blocking_invariants() {
    assert!(AttemptState::PendingDispatch.blocks_new_attempt());
    assert!(AttemptState::Dispatching.blocks_new_attempt());
    assert!(AttemptState::DispatchUnknown.blocks_new_attempt());
    assert!(AttemptState::Sent.blocks_new_attempt());
    assert!(AttemptState::Delivered.blocks_new_attempt());
    assert!(!AttemptState::SigningCompleted.blocks_new_attempt());
    assert!(!AttemptState::Declined.blocks_new_attempt());
    assert!(!AttemptState::Voided.blocks_new_attempt());
    assert!(!AttemptState::DispatchFailed.blocks_new_attempt());
    assert!(!AttemptState::Superseded.blocks_new_attempt());

    assert!(AttemptState::PendingDispatch.can_transition_to(AttemptState::Dispatching));
    assert!(AttemptState::Dispatching.can_transition_to(AttemptState::DispatchUnknown));
    assert!(AttemptState::DispatchUnknown.can_transition_to(AttemptState::Sent));
    assert!(AttemptState::DispatchUnknown.can_transition_to(AttemptState::DispatchFailed));
    assert!(AttemptState::Sent.can_transition_to(AttemptState::SigningCompleted));
    assert!(!AttemptState::SigningCompleted.can_transition_to(AttemptState::Delivered));
    assert!(!AttemptState::Declined.can_transition_to(AttemptState::Sent));
    assert!(!AttemptState::Voided.can_transition_to(AttemptState::SigningCompleted));
    assert!(AttemptState::Declined.can_transition_to(AttemptState::Superseded));
    assert!(AttemptState::Voided.can_transition_to(AttemptState::Superseded));
    assert!(AttemptState::DispatchFailed.can_transition_to(AttemptState::Superseded));

    assert_eq!(
        AttemptState::from_vendor_status("completed"),
        Some(AttemptState::SigningCompleted)
    );
    assert_eq!(
        HandoffState::parse("stored_confirmed"),
        Some(HandoffState::StoredConfirmed)
    );
    assert_eq!(
        ReceiptState::parse("unresolved"),
        Some(ReceiptState::Unresolved)
    );
}

#[test]
fn error_classifications_and_http_statuses() {
    assert!(
        DocuSignError::Timeout {
            operation: "envelopes.create"
        }
        .is_ambiguous_outcome()
    );
    assert!(
        DocuSignError::Connection {
            operation: "envelopes.create"
        }
        .is_ambiguous_outcome()
    );
    assert!(
        DocuSignError::ApiError {
            status: 502,
            error_code: None,
            message: None
        }
        .is_ambiguous_outcome()
    );
    assert!(
        !DocuSignError::ApiError {
            status: 400,
            error_code: None,
            message: None
        }
        .is_ambiguous_outcome()
    );
    assert!(
        DocuSignError::RateLimited {
            retry_after_seconds: Some(2),
            error_code: None
        }
        .is_retryable_read()
    );
    assert_eq!(
        DocuSignError::Disabled.status(),
        StatusCode::SERVICE_UNAVAILABLE
    );
    assert_eq!(
        DocuSignError::InvalidWebhookSignature.status(),
        StatusCode::UNAUTHORIZED
    );
}

#[test]
fn hmac_verification_supports_rotation_and_fails_closed() {
    let body = br#"{"event":"envelope-completed","data":{"envelopeId":"abc"}}"#;
    let sig_old = compute_signature(body, "old-secret");
    let sig_new = compute_signature(body, "new-secret");

    assert!(verify_connect_signature(
        body,
        std::slice::from_ref(&sig_new),
        &["old-secret".into(), "new-secret".into()]
    ));
    assert!(verify_connect_signature(
        body,
        std::slice::from_ref(&sig_old),
        &["old-secret".into(), "new-secret".into()]
    ));
    assert!(!verify_connect_signature(
        b"tampered",
        std::slice::from_ref(&sig_new),
        &["new-secret".into()]
    ));
    // Fail closed when zero secrets configured.
    assert!(!verify_connect_signature(
        body,
        std::slice::from_ref(&sig_new),
        &[]
    ));
    // Fail closed when zero signatures sent.
    assert!(!verify_connect_signature(body, &[], &["new-secret".into()]));

    let mut headers = HeaderMap::new();
    headers.insert(
        "X-DocuSign-Signature-1",
        HeaderValue::from_str("wrong").expect("valid header"),
    );
    headers.insert(
        "X-DocuSign-Signature-2",
        HeaderValue::from_str(&sig_new).expect("valid header"),
    );
    assert!(verify_request_signatures(
        body,
        &headers,
        &["new-secret".into()]
    ));
}

#[test]
fn connect_dedupe_hash_ignores_retry_count() {
    let first = serde_json::to_vec(&sample_connect_payload(
        "env-123",
        "envelope-completed",
        "cfg-9",
        "2026-12-30T10:00:00.000Z",
        0,
        Some("ds_opaque_ref"),
    ))
    .expect("serialize");
    let retry = serde_json::to_vec(&sample_connect_payload(
        "env-123",
        "envelope-completed",
        "cfg-9",
        "2026-12-30T10:00:00.000Z",
        3,
        Some("ds_opaque_ref"),
    ))
    .expect("serialize");
    let different_event = serde_json::to_vec(&sample_connect_payload(
        "env-123",
        "envelope-delivered",
        "cfg-9",
        "2026-12-30T10:00:00.000Z",
        0,
        Some("ds_opaque_ref"),
    ))
    .expect("serialize");

    let p1 = ConnectWebhookPayload::parse(&first).expect("parse 1");
    let p2 = ConnectWebhookPayload::parse(&retry).expect("parse 2");
    let p3 = ConnectWebhookPayload::parse(&different_event).expect("parse 3");

    assert_eq!(p1.dedupe_key_hash(), p2.dedupe_key_hash());
    assert_ne!(p1.dedupe_key_hash(), p3.dedupe_key_hash());
    assert_eq!(p1.event_kind(), ConnectEventKind::EnvelopeCompleted);
    assert_eq!(
        p1.text_custom_field("external_correlation_ref"),
        Some("ds_opaque_ref")
    );
}

#[test]
fn jwt_assertion_and_pkce_pair_generation() {
    let jwt = sign_jwt_assertion(
        "integration-key",
        "user-guid",
        "account-d.docusign.com",
        "signature impersonation",
        common::TEST_RSA_KEY_PEM.as_bytes(),
        3600,
    )
    .expect("JWT assertion should sign cleanly");

    let parts: Vec<&str> = jwt.split('.').collect();
    assert_eq!(parts.len(), 3);

    let pkce = generate_pkce_pair();
    assert!(pkce.verifier().len() >= 43);
    assert!(!pkce.challenge.is_empty());
    assert_ne!(pkce.verifier(), pkce.challenge);
}
