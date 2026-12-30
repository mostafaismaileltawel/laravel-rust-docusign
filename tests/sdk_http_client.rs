//! Integration tests for OAuth 2.0 and all DocuSign eSignature REST API v2.1 clients.

mod common;

use laravel::http::client;
use laravel::testing::prelude::*;
use laravel_docusign::models::bulk_send::{BulkSendRequest, BulkSendingList};
use laravel_docusign::models::document::Document;
use laravel_docusign::models::envelope::{
    DocumentVisibility, DocumentVisibilityList, EnvelopeDefinition, LockRequest, TemplateRole,
};
use laravel_docusign::models::powerform::{ListPowerFormsParams, PowerForm};
use laravel_docusign::models::recipient::{
    ConsoleViewRequest, CorrectViewRequest, RecipientViewRequest, Recipients, SenderViewRequest,
    Signer,
};
use laravel_docusign::models::tabs::{SignHereTab, Tabs};
use laravel_docusign::models::template::{
    CompositeTemplate, EnvelopeTemplate, ListTemplatesParams, ServerTemplate,
};
use laravel_docusign::testing::{
    fake_envelope_summary, fake_oauth_token_response, fake_userinfo_response,
};
use laravel_docusign::{DocuSignClient, DocuSignConfig, DocuSignError, build_event_notification};
use serde_json::json;

#[laravel::test(app = common::create)]
async fn kill_switch_prevents_all_outbound_calls(app: Application) {
    let http = client::fake();

    let docusign = app.resolve::<DocuSignClient>().await;
    let err = docusign
        .envelopes()
        .get("env-1", None)
        .await
        .expect_err("disabled client must fail closed");

    assert_eq!(err, DocuSignError::Disabled);
    http.assert_nothing_sent();
}

#[laravel::test]
async fn boot_validation_fails_closed_for_missing_hmac_or_integration_key() {
    let err_webhook = common::configure()
        .with_envs([("DOCUSIGN_WEBHOOK_ENABLED", "true")])
        .create()
        .boot()
        .await
        .expect_err("webhook enabled without HMAC keys must fail boot")
        .to_string();
    assert!(err_webhook.contains("DOCUSIGN_CONNECT_HMAC_KEYS"));

    let err_api = common::configure()
        .with_envs([("DOCUSIGN_API_ENABLED", "true")])
        .create()
        .boot()
        .await
        .expect_err("API enabled without integration key must fail boot")
        .to_string();
    assert!(err_api.contains("DOCUSIGN_INTEGRATION_KEY"));
}

#[laravel::test(app = common::create_with_docusign)]
async fn oauth_jwt_caches_token_and_detects_consent_required(app: Application) {
    let http = client::fake()
        .with(
            "account-d.docusign.com/oauth/token",
            fake_oauth_token_response("tok-abc", 3600),
        )
        .with(
            "account-d.docusign.com/oauth/userinfo",
            fake_userinfo_response(
                "33333333-aaaa-bbbb-cccc-000000000003",
                "https://demo.docusign.net",
            ),
        );

    let docusign = app.resolve::<DocuSignClient>().await;
    let t1 = docusign.oauth().access_token().await.expect("first token");
    let t2 = docusign.oauth().access_token().await.expect("cached token");
    assert_eq!(t1.expose_secret(), "tok-abc");
    assert_eq!(t2.expose_secret(), "tok-abc");
    http.assert_sent_count(1);

    let info = docusign.oauth().get_user_info(&t1).await.expect("userinfo");
    assert_eq!(info.accounts.len(), 1);
    docusign.oauth().clear_cache().await;

    let _consent_http = client::fake().with(
        "account-d.docusign.com/oauth/token",
        client::response()
            .status(400)
            .json(json!({ "error": "consent_required" })),
    );
    let err = docusign
        .oauth()
        .request_jwt_token()
        .await
        .expect_err("must surface consent_required");
    assert!(matches!(err, DocuSignError::ConsentRequired { .. }));
}

#[laravel::test(app = common::create_with_docusign)]
async fn auth_code_grant_and_pkce_helpers_work(app: Application) {
    let http = client::fake().with(
        "account-d.docusign.com/oauth/token",
        json!({
            "access_token": "auth-code-tok",
            "refresh_token": "refresh-tok",
            "token_type": "Bearer",
            "expires_in": 28800
        }),
    );

    let docusign = app.resolve::<DocuSignClient>().await;
    let url = docusign
        .oauth()
        .authorization_url(
            "https://example.com/callback",
            Some("signature extended"),
            Some("state-xyz"),
            Some("challenge-123"),
        )
        .expect("auth url");
    assert!(url.contains("code_challenge=challenge-123"));
    assert!(url.contains("code_challenge_method=S256"));
    assert!(url.contains("state=state-xyz"));

    let exchanged = docusign
        .oauth()
        .exchange_authorization_code("code-1", "https://example.com/callback", Some("verifier"))
        .await
        .expect("exchange");
    assert_eq!(exchanged.access_token().expose_secret(), "auth-code-tok");
    assert_eq!(exchanged.refresh_token(), Some("refresh-tok"));

    let refreshed = docusign
        .oauth()
        .refresh_access_token("refresh-tok")
        .await
        .expect("refresh");
    assert_eq!(refreshed.access_token().expose_secret(), "auth-code-tok");
    http.assert_sent_count(2);
}

#[laravel::test(app = common::create_with_docusign)]
async fn envelope_create_never_retries_while_get_retries_transient_503(app: Application) {
    let http = client::fake()
        .with(
            "account-d.docusign.com/oauth/token",
            fake_oauth_token_response("tok-1", 3600),
        )
        .with(
            "demo.docusign.net/restapi/v2.1/accounts/*/envelopes",
            client::sequence().push(503),
        );

    let docusign = app.resolve::<DocuSignClient>().await;
    let definition = EnvelopeDefinition {
        status: Some("sent".into()),
        email_subject: Some("Please sign".into()),
        transaction_id: Some("tx-uuid-1".into()),
        documents: vec![Document::from_bytes(
            "1",
            "Agreement.pdf",
            "pdf",
            b"%PDF-1.4",
        )],
        recipients: Some(Recipients {
            signers: vec![Signer {
                email: "signer@example.invalid".into(),
                name: "Synthetic Signer".into(),
                recipient_id: "1".into(),
                routing_order: Some("1".into()),
                client_user_id: Some("cu_opaque_123".into()),
                tabs: Some(Tabs {
                    sign_here_tabs: vec![SignHereTab::anchor("/sig1/")],
                    ..Tabs::default()
                }),
                ..Signer::default()
            }],
            ..Recipients::default()
        }),
        event_notification: Some(build_event_notification(
            "https://ext.example.invalid/webhooks/docusign",
            &["sent", "delivered", "completed", "declined", "voided"],
            &["custom_fields"],
        )),
        ..EnvelopeDefinition::default()
    };

    let err = docusign
        .envelopes()
        .create(&definition)
        .await
        .expect_err("503 on create must fail immediately");
    assert!(err.is_ambiguous_outcome());
    // 1 token request + 1 create request (NO retry!)
    http.assert_sent_count(2);

    // Now confirm idempotent GET retries on transient 503 and succeeds.
    let retry_http = client::fake().with(
        "demo.docusign.net/restapi/v2.1/accounts/*/envelopes/env-retry",
        client::sequence()
            .push(503)
            .push(json!({ "envelopeId": "env-retry", "status": "sent" })),
    );
    let env = docusign
        .envelopes()
        .get("env-retry", None)
        .await
        .expect("GET should retry and succeed");
    assert_eq!(env.status.as_deref(), Some("sent"));
    retry_http.assert_sent_count(2);
}

#[laravel::test(app = common::create_with_docusign)]
async fn envelopes_void_resend_reconcile_views_documents_and_caps(app: Application) {
    let http = client::fake()
        .with(
            "account-d.docusign.com/oauth/token",
            fake_oauth_token_response("tok-2", 3600),
        )
        .with(
            "demo.docusign.net/restapi/v2.1/accounts/*/envelopes?transaction_ids=tx-77*",
            json!({ "envelopes": [{ "envelopeId": "env-77", "status": "sent" }] }),
        )
        .with(
            "demo.docusign.net/restapi/v2.1/accounts/*/envelopes/env-77/views/recipient",
            json!({ "url": "https://demo.docusign.net/Signing/Start?t=secret-view" }),
        )
        .with(
            "demo.docusign.net/restapi/v2.1/accounts/*/envelopes/env-77/views/sender",
            json!({ "url": "https://demo.docusign.net/Sender?t=secret-sender" }),
        )
        .with(
            "demo.docusign.net/restapi/v2.1/accounts/*/envelopes/env-77/views/correct",
            json!({ "url": "https://demo.docusign.net/Correct?t=secret-correct" }),
        )
        .with(
            "demo.docusign.net/restapi/v2.1/accounts/*/views/console",
            json!({ "url": "https://demo.docusign.net/Console?t=secret-console" }),
        )
        .with(
            "demo.docusign.net/restapi/v2.1/accounts/*/envelopes/env-77/documents/combined*",
            client::response()
                .header("content-type", "application/pdf")
                .body("%PDF-combined"),
        )
        .with(
            "demo.docusign.net/restapi/v2.1/accounts/*/envelopes/env-77/documents/certificate*",
            client::response()
                .header("content-type", "application/pdf")
                .body("%PDF-certificate"),
        )
        .with(
            "demo.docusign.net/restapi/v2.1/accounts/*/envelopes/env-77*",
            json!({ "envelopeId": "env-77" }),
        );

    let docusign = app.resolve::<DocuSignClient>().await;

    let void_err = docusign
        .envelopes()
        .void("env-77", "   ")
        .await
        .expect_err("empty void reason must fail validation");
    assert!(matches!(void_err, DocuSignError::InvalidInput { .. }));

    let reconciled = docusign
        .envelopes()
        .reconcile_by_transaction_id("tx-77")
        .await
        .expect("reconcile")
        .expect("found");
    assert_eq!(reconciled.envelope_id.as_deref(), Some("env-77"));

    docusign
        .envelopes()
        .void("env-77", "Replaced with updated form")
        .await
        .expect("void");
    docusign.envelopes().resend("env-77").await.expect("resend");

    let signing = docusign
        .views()
        .create_recipient_view(
            "env-77",
            &RecipientViewRequest {
                return_url: "https://app.example.invalid/done".into(),
                authentication_method: "password".into(),
                email: "signer@example.invalid".into(),
                user_name: "Synthetic Signer".into(),
                client_user_id: Some("cu_opaque_123".into()),
                ..RecipientViewRequest::default()
            },
        )
        .await
        .expect("recipient view");
    assert!(format!("{signing:?}").contains("REDACTED"));
    assert!(signing.expose_url().contains("secret-view"));

    let _ = docusign
        .views()
        .create_sender_view(
            "env-77",
            &SenderViewRequest {
                return_url: "https://app.example.invalid/done".into(),
                ..SenderViewRequest::default()
            },
        )
        .await
        .expect("sender view");
    let _ = docusign
        .views()
        .create_correct_view(
            "env-77",
            &CorrectViewRequest {
                return_url: "https://app.example.invalid/done".into(),
                ..CorrectViewRequest::default()
            },
        )
        .await
        .expect("correct view");
    let _ = docusign
        .views()
        .create_console_view(&ConsoleViewRequest {
            envelope_id: Some("env-77".into()),
            return_url: Some("https://app.example.invalid/done".into()),
        })
        .await
        .expect("console view");

    let bundle = docusign
        .documents()
        .download_completed_bundle("env-77")
        .await
        .expect("download bundle");
    assert_eq!(bundle.combined_pdf.bytes, b"%PDF-combined");
    assert_eq!(bundle.certificate_pdf.bytes, b"%PDF-certificate");

    // Verify streaming byte-cap aborts oversized responses.
    let small_cap = DocuSignConfig {
        max_document_bytes: 5,
        ..docusign.config().clone()
    };
    let capped_client = DocuSignClient::new(small_cap);
    let too_large = capped_client
        .documents()
        .download_combined("env-77", true, false)
        .await
        .expect_err("must enforce byte cap");
    assert!(matches!(too_large, DocuSignError::ResponseTooLarge { .. }));
    assert!(http.sent().len() >= 8);
}

#[laravel::test(app = common::create_with_docusign)]
async fn templates_bulk_send_powerforms_and_admin_resources_work(app: Application) {
    let _http = client::fake()
        .with(
            "account-d.docusign.com/oauth/token",
            fake_oauth_token_response("tok-3", 3600),
        )
        .with(
            "demo.docusign.net/restapi/v2.1/accounts/*/templates*",
            json!({ "templateId": "tpl-1", "envelopeTemplates": [] }),
        )
        .with(
            "demo.docusign.net/restapi/v2.1/accounts/*/envelopes",
            fake_envelope_summary("env-from-tpl", "sent"),
        )
        .with(
            "demo.docusign.net/restapi/v2.1/accounts/*/bulk_send_lists/list-1/test",
            json!({ "canBeSent": true, "validationErrors": [], "validationErrorDetails": [] }),
        )
        .with(
            "demo.docusign.net/restapi/v2.1/accounts/*/bulk_send_lists/list-1/send",
            json!({ "batchId": "batch-1" }),
        )
        .with(
            "demo.docusign.net/restapi/v2.1/accounts/*/bulk_send_lists*",
            json!({ "listId": "list-1", "name": "Q4 Notices", "bulkCopies": [] }),
        )
        .with(
            "demo.docusign.net/restapi/v2.1/accounts/*/powerforms*",
            json!({ "powerFormId": "pf-1", "powerForms": [] }),
        )
        .with(
            "demo.docusign.net/restapi/v2.1/accounts/*/brands*",
            json!({ "brands": [] }),
        )
        .with(
            "demo.docusign.net/restapi/v2.1/accounts/*/folders*",
            json!({ "folders": [] }),
        )
        .with(
            "demo.docusign.net/restapi/v2.1/accounts/*/connect*",
            json!({ "configurations": [] }),
        )
        .with(
            "demo.docusign.net/restapi/v2.1/accounts/*/groups*",
            json!({ "groups": [] }),
        );

    let docusign = app.resolve::<DocuSignClient>().await;

    let _ = docusign
        .templates()
        .list(&ListTemplatesParams::default())
        .await
        .expect("list templates");
    let _ = docusign
        .templates()
        .create(&EnvelopeTemplate {
            name: Some("Consent".into()),
            ..EnvelopeTemplate::default()
        })
        .await
        .expect("create template");
    let env_tpl = docusign
        .templates()
        .create_envelope_from_template(
            "tpl-1",
            vec![TemplateRole {
                role_name: "Signer".into(),
                name: "Synthetic".into(),
                email: "s@example.invalid".into(),
                ..TemplateRole::default()
            }],
            "sent",
            Some("Sign"),
            Some("tx-tpl-1"),
        )
        .await
        .expect("envelope from template");
    assert_eq!(env_tpl.envelope_id, "env-from-tpl");

    let _ = docusign
        .templates()
        .create_envelope_from_composite_templates(
            vec![CompositeTemplate {
                composite_template_id: Some("1".into()),
                server_templates: vec![ServerTemplate {
                    sequence: "1".into(),
                    template_id: "tpl-1".into(),
                }],
                ..CompositeTemplate::default()
            }],
            "sent",
            None,
            None,
        )
        .await
        .expect("composite");

    let _ = docusign
        .bulk_send()
        .create_sending_list(&BulkSendingList {
            name: "Q4 Notices".into(),
            ..BulkSendingList::default()
        })
        .await
        .expect("create bulk list");
    let test_res = docusign
        .bulk_send()
        .test_send(
            "list-1",
            &BulkSendRequest {
                envelope_or_template_id: "tpl-1".into(),
                batch_name: Some("Batch".into()),
            },
        )
        .await
        .expect("test bulk");
    assert!(test_res.can_be_sent);
    let send_res = docusign
        .bulk_send()
        .send(
            "list-1",
            &BulkSendRequest {
                envelope_or_template_id: "tpl-1".into(),
                batch_name: Some("Batch".into()),
            },
        )
        .await
        .expect("send bulk");
    assert_eq!(send_res.batch_id.as_deref(), Some("batch-1"));

    let _ = docusign
        .powerforms()
        .create(&PowerForm {
            template_id: Some("tpl-1".into()),
            name: Some("Self-serve Form".into()),
            ..PowerForm::default()
        })
        .await
        .expect("powerform");
    let _ = docusign.brands().list().await.expect("brands");
    let _ = docusign.folders().list().await.expect("folders");
    let _ = docusign
        .connect()
        .list_configurations()
        .await
        .expect("connect configs");
    let _ = docusign.groups().list().await.expect("groups");
}

#[laravel::test(app = common::create_with_docusign)]
async fn live_discovered_docusign_v21_contracts(app: Application) {
    let http = client::fake()
        .with(
            "account-d.docusign.com/oauth/token",
            fake_oauth_token_response("tok-fix", 3600),
        )
        .with(
            "demo.docusign.net/restapi/v2.1/accounts/*/signatureProviders",
            json!({ "signatureProviders": [] }),
        )
        .with(
            "demo.docusign.net/restapi/v2.1/accounts/*/envelopes/env-fix/recipients/1/document_visibility",
            json!({ "documentVisibility": [] }),
        )
        .with(
            "demo.docusign.net/restapi/v2.1/accounts/*/envelopes/env-fix/recipients/document_visibility",
            json!({ "documentVisibility": [] }),
        )
        .with(
            "demo.docusign.net/restapi/v2.1/accounts/*/envelopes/env-fix/lock",
            json!({ "lockToken": "tok-lock-1", "lockDurationInSeconds": "120" }),
        )
        .with(
            "demo.docusign.net/restapi/v2.1/accounts/*/templates/tpl-fix/lock",
            json!({ "lockToken": "tok-tpl-1", "lockDurationInSeconds": "120" }),
        )
        .with(
            "demo.docusign.net/restapi/v2.1/accounts/*/folders/recyclebin",
            json!({ "envelopeIds": ["tpl-del-1"] }),
        )
        .with(
            "demo.docusign.net/restapi/v2.1/accounts/*/powerforms*",
            json!({
                "powerForms": [],
                "startPosition": 0,
                "endPosition": 0,
                "resultSetSize": 0,
                "totalSetSize": 0
            }),
        );

    let docusign = app.resolve::<DocuSignClient>().await;

    let _ = docusign
        .accounts()
        .list_signature_providers()
        .await
        .expect("camelCase signatureProviders");
    let _ = docusign
        .envelopes()
        .get_document_visibility("env-fix", "1")
        .await
        .expect("per-recipient visibility GET");
    let _ = docusign
        .envelopes()
        .update_document_visibility(
            "env-fix",
            &DocumentVisibilityList {
                document_visibility: vec![DocumentVisibility {
                    document_id: "1".into(),
                    recipient_id: "1".into(),
                    visible: "true".into(),
                    rights: None,
                }],
            },
        )
        .await
        .expect("multi-recipient visibility PUT");

    let err = docusign
        .envelopes()
        .delete_lock("env-fix", "  ", None)
        .await
        .expect_err("empty lock token must be rejected");
    assert!(matches!(err, DocuSignError::InvalidInput { .. }));

    let _ = docusign
        .envelopes()
        .update_lock(
            "env-fix",
            "tok-lock-1",
            &LockRequest {
                lock_duration_in_seconds: Some("120".into()),
                lock_type: Some("edit".into()),
                ..LockRequest::default()
            },
        )
        .await
        .expect("update_lock with X-DocuSign-Edit");
    docusign
        .envelopes()
        .delete_lock("env-fix", "tok-lock-1", Some("120"))
        .await
        .expect("delete_lock with X-DocuSign-Edit");

    docusign
        .templates()
        .delete_lock("tpl-fix", "tok-tpl-1", Some("120"))
        .await
        .expect("template delete_lock with X-DocuSign-Edit and JSON body");

    let pf = docusign
        .powerforms()
        .list(&ListPowerFormsParams::default())
        .await
        .expect("powerforms list with numeric pagination");
    assert_eq!(pf.result_set_size.as_deref(), Some("0"));
    assert_eq!(pf.total_set_size.as_deref(), Some("0"));

    docusign
        .templates()
        .delete("tpl-del-1")
        .await
        .expect("templates.delete moves to recyclebin");

    http.assert_sent(|req| {
        req.url().ends_with("/envelopes/env-fix/lock")
            && req.headers().get("x-docusign-edit").is_some_and(|v| {
                v.to_str()
                    .is_ok_and(|s| s.contains("tok-lock-1") && s.contains("120"))
            })
    });
    http.assert_sent(|req| {
        req.method().as_str() == "DELETE"
            && req.url().ends_with("/templates/tpl-fix/lock")
            && req
                .headers()
                .get("x-docusign-edit")
                .is_some_and(|v| v.to_str().is_ok_and(|s| s.contains("tok-tpl-1")))
            && std::str::from_utf8(req.body()).is_ok_and(|s| s.contains("lockType"))
    });
    http.assert_sent(|req| {
        req.method().as_str() == "PUT" && req.url().ends_with("/folders/recyclebin")
    });
}

#[laravel::test]
async fn boot_validation_enforces_https_and_sane_limits() {
    let base = DocuSignConfig {
        enabled: true,
        integration_key: Some("11111111-aaaa-bbbb-cccc-000000000001".into()),
        oauth_host: "https://account-d.docusign.com".into(),
        base_path: Some("https://demo.docusign.net/restapi".into()),
        auth_scopes: "signature impersonation".into(),
        webhook_path: "/webhooks/docusign".into(),
        webhook_group: "api".into(),
        webhook_unknown_envelope_status: 200,
        webhook_max_body_bytes: 1024,
        max_document_bytes: 1024,
        receipt_lease_seconds: 60,
        receipt_max_attempts: 3,
        ..DocuSignConfig::default()
    };
    base.validate_for_boot().expect("valid HTTPS config");

    let http_oauth = DocuSignConfig {
        oauth_host: "http://account.docusign.com".into(),
        ..base.clone()
    };
    assert!(http_oauth.validate_for_boot().is_err());

    let http_base = DocuSignConfig {
        base_path: Some("http://demo.docusign.net/restapi".into()),
        ..base.clone()
    };
    assert!(http_base.validate_for_boot().is_err());

    let loopback_ok = DocuSignConfig {
        oauth_host: "http://127.0.0.1:8080".into(),
        base_path: Some("http://localhost:8081/restapi".into()),
        ..base.clone()
    };
    loopback_ok
        .validate_for_boot()
        .expect("loopback HTTP allowed for tests");

    let bad_path = DocuSignConfig {
        webhook_path: "webhooks/docusign".into(),
        ..base.clone()
    };
    assert!(bad_path.validate_for_boot().is_err());

    let zero_lease = DocuSignConfig {
        receipt_lease_seconds: 0,
        ..base.clone()
    };
    assert!(zero_lease.validate_for_boot().is_err());

    let zero_attempts = DocuSignConfig {
        receipt_max_attempts: 0,
        ..base
    };
    assert!(zero_attempts.validate_for_boot().is_err());
}
