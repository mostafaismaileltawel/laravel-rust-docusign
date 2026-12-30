//! Ignored live DocuSign demo/sandbox integration test.
//!
//! Run explicitly (requires network access, one-time JWT consent, and a valid RSA private key
//! configured via `DOCUSIGN_RSA_PRIVATE_KEY_PATH` or `DOCUSIGN_RSA_PRIVATE_KEY` in `.env`):
//!
//! ```shell
//! cargo test --test live_sandbox -- --ignored --nocapture
//! ```
//!
//! Never prints access tokens, private keys, or personal data.

mod common;

use laravel::testing::prelude::*;
use laravel_docusign::models::document::Document;
use laravel_docusign::models::envelope::EnvelopeDefinition;
use laravel_docusign::models::lifecycle::AttemptState;
use laravel_docusign::models::recipient::{Recipients, Signer};
use laravel_docusign::models::tabs::{SignHereTab, Tabs};
use laravel_docusign::models::template::ListTemplatesParams;
use laravel_docusign::security::{generate_client_user_id, generate_transaction_id};
use laravel_docusign::{DocuSignClient, DocuSignConfig, DocuSignError};

fn live_app() -> Application {
    common::configure_live().create()
}

/// Minimal valid 1-page PDF used for optional draft envelope smoke test.
const MINIMAL_PDF: &[u8] = b"%PDF-1.4\n1 0 obj<</Type/Catalog/Pages 2 0 R>>endobj\n2 0 obj<</Type/Pages/Count 1/Kids[3 0 R]>>endobj\n3 0 obj<</Type/Page/Parent 2 0 R/MediaBox[0 0 612 792]>>endobj\nxref\n0 4\n0000000000 65535 f \n0000000009 00000 n \n0000000058 00000 n \n0000000115 00000 n \ntrailer<</Size 4/Root 1 0 R>>\nstartxref\n182\n%%EOF\n";

#[laravel::test(app = live_app)]
#[ignore = "calls live DocuSign demo sandbox; requires RSA private key and consent"]
async fn live_sandbox_smoke_test(app: Application) {
    let config = app.config().section::<DocuSignConfig>().clone();
    config
        .validate_for_boot()
        .expect("DocuSign config must be valid for live sandbox test");

    let client = app.resolve::<DocuSignClient>().await;

    // 1. OAuth JWT User Grant (via cached access_token path — reuses token across all API calls)
    let token = match client.oauth().access_token().await {
        Ok(tok) => tok,
        Err(DocuSignError::ConsentRequired { consent_url }) => {
            panic!("Grant one-time consent in your browser first:\n{consent_url}");
        }
        Err(err) => panic!("JWT token request failed: {err:?}"),
    };
    println!("OK: JWT access token acquired & cached");

    // 2. UserInfo & Account Resolution
    let user_info = client
        .oauth()
        .get_user_info(&token)
        .await
        .expect("userinfo should succeed");
    println!(
        "OK: /oauth/userinfo returned {} account(s)",
        user_info.accounts.len()
    );

    let resolved = client
        .oauth()
        .resolve_account(&token)
        .await
        .expect("account resolution should succeed");
    println!("OK: resolved account base_path={}", resolved.base_path);

    // 3. Read-only eSignature v2.1 API checks
    let account = client
        .accounts()
        .get_information()
        .await
        .expect("accounts.get_information should succeed");
    println!(
        "OK: account_name_present={} plan_name={:?}",
        account.account_name.is_some(),
        account.plan_name
    );

    let templates = client
        .templates()
        .list(&ListTemplatesParams {
            count: Some(5),
            ..ListTemplatesParams::default()
        })
        .await
        .expect("templates.list should succeed");
    println!(
        "OK: templates.list returned {} item(s)",
        templates.envelope_templates.len()
    );

    let folders = client
        .folders()
        .list()
        .await
        .expect("folders.list should succeed");
    println!(
        "OK: folders.list returned {} folder(s)",
        folders.folders.len()
    );

    match client.brands().list().await {
        Ok(brands) => {
            println!("OK: brands.list returned {} brand(s)", brands.brands.len());
        }
        Err(DocuSignError::ApiError {
            error_code: Some(code),
            ..
        }) if code == "ACCOUNT_LACKS_PERMISSIONS" => {
            println!("SKIP: brands.list not enabled on this DocuSign plan ({code})");
        }
        Err(err) => panic!("brands.list failed unexpectedly: {err:?}"),
    }

    // 4. Optional draft envelope roundtrip (creates draft, checks transactionId lookup, lists docs/recipients, moves to recyclebin)
    if std::env::var("DOCUSIGN_LIVE_TEST_DRAFT").as_deref() == Ok("true") {
        let tx_id = generate_transaction_id();
        let client_user_id = generate_client_user_id();
        let definition = EnvelopeDefinition {
            status: Some("created".into()),
            email_subject: Some("laravel-docusign sandbox smoke test (draft)".into()),
            transaction_id: Some(tx_id.clone()),
            documents: vec![Document::from_bytes("1", "smoke.pdf", "pdf", MINIMAL_PDF)],
            recipients: Some(Recipients {
                signers: vec![Signer {
                    email: "sandbox-smoke@example.invalid".into(),
                    name: "Sandbox Smoke Signer".into(),
                    recipient_id: "1".into(),
                    routing_order: Some("1".into()),
                    client_user_id: Some(client_user_id),
                    tabs: Some(Tabs {
                        sign_here_tabs: vec![SignHereTab::at("1", "1", "100", "100")],
                        ..Tabs::default()
                    }),
                    ..Signer::default()
                }],
                ..Recipients::default()
            }),
            ..EnvelopeDefinition::default()
        };

        let created = client
            .envelopes()
            .create(&definition)
            .await
            .expect("draft envelope creation should succeed");
        println!("OK: draft envelope created (status={:?})", created.status);

        let fetched = client
            .envelopes()
            .get(&created.envelope_id, None)
            .await
            .expect("draft envelope get should succeed");
        assert_eq!(fetched.status.as_deref(), Some("created"));

        let docs = client
            .documents()
            .list(&created.envelope_id)
            .await
            .expect("documents.list should succeed");
        println!(
            "OK: documents.list returned {} document(s)",
            docs.envelope_documents.len()
        );

        let recs = client
            .recipients()
            .list(&created.envelope_id, true)
            .await
            .expect("recipients.list should succeed");
        println!(
            "OK: recipients.list returned {} signer(s)",
            recs.signers.len()
        );

        let reconciled = client
            .envelopes()
            .reconcile_by_transaction_id(&tx_id)
            .await
            .expect("reconcile_by_transaction_id should succeed");
        assert_eq!(
            reconciled.as_ref().and_then(|e| e.envelope_id.as_deref()),
            Some(created.envelope_id.as_str())
        );
        println!("OK: reconcile_by_transaction_id matched draft envelope");

        // Confirm status mapping helper works cleanly without mutating real signers.
        assert_eq!(
            AttemptState::from_vendor_status("completed"),
            Some(AttemptState::SigningCompleted)
        );

        let _ = client
            .envelopes()
            .delete_to_recyclebin(&created.envelope_id)
            .await
            .expect("moving draft envelope to recyclebin should succeed");
        println!("OK: draft envelope cleaned up to recyclebin");
    }

    // 5. Optional full sent-envelope lifecycle (embedded signer -> zero emails sent -> view URL -> PDF/cert download -> audit -> void)
    if std::env::var("DOCUSIGN_LIVE_TEST_SENT").as_deref() == Ok("true") {
        use laravel_docusign::models::envelope::{CustomFields, TextCustomField};
        use laravel_docusign::models::recipient::RecipientViewRequest;
        use laravel_docusign::security::generate_correlation_ref;

        let tx_id = generate_transaction_id();
        let client_user_id = generate_client_user_id();
        let corr_ref = generate_correlation_ref("ds");
        let signer_email = "sandbox-embedded@example.invalid";
        let signer_name = "Synthetic Embedded Signer";

        let definition = EnvelopeDefinition {
            status: Some("sent".into()),
            email_subject: Some("laravel-docusign live sent verification".into()),
            transaction_id: Some(tx_id.clone()),
            documents: vec![Document::from_bytes("1", "verify.pdf", "pdf", MINIMAL_PDF)],
            custom_fields: Some(CustomFields {
                text_custom_fields: vec![TextCustomField {
                    name: "external_correlation_ref".into(),
                    value: Some(corr_ref),
                    show: Some("false".into()),
                    ..TextCustomField::default()
                }],
                ..CustomFields::default()
            }),
            recipients: Some(Recipients {
                signers: vec![Signer {
                    email: signer_email.into(),
                    name: signer_name.into(),
                    recipient_id: "1".into(),
                    routing_order: Some("1".into()),
                    client_user_id: Some(client_user_id.clone()),
                    tabs: Some(Tabs {
                        sign_here_tabs: vec![SignHereTab::at("1", "1", "100", "100")],
                        ..Tabs::default()
                    }),
                    ..Signer::default()
                }],
                ..Recipients::default()
            }),
            ..EnvelopeDefinition::default()
        };

        let created = client
            .envelopes()
            .create(&definition)
            .await
            .expect("sent envelope creation should succeed");
        println!(
            "OK: sent embedded envelope created (status={:?})",
            created.status
        );

        let signing_url = client
            .views()
            .create_recipient_view(
                &created.envelope_id,
                &RecipientViewRequest {
                    return_url: "https://example.invalid/signed".into(),
                    authentication_method: "password".into(),
                    email: signer_email.into(),
                    user_name: signer_name.into(),
                    client_user_id: Some(client_user_id),
                    ..RecipientViewRequest::default()
                },
            )
            .await
            .expect("embedded recipient view URL should succeed");
        let redacted = format!("{signing_url:?}");
        assert!(redacted.contains("REDACTED"));
        assert!(signing_url.expose_url().starts_with("https://"));
        println!("OK: embedded signing URL generated & redacted in Debug");

        let reconciled = client
            .envelopes()
            .reconcile_by_transaction_id(&tx_id)
            .await
            .expect("reconcile sent envelope");
        assert_eq!(
            reconciled.as_ref().and_then(|e| e.envelope_id.as_deref()),
            Some(created.envelope_id.as_str())
        );
        println!("OK: reconcile_by_transaction_id matched sent envelope");

        let audit = client
            .envelopes()
            .get_audit_events(&created.envelope_id)
            .await
            .expect("audit events");
        println!(
            "OK: envelopes.get_audit_events returned {} event(s)",
            audit.audit_events.len()
        );

        let form_data = client
            .envelopes()
            .get_form_data(&created.envelope_id)
            .await
            .expect("form data");
        assert_eq!(form_data.status.as_deref(), Some("sent"));
        println!("OK: envelopes.get_form_data succeeded");

        let bundle = client
            .documents()
            .download_completed_bundle(&created.envelope_id)
            .await
            .expect("download combined + certificate PDFs");
        assert!(bundle.combined_pdf.bytes.starts_with(b"%PDF-"));
        assert!(bundle.certificate_pdf.bytes.starts_with(b"%PDF-"));
        println!(
            "OK: streaming downloads verified (combined={}B, cert={}B)",
            bundle.combined_pdf.bytes.len(),
            bundle.certificate_pdf.bytes.len()
        );

        client
            .envelopes()
            .void(&created.envelope_id, "Production verification cleanup")
            .await
            .expect("void sent envelope");
        let after_void = client
            .envelopes()
            .get(&created.envelope_id, None)
            .await
            .expect("get after void");
        assert_eq!(after_void.status.as_deref(), Some("voided"));
        println!("OK: sent envelope voided & verified status=voided");
    }
}
