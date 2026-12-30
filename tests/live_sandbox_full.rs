//! Expanded live DocuSign demo sandbox test covering the full eSignature REST API v2.1 surface
//! using `.env` + local `docusign_private.pem` (never prints tokens, secrets, URLs, or PII).
//!
//! Uses only synthetic embedded signers (`@example.invalid` + `clientUserId`) so zero emails
//! are sent, collects every `OK` / `SKIP` / `FAIL` across the entire run, and cleans up every
//! temporary template, draft, list, PowerForm, and envelope created.
//!
//! ```shell
//! cargo test --test live_sandbox_full --offline -- --ignored --nocapture
//! ```

mod common;

use laravel::testing::prelude::*;
use laravel_docusign::models::account::UserInfo;
use laravel_docusign::models::bulk_send::{
    BulkSendRequest, BulkSendingCopy, BulkSendingCopyRecipient, BulkSendingList,
};
use laravel_docusign::models::document::{Document, DocumentFieldsInformation};
use laravel_docusign::models::envelope::{
    CustomFields, EnvelopeDefinition, EnvelopeUpdateRequest, LockRequest, NameValue, TemplateRole,
    TextCustomField,
};
use laravel_docusign::models::powerform::{ListPowerFormsParams, PowerForm};
use laravel_docusign::models::recipient::{
    ConsoleViewRequest, CorrectViewRequest, EditViewRequest, RecipientPreviewRequest,
    RecipientViewRequest, Recipients, SenderViewRequest, Signer,
};
use laravel_docusign::models::tabs::{SignHereTab, TabPosition, Tabs, TextTab};
use laravel_docusign::models::template::{
    CompositeTemplate, EnvelopeTemplate, InlineTemplate, ListTemplatesParams, ServerTemplate,
};
use laravel_docusign::security::{
    generate_client_user_id, generate_correlation_ref, generate_transaction_id,
};
use laravel_docusign::{DocuSignClient, DocuSignConfig, DocuSignError};

const MINIMAL_PDF: &[u8] = b"%PDF-1.4\n1 0 obj<</Type/Catalog/Pages 2 0 R>>endobj\n2 0 obj<</Type/Pages/Count 1/Kids[3 0 R]>>endobj\n3 0 obj<</Type/Page/Parent 2 0 R/MediaBox[0 0 612 792]>>endobj\nxref\n0 4\n0000000000 65535 f \n0000000009 00000 n \n0000000058 00000 n \n0000000115 00000 n \ntrailer<</Size 4/Root 1 0 R>>\nstartxref\n182\n%%EOF\n";

fn live_app() -> Application {
    common::configure_live().create()
}

fn is_plan_restricted(err: &DocuSignError) -> bool {
    match err {
        DocuSignError::ApiError {
            status,
            error_code: Some(code),
            ..
        } => {
            *status == 403
                || matches!(
                    code.as_str(),
                    "ACCOUNT_LACKS_PERMISSIONS"
                        | "USER_LACKS_PERMISSIONS"
                        | "FEATURE_NOT_ENABLED"
                        | "PLAN_DOES_NOT_ALLOW"
                        | "POWERFORMS_NOT_ENABLED"
                        | "BULK_SEND_NOT_ENABLED"
                )
        }
        DocuSignError::ApiError { status: 403, .. } => true,
        _ => false,
    }
}

macro_rules! check_or_skip {
    ($results:expr, $label:expr, $expr:expr) => {
        match $expr.await {
            Ok(val) => {
                println!("OK: {}", $label);
                $results.0 += 1;
                Some(val)
            }
            Err(ref err) if is_plan_restricted(err) => {
                println!("SKIP (plan restricted): {} ({:?})", $label, err);
                $results.1 += 1;
                None
            }
            Err(err) => {
                println!("FAIL: {} -> {:?}", $label, err);
                $results.2.push(format!("{}: {:?}", $label, err));
                None
            }
        }
    };
}

#[laravel::test(app = live_app)]
#[ignore = "calls live DocuSign demo sandbox across full eSignature REST v2.1 surface"]
async fn live_sandbox_full_api_verification(app: Application) {
    let mut results: (usize, usize, Vec<String>) = (0, 0, Vec::new());
    let config = app.config().section::<DocuSignConfig>().clone();
    config
        .validate_for_boot()
        .expect("DocuSign config must be valid");
    let client = app.resolve::<DocuSignClient>().await;

    // 1. OAuth JWT + caching + UserInfo
    let token = client
        .oauth()
        .access_token()
        .await
        .expect("access_token failed");
    println!("OK: oauth.access_token (cached)");
    results.0 += 1;

    let user_info: UserInfo = client
        .oauth()
        .get_user_info(&token)
        .await
        .expect("userinfo failed");
    println!(
        "OK: oauth.get_user_info ({} account(s))",
        user_info.accounts.len()
    );
    results.0 += 1;

    // 2. Accounts API
    let _ = check_or_skip!(
        results,
        "accounts.get_information",
        client.accounts().get_information()
    );
    let _ = check_or_skip!(
        results,
        "accounts.get_settings",
        client.accounts().get_settings()
    );
    let _ = check_or_skip!(
        results,
        "accounts.list_signature_providers",
        client.accounts().list_signature_providers()
    );
    let _ = check_or_skip!(
        results,
        "accounts.get_consumer_disclosure(en)",
        client.accounts().get_consumer_disclosure("en")
    );

    // 3. Account Custom Fields, Brands, Folders, Connect, Users, Groups
    let _ = check_or_skip!(
        results,
        "custom_fields.list_account",
        client.custom_fields().list_account()
    );
    let _ = check_or_skip!(results, "brands.list", client.brands().list());
    let _ = check_or_skip!(results, "folders.list", client.folders().list());
    let _ = check_or_skip!(
        results,
        "folders.list_items(draft)",
        client.folders().list_items("draft", Some(0), Some(5))
    );
    let _ = check_or_skip!(
        results,
        "folders.search(all)",
        client
            .folders()
            .search("all", &[("from_date", "2026-01-01")])
    );
    let _ = check_or_skip!(
        results,
        "connect.list_configurations",
        client.connect().list_configurations()
    );
    let _ = check_or_skip!(results, "connect.list_logs", client.connect().list_logs());
    let _ = check_or_skip!(
        results,
        "connect.list_failures",
        client.connect().list_failures()
    );
    let _ = check_or_skip!(results, "users.list", client.users().list(None, Some(5)));
    let _ = check_or_skip!(results, "groups.list", client.groups().list());
    let _ = check_or_skip!(
        results,
        "groups.list_signing_groups",
        client.groups().list_signing_groups()
    );
    let _ = check_or_skip!(
        results,
        "groups.list_permission_profiles",
        client.groups().list_permission_profiles()
    );

    // 4. Draft envelope full sub-resource lifecycle
    let tx_draft = generate_transaction_id();
    let cu_draft = generate_client_user_id();
    if let Some(draft) = check_or_skip!(
        results,
        "envelopes.create (draft)",
        client.envelopes().create(&EnvelopeDefinition {
            status: Some("created".into()),
            email_subject: Some("laravel-docusign full API verify (draft)".into()),
            transaction_id: Some(tx_draft.clone()),
            documents: vec![Document::from_bytes("1", "verify.pdf", "pdf", MINIMAL_PDF)],
            recipients: Some(Recipients {
                signers: vec![Signer {
                    email: "verify-draft@example.invalid".into(),
                    name: "Synthetic Draft Signer".into(),
                    recipient_id: "1".into(),
                    routing_order: Some("1".into()),
                    client_user_id: Some(cu_draft),
                    tabs: Some(Tabs {
                        sign_here_tabs: vec![SignHereTab::at("1", "1", "100", "100")],
                        ..Tabs::default()
                    }),
                    ..Signer::default()
                }],
                ..Recipients::default()
            }),
            ..EnvelopeDefinition::default()
        })
    ) {
        let draft_id = draft.envelope_id.as_str();

        let _ = check_or_skip!(
            results,
            "envelopes.get(include=recipients,documents,custom_fields)",
            client
                .envelopes()
                .get(draft_id, Some("recipients,documents,custom_fields"))
        );
        let _ = check_or_skip!(
            results,
            "envelopes.reconcile_by_transaction_id(draft)",
            client.envelopes().reconcile_by_transaction_id(&tx_draft)
        );
        let _ = check_or_skip!(
            results,
            "envelopes.get_notification_settings",
            client.envelopes().get_notification_settings(draft_id)
        );
        let _ = check_or_skip!(
            results,
            "envelopes.get_document_visibility",
            client.envelopes().get_document_visibility(draft_id, "1")
        );
        let _ = check_or_skip!(results, "documents.list", client.documents().list(draft_id));
        let _ = check_or_skip!(
            results,
            "documents.create_fields",
            client.documents().create_fields(
                draft_id,
                "1",
                &DocumentFieldsInformation {
                    document_fields: vec![NameValue {
                        name: Some("ref".into()),
                        value: Some("synthetic".into()),
                    }],
                },
            )
        );
        let _ = check_or_skip!(
            results,
            "documents.list_fields",
            client.documents().list_fields(draft_id, "1")
        );
        let _ = check_or_skip!(
            results,
            "documents.update_fields",
            client.documents().update_fields(
                draft_id,
                "1",
                &DocumentFieldsInformation {
                    document_fields: vec![NameValue {
                        name: Some("ref".into()),
                        value: Some("synthetic-updated".into()),
                    }],
                },
            )
        );
        let _ = check_or_skip!(
            results,
            "envelopes.update(draft)",
            client.envelopes().update(
                draft_id,
                &EnvelopeUpdateRequest {
                    email_subject: Some("laravel-docusign full API verify (draft updated)".into()),
                    ..EnvelopeUpdateRequest::default()
                },
                false,
                false,
            )
        );
        let _ = check_or_skip!(
            results,
            "documents.get_page_image",
            client
                .documents()
                .get_page_image(draft_id, "1", 1, Some(300))
        );
        let _ = check_or_skip!(
            results,
            "documents.list_attachments",
            client.documents().list_attachments(draft_id)
        );
        let _ = check_or_skip!(
            results,
            "recipients.list(include_tabs=true)",
            client.recipients().list(draft_id, true)
        );
        let _ = check_or_skip!(results, "tabs.list", client.tabs().list(draft_id, "1"));
        if let Some(created_tabs) = check_or_skip!(
            results,
            "tabs.create",
            client.tabs().create(
                draft_id,
                "1",
                &Tabs {
                    text_tabs: vec![TextTab {
                        position: TabPosition {
                            document_id: Some("1".into()),
                            page_number: Some("1".into()),
                            tab_label: Some("verify_note".into()),
                            x_position: Some("200".into()),
                            y_position: Some("200".into()),
                            ..TabPosition::default()
                        },
                        value: Some("initial".into()),
                        ..TextTab::default()
                    }],
                    ..Tabs::default()
                },
            )
        ) && let Some(tab_id) = created_tabs
            .text_tabs
            .first()
            .and_then(|t| t.position.tab_id.as_deref())
        {
            let _ = check_or_skip!(
                results,
                "tabs.update",
                client.tabs().update(
                    draft_id,
                    "1",
                    &Tabs {
                        text_tabs: vec![TextTab {
                            position: TabPosition {
                                tab_id: Some(tab_id.to_owned()),
                                document_id: Some("1".into()),
                                page_number: Some("1".into()),
                                tab_label: Some("verify_note".into()),
                                x_position: Some("200".into()),
                                y_position: Some("200".into()),
                                ..TabPosition::default()
                            },
                            value: Some("updated".into()),
                            ..TextTab::default()
                        }],
                        ..Tabs::default()
                    },
                )
            );
            let _ = check_or_skip!(
                results,
                "tabs.delete",
                client.tabs().delete(
                    draft_id,
                    "1",
                    &Tabs {
                        text_tabs: vec![TextTab {
                            position: TabPosition {
                                tab_id: Some(tab_id.to_owned()),
                                ..TabPosition::default()
                            },
                            ..TextTab::default()
                        }],
                        ..Tabs::default()
                    },
                )
            );
        }
        let created_cf = check_or_skip!(
            results,
            "custom_fields.create_envelope",
            client.custom_fields().create_envelope(
                draft_id,
                &CustomFields {
                    text_custom_fields: vec![TextCustomField {
                        name: "external_correlation_ref".into(),
                        value: Some(generate_correlation_ref("ds")),
                        show: Some("false".into()),
                        ..TextCustomField::default()
                    }],
                    ..CustomFields::default()
                },
            )
        );
        let _ = check_or_skip!(
            results,
            "custom_fields.list_envelope",
            client.custom_fields().list_envelope(draft_id)
        );
        if let Some(cf) = created_cf.as_ref()
            && let Some(field) = cf.text_custom_fields.first()
            && let Some(field_id) = field.field_id.as_deref()
        {
            let _ = check_or_skip!(
                results,
                "custom_fields.update_envelope",
                client.custom_fields().update_envelope(
                    draft_id,
                    &CustomFields {
                        text_custom_fields: vec![TextCustomField {
                            field_id: Some(field_id.to_owned()),
                            name: field.name.clone(),
                            value: Some(generate_correlation_ref("ds")),
                            show: Some("false".into()),
                            ..TextCustomField::default()
                        }],
                        ..CustomFields::default()
                    },
                )
            );
            let _ = check_or_skip!(
                results,
                "custom_fields.delete_envelope",
                client.custom_fields().delete_envelope(
                    draft_id,
                    &CustomFields {
                        text_custom_fields: vec![TextCustomField {
                            field_id: Some(field_id.to_owned()),
                            name: field.name.clone(),
                            ..TextCustomField::default()
                        }],
                        ..CustomFields::default()
                    },
                )
            );
        }
        let created_lock = check_or_skip!(
            results,
            "envelopes.create_lock",
            client.envelopes().create_lock(
                draft_id,
                &LockRequest {
                    lock_duration_in_seconds: Some("60".into()),
                    lock_type: Some("edit".into()),
                    locked_by_app: Some("laravel-docusign-verify".into()),
                    ..LockRequest::default()
                },
            )
        );
        let _ = check_or_skip!(
            results,
            "envelopes.get_lock",
            client.envelopes().get_lock(draft_id)
        );
        if let Some(lock_info) = created_lock.as_ref()
            && let Some(token) = lock_info.lock_token.as_deref()
        {
            let _ = check_or_skip!(
                results,
                "envelopes.update_lock",
                client.envelopes().update_lock(
                    draft_id,
                    token,
                    &LockRequest {
                        lock_duration_in_seconds: Some("120".into()),
                        lock_type: Some("edit".into()),
                        locked_by_app: Some("laravel-docusign-verify".into()),
                        ..LockRequest::default()
                    },
                )
            );
            let _ = check_or_skip!(
                results,
                "envelopes.delete_lock",
                client.envelopes().delete_lock(draft_id, token, Some("120"))
            );
        }
        if let Some(view) = check_or_skip!(
            results,
            "views.create_sender_view",
            client.views().create_sender_view(
                draft_id,
                &SenderViewRequest {
                    return_url: "https://example.invalid/done".into(),
                    ..SenderViewRequest::default()
                },
            )
        ) {
            assert!(format!("{view:?}").contains("REDACTED"));
        }
        if let Some(view) = check_or_skip!(
            results,
            "views.create_recipient_preview",
            client.views().create_recipient_preview(
                draft_id,
                &RecipientPreviewRequest {
                    recipient_id: Some("1".into()),
                    return_url: Some("https://example.invalid/done".into()),
                    authentication_method: Some("password".into()),
                    ..RecipientPreviewRequest::default()
                },
            )
        ) {
            assert!(format!("{view:?}").contains("REDACTED"));
        }
        let _ = check_or_skip!(
            results,
            "envelopes.delete_to_recyclebin(draft)",
            client.envelopes().delete_to_recyclebin(draft_id)
        );
    }

    // 5. Sent embedded envelope (zero emails sent) -> all embedded views -> downloads -> void
    let tx_sent = generate_transaction_id();
    let cu_sent = generate_client_user_id();
    if let Some(sent) = check_or_skip!(
        results,
        "envelopes.create (sent embedded)",
        client.envelopes().create(&EnvelopeDefinition {
            status: Some("sent".into()),
            email_subject: Some("laravel-docusign full API verify (sent embedded)".into()),
            transaction_id: Some(tx_sent.clone()),
            documents: vec![Document::from_bytes("1", "verify.pdf", "pdf", MINIMAL_PDF)],
            recipients: Some(Recipients {
                signers: vec![Signer {
                    email: "verify-sent@example.invalid".into(),
                    name: "Synthetic Sent Signer".into(),
                    recipient_id: "1".into(),
                    routing_order: Some("1".into()),
                    client_user_id: Some(cu_sent.clone()),
                    tabs: Some(Tabs {
                        sign_here_tabs: vec![SignHereTab::at("1", "1", "100", "100")],
                        ..Tabs::default()
                    }),
                    ..Signer::default()
                }],
                ..Recipients::default()
            }),
            ..EnvelopeDefinition::default()
        })
    ) {
        let sent_id = sent.envelope_id.as_str();

        if let Some(url) = check_or_skip!(
            results,
            "views.create_recipient_view",
            client.views().create_recipient_view(
                sent_id,
                &RecipientViewRequest {
                    return_url: "https://example.invalid/signed".into(),
                    authentication_method: "password".into(),
                    email: "verify-sent@example.invalid".into(),
                    user_name: "Synthetic Sent Signer".into(),
                    client_user_id: Some(cu_sent),
                    ..RecipientViewRequest::default()
                },
            )
        ) {
            assert!(format!("{url:?}").contains("REDACTED"));
            assert!(url.expose_url().starts_with("https://"));
        }
        if let Some(url) = check_or_skip!(
            results,
            "views.create_correct_view",
            client.views().create_correct_view(
                sent_id,
                &CorrectViewRequest {
                    return_url: "https://example.invalid/corrected".into(),
                    ..CorrectViewRequest::default()
                },
            )
        ) {
            assert!(format!("{url:?}").contains("REDACTED"));
        }
        if let Some(url) = check_or_skip!(
            results,
            "views.create_console_view",
            client.views().create_console_view(&ConsoleViewRequest {
                envelope_id: Some(sent_id.into()),
                return_url: Some("https://example.invalid/console".into()),
            })
        ) {
            assert!(format!("{url:?}").contains("REDACTED"));
        }
        let _ = check_or_skip!(
            results,
            "envelopes.get_audit_events",
            client.envelopes().get_audit_events(sent_id)
        );
        let _ = check_or_skip!(
            results,
            "envelopes.get_form_data",
            client.envelopes().get_form_data(sent_id)
        );
        if let Some(bundle) = check_or_skip!(
            results,
            "documents.download_completed_bundle",
            client.documents().download_completed_bundle(sent_id)
        ) {
            assert!(bundle.combined_pdf.bytes.starts_with(b"%PDF-"));
            assert!(bundle.certificate_pdf.bytes.starts_with(b"%PDF-"));
        }
        let _ = check_or_skip!(
            results,
            "documents.download_archive",
            client.documents().download_archive(sent_id)
        );
        let _ = check_or_skip!(
            results,
            "envelopes.void",
            client
                .envelopes()
                .void(sent_id, "Full live API verification cleanup")
        );
    }

    // 6. Templates CRUD + envelope from template + composite template + cleanup
    if let Some(tpl_summary) = check_or_skip!(
        results,
        "templates.create",
        client.templates().create(&EnvelopeTemplate {
            name: Some("laravel-docusign-temp-verify".into()),
            description: Some("Temporary verification template".into()),
            email_subject: Some("Template verify".into()),
            documents: vec![Document::from_bytes("1", "tpl.pdf", "pdf", MINIMAL_PDF)],
            recipients: Some(Recipients {
                signers: vec![Signer {
                    email: "".into(),
                    name: "".into(),
                    recipient_id: "1".into(),
                    routing_order: Some("1".into()),
                    role_name: Some("Signer".into()),
                    tabs: Some(Tabs {
                        sign_here_tabs: vec![SignHereTab::at("1", "1", "100", "100")],
                        ..Tabs::default()
                    }),
                    ..Signer::default()
                }],
                ..Recipients::default()
            }),
            ..EnvelopeTemplate::default()
        })
    ) && let Some(tpl_id) = tpl_summary.template_id.as_deref()
    {
        let _ = check_or_skip!(
            results,
            "templates.list",
            client.templates().list(&ListTemplatesParams {
                count: Some(5),
                ..ListTemplatesParams::default()
            })
        );
        let _ = check_or_skip!(
            results,
            "templates.get",
            client.templates().get(tpl_id, Some("recipients,documents"))
        );
        let _ = check_or_skip!(
            results,
            "templates.list_documents",
            client.templates().list_documents(tpl_id)
        );
        let _ = check_or_skip!(
            results,
            "templates.list_recipients",
            client.templates().list_recipients(tpl_id, true)
        );
        let _ = check_or_skip!(
            results,
            "templates.update",
            client.templates().update(
                tpl_id,
                &EnvelopeTemplate {
                    description: Some("Temporary verification template (updated)".into()),
                    ..EnvelopeTemplate::default()
                },
            )
        );
        let tpl_lock = check_or_skip!(
            results,
            "templates.create_lock",
            client.templates().create_lock(
                tpl_id,
                &LockRequest {
                    lock_duration_in_seconds: Some("60".into()),
                    lock_type: Some("edit".into()),
                    locked_by_app: Some("laravel-docusign-verify".into()),
                    ..LockRequest::default()
                },
            )
        );
        let _ = check_or_skip!(
            results,
            "templates.get_lock",
            client.templates().get_lock(tpl_id)
        );
        if let Some(lock_info) = tpl_lock.as_ref()
            && let Some(token) = lock_info.lock_token.as_deref()
        {
            let _ = check_or_skip!(
                results,
                "templates.update_lock",
                client.templates().update_lock(
                    tpl_id,
                    token,
                    &LockRequest {
                        lock_duration_in_seconds: Some("120".into()),
                        lock_type: Some("edit".into()),
                        locked_by_app: Some("laravel-docusign-verify".into()),
                        ..LockRequest::default()
                    },
                )
            );
            let _ = check_or_skip!(
                results,
                "templates.delete_lock",
                client.templates().delete_lock(tpl_id, token, Some("120"))
            );
        }
        if let Some(view) = check_or_skip!(
            results,
            "views.create_template_edit_view",
            client.views().create_template_edit_view(
                tpl_id,
                &EditViewRequest {
                    return_url: "https://example.invalid/tpl".into(),
                },
            )
        ) {
            assert!(format!("{view:?}").contains("REDACTED"));
        }
        if let Some(env_tpl) = check_or_skip!(
            results,
            "templates.create_envelope_from_template(draft)",
            client.templates().create_envelope_from_template(
                tpl_id,
                vec![TemplateRole {
                    role_name: "Signer".into(),
                    name: "Synthetic Tpl Signer".into(),
                    email: "verify-tpl@example.invalid".into(),
                    client_user_id: Some(generate_client_user_id()),
                    ..TemplateRole::default()
                }],
                "created",
                Some("Temp template envelope"),
                Some(&generate_transaction_id()),
            )
        ) {
            let _ = client
                .envelopes()
                .delete_to_recyclebin(&env_tpl.envelope_id)
                .await;
        }
        if let Some(env_comp) = check_or_skip!(
            results,
            "templates.create_envelope_from_composite_templates(draft)",
            client.templates().create_envelope_from_composite_templates(
                vec![CompositeTemplate {
                    composite_template_id: Some("1".into()),
                    server_templates: vec![ServerTemplate {
                        sequence: "1".into(),
                        template_id: tpl_id.to_owned(),
                    }],
                    inline_templates: vec![InlineTemplate {
                        sequence: "2".into(),
                        recipients: Some(Recipients {
                            signers: vec![Signer {
                                email: "verify-comp@example.invalid".into(),
                                name: "Synthetic Comp Signer".into(),
                                recipient_id: "1".into(),
                                routing_order: Some("1".into()),
                                role_name: Some("Signer".into()),
                                client_user_id: Some(generate_client_user_id()),
                                ..Signer::default()
                            }],
                            ..Recipients::default()
                        }),
                        ..InlineTemplate::default()
                    }],
                    ..CompositeTemplate::default()
                }],
                "created",
                Some("Temp composite envelope"),
                Some(&generate_transaction_id()),
            )
        ) {
            let _ = client
                .envelopes()
                .delete_to_recyclebin(&env_comp.envelope_id)
                .await;
        }

        // 7. Bulk Send v2 (list CRUD + test_send only; no emails sent!)
        if let Some(list) = check_or_skip!(
            results,
            "bulk_send.create_sending_list",
            client.bulk_send().create_sending_list(&BulkSendingList {
                name: "laravel-docusign-temp-list".into(),
                bulk_copies: vec![BulkSendingCopy {
                    recipients: vec![BulkSendingCopyRecipient {
                        role_name: "Signer".into(),
                        name: "Synthetic Bulk Signer".into(),
                        email: "verify-bulk@example.invalid".into(),
                        ..BulkSendingCopyRecipient::default()
                    }],
                    ..BulkSendingCopy::default()
                }],
                ..BulkSendingList::default()
            })
        ) && let Some(list_id) = list.list_id.as_deref()
        {
            let _ = check_or_skip!(
                results,
                "bulk_send.get_sending_list",
                client.bulk_send().get_sending_list(list_id)
            );
            let _ = check_or_skip!(
                results,
                "bulk_send.list_sending_lists",
                client.bulk_send().list_sending_lists()
            );
            let _ = check_or_skip!(
                results,
                "bulk_send.test_send",
                client.bulk_send().test_send(
                    list_id,
                    &BulkSendRequest {
                        envelope_or_template_id: tpl_id.to_owned(),
                        batch_name: Some("dry-run-verify".into()),
                    },
                )
            );
            let _ = check_or_skip!(
                results,
                "bulk_send.list_batches",
                client.bulk_send().list_batches()
            );
            let _ = check_or_skip!(
                results,
                "bulk_send.delete_sending_list",
                client.bulk_send().delete_sending_list(list_id)
            );
        }

        // 8. PowerForms CRUD (list/senders + optional create/delete)
        let _ = check_or_skip!(
            results,
            "powerforms.list",
            client.powerforms().list(&ListPowerFormsParams::default())
        );
        let _ = check_or_skip!(
            results,
            "powerforms.list_senders",
            client.powerforms().list_senders()
        );
        if let Some(pf) = check_or_skip!(
            results,
            "powerforms.create",
            client.powerforms().create(&PowerForm {
                template_id: Some(tpl_id.to_owned()),
                name: Some("laravel-docusign-temp-pf".into()),
                signing_mode: Some("email".into()),
                email_subject: Some("Temp PowerForm".into()),
                ..PowerForm::default()
            })
        ) && let Some(pf_id) = pf.power_form_id.as_deref()
        {
            let _ = check_or_skip!(results, "powerforms.get", client.powerforms().get(pf_id));
            let _ = check_or_skip!(
                results,
                "powerforms.delete",
                client.powerforms().delete(pf_id)
            );
        }

        let _ = check_or_skip!(
            results,
            "templates.delete",
            client.templates().delete(tpl_id)
        );
    }

    // Clean up any orphaned temp verification templates from prior failed runs.
    if let Ok(existing) = client
        .templates()
        .list(&ListTemplatesParams {
            search_text: Some("laravel-docusign-temp-verify".into()),
            count: Some(20),
            ..ListTemplatesParams::default()
        })
        .await
    {
        for tpl in existing.envelope_templates {
            if tpl.name.as_deref() == Some("laravel-docusign-temp-verify")
                && let Some(id) = tpl.template_id.as_deref()
            {
                let _ = client.templates().delete(id).await;
                println!("CLEANUP: deleted leftover template {}", id);
            }
        }
    }

    println!(
        "SUMMARY: {} OK, {} SKIP (plan restricted), {} FAIL",
        results.0,
        results.1,
        results.2.len()
    );
    assert!(
        results.2.is_empty(),
        "Live sandbox failures:\n{}",
        results.2.join("\n")
    );
}
