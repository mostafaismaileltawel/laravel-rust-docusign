//! Console commands registered by `DocuSignServiceProvider`.

use std::path::PathBuf;

use laravel::config::Section;
use laravel::console::{Console, command};
use laravel::container::Inject;

use crate::client::DocuSignClient;
use crate::config::DocuSignConfig;
use crate::webhooks::hmac::compute_signature;

/// Verify DocuSign configuration, private key loadability, and optionally perform a live OAuth handshake.
#[command("docusign:verify")]
pub async fn verify(
    /// Perform a live JWT token + `/oauth/userinfo` handshake against DocuSign.
    #[arg(long)]
    live: bool,
    config: Section<DocuSignConfig>,
    client: Inject<DocuSignClient>,
    console: &mut Console,
) -> laravel::Result<u8> {
    console.info(format!("DocuSign API enabled: {}", config.enabled));
    console.info(format!("OAuth host: {}", config.oauth_host));
    console.info(format!(
        "Webhook enabled: {} (path: {}, group: {}, hmac_keys: {})",
        config.webhook_enabled,
        config.webhook_path,
        config.webhook_group,
        config.hmac_keys().len()
    ));

    if let Err(err) = config.validate_for_boot() {
        console.error(err.to_string());
        return Ok(1);
    }

    if !config.log_safe_mode {
        console.warn(
            "DOCUSIGN_LOG_SAFE_MODE=false; upstream error messages may include echoed recipient data.",
        );
    }

    if config.oauth_host.contains("account-d.docusign.com") {
        console.info("Environment hint: targeting DocuSign DEMO sandbox.");
    } else if config.oauth_host.contains("account.docusign.com") {
        console.info("Environment hint: targeting DocuSign PRODUCTION.");
    }

    let hmac_keys = config.hmac_keys();
    if config.webhook_enabled && hmac_keys.iter().any(|k| k.len() < 32) {
        console.warn(
            "At least one DOCUSIGN_CONNECT_HMAC_KEYS secret is shorter than 32 bytes; use high-entropy DocuSign Connect keys.",
        );
    }

    #[cfg(feature = "database")]
    if config.webhook_enabled {
        match laravel::crypt::encrypt_string("docusign-verify-probe")
            .and_then(|cipher| laravel::crypt::decrypt_string(&cipher))
        {
            Ok(plain) if plain == "docusign-verify-probe" => {
                console.success("APP_KEY encryption round-trip verified for receipt outbox.");
            }
            Ok(_) => {
                console.error("APP_KEY encryption round-trip returned unexpected plaintext.");
                return Ok(1);
            }
            Err(_) => {
                console.error(
                    "APP_KEY encryption round-trip failed; configure a valid APP_KEY before enabling webhooks.",
                );
                return Ok(1);
            }
        }
    }

    if config.enabled {
        match config.resolve_private_key_pem().await {
            Ok(bytes) => {
                if jsonwebtoken::EncodingKey::from_rsa_pem(&bytes).is_err() {
                    console.error("RSA private key file loaded, but PEM parsing failed.");
                    return Ok(1);
                }
                console.success(format!(
                    "RSA private key loaded and parsed ({} bytes).",
                    bytes.len()
                ));
            }
            Err(err) => {
                console.error(err.to_string());
                return Ok(1);
            }
        }
    }

    if live {
        if !config.enabled {
            console.error("Cannot run --live check while DOCUSIGN_API_ENABLED=false.");
            return Ok(1);
        }

        match client.oauth().request_jwt_token().await {
            Ok(token) => {
                console.success(format!(
                    "JWT token acquired (expires_in={}s).",
                    token.expires_in
                ));
                let access = token.access_token();
                match client.oauth().get_user_info(&access).await {
                    Ok(info) => {
                        console.success(format!(
                            "UserInfo resolved: {} account(s) accessible.",
                            info.accounts.len()
                        ));
                    }
                    Err(err) => {
                        console.error(err.to_string());
                        return Ok(1);
                    }
                }
            }
            Err(err) => {
                console.error(err.to_string());
                return Ok(1);
            }
        }
    }

    Ok(0)
}

/// Print DocuSign integration status and (when database is enabled) queue/attempt/receipt counts.
#[command("docusign:status")]
pub async fn status(config: Section<DocuSignConfig>, console: &mut Console) -> laravel::Result<u8> {
    console.line(format!("api_enabled={}", config.enabled));
    console.line(format!("webhook_enabled={}", config.webhook_enabled));
    console.line(format!("webhook_path={}", config.webhook_path));
    console.line(format!("webhook_group={}", config.webhook_group));
    console.line(format!("hmac_key_count={}", config.hmac_keys().len()));

    #[cfg(feature = "database")]
    {
        let counts = crate::store::status_counts().await?;
        console.line(format!(
            "attempts: pending_dispatch={} dispatch_unknown={} in_flight={} signing_completed={}",
            counts.attempts_pending_dispatch,
            counts.attempts_dispatch_unknown,
            counts.attempts_in_flight,
            counts.attempts_signing_completed
        ));
        console.line(format!(
            "receipts: pending_enqueue={} processing={} unresolved={} failed={}",
            counts.receipts_pending_enqueue,
            counts.receipts_processing,
            counts.receipts_unresolved,
            counts.receipts_failed
        ));
    }

    Ok(0)
}

/// Compute an `X-DocuSign-Signature-1` header value for local webhook testing.
#[command("docusign:webhook:sign")]
pub async fn sign_webhook(
    /// Path to the raw JSON payload file.
    payload_path: PathBuf,
    /// Optional explicit secret (defaults to the first key in `DOCUSIGN_CONNECT_HMAC_KEYS`).
    #[arg(long)]
    secret: Option<String>,
    config: Section<DocuSignConfig>,
    console: &mut Console,
) -> laravel::Result<u8> {
    let raw = tokio::fs::read(&payload_path).await?;
    let key = match secret {
        Some(s) => s,
        None => match config.hmac_keys().into_iter().next() {
            Some(first) => first,
            None => {
                console.error(
                    "No HMAC secret supplied. Pass --secret or set DOCUSIGN_CONNECT_HMAC_KEYS.",
                );
                return Ok(1);
            }
        },
    };

    console.line(compute_signature(&raw, &key));
    Ok(0)
}

/// Sweep stale webhook receipts (`pending_enqueue`, expired `processing` leases, and optionally `unresolved`).
#[cfg(feature = "database")]
#[command("docusign:receipts:sweep")]
pub async fn sweep_receipts(
    /// Also try matching `unresolved` receipts against newly committed envelope attempts.
    #[arg(long)]
    resolve_unresolved: bool,
    /// Report what would be swept without modifying database rows or enqueueing jobs.
    #[arg(long)]
    dry_run: bool,
    config: Section<DocuSignConfig>,
    console: &mut Console,
) -> laravel::Result<u8> {
    let report = crate::store::sweep_stale_receipts(
        config.receipt_lease_seconds,
        config.receipt_max_attempts,
        resolve_unresolved,
        dry_run,
    )
    .await?;

    if !dry_run {
        for receipt_id in &report.ready_to_enqueue {
            let _ = crate::jobs::ProcessDocuSignWebhookJob {
                receipt_id: *receipt_id,
            }
            .dispatch()
            .on_queue(config.webhook_queue.clone())
            .await;
        }
    }

    console.success(format!("Sweep complete: {report}"));
    Ok(0)
}

/// Reconcile `dispatch_unknown` attempts via `transaction_ids` (and optionally poll active envelopes).
#[cfg(feature = "database")]
#[command("docusign:reconcile")]
pub async fn reconcile(
    /// Also poll non-terminal `sent` / `delivered` envelopes via DocuSign GET (optional safety net).
    #[arg(long)]
    poll_active: bool,
    config: Section<DocuSignConfig>,
    client: Inject<DocuSignClient>,
    console: &mut Console,
) -> laravel::Result<u8> {
    if !config.enabled {
        console.error("DOCUSIGN_API_ENABLED is false; reconciliation skipped.");
        return Ok(1);
    }

    let unknown = crate::store::list_unknown_attempts().await?;
    let mut reconciled = 0usize;
    for attempt in unknown {
        let found = client
            .envelopes()
            .reconcile_by_transaction_id(&attempt.transaction_id)
            .await?;

        match found {
            Some(envelope) => {
                if let Some(env_id) = envelope.envelope_id.as_deref() {
                    let _ = crate::store::mark_sent(
                        attempt.id,
                        env_id,
                        config.account_id.as_deref(),
                        crate::models::lifecycle::TransitionSource::ReconcileTx,
                        None,
                    )
                    .await?;
                    if let Some(vendor_state) = crate::api::EnvelopesApi::map_status(&envelope) {
                        let outcome = crate::store::transition_attempt_monotonic(
                            attempt.id,
                            vendor_state,
                            None,
                            crate::models::lifecycle::TransitionSource::ReconcileTx,
                            envelope.status.as_deref(),
                            None,
                        )
                        .await?;
                        if let crate::store::TransitionOutcome::Advanced {
                            to: crate::models::lifecycle::AttemptState::SigningCompleted,
                            ..
                        } = outcome
                            && config.auto_handoff_documents
                        {
                            let _ = crate::jobs::RetrieveCompletedDocumentsJob {
                                attempt_id: attempt.id,
                            }
                            .dispatch()
                            .on_queue(config.documents_queue.clone())
                            .await;
                        }
                    }
                    reconciled += 1;
                }
            }
            None => {
                let _ = crate::store::mark_dispatch_failed(
                    attempt.id,
                    "reconciled_absent",
                    crate::models::lifecycle::TransitionSource::ReconcileTx,
                    None,
                )
                .await?;
                reconciled += 1;
            }
        }
    }

    let mut polled = 0usize;
    if poll_active {
        let active = crate::store::list_active_dispatched_attempts().await?;
        for attempt in active {
            let Some(env_id) = attempt.envelope_id.as_deref() else {
                continue;
            };
            let envelope = client.envelopes().get(env_id, None).await?;
            if let Some(state) = crate::api::EnvelopesApi::map_status(&envelope) {
                let outcome = crate::store::transition_attempt_monotonic(
                    attempt.id,
                    state,
                    None,
                    crate::models::lifecycle::TransitionSource::ReconcilePoll,
                    envelope.status.as_deref(),
                    None,
                )
                .await?;

                if let crate::store::TransitionOutcome::Advanced {
                    to: crate::models::lifecycle::AttemptState::SigningCompleted,
                    ..
                } = outcome
                    && config.auto_handoff_documents
                {
                    let _ = crate::jobs::RetrieveCompletedDocumentsJob {
                        attempt_id: attempt.id,
                    }
                    .dispatch()
                    .on_queue(config.documents_queue.clone())
                    .await;
                }

                polled += 1;
            }
        }
    }

    console.success(format!(
        "Reconciliation finished: unknown_reconciled={reconciled} active_polled={polled}"
    ));
    Ok(0)
}
