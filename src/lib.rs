//! Full-featured DocuSign eSignature REST API v2.1 package for Laravel for Rust (`0.7`).
//!
//! Includes:
//! - OAuth 2.0 JWT Grant (with proactive cached refresh & `consent_required` detection),
//!   Authorization Code Grant with PKCE S256, token refresh, and `/oauth/userinfo` resolution.
//! - REST API v2.1 clients: Envelopes, Documents (streaming byte-capped downloads), Recipients,
//!   Tabs, Embedded Views (redacted [`SigningUrl`]), Templates & Composite Templates, Bulk Send v2,
//!   PowerForms, Accounts, Brands, Folders, Custom Fields, Connect, Users, and Groups.
//! - Constant-time Connect HMAC-SHA256 webhook verification supporting multi-key rotation,
//!   canonical JSON SIM deduplication, encrypted receipt outbox (`database` feature),
//!   stale-lease recovery, and multi-attempt envelope lifecycle tracking (`dispatch_unknown`
//!   blocks duplicate sends).
//! - Pluggable [`DocumentHandoffSink`] keeping signing completion strictly separated from
//!   authoritative document storage confirmation.
//! - Built-in console commands (`docusign:verify`, `docusign:status`, `docusign:webhook:sign`,
//!   `docusign:receipts:sweep`, `docusign:reconcile`) and testing fakes.

pub mod api;
pub mod auth;
pub mod client;
pub mod commands;
pub mod config;
pub mod error;
pub mod events;
pub mod handoff;
#[cfg(feature = "database")]
pub mod jobs;
pub mod models;
pub mod provider;
pub mod security;
#[cfg(feature = "database")]
pub mod store;
pub mod testing;
pub mod webhooks;

pub use auth::{OAuthClient, PkcePair, ResolvedAccount, TokenResponse, generate_pkce_pair};
pub use client::DocuSignClient;
pub use config::DocuSignConfig;
pub use error::{DocuSignError, Result};
pub use events::{
    DocuSignDocumentsHandoffFailed, DocuSignDocumentsStored, DocuSignEnvelopeStatusChanged,
    DocuSignWebhookReceived,
};
pub use handoff::{CompletedArtifact, DocumentHandoffSink, HandoffSinkHolder, StoredArtifactRef};
pub use models::lifecycle::{AttemptState, HandoffState, ReceiptState, TransitionSource};
pub use provider::{DocuSignServiceProvider, RegistersDocuSign};
pub use security::{
    AccessToken, CACHE_CONTROL_NO_STORE, SigningUrl, generate_client_user_id,
    generate_correlation_ref, generate_transaction_id,
};
pub use webhooks::{
    ConnectEventKind, ConnectWebhookPayload, build_event_notification, compute_signature,
    verify_connect_signature, verify_request_signatures, webhook_handler,
};
