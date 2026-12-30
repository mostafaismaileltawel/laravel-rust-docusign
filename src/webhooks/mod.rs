//! DocuSign Connect webhook verification, JSON SIM parsing, and HTTP handler.

pub mod handler;
pub mod hmac;
pub mod payload;

pub use handler::webhook_handler;
pub use hmac::{
    collect_signature_headers, compute_signature, verify_connect_signature,
    verify_request_signatures,
};
pub use payload::{
    ConnectEventData, ConnectEventKind, ConnectWebhookPayload, build_event_notification,
};
