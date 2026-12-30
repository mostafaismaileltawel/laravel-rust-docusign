//! Pluggable authoritative storage handoff contract for completed signed artifacts.
//!
//! `laravel-docusign` intentionally does **not** persist signed PDFs or certificates in its
//! own database tables. Bytes are downloaded transiently in memory after `signing_completed`
//! and pushed to the consuming application's [`DocumentHandoffSink`].
//!
//! Only after the sink returns a non-empty [`StoredArtifactRef`] may an attempt advance to
//! `stored_confirmed` — ensuring signing completion and authoritative document storage stay
//! strictly separated.

use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use crate::error::Result;

/// In-memory completed artifact bundle passed to [`DocumentHandoffSink`].
///
/// The custom `Debug` implementation omits all raw PDF bytes.
#[derive(Clone)]
pub struct CompletedArtifact {
    /// Local envelope attempt ID.
    pub attempt_id: i64,
    /// Consuming application's logical request reference.
    pub request_ref: String,
    /// DocuSign vendor envelope ID.
    pub vendor_envelope_id: String,
    /// Stable idempotency key bound to `(request_ref, attempt_id)`.
    ///
    /// Sinks MUST enforce idempotent storage under this key so crash-after-write retries
    /// return the existing authoritative reference rather than storing a duplicate document.
    pub idempotency_key: String,
    /// Combined signed PDF bytes (transient in memory).
    pub combined_pdf: Vec<u8>,
    /// Optional Certificate of Completion PDF bytes (transient in memory).
    pub certificate_pdf: Option<Vec<u8>>,
}

impl fmt::Debug for CompletedArtifact {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CompletedArtifact")
            .field("attempt_id", &self.attempt_id)
            .field("request_ref", &self.request_ref)
            .field("vendor_envelope_id", &self.vendor_envelope_id)
            .field("idempotency_key", &self.idempotency_key)
            .field("combined_pdf_bytes", &self.combined_pdf.len())
            .field(
                "certificate_pdf_bytes",
                &self.certificate_pdf.as_ref().map(Vec::len),
            )
            .finish()
    }
}

/// Authoritative reference returned by a [`DocumentHandoffSink`] upon successful storage.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredArtifactRef {
    /// Non-empty opaque reference owned by the consuming application's document store.
    pub reference: String,
}

impl StoredArtifactRef {
    /// Construct a new authoritative artifact reference.
    #[must_use]
    pub fn new(reference: impl Into<String>) -> Self {
        Self {
            reference: reference.into(),
        }
    }
}

/// Boxed async future returned by [`DocumentHandoffSink`].
pub type HandoffFuture<'a> = Pin<Box<dyn Future<Output = Result<StoredArtifactRef>> + Send + 'a>>;

/// Consuming-application sink receiving completed signed PDFs and certificates transiently.
///
/// Register an implementation via `RegistersDocuSign::docusign_handoff` inside `with_services`
/// (or bind [`HandoffSinkHolder`] directly in the container).
pub trait DocumentHandoffSink: Send + Sync + 'static {
    /// Store the completed artifact idempotently under `artifact.idempotency_key` and return
    /// the authoritative document reference on success.
    fn store_completed_artifact<'a>(&'a self, artifact: CompletedArtifact) -> HandoffFuture<'a>;
}

/// Container-managed holder for an optional [`DocumentHandoffSink`].
#[derive(Default)]
pub struct HandoffSinkHolder {
    sink: Option<Arc<dyn DocumentHandoffSink>>,
}

impl HandoffSinkHolder {
    /// Create an empty holder with no registered sink.
    #[must_use]
    pub fn empty() -> Self {
        Self { sink: None }
    }

    /// Install a [`DocumentHandoffSink`], replacing any previously registered sink.
    pub fn set<S: DocumentHandoffSink>(&mut self, sink: S) -> &mut Self {
        self.sink = Some(Arc::new(sink));
        self
    }

    /// Install a pre-wrapped `Arc<dyn DocumentHandoffSink>`.
    pub fn set_arc(&mut self, sink: Arc<dyn DocumentHandoffSink>) -> &mut Self {
        self.sink = Some(sink);
        self
    }

    /// Return the registered sink, if any.
    #[must_use]
    pub fn get(&self) -> Option<Arc<dyn DocumentHandoffSink>> {
        self.sink.clone()
    }
}

impl fmt::Debug for HandoffSinkHolder {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HandoffSinkHolder")
            .field("configured", &self.sink.is_some())
            .finish()
    }
}
