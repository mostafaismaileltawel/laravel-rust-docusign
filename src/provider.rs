//! Laravel for Rust `ServiceProvider` and `Registrar` extensions for `laravel-docusign`.

use laravel::config::{Config, Env};
use laravel::container::{Container, Registrar};
use laravel::foundation::ServiceProvider;

use crate::client::DocuSignClient;
use crate::config::DocuSignConfig;
use crate::handoff::{DocumentHandoffSink, HandoffSinkHolder};
use crate::webhooks::handler::webhook_handler;

#[cfg(feature = "database")]
laravel::db::migrations!(fn package_migrations = "database/migrations");

/// Extension trait allowing applications to register a [`DocumentHandoffSink`] in `with_services`.
pub trait RegistersDocuSign {
    /// Register a custom [`DocumentHandoffSink`] that persists completed signed PDFs
    /// and returns an authoritative non-empty document reference.
    fn docusign_handoff<S: DocumentHandoffSink>(&mut self, sink: S) -> &mut Self;
}

impl RegistersDocuSign for Registrar {
    fn docusign_handoff<S: DocumentHandoffSink>(&mut self, sink: S) -> &mut Self {
        self.builder::<HandoffSinkHolder>().set(sink);
        self
    }
}

/// Primary service provider wiring configuration, [`DocuSignClient`], optional migrations,
/// webhook route, queued jobs, console commands, and boot-time validation.
///
/// Register in `src/app.rs`:
///
/// ```no_run
/// use laravel::Application;
/// use laravel_docusign::DocuSignServiceProvider;
///
/// Application::configure().with_providers(|providers| {
///     providers.add(DocuSignServiceProvider);
/// });
/// ```
#[derive(Debug, Default, Clone, Copy)]
pub struct DocuSignServiceProvider;

impl ServiceProvider for DocuSignServiceProvider {
    fn config(&self, config: &mut Config, env: &Env) {
        config.discover(env!("CARGO_CRATE_NAME"), env);
    }

    fn register(&self, app: &mut Registrar) {
        // Ensure HandoffSinkHolder is always bound even if the consuming app registers no sink.
        let _ = app.builder::<HandoffSinkHolder>();

        app.singleton(async |container| {
            let cfg = container.config().section::<DocuSignConfig>().clone();
            Ok(DocuSignClient::new(cfg))
        });

        app.discover(env!("CARGO_CRATE_NAME"));

        #[cfg(feature = "database")]
        app.migrations().add(package_migrations());

        let cfg = app.config().section::<DocuSignConfig>().clone();
        if cfg.webhook_enabled {
            let path = cfg.webhook_path.clone();
            if cfg.webhook_group == "web" {
                app.routing().web(move |route| {
                    route.post(&path, webhook_handler);
                });
            } else {
                app.routing().api(move |route| {
                    route.post(&path, webhook_handler);
                });
            }
        }
    }

    async fn boot(&self, app: &Container) -> laravel::Result<()> {
        let cfg = app.config().section::<DocuSignConfig>();
        cfg.validate_for_boot()?;
        Ok(())
    }
}
