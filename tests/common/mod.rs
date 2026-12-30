use laravel::Application;
use laravel::foundation::ApplicationBuilder;
use laravel_docusign::{DocuSignServiceProvider, RegistersDocuSign};

#[allow(dead_code)]
pub const TEST_RSA_KEY_PEM: &str = include_str!("../fixtures/test_rsa_key.pem");

#[allow(dead_code)]
pub fn configure_live() -> ApplicationBuilder {
    Application::configure()
        .for_testing(env!("CARGO_MANIFEST_DIR"))
        .with_envs([("APP_ENV", "testing"), ("CACHE_STORE", "memory")])
        .with_providers(|providers| {
            providers.add(DocuSignServiceProvider);
        })
}

pub fn configure() -> ApplicationBuilder {
    configure_live().with_envs([
        ("DOCUSIGN_API_ENABLED", "false"),
        ("DOCUSIGN_WEBHOOK_ENABLED", "false"),
        ("DOCUSIGN_INTEGRATION_KEY", ""),
        ("DOCUSIGN_CLIENT_SECRET", ""),
        ("DOCUSIGN_IMPERSONATED_USER_ID", ""),
        ("DOCUSIGN_ACCOUNT_ID", ""),
        ("DOCUSIGN_BASE_PATH", ""),
        ("DOCUSIGN_RSA_PRIVATE_KEY", ""),
        ("DOCUSIGN_RSA_PRIVATE_KEY_PATH", ""),
        ("DOCUSIGN_CONNECT_HMAC_KEYS", ""),
    ])
}

#[allow(dead_code)]
pub fn create() -> Application {
    configure().create()
}

#[allow(dead_code)]
pub fn configure_with_docusign() -> ApplicationBuilder {
    configure().with_envs([
        ("DOCUSIGN_API_ENABLED", "true"),
        (
            "DOCUSIGN_INTEGRATION_KEY",
            "11111111-aaaa-bbbb-cccc-000000000001",
        ),
        ("DOCUSIGN_CLIENT_SECRET", "synthetic-client-secret"),
        (
            "DOCUSIGN_IMPERSONATED_USER_ID",
            "22222222-aaaa-bbbb-cccc-000000000002",
        ),
        (
            "DOCUSIGN_ACCOUNT_ID",
            "33333333-aaaa-bbbb-cccc-000000000003",
        ),
        ("DOCUSIGN_OAUTH_HOST", "https://account-d.docusign.com"),
        ("DOCUSIGN_BASE_PATH", "https://demo.docusign.net/restapi"),
        (
            "DOCUSIGN_RSA_PRIVATE_KEY_PATH",
            "tests/fixtures/test_rsa_key.pem",
        ),
        ("DOCUSIGN_MAX_RETRIES", "2"),
        ("DOCUSIGN_RETRY_BASE_DELAY_MS", "1"),
        (
            "DOCUSIGN_CONNECT_HMAC_KEYS",
            "secret-primary,secret-secondary",
        ),
    ])
}

#[allow(dead_code)]
pub fn create_with_docusign() -> Application {
    configure_with_docusign().create()
}

#[allow(dead_code)]
pub fn configure_with_sink<S: laravel_docusign::DocumentHandoffSink>(
    sink: S,
) -> ApplicationBuilder {
    configure_with_docusign().with_services(move |app| {
        app.docusign_handoff(sink);
    })
}
