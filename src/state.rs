use std::sync::Arc;

use tera::Tera;
use vaultaris_sdk::{VaultarisClient, VaultarisConfig};

use crate::config::Config;

/// Shared application state.
///
/// Owns the parsed [`Config`], the Tera template registry, and a
/// pre-built [`VaultarisClient`] that performs every OAuth/OIDC call.
#[derive(Clone)]
pub struct AppState {
    pub config: Arc<Config>,
    pub templates: Arc<Tera>,
    pub vaultaris: VaultarisClient,
}

impl AppState {
    /// Build the shared state. The SDK client is configured with the demo's
    /// client_id/client_secret so `token_authorization_code` can auth the
    /// token endpoint call for confidential clients.
    ///
    /// # Panics
    /// Panics if the underlying reqwest builder cannot construct an HTTP
    /// client (missing TLS backend). Startup-only, non-recoverable.
    pub fn new(config: Config, templates: Tera) -> Self {
        let sdk_config = {
            let mut c =
                VaultarisConfig::new(config.vaultaris_url.clone()).with_timeout(std::time::Duration::from_secs(10));
            if let Some(secret) = config.client_secret.as_deref() {
                c = c.with_client_credentials(config.client_id.clone(), secret.to_string());
            }
            c
        };
        let vaultaris = VaultarisClient::try_from(sdk_config)
            .expect("failed to build VaultarisClient — TLS backend unavailable");

        Self {
            config: Arc::new(config),
            templates: Arc::new(templates),
            vaultaris,
        }
    }
}
