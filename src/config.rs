use std::env;

#[derive(Debug, Clone)]
pub struct Config {
    pub host: String,
    pub port: u16,
    /// Base URL of the running Vaultaris instance.
    pub vaultaris_url: String,
    pub client_id: String,
    /// Confidential clients only — omit for public PKCE-only clients.
    pub client_secret: Option<String>,
    /// Must match the redirect URI registered in Vaultaris.
    pub redirect_uri: String,
    /// Signs the session cookie. Any long random string.
    pub session_secret: String,
    /// Tenant UUID used by the SDK's authoritative permission check
    /// (`/settings` uses this). Optional — falls back to the fast-path
    /// JWT claim check when unset.
    pub demo_tenant_id: Option<String>,
}

#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    #[error("missing required env var: {0}")]
    Missing(&'static str),
    #[error("PORT is not a valid u16: {0}")]
    InvalidPort(String),
    #[error("VAULTARIS_URL is not a valid URL: {0}")]
    InvalidUrl(#[from] url::ParseError),
}

impl Config {
    pub fn from_env() -> Result<Self, ConfigError> {
        dotenvy::dotenv().ok();

        let port_str = env::var("PORT").unwrap_or_else(|_| "3000".into());
        let port = port_str
            .parse::<u16>()
            .map_err(|_| ConfigError::InvalidPort(port_str))?;

        let vaultaris_url =
            env::var("VAULTARIS_URL").map_err(|_| ConfigError::Missing("VAULTARIS_URL"))?;
        url::Url::parse(&vaultaris_url)?;

        Ok(Self {
            host: env::var("HOST").unwrap_or_else(|_| "127.0.0.1".into()),
            port,
            vaultaris_url,
            client_id: env::var("CLIENT_ID").map_err(|_| ConfigError::Missing("CLIENT_ID"))?,
            client_secret: env::var("CLIENT_SECRET").ok(),
            redirect_uri: env::var("REDIRECT_URI")
                .map_err(|_| ConfigError::Missing("REDIRECT_URI"))?,
            session_secret: env::var("SESSION_SECRET")
                .map_err(|_| ConfigError::Missing("SESSION_SECRET"))?,
            demo_tenant_id: env::var("DEMO_TENANT_ID").ok(),
        })
    }
}
