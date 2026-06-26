use actix_session::{SessionMiddleware, storage::CookieSessionStore};
use actix_web::{App, HttpServer, cookie::Key, web};
use sha2::{Digest, Sha512};
use tera::Tera;
use tracing_subscriber::{EnvFilter, layer::SubscriberExt, util::SubscriberInitExt};

mod auth;
mod config;
mod error;
mod handlers;
mod oidc;
mod state;

use config::Config;
use state::AppState;

#[derive(Debug, thiserror::Error)]
enum StartupError {
    #[error("config error: {0}")]
    Config(#[from] config::ConfigError),
    #[error("template error: {0}")]
    Template(#[from] tera::Error),
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
}

#[tokio::main]
async fn main() -> Result<(), StartupError> {
    tracing_subscriber::registry()
        .with(EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()))
        .with(tracing_subscriber::fmt::layer())
        .init();

    let config = Config::from_env()?;
    tracing::info!(
        vaultaris_url = %config.vaultaris_url,
        client_id = %config.client_id,
        "vaultaris-demo starting"
    );

    let templates = Tera::new("templates/**/*")?;
    let session_key = derive_session_key(&config.session_secret);
    let bind_addr = format!("{}:{}", config.host, config.port);

    let app_state = AppState::new(config, templates);

    tracing::info!(address = %bind_addr, "listening");

    HttpServer::new(move || {
        App::new()
            .app_data(web::Data::new(app_state.clone()))
            .wrap(
                SessionMiddleware::builder(CookieSessionStore::default(), session_key.clone())
                    .cookie_secure(false) // set true behind HTTPS in production
                    .build(),
            )
            .route("/", web::get().to(handlers::index))
            .route("/login", web::get().to(handlers::login))
            .route("/callback", web::get().to(handlers::callback))
            .route("/dashboard", web::get().to(handlers::dashboard))
            .route("/admin", web::get().to(handlers::admin))
            .route("/reports", web::get().to(handlers::reports))
            .route("/settings", web::get().to(handlers::settings))
            .route("/logout", web::post().to(handlers::logout))
    })
    .bind(&bind_addr)?
    .run()
    .await?;

    Ok(())
}

/// Derives a 64-byte cookie signing key from an arbitrary-length secret string
/// using SHA-512, so operators can provide any passphrase they like.
fn derive_session_key(secret: &str) -> Key {
    let hash = Sha512::digest(secret.as_bytes());
    Key::from(&hash[..])
}
