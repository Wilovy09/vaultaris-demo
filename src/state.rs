use std::sync::Arc;
use std::time::Duration;

use tera::Tera;

use crate::config::Config;

#[derive(Clone)]
pub struct AppState {
    pub config: Arc<Config>,
    pub templates: Arc<Tera>,
    pub http: reqwest::Client,
}

impl AppState {
    pub fn new(config: Config, templates: Tera) -> Self {
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(10))
            .build()
            .expect("failed to build reqwest client — TLS backend unavailable");

        Self {
            config: Arc::new(config),
            templates: Arc::new(templates),
            http,
        }
    }
}
