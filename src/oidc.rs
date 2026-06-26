//! PKCE-based OAuth2/OIDC helpers for communicating with a vaultaris instance.
//!
//! Implements RFC 7636 (PKCE) manually to avoid pulling in the full `oauth2`
//! crate; the flow is straightforward enough that the dependency cost isn't
//! justified for a demo.

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use url::Url;

use crate::config::Config;
use crate::error::AppError;

// ─── Types ────────────────────────────────────────────────────────────────────

/// Scopes requested from vaultaris. Includes vaultaris-specific extensions:
/// `roles`, `permissions`, `groups` — these unlock the corresponding custom
/// claims in the userinfo response (OIDC Core §5.4 extension).
pub const SCOPES: &str = "openid profile email roles permissions groups";

/// Standard OIDC UserInfo claims plus vaultaris-specific extensions.
///
/// The `roles`, `permissions`, and `groups` fields are only populated when
/// the access token was issued with the matching scopes AND the client is
/// allowed to request them in its vaultaris configuration.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UserInfo {
    pub sub: String,
    pub email: Option<String>,
    pub name: Option<String>,
    pub preferred_username: Option<String>,
    pub given_name: Option<String>,
    pub family_name: Option<String>,
    pub email_verified: Option<bool>,
    /// Vaultaris extension — requires `roles` scope.
    #[serde(default)]
    pub roles: Vec<String>,
    /// Vaultaris extension — requires `permissions` scope.
    #[serde(default)]
    pub permissions: Vec<String>,
    /// Vaultaris extension — requires `groups` scope.
    #[serde(default)]
    pub groups: Vec<String>,
}

impl UserInfo {
    /// Returns the best display name available, falling back through name →
    /// preferred_username → email → sub.
    pub fn display_name(&self) -> &str {
        self.name
            .as_deref()
            .or(self.preferred_username.as_deref())
            .or(self.email.as_deref())
            .unwrap_or(&self.sub)
    }

    /// Returns the first letter of the display name (for avatar initials).
    pub fn initials(&self) -> String {
        let name = self.display_name();
        let parts: Vec<&str> = name.split_whitespace().collect();
        match parts.as_slice() {
            [] => "?".into(),
            [one] => one.chars().next().map(|c| c.to_uppercase().to_string()).unwrap_or_else(|| "?".into()),
            [first, .., last] => format!(
                "{}{}",
                first.chars().next().map(|c| c.to_uppercase().to_string()).unwrap_or_default(),
                last.chars().next().map(|c| c.to_uppercase().to_string()).unwrap_or_default(),
            ),
        }
    }
}

pub struct Pkce {
    pub verifier: String,
    pub challenge: String,
}

// ─── PKCE generation ──────────────────────────────────────────────────────────

#[must_use]
pub fn generate_pkce() -> Pkce {
    let mut verifier_bytes = [0u8; 64];
    rand::rng().fill_bytes(&mut verifier_bytes);
    let verifier = URL_SAFE_NO_PAD.encode(verifier_bytes);
    let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
    Pkce { verifier, challenge }
}

#[must_use]
pub fn generate_state() -> String {
    let mut bytes = [0u8; 32];
    rand::rng().fill_bytes(&mut bytes);
    URL_SAFE_NO_PAD.encode(bytes)
}

// ─── URL building ─────────────────────────────────────────────────────────────

pub fn build_authorize_url(
    config: &Config,
    state: &str,
    pkce: &Pkce,
) -> Result<String, AppError> {
    let mut url = Url::parse(&config.authorize_url())
        .map_err(|e| AppError::TokenExchange(format!("invalid vaultaris authorize URL: {e}")))?;

    url.query_pairs_mut()
        .append_pair("client_id", &config.client_id)
        .append_pair("response_type", "code")
        .append_pair("scope", SCOPES)
        .append_pair("redirect_uri", &config.redirect_uri)
        .append_pair("state", state)
        .append_pair("code_challenge", &pkce.challenge)
        .append_pair("code_challenge_method", "S256");

    Ok(url.into())
}

// ─── Token exchange ───────────────────────────────────────────────────────────

#[derive(Debug, Deserialize)]
struct TokenResponse {
    access_token: String,
}

pub async fn exchange_code(
    http: &reqwest::Client,
    config: &Config,
    code: &str,
    pkce_verifier: &str,
) -> Result<String, AppError> {
    let mut params = vec![
        ("grant_type", "authorization_code"),
        ("code", code),
        ("redirect_uri", config.redirect_uri.as_str()),
        ("code_verifier", pkce_verifier),
    ];

    let mut builder = http.post(config.token_url());

    if let Some(secret) = &config.client_secret {
        // Confidential client: HTTP Basic Auth, no client_id in body.
        builder = builder.basic_auth(&config.client_id, Some(secret));
    } else {
        // Public client: client_id must be in the request body.
        params.push(("client_id", config.client_id.as_str()));
    }

    let resp = builder.form(&params).send().await?;

    if !resp.status().is_success() {
        let text = resp.text().await.unwrap_or_default();
        let msg = serde_json::from_str::<serde_json::Value>(&text)
            .ok()
            .and_then(|v| {
                v["error_description"]
                    .as_str()
                    .or_else(|| v["error"].as_str())
                    .map(String::from)
            })
            .unwrap_or_else(|| format!("vaultaris token endpoint error: {text}"));
        return Err(AppError::TokenExchange(msg));
    }

    let token: TokenResponse = resp.json().await?;
    Ok(token.access_token)
}

// ─── UserInfo fetch ───────────────────────────────────────────────────────────

pub async fn fetch_userinfo(
    http: &reqwest::Client,
    config: &Config,
    access_token: &str,
) -> Result<UserInfo, AppError> {
    http.get(config.userinfo_url())
        .bearer_auth(access_token)
        .send()
        .await?
        .json::<UserInfo>()
        .await
        .map_err(AppError::Http)
}

// ─── JWT payload display (no verification — display only) ─────────────────────

/// Decodes the payload section of a JWT for display in the demo dashboard.
/// This is intentionally unverified — vaultaris already verified it when it
/// was issued. Never use this for authorization decisions.
pub fn decode_jwt_payload(token: &str) -> Option<serde_json::Value> {
    let payload_b64 = token.splitn(3, '.').nth(1)?;
    let bytes = URL_SAFE_NO_PAD.decode(payload_b64).ok()?;
    serde_json::from_slice(&bytes).ok()
}
