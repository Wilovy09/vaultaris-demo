//! OIDC glue — delegates to `vaultaris-sdk` for PKCE, authorize URL,
//! token exchange, and the userinfo call.
//!
//! The demo owns nothing crypto-related anymore; it just persists the
//! session-scoped values (`code_verifier`, `csrf_state`) the SDK needs
//! to resume the flow across the redirect back from the authorize
//! endpoint.

use serde::{Deserialize, Serialize};
use vaultaris_sdk::VaultarisClient;
use vaultaris_sdk::pkce::{self, PkceChallenge};

use crate::config::Config;
use crate::error::AppError;

/// Scopes requested from Vaultaris.
///
/// `roles`, `permissions`, `groups` are Vaultaris-specific extensions
/// that unlock the corresponding custom claims in the userinfo response.
pub const SCOPES: &[&str] = &[
    "openid",
    "profile",
    "email",
    "roles",
    "permissions",
    "groups",
];

/// OIDC UserInfo claims plus Vaultaris-specific extensions.
///
/// The `roles`, `permissions`, and `groups` fields are only populated when
/// the access token was issued with the matching scopes.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UserInfo {
    pub sub: String,
    pub email: Option<String>,
    pub name: Option<String>,
    pub preferred_username: Option<String>,
    pub given_name: Option<String>,
    pub family_name: Option<String>,
    pub email_verified: Option<bool>,
    #[serde(default)]
    pub roles: Vec<String>,
    #[serde(default)]
    pub permissions: Vec<String>,
    #[serde(default)]
    pub groups: Vec<String>,
}

impl UserInfo {
    /// Best-effort display name: name → preferred_username → email → sub.
    pub fn display_name(&self) -> &str {
        self.name
            .as_deref()
            .or(self.preferred_username.as_deref())
            .or(self.email.as_deref())
            .unwrap_or(&self.sub)
    }

    /// Avatar initials — first letter of first + last word.
    pub fn initials(&self) -> String {
        let name = self.display_name();
        let parts: Vec<&str> = name.split_whitespace().collect();
        match parts.as_slice() {
            [] => "?".into(),
            [one] => one
                .chars()
                .next()
                .map(|c| c.to_uppercase().to_string())
                .unwrap_or_else(|| "?".into()),
            [first, .., last] => format!(
                "{}{}",
                first
                    .chars()
                    .next()
                    .map(|c| c.to_uppercase().to_string())
                    .unwrap_or_default(),
                last.chars()
                    .next()
                    .map(|c| c.to_uppercase().to_string())
                    .unwrap_or_default(),
            ),
        }
    }
}

/// Start the auth-code + PKCE flow. Returns the URL the browser must be
/// redirected to plus the session-scoped values that must be persisted
/// until the redirect back to `/callback`.
///
/// # Errors
/// Propagates `SDK::Error::Config` if the base URL cannot be parsed.
pub fn begin(config: &Config) -> Result<BeginAuth, AppError> {
    let pkce = PkceChallenge::generate();
    let state = pkce::generate_state();
    let url = pkce::build_authorize_url(
        &config.vaultaris_url,
        &config.client_id,
        &config.redirect_uri,
        SCOPES,
        &state,
        Some(&pkce),
    )
    .map_err(|e| AppError::TokenExchange(e.to_string()))?;
    Ok(BeginAuth {
        url,
        code_verifier: pkce.verifier,
        csrf_state: state,
    })
}

pub struct BeginAuth {
    pub url: String,
    pub code_verifier: String,
    pub csrf_state: String,
}

/// Exchange the `code` returned to `/callback` for an access token via the
/// SDK. Verifies the CSRF `state` in constant time first.
pub async fn exchange_code(
    vaultaris: &VaultarisClient,
    config: &Config,
    code: &str,
    code_verifier: &str,
    expected_state: &str,
    returned_state: &str,
) -> Result<TokenSet, AppError> {
    if !pkce::verify_state(expected_state, returned_state) {
        return Err(AppError::OAuthStateMismatch);
    }
    let token = vaultaris
        .token_authorization_code(code, &config.redirect_uri, Some(code_verifier))
        .await
        .map_err(|e| AppError::TokenExchange(e.to_string()))?;

    Ok(TokenSet {
        access_token: token.access_token,
        refresh_token: token.refresh_token,
        id_token: token.id_token,
        scope: token.scope,
        expires_in: token.expires_in,
    })
}

/// Session-serializable token bundle. Only the access token is required
/// for downstream API calls; the rest are stored for display + refresh.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TokenSet {
    pub access_token: String,
    pub refresh_token: Option<String>,
    pub id_token: Option<String>,
    pub scope: String,
    pub expires_in: i64,
}

/// Call `/oauth/userinfo` via the SDK using the granted access token.
pub async fn fetch_userinfo(
    vaultaris: &VaultarisClient,
    access_token: &str,
) -> Result<UserInfo, AppError> {
    vaultaris
        .userinfo::<UserInfo>(access_token)
        .await
        .map_err(|e| AppError::TokenExchange(e.to_string()))
}

/// Re-export SDK's JWT decoder for the dashboard's read-only claim display.
pub use vaultaris_sdk::pkce::decode_jwt_payload;
