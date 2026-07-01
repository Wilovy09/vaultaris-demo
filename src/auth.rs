//! Authentication + authorization primitives.
//!
//! [`AuthContext`] is an actix-web extractor that reads the authenticated
//! session and exposes role/permission guards. Handlers that declare it
//! as a parameter are implicitly protected: unauthenticated requests are
//! redirected to `/login` before the handler body executes.
//!
//! Permission checks come in two flavours:
//!
//! - **Fast path** — [`has_role`] / [`has_permission`] read the claims
//!   Vaultaris embedded in the token at login. Zero-latency, no network.
//! - **Authoritative path** — [`require_permission_authoritative`] calls
//!   `vaultaris_sdk::VaultarisClient::require_permission` for a fresh
//!   server-side decision. Use for state-changing operations where the
//!   token's cached view may be stale.

use std::future::Future;
use std::pin::Pin;

use actix_session::Session;
use actix_web::{FromRequest, HttpRequest, dev::Payload, web};
use serde::{Deserialize, Serialize};

use crate::error::AppError;
use crate::oidc::{TokenSet, UserInfo};
use crate::state::AppState;

/// Authenticated session context.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuthContext {
    pub user: UserInfo,
    pub tokens: TokenSet,
}

impl AuthContext {
    // ── Local (JWT-claim) checks ──────────────────────────────────────

    pub fn has_role(&self, role: &str) -> bool {
        self.user.roles.iter().any(|r| r == role)
    }

    pub fn require_role(&self, role: &str) -> Result<(), AppError> {
        if self.has_role(role) {
            Ok(())
        } else {
            Err(AppError::Forbidden {
                required: format!("role:{role}"),
                held: self.user.roles.clone(),
            })
        }
    }

    pub fn has_permission(&self, perm: &str) -> bool {
        self.user.permissions.iter().any(|p| p == perm)
    }

    pub fn require_permission(&self, perm: &str) -> Result<(), AppError> {
        if self.has_permission(perm) {
            Ok(())
        } else {
            Err(AppError::Forbidden {
                required: format!("permission:{perm}"),
                held: self.user.permissions.clone(),
            })
        }
    }

    #[allow(dead_code)]
    pub fn has_group(&self, group: &str) -> bool {
        self.user.groups.iter().any(|g| g == group)
    }

    pub fn display_name(&self) -> &str {
        self.user.display_name()
    }

    pub fn initials(&self) -> String {
        self.user.initials()
    }

    // ── Authoritative (SDK-backed) check ──────────────────────────────

    /// Ask Vaultaris to re-evaluate `resource:action` for this user right
    /// now. Uses the SDK's `require_permission` under the hood, which
    /// consults the current server-side policy — not the cached claim
    /// snapshot embedded in the token.
    ///
    /// Requires the `sub` claim to be a Vaultaris user UUID and the
    /// integration API to be reachable using the demo's client
    /// credentials.
    pub async fn require_permission_authoritative(
        &self,
        state: &AppState,
        resource: &str,
        action: &str,
    ) -> Result<(), AppError> {
        let tenant_id = state
            .config
            .demo_tenant_id
            .as_deref()
            .ok_or_else(|| AppError::Forbidden {
                required: format!("permission:{resource}:{action}"),
                held: vec!["missing DEMO_TENANT_ID env var".into()],
            })?;
        let tenant_uuid = uuid::Uuid::parse_str(tenant_id).map_err(|_| AppError::Forbidden {
            required: format!("permission:{resource}:{action}"),
            held: vec!["invalid DEMO_TENANT_ID".into()],
        })?;
        let user_uuid = uuid::Uuid::parse_str(&self.user.sub).map_err(|_| AppError::Forbidden {
            required: format!("permission:{resource}:{action}"),
            held: vec![format!("sub is not a UUID: {}", self.user.sub)],
        })?;

        state
            .vaultaris
            .require_permission(tenant_uuid, user_uuid, resource, action)
            .await
            .map_err(|e| match e {
                vaultaris_sdk::Error::PermissionDenied { .. } => AppError::Forbidden {
                    required: format!("permission:{resource}:{action}"),
                    held: self.user.permissions.clone(),
                },
                other => AppError::TokenExchange(other.to_string()),
            })
    }
}

// ── FromRequest ────────────────────────────────────────────────────────

impl FromRequest for AuthContext {
    type Error = AppError;
    type Future = Pin<Box<dyn Future<Output = Result<Self, Self::Error>>>>;

    fn from_request(req: &HttpRequest, payload: &mut Payload) -> Self::Future {
        let session_fut = Session::from_request(req, payload);
        Box::pin(async move {
            let session = session_fut
                .await
                .map_err(|e| AppError::Session(e.to_string()))?;

            let tokens = session
                .get::<TokenSet>("tokens")
                .map_err(|e| AppError::Session(e.to_string()))?
                .ok_or(AppError::NotAuthenticated)?;

            let user = session
                .get::<UserInfo>("user_info")
                .map_err(|e| AppError::Session(e.to_string()))?
                .ok_or(AppError::NotAuthenticated)?;

            Ok(AuthContext { user, tokens })
        })
    }
}

/// Convenience — pull `AppState` out of extensions inside a handler that
/// declared it via `web::Data<AppState>`. Currently unused; kept so the
/// authoritative check can grow without changing the extractor.
#[allow(dead_code)]
pub(crate) fn app_state(req: &HttpRequest) -> Option<web::Data<AppState>> {
    req.app_data::<web::Data<AppState>>().cloned()
}
