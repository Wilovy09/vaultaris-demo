//! Authentication and authorization primitives.
//!
//! `AuthContext` is a custom actix-web extractor that reads the authenticated
//! session and exposes role/permission guards. Handlers that declare it as a
//! parameter are implicitly protected: unauthenticated requests are redirected
//! to `/login` before the handler body executes.
//!
//! # Permission checking patterns
//!
//! ```rust
//! // Handler-level guard — returns 403 template on failure:
//! async fn admin(auth: AuthContext, state: web::Data<AppState>) -> ... {
//!     auth.require_role("admin")?;
//!     // ...
//! }
//!
//! // Soft check — branch in handler body:
//! if auth.has_permission("reports:read") { ... }
//! ```

use std::future::Future;
use std::pin::Pin;

use actix_session::Session;
use actix_web::{FromRequest, HttpRequest, dev::Payload};
use serde::{Deserialize, Serialize};

use crate::error::AppError;
use crate::oidc::UserInfo;

// ─── AuthContext ───────────────────────────────────────────────────────────────

/// Authenticated session context extracted from the vaultaris OIDC session.
///
/// Populated after a successful OIDC callback; contains the userinfo claims
/// plus the `roles`, `permissions`, and `groups` arrays returned by vaultaris
/// when the matching scopes were granted.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuthContext {
    pub user: UserInfo,
    pub access_token: String,
}

impl AuthContext {
    // ── Role checks ───────────────────────────────────────────────────────────

    pub fn has_role(&self, role: &str) -> bool {
        self.user.roles.iter().any(|r| r == role)
    }

    /// Returns `Err(AppError::Forbidden)` when the user lacks the role.
    /// Handlers propagate this with `?` to render a 403 response.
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

    // ── Permission checks ─────────────────────────────────────────────────────

    pub fn has_permission(&self, perm: &str) -> bool {
        self.user.permissions.iter().any(|p| p == perm)
    }

    /// Returns `Err(AppError::Forbidden)` when the user lacks the permission.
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

    // ── Group checks ──────────────────────────────────────────────────────────

    #[allow(dead_code)]
    pub fn has_group(&self, group: &str) -> bool {
        self.user.groups.iter().any(|g| g == group)
    }

    // ── Convenience ───────────────────────────────────────────────────────────

    pub fn display_name(&self) -> &str {
        self.user.display_name()
    }

    pub fn initials(&self) -> String {
        self.user.initials()
    }
}

// ─── FromRequest ──────────────────────────────────────────────────────────────

impl FromRequest for AuthContext {
    type Error = AppError;
    type Future = Pin<Box<dyn Future<Output = Result<Self, Self::Error>>>>;

    fn from_request(req: &HttpRequest, payload: &mut Payload) -> Self::Future {
        // Session::from_request reads synchronously from request extensions set
        // by SessionMiddleware, but its trait signature requires an async future.
        let session_fut = Session::from_request(req, payload);
        Box::pin(async move {
            let session = session_fut
                .await
                .map_err(|e| AppError::Session(e.to_string()))?;

            let access_token = session
                .get::<String>("access_token")
                .map_err(|e| AppError::Session(e.to_string()))?
                .ok_or(AppError::NotAuthenticated)?;

            let user = session
                .get::<UserInfo>("user_info")
                .map_err(|e| AppError::Session(e.to_string()))?
                .ok_or(AppError::NotAuthenticated)?;

            Ok(AuthContext { user, access_token })
        })
    }
}
