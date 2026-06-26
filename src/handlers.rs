use actix_session::Session;
use actix_web::{HttpResponse, web};
use serde::Deserialize;
use tera::Context;

use crate::auth::AuthContext;
use crate::error::AppError;
use crate::oidc::{
    build_authorize_url, decode_jwt_payload, exchange_code, fetch_userinfo,
    generate_pkce, generate_state,
};
use crate::state::AppState;

const SESSION_KEY_PKCE: &str = "pkce_verifier";
const SESSION_KEY_STATE: &str = "oauth_state";
const SESSION_KEY_TOKEN: &str = "access_token";
const SESSION_KEY_USER: &str = "user_info";

// ─── Public ───────────────────────────────────────────────────────────────────

pub async fn index(
    state: web::Data<AppState>,
    session: Session,
) -> Result<HttpResponse, AppError> {
    let logged_in = session
        .get::<String>(SESSION_KEY_TOKEN)
        .map_err(|e| AppError::Session(e.to_string()))?
        .is_some();

    let mut ctx = Context::new();
    ctx.insert("logged_in", &logged_in);
    ctx.insert("vaultaris_url", state.config.vaultaris_url.as_str());
    render(&state, "index.html", &ctx)
}

// ─── OIDC flow ────────────────────────────────────────────────────────────────

pub async fn login(
    state: web::Data<AppState>,
    session: Session,
) -> Result<HttpResponse, AppError> {
    let pkce = generate_pkce();
    let oauth_state = generate_state();

    session
        .insert(SESSION_KEY_PKCE, &pkce.verifier)
        .map_err(|e| AppError::Session(e.to_string()))?;
    session
        .insert(SESSION_KEY_STATE, &oauth_state)
        .map_err(|e| AppError::Session(e.to_string()))?;

    let auth_url = build_authorize_url(&state.config, &oauth_state, &pkce)?;
    tracing::info!("redirecting to vaultaris authorize endpoint");
    Ok(HttpResponse::Found()
        .append_header(("Location", auth_url))
        .finish())
}

#[derive(Debug, Deserialize)]
pub struct CallbackQuery {
    pub code: Option<String>,
    pub state: Option<String>,
    pub error: Option<String>,
    pub error_description: Option<String>,
}

pub async fn callback(
    state: web::Data<AppState>,
    session: Session,
    query: web::Query<CallbackQuery>,
) -> Result<HttpResponse, AppError> {
    if let Some(err) = &query.error {
        let desc = query.error_description.as_deref().unwrap_or(err.as_str());
        return Err(AppError::TokenExchange(desc.to_string()));
    }

    let code = query
        .code
        .as_deref()
        .ok_or_else(|| AppError::TokenExchange("missing authorization code".into()))?;

    let returned_state = query.state.as_deref().ok_or(AppError::OAuthStateMismatch)?;
    let expected_state = session
        .get::<String>(SESSION_KEY_STATE)
        .map_err(|e| AppError::Session(e.to_string()))?
        .ok_or(AppError::OAuthStateMismatch)?;

    if returned_state != expected_state {
        return Err(AppError::OAuthStateMismatch);
    }

    let pkce_verifier = session
        .get::<String>(SESSION_KEY_PKCE)
        .map_err(|e| AppError::Session(e.to_string()))?
        .ok_or_else(|| AppError::Session("pkce_verifier missing from session".into()))?;

    let access_token =
        exchange_code(&state.http, &state.config, code, &pkce_verifier).await?;
    let user_info = fetch_userinfo(&state.http, &state.config, &access_token).await?;

    tracing::info!(
        sub = %user_info.sub,
        roles = ?user_info.roles,
        permissions = ?user_info.permissions,
        groups = ?user_info.groups,
        "user authenticated via vaultaris"
    );

    session
        .insert(SESSION_KEY_TOKEN, &access_token)
        .map_err(|e| AppError::Session(e.to_string()))?;
    session
        .insert(SESSION_KEY_USER, &user_info)
        .map_err(|e| AppError::Session(e.to_string()))?;
    session.remove(SESSION_KEY_PKCE);
    session.remove(SESSION_KEY_STATE);

    Ok(HttpResponse::Found()
        .append_header(("Location", "/dashboard"))
        .finish())
}

pub async fn logout(session: Session) -> HttpResponse {
    session.purge();
    tracing::info!("user logged out");
    HttpResponse::Found()
        .append_header(("Location", "/"))
        .finish()
}

// ─── Protected routes — any authenticated user ─────────────────────────────────

pub async fn dashboard(
    state: web::Data<AppState>,
    auth: AuthContext,
) -> Result<HttpResponse, AppError> {
    let jwt_claims = decode_jwt_payload(&auth.access_token);
    let token_preview = format!("{}…", &auth.access_token[..auth.access_token.len().min(24)]);

    let mut ctx = Context::new();
    ctx.insert("user", &auth.user);
    ctx.insert("initials", &auth.initials());
    ctx.insert("display_name", auth.display_name());
    ctx.insert("token_preview", &token_preview);
    ctx.insert("vaultaris_url", state.config.vaultaris_url.as_str());
    ctx.insert("client_id", state.config.client_id.as_str());

    // Navigation items: show which protected routes the user can access.
    ctx.insert("can_admin", &auth.has_role("admin"));
    ctx.insert("can_reports", &auth.has_permission("reports:read"));
    ctx.insert("can_settings", &auth.has_permission("settings:write"));

    if let Some(claims) = jwt_claims {
        if let Some(exp) = claims.get("exp").and_then(|v| v.as_i64()) {
            ctx.insert("token_exp", &exp);
        }
        if let Some(iat) = claims.get("iat").and_then(|v| v.as_i64()) {
            ctx.insert("token_iat", &iat);
        }
        if let Some(iss) = claims.get("iss").and_then(|v| v.as_str()) {
            ctx.insert("token_iss", iss);
        }
        if let Some(tid) = claims.get("tenant_id").and_then(|v| v.as_str()) {
            ctx.insert("tenant_id", tid);
        }
        let scopes: Vec<&str> = claims
            .get("scope")
            .and_then(|v| v.as_str())
            .unwrap_or("openid profile email roles permissions groups")
            .split_whitespace()
            .collect();
        ctx.insert("scopes", &scopes);
    }

    render(&state, "dashboard.html", &ctx)
}

// ─── Protected routes — role/permission guarded ────────────────────────────────

/// Requires role `admin`. Demonstrates role-based access control.
pub async fn admin(
    state: web::Data<AppState>,
    auth: AuthContext,
) -> Result<HttpResponse, AppError> {
    auth.require_role("admin")?;

    let mut ctx = Context::new();
    ctx.insert("user", &auth.user);
    ctx.insert("initials", &auth.initials());
    ctx.insert("display_name", auth.display_name());
    render(&state, "admin.html", &ctx)
}

/// Requires permission `reports:read`. Demonstrates permission-based access control.
pub async fn reports(
    state: web::Data<AppState>,
    auth: AuthContext,
) -> Result<HttpResponse, AppError> {
    auth.require_permission("reports:read")?;

    let mut ctx = Context::new();
    ctx.insert("user", &auth.user);
    ctx.insert("initials", &auth.initials());
    ctx.insert("display_name", auth.display_name());
    render(&state, "reports.html", &ctx)
}

/// Requires permission `settings:write`. Demonstrates permission-based access control.
pub async fn settings(
    state: web::Data<AppState>,
    auth: AuthContext,
) -> Result<HttpResponse, AppError> {
    auth.require_permission("settings:write")?;

    let mut ctx = Context::new();
    ctx.insert("user", &auth.user);
    ctx.insert("initials", &auth.initials());
    ctx.insert("display_name", auth.display_name());
    render(&state, "settings.html", &ctx)
}

// ─── Helper ───────────────────────────────────────────────────────────────────

fn render(state: &AppState, template: &str, ctx: &Context) -> Result<HttpResponse, AppError> {
    let html = state.templates.render(template, ctx)?;
    Ok(HttpResponse::Ok()
        .content_type("text/html; charset=utf-8")
        .body(html))
}
