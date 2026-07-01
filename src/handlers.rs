use actix_session::Session;
use actix_web::{HttpResponse, web};
use serde::Deserialize;
use tera::Context;

use crate::auth::AuthContext;
use crate::error::AppError;
use crate::oidc::{self, TokenSet, decode_jwt_payload};
use crate::state::AppState;

const SESSION_KEY_PKCE: &str = "pkce_verifier";
const SESSION_KEY_STATE: &str = "oauth_state";
const SESSION_KEY_TOKENS: &str = "tokens";
const SESSION_KEY_USER: &str = "user_info";

const SDK_VERSION: &str = "0.1.0";

// ─── Public ───────────────────────────────────────────────────────────────────

pub async fn index(
    state: web::Data<AppState>,
    session: Session,
) -> Result<HttpResponse, AppError> {
    let logged_in = session
        .get::<TokenSet>(SESSION_KEY_TOKENS)
        .map_err(|e| AppError::Session(e.to_string()))?
        .is_some();

    let mut ctx = Context::new();
    ctx.insert("logged_in", &logged_in);
    ctx.insert("vaultaris_url", state.config.vaultaris_url.as_str());
    ctx.insert("sdk_version", SDK_VERSION);
    render(&state, "index.html", &ctx)
}

// ─── OIDC flow ────────────────────────────────────────────────────────────────

pub async fn login(
    state: web::Data<AppState>,
    session: Session,
) -> Result<HttpResponse, AppError> {
    let begin = oidc::begin(&state.config)?;

    session
        .insert(SESSION_KEY_PKCE, &begin.code_verifier)
        .map_err(|e| AppError::Session(e.to_string()))?;
    session
        .insert(SESSION_KEY_STATE, &begin.csrf_state)
        .map_err(|e| AppError::Session(e.to_string()))?;

    tracing::info!("redirecting to vaultaris authorize endpoint");
    Ok(HttpResponse::Found()
        .append_header(("Location", begin.url))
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
    let returned_state = query
        .state
        .as_deref()
        .ok_or(AppError::OAuthStateMismatch)?;
    let expected_state = session
        .get::<String>(SESSION_KEY_STATE)
        .map_err(|e| AppError::Session(e.to_string()))?
        .ok_or(AppError::OAuthStateMismatch)?;
    let pkce_verifier = session
        .get::<String>(SESSION_KEY_PKCE)
        .map_err(|e| AppError::Session(e.to_string()))?
        .ok_or_else(|| AppError::Session("pkce_verifier missing from session".into()))?;

    let tokens = oidc::exchange_code(
        &state.vaultaris,
        &state.config,
        code,
        &pkce_verifier,
        &expected_state,
        returned_state,
    )
    .await?;
    let user_info = oidc::fetch_userinfo(&state.vaultaris, &tokens.access_token).await?;

    tracing::info!(
        sub = %user_info.sub,
        roles = ?user_info.roles,
        permissions = ?user_info.permissions,
        groups = ?user_info.groups,
        "user authenticated via vaultaris"
    );

    session
        .insert(SESSION_KEY_TOKENS, &tokens)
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

// ─── Protected routes ────────────────────────────────────────────────────────

pub async fn dashboard(
    state: web::Data<AppState>,
    auth: AuthContext,
) -> Result<HttpResponse, AppError> {
    let access_token = &auth.tokens.access_token;
    let jwt_claims = decode_jwt_payload(access_token);
    let token_preview = format!("{}…", &access_token[..access_token.len().min(24)]);

    let mut ctx = Context::new();
    ctx.insert("user", &auth.user);
    ctx.insert("initials", &auth.initials());
    ctx.insert("display_name", auth.display_name());
    ctx.insert("token_preview", &token_preview);
    ctx.insert("token_expires_in", &auth.tokens.expires_in);
    ctx.insert("vaultaris_url", state.config.vaultaris_url.as_str());
    ctx.insert("client_id", state.config.client_id.as_str());
    ctx.insert("sdk_version", SDK_VERSION);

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

/// Requires role `admin` (JWT-claim fast path).
pub async fn admin(
    state: web::Data<AppState>,
    auth: AuthContext,
) -> Result<HttpResponse, AppError> {
    auth.require_role("admin")?;
    let mut ctx = Context::new();
    ctx.insert("user", &auth.user);
    ctx.insert("initials", &auth.initials());
    ctx.insert("display_name", auth.display_name());
    ctx.insert("sdk_version", SDK_VERSION);
    render(&state, "admin.html", &ctx)
}

/// Requires permission `reports:read` (JWT-claim fast path).
pub async fn reports(
    state: web::Data<AppState>,
    auth: AuthContext,
) -> Result<HttpResponse, AppError> {
    auth.require_permission("reports:read")?;
    let mut ctx = Context::new();
    ctx.insert("user", &auth.user);
    ctx.insert("initials", &auth.initials());
    ctx.insert("display_name", auth.display_name());
    ctx.insert("sdk_version", SDK_VERSION);
    render(&state, "reports.html", &ctx)
}

/// Requires permission `settings:write` — evaluated **authoritatively**
/// against the Vaultaris server via the SDK. Falls back to the JWT-claim
/// check when `DEMO_TENANT_ID` is not configured.
pub async fn settings(
    state: web::Data<AppState>,
    auth: AuthContext,
) -> Result<HttpResponse, AppError> {
    if state.config.demo_tenant_id.is_some() {
        auth.require_permission_authoritative(&state, "settings", "write")
            .await?;
    } else {
        auth.require_permission("settings:write")?;
    }

    let mut ctx = Context::new();
    ctx.insert("user", &auth.user);
    ctx.insert("initials", &auth.initials());
    ctx.insert("display_name", auth.display_name());
    ctx.insert("sdk_version", SDK_VERSION);
    ctx.insert(
        "authoritative_check",
        &state.config.demo_tenant_id.is_some(),
    );
    render(&state, "settings.html", &ctx)
}

// ─── Helper ───────────────────────────────────────────────────────────────────

fn render(state: &AppState, template: &str, ctx: &Context) -> Result<HttpResponse, AppError> {
    let html = state.templates.render(template, ctx)?;
    Ok(HttpResponse::Ok()
        .content_type("text/html; charset=utf-8")
        .body(html))
}
