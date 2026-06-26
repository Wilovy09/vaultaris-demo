use actix_web::{HttpResponse, http::StatusCode};

#[derive(Debug, thiserror::Error)]
pub enum AppError {
    #[error("template error: {0}")]
    Template(#[from] tera::Error),

    #[error("http error: {0}")]
    Http(#[from] reqwest::Error),

    #[error("session error: {0}")]
    Session(String),

    #[error("oauth state mismatch — possible CSRF")]
    OAuthStateMismatch,

    #[error("token exchange failed: {0}")]
    TokenExchange(String),

    #[error("json error: {0}")]
    Json(#[from] serde_json::Error),

    /// Redirects to /login; not a real error page.
    #[error("not authenticated")]
    NotAuthenticated,

    /// Access denied: the user is authenticated but missing a required role or
    /// permission. Rendered as a 403 page with context about what was needed.
    #[error("forbidden: requires {required}")]
    Forbidden {
        required: String,
        held: Vec<String>,
    },
}

impl actix_web::ResponseError for AppError {
    fn status_code(&self) -> StatusCode {
        match self {
            AppError::NotAuthenticated => StatusCode::FOUND,
            _ => StatusCode::INTERNAL_SERVER_ERROR,
        }
    }

    fn error_response(&self) -> HttpResponse {
        match self {
            AppError::NotAuthenticated => HttpResponse::Found()
                .append_header(("Location", "/login"))
                .finish(),

            AppError::Forbidden { required, held } => {
                let held_str = if held.is_empty() {
                    "none".to_string()
                } else {
                    held.join(", ")
                };
                let body = format!(
                    r#"<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>403 Forbidden — Vaultaris Demo</title>
  <style>
    body{{background:#08090C;color:#ECEDEE;font-family:system-ui;display:flex;
          align-items:center;justify-content:center;min-height:100vh;margin:0}}
    .box{{max-width:520px;padding:2rem;border:1px solid #333945;border-radius:6px;
           background:#12151B}}
    h1{{color:#F87171;font-size:1.25rem;margin:0 0 .75rem}}
    .row{{margin:.5rem 0;font-size:.875rem}}
    .label{{color:#8A90A0;font-size:.75rem;font-family:monospace;letter-spacing:.1em;
             text-transform:uppercase;margin-bottom:2px}}
    .val{{font-family:monospace;color:#B8BCC4}}
    .need{{color:#F87171}}
    a{{color:#7FFFD4;text-underline-offset:3px}}
    p{{color:#B8BCC4;font-size:.875rem;margin:.75rem 0}}
  </style>
</head>
<body>
  <div class="box">
    <h1>403 — Access Denied</h1>
    <p>You are authenticated but do not have the required access for this resource.</p>
    <div class="row">
      <div class="label">Requires</div>
      <div class="val need">{required}</div>
    </div>
    <div class="row">
      <div class="label">You hold</div>
      <div class="val">{held_str}</div>
    </div>
    <p style="margin-top:1.25rem">
      <a href="/dashboard">← Dashboard</a> &nbsp;·&nbsp;
      <a href="/">Home</a>
    </p>
  </div>
</body>
</html>"#
                );
                HttpResponse::Forbidden()
                    .content_type("text/html; charset=utf-8")
                    .body(body)
            }

            err => {
                let body = format!(
                    r#"<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>Error — Vaultaris Demo</title>
  <style>
    body{{background:#08090C;color:#ECEDEE;font-family:system-ui;display:flex;align-items:center;
          justify-content:center;min-height:100vh;margin:0}}
    .box{{max-width:480px;padding:2rem;border:1px solid #333945;border-radius:6px;
           background:#12151B}}
    h1{{color:#F87171;font-size:1.25rem;margin:0 0 .75rem}}
    p{{color:#B8BCC4;margin:0 0 1.25rem;font-size:.9rem}}
    a{{color:#7FFFD4;text-underline-offset:3px}}
  </style>
</head>
<body>
  <div class="box">
    <h1>Something went wrong</h1>
    <p>{err}</p>
    <a href="/">← Back home</a>
  </div>
</body>
</html>"#
                );
                HttpResponse::InternalServerError()
                    .content_type("text/html; charset=utf-8")
                    .body(body)
            }
        }
    }
}
