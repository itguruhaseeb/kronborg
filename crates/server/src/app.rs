//! Builds the application and its router.

use crate::audit::Audit;
use crate::config::Config;
use crate::crypto::{Keys, new_token, random_bytes};
use crate::db::Db;
use crate::domain::{Holder, Role};
use crate::egress::Egress;
use crate::state::App;
use crate::{admin, console, mcp, registry};
use anyhow::{Context, bail};
use axum::Router;
use axum::extract::{DefaultBodyLimit, State};
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use std::path::Path;
use tower_http::catch_panic::CatchPanicLayer;
use tower_http::set_header::SetResponseHeaderLayer;

/// Writes a file only its owner can read.
fn write_private(path: &Path, body: &str) -> anyhow::Result<()> {
    use std::io::Write;
    let mut o = std::fs::OpenOptions::new();
    o.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut o, 0o600);
    o.open(path).and_then(|mut f| f.write_all(body.as_bytes())).with_context(|| format!("cannot write {}", path.display()))
}

/// Creates the data directory so that only its owner can read the database in it.
fn private_dir(path: &Path) -> std::io::Result<()> {
    let mut b = std::fs::DirBuilder::new();
    b.recursive(true);
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut b, 0o700);
    b.create(path)
}

fn master_key(cfg: &Config) -> anyhow::Result<[u8; 32]> {
    if let Some(k) = cfg.master_key.as_deref().filter(|k| !k.is_empty()) {
        return Keys::parse_master(k);
    }
    if cfg.is_postgres() {
        bail!("set KRONBORG_MASTER_KEY when using PostgreSQL, because all replicas must share it (openssl rand -base64 32)");
    }
    let path = cfg.data_dir.join("master.key");
    if path.exists() {
        return Keys::parse_master(&std::fs::read_to_string(&path)?);
    }
    let key: [u8; 32] = random_bytes();
    write_private(&path, &STANDARD.encode(key))?;
    tracing::warn!(path = %path.display(), "generated a master key; back it up, since stored credentials cannot be read without it");
    Ok(key)
}

pub async fn build(cfg: Config) -> anyhow::Result<(App, tokio::task::JoinHandle<()>)> {
    let url = match cfg.database_url.as_deref().filter(|u| !u.is_empty()) {
        Some(u) => u.to_string(),
        None => {
            private_dir(&cfg.data_dir).with_context(|| format!("cannot create {}", cfg.data_dir.display()))?;
            format!("sqlite://{}?mode=rwc", cfg.data_dir.join("kronborg.db").display())
        }
    };
    cfg.check().map_err(anyhow::Error::msg)?;
    for i in cfg.unusable_issuers() {
        tracing::error!(issuer = i, "KRONBORG_OIDC_ISSUERS has an entry with a #, which no issuer has; it is ignored");
    }
    if cfg.several_issuers() && cfg.operator_issuer().is_none() {
        tracing::warn!(
            "more than one issuer is trusted and KRONBORG_OIDC_OPERATOR_ISSUER names none of them, so operators can sign in with operator tokens only"
        );
    }
    let public = url::Url::parse(cfg.public_url()).context("KRONBORG_PUBLIC_URL is not a valid URL")?;
    let local = matches!(public.host_str(), Some("localhost" | "127.0.0.1" | "[::1]"));
    if public.scheme() != "https" && !local {
        tracing::warn!("the public URL is not https; tokens would cross the network unencrypted");
    }
    let keys = Keys::new(&master_key(&cfg)?);
    let db = Db::connect(&url).await?;
    if db.credentials().await?.is_empty() {
        let given = cfg.bootstrap_token.clone().filter(|t| !t.is_empty());
        if let Some(t) = &given
            && (!t.starts_with("kbo_") || t.len() < 36)
        {
            bail!("KRONBORG_BOOTSTRAP_TOKEN must start with kbo_ and have at least 32 more characters");
        }
        let generated = given.is_none();
        let token = given.unwrap_or_else(|| new_token("kbo"));
        match admin::issue(&db, "bootstrap", Holder::Operator { roles: vec![Role::Admin] }, None, Some(token.clone()), None).await {
            Ok(_) if generated => {
                eprintln!("\n  First administrator token, shown only once:\n\n      {token}\n\n  Sign in at {}\n", cfg.public_url());
            }
            Ok(_) => {}
            // Another replica starting at the same time stored the same token.
            Err(e) if crate::db::is_unique_violation(&e) => {}
            Err(e) => return Err(e),
        }
    }
    registry::reconcile(&db).await.context("cannot bring the database up to this version")?;
    let (audit, writer) = Audit::start_exporting(db.clone(), keys.clone(), crate::otel::start(&cfg)?).await?;
    let egress =
        Egress::with_proxy(cfg.egress_allow.iter().flatten().copied().collect(), cfg.egress_proxy.as_deref().filter(|p| !p.is_empty()))?;
    let app = App::new(cfg, db, keys, audit, egress).await?;
    crate::signin::at_start(&app).await?;
    tokio::spawn(registry::background(app.clone()));
    Ok((app, writer))
}

pub fn router(app: App) -> Router {
    let fixed = |name: header::HeaderName, v: &'static str| SetResponseHeaderLayer::if_not_present(name, HeaderValue::from_static(v));
    let limit = app.config.max_request_bytes;
    // What a browser page at an allowed origin may reach: the MCP endpoint and the document that says how to sign in to it.
    let for_browsers = Router::new()
        .route("/mcp/{slug}", axum::routing::post(mcp::handle).fallback(mcp::method_not_allowed).layer(DefaultBodyLimit::max(limit)))
        .route("/.well-known/oauth-protected-resource/mcp/{slug}", get(mcp::protected_resource).fallback(mcp::method_not_allowed))
        .route("/.well-known/oauth-protected-resource", get(mcp::protected_resource_of_gateway).fallback(mcp::method_not_allowed))
        .layer(axum::middleware::from_fn_with_state(app.clone(), mcp::cors));
    // Model routes read their body themselves, up to a limit of their own, and answer in the provider's error format.
    let models = Router::new()
        .route("/models/{slug}/v1/chat/completions", axum::routing::post(crate::models::proxy::chat_completions))
        .route("/models/{slug}/v1/messages", axum::routing::post(crate::models::proxy::messages))
        .route("/models/{slug}/v1/models", get(crate::models::proxy::list_models))
        .route("/models/{slug}/v1/models/{id}", get(crate::models::proxy::get_model))
        .route("/models/{slug}/{*rest}", axum::routing::any(crate::models::proxy::nothing_here))
        .layer(DefaultBodyLimit::disable());
    Router::new()
        .merge(for_browsers)
        .merge(models)
        .nest("/api", admin::router().layer(DefaultBodyLimit::max(32 << 20)).layer(axum::middleware::from_fn(run_of_apply)))
        .route("/healthz", get(|| async { "ok" }))
        .route("/readyz", get(ready))
        .route("/metrics", get(metrics))
        .fallback(console::serve)
        .layer(CatchPanicLayer::new())
        .layer(fixed(header::X_CONTENT_TYPE_OPTIONS, "nosniff"))
        .layer(fixed(header::REFERRER_POLICY, "no-referrer"))
        .layer(fixed(header::X_FRAME_OPTIONS, "DENY"))
        .layer(fixed(
            header::CONTENT_SECURITY_POLICY,
            "default-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; object-src 'none'; \
             base-uri 'none'; form-action 'self'; frame-ancestors 'none'",
        ))
        .with_state(app)
}

/// Ready while the configuration is known to be current, or was a short while ago.
///
/// A short database outage does not take the data plane down. A long one does: a replica that has
/// not been able to read the configuration for `KRONBORG_MAX_CONFIG_AGE` may have missed a stop, so
/// it serves no agent and says here that traffic should go elsewhere.
async fn ready(State(app): State<App>) -> Response {
    // A probe wants its answer now, also when the database has gone silent.
    let db = matches!(tokio::time::timeout(std::time::Duration::from_secs(1), app.db.epoch()).await, Ok(Ok(_)));
    let ready = !app.shutdown.is_cancelled() && !app.stale();
    let body = serde_json::json!({ "ready": ready, "database": db, "epoch": app.snap().epoch, "config_current": !app.stale() });
    let status = if ready { StatusCode::OK } else { StatusCode::SERVICE_UNAVAILABLE };
    (status, axum::Json(body)).into_response()
}

async fn metrics(State(app): State<App>, req: axum::extract::Request) -> Response {
    if !app.config.public_metrics {
        let ok = match crate::auth::bearer(req.headers()) {
            Some(t) => {
                crate::signin::token_allowed(&app, t, req.method(), "/metrics").await.is_ok()
                    && crate::auth::operator(&app.config, &app.oidc, &app.snap(), t).await.is_ok()
            }
            None => false,
        };
        if !ok {
            return (StatusCode::UNAUTHORIZED, "An operator token is required.").into_response();
        }
    }
    ([(header::CONTENT_TYPE, "text/plain; version=0.0.4")], app.metrics.render()).into_response()
}

/// Answers a request of `kronborg apply` with its run known to every record the request writes.
/// Only a digest is taken: 64 hexadecimal characters, and anything else is not a run.
async fn run_of_apply(req: axum::extract::Request, next: axum::middleware::Next) -> axum::response::Response {
    let run = req.headers().get(crate::audit::APPLY_HEADER).and_then(|v| v.to_str().ok()).map(str::to_ascii_lowercase);
    match run.filter(|r| r.len() == 64 && r.bytes().all(|b| b.is_ascii_hexdigit())) {
        Some(run) => crate::audit::APPLY.scope(run, next.run(req)).await,
        None => next.run(req).await,
    }
}
