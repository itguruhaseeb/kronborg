//! Console sign-in through the company's OpenID Connect provider, and the sessions it gives.
//!
//! The gateway runs the authorization code flow itself (`codeflow`), so no token reaches the
//! browser. The browser holds one cookie with a random value. The database holds a hash of that
//! value with the person, their console roles and a sealed refresh token, so a session works on
//! every replica and ends on all of them at once.
//!
//! A session is about a person. Whether that person has console roles is a second question, which
//! `operator` asks on top of `person`.

use crate::admin::{ApiError, need};
use crate::audit::Event;
use crate::auth::Operator;
use crate::codeflow::{self, FlowError, Pending, Provider};
use crate::crypto::{random_bytes, token_hash};
use crate::db::SessionRow;
use crate::domain::Role;
use crate::state::App;
use axum::extract::{Query, State};
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde::Deserialize;
use serde_json::{Value, json};
use std::collections::HashMap;

/// The cookie of a session. The `__Host-` name makes a browser take it only over HTTPS, for this
/// host alone and for every path, so no other site under the same domain can set or read it.
pub const COOKIE: &str = "__Host-kronborg_session";
/// The cookie that remembers a sign-in between leaving for the provider and coming back.
const PENDING: &str = "__Host-kronborg_signin";
/// A session is renewed at the provider at least this often, so that a group taken from a person
/// ends their access within this time.
const RENEW_SECONDS: i64 = 3600;
/// How long one replica may take to renew a session before another may try.
const CLAIM_SECONDS: i64 = 20;

/// The person a session belongs to.
#[derive(Debug, Clone)]
pub struct Identity {
    /// `user:<issuer>#<subject>`, or the short form while one issuer is trusted.
    pub label: String,
    pub issuer: String,
    pub subject: String,
    /// Console roles. Empty for a person who is signed in and is no operator.
    pub roles: Vec<Role>,
    /// What the console repeats in a header of every changing request.
    pub csrf: String,
    /// What the provider calls the person, or empty. For display only.
    pub name: String,
}

fn cookie<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(';'))
        .find_map(|c| c.trim().strip_prefix(name)?.strip_prefix('='))
        .filter(|v| !v.is_empty())
}

fn set_cookie(name: &str, value: &str, seconds: i64) -> HeaderValue {
    HeaderValue::from_str(&format!("{name}={value}; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age={seconds}"))
        .expect("cookie values are base64")
}

/// Takes the session cookie from the browser.
pub fn forget() -> HeaderValue {
    set_cookie(COOKIE, "", 0)
}

fn now() -> i64 {
    chrono::Utc::now().timestamp()
}

fn unauthorized(m: &str) -> ApiError {
    ApiError(StatusCode::UNAUTHORIZED, m.into())
}

/// Whether the gateway is set up to sign people in through the provider.
pub fn offered(app: &App) -> bool {
    app.config.operator_issuer().is_some() && app.config.oidc_client_id.as_deref().is_some_and(|c| !c.is_empty())
}

async fn provider(app: &App) -> Option<Provider> {
    let (issuer, client) = (app.config.operator_issuer()?, app.config.oidc_client_id.as_deref().filter(|c| !c.is_empty())?);
    let meta = app.oidc.metadata(issuer).await?;
    Provider::from_metadata(&meta, issuer, client, app.config.oidc_client_secret.as_deref(), &app.config.oidc_console_scopes).ok()
}

fn redirect_uri(app: &App) -> String {
    format!("{}/api/session/callback", app.config.public_url().trim_end_matches('/'))
}

/// An address inside the console, or nothing. What is not on this list is not gone back to, so the
/// sign-in cannot be used to send a person somewhere else.
pub fn console_address(wanted: &str) -> Option<&str> {
    let rest = wanted.strip_prefix("/#/")?;
    let fine = |c: char| c.is_ascii_alphanumeric() || "/_-.?=&%:".contains(c);
    (rest.len() <= 300 && rest.chars().all(fine)).then_some(wanted)
}

async fn record(app: &App, actor: &str, action: &str, outcome: &str, detail: Value) {
    let e = Event { kind: "admin", actor: actor.into(), action: action.into(), target: actor.into(), outcome: outcome.into(), detail };
    if let Err(e) = app.audit.record(e).await {
        tracing::error!(error = %e, action, "cannot write the audit record of a sign-in");
    }
}

fn to(location: &str) -> Response {
    let mut r = StatusCode::SEE_OTHER.into_response();
    r.headers_mut().insert(header::LOCATION, HeaderValue::from_str(location).unwrap_or(HeaderValue::from_static("/")));
    r.headers_mut().insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    r
}

/// Back to the console's sign-in page with a word that it turns into a sentence.
fn back(problem: &str) -> Response {
    let mut r = to(&format!("/?signin={problem}"));
    r.headers_mut().append(header::SET_COOKIE, set_cookie(PENDING, "", 0));
    r
}

// ---------- Sign-in ----------

#[derive(Deserialize)]
struct Start {
    #[serde(default)]
    return_to: String,
}

/// Sends the browser to the provider.
async fn start(State(app): State<App>, Query(q): Query<Start>) -> Response {
    let Some(p) = provider(&app).await else {
        return if offered(&app) {
            back("unreachable")
        } else {
            (StatusCode::NOT_FOUND, Json(json!({ "error": "Sign-in through a provider is not set up." }))).into_response()
        };
    };
    let Ok((url, pending)) = codeflow::start(&p, &redirect_uri(&app), &[]) else { return back("unreachable") };
    let remembered = json!({ "flow": pending, "return_to": console_address(&q.return_to).unwrap_or("/") });
    let mut r = to(&url);
    r.headers_mut().append(
        header::SET_COOKIE,
        set_cookie(PENDING, &app.keys.seal("signin", remembered.to_string().as_bytes()), codeflow::PENDING_SECONDS),
    );
    r
}

/// Takes the browser back from the provider and, when everything holds, gives it a session.
async fn callback(State(app): State<App>, headers: HeaderMap, Query(q): Query<HashMap<String, String>>) -> Response {
    let issuer = app.config.operator_issuer().unwrap_or_default().to_string();
    // A refusal before the provider has vouched for anybody goes to the log and the failure count, and
    // not to the audit log: this address is open to everyone, and nobody may fill the audit log through it.
    let refuse = |reason: String| {
        let app = app.clone();
        async move {
            app.metrics.auth_failures.with_label_values(&["signin"]).inc();
            tracing::warn!(reason, "a sign-in to the console was refused");
        }
    };
    let remembered = cookie(&headers, PENDING)
        .and_then(|sealed| app.keys.open("signin", sealed).ok())
        .and_then(|raw| serde_json::from_slice::<Value>(&raw).ok())
        .and_then(|v| {
            Some((serde_json::from_value::<Pending>(v["flow"].clone()).ok()?, v["return_to"].as_str().unwrap_or("/").to_string()))
        })
        .filter(|(p, _)| p.until >= now());
    let Some((pending, return_to)) = remembered else {
        refuse("this browser has no sign-in under way, or it took longer than ten minutes".into()).await;
        return back("expired");
    };
    let Some(p) = provider(&app).await else {
        refuse("the provider could not be reached".into()).await;
        return back("unreachable");
    };
    let tokens = match codeflow::finish(&app.oidc, &app.egress, &p, &pending, &q, &[]).await {
        Ok(t) => t,
        Err(e) => {
            let word = if matches!(e, FlowError::Provider(_)) { "provider" } else { "refused" };
            refuse(e.to_string()).await;
            return back(word);
        }
    };
    let claims = tokens.id_claims.unwrap_or_default();
    let subject = claims["sub"].as_str().unwrap_or_default().to_string();
    let label = crate::auth::user_label(&app.config, &issuer, &subject);
    let roles = crate::auth::roles_of(&app.config, &claims);
    if roles.is_empty() {
        record(
            &app,
            &label,
            "session.refuse",
            "denied",
            json!({ "issuer": issuer, "subject": subject, "reason": "none of the person's groups gives a console role" }),
        )
        .await;
        return back("no-role");
    }
    let (id, at) = (URL_SAFE_NO_PAD.encode(random_bytes::<32>()), now());
    let hard_end = at + i64::from(app.config.session_hours) * 3600;
    let row = SessionRow {
        id: token_hash(&id),
        label: label.clone(),
        issuer: issuer.clone(),
        subject: subject.clone(),
        roles: json!(roles).to_string(),
        csrf: URL_SAFE_NO_PAD.encode(random_bytes::<24>()),
        created_at: at,
        renew_at: renewal(&claims, at),
        hard_end,
        renewing_until: 0,
        refresh: tokens.refresh_token.map(|t| app.keys.seal("session-refresh", t.as_bytes())).unwrap_or_default(),
        ended_at: 0,
        name: display_name(&claims),
    };
    if let Err(e) = app.db.session_insert(&row).await {
        tracing::error!(error = %e, "cannot store a console session");
        return back("unreachable");
    }
    record(
        &app,
        &label,
        "session.create",
        "ok",
        json!({ "issuer": issuer, "subject": subject, "roles": roles, "through": "provider", "until": hard_end }),
    )
    .await;
    let mut r = to(&return_to);
    r.headers_mut().append(header::SET_COOKIE, set_cookie(COOKIE, &id, hard_end - at));
    r.headers_mut().append(header::SET_COOKIE, set_cookie(PENDING, "", 0));
    r
}

/// What the provider calls the person: the `name` claim, or else `preferred_username`. It is shown
/// beside issuer and subject and nothing else is done with it, so it is cut short and kept to one line.
fn display_name(claims: &Value) -> String {
    let said = ["name", "preferred_username"]
        .iter()
        .filter_map(|c| claims[*c].as_str())
        .map(str::trim)
        .find(|n| !n.is_empty())
        .unwrap_or_default();
    said.chars().filter(|c| !c.is_control()).take(80).collect()
}

/// When a session has to be renewed next: when its ID token runs out, and after an hour at the latest.
fn renewal(claims: &Value, at: i64) -> i64 {
    claims["exp"].as_i64().unwrap_or(at).clamp(at, at + RENEW_SECONDS)
}

// ---------- Sessions ----------

fn identity(row: &SessionRow) -> Identity {
    let roles = serde_json::from_str(&row.roles).unwrap_or_default();
    Identity {
        label: row.label.clone(),
        issuer: row.issuer.clone(),
        subject: row.subject.clone(),
        roles,
        csrf: row.csrf.clone(),
        name: row.name.clone(),
    }
}

async fn end(app: &App, row: &SessionRow, why: &str) {
    if app.db.session_end(&row.id, now()).await.unwrap_or(false) {
        record(app, &row.label, "session.end", "ok", json!({ "issuer": row.issuer, "subject": row.subject, "reason": why })).await;
    }
}

/// Renews a session at the provider: new tokens for the refresh token, and the roles read again from the groups.
async fn renew(app: &App, row: &SessionRow) -> Result<SessionRow, ApiError> {
    let again = || unauthorized("The session could not be renewed just now. Try again, or sign in again.");
    if row.refresh.is_empty() {
        end(app, row, "it ran out and the provider gave nothing to renew it with").await;
        return Err(unauthorized("The session has ended. Sign in again."));
    }
    let at = now();
    if !app.db.session_claim(&row.id, at, at + CLAIM_SECONDS).await? {
        // Another request is renewing it, here or on another replica. Its result is this one's too.
        for _ in 0..40 {
            tokio::time::sleep(std::time::Duration::from_millis(150)).await;
            match app.db.session(&row.id).await? {
                Some(r) if r.ended_at == 0 && r.renew_at > now() => return Ok(r),
                Some(r) if r.ended_at == 0 && r.renewing_until >= now() => {}
                _ => break,
            }
        }
        return Err(again());
    }
    let Some(p) = provider(app).await else {
        app.db.session_unclaim(&row.id).await?;
        return Err(again());
    };
    let Ok(refresh) = app.keys.open("session-refresh", &row.refresh).map(|b| String::from_utf8_lossy(&b).into_owned()) else {
        end(app, row, "what renews it could not be read with this master key").await;
        return Err(unauthorized("The session has ended. Sign in again."));
    };
    let tokens = match codeflow::refresh(&app.oidc, &app.egress, &p, &refresh, &[]).await {
        Ok(t) => t,
        // The provider answered and said no: the person was signed out there, or removed.
        Err(FlowError::Exchange(m)) if m.starts_with("status 4") => {
            end(app, row, "the provider did not renew it").await;
            return Err(unauthorized("The session has ended. Sign in again."));
        }
        Err(FlowError::Exchange(_)) => {
            app.db.session_unclaim(&row.id).await?;
            return Err(again());
        }
        Err(_) => {
            end(app, row, "the provider's answer to the renewal was not acceptable").await;
            return Err(unauthorized("The session has ended. Sign in again."));
        }
    };
    let claims = tokens.id_claims.unwrap_or_default();
    if claims["sub"].as_str() != Some(row.subject.as_str()) {
        end(app, row, "the renewal was answered for another person").await;
        return Err(unauthorized("The session has ended. Sign in again."));
    }
    let roles = crate::auth::roles_of(&app.config, &claims);
    let before: Vec<Role> = serde_json::from_str(&row.roles).unwrap_or_default();
    if roles.is_empty() {
        end(app, row, "none of the person's groups gives a console role any more").await;
        return Err(unauthorized("Your account no longer has a role in this console."));
    }
    let sealed = tokens.refresh_token.map(|t| app.keys.seal("session-refresh", t.as_bytes())).unwrap_or_else(|| row.refresh.clone());
    let next = SessionRow {
        roles: json!(roles).to_string(),
        renew_at: renewal(&claims, now()),
        refresh: sealed,
        renewing_until: 0,
        ..row.clone()
    };
    if !app.db.session_renewed(&row.id, &next.roles, next.renew_at, &next.refresh).await? {
        return Err(unauthorized("The session has ended. Sign in again."));
    }
    if roles != before {
        record(
            app,
            &row.label,
            "session.renew",
            "ok",
            json!({ "issuer": row.issuer, "subject": row.subject, "roles": roles, "before": before }),
        )
        .await;
    }
    Ok(next)
}

/// The session that a request's cookie names, renewed where it was due. `Ok(None)` without the cookie.
async fn session(app: &App, headers: &HeaderMap) -> Result<Option<Identity>, ApiError> {
    let Some(id) = cookie(headers, COOKIE) else { return Ok(None) };
    let ended = || unauthorized("The session has ended. Sign in again.");
    let row = app.db.session(&token_hash(id)).await?.filter(|r| r.ended_at == 0).ok_or_else(ended)?;
    if row.hard_end <= now() {
        end(app, &row, "it reached the longest time a session lasts").await;
        return Err(ended());
    }
    let row = if row.renew_at <= now() { renew(app, &row).await? } else { row };
    Ok(Some(identity(&row)))
}

/// The person a request comes from, where it carries a session. Roles are not asked for.
pub async fn person(app: &App, headers: &HeaderMap) -> Option<Identity> {
    session(app, headers).await.ok().flatten()
}

/// The operator that a request's session stands for. `Ok(None)` where the request carries no session cookie.
///
/// A request that changes something must also show that the console sent it: it repeats the
/// session's own value in a header, which a page of another site cannot read, and if the browser
/// names an origin it must be the gateway's.
pub async fn operator(app: &App, method: &Method, headers: &HeaderMap) -> Result<Option<Operator>, ApiError> {
    let Some(who) = session(app, headers).await? else { return Ok(None) };
    if !matches!(*method, Method::GET | Method::HEAD | Method::OPTIONS) {
        let sent = headers.get("x-kronborg-console").and_then(|v| v.to_str().ok()).unwrap_or_default();
        let same = sent.len() == who.csrf.len() && sent.bytes().zip(who.csrf.bytes()).fold(0, |a, (x, y)| a | (x ^ y)) == 0;
        let own = crate::egress::origin(app.config.public_url());
        let foreign = headers.get(header::ORIGIN).is_some_and(|o| o.to_str().ok().map(|o| o.trim_end_matches('/')) != own.as_deref());
        if !same || foreign {
            return Err(ApiError(StatusCode::FORBIDDEN, "This request did not come from the console.".into()));
        }
    }
    if who.roles.is_empty() {
        return Err(ApiError(StatusCode::FORBIDDEN, "Your account has no role in this console.".into()));
    }
    Ok(Some(Operator { label: who.label, roles: who.roles, through_provider: true }))
}

/// Ends the session of a request, if it has one, and says where the browser can end it at the provider too.
///
/// The session is ended in the database first, which holds on every replica at once, and nothing
/// here waits for the provider.
pub async fn sign_out(app: &App, headers: &HeaderMap) -> (Option<String>, HeaderValue) {
    let mut provider_address = None;
    if let Some(id) = cookie(headers, COOKIE)
        && let Ok(Some(row)) = app.db.session(&token_hash(id)).await
    {
        end(app, &row, "the person signed out").await;
        // Only a document that is at hand: a provider that is down must not hold up a sign-out.
        if let (Some(issuer), Some(client)) = (app.config.operator_issuer(), app.config.oidc_client_id.as_deref())
            && let Ok(Some(meta)) = tokio::time::timeout(std::time::Duration::from_secs(2), app.oidc.metadata(issuer)).await
            && let Some(mut url) = meta["end_session_endpoint"].as_str().and_then(|u| url::Url::parse(u).ok())
        {
            url.query_pairs_mut()
                .append_pair("client_id", client)
                .append_pair("post_logout_redirect_uri", &format!("{}/", app.config.public_url().trim_end_matches('/')));
            provider_address = Some(url.to_string());
        }
    }
    (provider_address, forget())
}

// ---------- Operator tokens ----------

/// Whether this token is the first administrator's, the one account that still signs in with a
/// token while operator tokens are refused.
fn first_administrator(app: &App, token: &str) -> bool {
    let hash = token_hash(token);
    match app.config.bootstrap_token.as_deref().filter(|t| !t.is_empty()) {
        Some(t) => token_hash(t) == hash,
        // The gateway made the token itself at its first start: the oldest operator credential, under that name.
        None => {
            let snap = app.snap();
            let operators = || snap.credentials.iter().filter(|(_, c)| matches!(c.holder, crate::domain::Holder::Operator { .. }));
            let oldest = operators().min_by(|a, b| a.1.created_at.cmp(&b.1.created_at)).map(|(h, _)| h.as_str());
            oldest == Some(hash.as_str()) && snap.credentials.get(&hash).is_some_and(|c| c.name == "bootstrap")
        }
    }
}

/// Decides whether an operator token may be used now, and keeps the record that the setting asks for.
///
/// While operator tokens are switched off, only the first administrator's is taken. Every request
/// made with it is in the audit log, and so is every refused use of a token that is an operator's.
pub async fn token_allowed(app: &App, token: &str, method: &Method, path: &str) -> Result<(), ApiError> {
    if !token.starts_with("kbo_") || !app.db.tokens_off().await? {
        return Ok(());
    }
    let name = app.snap().credentials.get(&token_hash(token)).filter(|c| c.active()).map(|c| format!("operator:{}", c.name));
    let detail = json!({ "method": method.as_str(), "path": path });
    if first_administrator(app, token) {
        // A first administrator's token that was revoked is refused a moment later, like any unknown token.
        if let Some(n) = &name {
            record(app, n, "emergency.use", "ok", detail).await;
        }
        return Ok(());
    }
    if let Some(n) = name {
        record(app, &n, "operator.refuse", "denied", detail).await;
    }
    Err(unauthorized("Operator tokens are switched off. Sign in through your company's sign-in."))
}

// ---------- The API ----------

/// What the sign-in page needs to know before anybody is signed in.
async fn options(State(app): State<App>) -> Result<Json<Value>, ApiError> {
    Ok(Json(
        json!({ "provider": offered(&app), "issuer": app.config.operator_issuer().filter(|_| offered(&app)), "tokens": !app.db.tokens_off().await? }),
    ))
}

async fn token_setting(State(app): State<App>, op: Operator) -> Result<Json<Value>, ApiError> {
    need(&op, Role::Admin)?;
    Ok(Json(json!({ "allowed": !app.db.tokens_off().await?, "provider": offered(&app), "through_provider": op.through_provider })))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TokenSetting {
    allowed: bool,
}

/// Switches operator tokens off or on again.
///
/// Off is for an administrator who is signed in through the provider in this very session: that
/// shows that sign-in through the provider works for an administrator, so that switching tokens off
/// locks nobody out.
async fn set_token_setting(State(app): State<App>, op: Operator, Json(b): Json<TokenSetting>) -> Result<Json<Value>, ApiError> {
    need(&op, Role::Admin)?;
    if !b.allowed && !op.through_provider {
        return Err(ApiError(
            StatusCode::FORBIDDEN,
            "Sign in through your company's sign-in first, as an administrator, and switch operator tokens off from that session. That shows it works before tokens stop working.".into(),
        ));
    }
    let before = !app.db.tokens_off().await?;
    app.db.set_tokens_off(!b.allowed).await?;
    if before != b.allowed {
        crate::admin::log(&app, &op, "settings.operator_tokens", "operator tokens", json!({ "allowed": b.allowed })).await?;
    }
    Ok(Json(json!({ "allowed": b.allowed })))
}

/// The open sessions, for an administrator. Nothing in it can be used to take a session over.
async fn list(State(app): State<App>, op: Operator) -> Result<Json<Value>, ApiError> {
    need(&op, Role::Admin)?;
    let iso = |t: i64| chrono::DateTime::from_timestamp(t, 0).map(|d| d.to_rfc3339_opts(chrono::SecondsFormat::Secs, true));
    let rows = app.db.sessions_open(now()).await?;
    let view = |r: &SessionRow| json!({ "person": r.label, "issuer": r.issuer, "subject": r.subject, "roles": serde_json::from_str::<Value>(&r.roles).unwrap_or_default(), "name": r.name, "since": iso(r.created_at), "until": iso(r.hard_end) });
    Ok(Json(json!(rows.iter().map(view).collect::<Vec<_>>())))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct EndOf {
    person: String,
}

/// Ends every session of one person, on every replica at once.
async fn end_of(State(app): State<App>, op: Operator, Json(b): Json<EndOf>) -> Result<Json<Value>, ApiError> {
    need(&op, Role::Admin)?;
    let ended = app.db.sessions_end_of(b.person.trim(), now()).await?;
    crate::admin::log(&app, &op, "session.end_all", b.person.trim(), json!({ "sessions": ended })).await?;
    Ok(Json(json!({ "ended": ended })))
}

pub fn router() -> Router<App> {
    Router::new()
        .route("/session/options", get(options))
        .route("/session/start", get(start))
        .route("/session/callback", get(callback))
        .route("/sessions", get(list))
        .route("/sessions/end", post(end_of))
        .route("/settings/operator-tokens", get(token_setting).put(set_token_setting))
}

/// Removes what is left of sessions that ended more than a day ago.
pub async fn sweep(app: &App) {
    if let Err(e) = app.db.sessions_forget(now() - 86_400).await {
        tracing::warn!(error = %e, "cannot remove ended console sessions");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_console_addresses_are_gone_back_to() {
        for fine in ["/#/", "/#/approvals", "/#/runs/one?run=ticket-4811&caller=consumer:support-copilot", "/#/connect/orders"] {
            assert_eq!(console_address(fine), Some(fine));
        }
        for bad in [
            "",
            "/",
            "//evil.example",
            "https://evil.example/#/x",
            "/#/x\r\nSet-Cookie: a=b",
            "/api/stop",
            "/#/a b",
            "/#/@evil.example",
            "\\#/x",
        ] {
            assert_eq!(console_address(bad), None, "{bad:?}");
        }
        assert_eq!(console_address(&format!("/#/{}", "a".repeat(301))), None);
    }

    #[test]
    fn a_display_name_is_one_short_line() {
        assert_eq!(display_name(&json!({ "name": " Dana Example ", "preferred_username": "dana" })), "Dana Example");
        assert_eq!(display_name(&json!({ "name": "", "preferred_username": "dana" })), "dana");
        assert_eq!(display_name(&json!({ "name": 7 })), "");
        assert_eq!(display_name(&json!({ "name": "Dana\nadmin\u{1b}[31m" })), "Danaadmin[31m");
        assert_eq!(display_name(&json!({ "name": "x".repeat(500) })).chars().count(), 80);
    }

    #[test]
    fn a_session_is_renewed_within_the_hour_at_the_latest() {
        let at = 1_800_000_000;
        assert_eq!(renewal(&json!({ "exp": at + 300 }), at), at + 300);
        assert_eq!(renewal(&json!({ "exp": at + 86_400 }), at), at + RENEW_SECONDS);
        assert_eq!(renewal(&json!({}), at), at);
        assert_eq!(renewal(&json!({ "exp": at - 50 }), at), at);
    }

    #[test]
    fn the_cookie_is_for_this_host_over_https_and_not_for_scripts() {
        let c = set_cookie(COOKIE, "abc", 60);
        assert_eq!(c.to_str().unwrap(), "__Host-kronborg_session=abc; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age=60");
    }
}
