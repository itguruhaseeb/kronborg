//! Console sign-in through the company's OpenID Connect provider, and the sessions it gives.
//!
//! The gateway runs the authorization code flow itself (`codeflow`), so no token reaches the
//! browser. The browser holds one cookie with a random value. The database holds a hash of that
//! value with the person, their console roles and a sealed refresh token, so a session works on
//! every replica and ends on all of them at once.
//!
//! A session is about a person. Whether that person has console roles is a second question, which
//! `operator` asks on top of `person`.

use crate::admin::{ApiError, conflict, need};
use crate::audit::{Event, Stored, Together};
use crate::auth::Operator;
use crate::codeflow::{self, FlowError, Pending, Provider};
use crate::crypto::{random_bytes, token_hash};
use crate::db::SessionRow;
use crate::domain::{Credential, Holder, Role};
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
    // A person without a console role is let in only while a service lets people connect their own
    // account. They reach their own connections and nothing else (`member`).
    if roles.is_empty() && !crate::connections::offered(&app).await {
        record(
            &app,
            &label,
            "session.refuse",
            "denied",
            json!({ "issuer": issuer, "subject": subject, "reason": "none of the person's groups gives a console role" }),
        )
        .await;
        // Somebody who followed an address to connect an account is told that nothing asks for one
        // any more, and not that they lack a role they never wanted.
        return back(if return_to.starts_with("/#/connections") { "nothing-to-connect" } else { "no-role" });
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
    // No session without its record: the two are stored in one transaction, and the browser gets the cookie only after it.
    let signed_in = Event {
        kind: "admin",
        actor: label.clone(),
        action: "session.create".into(),
        target: label.clone(),
        outcome: "ok".into(),
        detail: json!({ "issuer": issuer, "subject": subject, "roles": roles, "through": "provider", "until": hard_end }),
    };
    let Ok(slot) = app.audit.reserve().await else {
        tracing::error!("the audit log takes no record, so nobody is signed in");
        return back("unreachable");
    };
    let mut stored = slot.fill_with(signed_in, Together::Session(Box::new(row.clone())));
    match tokio::time::timeout(std::time::Duration::from_secs(10), &mut stored).await {
        Ok(Ok(Stored::Yes)) => {}
        Ok(_) => {
            tracing::error!("cannot store a console session with its audit record, so nobody is signed in");
            return back("unreachable");
        }
        Err(_) => {
            // The writer does not give up on a write that the database has not confirmed. Should it go through after all,
            // the session is ended at once: the browser never got its cookie.
            tracing::error!("the database did not confirm a console session in time, so nobody is signed in");
            tokio::spawn(async move {
                if stored.await == Ok(Stored::Yes) {
                    end(&app, &row, "the database confirmed the sign-in too late, and the browser never got it").await;
                }
            });
            return back("unreachable");
        }
    }
    remember(&app, &row).await;
    let mut r = to(&return_to);
    r.headers_mut().append(header::SET_COOKIE, set_cookie(COOKIE, &id, hard_end - at));
    r.headers_mut().append(header::SET_COOKIE, set_cookie(PENDING, "", 0));
    r
}

/// What the provider calls the person: the `name` claim, or else `preferred_username`. It is shown
/// beside issuer and subject and nothing else is done with it, so it is cut short and kept to one
/// line. Characters that draw nothing or turn the direction of the text are taken out first, so a
/// name cannot be drawn as something it does not say; a name of only such characters is no name.
/// Whether a name a provider gave reads like one of the gateway's own labels, such as
/// `operator:bootstrap`. Such a name is not shown: beside a subject it would read as another actor.
pub(crate) fn like_a_label(name: &str) -> bool {
    let kind = name.split(':').next().unwrap_or_default().trim().to_ascii_lowercase();
    name.contains(':')
        && ["operator", "user", "agent", "consumer", "group", "service", "server", "system", "key", "session"].contains(&kind.as_str())
        || ["system", "public", "authenticated", "the reading account"].contains(&name.trim().to_ascii_lowercase().as_str())
}

fn display_name(claims: &Value) -> String {
    ["name", "preferred_username"]
        .iter()
        .filter_map(|c| claims[*c].as_str())
        .map(|n| shown(n, 80))
        .find(|n| !n.is_empty() && !like_a_label(n))
        .unwrap_or_default()
}

/// Text from outside that a page shows beside what the gateway knows: a person's name, the id and
/// the name of an account at an API, a scope. Control characters and characters that draw nothing
/// or turn the direction of the text are taken out, so that it cannot be drawn as something it
/// does not say, and it is cut to `most` characters. Nothing is decided by what is left.
pub(crate) fn shown(text: &str, most: usize) -> String {
    let kept: String = text.chars().filter(|c| !c.is_control() && !unseen(*c)).collect();
    kept.trim().chars().take(most).collect::<String>().trim_end().to_string()
}

/// Characters that draw nothing or turn the direction of the text: zero-width characters,
/// direction marks and overrides, the separators of lines and paragraphs, the soft hyphen, fillers
/// and tag characters.
pub(crate) fn unseen(c: char) -> bool {
    matches!(
        c,
        '\u{00ad}'
            | '\u{034f}'
            | '\u{061c}'
            | '\u{115f}'..='\u{1160}'
            | '\u{17b4}'..='\u{17b5}'
            | '\u{180b}'..='\u{180f}'
            | '\u{200b}'..='\u{200f}'
            | '\u{2028}'..='\u{202e}'
            | '\u{2060}'..='\u{206f}'
            | '\u{3164}'
            | '\u{feff}'
            | '\u{ffa0}'
            | '\u{e0000}'..='\u{e007f}'
    )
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

/// How long a person's name is kept for display after they last signed in or their session was last renewed.
pub const NAME_KEPT: i64 = 90 * 86_400;
/// How many names one page is given. The newest are the ones its lines name.
const NAMES: i64 = 10_000;

/// Keeps the name for the pages that show this person after the session is gone. A sign-in does
/// not fail for it.
async fn remember(app: &App, row: &SessionRow) {
    if let Err(e) = app.db.person_seen(&row.label, &row.name, now()).await {
        tracing::warn!(error = %e, "cannot keep a person's name for display");
    }
}

/// The names the console shows beside subjects: what the provider called each person at their
/// last sign-in. Whoever has a role in the console sees subjects already, and gets the names with them.
async fn people(State(app): State<App>, _op: Operator) -> Result<Json<Value>, ApiError> {
    let names: serde_json::Map<String, Value> =
        app.db.people(now() - NAME_KEPT, NAMES).await?.into_iter().filter(|(_, n)| !like_a_label(n)).map(|(l, n)| (l, n.into())).collect();
    Ok(Json(json!({ "names": names, "kept_days": NAME_KEPT / 86_400 })))
}

/// Forgets one person's name at once. The record says whose, by the subject, and never the name.
async fn forget_person(State(app): State<App>, op: Operator, Json(b): Json<EndOf>) -> Result<Json<Value>, ApiError> {
    need(&op, Role::Admin)?;
    // Only a label that a name is kept for is ever recorded: what somebody typed in its place, a
    // name for one, goes into no record and no log line.
    let label = b.person.trim();
    if label.len() > 600 || !app.db.person_forget(label).await? {
        return Err(ApiError(
            StatusCode::NOT_FOUND,
            "No name is kept for this person. Give the person as the list shows them, such as user:<subject>.".into(),
        ));
    }
    crate::admin::log(&app, &op, "person.forget", label, json!({})).await?;
    Ok(Json(json!({ "forgotten": true })))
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
    let claim = at + CLAIM_SECONDS;
    if !app.db.session_claim(&row.id, at, claim).await? {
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
        app.db.session_unclaim(&row.id, claim).await?;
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
            app.db.session_unclaim(&row.id, claim).await?;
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
    if roles.is_empty() && !crate::connections::offered(app).await {
        let why = if before.is_empty() {
            "no service lets people connect an account any more, and the person has no console role"
        } else {
            "none of the person's groups gives a console role any more"
        };
        end(app, row, why).await;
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
    if !app.db.session_renewed(&row.id, &next.roles, next.renew_at, &next.refresh, claim).await? {
        // The session ended meanwhile, or this replica held the answer for longer than its claim lasted
        // and another has renewed since. Either way nothing of this answer is kept.
        let open = app.db.session(&row.id).await?.is_some_and(|r| r.ended_at == 0);
        return Err(if open { again() } else { unauthorized("The session has ended. Sign in again.") });
    }
    remember(app, &next).await;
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

/// The person that a request's session stands for, with or without a console role. `Ok(None)`
/// where the request carries no session cookie.
///
/// A request that changes something must also show that the console sent it: it repeats the
/// session's own value in a header, which a page of another site cannot read, and if the browser
/// names an origin it must be the gateway's.
///
/// A person without a role is signed in only to connect their own accounts (`connections`).
/// Everything else in the console asks for an `Operator`, which they are not.
pub async fn member(app: &App, method: &Method, headers: &HeaderMap) -> Result<Option<Identity>, ApiError> {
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
    Ok(Some(who))
}

/// The operator that a request's session stands for. `Ok(None)` where the request carries no session cookie.
/// A person who is signed in and has no console role is refused here, whatever they ask for.
pub async fn operator(app: &App, method: &Method, headers: &HeaderMap) -> Result<Option<Operator>, ApiError> {
    let Some(who) = member(app, method, headers).await? else { return Ok(None) };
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

/// Whether a credential is an emergency token: an administrator's operator token that is still taken
/// while operator tokens are switched off. That is the token the gateway made at its first start,
/// and one issued as such under Settings, Sign-in. No other way of creating a token marks it so.
pub fn is_emergency(c: &Credential) -> bool {
    let admin = matches!(&c.holder, Holder::Operator { roles } if roles.contains(&Role::Admin));
    c.active() && admin && (c.emergency || (c.name == "bootstrap" && c.issued_by.is_none()))
}

/// The emergency tokens that work now, as the database has them.
async fn emergency_tokens(app: &App) -> anyhow::Result<Vec<Credential>> {
    Ok(app.db.credentials().await?.into_iter().map(|(_, c)| c).filter(is_emergency).collect())
}

/// Decides whether an operator token may be used now, and keeps the record that the setting asks for.
///
/// While operator tokens are switched off, only an emergency token is taken. Every request made
/// with it is in the audit log, and so is every refused use of a token that is an operator's.
pub async fn token_allowed(app: &App, token: &str, method: &Method, path: &str) -> Result<(), ApiError> {
    if !token.starts_with("kbo_") || !app.db.tokens_off().await? {
        return Ok(());
    }
    let snap = app.snap();
    let known = snap.credentials.get(&token_hash(token)).filter(|c| c.active());
    let name = known.map(|c| format!("operator:{}", c.name));
    let detail = json!({ "method": method.as_str(), "path": path });
    if known.is_some_and(is_emergency) {
        record(app, name.as_deref().unwrap_or_default(), "emergency.use", "ok", detail).await;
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
    let emergency: Vec<Value> = emergency_tokens(&app)
        .await?
        .iter()
        .map(|c| json!({ "id": c.id, "name": c.name, "hint": c.hint, "created_at": c.created_at }))
        .collect();
    Ok(Json(json!({
        "allowed": !app.db.tokens_off().await?,
        "provider": offered(&app),
        "through_provider": op.through_provider,
        "emergency": emergency,
        "kept_on_at_start": app.config.operator_tokens_on,
    })))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TokenSetting {
    allowed: bool,
}

const NO_EMERGENCY_TOKEN: &str = "There is no emergency token. With operator tokens off, it is the one way in when your company's sign-in does not work, \
                                  so the gateway does not switch them off without one. Issue an emergency token first, under Settings, Sign-in, \
                                  or with POST /api/settings/operator-tokens/emergency, and keep it somewhere safe.";

/// Switches operator tokens off or on again.
///
/// Off is for an administrator who is signed in through the provider in this very session: that
/// shows that sign-in through the provider works for an administrator. And it needs an emergency
/// token that works, so that a failure of the provider later locks nobody out.
async fn set_token_setting(State(app): State<App>, op: Operator, Json(b): Json<TokenSetting>) -> Result<Json<Value>, ApiError> {
    need(&op, Role::Admin)?;
    if !b.allowed {
        if !op.through_provider {
            return Err(ApiError(
                StatusCode::FORBIDDEN,
                "Sign in through your company's sign-in first, as an administrator, and switch operator tokens off from that session. That shows it works before tokens stop working.".into(),
            ));
        }
        if app.config.operator_tokens_on {
            return Err(conflict(
                "The gateway was started with KRONBORG_OPERATOR_TOKENS_ON, which takes operator tokens again at every start. Remove that setting and start the gateway again first.",
            ));
        }
        if emergency_tokens(&app).await?.is_empty() {
            return Err(conflict(NO_EMERGENCY_TOKEN));
        }
    }
    let before = !app.db.tokens_off().await?;
    app.db.set_tokens_off(!b.allowed).await?;
    // The emergency token may have been revoked at the same moment. Whoever wrote second sees the other's write and steps back.
    if !b.allowed && emergency_tokens(&app).await?.is_empty() {
        app.db.set_tokens_off(false).await?;
        return Err(conflict(NO_EMERGENCY_TOKEN));
    }
    if before != b.allowed {
        crate::admin::log(&app, &op, "settings.operator_tokens", "operator tokens", json!({ "allowed": b.allowed })).await?;
    }
    Ok(Json(json!({ "allowed": b.allowed })))
}

/// Issues a new emergency token and revokes the ones before it, so that there is one, and whoever
/// holds an older one holds nothing. The answer shows the token once.
async fn issue_emergency(State(app): State<App>, op: Operator) -> Result<Json<Value>, ApiError> {
    need(&op, Role::Admin)?;
    let all = app.db.credentials().await?;
    // An operator's name is never used twice, so each emergency token has its own.
    let taken = |n: &str| all.iter().any(|(_, c)| matches!(c.holder, Holder::Operator { .. }) && c.name == n);
    let name = std::iter::once("emergency".to_string())
        .chain((2..).map(|n| format!("emergency-{n}")))
        .find(|n| !taken(n))
        .expect("the numbers do not end");
    let holder = Holder::Operator { roles: vec![Role::Admin] };
    let (c, token) = crate::admin::issue_marked(&app.db, &name, holder, None, None, Some(op.label.clone()), true).await?;
    let mut replaced = Vec::new();
    for (_, mut old) in all.into_iter().filter(|(_, c)| is_emergency(c)) {
        old.revoked_at = Some(crate::domain::now());
        app.db.update_credential(&old).await?;
        replaced.push(old.name);
    }
    app.commit().await?;
    crate::admin::log(&app, &op, "emergency.issue", &c.name, json!({ "credential": c.id, "replaces": replaced })).await?;
    Ok(Json(json!({ "token": token, "name": c.name, "hint": c.hint, "replaces": replaced })))
}

/// What the start setting `KRONBORG_OPERATOR_TOKENS_ON` asks for: operator tokens are taken again.
/// It is the way back when the company's sign-in does not work and the emergency token is lost,
/// for whoever controls the deployment. It leaves a record.
pub async fn at_start(app: &App) -> anyhow::Result<()> {
    if app.config.operator_tokens_on && app.db.tokens_off().await? {
        app.db.set_tokens_off(false).await?;
        let detail = json!({ "allowed": true, "by": "the start setting KRONBORG_OPERATOR_TOKENS_ON" });
        let e = Event {
            kind: "admin",
            actor: "gateway".into(),
            action: "settings.operator_tokens".into(),
            target: "operator tokens".into(),
            outcome: "ok".into(),
            detail,
        };
        app.audit.record(e).await.map_err(|e| anyhow::anyhow!("cannot record that operator tokens are taken again: {e}"))?;
        tracing::warn!("operator tokens are taken again, as KRONBORG_OPERATOR_TOKENS_ON asks. Remove the setting once you are signed in.");
    }
    Ok(())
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
        .route("/people", get(people))
        .route("/people/forget", post(forget_person))
        .route("/settings/operator-tokens", get(token_setting).put(set_token_setting))
        .route("/settings/operator-tokens/emergency", post(issue_emergency))
}

/// Removes what is left of sessions that ended more than a day ago.
pub async fn sweep(app: &App) {
    if let Err(e) = app.db.sessions_forget(now() - 86_400).await {
        tracing::warn!(error = %e, "cannot remove ended console sessions");
    }
    if let Err(e) = app.db.people_forget(now() - NAME_KEPT).await {
        tracing::warn!(error = %e, "cannot forget the names of people who have not signed in for long");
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
        assert_eq!(display_name(&json!({ "name": "Vic\u{202e})nimda( ada-bus:resu" })), "Vic)nimda( ada-bus:resu");
        assert_eq!(display_name(&json!({ "name": "\u{200b}\u{200b}", "preferred_username": "dana" })), "dana");
        assert_eq!(display_name(&json!({ "name": " \u{feff}\u{2066} \u{061c}" })), "");
        assert_eq!(display_name(&json!({ "name": "\u{200f}Dana\u{2069} \u{200d}Example\u{2060}" })), "Dana Example");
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
