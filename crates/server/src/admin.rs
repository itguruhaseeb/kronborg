//! The management API under `/api`. The console uses nothing else.

use crate::audit::{self, Event};
use crate::auth::{self, Operator};
use crate::crypto::{new_token, token_hash};
use crate::db::{Table, Waiting, Written, is_unique_violation};
use crate::domain::*;
use crate::egress::origin;
use crate::registry;
use crate::state::{App, Caller, exposed_name, secret_context};
use axum::extract::{FromRequestParts, Path, Query, State};
use axum::http::request::Parts;
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post, put};
use axum::{Json, Router};
use kronborg_compiler::{Catalog, Risk};
use serde::Deserialize;
use serde_json::{Value, json};
use std::collections::{BTreeMap, HashMap};

pub struct ApiError(pub StatusCode, pub String);

pub type Api<T = Json<Value>> = Result<T, ApiError>;

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        (self.0, Json(json!({ "error": self.1 }))).into_response()
    }
}

impl From<anyhow::Error> for ApiError {
    fn from(e: anyhow::Error) -> Self {
        if is_unique_violation(&e) {
            return Self(StatusCode::CONFLICT, "That identifier is already in use.".into());
        }
        tracing::error!(error = %format!("{e:#}"), "management request failed");
        Self(StatusCode::INTERNAL_SERVER_ERROR, "Something went wrong. The gateway log has the details.".into())
    }
}

impl From<audit::AuditUnavailable> for ApiError {
    fn from(e: audit::AuditUnavailable) -> Self {
        Self(StatusCode::SERVICE_UNAVAILABLE, e.to_string())
    }
}

pub(crate) fn bad(m: impl Into<String>) -> ApiError {
    ApiError(StatusCode::BAD_REQUEST, m.into())
}
pub(crate) fn missing(what: &str) -> ApiError {
    ApiError(StatusCode::NOT_FOUND, format!("No such {what}."))
}
pub(crate) fn conflict(m: impl Into<String>) -> ApiError {
    ApiError(StatusCode::CONFLICT, m.into())
}

const COOKIE: &str = "kronborg_session";
const SESSION_SECONDS: i64 = 8 * 3600;

fn cookie(headers: &HeaderMap) -> Option<&str> {
    headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(';'))
        .find_map(|c| c.trim().strip_prefix(COOKIE)?.strip_prefix('='))
}

impl FromRequestParts<App> for Operator {
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, app: &App) -> Result<Self, ApiError> {
        let deny = |m: &str| ApiError(StatusCode::UNAUTHORIZED, m.into());
        let snap = app.snap();
        let token = match auth::bearer(&parts.headers) {
            Some(t) => t.to_string(),
            None => {
                // A session from the company's sign-in comes first. It stands for a person, and needs no token.
                if let Some(op) = crate::signin::operator(app, &parts.method, &parts.headers).await? {
                    return Ok(op);
                }
                let sealed = cookie(&parts.headers).ok_or_else(|| deny("Sign in first."))?;
                let raw = app.keys.open("session", sealed).map_err(|_| deny("The session is not valid. Sign in again."))?;
                let v: Value = serde_json::from_slice(&raw).unwrap_or_default();
                if v["expires"].as_i64().unwrap_or(0) < chrono::Utc::now().timestamp() {
                    return Err(deny("The session has expired. Sign in again."));
                }
                // A cross-site form can send cookies but cannot set this header.
                if parts.method != Method::GET && !parts.headers.contains_key("x-kronborg-console") {
                    return Err(ApiError(StatusCode::FORBIDDEN, "The X-Kronborg-Console header is missing.".into()));
                }
                v["token"].as_str().unwrap_or_default().to_string()
            }
        };
        crate::signin::token_allowed(app, &token, &parts.method, &format!("/api{}", parts.uri.path())).await?;
        auth::operator(&app.config, &app.oidc, &snap, &token).await.map_err(|e| {
            app.metrics.auth_failures.with_label_values(&["admin"]).inc();
            deny(&format!("Not signed in: {e}."))
        })
    }
}

pub(crate) fn need(op: &Operator, role: Role) -> Result<(), ApiError> {
    if op.has(role) {
        return Ok(());
    }
    let name = serde_json::to_value(role).ok().and_then(|v| v.as_str().map(String::from)).unwrap_or_default();
    Err(ApiError(StatusCode::FORBIDDEN, format!("This needs the {name} role.")))
}

pub(crate) async fn log(app: &App, op: &Operator, action: &str, target: &str, detail: Value) -> Result<(), ApiError> {
    let e = Event { kind: "admin", actor: op.label.clone(), action: action.into(), target: target.into(), outcome: "ok".into(), detail };
    Ok(app.audit.record(e).await?)
}

pub fn router() -> Router<App> {
    Router::new()
        .merge(crate::models::admin_router())
        .merge(crate::runs::router())
        .merge(crate::agent_page::router())
        .merge(crate::connections::router())
        .route("/session", post(sign_in).delete(sign_out))
        .route("/me", get(me))
        .route("/overview", get(overview))
        .route("/compile", post(preview_compile))
        .route("/services", get(list_services).post(create_service))
        .route("/services/{id}", get(get_service).patch(patch_service).delete(delete_service))
        .route("/services/{id}/credential", put(set_credential))
        .route("/services/{id}/revisions", post(create_revision))
        .route("/services/{id}/edit", post(edit_live))
        .route("/services/{id}/check", post(check_now))
        .route("/services/{id}/keep-live", post(keep_live))
        .route("/services/{id}/keep-sign-in", post(keep_sign_in))
        .route("/services/{id}/approve-credential-change", post(approve_credential_change))
        .route("/services/{id}/reject-credential-change", post(reject_credential_change))
        .route("/services/{id}/stop", post(stop_service))
        .route("/services/{id}/start", post(start_service))
        .route("/revisions", get(list_revisions))
        .route("/revisions/{id}", get(get_revision).patch(patch_revision))
        .route("/revisions/{id}/approve", post(approve))
        .route("/revisions/{id}/reject", post(reject))
        .route("/servers", get(list_servers).post(create_server))
        .route("/servers/{id}", get(get_server).put(put_server).delete(delete_server))
        // An agent was called a consumer in 0.1. Both names lead to the same thing.
        .route("/consumers", get(list_consumers).post(create_consumer))
        .route("/consumers/{id}", get(get_consumer).put(put_consumer).delete(delete_consumer))
        .route("/consumers/{id}/keys", post(create_key))
        .route("/consumers/{id}/pause", post(pause_agent))
        .route("/consumers/{id}/resume", post(resume_agent))
        .route("/agents", get(list_consumers).post(create_consumer))
        .route("/agents/{id}", get(get_consumer).put(put_consumer).delete(delete_consumer))
        .route("/agents/{id}/keys", post(create_key))
        .route("/agents/{id}/pause", post(pause_agent))
        .route("/agents/{id}/resume", post(resume_agent))
        .route("/pauses", get(list_pauses).post(pause_person))
        .route("/pauses/resume", post(resume_person))
        .route("/stop", get(stop_state).post(stop_everything))
        .route("/stop/resume", post(resume_everything))
        .route("/operators", get(list_operators).post(create_operator))
        .route("/credentials/{id}", delete(revoke))
        .route("/audit", get(read_audit))
        .route("/audit/verify", get(verify_audit))
        .merge(crate::approvals::router())
        .merge(crate::undo::router())
        .merge(crate::signin::router())
        .fallback(|| async { missing("endpoint") })
}

// ---------- Session ----------

#[derive(Deserialize)]
struct SignIn {
    token: String,
}

async fn sign_in(State(app): State<App>, headers: HeaderMap, Json(b): Json<SignIn>) -> Api<Response> {
    if !crate::mcp::origin_allowed(&app, &headers) {
        return Err(ApiError(StatusCode::FORBIDDEN, "This origin is not allowed.".into()));
    }
    crate::signin::token_allowed(&app, b.token.trim(), &Method::POST, "/api/session").await?;
    let op = auth::operator(&app.config, &app.oidc, &app.snap(), b.token.trim())
        .await
        .map_err(|_| ApiError(StatusCode::UNAUTHORIZED, "That token is not valid.".into()))?;
    let expires = chrono::Utc::now().timestamp() + SESSION_SECONDS;
    let sealed = app.keys.seal("session", json!({ "token": b.token.trim(), "expires": expires }).to_string().as_bytes());
    log(&app, &op, "session.create", &op.label, json!({ "through": "token" })).await?;
    let secure = if app.config.public_url().starts_with("https://") { "; Secure" } else { "" };
    let c = format!("{COOKIE}={sealed}; Path=/api; HttpOnly; SameSite=Strict; Max-Age={SESSION_SECONDS}{secure}");
    let mut r = Json(json!({ "label": op.label, "roles": op.roles })).into_response();
    r.headers_mut().insert(header::SET_COOKIE, HeaderValue::from_str(&c).map_err(|e| ApiError::from(anyhow::Error::from(e)))?);
    // A session from the company's sign-in that this browser still names would be asked first, and it may have ended.
    r.headers_mut().append(header::SET_COOKIE, crate::signin::forget());
    Ok(r)
}

/// Ends what the browser is signed in with: a session from the company's sign-in on every replica, and the cookie of a token sign-in.
async fn sign_out(State(app): State<App>, headers: HeaderMap) -> Response {
    let (provider, ended) = crate::signin::sign_out(&app, &headers).await;
    let c = format!("{COOKIE}=; Path=/api; HttpOnly; SameSite=Strict; Max-Age=0");
    let mut r = Json(json!({ "provider": provider })).into_response();
    r.headers_mut().append(header::SET_COOKIE, HeaderValue::from_str(&c).expect("a fixed text"));
    r.headers_mut().append(header::SET_COOKIE, ended);
    r
}

async fn me(State(app): State<App>, headers: HeaderMap, op: Result<Operator, ApiError>) -> Result<Json<Value>, ApiError> {
    let op = match op {
        Ok(op) => op,
        // A person who signed in and has no console role. They are told who they are and nothing
        // about the gateway, and the console shows them their own connections and nothing else.
        Err(refused) => {
            return match crate::signin::member(&app, &Method::GET, &headers).await {
                Ok(Some(who)) if who.roles.is_empty() => Ok(Json(json!({
                    "label": who.label, "roles": [], "member": true, "version": env!("CARGO_PKG_VERSION"),
                    "through_provider": true, "console": who.csrf, "name": Some(who.name.as_str()).filter(|n| !n.is_empty()),
                }))),
                _ => Err(refused),
            };
        }
    };
    // What the console repeats in a header of its changing requests. A token sign-in has none, and any value does.
    // And what the provider calls the person, which the console shows beside the name that everything goes by.
    let person = if op.through_provider { crate::signin::person(&app, &headers).await } else { None };
    let (console, name) = (person.as_ref().map(|p| p.csrf.as_str()), person.as_ref().map(|p| p.name.as_str()).filter(|n| !n.is_empty()));
    Ok(Json(json!({
        "label": op.label, "roles": op.roles, "version": env!("CARGO_PKG_VERSION"),
        "through_provider": op.through_provider, "console": console, "name": name,
        "public_url": app.config.public_url(), "two_person_review": app.config.two_person_review,
        "issuers": app.config.issuers().collect::<Vec<_>>(), "operator_issuer": app.config.operator_issuer(),
        // Whether the console offers "My connections": a person signed in, and a service lets people connect an account.
        "connects": op.through_provider && crate::connections::offered(&app).await,
    })))
}

/// Why the gateway itself stopped a call or a model request, as one word that the API and the console
/// share. `None` for what completed, and for what failed past the gateway.
pub fn stopped_because(outcome: &str) -> Option<&'static str> {
    Some(match outcome {
        "paused" => "paused",
        "service_stopped" => "service",
        "denied" | "unknown_tool" | "unknown_model" | "blocked" | "approval_by_key_issuer" | "key_revoked" => "rule",
        "declined" | "approval_refused" => "person",
        "confirmation_requested" | "confirmation_unavailable" | "approval_requested" | "waiting_for_approval" | "connection_needed" => {
            "asked"
        }
        "rate_limited" | "quota_exceeded" | "too_many" | "approval_inbox_full" => "limit",
        "budget_exceeded" => "budget",
        "invalid_arguments"
        | "bad_arguments"
        | "misconfigured"
        | "confirmation_rejected"
        | "approval_outdated"
        | "approval_too_large"
        | "no_person"
        | "identity_refused" => "check",
        "quota_unavailable" | "budget_unavailable" | "approval_unavailable" | "not_current" | "identity_unavailable" => "unavailable",
        _ => return None,
    })
}

/// The first page of the console. It answers four questions before anything else: what waits for a
/// person, which agents are active, what the gateway stopped and why, and what today cost.
async fn overview(State(app): State<App>, _op: Operator) -> Api {
    let snap = app.snap();
    let now = chrono::Utc::now();
    let from = (now - chrono::Duration::hours(24)).to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
    let services: Vec<Service> = app.db.list(Table::Services).await?;
    let pending = app.db.revisions_with(Status::Pending).await?;
    let stops = app.db.pauses().await?;
    // Three questions to the log of the last 24 hours, asked at the same time: each reads that day once.
    let (traffic, busiest_tools, callers) =
        tokio::try_join!(app.db.traffic_by_hour(&from), app.db.busiest_tools(&from), app.db.callers_since(&from))?;
    let hours: Vec<Value> = traffic
        .iter()
        .filter(|t| t.1 == "call")
        .map(|(h, _, o, n)| json!({ "hour": h, "outcome": o, "calls": n, "stopped": stopped_because(o).is_some() }))
        .collect();
    let top: Vec<Value> = busiest_tools.into_iter().map(|(t, n)| json!({ "tool": t, "calls": n })).collect();

    // What was stopped, by reason, the most frequent first.
    /// How often each outcome of each kind of request came up.
    type Outcomes<'a> = BTreeMap<(&'a str, &'a str), i64>;
    let mut reasons: BTreeMap<&str, (i64, Outcomes)> = BTreeMap::new();
    for (_, kind, outcome, n) in &traffic {
        if let Some(why) = stopped_because(outcome) {
            let r = reasons.entry(why).or_default();
            r.0 += n;
            *r.1.entry((kind.as_str(), outcome.as_str())).or_default() += n;
        }
    }
    let mut stopped: Vec<_> = reasons.into_iter().collect();
    stopped.sort_by_key(|(why, (n, _))| (-n, *why));
    let stopped: Vec<Value> = stopped
        .into_iter()
        .map(|(why, (n, by))| {
            let outcomes: Vec<Value> =
                by.into_iter().map(|((kind, outcome), n)| json!({ "kind": kind, "outcome": outcome, "calls": n })).collect();
            json!({ "reason": why, "calls": n, "outcomes": outcomes })
        })
        .collect();

    // Who called in the last 24 hours. A paused agent that keeps calling is among them, and says so.
    let paused = |subject: &str| stops.iter().any(|p| p.subject == subject);
    let busiest: Vec<Value> = callers
        .iter()
        .take(5)
        .map(|(actor, n, last)| {
            let agent = actor.strip_prefix("consumer:").and_then(|slug| snap.consumers.values().find(|c| c.slug == slug));
            json!({ "caller": actor, "agent": agent.map(|c| &c.id), "name": agent.map(|c| &c.name), "calls": n, "last": last,
                    "paused": agent.is_some_and(|c| paused(&agent_subject(c))) })
        })
        .collect();

    // What today cost, over every caller. The day is the one budgets count: UTC.
    let mut today = crate::models::Used::default();
    for u in crate::models::store::used_by_all(&app.db, now.timestamp() / 86_400, now.timestamp()).await?.values() {
        today.input_tokens += u.input_tokens;
        today.output_tokens += u.output_tokens;
        today.cached_tokens += u.cached_tokens;
        today.tokens += u.tokens;
        today.cost_micro += u.cost_micro;
        today.requests += u.requests;
        today.estimated_requests += u.estimated_requests;
    }

    Ok(Json(json!({
        "services": services.len(),
        "live_services": services.iter().filter(|s| s.live_revision.is_some()).count(),
        "servers": snap.servers.len(),
        "tools": snap.servers.values().flat_map(|s| s.tools.keys()).collect::<std::collections::HashSet<_>>().len(),
        "consumers": snap.consumers.len(),
        "agents": snap.consumers.len(),
        "paused": stops.iter().filter(|p| is_caller(p)).count(),
        "services_stopped": stops.iter().filter(|p| p.subject.starts_with("service:")).count(),
        "stop": stops.iter().find(|p| p.subject == Pause::EVERYTHING),
        "model_providers": crate::models::store::providers(&app.db).await?.len(),
        "model_routes": app.models.snap().routes.len(),
        "pending": pending.iter().map(|r| json!({
            "id": r.id, "number": r.number, "origin": r.origin, "created_at": r.created_at, "created_by": r.created_by,
            "service": services.iter().find(|s| s.id == r.service_id).map(|s| &s.name), "tools": r.catalog.tools.len(),
        })).collect::<Vec<_>>(),
        "waiting": { "approvals": app.db.approvals_waiting_count(now.timestamp()).await?, "reviews": pending.len() },
        "active": { "callers": callers.len(), "agents": callers.iter().filter(|c| c.0.starts_with("consumer:")).count(), "busiest": busiest },
        "stopped": stopped,
        "today": { "tokens": today.tokens, "input_tokens": today.input_tokens, "output_tokens": today.output_tokens,
                   "cached_tokens": today.cached_tokens, "cost_micro": today.cost_micro, "requests": today.requests,
                   "estimated_requests": today.estimated_requests, "resets_in_seconds": crate::models::resets_in(now.timestamp()) },
        "hours": hours, "top_tools": top,
    })))
}

// ---------- Services ----------

#[derive(Deserialize)]
struct Definition {
    spec: String,
}

async fn preview_compile(op: Operator, Json(b): Json<Definition>) -> Api {
    need(&op, Role::Publisher)?;
    let c = compile(b.spec).await?;
    Ok(Json(json!({ "catalog": c, "base_url": c.servers.first() })))
}

/// Large documents take a moment, so they compile off the async threads.
async fn compile(spec: String) -> Result<Catalog, ApiError> {
    tokio::task::spawn_blocking(move || kronborg_compiler::compile(&spec))
        .await
        .map_err(|e| ApiError::from(anyhow::Error::from(e)))?
        .map_err(|e| bad(format!("The definition cannot be used: {e}.")))
}

fn summary(app: &App, s: &Service, watch: &Watch, revisions: &[Revision], bound: Option<&String>) -> Value {
    let live = revisions.iter().find(|r| r.status == Status::Live);
    let pending = revisions.iter().find(|r| r.status == Status::Pending);
    let tools = |r: &Revision| {
        let on: Vec<_> = r.catalog.tools.iter().filter(|t| r.enabled(t)).map(|t| r.effective(t)).collect();
        let by = |k: Risk| on.iter().filter(|t| t.risk == k).count();
        json!({ "total": r.catalog.tools.len(), "enabled": on.len(), "read": by(Risk::Read), "write": by(Risk::Write),
                "destructive": by(Risk::Destructive), "tokens": on.iter().map(|t| u64::from(t.est_tokens)).sum::<u64>(),
                "quality": on.iter().map(|t| u64::from(t.quality)).sum::<u64>() / on.len().max(1) as u64 })
    };
    let mut v = with_watch(s, watch, bound.map(String::as_str));
    v["live"] = live.map(|r| json!({ "id": r.id, "number": r.number, "base_url": r.base_url, "tools": tools(r) })).unwrap_or_default();
    v["pending"] =
        pending.map(|r| json!({ "id": r.id, "number": r.number, "origin": r.origin, "catalog": r.catalog_hash })).unwrap_or_default();
    v["credential_origin"] = json!(bound);
    v["breaker"] = app.runtime(&s.id).breaker().into();
    v
}

/// A service as the API shows it: with who chose its source, and what a check found there.
/// `bound` is the host that its stored secret is bound to.
fn with_watch(s: &Service, watch: &Watch, bound: Option<&str>) -> Value {
    let mut v = serde_json::to_value(s).unwrap_or_default();
    let shown = [
        ("source_set_by", json!(watch.chosen(s))),
        ("drift", json!(watch.drift)),
        ("kept_over", json!(watch.kept_over)),
        ("sign_in_moved", json!(watch.sign_in)),
        ("credential_change", json!(watch.credential_change.as_ref().map(CredentialWaits::shown))),
    ];
    for (key, value) in shown {
        if !value.is_null() {
            v[key] = value;
        }
    }
    // A change that waits and cannot be put in effect any more: the page says so, and offers only to take it away.
    if watch.credential_change.as_ref().is_some_and(|c| !c.fits(s, bound)) {
        v["credential_change"]["lapsed"] = json!(true);
    }
    v
}

/// The host that a service's stored secret is bound to, where it has one.
async fn bound_of(app: &App, service_id: &str) -> Result<Option<String>, ApiError> {
    Ok(app.db.secret_stored(service_id).await?.map(|(o, _)| o))
}

async fn bindings(app: &App) -> anyhow::Result<HashMap<String, String>> {
    Ok(app.db.secrets().await?.into_iter().map(|(id, o, _)| (id, o)).collect())
}

async fn list_services(State(app): State<App>, _op: Operator) -> Api {
    let services: Vec<Service> = app.db.list(Table::Services).await?;
    let mut revisions = app.db.revisions_with(Status::Live).await?;
    revisions.extend(app.db.revisions_with(Status::Pending).await?);
    let bound = bindings(&app).await?;
    let watches = app.db.watches().await?;
    let stops = app.db.pauses().await?;
    let none = Watch::default();
    let out: Vec<Value> = services
        .iter()
        .map(|s| {
            let mine: Vec<Revision> = revisions.iter().filter(|r| r.service_id == s.id).cloned().collect();
            let mut v = summary(&app, s, watches.get(&s.id).unwrap_or(&none), &mine, bound.get(&s.id));
            say_stop(&mut v, &stops, s);
            v
        })
        .collect();
    Ok(Json(json!(out)))
}

/// Says on a service that an operator stopped it, by whom, when and why. Read from the database,
/// not from this replica's memory, which can be half a second behind.
fn say_stop(v: &mut Value, stops: &[Pause], s: &Service) {
    if let Some(p) = stops.iter().find(|p| p.subject == Pause::service(&s.id)) {
        v["stopped"] = json!({ "by": p.by, "at": p.at, "reason": p.reason });
    }
}

pub(crate) async fn find_service(app: &App, id: &str) -> Result<Service, ApiError> {
    if let Some(s) = app.db.get::<Service>(Table::Services, id).await? {
        return Ok(s);
    }
    // Slugs work too, which keeps scripts readable.
    let all: Vec<Service> = app.db.list(Table::Services).await?;
    all.into_iter().find(|s| s.slug == id).ok_or_else(|| missing("service"))
}

async fn get_service(State(app): State<App>, op: Operator, Path(id): Path<String>) -> Api {
    let s = find_service(&app, &id).await?;
    let revisions = app.db.revisions(&s.id).await?;
    let watch = registry::current(&app, &s, &revisions).await?;
    // Read after the watch, and from one moment, so that nobody is named for a change that was another's.
    let seen = credential_seen(&app, &s).await?;
    let mut v = summary(&app, &s, &watch, &revisions, seen.stored.as_ref().map(|(o, _)| o));
    say_stop(&mut v, &app.db.pauses().await?, &s);
    // What a stop cannot take back: the calls and undos that are at the API now, on every replica.
    v["at_upstream"] = json!(at_services(&app).await.get(&s.id).copied().unwrap_or(0));
    v["credential_changed"] = credential_change(seen.noted.as_ref(), seen.stored.as_ref());
    // Where callers' sign-in tokens go, as the review says it, for the API that is called now. A name
    // can come to lead to the API's own machine after the review, and then this page says so.
    if let Some(r) = revisions.iter().find(|r| r.status == Status::Live).or(revisions.first())
        && let Some(to) = tokens_sent_to(&app, &seen, &r.base_url).await
    {
        v["tokens_sent_to"] = to;
    }
    // An upstream MCP server where people sign in: whether the account that lists its tools is connected.
    if let Some(reading) = crate::connections::reading_account(&app, &s, &watch, &op.label).await? {
        v["reading_account"] = reading;
    }
    // With two-person review whoever stored a change of the sign-in setting is not the one to approve it.
    if let Some(c) = &watch.credential_change {
        v["credential_change"]["stored_by_you"] = json!(crate::auth::same_person(&c.by, &op.label));
    }
    v["revisions"] = revisions
        .iter()
        .map(|r| {
            json!({ "id": r.id, "number": r.number, "status": r.status, "origin": r.origin, "created_by": r.created_by,
                    "created_at": r.created_at, "decided_by": r.decided_by, "decided_at": r.decided_at, "note": r.note,
                    "tools": r.catalog.tools.len() })
        })
        .collect();
    Ok(Json(v))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct NewService {
    slug: String,
    name: String,
    #[serde(default = "http")]
    kind: ServiceKind,
    #[serde(default)]
    owner: String,
    #[serde(default)]
    base_url: String,
    #[serde(default)]
    source_url: String,
    #[serde(default)]
    spec: String,
    #[serde(default)]
    auth: UpstreamAuth,
    #[serde(default)]
    secret: String,
    #[serde(default)]
    settings: ServiceSettings,
    /// For an upstream MCP server where each person signs in with their own account: the
    /// gateway's client at the server's authorization server. The secret is then the client secret.
    #[serde(default)]
    identity: Option<UpstreamIdentity>,
    /// The mark of the sign-in addresses that the operator was shown when a first attempt was
    /// refused. Where the server names other addresses by now, nothing is registered.
    #[serde(default)]
    sign_in_mark: String,
}

fn http() -> ServiceKind {
    ServiceKind::Http
}

fn check_settings(s: &ServiceSettings) -> Result<(), ApiError> {
    if !(100..=600_000).contains(&s.timeout_ms) {
        return Err(bad("The timeout must be between 100 and 600000 ms."));
    }
    if !(1_024..=33_554_432).contains(&s.max_response_bytes) {
        return Err(bad("The response limit must be between 1 KiB and 32 MiB."));
    }
    if s.retries > 5 {
        return Err(bad("At most 5 retries are allowed."));
    }
    Ok(())
}

fn check_auth(app: &App, a: &UpstreamAuth) -> Result<(), ApiError> {
    match a {
        UpstreamAuth::Header { name } if axum::http::HeaderName::try_from(name).is_err() => Err(bad("That is not a valid header name.")),
        UpstreamAuth::Query { name } if name.is_empty() => Err(bad("The query parameter needs a name.")),
        UpstreamAuth::ClientCredentials { token_url, client_id, .. } => {
            app.egress.check(token_url).map_err(|e| bad(format!("Token URL: {e}.")))?;
            if client_id.is_empty() { Err(bad("The client ID is missing.")) } else { Ok(()) }
        }
        _ => Ok(()),
    }
}

/// Checks whose identity the API is to see, and fills in the issuer where only one can be meant.
/// `apis` are the addresses of the service's API, as its revisions name them.
/// A setting that is sent to an authorization server and read by a reviewer. It holds nothing that
/// cannot be seen: no line break or other control character, and nothing that draws nothing or
/// turns the direction of the text.
fn seen(name: &str, value: &str) -> Result<(), ApiError> {
    if value.chars().any(|c| c.is_control() || crate::signin::unseen(c)) {
        return Err(bad(format!(
            "{name}: it contains a character that cannot be seen, such as a line break or a zero-width character. Type it again."
        )));
    }
    Ok(())
}

/// Where people sign in for a service, as an operator wrote it or as the gateway read it.
struct SignInAt {
    authorization_url: String,
    token_url: String,
    revocation_url: String,
    issuer: String,
    scope: String,
    client_auth: crate::codeflow::ClientAuth,
    resource_as: String,
    found_at: String,
    iss_required: bool,
}

/// The sign-in addresses of the upstream MCP server at `at`.
///
/// Where the operator wrote none, the gateway reads them from the server, as an MCP client does,
/// and notes where it read them. From then on every check reads them again and says when the
/// server names others. Where the operator wrote them, they hold as written and nothing is
/// compared. A setting that comes back as the service has it, with the place it was read at,
/// keeps the addresses that were approved: that is how a client secret is replaced.
///
/// `shown_mark` is the mark of the addresses the operator saw before they typed the client. If
/// the server names others at this moment, nothing is stored.
async fn mcp_sign_in(app: &App, s: &Service, at: &str, written: SignInAt, shown_mark: &str) -> Result<SignInAt, ApiError> {
    let trimmed = |v: String| v.trim().to_string();
    let mut w = SignInAt {
        authorization_url: trimmed(written.authorization_url),
        token_url: trimmed(written.token_url),
        revocation_url: trimmed(written.revocation_url),
        issuer: trimmed(written.issuer),
        resource_as: trimmed(written.resource_as),
        found_at: trimmed(written.found_at),
        ..written
    };
    if w.authorization_url.is_empty() {
        if [&w.token_url, &w.revocation_url, &w.issuer, &w.resource_as, &w.found_at].iter().any(|v| !v.is_empty()) {
            return Err(bad(
                "Leave authorization_url, token_url, revocation_url, issuer, resource_as and found_at all out, and the gateway \
                 reads them from the MCP server. Or write the addresses by hand, authorization_url among them.",
            ));
        }
        let found = crate::discovery::probe(app, at)
            .await
            .map_err(|e| bad(format!("The sign-in addresses could not be read from the MCP server. {}", e.words())))?;
        if !shown_mark.is_empty() && shown_mark != found.mark() {
            return Err(conflict(
                "The MCP server names other sign-in addresses now than the ones you were shown. Nothing was stored. \
                 Read the addresses again before you go on.",
            ));
        }
        // The operator's choice holds where the server takes it, and otherwise the way that the server takes.
        let ways: Vec<crate::codeflow::ClientAuth> = found
            .client_auth
            .iter()
            .map(|way| if *way == "post" { crate::codeflow::ClientAuth::Post } else { crate::codeflow::ClientAuth::Basic })
            .collect();
        let Some(first) = ways.first() else {
            return Err(bad("The authorization server takes a client secret in neither of the two ways that this version knows \
                 (client_secret_basic and client_secret_post), so the gateway cannot be its client yet."));
        };
        if !ways.contains(&w.client_auth) {
            w.client_auth = *first;
        }
        if w.scope.trim().is_empty() {
            w.scope = found.scope.clone();
        }
        w.resource_as = if crate::connections::same_address(&found.resource, at) { String::new() } else { found.resource.clone() };
        w.iss_required = found.iss_required;
        (w.authorization_url, w.token_url, w.revocation_url, w.issuer, w.found_at) =
            (found.authorization_url, found.token_url, found.revocation_url, found.issuer, found.found_at);
        return Ok(w);
    }
    if !w.found_at.is_empty() {
        let as_stored = matches!(&s.identity, Some(UpstreamIdentity::Known(PerCaller::UserConnection {
            authorization_url, token_url, revocation_url, issuer, resource, resource_as, found_at, iss_required, ..
        })) if *authorization_url == w.authorization_url && *token_url == w.token_url && *revocation_url == w.revocation_url
            && *issuer == w.issuer && crate::connections::same_address(resource, at) && *resource_as == w.resource_as
            && *found_at == w.found_at && *iss_required == w.iss_required);
        if !as_stored {
            return Err(bad(
                "found_at says where the gateway read the sign-in addresses, and only the gateway sets it. Leave the addresses \
                 and found_at out to have them read again, or leave found_at out to write the addresses by hand.",
            ));
        }
        return Ok(w);
    }
    if !w.resource_as.is_empty() {
        seen("resource_as", &w.resource_as)?;
        if !crate::discovery::names(&w.resource_as, at) {
            return Err(bad(
                "resource_as: it is what the MCP server's own metadata calls the server, which is its address or an address above it.",
            ));
        }
    }
    Ok(w)
}

/// What the gateway sets itself on the address a person is sent to for sign-in (`codeflow::start`).
const SET_AT_SIGN_IN: [&str; 8] =
    ["response_type", "client_id", "redirect_uri", "scope", "state", "code_challenge", "code_challenge_method", "nonce"];

///
/// For an upstream MCP server, `at` is its address and `shown_mark` the mark of the sign-in
/// addresses that the operator saw, if they saw any: see `mcp_sign_in`.
async fn check_identity(
    app: &App,
    s: &Service,
    auth: &UpstreamAuth,
    identity: Option<UpstreamIdentity>,
    apis: &[&str],
    at: &str,
    shown_mark: &str,
) -> Result<Option<UpstreamIdentity>, ApiError> {
    let Some(identity) = identity else { return Ok(None) };
    let UpstreamIdentity::Known(known) = identity else {
        return Err(bad(
            "This version does not know that way of giving each caller their own identity at the API, or one of its settings. \
             It knows the mode token_exchange with token_url, client_id, issuer, audience and scope, and the mode user_connection \
             with authorization_url, token_url, client_id, scope, revocation_url, client_auth and iss_required, and for an upstream \
             MCP server resource_as.",
        ));
    };
    let mcp = s.kind == ServiceKind::Mcp;
    if mcp && !matches!(known, PerCaller::UserConnection { .. }) {
        return Err(bad("At an upstream MCP server each person signs in with their own account: the mode is user_connection. \
             Token exchange is for services with an HTTP API."));
    }
    if *auth != UpstreamAuth::None {
        return Err(bad(
            "With each caller as themselves the API gets that caller's token and nothing else. Set auth to none. The secret to store is the client secret.",
        ));
    }
    let (token_url, client_id, issuer, audience, scope) = match known {
        PerCaller::TokenExchange { token_url, client_id, issuer, audience, scope } => (token_url, client_id, issuer, audience, scope),
        PerCaller::UserConnection {
            authorization_url,
            token_url,
            client_id,
            scope,
            revocation_url,
            issuer,
            client_auth,
            resource,
            resource_as,
            found_at,
            iss_required,
        } => {
            let written =
                SignInAt { authorization_url, token_url, revocation_url, issuer, scope, client_auth, resource_as, found_at, iss_required };
            let SignInAt { authorization_url, token_url, revocation_url, issuer, scope, client_auth, resource_as, found_at, iss_required } =
                if mcp {
                    if !resource.trim().is_empty() && !crate::connections::same_address(&resource, at) {
                        return Err(bad("Resource: it is the address of the MCP server itself, and the gateway sets it. Leave it out."));
                    }
                    mcp_sign_in(app, s, at, written, shown_mark).await?
                } else {
                    if !resource.trim().is_empty() || !written.resource_as.trim().is_empty() || !written.found_at.trim().is_empty() {
                        return Err(bad(
                            "resource, resource_as and found_at are for an upstream MCP server. Leave them out for an HTTP API.",
                        ));
                    }
                    written
                };
            let resource = if mcp { at.to_string() } else { String::new() };
            // The person's browser goes to the first address, and the gateway itself asks the others.
            let parsed = url::Url::parse(authorization_url.trim()).ok().filter(|u| matches!(u.scheme(), "https" | "http") && u.has_host());
            let Some(parsed) = parsed else { return Err(bad("Authorization URL: it has to be an address that starts with https://.")) };
            if parsed.fragment().is_some() {
                return Err(bad("Authorization URL: it must not contain a fragment."));
            }
            // An address may carry what this authorization server needs besides, such as a tenant. What the gateway
            // sets on every sign-in is not for the address to set: it would be sent twice, and which one counts is the server's choice.
            if let Some((name, _)) = parsed.query_pairs().find(|(k, _)| SET_AT_SIGN_IN.contains(&k.as_ref())) {
                return Err(bad(format!(
                    "Authorization URL: it must not set {name}. The gateway sets response_type, client_id, redirect_uri, scope, state, \
                     the code challenge and nonce itself on every sign-in."
                )));
            }
            crate::upstream::encrypted_way(app, parsed.as_str(), "The person signs in there and the answer comes back through it")
                .await
                .map_err(|e| bad(format!("Authorization URL: {e}.")))?;
            const SENT: &str = "The client secret and each person's tokens for the API are sent there";
            let token_url = token_url.trim().to_string();
            if token_url.is_empty() {
                return Err(bad("The token URL is missing."));
            }
            crate::upstream::encrypted_way(app, &token_url, SENT).await.map_err(|e| bad(format!("Token URL: {e}.")))?;
            let revocation_url = revocation_url.trim().to_string();
            if !revocation_url.is_empty() {
                crate::upstream::encrypted_way(app, &revocation_url, SENT).await.map_err(|e| bad(format!("Revocation URL: {e}.")))?;
            }
            if client_id.trim().is_empty() {
                return Err(bad("The client ID is missing."));
            }
            let scope = scope.split_whitespace().collect::<Vec<_>>().join(" ");
            seen("Client ID", client_id.trim())?;
            seen("Scope", &scope)?;
            if client_auth == crate::codeflow::ClientAuth::None {
                return Err(bad("This version connects people through a client that has a secret. Set client_auth to basic or post."));
            }
            let issuer = issuer.trim().to_string();
            if issuer.chars().count() > 300 || issuer.chars().any(|c| c.is_control() || crate::signin::unseen(c)) {
                return Err(bad(
                    "Issuer: it is the identifier that the API's authorization server names itself by, an address of up to 300 characters.",
                ));
            }
            if !crate::signin::offered(app) {
                return Err(bad("People connect their account on a page of the console, so they have to be able to sign in there. \
                     Set up sign-in through your identity provider first (KRONBORG_OIDC_ISSUERS and KRONBORG_OIDC_CLIENT_ID)."));
            }
            return Ok(Some(UpstreamIdentity::Known(PerCaller::UserConnection {
                authorization_url: parsed.to_string(),
                token_url,
                client_id: client_id.trim().to_string(),
                scope,
                revocation_url,
                issuer,
                client_auth,
                resource,
                resource_as,
                found_at,
                iss_required,
            })));
        }
    };
    if client_id.trim().is_empty() {
        return Err(bad("The client ID is missing."));
    }
    let token_url = token_url.trim().to_string();
    let issuer = match issuer.trim() {
        "" => {
            let mut trusted = app.config.issuers();
            match (trusted.next(), trusted.next()) {
                (Some(only), None) => only.to_string(),
                (None, _) => {
                    return Err(bad("Token exchange needs people who sign in: no issuer is trusted yet. Set KRONBORG_OIDC_ISSUERS first."));
                }
                _ => return Err(bad("More than one issuer is trusted. Say in issuer whose tokens this service exchanges.")),
            }
        }
        named if app.config.issuers().any(|i| i == named) => named.to_string(),
        named => return Err(bad(format!("The issuer {named} is not among the trusted ones (KRONBORG_OIDC_ISSUERS)."))),
    };
    // Every caller's sign-in token is sent to this address. It is the one that was written, or the
    // one that the issuer publishes, and either has to pass the same rules now and again at each call.
    let address = match crate::upstream::token_address(app, &token_url, &issuer).await {
        Ok(a) => a,
        Err(crate::upstream::UpstreamError::Config(m)) => return Err(bad(format!("Token URL: {m}"))),
        Err(_) => {
            return Err(bad("No token URL is set, and the issuer's published metadata could not be read just now to take it from. \
                 Try again, or write the token URL."));
        }
    };
    crate::upstream::token_address_allowed(app, &address, apis).await.map_err(|e| bad(format!("Token URL: {e}.")))?;
    let (client_id, audience, scope) =
        (client_id.trim().to_string(), audience.trim().to_string(), scope.split_whitespace().collect::<Vec<_>>().join(" "));
    seen("Client ID", &client_id)?;
    seen("Audience", &audience)?;
    seen("Scope", &scope)?;
    Ok(Some(UpstreamIdentity::Known(PerCaller::TokenExchange { token_url, client_id, issuer, audience, scope })))
}

/// Checks a base URL and drops the parts that do not belong in one.
fn check_base(app: &App, u: &str) -> Result<String, ApiError> {
    let parsed = app.egress.check(u.trim()).map_err(|e| bad(format!("Base URL: {e}.")))?;
    if parsed.query().is_some() || parsed.fragment().is_some() {
        return Err(bad("The base URL must not contain a query or a fragment."));
    }
    Ok(parsed.as_str().trim_end_matches('/').to_string())
}

async fn create_service(State(app): State<App>, op: Operator, Json(b): Json<NewService>) -> Api<Response> {
    need(&op, Role::Publisher)?;
    if !valid_slug(&b.slug) {
        return Err(bad("The identifier may use lowercase letters, digits and hyphens, up to 40 characters."));
    }
    if b.name.trim().is_empty() {
        return Err(bad("The service needs a name."));
    }
    check_settings(&b.settings)?;
    check_auth(&app, &b.auth)?;
    if b.auth != UpstreamAuth::None && b.secret.is_empty() {
        return Err(bad("The credential is missing."));
    }
    let existing: Vec<Service> = app.db.list(Table::Services).await?;
    if existing.iter().any(|s| s.slug == b.slug) {
        return Err(conflict("That identifier is already in use."));
    }
    let svc = Service {
        id: new_id("svc"),
        slug: b.slug,
        name: b.name.trim().into(),
        kind: b.kind,
        owner: b.owner,
        source_url: b.source_url.trim().into(),
        auth: b.auth,
        identity: None,
        settings: b.settings,
        live_revision: None,
        last_check: None,
        created_at: now(),
    };
    if let Some(identity) = b.identity {
        return create_signed_in(&app, &op, svc, identity, &b.base_url, &b.secret, &b.sign_in_mark).await;
    }
    // Compile first, so a bad definition leaves nothing behind.
    let (catalog, base) = match (svc.kind, b.spec.trim().is_empty()) {
        (ServiceKind::Mcp, _) => {
            let base = check_base(&app, &b.base_url)?;
            let secret = (svc.auth != UpstreamAuth::None).then_some(b.secret.as_str());
            let (info, tools) = match crate::upstream::fetch_tools(&app, &base, &svc.auth, secret, None).await {
                Ok(read) => read,
                Err(e) => {
                    tracing::warn!(error = ?e, "cannot read an upstream MCP server");
                    // A server that turns away a request without a credential may be one where each person signs in.
                    if svc.auth == UpstreamAuth::None
                        && let Some(answer) = asks_for_sign_in(&app, &svc.slug, &base).await
                    {
                        return Ok(answer);
                    }
                    return Err(bad(format!("The MCP server could not be read. {e}")));
                }
            };
            let get = |k: &str| info[k].as_str().unwrap_or_default().to_string();
            let c = kronborg_compiler::mcp::catalog(&get("name"), &get("version"), &tools);
            if c.tools.is_empty() {
                return Err(bad("The MCP server lists no usable tools."));
            }
            (c, base)
        }
        (ServiceKind::Http, false) => {
            let c = compile(b.spec).await?;
            let base = if b.base_url.trim().is_empty() {
                registry::base_url(&c, &svc.source_url).ok_or_else(|| bad("The definition names no server, so enter a base URL."))?
            } else {
                b.base_url
            };
            (c, check_base(&app, &base)?)
        }
        (ServiceKind::Http, true) => {
            let from = if svc.source_url.is_empty() { b.base_url.trim() } else { &svc.source_url };
            if from.is_empty() {
                return Err(bad("Upload a definition, or enter a URL to read it from."));
            }
            let bound = origin(if b.base_url.trim().is_empty() { from } else { b.base_url.trim() }).unwrap_or_default();
            let creds = (svc.auth != UpstreamAuth::None).then_some((&svc.auth, b.secret.as_str(), bound.as_str()));
            let (found, text) = crate::upstream::fetch_definition(&app, from, creds)
                .await
                .map_err(|e| bad(format!("Could not read a definition: {e}.")))?;
            let c = compile(text).await?;
            let base = if b.base_url.trim().is_empty() { registry::base_url(&c, &found).unwrap_or_default() } else { b.base_url.clone() };
            let base = check_base(&app, &base)?;
            let mut svc = svc.clone();
            svc.source_url = found;
            return finish_create(&app, &op, svc, c, base, b.secret).await;
        }
    };
    finish_create(&app, &op, svc, catalog, base, b.secret).await
}

/// What a publisher is told when the MCP server they register turns the gateway away and says
/// where people sign in: what the gateway read there, and what to register the service with.
/// `None` where the server did not ask for a sign-in.
async fn asks_for_sign_in(app: &App, slug: &str, base: &str) -> Option<Response> {
    let found = match crate::discovery::probe(app, base).await {
        Ok(found) => found,
        Err(crate::discovery::Unread::NotAsked(_)) => return None,
        Err(crate::discovery::Unread::Unusable(words)) => {
            let error = format!("The MCP server could not be read without a credential. {words}");
            return Some((StatusCode::BAD_REQUEST, Json(json!({ "error": error }))).into_response());
        }
    };
    let mut sign_in = json!(found);
    sign_in["mark"] = found.mark().into();
    sign_in["redirect_uri"] = crate::connections::redirect_uri(app, slug).into();
    let error = "This MCP server asks each person to sign in with their own account. Register the gateway as a client at its \
                 authorization server, with the redirect address given here. Then send this request again with that client: \
                 identity with the mode user_connection and the client_id, the client secret as secret, and sign_in_mark as given here. \
                 The gateway reads the sign-in addresses from the server itself. If the server takes one fixed credential instead, send that with auth.";
    Some((StatusCode::BAD_REQUEST, Json(json!({ "error": error, "sign_in": sign_in }))).into_response())
}

/// Registers an upstream MCP server where each person signs in with their own account.
///
/// Nothing can be read from such a server without an account, so the service is stored with its
/// sign-in setting and without tools. An administrator then connects the reading account, and
/// what that account lists becomes the first revision, which is reviewed like any other.
async fn create_signed_in(
    app: &App,
    op: &Operator,
    svc: Service,
    identity: UpstreamIdentity,
    base_url: &str,
    secret: &str,
    shown_mark: &str,
) -> Api<Response> {
    if svc.kind != ServiceKind::Mcp {
        return Err(bad("For an HTTP API, register the service first and store this setting with its credential. \
             At registration it is for an upstream MCP server where each person signs in."));
    }
    let base = check_base(app, base_url)?;
    let Some(identity) = check_identity(app, &svc, &svc.auth, Some(identity), &[&base], &base, shown_mark).await? else {
        return Err(bad("The identity setting is missing."));
    };
    if secret.is_empty() {
        return Err(bad("The client secret is missing."));
    }
    app.db.put(Table::Services, &svc.id, &svc.slug, &svc).await?;
    let chosen = Chosen { url: svc.source_url.clone(), by: vec![op.label.clone()], guessed_at: None };
    app.db
        .modify_watch(&svc.id, |w| {
            w.source = Some(chosen.clone());
            true
        })
        .await?;
    write_credential(app, op, &svc.id, &svc.auth, Some(&identity), Some((&base, secret)), FIRST).await?;
    app.refresh().await?;
    // The secret itself is never logged.
    log(app, op, "service.create", &svc.slug, json!({ "tools": 0, "base_url": base, "identity": identity })).await?;
    let answer = json!({ "id": svc.id, "slug": svc.slug, "revision": null, "identity": identity,
        "redirect_uri": crate::connections::redirect_uri(app, &svc.slug),
        "next": "An administrator connects the reading account on the service's page. The tools that it lists are then put up for review." });
    Ok((StatusCode::CREATED, Json(answer)).into_response())
}

async fn finish_create(app: &App, op: &Operator, svc: Service, catalog: Catalog, base: String, secret: String) -> Api<Response> {
    app.db.put(Table::Services, &svc.id, &svc.slug, &svc).await?;
    let chosen = Chosen { url: svc.source_url.clone(), by: vec![op.label.clone()], guessed_at: None };
    app.db
        .modify_watch(&svc.id, |w| {
            w.source = Some(chosen.clone());
            true
        })
        .await?;
    if svc.auth != UpstreamAuth::None {
        write_credential(app, op, &svc.id, &svc.auth, None, Some((&base, &secret)), FIRST).await?;
    }
    let r = registry::submit(app, &svc, catalog, base, "upload", &op.label, "", vec![]).await?;
    log(app, op, "service.create", &svc.slug, json!({ "tools": r.catalog.tools.len(), "base_url": r.base_url, "catalog": r.catalog_hash }))
        .await?;
    Ok((StatusCode::CREATED, Json(json!({ "id": svc.id, "slug": svc.slug, "revision": r.id }))).into_response())
}

/// Stores, replaces or removes the credential of a service, with who did it and how it is sent,
/// as one change. `secret` is the base URL that the secret is for and the secret, or `None` to
/// remove what is stored.
///
/// `how` is first whether nothing changes if the service has a live revision at the moment of the
/// write, and then what becomes of a sign-in change that waits. The answer says what came of it.
async fn write_credential(
    app: &App,
    op: &Operator,
    service_id: &str,
    auth: &UpstreamAuth,
    identity: Option<&UpstreamIdentity>,
    secret: Option<(&str, &str)>,
    how: (bool, Waiting<'_>, Option<&str>),
) -> Result<Written, ApiError> {
    let sealed = secret.map(|(base, secret)| sealed_for(app, service_id, base, secret)).transpose()?;
    let secret = sealed.as_ref().map(|(o, s)| (o.as_str(), s.as_str()));
    let (unless_live, waiting, over) = how;
    let change = crate::db::CredentialWrite { secret, auth, identity, by: &op.label, unless_live, waiting, over };
    Ok(app.db.change_credential(service_id, &change).await?)
}

/// How the credential of a service that was just made is written: whatever its revisions are, and
/// nothing waits on it yet.
const FIRST: (bool, Waiting<'static>, Option<&'static str>) = (false, Waiting::Stays, None);

/// A service's secret as it is stored: the host that it is bound to, and the secret sealed for
/// this service and that host.
fn sealed_for(app: &App, service_id: &str, base: &str, secret: &str) -> Result<(String, String), ApiError> {
    let bound = origin(base).ok_or_else(|| bad("The base URL is not valid."))?;
    let sealed = app.keys.seal(&secret_context(service_id, &bound), secret.as_bytes());
    Ok((bound, sealed))
}

/// The service's credential as it is at this moment: what a reviewer is shown, and what the hash
/// of an approval names.
async fn credential_seen(app: &App, s: &Service) -> Result<CredentialSeen, ApiError> {
    app.db.credential_seen(&s.id).await?.ok_or_else(|| missing("service"))
}

/// What a reviewer is shown of the credential that the calls of a revision would carry: how it is
/// sent, the host it is bound to, who stored it and when. Never the secret, and nothing made from it.
///
/// `set_by_you` says that the reader made the last change of the credential. With two-person
/// review that makes them an author of what is reviewed.
fn credential_view(seen: &CredentialSeen, r: &Revision, reader: &str) -> Value {
    let change = credential_change(seen.noted.as_ref(), seen.stored.as_ref());
    let bound = seen.stored.as_ref().map(|(o, _)| o);
    // The gateway sends a secret only to the host it was stored for.
    let sent = seen.auth != UpstreamAuth::None && bound.is_some() && bound == origin(&r.base_url).as_ref();
    let mut v = json!({ "version": seen.version, "stored": bound.is_some(), "auth": seen.auth, "origin": bound,
            "by": change["by"], "at": change["at"], "sent": sent, "set_by_you": credential_set_by(seen, reader) });
    if let Some(i) = &seen.identity {
        // Shown only where the API sees each caller as themselves, so that nothing changes in what
        // a reader of an older version is given for a shared credential.
        v["identity"] = json!(i);
    }
    v
}

/// Where every caller's sign-in token is sent, for a service that exchanges it: the address, whether
/// the issuer publishes it or an operator wrote it, and whether the way there is encrypted. A
/// reviewer approves this address with everything else, so it is shown in words beside it.
///
/// `api` is the address of the API that the tokens are exchanged for. Where the token address leads
/// to the same machine under another name, `same_machine` says so: see `same_machine`.
async fn tokens_sent_to(app: &App, seen: &CredentialSeen, api: &str) -> Option<Value> {
    let Some(UpstreamIdentity::Known(PerCaller::TokenExchange { token_url, issuer, .. })) = &seen.identity else { return None };
    let address = crate::upstream::token_address(app, token_url, issuer).await.ok();
    let encrypted = address.as_deref().map(|a| a.starts_with("https://"));
    let mut v = json!({ "address": address, "published": token_url.is_empty(), "encrypted": encrypted });
    if let Some(same) = same_machine(app, seen.identity.as_ref(), api).await {
        v["same_machine"] = same;
    }
    Some(v)
}

/// Whether the token address of a service that exchanges its callers' sign-in leads to the same
/// machine as its API: the API's origin, and the address and port that both reach.
///
/// The API's own address is refused as token address, in every spelling. Another name that leads
/// to the same listener is not, because a sign-in provider and an API behind one entry point are
/// common. A reviewer is warned instead, and an approval says that the warning was read. Names are
/// looked up when this is asked, so it can become true after a service went live: the service's
/// page asks too.
async fn same_machine(app: &App, identity: Option<&UpstreamIdentity>, api: &str) -> Option<Value> {
    let Some(UpstreamIdentity::Known(PerCaller::TokenExchange { token_url, issuer, .. })) = identity else { return None };
    let address = crate::upstream::token_address(app, token_url, issuer).await.ok()?;
    let at = crate::egress::same_machine(&address, api).await?;
    Some(json!({ "api": origin(api).unwrap_or_else(|| api.to_string()), "at": at }))
}

/// Whether `operator` made the last change of the credential as it is now.
fn credential_set_by(seen: &CredentialSeen, operator: &str) -> bool {
    seen.changed().is_some_and(|c| crate::auth::same_person(&c.by, operator))
}

const CREDENTIAL_CHANGED: &str = "The credential of this service changed after you opened this page, or the page did not show it. \
     What the tools can do at the API depends on it. Reload the page and look at the credential before you approve.";

/// When a service's credential last changed, and who changed it where that is on record.
///
/// 0.1.0 kept the time only. A replica that still runs it stores a credential without saying who,
/// and the time in the row shows that, so that nobody is named for a change they did not make.
fn credential_change(noted: Option<&CredentialChange>, stored: Option<&(String, String)>) -> Value {
    match (stored, noted) {
        (Some((_, at)), Some(c)) if c.stored && c.at == *at => json!({ "by": c.by, "at": at, "stored": true }),
        (Some((_, at)), _) => json!({ "by": null, "at": at, "stored": true }),
        (None, Some(c)) if !c.stored => json!({ "by": c.by, "at": c.at, "stored": false }),
        (None, _) => Value::Null,
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PatchService {
    name: Option<String>,
    owner: Option<String>,
    source_url: Option<String>,
    settings: Option<ServiceSettings>,
}

async fn patch_service(State(app): State<App>, op: Operator, Path(id): Path<String>, Json(b): Json<PatchService>) -> Api {
    need(&op, Role::Publisher)?;
    let id = find_service(&app, &id).await?.id;
    if let Some(u) = b.source_url.as_ref().filter(|u| !u.is_empty()) {
        app.egress.check(u).map_err(|e| bad(format!("Source URL: {e}.")))?;
    }
    if let Some(x) = &b.settings {
        check_settings(x)?;
    }
    // A revision that a check raised stands for a difference too, also where nothing else records it.
    let before = find_service(&app, &id).await?;
    let revisions = app.db.revisions(&id).await?;
    let waits = registry::difference_waits(&registry::current(&app, &before, &revisions).await?, &revisions);
    let (mut held, mut moved) = (false, false);
    let change = |s: &mut Service| {
        // While changed tools are withheld, only a reviewer's decision about the change brings them
        // back. So the two things that would do it by another way stay as they are: the setting, and
        // the address that the live revision is compared with.
        let lifts =
            b.settings.as_ref().is_some_and(|x| !x.quarantine_on_drift) || b.source_url.as_ref().is_some_and(|u| *u != s.source_url);
        held = waits && s.settings.quarantine_on_drift && lifts;
        if held {
            return false;
        }
        if let Some(n) = b.name.as_ref().filter(|n| !n.trim().is_empty()) {
            s.name = n.clone();
        }
        if let Some(o) = &b.owner {
            s.owner = o.clone();
        }
        if let Some(u) = &b.source_url {
            moved = *u != s.source_url;
            s.source_url = u.clone();
        }
        if let Some(x) = &b.settings {
            s.settings = x.clone();
        }
        true
    };
    let s = app.db.modify(Table::Services, &id, change).await?.ok_or_else(|| missing("service"))?;
    if held {
        return Err(conflict(
            "The source of this service differs from its live revision, and the changed tools are withheld until a reviewer \
             decides about that change: by approving or rejecting the revision that holds it, or, where no revision holds it \
             any more, by keeping the live revision. Until then the source address and the quarantine setting stay as they are.",
        ));
    }
    let mut watch = app.db.watch(&s.id).await?;
    if moved {
        let chosen = Chosen { url: s.source_url.clone(), by: vec![op.label.clone()], guessed_at: None };
        let set = |w: &mut Watch| {
            w.source = Some(chosen.clone());
            true
        };
        watch = app.db.modify_watch(&s.id, set).await?;
    }
    app.commit().await?;
    log(
        &app,
        &op,
        "service.update",
        &s.slug,
        json!({ "source_url": s.source_url, "source_set_by": watch.chosen(&s), "settings": s.settings }),
    )
    .await?;
    Ok(Json(with_watch(&s, &watch, bound_of(&app, &s.id).await?.as_deref())))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SetCredential {
    #[serde(default)]
    auth: UpstreamAuth,
    /// Whose identity the API sees. Left out, every caller shares the credential.
    #[serde(default)]
    identity: Option<UpstreamIdentity>,
    #[serde(default)]
    secret: String,
    /// Bind to this revision's host instead of the live one.
    revision: Option<String>,
    /// For an upstream MCP server whose sign-in addresses the gateway reads: the mark of the
    /// addresses that whoever stores this was shown, as at registration. Where the server names
    /// others at this moment, nothing is stored.
    #[serde(default)]
    sign_in_mark: String,
}

/// The credential decides what the approved tools can do at the API, as much as their definition
/// does. So where a second person has to approve a definition, a publisher does not change the
/// credential under tools that are already in use. That holds for a first credential too: it gives
/// the tools authority that they did not have when they were reviewed.
async fn set_credential(State(app): State<App>, op: Operator, Path(id): Path<String>, Json(b): Json<SetCredential>) -> Api<Response> {
    need(&op, Role::Publisher)?;
    let mut s = find_service(&app, &id).await?;
    check_auth(&app, &b.auth)?;
    let revisions = app.db.revisions(&s.id).await?;
    let apis: Vec<&str> = revisions.iter().map(|r| r.base_url.as_str()).collect();
    let target = match &b.revision {
        Some(r) => Some(revisions.iter().find(|x| x.id == *r).ok_or_else(|| missing("revision"))?),
        None => revisions.iter().find(|r| r.status == Status::Live).or(revisions.first()),
    };
    // An MCP server where people sign in is registered before it has a revision. Its address is in its setting until then.
    let address = match (target, crate::connections::settings(s.identity.as_ref())) {
        (Some(t), _) => t.base_url.clone(),
        (None, Some(set)) if set.for_mcp() => set.resource.to_string(),
        (None, _) => return Err(missing("revision")),
    };
    let identity = check_identity(&app, &s, &b.auth, b.identity, &apis, &address, &b.sign_in_mark).await?;
    // With token exchange the stored secret is the client secret, and `auth` says nothing is sent to the API with it.
    let keeps_secret = b.auth != UpstreamAuth::None || identity.is_some();
    if keeps_secret && b.secret.is_empty() {
        return Err(bad(if identity.is_some() { "The client secret is missing." } else { "The credential is missing." }));
    }
    let before = app.db.secret_stored(&s.id).await?;
    let replaces = s.auth != UpstreamAuth::None || before.is_some();
    // How the calls reach the API now, and how they would: how a shared credential is sent, the
    // setting for each caller's own identity, and the host that the stored secret is bound to.
    // A new secret of the same kind for the same host is no other setting.
    let bound_before = before.as_ref().map(|(o, _)| o.as_str());
    let bound = if keeps_secret { origin(&address) } else { None };
    let held = setting_mark(&s.auth, s.identity.as_ref(), bound_before);
    let replaces_setting = held != setting_mark(&b.auth, identity.as_ref(), bound.as_deref());
    // Accounts that people connected under a setting that is about to be replaced were given to
    // another client, for other access or for another host. They end with the change. What it
    // takes to hand their tokens back to the API is read now, while the settings they were made
    // with are still stored.
    let connects_otherwise = crate::connections::settings(s.identity.as_ref()).is_some() && replaces_setting;
    let leaving = if connects_otherwise { Some(crate::connections::leaving(&app, &s).await) } else { None };
    let live = revisions.iter().any(|r| r.status == Status::Live);
    // What calls carry decides what the approved tools can do at the API. People type their
    // password where a sign-in setting sends them, and every caller's own sign-in token goes
    // where a token exchange setting says. So another setting is not for one person to put under
    // tools that are in use: with two-person review it waits for a second person, whoever stores
    // it. That holds for a first credential, for none at all, for another host, and for going
    // back to one shared credential, under which every caller acts with that credential's
    // rights. A new secret alone is no other setting: a leaked one is replaced without waiting.
    let admin = op.has(Role::Admin);
    // Asked again in the transaction that writes, so that an approval at the same moment cannot
    // slip between this question and the change.
    let unless_live = app.config.two_person_review && (!admin || replaces_setting);
    // A change that waited was stored against the setting as it was. It goes where this one
    // replaces that setting, and stays over a new secret alone.
    let waiting = if replaces_setting { Waiting::Goes } else { Waiting::Stays };
    let written = if unless_live && live {
        Written::Live
    } else {
        // The secret, how it is sent and who changed it are one change. A reviewer never reads a
        // credential of which only a part is written yet.
        let secret = keeps_secret.then_some((address.as_str(), b.secret.as_str()));
        // Written only over the setting that all of this was asked about. A change that a second
        // person approved in this moment made it another one, and then this is not one person's to write.
        write_credential(&app, &op, &s.id, &b.auth, identity.as_ref(), secret, (unless_live, waiting, Some(&held))).await?
    };
    let (changed, went) = match written {
        Written::Done(went) => (true, went),
        Written::Moved => {
            return Err(conflict(
                "The credential of this service was changed while you stored this, so nothing was written. Load the service again and store it once more.",
            ));
        }
        _ => (false, None),
    };
    if !changed && admin && replaces_setting {
        let secret = keeps_secret.then_some(b.secret.as_str());
        return propose_credential(&app, &op, &s, (b.auth, identity), &address, secret, bound_before).await;
    }
    if !changed {
        let detail = json!({ "auth": b.auth, "identity": identity, "origin": origin(&address), "reason": "live_credential" });
        let e = Event {
            kind: "admin",
            actor: op.label.clone(),
            action: "service.credential".into(),
            target: s.slug.clone(),
            outcome: "denied".into(),
            detail,
        };
        app.audit.record(e).await?;
        return Err(ApiError(
            StatusCode::FORBIDDEN,
            "This service has a live revision, and two-person review is on. Storing, replacing or removing its credential needs the admin role. \
             What calls carry stays as it is."
                .into(),
        ));
    }
    s.auth = b.auth;
    forget_moved(&app, &s.id, s.identity.as_ref(), identity.as_ref()).await?;
    // The change told the other replicas already. This one loads it before it answers.
    app.refresh().await?;
    // The connections that were read before the change end here, and everybody connects again.
    if let Some(leaving) = leaving {
        const WHY: &str = "the way this service connects accounts was changed";
        leaving.end(&app, &op.label, WHY).await;
        // One that was made in the moment between goes too. Its tokens cannot be opened any more.
        crate::connections::end_all(&app, &s.id, &op.label, WHY).await;
    }
    // The secret itself is never logged.
    let was = before.map(|(o, _)| o);
    let mut detail = json!({ "auth": s.auth, "origin": origin(&address), "replaced": replaces, "origin_before": was });
    if s.identity.is_some() || identity.is_some() {
        detail["identity"] = json!(identity);
        detail["identity_before"] = json!(s.identity);
    }
    // Without two-person review one person alone changed how the calls reach the API under tools
    // that are in use.
    if live && replaces_setting {
        detail["decided_by_one_person"] = json!(true);
    }
    // On a live service nobody reviews this change, so the record of the change is where it is said.
    if let Some(same) = same_machine(&app, identity.as_ref(), &address).await {
        detail["token_address_same_machine"] = same;
    }
    log(&app, &op, "service.credential", &s.slug, detail).await?;
    // A change that waited for a second person was about the setting that is replaced now.
    // Nobody can put it in effect any more, and its end is a record of its own.
    if let Some(c) = went {
        let detail = json!({ "auth": c.auth, "identity": c.identity, "origin": c.origin, "mark": c.mark, "stored_by": c.by,
            "stored_at": c.at, "reason": ENDED_REPLACED });
        log(&app, &op, "service.credential.ended", &s.slug, detail).await?;
    }
    Ok(Json(json!({ "ok": true })).into_response())
}

/// What a check found about the sign-in addresses was about the addresses the setting held. It
/// goes when they change, and stays when they do not: a new client secret alone lifts no hold,
/// and undoes no reviewer's decision to keep the addresses.
async fn forget_moved(
    app: &App,
    service_id: &str,
    before: Option<&UpstreamIdentity>,
    after: Option<&UpstreamIdentity>,
) -> Result<(), ApiError> {
    let read_ones = |i: Option<&UpstreamIdentity>| {
        crate::connections::settings(i).filter(|set| set.for_mcp() && !set.found_at.is_empty()).map(|set| set.addresses_mark())
    };
    let (before, after) = (read_ones(before), read_ones(after));
    if before.is_none() || before != after {
        app.db.modify_watch(service_id, |w| w.sign_in.take().is_some()).await?;
    }
    Ok(())
}

/// Stores another way for a service's calls to reach its API beside the one it has, for a second
/// person to decide: another shared credential or none, another host for the secret, where
/// people sign in, or where callers' tokens are exchanged. `bound_before` is the host that the
/// stored secret is bound to.
///
/// Nothing of it is in effect: the service keeps its setting and its secret, so calls go out as
/// they did. The accounts that people connected go on and are renewed where they were, and no
/// caller's token is sent to an address that waits. Nobody new is signed in meanwhile, at the
/// old address or the new one. A change that waited already is replaced.
async fn propose_credential(
    app: &App,
    op: &Operator,
    s: &Service,
    setting: (UpstreamAuth, Option<UpstreamIdentity>),
    address: &str,
    secret: Option<&str>,
    bound_before: Option<&str>,
) -> Api<Response> {
    let (auth, identity) = setting;
    let (bound, sealed) = secret.map(|secret| sealed_for(app, &s.id, address, secret)).transpose()?.unzip();
    let at = now();
    // The mark names the setting, who stored it and when: a second change is never taken for the first.
    let mark = token_hash(&json!([auth, identity, op.label, at]).to_string())[..16].to_string();
    let against = setting_mark(&s.auth, s.identity.as_ref(), bound_before);
    let change = CredentialWaits { auth, identity, origin: bound, sealed, by: op.label.clone(), at, mark, against };
    let mut replaced = None;
    let put = |w: &mut Watch| {
        replaced = w.credential_change.replace(change.clone()).map(|c| c.mark);
        true
    };
    app.db.modify_watch(&s.id, put).await?;
    app.commit().await?;
    let mut detail = json!({ "auth": change.auth, "identity": change.identity, "origin": change.origin, "auth_before": s.auth,
        "identity_before": s.identity, "origin_before": bound_before, "mark": change.mark, "replaces": replaced });
    if let Some(same) = same_machine(app, change.identity.as_ref(), address).await {
        detail["token_address_same_machine"] = same;
    }
    log(app, op, "service.credential.proposed", &s.slug, detail).await?;
    // Accepted, and not done: nothing of it is in effect.
    Ok((StatusCode::ACCEPTED, Json(json!({ "ok": true, "waits": true, "credential_change": change.shown() }))).into_response())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DecideCredentialChange {
    /// The `credential_change.mark` that the decision is about.
    mark: String,
    #[serde(default)]
    note: String,
}

const NO_SUCH_CHANGE: &str = "There is no such change of this service's setting to decide about. Somebody may have decided, or stored another one; load the service again.";

/// Why a waiting change ended when somebody replaced the setting it was about.
const ENDED_REPLACED: &str = "the setting it was stored against was replaced";
/// Why a waiting change ended when it was to be put in effect over another setting.
const ENDED_NO_FIT: &str = "the service no longer has the setting it was stored against";

/// Ends a waiting change that was stored against a setting the service has no more, with a record
/// that says why, and gives the refusal for whoever tried to put it in effect.
///
/// The setting can be another one without this gateway having written it: an older version
/// wrote the service during a way back and dropped what it does not know. Whoever decides was
/// shown the change beside the setting it was stored against, so over another one it would be
/// a change that nobody looked at.
async fn end_unfitting(app: &App, op: &Operator, service_id: &str, c: &CredentialWaits, note: &str) -> Result<ApiError, ApiError> {
    let mut gone = false;
    let drop = |w: &mut Watch| {
        gone = w.credential_change.take_if(|w| w.mark == c.mark).is_some();
        gone
    };
    app.db.modify_watch(service_id, drop).await?;
    if !gone {
        return Ok(conflict(NO_SUCH_CHANGE));
    }
    app.commit().await?;
    // Read now: the setting in the record is the one it did not fit.
    let s = find_service(app, service_id).await?;
    let bound = bound_of(app, service_id).await?;
    let detail = json!({ "auth": c.auth, "identity": c.identity, "origin": c.origin, "mark": c.mark, "stored_by": c.by,
        "stored_at": c.at, "reason": ENDED_NO_FIT, "auth_now": s.auth, "identity_now": s.identity, "origin_now": bound, "note": note });
    log(app, op, "service.credential.ended", &s.slug, detail).await?;
    Ok(conflict(
        "This change was stored against a setting that the service no longer has, so it cannot be put in effect. \
         It was taken away. Whoever wants it stores it again, beside the setting as it is now.",
    ))
}

/// A second person puts a waiting change in effect.
///
/// From then on the calls carry the credential it names, or people sign in where it says, or
/// callers' tokens are exchanged where it says. The accounts that were connected under the
/// setting before end, as with every change of it, and each person connects again.
async fn approve_credential_change(
    State(app): State<App>,
    op: Operator,
    Path(id): Path<String>,
    Json(b): Json<DecideCredentialChange>,
) -> Api {
    need(&op, Role::Reviewer)?;
    let s = find_service(&app, &id).await?;
    let Some(c) = app.db.watch(&s.id).await?.credential_change.filter(|c| c.mark == b.mark) else {
        return Err(conflict(NO_SUCH_CHANGE));
    };
    // Nobody puts it in effect over another setting than the one it was stored against, so this
    // comes before the question who may.
    let bound = bound_of(&app, &s.id).await?;
    if !c.fits(&s, bound.as_deref()) {
        return Err(end_unfitting(&app, &op, &s.id, &c, &b.note).await?);
    }
    if app.config.two_person_review && crate::auth::same_person(&c.by, &op.label) {
        return Err(ApiError(
            StatusCode::FORBIDDEN,
            format!(
                "Two-person review is on, so someone other than the person who stored this change has to approve it. {}",
                match (c.identity.as_ref().map(UpstreamIdentity::mode), &c.auth) {
                    (Some("token_exchange"), _) => "Every caller's sign-in token is sent to the address it names.",
                    (Some(_), _) => "People type their password at the address it names.",
                    (None, UpstreamAuth::None) => "The calls of this service would go out without a credential.",
                    (None, _) => "Every call of this service would carry the credential it names, whoever calls.",
                }
            ),
        ));
    }
    // Read while the setting that the accounts were connected under is still stored.
    let leaving =
        if crate::connections::settings(s.identity.as_ref()).is_some() { Some(crate::connections::leaving(&app, &s).await) } else { None };
    // Whoever stored it stays the one who set the credential: they may not approve a revision that runs with it.
    let write = crate::db::CredentialWrite {
        secret: c.secret(),
        auth: &c.auth,
        identity: c.identity.as_ref(),
        by: &c.by,
        unless_live: false,
        waiting: Waiting::Is(&c.mark),
        over: None,
    };
    // Asked again in the transaction that writes: a setting that was replaced in this moment is noticed there.
    match app.db.change_credential(&s.id, &write).await? {
        Written::Done(_) => {}
        Written::Lapsed => return Err(end_unfitting(&app, &op, &s.id, &c, &b.note).await?),
        Written::Gone | Written::Live | Written::Moved => return Err(conflict(NO_SUCH_CHANGE)),
    }
    forget_moved(&app, &s.id, s.identity.as_ref(), c.identity.as_ref()).await?;
    app.refresh().await?;
    if let Some(leaving) = leaving {
        const WHY: &str = "the way this service connects accounts was changed";
        leaving.end(&app, &op.label, WHY).await;
        crate::connections::end_all(&app, &s.id, &op.label, WHY).await;
    }
    let detail = json!({ "auth": c.auth, "identity": c.identity, "origin": c.origin, "auth_before": s.auth, "identity_before": s.identity,
        "origin_before": bound, "mark": c.mark, "stored_by": c.by, "stored_at": c.at, "note": b.note });
    log(&app, &op, "service.credential.approved", &s.slug, detail).await?;
    Ok(Json(json!({ "ok": true })))
}

/// A reviewer turns a waiting change down. Whoever stored it is an administrator and so may take
/// it back this way. The service keeps the setting it has, and where people sign in for it they
/// are signed in again.
async fn reject_credential_change(
    State(app): State<App>,
    op: Operator,
    Path(id): Path<String>,
    Json(b): Json<DecideCredentialChange>,
) -> Api {
    need(&op, Role::Reviewer)?;
    let s = find_service(&app, &id).await?;
    let mut gone = None;
    let drop = |w: &mut Watch| {
        gone = w.credential_change.take_if(|c| c.mark == b.mark);
        gone.is_some()
    };
    app.db.modify_watch(&s.id, drop).await?;
    let Some(c) = gone else { return Err(conflict(NO_SUCH_CHANGE)) };
    app.commit().await?;
    let bound = bound_of(&app, &s.id).await?;
    let mut detail = json!({ "auth": c.auth, "identity": c.identity, "origin": c.origin, "kept": s.identity, "auth_kept": s.auth,
        "origin_kept": bound, "mark": c.mark, "stored_by": c.by, "stored_at": c.at, "note": b.note });
    // It could not have been put in effect any more: the service has another setting than the one it was stored against.
    if !c.fits(&s, bound.as_deref()) {
        detail["lapsed"] = json!(true);
    }
    log(&app, &op, "service.credential.rejected", &s.slug, detail).await?;
    Ok(Json(json!({ "ok": true })))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct KeepLive {
    /// The `drift.catalog` that the decision is about.
    catalog: String,
    #[serde(default)]
    note: String,
}

/// A reviewer decides that the live revision stays, and that what the source says is not taken.
///
/// This is the way out when the source differs from the live revision and no revision holds that
/// difference any more, for instance because another one replaced it and the source has gone away
/// since. Where a revision holds it, that revision is the thing to decide about.
async fn keep_live(State(app): State<App>, op: Operator, Path(id): Path<String>, Json(b): Json<KeepLive>) -> Api {
    need(&op, Role::Reviewer)?;
    let s = find_service(&app, &id).await?;
    let revisions = app.db.revisions(&s.id).await?;
    if let Some(p) = revisions.iter().find(|r| r.status == Status::Pending && (r.catalog_hash == b.catalog || r.origin == "drift")) {
        return Err(conflict(format!("Revision {} holds the change. Approve or reject that revision.", p.number)));
    }
    let Some(live) = revisions.iter().find(|r| r.status == Status::Live) else {
        return Err(conflict("Nothing is live yet."));
    };
    registry::current(&app, &s, &revisions).await?;
    let mut ended = None;
    let keep = |w: &mut Watch| {
        ended = w.drift.take_if(|d| d.catalog == b.catalog && w.live.as_deref() == Some(live.id.as_str()));
        if ended.is_some() {
            w.kept_over = Some(Kept::against(live, &s, b.catalog.clone(), op.label.clone(), now(), b.note.clone(), ""));
        }
        ended.is_some()
    };
    let watch = app.db.modify_watch(&s.id, keep).await?;
    let Some(d) = ended else {
        return Err(conflict("There is no such difference to decide about. The source may have changed again; load the service again."));
    };
    app.commit().await?;
    let detail = json!({ "catalog": d.catalog, "tools": d.tools, "since": d.since, "kept": live.number, "note": b.note });
    log(&app, &op, "drift.keep_live", &s.slug, detail).await?;
    Ok(Json(with_watch(&s, &watch, bound_of(&app, &s.id).await?.as_deref())))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct KeepSignIn {
    /// The `sign_in_moved.mark` that the decision is about.
    mark: String,
    #[serde(default)]
    note: String,
}

/// A reviewer decides that the sign-in addresses a service was approved with stay, although the
/// MCP server's metadata names others now. New sign-ins go on at the approved addresses.
///
/// The decision is about exactly the addresses that the reviewer was shown. When the server names
/// yet others, nobody new is signed in again until a reviewer has looked at those. The other way
/// out is to store the sign-in setting again, which reads the addresses the server names now and
/// ends every connection that was made at the old ones.
async fn keep_sign_in(State(app): State<App>, op: Operator, Path(id): Path<String>, Json(b): Json<KeepSignIn>) -> Api {
    need(&op, Role::Reviewer)?;
    let s = find_service(&app, &id).await?;
    let mut kept = None;
    let keep = |w: &mut Watch| match &mut w.sign_in {
        Some(moved) if moved.mark == b.mark && moved.kept_by.is_none() => {
            moved.kept_by = Some(op.label.clone());
            kept = Some(moved.clone());
            true
        }
        _ => false,
    };
    let watch = app.db.modify_watch(&s.id, keep).await?;
    let Some(moved) = kept else {
        return Err(conflict(
            "There are no such addresses to decide about. The server may name others again, or somebody decided already; load the service again.",
        ));
    };
    app.commit().await?;
    let detail = json!({ "named_by_the_server": { "issuer": moved.issuer, "authorization_url": moved.authorization_url,
        "token_url": moved.token_url, "revocation_url": moved.revocation_url }, "mark": moved.mark, "since": moved.since, "note": b.note });
    log(&app, &op, "sign_in.keep", &s.slug, detail).await?;
    Ok(Json(with_watch(&s, &watch, bound_of(&app, &s.id).await?.as_deref())))
}

async fn delete_service(State(app): State<App>, op: Operator, Path(id): Path<String>) -> Api<StatusCode> {
    need(&op, Role::Admin)?;
    let s = find_service(&app, &id).await?;
    let servers: Vec<Server> = app.db.list(Table::Servers).await?;
    let users: Vec<&str> = servers.iter().filter(|x| x.members.iter().any(|m| m.service_id == s.id)).map(|x| x.slug.as_str()).collect();
    if !users.is_empty() {
        return Err(conflict(format!("Still used by: {}. Remove it from those servers first.", users.join(", "))));
    }
    // The accounts that people connected at this service end with it. What it takes to hand their
    // tokens back to the API is read before the service and its client secret are gone.
    let leaving = crate::connections::leaving(&app, &s).await;
    app.db.delete(Table::Services, &s.id).await?;
    // It is on no server and has no tools any more, so a stop on it has nothing left to hold.
    let was_stopped = app.db.resume(&Pause::service(&s.id)).await?.is_some();
    app.commit().await?;
    leaving.of_stopped_service(was_stopped).end(&app, &op.label, "the service was deleted").await;
    log(&app, &op, "service.delete", &s.slug, json!({ "was_stopped": was_stopped })).await?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct NewRevision {
    #[serde(default)]
    spec: String,
    #[serde(default)]
    base_url: String,
    #[serde(default)]
    note: String,
}

async fn create_revision(State(app): State<App>, op: Operator, Path(id): Path<String>, Json(b): Json<NewRevision>) -> Api<Response> {
    need(&op, Role::Publisher)?;
    let s = find_service(&app, &id).await?;
    let revisions = app.db.revisions(&s.id).await?;
    let current = revisions.iter().find(|r| r.status == Status::Live).or(revisions.first());
    let base = match (b.base_url.trim(), current) {
        ("", Some(c)) => c.base_url.clone(),
        ("", None) => return Err(bad("Enter a base URL.")),
        (u, _) => check_base(&app, u)?,
    };
    // Content read from the source has the source's chooser as an author, whoever asked for the reading.
    let mut choosers = vec![];
    let catalog = if b.spec.trim().is_empty() {
        let watch = registry::current(&app, &s, &revisions).await?;
        choosers = registry::source_choosers(&app.db, &s, &watch, &base).await?;
        let read = registry::fetch(&app, &s, &base).await.map_err(|e| bad(format!("Could not read the definition: {e}.")))?;
        // And so has whoever connected the account that an MCP server listed its tools for.
        choosers.extend(read.reader_by);
        read.catalog
    } else if s.kind == ServiceKind::Mcp {
        return Err(bad("An MCP server's tools are read from the server, not uploaded."));
    } else {
        compile(b.spec).await?
    };
    let hash = catalog.hash();
    if current.is_some_and(|c| c.catalog_hash == hash && c.base_url == base && matches!(c.status, Status::Live | Status::Pending)) {
        return Ok(Json(json!({ "unchanged": true, "revision": current.map(|c| &c.id) })).into_response());
    }
    let r = registry::submit(&app, &s, catalog, base, "upload", &op.label, &b.note, choosers).await?;
    log(&app, &op, "revision.create", &s.slug, json!({ "revision": r.number, "catalog": r.catalog_hash, "base_url": r.base_url })).await?;
    Ok((StatusCode::CREATED, Json(json!({ "unchanged": false, "revision": r.id, "diff": r.diff }))).into_response())
}

/// Copies the live revision into a new pending one, so its overrides can be changed under review.
async fn edit_live(State(app): State<App>, op: Operator, Path(id): Path<String>) -> Api<Response> {
    if !op.has(Role::Publisher) && !op.has(Role::Reviewer) {
        need(&op, Role::Publisher)?;
    }
    let s = find_service(&app, &id).await?;
    let revisions = app.db.revisions(&s.id).await?;
    if let Some(p) = revisions.iter().find(|r| r.status == Status::Pending) {
        return Ok(Json(json!({ "revision": p.id })).into_response());
    }
    let live = revisions.iter().find(|r| r.status == Status::Live).ok_or_else(|| conflict("Nothing is live yet."))?;
    let r = registry::submit(&app, &s, live.catalog.clone(), live.base_url.clone(), "edit", &op.label, "", vec![]).await?;
    log(&app, &op, "revision.create", &s.slug, json!({ "revision": r.number, "origin": "edit" })).await?;
    Ok((StatusCode::CREATED, Json(json!({ "revision": r.id }))).into_response())
}

async fn check_now(State(app): State<App>, op: Operator, Path(id): Path<String>) -> Api {
    need(&op, Role::Publisher)?;
    let s = find_service(&app, &id).await?;
    Ok(Json(json!(registry::check_drift(&app, &s, Some(&op.label)).await.map_err(|e| bad(e.to_string()))?)))
}

// ---------- Revisions ----------

async fn list_revisions(State(app): State<App>, _op: Operator) -> Api {
    let services: Vec<Service> = app.db.list(Table::Services).await?;
    let out: Vec<Value> = app
        .db
        .revisions_with(Status::Pending)
        .await?
        .iter()
        .map(|r| {
            let s = services.iter().find(|s| s.id == r.service_id);
            json!({ "id": r.id, "number": r.number, "origin": r.origin, "created_by": r.created_by, "created_at": r.created_at,
                    "tools": r.catalog.tools.len(), "diff": r.diff, "service_id": r.service_id,
                    "service": s.map(|s| &s.name), "slug": s.map(|s| &s.slug) })
        })
        .collect();
    Ok(Json(json!(out)))
}

async fn find_revision(app: &App, id: &str) -> Result<Revision, ApiError> {
    app.db.revision(id).await?.ok_or_else(|| missing("revision"))
}

fn revision_view(r: &Revision, slug: &str, seen: &CredentialSeen, reader: &str) -> Value {
    let mut v = json!(r);
    v["content_hash"] = r.approval_hash(seen).into();
    v["credential"] = credential_view(seen, r, reader);
    v["effective"] = r
        .catalog
        .tools
        .iter()
        .map(|t| {
            let e = r.effective(t);
            // The declaration as the definition makes it. The effective tool has a preview only once it is accepted.
            let o = r.overrides.get(&t.name);
            let accepted = o.is_some_and(|o| o.accept_effect);
            let declared = t.effect.as_ref().map(|x| {
                json!({ "class": x.class(), "risk": x.risk(), "summary": x.summary(), "in_force": e.effect_in_force().is_some(),
                        "accepted": accepted, "preview": x.preview,
                        "preview_accepted": x.preview.is_some() && accepted && o.is_some_and(|o| o.accept_preview) })
            });
            // What a reviewer here declared for a tool whose vendor has no way to say it, what was
            // declared for the text before this one, and whether this tool can have a declaration.
            let mine = |d: &crate::domain::Declaration| {
                json!({ "class": d.class, "undo": d.undo, "within": d.within, "within_spoken": d.within.as_deref().map(kronborg_compiler::effect::spoken),
                        "by": d.by, "at": d.at })
            };
            json!({ "name": t.name, "exposed_name": exposed_name(slug, &t.name), "enabled": r.enabled(t), "risk": e.risk,
                    "description": e.description, "est_tokens": e.est_tokens, "declared": declared,
                    "reviewer_declares": matches!(t.binding, kronborg_compiler::Binding::Mcp { .. }) && t.effect.is_none(),
                    "reviewer_declared": r.declaration(&t.name).map(mine),
                    "reviewer_declared_before": r.declared_before.get(&t.name).filter(|_| r.declaration(&t.name).is_none()).map(mine) })
        })
        .collect();
    v
}

async fn get_revision(State(app): State<App>, op: Operator, Path(id): Path<String>) -> Api {
    let r = find_revision(&app, &id).await?;
    let s = find_service(&app, &r.service_id).await?;
    let watch = app.db.watch(&s.id).await?;
    let seen = credential_seen(&app, &s).await?;
    let mut v = revision_view(&r, &s.slug, &seen, &op.label);
    if let Some(to) = tokens_sent_to(&app, &seen, &r.base_url).await {
        v["credential"]["tokens_sent_to"] = to;
    }
    v["service"] = json!({ "id": s.id, "slug": s.slug, "name": s.name, "kind": s.kind, "source_set_by": watch.chosen(&s) });
    if let Some(live) = s.live_revision.as_ref().filter(|l| **l != r.id) {
        // The reviewer sees the old text next to the new.
        if let Some(l) = app.db.revision(live).await? {
            let touched: Vec<&str> = r.diff.iter().flat_map(|d| d.changed.iter().map(|c| c.name.as_str())).collect();
            v["previous"] = l
                .catalog
                .tools
                .iter()
                .filter(|t| touched.contains(&t.name.as_str()))
                .map(|t| (t.name.clone(), json!(t)))
                .collect::<serde_json::Map<_, _>>()
                .into();
            v["previous_base_url"] = l.base_url.into();
        }
    }
    Ok(Json(v))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PatchRevision {
    #[serde(default)]
    overrides: BTreeMap<String, Override>,
    /// A reviewer's declaration for each named tool, or `null` to take it away.
    #[serde(default)]
    declared: BTreeMap<String, Option<Declare>>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Declare {
    class: kronborg_compiler::effect::Class,
    #[serde(default)]
    undo: Option<String>,
    #[serde(default)]
    within: Option<String>,
}

/// Checks a reviewer's declaration against the revision it is made in, and binds it to the texts
/// of the tool and of its undo as they are there.
fn declaration(r: &Revision, name: &str, d: Declare, by: &str) -> Result<crate::domain::Declaration, ApiError> {
    use kronborg_compiler::{Binding, effect::Class};
    let of_vendor = |t: &&kronborg_compiler::Tool| matches!(t.binding, Binding::Mcp { .. }) && t.effect.is_none();
    let Some(tool) = r.catalog.tools.iter().find(|t| t.name == name) else {
        return Err(bad(format!("There is no tool named {name}.")));
    };
    if !of_vendor(&tool) {
        return Err(bad(format!(
            "A reviewer can declare this only for a tool of an upstream MCP server, which has no way to say it. \
             {name} comes from an API definition: add x-effect to the operation there."
        )));
    }
    let undoable = matches!(d.class, Class::Reversible | Class::Compensable);
    if !undoable && (d.undo.is_some() || d.within.is_some()) {
        return Err(bad("Only a tool that can be undone or made good can name a tool that does it, and for how long."));
    }
    if d.within.is_some() && d.undo.is_none() {
        return Err(bad("For how long it can be undone counts only together with the tool that undoes it."));
    }
    if d.within.as_deref().is_some_and(|w| !kronborg_compiler::effect::duration(w)) {
        return Err(bad("For how long it can be undone is written as an ISO 8601 duration, such as P7D or PT12H."));
    }
    let undo = match &d.undo {
        None => None,
        Some(u) if u == name => return Err(bad("A tool cannot be its own undo.")),
        Some(u) => match r.catalog.tools.iter().find(|t| t.name == *u).filter(of_vendor) {
            Some(t) => Some(t),
            None => {
                return Err(bad(format!(
                    "The tool that undoes it has to be a tool of the same MCP server. There is no such tool named {u}."
                )));
            }
        },
    };
    Ok(crate::domain::Declaration {
        class: d.class,
        undo: d.undo,
        within: d.within,
        by: by.into(),
        at: now(),
        tool_hash: tool.hash.clone(),
        undo_hash: undo.map(|t| t.hash.clone()),
    })
}

async fn patch_revision(State(app): State<App>, op: Operator, Path(id): Path<String>, Json(b): Json<PatchRevision>) -> Api {
    if !op.has(Role::Publisher) && !op.has(Role::Reviewer) {
        need(&op, Role::Reviewer)?;
    }
    let mut r = find_revision(&app, &id).await?;
    if r.status != Status::Pending {
        return Err(conflict("Only a pending revision can be changed."));
    }
    for (name, o) in b.overrides {
        let Some(tool) = r.catalog.tools.iter().find(|t| t.name == name) else {
            return Err(bad(format!("There is no tool named {name}.")));
        };
        if o.accept_effect && tool.effect.is_none() {
            return Err(bad(format!("The API definition declares no effect for {name}, so there is nothing to accept.")));
        }
        if o.accept_preview && !(o.accept_effect && tool.effect.as_ref().is_some_and(|e| e.preview.is_some())) {
            return Err(bad(format!(
                "A preview can be accepted only where the definition declares one and its declared effect is accepted too. That is not so for {name}."
            )));
        }
        if let Some(d) = &o.description
            && (d.chars().count() > 4_000 || kronborg_compiler::analyze::has_hidden(d))
        {
            return Err(bad("A description can have up to 4000 visible characters."));
        }
        if o == Override::default() {
            r.overrides.remove(&name);
        } else {
            r.overrides.insert(name, o);
        }
    }
    // The word on whether a vendor's tool can be undone is a reviewer's, and is shown as that.
    if !b.declared.is_empty() {
        need(&op, Role::Reviewer)?;
    }
    for (name, d) in b.declared {
        match d {
            // Taking one away also takes away what was shown as declared before.
            None => {
                r.declared.remove(&name);
                r.declared_before.remove(&name);
            }
            Some(d) => {
                let d = declaration(&r, &name, d, &op.label)?;
                r.declared.insert(name, d);
            }
        }
    }
    // A declaration that names an undo stands on that tool's text. One that was made for another
    // text of it does not hold, and is not kept in what gets approved.
    let catalog = &r.catalog;
    r.declared.retain(|name, d| d.fits(catalog, name));
    if !r.edited_by.contains(&op.label) {
        r.edited_by.push(op.label.clone());
    }
    if !app.db.update_pending(&r).await? {
        return Err(conflict("Someone decided on this revision a moment ago."));
    }
    let s = find_service(&app, &r.service_id).await?;
    log(&app, &op, "revision.edit", &s.slug, json!({ "revision": r.number, "overrides": r.overrides,
        "declared": r.declared.iter().map(|(k, d)| (k.clone(), json!({ "class": d.class, "undo": d.undo, "within": d.within }))).collect::<serde_json::Map<_, _>>() })).await?;
    let seen = credential_seen(&app, &s).await?;
    let mut v = revision_view(&r, &s.slug, &seen, &op.label);
    if let Some(to) = tokens_sent_to(&app, &seen, &r.base_url).await {
        v["credential"]["tokens_sent_to"] = to;
    }
    Ok(Json(v))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Decision {
    #[serde(default)]
    note: String,
    /// The `content_hash` of what was reviewed.
    #[serde(default)]
    content_hash: String,
    /// That the warning was read which says that the token address leads to the API's own machine.
    /// An approval of a revision that has this warning is taken only with it.
    #[serde(default)]
    same_machine_seen: bool,
}

async fn approve(State(app): State<App>, op: Operator, Path(id): Path<String>, Json(b): Json<Decision>) -> Api {
    need(&op, Role::Reviewer)?;
    let mut r = find_revision(&app, &id).await?;
    let s = find_service(&app, &r.service_id).await?;
    if r.status != Status::Pending {
        return Err(conflict(format!("This revision is already {}.", r.status.as_str())));
    }
    // The hash names the revision and, after a dot, the credential that its calls would carry.
    let seen = credential_seen(&app, &s).await?;
    let (revision, credential) = b.content_hash.split_once('.').unwrap_or((&b.content_hash, ""));
    if revision != r.content_hash() {
        return Err(conflict("The revision changed after you opened it. Reload it and review it again."));
    }
    if credential != seen.hash() {
        return Err(conflict(CREDENTIAL_CHANGED));
    }
    // Asked now, because a name can lead somewhere else than when the page was opened. Whoever
    // approves has read the warning, or is sent back to read it.
    let same_machine = same_machine(&app, seen.identity.as_ref(), &r.base_url).await;
    if same_machine.is_some() && !b.same_machine_seen {
        return Err(conflict(
            "The token address of this service leads to the same machine as its API, and this approval does not say that the \
             warning about it was read. Open the review again and read what it says under Credential. An approval through \
             the API says that it was read with same_machine_seen set to true.",
        ));
    }
    // A revision that the gateway of 0.1.0 raised names nobody. Whoever chose its source still may not approve it.
    let unnamed = r.created_by == registry::GATEWAY && r.contributors.is_empty();
    let mut chose_source = false;
    if app.config.two_person_review && unnamed {
        let history = app.db.revisions(&s.id).await?;
        let watch = registry::current(&app, &s, &history).await?;
        let choosers = registry::source_choosers(&app.db, &s, &watch, &r.base_url).await?;
        chose_source = choosers.iter().any(|c| crate::auth::same_person(c, &op.label));
    }
    // The credential is part of what is approved, so whoever set it last is an author of that part,
    // whatever their roles. Where an older version changed it and named nobody, nobody is held back.
    if app.config.two_person_review && (r.is_author(&op.label) || chose_source || credential_set_by(&seen, &op.label)) {
        return Err(ApiError(
            StatusCode::FORBIDDEN,
            "Two-person review is on, so someone who did not work on this revision has to approve it. Working on it \
             includes choosing the address its content was read from, asking for the check that found it, and storing, \
             replacing or removing the credential that its calls would carry."
                .into(),
        ));
    }
    // The tools this revision puts in service must not take a name that another tool has on a server.
    let names = crate::state::tool_names(&app.db, Some(&r)).await?;
    for server in app.db.list::<Server>(Table::Servers).await?.iter().filter(|x| x.enabled) {
        if let Some(c) = crate::state::clashes(server, &names).into_iter().find(|c| c.involves(&s.slug)) {
            return Err(conflict(format!(
                "{} An agent could not tell them apart, so nothing was approved. Leave one of them out of that server first, \
                 or switch one of them off in this revision.",
                c.sentence(&server.slug)
            )));
        }
    }
    (r.status, r.decided_by, r.decided_at) = (Status::Live, Some(op.label.clone()), Some(now()));
    if !b.note.is_empty() {
        r.note = b.note;
    }
    let live = |s: &mut Service| s.live_revision = Some(r.id.clone());
    // Asked once more in the transaction that makes the revision live.
    match app.db.approve(&r, &seen, live).await? {
        crate::db::Approved::Live => {}
        crate::db::Approved::Decided => return Err(conflict("Someone decided on this revision a moment ago.")),
        crate::db::Approved::CredentialChanged => return Err(conflict(CREDENTIAL_CHANGED)),
    }
    // The reload brings the service's watch in line with what is live now, before anything is served from it.
    app.refresh().await?;
    let mut detail = json!({ "revision": r.number, "catalog": r.catalog_hash, "content": r.content_hash(), "note": r.note,
                "credential": { "version": seen.version, "type": json!(seen.auth)["type"], "origin": seen.stored.as_ref().map(|(o, _)| o) } });
    if let Some(mut same) = same_machine {
        // The approver was shown that both addresses lead to one machine, and approved knowing it.
        same["warning_shown"] = json!(true);
        detail["credential"]["token_address_same_machine"] = same;
    }
    // An earlier decision against a change at the source that holds for this revision too, because it is
    // the same as the one before. It stays that person's decision, and the record says that it was taken over.
    if let Some(k) = app.db.watch(&s.id).await?.kept_over.filter(|k| k.carried_to.as_deref() == Some(r.id.as_str())) {
        detail["decision_taken_over"] = json!({ "catalog": k.catalog, "by": k.by, "at": k.at, "how": if k.how.is_empty() { "kept" } else { &k.how }, "made_against": k.live });
    }
    log(&app, &op, "revision.approve", &s.slug, detail).await?;
    Ok(Json(json!({ "ok": true })))
}

async fn reject(State(app): State<App>, op: Operator, Path(id): Path<String>, Json(b): Json<Decision>) -> Api {
    need(&op, Role::Reviewer)?;
    let mut r = find_revision(&app, &id).await?;
    let s = find_service(&app, &r.service_id).await?;
    (r.status, r.decided_by, r.decided_at, r.note) = (Status::Rejected, Some(op.label.clone()), Some(now()), b.note);
    if !app.db.update_pending(&r).await? {
        return Err(conflict("This revision was already decided."));
    }
    // A reviewer decided against what the source says, so the approved tools stay in service. Where a
    // check found that content, the decision is kept with the revision it was made against, in the
    // same write, so that it can go over to a revision that is the same.
    let live = if r.origin == "drift" { app.db.revisions(&s.id).await?.into_iter().find(|x| x.status == Status::Live) } else { None };
    app.db
        .modify_watch(&s.id, |w| {
            let decided = w.drift.as_ref().is_some_and(|d| d.catalog == r.catalog_hash);
            if decided {
                w.drift = None;
            }
            let against = live.as_ref().filter(|l| w.live.as_deref() == Some(l.id.as_str()));
            if let Some(l) = against {
                w.kept_over = Some(Kept::against(
                    l,
                    &s,
                    r.catalog_hash.clone(),
                    op.label.clone(),
                    r.decided_at.clone().unwrap_or_default(),
                    r.note.clone(),
                    "rejected",
                ));
            }
            decided || against.is_some()
        })
        .await?;
    app.commit().await?;
    log(&app, &op, "revision.reject", &s.slug, json!({ "revision": r.number, "note": r.note })).await?;
    Ok(Json(json!({ "ok": true })))
}

// ---------- MCP servers ----------

async fn list_servers(State(app): State<App>, _op: Operator) -> Api {
    let snap = app.snap();
    let out: Vec<Value> = app
        .db
        .list::<Server>(Table::Servers)
        .await?
        .iter()
        .map(|s| {
            let live = snap.servers.get(&s.slug);
            let mut v = json!(s);
            v["url"] = format!("{}/mcp/{}", app.config.public_url(), s.slug).into();
            v["tools"] = live.map_or(0, |l| l.tools.len()).into();
            v["clashes"] = json!(live.map(|l| l.clashes.as_slice()).unwrap_or_default());
            v["unmatched"] = json!(unmatched_rules(&app, s));
            v["tokens"] = live.map_or(0, |l| l.tools.values().map(|t| u64::from(t.tool.est_tokens)).sum::<u64>()).into();
            v
        })
        .collect();
    Ok(Json(json!(out)))
}

/// The access rules of a server that match nobody although people can sign in, each with the reason.
fn unmatched_rules(app: &App, s: &Server) -> Vec<Value> {
    let why = |a: &AccessRule| crate::auth::unmatched(&app.config, &a.subject).map(|w| json!({ "subject": a.subject, "reason": w }));
    s.access.iter().filter_map(why).collect()
}

/// `old` is the server as stored, when this is a change to one.
async fn check_server(app: &App, s: &Server, old: Option<&Server>) -> Result<(), ApiError> {
    if !valid_slug(&s.slug) {
        return Err(bad("The identifier may use lowercase letters, digits and hyphens, up to 40 characters."));
    }
    if s.name.trim().is_empty() {
        return Err(bad("The server needs a name."));
    }
    if !s.prefix_names && s.members.len() > 1 {
        return Err(bad("Tool names need the service prefix when a server offers more than one service."));
    }
    if !(1..=256).contains(&s.undo_keep_mib) {
        return Err(bad("A server keeps between 1 and 256 MiB of arguments for undo."));
    }
    if s.approval_wait_seconds > 60 {
        return Err(bad("A call can be held open for an approver for up to 60 seconds. Use 0 to answer at once."));
    }
    for m in &s.members {
        if app.db.get::<Service>(Table::Services, &m.service_id).await?.is_none() {
            return Err(bad(format!("There is no service with the id {}.", m.service_id)));
        }
    }
    if s.enabled
        && let Some(c) = crate::state::clashes(s, &crate::state::tool_names(&app.db, None).await?).first()
    {
        return Err(bad(format!(
            "{} An agent could not tell them apart. Leave one of them out of this server with the \"exclude\" list of its service.",
            c.sentence(&s.slug)
        )));
    }
    for r in &s.access {
        let named = ["agent:", "consumer:", "user:", "group:"].iter().any(|p| r.subject.strip_prefix(p).is_some_and(|x| !x.is_empty()));
        if !named && r.subject != "authenticated" && r.subject != "public" {
            return Err(bad(format!("\"{}\" is not a valid subject.", r.subject)));
        }
        if r.subject == "public" && (r.max_risk > Risk::Read || r.skip_confirmation) {
            return Err(bad("Public access is limited to read-only tools."));
        }
        // A rule that is already stored can stay while something else is changed. A new one has to mean someone.
        let stored = old.is_some_and(|o| o.access.iter().any(|x| x.subject == r.subject));
        if !stored && let Some(why) = crate::auth::unmatched(&app.config, &r.subject) {
            return Err(bad(why));
        }
    }
    Ok(())
}

/// A server as a client sends it. What the API adds when it shows a server is accepted and left
/// out, so that a server can be read, changed and sent back as it came.
fn server_from(mut body: Value) -> Result<Server, ApiError> {
    if let Some(o) = body.as_object_mut() {
        for shown_only in ["url", "tools", "tokens", "clashes", "unmatched"] {
            o.remove(shown_only);
        }
    }
    serde_json::from_value(body).map_err(|e| ApiError(StatusCode::UNPROCESSABLE_ENTITY, format!("This is not a server: {e}.")))
}

async fn create_server(State(app): State<App>, op: Operator, Json(body): Json<Value>) -> Api<Response> {
    need(&op, Role::Admin)?;
    // A new server asks an approver where the client cannot ask its user. One that is stored
    // without the setting, by an earlier version, keeps asking the client only.
    let names_who_confirms = body.get("confirm_by").is_some();
    let mut s = server_from(body)?;
    if !names_who_confirms {
        s.confirm_by = ConfirmBy::ClientOrInbox;
    }
    check_server(&app, &s, None).await?;
    (s.id, s.created_at) = (new_id("srv"), now());
    app.db.put(Table::Servers, &s.id, &s.slug, &s).await?;
    app.commit().await?;
    log(&app, &op, "server.create", &s.slug, json!(s)).await?;
    Ok((StatusCode::CREATED, Json(json!(s))).into_response())
}

async fn find_server(app: &App, id: &str) -> Result<Server, ApiError> {
    let all: Vec<Server> = app.db.list(Table::Servers).await?;
    all.into_iter().find(|s| s.id == id || s.slug == id).ok_or_else(|| missing("server"))
}

#[derive(Deserialize)]
struct ViewAs {
    /// Comma-separated subjects, to see what a caller would see.
    #[serde(default, rename = "as")]
    subjects: String,
}

async fn get_server(State(app): State<App>, _op: Operator, Path(id): Path<String>, Query(q): Query<ViewAs>) -> Api {
    let s = find_server(&app, &id).await?;
    let mut v = json!(s);
    v["url"] = format!("{}/mcp/{}", app.config.public_url(), s.slug).into();
    let caller = Caller { subjects: q.subjects.split(',').map(|x| x.trim().to_string()).collect(), ..Default::default() };
    let snap = app.snap();
    v["clashes"] = json!(snap.servers.get(&s.slug).map(|l| l.clashes.as_slice()).unwrap_or_default());
    v["unmatched"] = json!(unmatched_rules(&app, &s));
    v["tools"] = snap
        .servers
        .get(&s.slug)
        .map(|l| {
            l.tools
                .values()
                .map(|t| {
                    json!({ "name": t.name, "title": t.tool.title, "risk": t.tool.risk, "service": t.service.service.name,
                            "est_tokens": t.tool.est_tokens, "description": t.tool.description, "digest": t.digest,
                            "effect": match &t.tool.declared {
                                Some(d) => Some(json!({ "class": crate::approvals::effect_text(t).0, "summary": crate::approvals::effect_text(t).1, "declared_by": d.by })),
                                None => t.tool.effect_in_force().map(|e| json!({ "class": e.class(), "summary": e.summary() })),
                            },
                            "allowed": l.grant(&caller, &t.name, t.tool.risk).is_some() })
                })
                .collect::<Vec<_>>()
        })
        .unwrap_or_default()
        .into();
    Ok(Json(v))
}

async fn put_server(State(app): State<App>, op: Operator, Path(id): Path<String>, Json(body): Json<Value>) -> Api {
    need(&op, Role::Admin)?;
    // A client of 0.1 sends a server back without the settings it does not know. They stay as they are.
    let (names_who_confirms, names_the_wait) = (body.get("confirm_by").is_some(), body.get("approval_wait_seconds").is_some());
    let (names_the_keeping, names_the_limit) = (body.get("keep_for_undo").is_some(), body.get("undo_keep_mib").is_some());
    let mut s = server_from(body)?;
    let old = find_server(&app, &id).await?;
    (s.id, s.created_at) = (old.id.clone(), old.created_at.clone());
    if !names_who_confirms {
        s.confirm_by = old.confirm_by;
    }
    if !names_the_wait {
        s.approval_wait_seconds = old.approval_wait_seconds;
    }
    if !names_the_keeping {
        s.keep_for_undo = old.keep_for_undo;
    }
    if !names_the_limit {
        s.undo_keep_mib = old.undo_keep_mib;
    }
    check_server(&app, &s, Some(&old)).await?;
    app.db.put(Table::Servers, &s.id, &s.slug, &s).await?;
    // A server that stops keeping arguments for undo has none the moment it says so.
    if old.keep_for_undo && !s.keep_for_undo {
        app.db.erase_undo_of(&s.id).await?;
    }
    app.commit().await?;
    log(&app, &op, "server.update", &s.slug, json!({ "before": old, "after": s })).await?;
    Ok(Json(json!(s)))
}

async fn delete_server(State(app): State<App>, op: Operator, Path(id): Path<String>) -> Api<StatusCode> {
    need(&op, Role::Admin)?;
    let s = find_server(&app, &id).await?;
    app.db.delete(Table::Servers, &s.id).await?;
    app.db.erase_undo_of(&s.id).await?;
    app.commit().await?;
    log(&app, &op, "server.delete", &s.slug, json!(s)).await?;
    Ok(StatusCode::NO_CONTENT)
}

// ---------- Consumers and credentials ----------

/// The calls that are at an upstream right now, on every replica, by caller.
///
/// A stop does not take these back. Each replica says once a second what it has out while it has
/// any, and what the others said in the last few seconds is added to what this one has.
async fn at_upstreams(app: &App) -> HashMap<String, i64> {
    let mut all: HashMap<String, i64> = app.at_upstreams();
    let fresh = chrono::Utc::now().timestamp() - 5;
    for doc in app.db.reports(&app.replica, fresh).await.unwrap_or_default() {
        let said: Value = serde_json::from_str(&doc).unwrap_or_default();
        for (who, n) in said["at_upstream"].as_object().into_iter().flatten() {
            *all.entry(who.clone()).or_default() += n.as_i64().unwrap_or(0);
        }
    }
    all
}

/// What is at the API of each service right now, on every replica, by the id of the service: the
/// calls and the undos. Counted as `at_upstreams` counts by caller.
async fn at_services(app: &App) -> HashMap<String, i64> {
    let mut all: HashMap<String, i64> = app.at_services();
    let fresh = chrono::Utc::now().timestamp() - 5;
    for doc in app.db.reports(&app.replica, fresh).await.unwrap_or_default() {
        let said: Value = serde_json::from_str(&doc).unwrap_or_default();
        for (service, n) in said["at_service"].as_object().into_iter().flatten() {
            *all.entry(service.clone()).or_default() += n.as_i64().unwrap_or(0);
        }
    }
    all
}

/// What the API says about agents, read once for a whole answer.
struct Agents {
    keys: Vec<(String, Credential)>,
    stops: HashMap<String, Pause>,
    seen: HashMap<String, String>,
    busy: HashMap<String, i64>,
}

impl Agents {
    async fn read(app: &App) -> Result<Self, ApiError> {
        Ok(Self {
            keys: app.db.credentials().await?,
            // From the database, not from this replica's memory, which can be half a second behind.
            stops: app.db.pauses().await?.into_iter().map(|p| (p.subject.clone(), p)).collect(),
            seen: app.db.last_calls().await?,
            busy: at_upstreams(app).await,
        })
    }

    /// An agent as the API shows it: what is stored, its keys, and what the gateway knows about it.
    fn view(&self, c: &Consumer) -> Value {
        let mut v = json!(c);
        v["keys"] = self
            .keys
            .iter()
            .filter(|(_, k)| matches!(&k.holder, Holder::Consumer { consumer_id } if *consumer_id == c.id))
            .map(|(_, k)| {
                json!({ "id": k.id, "name": k.name, "hint": k.hint, "created_at": k.created_at, "issued_by": k.issued_by,
                        "expires_at": k.expires_at, "revoked_at": k.revoked_at, "active": k.active() })
            })
            .collect();
        let stop = self.stops.get(&agent_subject(c));
        v["status"] = if stop.is_some() { "paused" } else { "active" }.into();
        if let Some(p) = stop {
            (v["paused_by"], v["paused_at"], v["pause_reason"]) = (json!(p.by), json!(p.at), json!(p.reason));
        }
        v["last_seen"] = json!(self.seen.get(&c.slug));
        v["at_upstream"] = json!(self.busy.get(&format!("consumer:{}", c.slug)).copied().unwrap_or(0));
        v
    }
}

/// The name a stop on this agent is kept under. Its identifier never changes, so the stop holds
/// when the agent is renamed.
fn agent_subject(c: &Consumer) -> String {
    format!("agent:{}", c.id)
}

async fn list_consumers(State(app): State<App>, _op: Operator) -> Api {
    let agents = Agents::read(&app).await?;
    let out: Vec<Value> = app.db.list::<Consumer>(Table::Consumers).await?.iter().map(|c| agents.view(c)).collect();
    Ok(Json(json!(out)))
}

async fn get_consumer(State(app): State<App>, _op: Operator, Path(id): Path<String>) -> Api {
    let c = find_consumer(&app, &id).await?;
    let mut v = Agents::read(&app).await?.view(&c);
    // The accounts that an administrator connected for the agent itself, at services where each caller has their own.
    v["connections"] = json!(crate::connections::of_agent(&app, &c.id).await);
    Ok(Json(v))
}

fn check_consumer(c: &Consumer) -> Result<(), ApiError> {
    if !valid_slug(&c.slug) || c.name.trim().is_empty() {
        return Err(bad("An agent needs a name, and an identifier of lowercase letters, digits and hyphens, up to 40 characters."));
    }
    Ok(())
}

async fn create_consumer(State(app): State<App>, op: Operator, Json(mut c): Json<Consumer>) -> Api<Response> {
    need(&op, Role::Admin)?;
    check_consumer(&c)?;
    (c.id, c.created_at) = (new_id("con"), now());
    app.db.put(Table::Consumers, &c.id, &c.slug, &c).await?;
    app.commit().await?;
    log(&app, &op, "consumer.create", &c.slug, json!(c)).await?;
    // The answer shows the agent as a list would, so that it can be read in one way everywhere.
    Ok((StatusCode::CREATED, Json(Agents::read(&app).await?.view(&c))).into_response())
}

async fn find_consumer(app: &App, id: &str) -> Result<Consumer, ApiError> {
    let all: Vec<Consumer> = app.db.list(Table::Consumers).await?;
    all.into_iter().find(|c| c.id == id || c.slug == id).ok_or_else(|| missing("agent"))
}

async fn put_consumer(State(app): State<App>, op: Operator, Path(id): Path<String>, Json(mut c): Json<Consumer>) -> Api {
    need(&op, Role::Admin)?;
    let old = find_consumer(&app, &id).await?;
    (c.id, c.created_at) = (old.id, old.created_at);
    check_consumer(&c)?;
    app.db.put(Table::Consumers, &c.id, &c.slug, &c).await?;
    app.commit().await?;
    log(&app, &op, "consumer.update", &c.slug, json!(c)).await?;
    Ok(Json(Agents::read(&app).await?.view(&c)))
}

async fn delete_consumer(State(app): State<App>, op: Operator, Path(id): Path<String>) -> Api<StatusCode> {
    need(&op, Role::Admin)?;
    let c = find_consumer(&app, &id).await?;
    for (_, mut k) in app.db.credentials().await? {
        if k.revoked_at.is_none() && matches!(&k.holder, Holder::Consumer { consumer_id } if *consumer_id == c.id) {
            k.revoked_at = Some(now());
            app.db.update_credential(&k).await?;
        }
    }
    app.db.delete(Table::Consumers, &c.id).await?;
    // Its keys are gone, so a stop on it has nothing left to hold.
    let was_paused = app.db.resume(&agent_subject(&c)).await?.is_some();
    app.commit().await?;
    log(&app, &op, "consumer.delete", &c.slug, json!({ "was_paused": was_paused })).await?;
    Ok(StatusCode::NO_CONTENT)
}

// ---------- Pausing an agent or a person, and stopping everything ----------

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Why {
    #[serde(default)]
    reason: String,
    /// For a person: `user:<subject>`.
    #[serde(default)]
    subject: String,
    /// For the stop on everything: the words that confirm it.
    #[serde(default)]
    confirm: String,
}

/// What an operator types to stop all agent traffic.
const STOP_WORDS: &str = "stop everything";

impl Why {
    /// The reason is for the record and for colleagues. A caller is never told it.
    fn reason(&self) -> Result<String, ApiError> {
        let r = self.reason.trim();
        match r.chars().count() {
            0 => Err(bad("Give a reason. It goes into the audit log, and no caller is told it.")),
            1..=500 => Ok(r.to_string()),
            _ => Err(bad("The reason can have up to 500 characters.")),
        }
    }
}

/// Puts a stop in force and records it. Pausing twice changes nothing and is said to be so.
async fn stop(app: &App, op: &Operator, subject: String, why: &Why, action: &str, target: &str) -> Api {
    need(op, Role::Approver)?;
    let reason = why.reason()?;
    let service = subject.strip_prefix("service:").map(String::from);
    let busy = if service.is_some() { at_services(app).await } else { at_upstreams(app).await };
    let new = Pause { subject, by: op.label.clone(), at: now(), reason };
    let stored = app.db.pause(&new).await?;
    // This replica holds the stop from here on. The others ask the database twice a second.
    app.refresh().await?;
    if !stored {
        let was = app.db.pauses().await?.into_iter().find(|p| p.subject == new.subject);
        return Ok(Json(json!({ "already": true, "pause": was })));
    }
    // What is at an upstream now cannot be taken back, so the record says how much that was.
    let out: i64 = match &service {
        Some(id) => busy.get(id).copied().unwrap_or(0),
        None if new.subject == Pause::EVERYTHING => busy.values().sum(),
        None => busy.get(&label_of(app, &new.subject, target)).copied().unwrap_or(0),
    };
    log(app, op, action, target, json!({ "subject": new.subject, "reason": new.reason, "at_upstream": out })).await?;
    Ok(Json(json!({ "already": false, "pause": new, "at_upstream": out })))
}

/// The name that calls by the holder of a stop carry in the audit log.
fn label_of(app: &App, subject: &str, target: &str) -> String {
    match subject.strip_prefix("user:") {
        // With one issuer a person's calls carry the short name, with several the long one.
        Some(long) if !app.config.several_issuers() => format!("user:{}", long.split_once('#').map_or(long, |(_, name)| name)),
        Some(_) => subject.to_string(),
        None => format!("consumer:{target}"),
    }
}

/// Lifts a stop and records it. Only an administrator does this.
async fn lift(app: &App, op: &Operator, subject: &str, why: &Why, action: &str, target: &str) -> Api {
    need(op, Role::Admin)?;
    let reason = why.reason()?;
    let Some(was) = app.db.pauses().await?.into_iter().find(|p| p.subject == subject) else {
        app.refresh().await?;
        return Ok(Json(json!({ "already": true })));
    };
    // The record comes first, and is in the log before the stop goes. A caller must not run again
    // without the log saying who let it. If the record cannot be written, the stop stays.
    let detail = json!({ "subject": subject, "reason": reason, "paused_by": was.by, "paused_at": was.at, "pause_reason": was.reason });
    let event = |outcome: &str, detail: Value| Event {
        kind: "admin",
        actor: op.label.clone(),
        action: action.into(),
        target: target.into(),
        outcome: outcome.into(),
        detail,
    };
    let written = app.audit.reserve().await?.fill_sync(event("ok", detail));
    if !matches!(tokio::time::timeout(std::time::Duration::from_secs(5), written).await, Ok(Ok(()))) {
        // That record is written once the log can be written again. This one, after it, says what came of it.
        let why = json!({ "subject": subject, "reason": "The record could not be confirmed in time, so the stop stayed in force." });
        if let Ok(slot) = app.audit.reserve().await {
            slot.fill(event("failed", why));
        }
        return Err(ApiError(
            StatusCode::SERVICE_UNAVAILABLE,
            "The audit log could not be written, so nothing was resumed: nobody runs again without a record of who allowed it. Try again shortly.".into(),
        ));
    }
    app.db.resume(subject).await?;
    app.refresh().await?;
    Ok(Json(json!({ "already": false, "was": was })))
}

async fn pause_agent(State(app): State<App>, op: Operator, Path(id): Path<String>, Json(b): Json<Why>) -> Api {
    need(&op, Role::Approver)?;
    let c = find_consumer(&app, &id).await?;
    stop(&app, &op, agent_subject(&c), &b, "agent.pause", &c.slug).await
}

async fn resume_agent(State(app): State<App>, op: Operator, Path(id): Path<String>, Json(b): Json<Why>) -> Api {
    need(&op, Role::Admin)?;
    let c = find_consumer(&app, &id).await?;
    lift(&app, &op, &agent_subject(&c), &b, "agent.resume", &c.slug).await
}

/// Stops one service: from here on no call of it leaves, whoever asks, on every replica within
/// two seconds. What waits on the service goes on waiting and can be decided; nothing of it runs.
async fn stop_service(State(app): State<App>, op: Operator, Path(id): Path<String>, Json(b): Json<Why>) -> Api {
    need(&op, Role::Approver)?;
    let s = find_service(&app, &id).await?;
    stop(&app, &op, Pause::service(&s.id), &b, "service.stop", &s.slug).await
}

/// Starts a stopped service again. An administrator's, as resuming an agent is.
async fn start_service(State(app): State<App>, op: Operator, Path(id): Path<String>, Json(b): Json<Why>) -> Api {
    need(&op, Role::Admin)?;
    let s = find_service(&app, &id).await?;
    lift(&app, &op, &Pause::service(&s.id), &b, "service.start", &s.slug).await
}

async fn pause_person(State(app): State<App>, op: Operator, Json(b): Json<Why>) -> Api {
    need(&op, Role::Approver)?;
    let subject = auth::person(&app.config, b.subject.trim()).map_err(bad)?;
    stop(&app, &op, subject.clone(), &b, "user.pause", &subject).await
}

async fn resume_person(State(app): State<App>, op: Operator, Json(b): Json<Why>) -> Api {
    need(&op, Role::Admin)?;
    // A stop is lifted under the name it is kept under, also after the issuers changed.
    let given = b.subject.trim();
    let subject = match app.db.pauses().await?.iter().any(|p| p.subject == given && given.starts_with("user:")) {
        true => given.to_string(),
        false => auth::person(&app.config, given).map_err(bad)?,
    };
    lift(&app, &op, &subject, &b, "user.resume", &subject).await
}

async fn stop_everything(State(app): State<App>, op: Operator, Json(b): Json<Why>) -> Api {
    need(&op, Role::Approver)?;
    if b.confirm.trim().to_lowercase() != STOP_WORDS {
        return Err(bad(format!("This refuses every agent on this gateway. To confirm, send the words \"{STOP_WORDS}\" as confirm.")));
    }
    stop(&app, &op, Pause::EVERYTHING.into(), &b, "gateway.stop", Pause::EVERYTHING).await
}

async fn resume_everything(State(app): State<App>, op: Operator, Json(b): Json<Why>) -> Api {
    lift(&app, &op, Pause::EVERYTHING, &b, "gateway.resume", Pause::EVERYTHING).await
}

/// Whether all agent traffic is stopped, and how much is at upstreams. The console asks this on every page.
async fn stop_state(State(app): State<App>, _op: Operator) -> Api {
    let stops = app.db.pauses().await?;
    let busy: i64 = at_upstreams(&app).await.values().sum();
    Ok(Json(json!({
        "stop": stops.iter().find(|p| p.subject == Pause::EVERYTHING),
        "paused": stops.iter().filter(|p| is_caller(p)).count(),
        "services_stopped": stops.iter().filter(|p| p.subject.starts_with("service:")).count(),
        "at_upstream": busy,
        "current": !app.stale(),
        // What waits for an approver, for the mark beside the page's name.
        "approvals_waiting": app.db.approvals_waiting_count(chrono::Utc::now().timestamp()).await?,
    })))
}

/// Whether a stop is on an agent or a person, and not on a service or on everything.
fn is_caller(p: &Pause) -> bool {
    p.subject != Pause::EVERYTHING && !p.subject.starts_with("service:")
}

/// Every stop in force: on agents, on people, on services, and on everything.
async fn list_pauses(State(app): State<App>, _op: Operator) -> Api {
    let agents: Vec<Consumer> = app.db.list(Table::Consumers).await?;
    let services: Vec<Service> = app.db.list(Table::Services).await?;
    let busy = at_upstreams(&app).await;
    let busy_services = at_services(&app).await;
    let out: Vec<Value> = app
        .db
        .pauses()
        .await?
        .iter()
        .map(|p| {
            let agent = agents.iter().find(|c| agent_subject(c) == p.subject);
            let service = p.subject.strip_prefix("service:").and_then(|id| services.iter().find(|s| s.id == id));
            let kind = if p.subject == Pause::EVERYTHING {
                "everything"
            } else if p.subject.starts_with("user:") {
                "user"
            } else if p.subject.starts_with("service:") {
                "service"
            } else {
                "agent"
            };
            let at_upstream: i64 = match kind {
                "everything" => busy.values().sum(),
                "service" => service.and_then(|s| busy_services.get(&s.id)).copied().unwrap_or(0),
                _ => busy.get(&label_of(&app, &p.subject, agent.map_or("", |c| &c.slug))).copied().unwrap_or(0),
            };
            let mut v = json!({ "subject": p.subject, "kind": kind, "agent": agent.map(|c| json!({ "id": c.id, "slug": c.slug, "name": c.name })),
                    "by": p.by, "at": p.at, "reason": p.reason, "at_upstream": at_upstream });
            if kind == "service" {
                v["service"] = json!(service.map(|s| json!({ "id": s.id, "slug": s.slug, "name": s.name })));
            }
            v
        })
        .collect();
    Ok(Json(json!(out)))
}

fn expiry(days: Option<i64>) -> Result<Option<String>, ApiError> {
    match days {
        None => Ok(None),
        Some(d) if (1..=3650).contains(&d) => {
            Ok(Some((chrono::Utc::now() + chrono::Duration::days(d)).to_rfc3339_opts(chrono::SecondsFormat::Millis, true)))
        }
        Some(_) => Err(bad("The lifetime must be between 1 and 3650 days.")),
    }
}

/// Creates a credential and returns its token, which is shown only this once.
pub async fn issue(
    app_db: &crate::db::Db,
    name: &str,
    holder: Holder,
    expires_at: Option<String>,
    token: Option<String>,
    issued_by: Option<String>,
) -> anyhow::Result<(Credential, String)> {
    issue_marked(app_db, name, holder, expires_at, token, issued_by, false).await
}

/// Issues a credential. `emergency` marks an operator token that is still taken while operator tokens are switched off.
pub(crate) async fn issue_marked(
    app_db: &crate::db::Db,
    name: &str,
    holder: Holder,
    expires_at: Option<String>,
    token: Option<String>,
    issued_by: Option<String>,
    emergency: bool,
) -> anyhow::Result<(Credential, String)> {
    let prefix = if matches!(holder, Holder::Operator { .. }) { "kbo" } else { "kbk" };
    let token = token.unwrap_or_else(|| new_token(prefix));
    let c = Credential {
        id: new_id("key"),
        name: name.into(),
        hint: format!("{}…", token.chars().take(8).collect::<String>()),
        holder,
        expires_at,
        revoked_at: None,
        created_at: now(),
        issued_by,
        emergency,
    };
    app_db.insert_credential(&token_hash(&token), &c).await?;
    Ok((c, token))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct NewKey {
    name: String,
    expires_days: Option<i64>,
}

async fn create_key(State(app): State<App>, op: Operator, Path(id): Path<String>, Json(b): Json<NewKey>) -> Api<Response> {
    need(&op, Role::Admin)?;
    let c = find_consumer(&app, &id).await?;
    let (k, token) =
        issue(&app.db, b.name.trim(), Holder::Consumer { consumer_id: c.id }, expiry(b.expires_days)?, None, Some(op.label.clone()))
            .await?;
    app.commit().await?;
    log(&app, &op, "key.create", &c.slug, json!({ "key": k.id, "expires_at": k.expires_at })).await?;
    Ok((StatusCode::CREATED, Json(json!({ "key": k, "token": token }))).into_response())
}

async fn list_operators(State(app): State<App>, op: Operator) -> Api {
    need(&op, Role::Admin)?;
    let out: Vec<Value> = app
        .db
        .credentials()
        .await?
        .iter()
        .filter_map(|(_, c)| match &c.holder {
            Holder::Operator { roles } => Some(json!({ "id": c.id, "name": c.name, "hint": c.hint, "roles": roles, "active": c.active(),
                "created_at": c.created_at, "expires_at": c.expires_at, "revoked_at": c.revoked_at })),
            Holder::Consumer { .. } => None,
        })
        .collect();
    Ok(Json(json!(out)))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct NewOperator {
    name: String,
    roles: Vec<Role>,
    expires_days: Option<i64>,
}

async fn create_operator(State(app): State<App>, op: Operator, Json(b): Json<NewOperator>) -> Api<Response> {
    need(&op, Role::Admin)?;
    let name = b.name.trim();
    if name.is_empty() || b.roles.is_empty() {
        return Err(bad("An operator needs a name and at least one role."));
    }
    // Two-person review compares names, so they have to be unique for good.
    let taken = app.db.credentials().await?.iter().any(|(_, c)| matches!(c.holder, Holder::Operator { .. }) && c.name == name);
    if taken {
        return Err(conflict("An operator with that name exists or existed. Choose another name."));
    }
    let (c, token) =
        issue(&app.db, name, Holder::Operator { roles: b.roles }, expiry(b.expires_days)?, None, Some(op.label.clone())).await?;
    app.commit().await?;
    // The API and the audit log name every role in one list. That the database keeps the roles of
    // later versions apart, for the sake of earlier replicas, is not theirs to show.
    let mut shown = json!(c);
    if let Holder::Operator { roles } = &c.holder {
        shown["holder"] = json!({ "kind": "operator", "roles": roles });
    }
    log(&app, &op, "operator.create", name, json!({ "holder": shown["holder"], "expires_at": c.expires_at })).await?;
    Ok((StatusCode::CREATED, Json(json!({ "operator": shown, "token": token }))).into_response())
}

async fn revoke(State(app): State<App>, op: Operator, Path(id): Path<String>) -> Api<StatusCode> {
    need(&op, Role::Admin)?;
    let all = app.db.credentials().await?;
    let mut c = all.iter().find(|(_, c)| c.id == id).map(|(_, c)| c.clone()).ok_or_else(|| missing("credential"))?;
    let is_admin = |c: &Credential| c.active() && matches!(&c.holder, Holder::Operator { roles } if roles.contains(&Role::Admin));
    if is_admin(&c) && all.iter().filter(|(_, x)| is_admin(x)).count() == 1 {
        return Err(conflict("This is the last administrator token. Create another one first."));
    }
    // While operator tokens are switched off, the emergency token is the one way in when the company's sign-in fails.
    let last_way_in = "Operator tokens are switched off, and this is the emergency token: the one way in when your company's sign-in does not work. \
                       Issue a new emergency token under Settings, Sign-in, which replaces this one, or take operator tokens again first.";
    let only_emergency = crate::signin::is_emergency(&c) && all.iter().filter(|(_, x)| crate::signin::is_emergency(x)).count() == 1;
    if only_emergency && app.db.tokens_off().await? {
        return Err(conflict(last_way_in));
    }
    if c.revoked_at.is_none() {
        c.revoked_at = Some(now());
        app.db.update_credential(&c).await?;
        // The switch may have been turned at the same moment. Whoever wrote second sees the other's write and steps back.
        if only_emergency && app.db.tokens_off().await? {
            c.revoked_at = None;
            app.db.update_credential(&c).await?;
            return Err(conflict(last_way_in));
        }
        app.commit().await?;
        log(&app, &op, "credential.revoke", &c.name, json!({ "credential": c.id })).await?;
    }
    Ok(StatusCode::NO_CONTENT)
}

// ---------- Audit ----------

#[derive(Deserialize)]
#[serde(default)]
struct AuditQuery {
    kind: String,
    outcome: String,
    q: String,
    before: String,
    limit: i64,
}

impl Default for AuditQuery {
    fn default() -> Self {
        Self { kind: String::new(), outcome: String::new(), q: String::new(), before: String::new(), limit: 100 }
    }
}

async fn read_audit(State(app): State<App>, op: Operator, Query(q): Query<AuditQuery>) -> Api {
    need(&op, Role::Auditor)?;
    // A filter that cannot be read is an error, never "no filter": the answer would be every record.
    let named = |o: &str| !o.is_empty() && o.chars().all(|c| c.is_ascii_alphanumeric() || c == '_');
    if !q.outcome.trim().is_empty() && !q.outcome.split(',').all(|o| named(o.trim())) {
        return Err(bad("`outcome` takes the name of an outcome, such as `denied`, or several with commas between them."));
    }
    Ok(Json(json!(app.db.audit(&q.kind, &q.outcome, &q.q, &q.before, q.limit.clamp(1, 1000)).await?)))
}

async fn verify_audit(State(app): State<App>, op: Operator) -> Api {
    need(&op, Role::Auditor)?;
    let chains = audit::verify(&app.db, &app.keys).await?;
    let (records, removed) = chains.iter().fold((0, 0), |(n, gone), c| (n + c.records, gone + c.removed));
    Ok(Json(json!({ "ok": chains.iter().all(|c| c.ok), "records": records, "removed": removed, "chains": chains })))
}
