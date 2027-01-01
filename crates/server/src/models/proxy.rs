//! The path of one request to a model: who, which model, budget, provider, answer, record.
//!
//! The request and the answer pass through as they are. The gateway reads them for the model's
//! name, the output limit and the usage, and keeps none of what they say.

use super::store::{self, Admit, Ask, Reservation, Spent};
use super::usage::{self, Events, Meter, Reserve};
use super::{Format, LiveProvider, LiveRoute, budget_subject, resets_in};
use crate::audit::{Event, Slot};
use crate::auth::{self, AuthError};
use crate::state::{App, Caller, Stopped};
use axum::body::{Body, Bytes};
use axum::extract::{Path, Request, State};
use axum::http::{HeaderMap, HeaderName, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use serde_json::{Value, json};
use std::collections::VecDeque;
use std::sync::Arc;
use std::sync::atomic::{AtomicI64, Ordering};
use std::time::{Duration, Instant};
use tokio::sync::{mpsc, oneshot};

/// The version sent to an `anthropic` provider for a client that named none.
const ANTHROPIC_VERSION: &str = "2023-06-01";
/// The largest answer that is not streamed, and the largest single event of one that is.
const MAX_ANSWER: usize = 64 << 20;
const MAX_EVENT: usize = 8 << 20;

/// A refusal by the gateway itself, in the words and the shape of the provider the client expects.
struct Refusal {
    status: StatusCode,
    /// The `code` of an OpenAI error. Anthropic errors have a type only, which follows from the status.
    code: &'static str,
    message: String,
    headers: Vec<(HeaderName, String)>,
}

impl Refusal {
    fn new(status: StatusCode, code: &'static str, message: impl Into<String>) -> Self {
        Self { status, code, message: message.into(), headers: vec![] }
    }

    /// Tells the official SDKs not to send the same request again by themselves.
    fn final_answer(mut self) -> Self {
        self.headers.push((HeaderName::from_static("x-should-retry"), "false".into()));
        self
    }

    fn retry_after(mut self, seconds: i64) -> Self {
        self.headers.push((header::RETRY_AFTER, seconds.max(1).to_string()));
        self
    }

    fn body(&self, format: Format) -> Value {
        let s = self.status.as_u16();
        match format {
            Format::Openai => {
                let kind = match s {
                    429 if self.code == "insufficient_quota" => "insufficient_quota",
                    429 => "rate_limit_error",
                    500.. => "server_error",
                    _ => "invalid_request_error",
                };
                json!({ "error": { "message": self.message, "type": kind, "param": null, "code": self.code } })
            }
            Format::Anthropic => {
                let kind = match s {
                    400 => "invalid_request_error",
                    401 => "authentication_error",
                    403 => "permission_error",
                    404 => "not_found_error",
                    413 => "request_too_large",
                    429 => "rate_limit_error",
                    504 => "timeout_error",
                    _ => "api_error",
                };
                json!({ "type": "error", "error": { "type": kind, "message": self.message } })
            }
        }
    }

    fn response(&self, format: Format) -> Response {
        let mut r =
            (self.status, [(header::CONTENT_TYPE, "application/json"), (header::CACHE_CONTROL, "no-store")], self.body(format).to_string())
                .into_response();
        for (k, v) in &self.headers {
            if let Ok(v) = HeaderValue::from_str(v) {
                r.headers_mut().insert(k.clone(), v);
            }
        }
        r
    }

    /// The same refusal as the last event of an answer that is already streaming.
    fn event(&self, format: Format) -> Bytes {
        match format {
            Format::Openai => format!("data: {}\n\n", self.body(format)).into(),
            Format::Anthropic => format!("event: error\ndata: {}\n\n", self.body(format)).into(),
        }
    }
}

fn not_current() -> Refusal {
    let m = "This gateway cannot confirm that its configuration is current, so it is not serving agents. Try again shortly.";
    Refusal::new(StatusCode::SERVICE_UNAVAILABLE, "gateway_not_current", m)
}

fn paused(stop: Stopped) -> Refusal {
    Refusal::new(StatusCode::FORBIDDEN, "agent_paused", stop.message()).final_answer()
}

fn no_route() -> Refusal {
    Refusal::new(StatusCode::NOT_FOUND, "not_found", "No such model route, or no access to it.").final_answer()
}

/// The same answer whether the model does not exist or this caller may not use it.
fn no_model(format: Format, model: &str) -> Refusal {
    let shown: String = model.chars().take(200).collect();
    let m = match format {
        Format::Openai => format!("The model `{shown}` does not exist or you do not have access to it."),
        Format::Anthropic => format!("model: {shown}"),
    };
    Refusal::new(StatusCode::NOT_FOUND, "model_not_found", m).final_answer()
}

/// The key a caller sends: as the OpenAI SDK does, or as the Anthropic SDK does.
fn credential(headers: &HeaderMap) -> Option<&str> {
    auth::bearer(headers).or_else(|| headers.get("x-api-key").and_then(|v| v.to_str().ok()).map(str::trim)).filter(|t| !t.is_empty())
}

fn unauthenticated(e: &AuthError) -> Refusal {
    match e {
        AuthError::Missing => Refusal::new(
            StatusCode::UNAUTHORIZED,
            "invalid_api_key",
            "No key was sent. Send the agent's key as Authorization: Bearer or as x-api-key.",
        ),
        AuthError::Invalid(m) => Refusal::new(StatusCode::UNAUTHORIZED, "invalid_api_key", format!("The key was not accepted: {m}.")),
        AuthError::Scope(s) => Refusal::new(StatusCode::FORBIDDEN, "insufficient_scope", format!("The token lacks the {s} scope.")),
    }
    .final_answer()
}

/// Who calls, and the route, if the caller may use it. Nobody calls a model without saying who they are.
async fn enter(app: &App, slug: &str, headers: &HeaderMap) -> Result<(Caller, Arc<LiveRoute>), Refusal> {
    // A stop may not have reached a replica that has lost the database, so it serves nobody then.
    if app.stale() {
        return Err(not_current());
    }
    let path = format!("/models/{slug}");
    let caller = auth::caller_at(&app.config, &app.oidc, &app.snap(), &path, &app.config.oidc_model_scope, credential(headers)).await;
    let caller = caller.map_err(|e| {
        app.metrics.auth_failures.with_label_values(&["models"]).inc();
        unauthenticated(&e)
    })?;
    // A caller without access learns nothing about whether the route exists.
    let route = app.models.snap().routes.get(slug).filter(|r| r.admits(&caller)).cloned().ok_or_else(no_route)?;
    Ok((caller, route))
}

/// What a client asks in: the shape it named, or the one of the only kind of provider the route has.
fn listing_format(route: &LiveRoute, headers: &HeaderMap) -> Format {
    let has = |f: Format| route.providers.iter().any(|p| p.provider.format == f);
    let asked =
        headers.contains_key("anthropic-version") || (headers.contains_key("x-api-key") && !headers.contains_key(header::AUTHORIZATION));
    if asked || (has(Format::Anthropic) && !has(Format::Openai)) { Format::Anthropic } else { Format::Openai }
}

fn model_entry(format: Format, id: &str, provider: &LiveProvider) -> Value {
    match format {
        Format::Openai => json!({ "id": id, "object": "model", "created": 0, "owned_by": provider.provider.slug }),
        // The gateway does not know when a model was released, which this API writes as the epoch.
        Format::Anthropic => {
            json!({ "type": "model", "id": id, "display_name": id, "created_at": "1970-01-01T00:00:00Z", "lifecycle": "active" })
        }
    }
}

fn json_ok(v: Value) -> Response {
    (StatusCode::OK, [(header::CONTENT_TYPE, "application/json"), (header::CACHE_CONTROL, "no-store")], v.to_string()).into_response()
}

/// `GET /models/<slug>/v1/models`: only what this caller may use.
pub async fn list_models(State(app): State<App>, Path(slug): Path<String>, headers: HeaderMap) -> Response {
    let fallback = if headers.contains_key("anthropic-version") { Format::Anthropic } else { Format::Openai };
    let (caller, route) = match enter(&app, &slug, &headers).await {
        Ok(x) => x,
        Err(e) => return e.response(fallback),
    };
    let format = listing_format(&route, &headers);
    // A stopped caller gets the same answer to everything, and not an empty list, which would
    // look like a change of access.
    if let Some(stop) = app.stopped(&caller) {
        return paused(stop).response(format);
    }
    let data: Vec<Value> = route.visible(&caller, format).map(|(m, p)| model_entry(format, m, p)).collect();
    json_ok(match format {
        Format::Openai => json!({ "object": "list", "data": data }),
        Format::Anthropic => {
            json!({ "first_id": data.first().map(|m| m["id"].clone()), "last_id": data.last().map(|m| m["id"].clone()), "has_more": false, "data": data })
        }
    })
}

/// `GET /models/<slug>/v1/models/<id>`.
pub async fn get_model(State(app): State<App>, Path((slug, id)): Path<(String, String)>, headers: HeaderMap) -> Response {
    let fallback = if headers.contains_key("anthropic-version") { Format::Anthropic } else { Format::Openai };
    let (caller, route) = match enter(&app, &slug, &headers).await {
        Ok(x) => x,
        Err(e) => return e.response(fallback),
    };
    let format = listing_format(&route, &headers);
    if let Some(stop) = app.stopped(&caller) {
        return paused(stop).response(format);
    }
    match route.visible(&caller, format).find(|(m, _)| *m == id) {
        Some((m, p)) => json_ok(model_entry(format, m, p)),
        None => no_model(format, &id).response(format),
    }
}

pub async fn chat_completions(State(app): State<App>, Path(slug): Path<String>, req: Request) -> Response {
    serve(app, slug, Format::Openai, req).await
}

pub async fn messages(State(app): State<App>, Path(slug): Path<String>, req: Request) -> Response {
    serve(app, slug, Format::Anthropic, req).await
}

/// Fills the audit slot whatever happens to the request, also when nobody waits for it any more.
struct Record {
    app: App,
    slot: Option<Slot>,
    start: Instant,
    actor: String,
    route: String,
    provider: String,
    model: String,
    detail: Value,
}

impl Record {
    fn event(&mut self, outcome: &str) -> Event {
        let s = self.start.elapsed().as_secs_f64();
        self.app.metrics.model_requests.with_label_values(&[&self.route, &self.provider, outcome]).inc();
        self.detail["ms"] = ((s * 100_000.0).round() / 100.0).into();
        Event {
            kind: "model",
            actor: self.actor.clone(),
            action: self.model.clone(),
            target: format!("{}/{}", self.route, self.provider),
            outcome: outcome.into(),
            detail: self.detail.take(),
        }
    }

    fn finish(mut self, outcome: &str) {
        let e = self.event(outcome);
        if let Some(slot) = self.slot.take() {
            slot.fill(e);
        }
    }
}

impl Drop for Record {
    fn drop(&mut self) {
        if self.slot.is_some() {
            let e = self.event("cancelled");
            if let Some(slot) = self.slot.take() {
                slot.fill(e);
            }
        }
    }
}

/// Continues the client's trace, or starts one. Returns the header for the provider and the trace id.
fn trace(incoming: Option<&str>) -> (String, String) {
    let hex = kronborg_compiler::hex;
    let span = hex(&crate::crypto::random_bytes::<8>());
    let parts: Vec<&str> = incoming.unwrap_or_default().split('-').collect();
    let valid =
        parts.len() == 4 && [2, 32, 16, 2].iter().zip(&parts).all(|(n, p)| p.len() == *n && p.bytes().all(|b| b.is_ascii_hexdigit()));
    let (id, flags) =
        if valid { (parts[1].to_string(), parts[3].to_string()) } else { (hex(&crate::crypto::random_bytes::<16>()), "01".into()) };
    (format!("00-{id}-{span}-{flags}"), id)
}

/// The run an agent without tracing says its request belongs to.
fn run_id(headers: &HeaderMap) -> Option<&str> {
    let v = headers.get("x-kronborg-run")?.to_str().ok()?;
    ((1..=64).contains(&v.len()) && v.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')).then_some(v)
}

/// Why work that is held open ends: an operator's stop, or a replica that no longer knows whether it is current.
enum Ended {
    Stopped(Stopped),
    NotCurrent,
}

impl Ended {
    fn refusal(&self) -> Refusal {
        match self {
            Self::Stopped(s) => paused(*s),
            Self::NotCurrent => not_current(),
        }
    }
    fn outcome(&self) -> &'static str {
        match self {
            Self::Stopped(_) => "paused",
            Self::NotCurrent => "not_current",
        }
    }
}

/// Resolves once this caller may no longer be served. A stop ends an answer; it does not wait for it.
async fn until_ended(app: &App, caller: &Caller) -> Ended {
    let mut changed = app.pauses.subscribe();
    loop {
        if let Some(s) = app.stopped(caller) {
            return Ended::Stopped(s);
        }
        if app.stale() {
            return Ended::NotCurrent;
        }
        if changed.changed().await.is_err() {
            return std::future::pending().await;
        }
    }
}

/// One of a caller's requests that run on this replica. Dropping it says that it is over.
struct Running(Arc<AtomicI64>);

impl Drop for Running {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}

/// What a request holds while it runs: a reservation that every replica sees, for a caller with a
/// budget, or a place among this replica's running requests, for one without.
enum Hold {
    Reserved(Reservation),
    Local(#[allow(dead_code)] Running),
}

async fn serve(app: App, slug: String, format: Format, req: Request) -> Response {
    let start = Instant::now();
    let (parts, body) = req.into_parts();
    let headers = parts.headers;
    let (caller, route) = match enter(&app, &slug, &headers).await {
        Ok(x) => x,
        Err(e) => return e.response(format),
    };
    let refuse = |r: Refusal| r.response(format);
    let limit = app.config.model_max_request_bytes;
    let Ok(raw) = axum::body::to_bytes(body, limit).await else {
        let m = format!("The request is larger than this gateway accepts for a model, which is {limit} bytes.");
        return refuse(Refusal::new(StatusCode::PAYLOAD_TOO_LARGE, "request_too_large", m).final_answer());
    };
    let mut parsed = match usage::request(&raw) {
        Ok(v) => v,
        Err(usage::BadBody::NotJson) => {
            return refuse(Refusal::new(StatusCode::BAD_REQUEST, "invalid_json", "The body is not a JSON object.").final_answer());
        }
        // Not recorded by name: the name is the client's text.
        Err(usage::BadBody::Ambiguous(name)) => {
            let m = format!(
                "The field \"{name}\" is there twice, in this or another spelling, or is not plain ASCII. Each field may be named once."
            );
            return refuse(Refusal::new(StatusCode::BAD_REQUEST, "ambiguous_field", m).final_answer());
        }
    };
    let Some(model) = parsed.get("model").and_then(Value::as_str).map(String::from) else {
        return refuse(Refusal::new(StatusCode::BAD_REQUEST, "missing_model", "The request names no model.").final_answer());
    };
    let Ok(slot) = app.audit.reserve().await else {
        return refuse(Refusal::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "audit_unavailable",
            "The audit log is unavailable, so calls are paused.",
        ));
    };

    let provider = route.provider(format, &model).cloned();
    let (traceparent, trace_id) = trace(headers.get("traceparent").and_then(|v| v.to_str().ok()));
    let streamed = parsed.get("stream").and_then(Value::as_bool).unwrap_or(false);
    let mut rec = Record {
        app: app.clone(),
        slot: Some(slot),
        start,
        actor: caller.label.clone(),
        route: route.route.slug.clone(),
        provider: provider.as_ref().map(|p| p.provider.slug.clone()).unwrap_or_default(),
        // A made-up name is not recorded as a model, only as what was asked for.
        model: if provider.is_some() { model.clone() } else { "unknown".into() },
        detail: json!({ "trace": trace_id, "format": format.as_str(), "stream": streamed }),
    };
    crate::otel::mark(&mut rec.detail, headers.get("traceparent").and_then(|v| v.to_str().ok()), &traceparent);
    if let Some(run) = run_id(&headers) {
        rec.detail["run"] = run.into();
    }
    // A stop comes before everything else, so that a stopped caller learns nothing new.
    if let Some(stop) = app.stopped(&caller) {
        rec.detail["stopped"] = stop.scope().into();
        rec.finish("paused");
        return refuse(paused(stop));
    }
    let Some(provider) = provider.filter(|_| route.allows(&caller, &model)) else {
        rec.detail["requested"] = model.chars().take(128).collect::<String>().into();
        let known = rec.model != "unknown";
        rec.finish(if known { "denied" } else { "unknown_model" });
        return refuse(no_model(format, &model));
    };

    let misconfigured = |m: &str| Refusal::new(StatusCode::BAD_GATEWAY, "provider_misconfigured", m).final_answer();
    if provider.unusable {
        rec.finish("misconfigured");
        return refuse(misconfigured(
            "The credential stored for this provider is for another host, so nothing is sent. An administrator has to store it again.",
        ));
    }
    let base = provider.provider.base_url.trim_end_matches('/');
    let mut url = match format {
        Format::Openai => format!("{base}/chat/completions"),
        Format::Anthropic => format!("{base}/v1/messages"),
    };
    if let Some(q) = parts.uri.query() {
        url = format!("{url}?{q}");
    }
    // Literal addresses skip the resolver, so they are checked here, before every request.
    if let Err(e) = app.egress.check(&url) {
        rec.detail["cause"] = e.to_string().into();
        rec.finish("blocked");
        return refuse(misconfigured("This provider's address is one the gateway may not reach. An administrator has to change it."));
    }
    if provider.breaker.state() == "open" {
        rec.finish("breaker_open");
        let m = "This provider failed several times in a row, so the gateway is not calling it for a few seconds.";
        return refuse(Refusal::new(StatusCode::SERVICE_UNAVAILABLE, "provider_unavailable", m).retry_after(5));
    }

    // An `openai` provider reports the usage of a streamed answer only when asked to.
    let asked_for_usage = parsed["stream_options"]["include_usage"].as_bool().unwrap_or(false);
    let ask_for_usage = format == Format::Openai && streamed && !asked_for_usage && provider.provider.usage_in_stream;
    let reserve = usage::reserve(format, &parsed, app.config.model_media_tokens, route.route.default_max_output);
    let outgoing = if ask_for_usage {
        if !parsed["stream_options"].is_object() {
            parsed["stream_options"] = json!({});
        }
        parsed["stream_options"]["include_usage"] = true.into();
        Bytes::from(parsed.to_string())
    } else {
        raw
    };
    drop(parsed);

    let subject = budget_subject(&caller);
    let budget = app.models.snap().budgets.get(&subject).copied().unwrap_or_default();
    let price = provider.provider.prices.get(&model).copied();
    let now = chrono::Utc::now().timestamp();
    let day = now / 86_400;
    let at_once = i64::from(app.config.model_max_concurrent.max(1));
    let too_many = || {
        let m = format!("This agent already has {at_once} requests to models running, which is the most it may have at once.");
        Refusal::new(StatusCode::TOO_MANY_REQUESTS, "rate_limit_exceeded", m).retry_after(1)
    };
    rec.detail["reserved"] = reserve.total().into();
    let hold = if budget.is_none() {
        let n = app.models.running.entry(subject.clone()).or_default().clone();
        if n.fetch_add(1, Ordering::Relaxed) >= at_once {
            n.fetch_sub(1, Ordering::Relaxed);
            rec.finish("too_many");
            return refuse(too_many());
        }
        Hold::Local(Running(n))
    } else {
        // A budget in money cannot be checked for a model that has no price.
        let Some(cost) = price
            .map(|p| usage::Tokens { input: reserve.input, output: reserve.output, cached: 0 }.cost(&p))
            .or((budget.daily_cost_micro == 0).then_some(0))
        else {
            rec.finish("budget_unavailable");
            let m = "This agent has a daily budget in money, and this model has no price, so the budget cannot be checked. An administrator has to enter a price.";
            return refuse(Refusal::new(StatusCode::FORBIDDEN, "budget_unavailable", m).final_answer());
        };
        let ask = Ask {
            subject: &subject,
            now,
            tokens: reserve.total(),
            cost,
            budget,
            max_at_once: at_once,
            lifetime: app.config.model_timeout as i64 + 30,
        };
        let resets = chrono::DateTime::from_timestamp((day + 1) * 86_400, 0)
            .map(|t| t.to_rfc3339_opts(chrono::SecondsFormat::Secs, true))
            .unwrap_or_default();
        let over =
            |m: String| Refusal::new(StatusCode::TOO_MANY_REQUESTS, "insufficient_quota", m).retry_after(resets_in(now)).final_answer();
        match store::admit(&app.db, &ask).await {
            Ok(Admit::Reserved(r)) => Hold::Reserved(r),
            Ok(Admit::TooMany) => {
                rec.finish("too_many");
                return refuse(too_many());
            }
            Ok(Admit::OverTokens { used, reserved }) => {
                rec.finish("budget_exceeded");
                let m = format!(
                    "This agent's daily token budget does not cover this request: {used} of {} tokens are used, {reserved} are held for requests \
                     that are running, and this one needs up to {}. The budget starts again at {resets}.",
                    budget.daily_tokens,
                    reserve.total()
                );
                return refuse(over(m));
            }
            Ok(Admit::OverCost) => {
                rec.finish("budget_exceeded");
                return refuse(over(format!(
                    "This agent's daily budget in money does not cover this request. The budget starts again at {resets}."
                )));
            }
            // Fails closed, as the daily quota does: a request whose budget cannot be checked is refused.
            Err(e) => {
                tracing::error!(error = %e, "cannot check the model budget; refusing the request");
                rec.finish("budget_unavailable");
                let m = "The gateway cannot check this agent's budget right now. Try again shortly.";
                return refuse(Refusal::new(StatusCode::SERVICE_UNAVAILABLE, "budget_unavailable", m));
            }
        }
    };
    if app.models.swept.swap(day, Ordering::Relaxed) != day {
        let db = app.db.clone();
        tokio::spawn(async move {
            let _ = store::sweep(&db, now).await;
        });
    }

    let mut upstream = app.egress.client.post(&url).header(header::CONTENT_TYPE, "application/json").header("traceparent", traceparent);
    // The caller's key stays here. What goes on is the provider's credential and what a provider needs to read the request.
    for name in ["accept", "anthropic-version", "anthropic-beta", "openai-beta", "idempotency-key"] {
        if let Some(v) = headers.get(name) {
            upstream = upstream.header(name, v);
        }
    }
    match (format, provider.secret.as_deref()) {
        (Format::Openai, Some(s)) => upstream = upstream.bearer_auth(s),
        (Format::Anthropic, Some(s)) => upstream = upstream.header("x-api-key", s),
        (_, None) => {}
    }
    if format == Format::Anthropic && !headers.contains_key("anthropic-version") {
        upstream = upstream.header("anthropic-version", ANTHROPIC_VERSION);
    }

    // Asked once more at the last moment before the request leaves.
    if let Some(stop) = app.stopped(&caller) {
        rec.detail["stopped"] = stop.scope().into();
        let job = Job { app, caller, provider, format, rec, hold, subject, day, reserve, price, drop_usage: false, head_at: None };
        job.end("paused", Meter::default(), false).await;
        return refuse(paused(stop));
    }
    let job = Job { app, caller, provider, format, rec, hold, subject, day, reserve, price, drop_usage: ask_for_usage, head_at: None };
    let (head, answer) = oneshot::channel();
    tokio::spawn(job.run(upstream.body(outgoing), head));
    // The request goes on without this future: if the client leaves, the task notices and ends it.
    answer.await.unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response())
}

/// Any other path under a model route. Without this the request would fall through to the console's page.
pub async fn nothing_here() -> Response {
    let m = "This gateway serves /v1/chat/completions, /v1/messages and /v1/models under a model route, and nothing else.";
    (
        StatusCode::NOT_FOUND,
        axum::Json(json!({ "error": { "message": m, "type": "invalid_request_error", "param": null, "code": "not_found" } })),
    )
        .into_response()
}

/// Headers of a provider's answer that a client may see. Everything else stays here: cookies, the
/// provider's names for the account behind the gateway's credential, and where a redirect would lead.
fn passes(name: &HeaderName) -> bool {
    let n = name.as_str();
    matches!(
        n,
        "content-type"
            | "request-id"
            | "x-request-id"
            | "retry-after"
            | "retry-after-ms"
            | "x-should-retry"
            | "openai-processing-ms"
            | "openai-version"
    ) || n.starts_with("x-ratelimit-")
        || n.starts_with("anthropic-ratelimit-")
}

/// A request that has been admitted. It runs in a task of its own, so that it is settled and
/// recorded whether or not the client is still there.
struct Job {
    app: App,
    caller: Caller,
    provider: Arc<LiveProvider>,
    format: Format,
    rec: Record,
    hold: Hold,
    subject: String,
    day: i64,
    reserve: Reserve,
    price: Option<super::Price>,
    /// The client did not ask for the usage report at the end of the stream, so it is not passed on.
    drop_usage: bool,
    head_at: Option<Instant>,
}

/// How the wait for something from the provider ended.
enum Waited<T> {
    Came(T),
    Ended(Ended),
    ClientLeft,
    TimedOut,
}

impl Job {
    async fn run(mut self, request: reqwest::RequestBuilder, mut head: oneshot::Sender<Response>) {
        let deadline = tokio::time::sleep(Duration::from_secs(self.app.config.model_timeout.max(1)));
        tokio::pin!(deadline);
        let (app, caller) = (self.app.clone(), self.caller.clone());
        let ended = until_ended(&app, &caller);
        tokio::pin!(ended);
        let format = self.format;
        let timed_out = || {
            Refusal::new(StatusCode::GATEWAY_TIMEOUT, "timeout", "The request took longer than this gateway allows for a model.")
                .final_answer()
        };

        // No retry once a byte has reached the client, and none before that either, except for a
        // connection that could not be made at all.
        let again = request.try_clone();
        let send = async {
            match request.send().await {
                Err(e) if e.is_connect() && again.is_some() => (again.expect("checked").send().await, true),
                r => (r, false),
            }
        };
        let waited = tokio::select! {
            r = send => Waited::Came(r),
            why = &mut ended => Waited::Ended(why),
            _ = head.closed() => Waited::ClientLeft,
            _ = &mut deadline => Waited::TimedOut,
        };
        let (sent, retried) = match waited {
            Waited::Came(r) => r,
            Waited::Ended(why) => {
                if let Ended::Stopped(s) = &why {
                    self.rec.detail["stopped"] = s.scope().into();
                }
                let (answer, outcome) = (why.refusal().response(format), why.outcome());
                return self.end_then(outcome, Meter::default(), true, move || drop(head.send(answer))).await;
            }
            Waited::ClientLeft => return self.end("cancelled", Meter::default(), true).await,
            Waited::TimedOut => {
                let answer = timed_out().response(format);
                return self.end_then("timeout", Meter::default(), true, move || drop(head.send(answer))).await;
            }
        };
        if retried {
            self.rec.detail["retried"] = true.into();
        }
        let res = match sent {
            Ok(r) => r,
            Err(e) => {
                self.provider.breaker.note(false);
                // Said to the operators. The client is told only that it did not work.
                self.rec.detail["cause"] = crate::egress::explain(&e.without_url()).chars().take(300).collect::<String>().into();
                let m = "The gateway could not reach the model provider.";
                let answer = Refusal::new(StatusCode::BAD_GATEWAY, "provider_unreachable", m).response(format);
                return self.end_then("unreachable", Meter::default(), false, move || drop(head.send(answer))).await;
            }
        };
        self.head_at = Some(Instant::now());
        let status = res.status();
        self.rec.detail["status"] = status.as_u16().into();
        self.provider.breaker.note(!status.is_server_error());
        if status.is_redirection() {
            let m = "The model provider answered with a redirect, which the gateway does not follow.";
            let answer = Refusal::new(StatusCode::BAD_GATEWAY, "provider_redirected", m).final_answer().response(format);
            return self.end_then("redirect", Meter::default(), false, move || drop(head.send(answer))).await;
        }
        // What a provider says about a credential it refuses is about the gateway's credential, and stays here.
        if matches!(status.as_u16(), 401 | 403) {
            let m = "The model provider refused the credential that this gateway holds for it. An administrator has to store a valid one.";
            let answer = Refusal::new(StatusCode::BAD_GATEWAY, "provider_refused", m).final_answer().response(format);
            return self.end_then("provider_refused", Meter::default(), false, move || drop(head.send(answer))).await;
        }
        let mut out = Response::builder().status(status).header(header::CACHE_CONTROL, "no-store");
        for (k, v) in res.headers().iter().filter(|(k, _)| passes(k)) {
            out = out.header(k, v);
        }
        let is_stream = status.is_success()
            && res
                .headers()
                .get(header::CONTENT_TYPE)
                .and_then(|v| v.to_str().ok())
                .is_some_and(|c| c.trim_start().starts_with("text/event-stream"));
        let secret = self.provider.secret.clone();
        let mut res = res;
        let mut meter = Meter::default();

        if !is_stream {
            // An answer that is not streamed comes in one piece, so it is read whole and then passed on.
            let read = async {
                let mut all: Vec<u8> = Vec::with_capacity(res.content_length().unwrap_or(0).min(1 << 20) as usize);
                while let Some(chunk) = res.chunk().await? {
                    if all.len() + chunk.len() > MAX_ANSWER {
                        return Ok(None);
                    }
                    all.extend_from_slice(&chunk);
                }
                Ok::<_, reqwest::Error>(Some(all))
            };
            let waited = tokio::select! {
                r = read => Waited::Came(r),
                why = &mut ended => Waited::Ended(why),
                _ = head.closed() => Waited::ClientLeft,
                _ = &mut deadline => Waited::TimedOut,
            };
            let body = match waited {
                Waited::Came(Ok(Some(b))) => b,
                Waited::Came(Ok(None)) => {
                    let answer = Refusal::new(
                        StatusCode::BAD_GATEWAY,
                        "answer_too_large",
                        "The provider's answer is larger than this gateway passes on.",
                    )
                    .final_answer()
                    .response(format);
                    return self.end_then("too_large", meter, true, move || drop(head.send(answer))).await;
                }
                Waited::Came(Err(_)) => {
                    let m = "The model provider's answer broke off.";
                    let answer = Refusal::new(StatusCode::BAD_GATEWAY, "provider_interrupted", m).response(format);
                    return self.end_then("interrupted", meter, true, move || drop(head.send(answer))).await;
                }
                Waited::Ended(why) => {
                    if let Ended::Stopped(s) = &why {
                        self.rec.detail["stopped"] = s.scope().into();
                    }
                    let (answer, outcome) = (why.refusal().response(format), why.outcome());
                    return self.end_then(outcome, meter, true, move || drop(head.send(answer))).await;
                }
                Waited::ClientLeft => return self.end("cancelled", meter, true).await,
                Waited::TimedOut => {
                    let answer = timed_out().response(format);
                    return self.end_then("timeout", meter, true, move || drop(head.send(answer))).await;
                }
            };
            if status.is_success() {
                meter.body(format, &body);
            }
            let body = usage::scrub(body, secret.as_deref());
            let answer = out.body(Body::from(body)).ok().filter(|_| !head.is_closed());
            let outcome = if answer.is_none() {
                "cancelled"
            } else if status.is_success() {
                "ok"
            } else {
                "provider_error"
            };
            // A provider that refused the request used nothing, unless it says otherwise.
            return self
                .end_then(outcome, meter, status.is_success(), move || {
                    if let Some(r) = answer {
                        let _ = head.send(r);
                    }
                })
                .await;
        }

        let (tx, mut rx) = mpsc::channel::<Result<Bytes, std::io::Error>>(32);
        let stream = async_stream::stream! {
            while let Some(item) = rx.recv().await {
                yield item;
            }
        };
        if !out.body(Body::from_stream(stream)).is_ok_and(|r| head.send(r).is_ok()) {
            return self.end("cancelled", meter, true).await;
        }
        let mut events = Events::default();
        let mut waiting: VecDeque<Bytes> = VecDeque::new();
        let mut over = false;
        let outcome = loop {
            tokio::select! {
                permit = tx.reserve(), if !waiting.is_empty() => match permit {
                    Ok(p) => p.send(Ok(waiting.pop_front().expect("not empty"))),
                    Err(_) => break "cancelled",
                },
                chunk = res.chunk(), if !over && waiting.len() < 256 => match chunk {
                    Ok(Some(bytes)) => {
                        events.push(&bytes);
                        while let Some(event) = events.take() {
                            if !(meter.event(format, &usage::data_of(&event)) && self.drop_usage) {
                                waiting.push_back(usage::scrub(event, secret.as_deref()).into());
                            }
                        }
                        if events.buffered() > MAX_EVENT {
                            break "too_large";
                        }
                    }
                    Ok(None) => {
                        let rest = events.rest();
                        if !rest.is_empty() {
                            waiting.push_back(usage::scrub(rest, secret.as_deref()).into());
                        }
                        over = true;
                    }
                    Err(_) => break "interrupted",
                },
                _ = tx.closed() => break "cancelled",
                why = &mut ended => {
                    if let Ended::Stopped(s) = &why {
                        self.rec.detail["stopped"] = s.scope().into();
                    }
                    // The client is told why its answer ends here.
                    let _ = tx.try_send(Ok(why.refusal().event(format)));
                    break why.outcome();
                }
                _ = &mut deadline => {
                    let _ = tx.try_send(Ok(timed_out().event(format)));
                    break "timeout";
                }
            }
            if over && waiting.is_empty() {
                break "ok";
            }
        };
        // The provider's request ends here, whatever it was still going to send.
        drop(res);
        if matches!(outcome, "interrupted" | "too_large") {
            // A stream that broke must not look like one that finished.
            let _ = tx.try_send(Err(std::io::Error::other("the model provider's answer broke off")));
        }
        self.end_then(outcome, meter, true, move || drop(tx)).await
    }

    /// Settles and records, then lets the answer finish. A client that has its whole answer can
    /// so rely on its reservation being released and its record written, which matters to an agent
    /// that sends its next request at once. A database that is slow does not hold the answer back for long.
    async fn end_then(self, outcome: &str, meter: Meter, reached: bool, release: impl FnOnce()) {
        let end = self.end(outcome, meter, reached);
        tokio::pin!(end);
        if tokio::time::timeout(Duration::from_secs(2), &mut end).await.is_err() {
            release();
            return end.await;
        }
        release();
    }

    /// Settles the budget with what was used and writes the record. `reached` says whether the
    /// request may have reached the provider, and so may have cost something.
    async fn end(mut self, outcome: &str, meter: Meter, reached: bool) {
        let (tokens, estimated) = meter.settle(self.reserve.input);
        let counted = reached && (meter.reported.is_some() || meter.written > 0 || !matches!(outcome, "provider_error"));
        let cost = if counted { self.price.map(|p| tokens.cost(&p)) } else { None };
        if let Some(at) = self.head_at {
            let s = at.duration_since(self.rec.start).as_secs_f64();
            self.rec.detail["ttfb_ms"] = ((s * 100_000.0).round() / 100.0).into();
            self.app.metrics.model_first_byte_seconds.with_label_values(&[&self.rec.route]).observe(s);
        }
        if counted {
            let d = &mut self.rec.detail;
            (d["input_tokens"], d["output_tokens"], d["cached_tokens"]) = (tokens.input.into(), tokens.output.into(), tokens.cached.into());
            d["estimated"] = estimated.into();
            // Far more than was held for it: the budget was passed by the difference while this ran.
            // Said so that an administrator can see it and, for files, raise what is reserved for each.
            if tokens.input + tokens.output > 2 * self.reserve.total() {
                d["over_reservation"] = true.into();
            }
            if let Some(c) = cost {
                d["cost_micro"] = c.into();
            }
            let m = &self.app.metrics.model_tokens;
            let (route, provider) = (&self.rec.route, &self.rec.provider);
            m.with_label_values(&[route, provider, "input"]).inc_by(tokens.input as u64);
            m.with_label_values(&[route, provider, "output"]).inc_by(tokens.output as u64);
            m.with_label_values(&[route, provider, "cached"]).inc_by(tokens.cached as u64);
        }
        let spent =
            Spent { input: tokens.input, output: tokens.output, cached: tokens.cached, cost: cost.unwrap_or(0), estimated, counted };
        let reservation = match &self.hold {
            Hold::Reserved(r) => Some(r),
            Hold::Local(_) => None,
        };
        if reservation.is_some() || counted {
            // Until this is written the reservation stands, so a failure here holds the budget back and never opens it.
            let mut delay = Duration::from_millis(100);
            for attempt in 0..6 {
                match store::settle(&self.app.db, reservation, &self.subject, self.day, &spent).await {
                    Ok(()) => break,
                    Err(e) if attempt == 5 => {
                        tracing::error!(error = %e, caller = %self.rec.actor, "cannot store what a request to a model used");
                        self.rec.detail["usage_stored"] = false.into();
                    }
                    Err(_) => {
                        tokio::time::sleep(delay).await;
                        delay *= 3;
                    }
                }
            }
        }
        self.rec.finish(outcome);
    }
}
