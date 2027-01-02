//! The MCP endpoint, `/mcp/<slug>`.
//!
//! Serves the stateless protocol (2026-07-28) and, on the same URL, clients that
//! still open with `initialize`. Legacy clients are served without a session id,
//! which every legacy revision allows, so any replica can answer any request.

use crate::auth::{self, AuthError};
use crate::call::{self, Outcome};
use crate::domain::Mode;
use crate::state::{App, Caller, LiveServer};
use crate::upstream::{LEGACY, MODERN};
use axum::body::Bytes;
use axum::extract::{Path, Request, State};
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode, header};
use axum::middleware::Next;
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::{IntoResponse, Response};
use base64::Engine;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use serde_json::{Map, Value, json};
use std::convert::Infallible;
use std::sync::Arc;
use std::time::Duration;

const PARSE: i64 = -32700;
const INVALID_REQUEST: i64 = -32600;
const METHOD_NOT_FOUND: i64 = -32601;
const INVALID_PARAMS: i64 = -32602;
const INTERNAL: i64 = -32603;
const HEADER_MISMATCH: i64 = -32020;
const MISSING_CAPABILITY: i64 = -32021;
const UNSUPPORTED_VERSION: i64 = -32022;
/// An operator stopped this caller, or all agent traffic.
const PAUSED: i64 = -32030;
/// This replica cannot tell whether its configuration is current, so it serves no agent.
const NOT_CURRENT: i64 = -32031;

const META: &str = "io.modelcontextprotocol/";
const PAGE: usize = 250;
/// How long a client may reuse a tool list. Changes are also pushed to listeners.
const LIST_TTL_MS: u64 = 60_000;

struct RpcError {
    http: StatusCode,
    code: i64,
    message: String,
    data: Option<Value>,
}

fn fail(http: StatusCode, code: i64, message: impl Into<String>) -> RpcError {
    RpcError { http, code, message: message.into(), data: None }
}

fn respond(http: StatusCode, body: Value) -> Response {
    (http, [(header::CONTENT_TYPE, "application/json"), (header::CACHE_CONTROL, "no-store")], body.to_string()).into_response()
}

fn error_response(id: Option<&Value>, e: RpcError) -> Response {
    let mut err = json!({ "code": e.code, "message": e.message });
    if let Some(d) = e.data {
        err["data"] = d;
    }
    let mut body = json!({ "jsonrpc": "2.0", "error": err });
    if let Some(id) = id {
        body["id"] = id.clone();
    }
    respond(e.http, body)
}

fn metadata_url(app: &App, slug: &str) -> String {
    format!("{}/.well-known/oauth-protected-resource/mcp/{slug}", app.config.public_url())
}

/// The 401 or 403 that starts or widens an OAuth flow.
fn challenge(app: &App, slug: &str, e: &AuthError) -> Response {
    let mut parts = vec![];
    let quote = |s: &str| s.replace(['"', '\\'], "'");
    let status = match e {
        AuthError::Missing => StatusCode::UNAUTHORIZED,
        AuthError::Invalid(m) => {
            parts.push("error=\"invalid_token\"".to_string());
            parts.push(format!("error_description=\"{}\"", quote(m)));
            StatusCode::UNAUTHORIZED
        }
        AuthError::Scope(_) => {
            parts.push("error=\"insufficient_scope\"".to_string());
            StatusCode::FORBIDDEN
        }
    };
    if app.config.issuers().next().is_some() {
        parts.push(format!("resource_metadata=\"{}\"", metadata_url(app, slug)));
        if !app.config.oidc_scope.is_empty() {
            parts.push(format!("scope=\"{}\"", app.config.oidc_scope));
        }
    }
    let mut r = respond(status, json!({ "jsonrpc": "2.0", "error": { "code": INVALID_REQUEST, "message": e.to_string() } }));
    if let Ok(v) = format!("Bearer {}", parts.join(", ")).trim_end().parse() {
        r.headers_mut().insert(header::WWW_AUTHENTICATE, v);
    }
    r
}

/// RFC 9728 metadata, which tells a client where to get a token for this endpoint.
pub async fn protected_resource(State(app): State<App>, Path(slug): Path<String>) -> Response {
    let issuers: Vec<&str> = app.config.issuers().collect();
    if issuers.is_empty() || !app.snap().servers.contains_key(&slug) {
        return StatusCode::NOT_FOUND.into_response();
    }
    let mut body = json!({
        "resource": format!("{}/mcp/{slug}", app.config.public_url()),
        "authorization_servers": issuers,
        "bearer_methods_supported": ["header"],
    });
    if !app.config.oidc_scope.is_empty() {
        body["scopes_supported"] = json!([app.config.oidc_scope]);
    }
    respond(StatusCode::OK, body)
}

/// The same for the gateway as a whole, at the address without a path. A client that is given no
/// pointer and finds nothing at the address with the endpoint's path looks here last. The resource
/// it names is the gateway's public address, which every MCP endpoint takes as a token's audience,
/// so a token obtained for it works at each of them. It names no endpoint, because there can be several.
pub async fn protected_resource_of_gateway(State(app): State<App>) -> Response {
    let issuers: Vec<&str> = app.config.issuers().collect();
    if issuers.is_empty() {
        return StatusCode::NOT_FOUND.into_response();
    }
    let mut body = json!({
        "resource": app.config.public_url(),
        "authorization_servers": issuers,
        "bearer_methods_supported": ["header"],
    });
    if !app.config.oidc_scope.is_empty() {
        body["scopes_supported"] = json!([app.config.oidc_scope]);
    }
    respond(StatusCode::OK, body)
}

pub async fn method_not_allowed() -> Response {
    (StatusCode::METHOD_NOT_ALLOWED, [(header::ALLOW, "POST")]).into_response()
}

pub fn origin_allowed(app: &App, headers: &HeaderMap) -> bool {
    let Some(o) = headers.get(header::ORIGIN) else { return true };
    let Ok(o) = o.to_str() else { return false };
    let o = o.trim_end_matches('/');
    crate::egress::origin(app.config.public_url()).as_deref() == Some(o)
        || app.config.allowed_origins.iter().any(|a| a.trim().trim_end_matches('/') == o)
}

/// Lets a page at an allowed origin call the MCP endpoint from a browser.
///
/// A browser asks first (the preflight) and reads the answer only if the response names the page's
/// origin. Both happen here. Callers are still authenticated by the token they send. No cookie is
/// involved, so allowing an origin gives its pages nothing more than the chance to present one.
pub async fn cors(State(app): State<App>, req: Request, next: Next) -> Response {
    let origin = req.headers().get(header::ORIGIN).cloned().filter(|_| origin_allowed(&app, req.headers()));
    let preflight = req.method() == Method::OPTIONS && req.headers().contains_key(header::ACCESS_CONTROL_REQUEST_METHOD);
    let mut res = if !preflight {
        next.run(req).await
    } else if origin.is_none() {
        return (StatusCode::FORBIDDEN, "This origin is not allowed.").into_response();
    } else {
        let asked = req.headers().get(header::ACCESS_CONTROL_REQUEST_HEADERS).cloned();
        let mut r = StatusCode::NO_CONTENT.into_response();
        let h = r.headers_mut();
        h.insert(header::ACCESS_CONTROL_ALLOW_METHODS, HeaderValue::from_static("GET, POST"));
        h.insert(header::ACCESS_CONTROL_ALLOW_HEADERS, asked.unwrap_or(HeaderValue::from_static("authorization, content-type")));
        h.insert(header::ACCESS_CONTROL_MAX_AGE, HeaderValue::from_static("600"));
        r
    };
    if let Some(o) = origin {
        let h = res.headers_mut();
        h.insert(header::ACCESS_CONTROL_ALLOW_ORIGIN, o);
        h.insert(header::ACCESS_CONTROL_EXPOSE_HEADERS, HeaderValue::from_static("www-authenticate"));
        h.append(header::VARY, HeaderValue::from_static("origin"));
    }
    res
}

pub async fn handle(State(app): State<App>, Path(slug): Path<String>, headers: HeaderMap, body: Bytes) -> Response {
    let r = serve(&app, &slug, &headers, &body).await;
    // Only known methods become labels, so a client cannot create series at will.
    let method = headers.get("mcp-method").and_then(|v| v.to_str().ok()).unwrap_or("-");
    let method =
        ["server/discover", "tools/list", "tools/call", "subscriptions/listen"].into_iter().find(|m| *m == method).unwrap_or("other");
    let era = if headers.get("mcp-protocol-version").is_some_and(|v| v == MODERN) { "modern" } else { "legacy" };
    app.metrics.requests.with_label_values(&[method, era, r.status().as_str()]).inc();
    r
}

async fn serve(app: &App, slug: &str, headers: &HeaderMap, body: &[u8]) -> Response {
    if !origin_allowed(app, headers) {
        return error_response(None, fail(StatusCode::FORBIDDEN, INVALID_REQUEST, "This origin is not allowed."));
    }
    // A stop may not have reached a replica that has lost the database, so it serves nobody then.
    if app.stale() {
        let m = "This gateway cannot confirm that its configuration is current, so it is not serving agents. Try again shortly.";
        return error_response(None, fail(StatusCode::SERVICE_UNAVAILABLE, NOT_CURRENT, m));
    }
    let snap = app.snap();
    let server = snap.servers.get(slug).cloned();
    let token = auth::bearer(headers);
    let caller = match (&server, token) {
        (Some(s), None) if s.is_public() => Caller { label: "anonymous".into(), subjects: vec!["public".into()], ..Default::default() },
        _ => match auth::caller(&app.config, &app.oidc, &snap, slug, token).await {
            Ok(c) => c,
            Err(e) => {
                app.metrics.auth_failures.with_label_values(&["mcp"]).inc();
                return challenge(app, slug, &e);
            }
        },
    };
    // An authenticated caller without access learns nothing about whether the server exists.
    let Some(server) = server.filter(|s| s.admits(&caller)) else {
        return error_response(None, fail(StatusCode::NOT_FOUND, INVALID_REQUEST, "No such MCP server, or no access to it."));
    };

    let msg: Value = match serde_json::from_slice(body) {
        Ok(v) => v,
        Err(_) => return error_response(None, fail(StatusCode::BAD_REQUEST, PARSE, "The body is not valid JSON.")),
    };
    let method = msg.get("method").and_then(Value::as_str);
    let (Some(method), Some("2.0")) = (method, msg.get("jsonrpc").and_then(Value::as_str)) else {
        return error_response(None, fail(StatusCode::BAD_REQUEST, INVALID_REQUEST, "The body must be one JSON-RPC request."));
    };
    let Some(id) = msg.get("id") else {
        // No notification changes anything here, so all are accepted and ignored.
        return StatusCode::ACCEPTED.into_response();
    };
    if !(id.is_string() || id.is_i64() || id.is_u64()) {
        return error_response(None, fail(StatusCode::BAD_REQUEST, INVALID_REQUEST, "The id must be a string or an integer."));
    }
    let empty = json!({});
    let params = msg.get("params").unwrap_or(&empty);
    let era = match era(headers, method, params) {
        Ok(e) => e,
        Err(e) => return error_response(Some(id), e),
    };
    let ctx = Ctx { app, server, caller, params, modern: matches!(era, Era::Modern) };
    // A stopped caller gets the same answer to everything, and not an empty list of tools, which
    // would look like a change of access. A call takes its own way, because it is recorded.
    if method != "tools/call"
        && let Some(stop) = app.stopped(&ctx.caller)
    {
        let status = if ctx.modern { StatusCode::FORBIDDEN } else { StatusCode::OK };
        return error_response(Some(id), fail(status, PAUSED, stop.message()));
    }
    if ctx.modern && method == "subscriptions/listen" {
        return listen(app.clone(), slug.to_string(), token.map(String::from), ctx, id.clone());
    }
    let out = match (method, &era) {
        ("server/discover", Era::Modern) => Ok(ctx.discover()),
        ("initialize", Era::Legacy) => Ok(ctx.initialize()),
        ("ping", Era::Legacy) => Ok(json!({})),
        ("tools/list", _) => ctx.list(),
        ("tools/call", _) => ctx.call(headers).await,
        _ => {
            let status = if ctx.modern { StatusCode::NOT_FOUND } else { StatusCode::OK };
            Err(fail(status, METHOD_NOT_FOUND, format!("Method not found: {}", method.chars().take(100).collect::<String>())))
        }
    };
    match out {
        Ok(mut result) => {
            if ctx.modern {
                if result.get("resultType").is_none() {
                    result["resultType"] = "complete".into();
                }
                result["_meta"] = json!({ "io.modelcontextprotocol/serverInfo": ctx.info() });
            }
            respond(StatusCode::OK, json!({ "jsonrpc": "2.0", "id": id, "result": result }))
        }
        Err(e) => error_response(Some(id), e),
    }
}

/// Every protocol version served here, newest first.
fn versions() -> Vec<&'static str> {
    std::iter::once(MODERN).chain(LEGACY.iter().copied()).collect()
}

enum Era {
    Modern,
    Legacy,
}

/// Decides the protocol era and, for the stateless one, checks that headers and body agree.
fn era(headers: &HeaderMap, method: &str, params: &Value) -> Result<Era, RpcError> {
    let bad = |code, m: String| fail(StatusCode::BAD_REQUEST, code, m);
    let head = |k: &str| headers.get(k).map(|v| v.to_str().unwrap_or("\u{0}"));
    let version = head("mcp-protocol-version");
    let meta = params.get("_meta").and_then(Value::as_object);
    let in_body = meta.and_then(|m| m.get(&format!("{META}protocolVersion"))).and_then(Value::as_str);

    if in_body.is_none() && (method == "initialize" || version.is_none_or(|v| LEGACY.contains(&v))) {
        return Ok(Era::Legacy);
    }
    let unsupported = |v: &str| RpcError {
        data: Some(json!({ "supported": versions(), "requested": v })),
        ..bad(UNSUPPORTED_VERSION, "Unsupported protocol version".into())
    };
    let Some(version) = version else {
        return Err(bad(HEADER_MISMATCH, "Header mismatch: the MCP-Protocol-Version header is missing.".into()));
    };
    let Some(in_body) = in_body else {
        return Err(if version == MODERN {
            bad(INVALID_PARAMS, format!("Invalid params: _meta must include {META}protocolVersion."))
        } else {
            unsupported(version)
        });
    };
    if version != in_body {
        return Err(bad(HEADER_MISMATCH, "Header mismatch: MCP-Protocol-Version does not match the body.".into()));
    }
    if version != MODERN {
        return Err(unsupported(version));
    }
    if !meta.and_then(|m| m.get(&format!("{META}clientCapabilities"))).is_some_and(Value::is_object) {
        return Err(bad(INVALID_PARAMS, format!("Invalid params: _meta must include {META}clientCapabilities.")));
    }
    if head("mcp-method") != Some(method) {
        return Err(bad(HEADER_MISMATCH, "Header mismatch: Mcp-Method is missing or does not match the body.".into()));
    }
    let named = match method {
        "tools/call" | "prompts/get" => params.get("name"),
        "resources/read" => params.get("uri"),
        _ => None,
    };
    if let Some(want) = named.and_then(Value::as_str)
        && head("mcp-name").and_then(decode_header).as_deref() != Some(want)
    {
        return Err(bad(HEADER_MISMATCH, "Header mismatch: Mcp-Name is missing or does not match the body.".into()));
    }
    Ok(Era::Modern)
}

fn decode_header(v: &str) -> Option<String> {
    match v.strip_prefix("=?base64?").and_then(|r| r.strip_suffix("?=")) {
        Some(b) => String::from_utf8(STANDARD.decode(b).ok()?).ok(),
        None => Some(v.to_string()),
    }
}

struct Ctx<'a> {
    app: &'a App,
    server: Arc<LiveServer>,
    caller: Caller,
    params: &'a Value,
    modern: bool,
}

impl Ctx<'_> {
    fn info(&self) -> Value {
        json!({ "name": format!("kronborg/{}", self.server.server.slug), "title": self.server.server.name,
                "version": env!("CARGO_PKG_VERSION") })
    }

    fn instructions(&self) -> String {
        let base = &self.server.server.instructions;
        match self.server.server.mode {
            Mode::Direct => base.clone(),
            Mode::Search => {
                format!("{base}\nThis server has many tools. Call search_tools to find one, then call_tool to run it.").trim().to_string()
            }
        }
    }

    fn discover(&self) -> Value {
        json!({
            "supportedVersions": versions(),
            "capabilities": { "tools": { "listChanged": true } },
            "instructions": self.instructions(),
            "ttlMs": LIST_TTL_MS, "cacheScope": "private",
        })
    }

    fn initialize(&self) -> Value {
        let asked = self.params.get("protocolVersion").and_then(Value::as_str).unwrap_or_default();
        json!({
            "protocolVersion": if LEGACY.contains(&asked) { asked } else { LEGACY[0] },
            "capabilities": { "tools": { "listChanged": false } },
            "serverInfo": self.info(),
            "instructions": self.instructions(),
        })
    }

    fn list(&self) -> Result<Value, RpcError> {
        let mut out = if self.server.server.mode == Mode::Search {
            json!({ "tools": call::search_listing() })
        } else {
            // The cursor is the last name sent. It stays valid when tools come and go.
            let after = match self.params.get("cursor") {
                None | Some(Value::Null) => None,
                Some(c) => Some(
                    c.as_str()
                        .and_then(|c| URL_SAFE_NO_PAD.decode(c).ok())
                        .and_then(|b| String::from_utf8(b).ok())
                        .ok_or_else(|| fail(StatusCode::BAD_REQUEST, INVALID_PARAMS, "Invalid cursor"))?,
                ),
            };
            let mut page: Vec<_> =
                self.server.visible(&self.caller).filter(|t| after.as_ref().is_none_or(|a| t.name > *a)).take(PAGE + 1).collect();
            let more = page.len() > PAGE;
            page.truncate(PAGE);
            let mut out = json!({ "tools": page.iter().map(|t| &t.listing).collect::<Vec<_>>() });
            if more {
                out["nextCursor"] = URL_SAFE_NO_PAD.encode(&page[PAGE - 1].name).into();
            }
            out
        };
        if self.modern {
            out["ttlMs"] = LIST_TTL_MS.into();
            out["cacheScope"] = "private".into();
        }
        Ok(out)
    }

    async fn call(&self, headers: &HeaderMap) -> Result<Value, RpcError> {
        let bad = |m: String| fail(StatusCode::BAD_REQUEST, INVALID_PARAMS, m);
        let name = self.params.get("name").and_then(Value::as_str).ok_or_else(|| bad("Missing tool name".into()))?;
        let args = object(self.params.get("arguments")).ok_or_else(|| bad("arguments must be an object".into()))?;
        let (name, args) = if self.server.server.mode == Mode::Search {
            match name {
                call::SEARCH => return self.search(&args, headers).await,
                call::CALL => {
                    let inner = args.get("name").and_then(Value::as_str).ok_or_else(|| bad("call_tool needs a name".into()))?;
                    let inner_args = object(args.get("arguments")).ok_or_else(|| bad("arguments must be an object".into()))?;
                    (inner.to_string(), inner_args)
                }
                other => (other.to_string(), args),
            }
        } else {
            (name.to_string(), args)
        };
        let meta = |k: &str| self.params.get("_meta").and_then(|m| m.get(k));
        let elicitation = meta(&format!("{META}clientCapabilities")).and_then(|c| c.get("elicitation"));
        // An empty object means form mode, for compatibility. URL mode alone cannot show a form.
        let can_elicit = elicitation.and_then(Value::as_object).is_some_and(|e| e.is_empty() || e.contains_key("form"));
        let can_open = elicitation.and_then(Value::as_object).is_some_and(|e| e.contains_key("url"));
        let client = meta(&format!("{META}clientInfo"))
            .and_then(|c| Some(format!("{} {}", c.get("name")?.as_str()?, c.get("version")?.as_str()?)))
            .or_else(|| headers.get(header::USER_AGENT).and_then(|v| v.to_str().ok()).map(String::from))
            .unwrap_or_default();
        let traceparent = meta("traceparent").and_then(Value::as_str).or_else(|| headers.get("traceparent")?.to_str().ok());
        let out = call::run(
            self.app,
            call::Request {
                server: &self.server,
                caller: &self.caller,
                name: &name,
                args,
                can_elicit,
                can_open,
                modern: self.modern,
                input_responses: self.params.get("inputResponses"),
                request_state: self.params.get("requestState").and_then(Value::as_str),
                client: client.chars().take(120).collect(),
                traceparent,
                run: crate::runs::named(headers),
            },
        )
        .await;
        match out {
            Outcome::Result(mut v) => {
                // Before 2026-07-28, structured content had to be an object.
                if !self.modern && v.get("structuredContent").is_some_and(|s| !s.is_object()) {
                    v.as_object_mut().map(|o| o.shift_remove("structuredContent"));
                }
                Ok(v)
            }
            Outcome::UnknownTool => {
                Err(fail(StatusCode::OK, INVALID_PARAMS, format!("Unknown tool: {}", name.chars().take(128).collect::<String>())))
            }
            Outcome::NeedsElicitation => Err(RpcError {
                data: Some(json!({ "requiredCapabilities": { "elicitation": { "form": {} } } })),
                ..fail(
                    StatusCode::BAD_REQUEST,
                    MISSING_CAPABILITY,
                    "This tool needs a person to confirm it, so the client must support elicitation.",
                )
            }),
            Outcome::Unavailable(m) => Err(fail(StatusCode::SERVICE_UNAVAILABLE, INTERNAL, m)),
        }
    }

    /// A search is a call like any other: it counts against the rate limit and it is recorded.
    async fn search(&self, args: &Map<String, Value>, headers: &HeaderMap) -> Result<Value, RpcError> {
        let client = headers.get(header::USER_AGENT).and_then(|v| v.to_str().ok()).unwrap_or_default();
        match call::search(self.app, &self.server, &self.caller, args, client.chars().take(120).collect()).await {
            Outcome::Result(v) => Ok(v),
            Outcome::Unavailable(m) => Err(fail(StatusCode::SERVICE_UNAVAILABLE, INTERNAL, m)),
            Outcome::UnknownTool | Outcome::NeedsElicitation => Err(fail(StatusCode::INTERNAL_SERVER_ERROR, INTERNAL, "Search failed.")),
        }
    }
}

/// Missing and null both mean no arguments.
fn object(v: Option<&Value>) -> Option<Map<String, Value>> {
    match v {
        None | Some(Value::Null) => Some(Map::new()),
        Some(Value::Object(m)) => Some(m.clone()),
        _ => None,
    }
}

/// A long-lived stream that says when this caller's tool list changes.
fn listen(app: App, slug: String, token: Option<String>, ctx: Ctx<'_>, id: Value) -> Response {
    let wants = ctx.params.pointer("/notifications/toolsListChanged") == Some(&Value::Bool(true));
    let fingerprint = |s: &LiveServer, c: &Caller| -> Vec<String> { s.visible(c).map(|t| format!("{}:{}", t.name, t.tool.hash)).collect() };
    let mut last = fingerprint(&ctx.server, &ctx.caller);
    let meta = json!({ "io.modelcontextprotocol/subscriptionId": id });
    let send = |v: Value| Ok::<_, Infallible>(Event::default().data(v.to_string()));
    let mut changed = app.changed.subscribe();
    let mut stops = app.pauses.subscribe();
    // Check once straight away, in case something changed since the snapshot was read.
    changed.mark_changed();
    let stream = async_stream::stream! {
        let accepted = if wants { json!({ "toolsListChanged": true }) } else { json!({}) };
        yield send(json!({ "jsonrpc": "2.0", "method": "notifications/subscriptions/acknowledged",
                           "params": { "_meta": meta, "notifications": accepted } }));
        loop {
            tokio::select! {
                _ = app.shutdown.cancelled() => {
                    yield send(json!({ "jsonrpc": "2.0", "id": id, "result": { "resultType": "complete", "_meta": meta } }));
                    break;
                }
                r = changed.changed() => if r.is_err() { break },
                r = stops.changed() => if r.is_err() { break },
            }
            // The configuration changed, so check again that this caller still has access.
            let snap = app.snap();
            let Some(server) = snap.servers.get(&slug) else { break };
            let caller = match &token {
                None => Caller { label: "anonymous".into(), subjects: vec!["public".into()], ..Default::default() },
                Some(t) => match auth::caller(&app.config, &app.oidc, &snap, &slug, Some(t)).await {
                    Ok(c) => c,
                    Err(_) => break,
                },
            };
            // A stop ends what is held open, and does not wait for it. So does not knowing
            // whether there is one.
            if !server.admits(&caller) || app.stopped(&caller).is_some() || app.stale() {
                break;
            }
            let now = fingerprint(server, &caller);
            if wants && now != last {
                last = now;
                yield send(json!({ "jsonrpc": "2.0", "method": "notifications/tools/list_changed", "params": { "_meta": meta } }));
            }
        }
    };
    let mut r = Sse::new(stream).keep_alive(KeepAlive::new().interval(Duration::from_secs(15))).into_response();
    r.headers_mut().insert("x-accel-buffering", "no".parse().expect("static value"));
    r
}
