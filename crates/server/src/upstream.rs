//! Calls to the systems behind the gateway: plain HTTP APIs and other MCP servers.

use crate::domain::*;
use crate::egress::{Egress, explain, host_and_port, origin, read_capped};
use crate::state::{App, LiveService, Person};
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use kronborg_compiler::{Binding, Location, ParamBinding, Tool};
use regex::Regex;
use reqwest::header::{HeaderMap, HeaderName, HeaderValue};
use reqwest::{Method, RequestBuilder};
use serde_json::{Map, Value, json};
use std::collections::HashMap;
use std::sync::atomic::{AtomicI64, AtomicU32, Ordering};
use std::sync::{Arc, LazyLock};
use std::time::{Duration, Instant};
use tokio::sync::Mutex;

pub const MODERN: &str = "2026-07-28";
pub const LEGACY: &[&str] = &["2025-11-25", "2025-06-18", "2025-03-26"];

const BREAKER_THRESHOLD: u32 = 5;
const BREAKER_SECONDS: i64 = 10;

/// State about one upstream that outlives configuration changes.
#[derive(Default)]
pub struct ServiceRuntime {
    failures: AtomicU32,
    open_until: AtomicI64,
    token: Mutex<Option<(String, String, Instant)>>,
    /// Tokens that callers' own tokens were exchanged for, each until shortly before it ends. They
    /// are kept here and nowhere else: not in the database, and not longer than this process.
    exchanged: std::sync::Mutex<HashMap<String, (Exchanged, Instant)>>,
    session: Mutex<Option<McpSession>>,
    /// The sessions at an upstream MCP server where each caller signs in: one for each connection,
    /// by its id, so that nothing a server keeps with a session is shared between two accounts.
    own_sessions: std::sync::Mutex<HashMap<String, Arc<Mutex<Option<McpSession>>>>>,
}

/// How many sessions of connections one service keeps at most. Past that, all are opened anew.
const OWN_SESSIONS_MOST: usize = 10_000;

/// A token that the identity provider issued for one caller and this service.
#[derive(Clone)]
struct Exchanged {
    /// The key it is kept under, so that it can be dropped when the API refuses it.
    key: String,
    token: Arc<str>,
    /// The `sub` of the token where it is a JWT. It is read for the record only and proves nothing.
    subject: Option<String>,
}

/// How many exchanged tokens one service keeps at most. Past that, those that ended go first.
const EXCHANGED_MOST: usize = 10_000;

#[derive(Debug, Clone)]
struct McpSession {
    version: String,
    id: Option<String>,
    base_url: String,
}

impl ServiceRuntime {
    /// The place of one connection's session at an upstream MCP server.
    fn own_session(&self, connection: &str) -> Arc<Mutex<Option<McpSession>>> {
        let mut all = self.own_sessions.lock().expect("no code panics while holding this lock");
        if all.len() >= OWN_SESSIONS_MOST && !all.contains_key(connection) {
            all.clear();
        }
        all.entry(connection.to_string()).or_default().clone()
    }

    /// `closed`, `open` or `half_open`.
    pub fn breaker(&self) -> &'static str {
        let until = self.open_until.load(Ordering::Relaxed);
        if self.failures.load(Ordering::Relaxed) < BREAKER_THRESHOLD {
            "closed"
        } else if chrono::Utc::now().timestamp() < until {
            "open"
        } else {
            "half_open"
        }
    }

    fn note(&self, healthy: bool) {
        if healthy {
            self.failures.store(0, Ordering::Relaxed);
        } else if self.failures.fetch_add(1, Ordering::Relaxed) + 1 >= BREAKER_THRESHOLD {
            self.open_until.store(chrono::Utc::now().timestamp() + BREAKER_SECONDS, Ordering::Relaxed);
        }
    }
}

#[derive(Debug, thiserror::Error)]
pub enum UpstreamError {
    /// The model can fix this by changing its arguments.
    #[error("{0}")]
    Arguments(String),
    /// An operator has to fix this.
    #[error("The gateway is not set up correctly for this service: {0}")]
    Config(String),
    #[error("The service has been failing, so calls are paused for a few seconds. Try again shortly.")]
    BreakerOpen,
    #[error("The service did not answer within {0} ms.")]
    Timeout(u64),
    #[error("The service could not be reached.")]
    Unreachable(String),
    #[error("The response was larger than {0} bytes. Ask for less, for example with a filter or a smaller page.")]
    TooLarge(usize),
    #[error("The upstream MCP server returned an error: {0}")]
    Rpc(String),
    /// The API sees each caller as themselves, and this caller is no person.
    #[error(
        "This service is called as the person who signed in, so that the API applies that person's own permissions. \
         This call came with an agent's key or without a sign-in, and there is no person behind it. \
         It was not sent. A person has to sign in to use this tool."
    )]
    NoPerson,
    /// The identity provider, or the service's settings, do not let this person through.
    #[error("The call was not sent, because you could not be signed in at this service as yourself: {0}")]
    Identity(String),
    #[error(
        "The call was not sent, because the identity provider that signs you in at this service could not be asked ({0}). Try again shortly."
    )]
    IdentityUnavailable(String),
    /// The service is called with an account that the caller connects, and none is connected.
    /// The caller is told where to connect one; these words are for a record only.
    #[error("No account is connected for this caller at this service, so the call was not sent.")]
    ConnectionNeeded,
    /// The call had to go out with one account and no other, and the caller is connected as
    /// another one now, or as one that cannot be told to be the same.
    #[error("The caller is now connected as another account at this service, so the call was not sent.")]
    AnotherAccount,
    /// An upstream MCP server answered 401 to the token of the caller's own connected account,
    /// also to a renewed one where the gateway could renew it.
    #[error(
        "Your account at this service is connected, and the server there did not take its token, nor a renewed one where the gateway could get one. \
         The call did not run. Open My connections in the console, end the connection and connect your account again. Then call the tool again."
    )]
    AccountRefused,
}

impl UpstreamError {
    pub fn code(&self) -> &'static str {
        match self {
            Self::Arguments(_) => "bad_arguments",
            Self::Config(_) => "misconfigured",
            Self::BreakerOpen => "breaker_open",
            Self::Timeout(_) => "timeout",
            Self::Unreachable(_) => "unreachable",
            Self::TooLarge(_) => "too_large",
            Self::Rpc(_) => "upstream_error",
            Self::NoPerson => "no_person",
            Self::Identity(_) => "identity_refused",
            Self::IdentityUnavailable(_) => "identity_unavailable",
            Self::ConnectionNeeded => "connection_needed",
            Self::AnotherAccount => "another_account",
            Self::AccountRefused => "account_refused",
        }
    }
}

/// What came back, before redaction.
#[derive(Debug, Default)]
pub struct Reply {
    pub content: Vec<Value>,
    pub structured: Option<Value>,
    pub is_error: bool,
    pub status: Option<u16>,
    pub bytes: usize,
    /// Who the call was made as, where the API saw the caller as themselves: the subject of the
    /// token that was sent, if that token says one.
    pub acted_as: Option<String>,
}

impl Reply {
    fn text(s: impl Into<String>) -> Self {
        Self { content: vec![json!({ "type": "text", "text": s.into() })], ..Default::default() }
    }
}

/// Who a call is made for, at a service where the API sees each caller as themselves.
#[derive(Clone, Copy, Default)]
pub struct Whom<'a> {
    /// The person who signed in, with the token they signed in with. Token exchange needs it.
    pub person: Option<&'a Person>,
    /// Whose connected account is used where people connect their own: `user:<issuer>#<subject>`
    /// or `agent:<id>` (`connections::owner_of`).
    pub owner: Option<&'a str>,
    /// The account the call has to go out with and no other, where that is known beforehand: an
    /// undo goes out with the account of the call that it undoes. Checked against the connection
    /// whose token is about to be sent, so nothing that happens before that moment gets past it.
    pub account: Option<&'a crate::connections::Account>,
}

/// The token a call goes out with in place of the service's shared credential.
enum AsCaller {
    Exchanged(Exchanged),
    Connected(crate::connections::Connected),
}

impl AsCaller {
    fn token(&self) -> &str {
        match self {
            Self::Exchanged(t) => &t.token,
            Self::Connected(c) => &c.token,
        }
    }

    fn subject(&self) -> Option<String> {
        match self {
            Self::Exchanged(t) => t.subject.clone(),
            Self::Connected(c) => c.subject.clone(),
        }
    }
}

/// Calls a tool at its service. `whom` is who the call is for: a service where the API sees each
/// caller as themselves is called as that caller and as nobody else.
pub async fn call(
    app: &App,
    svc: &LiveService,
    tool: &Tool,
    args: &Map<String, Value>,
    traceparent: &str,
    whom: Whom<'_>,
) -> Result<Reply, UpstreamError> {
    let rt = app.runtime(&svc.service.id);
    if rt.breaker() == "open" {
        return Err(UpstreamError::BreakerOpen);
    }
    if svc.secret_mismatch {
        return Err(UpstreamError::Config(
            "its credential was stored for a different host than the approved base URL. Store it again.".into(),
        ));
    }
    if svc.secret.is_none() && svc.service.auth != UpstreamAuth::None {
        return Err(UpstreamError::Config("its credential has not been stored yet.".into()));
    }
    // Before anything is sent to the API. The identity provider has its own time limit, and what
    // it refuses is no failure of the service.
    let as_caller = match &svc.service.identity {
        None => None,
        Some(identity) => {
            callable_as(identity, whom)?;
            let set = crate::connections::settings(Some(identity));
            // People sign in for an MCP server or for an HTTP API, and a tool is at one of the two.
            // A setting for the one never sends a token to the other.
            match (&tool.binding, set.as_ref().map(crate::connections::Settings::for_mcp)) {
                (Binding::Http { .. }, Some(false) | None) | (Binding::Mcp { .. }, Some(true)) => {}
                (Binding::Mcp { .. }, Some(false)) => {
                    return Err(UpstreamError::Config(
                        "people connect an account for an HTTP API here, and this tool is at an upstream MCP server. \
                         Store the sign-in setting for the MCP server."
                            .into(),
                    ));
                }
                (Binding::Mcp { .. }, None) => {
                    return Err(UpstreamError::Config(
                        "exchanging each caller's sign-in is for an HTTP API, and this tool is at an upstream MCP server.".into(),
                    ));
                }
                (Binding::Http { .. }, Some(true)) => {
                    return Err(UpstreamError::Config(
                        "people sign in for an upstream MCP server here, and this tool is at an HTTP API.".into(),
                    ));
                }
            }
            Some(match (set, whom.owner) {
                (Some(_), Some(owner)) => AsCaller::Connected(connected_as(app, svc, owner, whom).await?),
                _ => AsCaller::Exchanged(exchange(app, &rt, svc, identity, whom.person).await?),
            })
        }
    };
    let start = Instant::now();
    let limit = Duration::from_millis(svc.service.settings.timeout_ms);
    let work = async {
        match (&tool.binding, &as_caller) {
            (Binding::Http { .. }, _) => http_call(app, &rt, svc, tool, args, traceparent, as_caller.as_ref()).await,
            (Binding::Mcp { tool: name }, Some(AsCaller::Connected(account))) => {
                let first = mcp_call(app, &rt, svc, tool, name, args, traceparent, Some(account)).await;
                if !matches!(first, Err(UpstreamError::AccountRefused)) {
                    return first;
                }
                // The server answered 401, so it did not run the call. The token is renewed where
                // that can be done, and the same call goes out once more with the new one: once,
                // and only after a 401. Where nothing can renew it the connection ends here, and
                // the caller is told to connect again.
                crate::connections::refused_by_api(app, account).await;
                let owner = whom.owner.expect("a connection was found for this owner");
                let renewed = connected_as(app, svc, owner, whom).await?;
                let second = mcp_call(app, &rt, svc, tool, name, args, traceparent, Some(&renewed)).await;
                if matches!(second, Err(UpstreamError::AccountRefused)) {
                    crate::connections::refused_by_api(app, &renewed).await;
                }
                second
            }
            (Binding::Mcp { tool: name }, _) => mcp_call(app, &rt, svc, tool, name, args, traceparent, None).await,
        }
    };
    let out = tokio::time::timeout(limit, work).await.unwrap_or(Err(UpstreamError::Timeout(svc.service.settings.timeout_ms)));
    app.metrics.upstream_seconds.with_label_values(&[&svc.service.slug]).observe(start.elapsed().as_secs_f64());
    match &out {
        Ok(r) => rt.note(r.status.is_none_or(|s| s < 500)),
        Err(UpstreamError::Timeout(_) | UpstreamError::Unreachable(_)) => rt.note(false),
        Err(_) => {}
    }
    if let Err(UpstreamError::Unreachable(why)) = &out {
        // Internal host names stay in the log and out of the model's context.
        tracing::warn!(service = %svc.service.slug, error = %why, "upstream unreachable");
    }
    out
}

/// The token of `owner`'s connected account for one call, and only where it is the account that
/// the call has to go out with.
async fn connected_as(app: &App, svc: &LiveService, owner: &str, whom: Whom<'_>) -> Result<crate::connections::Connected, UpstreamError> {
    let connected = crate::connections::token_for(app, svc, owner).await?;
    if whom.account.is_some_and(|then| !then.same(&connected.which())) {
        return Err(UpstreamError::AnotherAccount);
    }
    Ok(connected)
}

// ---------- HTTP ----------

fn encode(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

fn scalar(v: &Value) -> String {
    match v {
        Value::String(s) => s.clone(),
        Value::Null => String::new(),
        other => other.to_string(),
    }
}

/// OpenAPI `simple` style, which paths and headers use.
fn simple(v: &Value, explode: bool) -> String {
    match v {
        Value::Array(a) => a.iter().map(scalar).collect::<Vec<_>>().join(","),
        Value::Object(m) => {
            let sep = if explode { "=" } else { "," };
            m.iter().map(|(k, x)| format!("{k}{sep}{}", scalar(x))).collect::<Vec<_>>().join(",")
        }
        other => scalar(other),
    }
}

fn query(p: &ParamBinding, v: &Value, out: &mut Vec<(String, String)>) {
    let name = p.wire.clone();
    match (p.style.as_str(), v) {
        ("json", v) => out.push((name, v.to_string())),
        ("deepObject", Value::Object(m)) => {
            for (k, x) in m {
                match x {
                    Value::Array(a) => out.extend(a.iter().map(|y| (format!("{name}[{k}]"), scalar(y)))),
                    _ => out.push((format!("{name}[{k}]"), scalar(x))),
                }
            }
        }
        (_, Value::Array(a)) if p.explode => out.extend(a.iter().map(|x| (name.clone(), scalar(x)))),
        (style, Value::Array(a)) => {
            let sep = match style {
                "pipeDelimited" => "|",
                "spaceDelimited" => " ",
                _ => ",",
            };
            out.push((name, a.iter().map(scalar).collect::<Vec<_>>().join(sep)));
        }
        (_, Value::Object(m)) if p.explode => out.extend(m.iter().map(|(k, x)| (k.clone(), scalar(x)))),
        (_, v) => out.push((name, simple(v, false))),
    }
}

/// Builds the request URL. Arguments fill placeholders and nothing else, so no value can
/// reach another path or host.
pub fn build_url(base: &str, path: &str, params: &[ParamBinding], args: &Map<String, Value>) -> Result<url::Url, UpstreamError> {
    let mut filled = path.to_string();
    let mut pairs = vec![];
    for p in params {
        let v = args.get(&p.arg).filter(|v| !v.is_null());
        match (p.location, v) {
            (Location::Path, Some(v)) => {
                let s = simple(v, p.explode);
                if s.is_empty() || s == "." || s == ".." {
                    return Err(UpstreamError::Arguments(format!("{} cannot be \"{s}\".", p.arg)));
                }
                filled = filled.replace(&format!("{{{}}}", p.wire), &encode(&s));
            }
            (Location::Path, None) => return Err(UpstreamError::Arguments(format!("{} is required.", p.arg))),
            (Location::Query, Some(v)) => query(p, v, &mut pairs),
            _ => {}
        }
    }
    let base = base.trim_end_matches('/');
    let mut u = url::Url::parse(&format!("{base}{filled}")).map_err(|e| UpstreamError::Config(e.to_string()))?;
    let b = url::Url::parse(base).map_err(|e| UpstreamError::Config(e.to_string()))?;
    if u.origin() != b.origin() || !u.path().starts_with(b.path().trim_end_matches('/')) {
        return Err(UpstreamError::Arguments("The arguments produce an address outside the service.".into()));
    }
    if !pairs.is_empty() {
        u.query_pairs_mut().extend_pairs(pairs);
    }
    Ok(u)
}

async fn authorize(
    egress: &Egress,
    rt: &ServiceRuntime,
    auth: &UpstreamAuth,
    secret: Option<&str>,
    mut req: RequestBuilder,
) -> Result<RequestBuilder, UpstreamError> {
    let secret = secret.unwrap_or_default();
    let sensitive = |s: String| {
        let mut v = HeaderValue::from_str(&s)
            .map_err(|_| UpstreamError::Config("the credential contains characters a header cannot carry.".into()))?;
        v.set_sensitive(true);
        Ok::<_, UpstreamError>(v)
    };
    req = match auth {
        UpstreamAuth::None => req,
        UpstreamAuth::Bearer => req.header("authorization", sensitive(format!("Bearer {secret}"))?),
        UpstreamAuth::Basic => req.header("authorization", sensitive(format!("Basic {}", STANDARD.encode(secret)))?),
        UpstreamAuth::Header { name } => req.header(name, sensitive(secret.into())?),
        UpstreamAuth::Query { name } => req.query(&[(name, secret)]),
        UpstreamAuth::ClientCredentials { token_url, client_id, scope } => {
            let t = client_token(egress, rt, token_url, client_id, scope, secret).await?;
            req.header("authorization", sensitive(format!("Bearer {t}"))?)
        }
    };
    Ok(req)
}

/// Whether a service that gives each caller their own identity can be called for `whom`, in
/// words for the caller where it cannot. Asked before a call is held for a person's approval, so
/// that nobody is asked to approve what cannot be sent. Whether an account is connected is not
/// asked here: that is in the database (`connections::exists`).
pub fn callable_as(identity: &UpstreamIdentity, whom: Whom<'_>) -> Result<(), UpstreamError> {
    match identity {
        UpstreamIdentity::Known(PerCaller::TokenExchange { issuer, .. }) => {
            let person = whom.person.ok_or(UpstreamError::NoPerson)?;
            if person.issuer != *issuer {
                // Said without the other issuer's address: the caller knows where they signed in.
                return Err(UpstreamError::Identity(
                    "this service takes people who signed in at another identity provider than the one you signed in at.".into(),
                ));
            }
            Ok(())
        }
        // A person's own account, or an account that an administrator connected for the agent itself.
        UpstreamIdentity::Known(PerCaller::UserConnection { .. }) => whom.owner.map(|_| ()).ok_or(UpstreamError::NoPerson),
        UpstreamIdentity::Later(_) => Err(UpstreamError::Config(
            "it gives each caller their own identity in a way that this version of the gateway does not know.".into(),
        )),
    }
}

/// Exchanges the caller's own token at the identity provider for one that the API takes: OAuth 2.0
/// Token Exchange, RFC 8693.
///
/// The caller's token goes to the token endpoint of the service's settings and nowhere else, and
/// only when it is from the issuer that those settings name. What comes back is kept in memory for
/// this caller and this service until shortly before it ends. The key it is kept under covers the
/// caller's token itself and every setting, so one caller's token is never found by another caller's
/// request, and a changed setting never finds an old token.
async fn exchange(
    app: &App,
    rt: &ServiceRuntime,
    svc: &LiveService,
    identity: &UpstreamIdentity,
    person: Option<&Person>,
) -> Result<Exchanged, UpstreamError> {
    let (UpstreamIdentity::Known(PerCaller::TokenExchange { token_url, client_id, issuer, audience, scope }), Some(person)) =
        (identity, person)
    else {
        // `callable_as` let it through, so it is a mode for which nothing is exchanged.
        return Err(UpstreamError::NoPerson);
    };
    let Some(secret) = svc.secret.as_deref() else {
        return Err(UpstreamError::Config("its client secret has not been stored yet.".into()));
    };
    // The address is asked for first and on every call. A token that was exchanged earlier is not
    // sent either once the API has moved to where callers' tokens go.
    let address = token_address(app, token_url, issuer).await?;
    if host_and_port(&address).is_some_and(|there| host_and_port(&svc.base_url).as_ref() == Some(&there)) {
        return Err(UpstreamError::Config(
            "its token address is the address of its own API. Every caller's sign-in token is sent to the token address, and the API must never be given it."
                .into(),
        ));
    }
    let key = crate::crypto::token_hash(&format!(
        "{address}\n{client_id}\n{audience}\n{scope}\n{secret}\n{issuer}\n{}\n{}",
        person.subject,
        person.token()
    ));
    {
        let mut kept = rt.exchanged.lock().expect("no code panics while holding this lock");
        match kept.get(&key) {
            Some((t, until)) if Instant::now() < *until => return Ok(t.clone()),
            Some(_) => _ = kept.remove(&key),
            None => {}
        }
    }
    let down = |m: String| UpstreamError::IdentityUnavailable(m);
    token_address_allowed(app, &address, &[svc.base_url.as_str()])
        .await
        .map_err(|e| UpstreamError::Config(format!("its token address cannot be used: {e}.")))?;
    let mut form = vec![
        ("grant_type", "urn:ietf:params:oauth:grant-type:token-exchange"),
        ("subject_token", person.token()),
        ("subject_token_type", "urn:ietf:params:oauth:token-type:access_token"),
        ("requested_token_type", "urn:ietf:params:oauth:token-type:access_token"),
    ];
    if !audience.is_empty() {
        form.push(("audience", audience));
    }
    if !scope.is_empty() {
        form.push(("scope", scope));
    }
    let res = app
        .egress
        .client
        .post(&address)
        .basic_auth(encode(client_id), Some(encode(secret)))
        .form(&form)
        .timeout(Duration::from_secs(10))
        .send()
        .await
        .map_err(|e| down(explain(&e.without_url())))?;
    let status = res.status();
    let (body, _) = read_capped(res, 65_536).await.map_err(|e| down(explain(&e.without_url())))?;
    let v: Value = serde_json::from_slice(&body).unwrap_or_default();
    if status.is_server_error() || status.as_u16() == 429 {
        return Err(down(format!("HTTP {}", status.as_u16())));
    }
    // Nothing that exchanges tokens is at this address. That is the service's setting, which an operator corrects.
    let nothing_there = match status.as_u16() {
        300..=399 => Some("a redirect, which the gateway does not follow with a caller's token"),
        404 | 410 => Some("nothing is at that address"),
        405 => Some("that address does not take what a token endpoint takes"),
        _ => None,
    };
    if let Some(what) = nothing_there {
        return Err(UpstreamError::Config(format!(
            "its token address answered HTTP {} ({what}). Check the token address of this service.",
            status.as_u16()
        )));
    }
    // What the provider says about a refusal is text from outside: cut, cleaned and quoted before anybody reads it.
    let basic = STANDARD.encode(format!("{}:{}", encode(client_id), encode(secret)));
    let (said, why) = provider_words(&v, &[person.token(), secret, &basic]);
    if said == "invalid_client" || said == "unauthorized_client" {
        // The provider refused the gateway itself, not the caller: that is for an operator. Keycloak answers this
        // for a wrong secret and also for an audience it does not know, so its own words are passed on.
        let said = if why.is_empty() { said } else { format!("{said}: \"{why}\"") };
        return Err(UpstreamError::Config(format!(
            "the identity provider refused the gateway as a client ({said}). Check the client ID, the client secret and the audience of this service."
        )));
    }
    let Some(token) = v["access_token"].as_str().filter(|t| status.is_success() && !t.is_empty()) else {
        let why = match (said.as_str(), why.as_str()) {
            ("", _) => format!("the identity provider answered HTTP {}.", status.as_u16()),
            (e, "") => format!("the identity provider said {e}."),
            (e, d) => format!("the identity provider said {e}: \"{d}\""),
        };
        return Err(UpstreamError::Identity(why));
    };
    if v["token_type"].as_str().is_some_and(|t| !t.eq_ignore_ascii_case("bearer")) {
        return Err(UpstreamError::Identity("the identity provider issued a token that is not a bearer token.".into()));
    }
    let ttl = v["expires_in"].as_u64().unwrap_or(300);
    let got = Exchanged { key: key.clone(), token: token.into(), subject: subject_of(token) };
    let mut kept = rt.exchanged.lock().expect("no code panics while holding this lock");
    if kept.len() >= EXCHANGED_MOST {
        let now = Instant::now();
        kept.retain(|_, (_, until)| now < *until);
        if kept.len() >= EXCHANGED_MOST {
            kept.clear();
        }
    }
    // Kept until 30 seconds before it runs out, for 5 seconds at least, and never longer than it is good for.
    kept.insert(key, (got.clone(), Instant::now() + Duration::from_secs(ttl.saturating_sub(30).max(5).min(ttl))));
    Ok(got)
}

/// Where a service's callers have their tokens exchanged: the address that an operator wrote, or
/// where none is written the one that the issuer publishes in its metadata.
pub async fn token_address(app: &App, token_url: &str, issuer: &str) -> Result<String, UpstreamError> {
    if !token_url.is_empty() {
        return Ok(token_url.to_string());
    }
    let Some(meta) = app.oidc.metadata(issuer).await else {
        return Err(UpstreamError::IdentityUnavailable("the issuer's published metadata could not be read".into()));
    };
    meta["token_endpoint"]
        .as_str()
        .filter(|u| !u.is_empty())
        .map(String::from)
        .ok_or_else(|| UpstreamError::Config("no token address is set, and the issuer publishes none.".into()))
}

/// Whether the gateway may send secrets to `address`, in words where it may not: the address
/// passes the network rules, and the way there is encrypted unless it is inside the networks that
/// the operator opened. `sent` says what is sent, for the message. `Ok(true)` where it is encrypted.
pub async fn encrypted_way(app: &App, address: &str, sent: &str) -> Result<bool, String> {
    let u = app.egress.check(address).map_err(|e| e.to_string())?;
    if u.fragment().is_some() {
        return Err(
            "it contains a fragment, the part after #. That part is never sent, so it does not belong in an address the gateway calls"
                .into(),
        );
    }
    let encrypted = u.scheme() == "https";
    if !encrypted && !app.egress.inside(&u).await {
        return Err(format!(
            "it is not encrypted. {sent}, so it has to start with https://. \
             Plain http is taken only for an address inside the networks of KRONBORG_EGRESS_ALLOW"
        ));
    }
    Ok(encrypted)
}

/// Whether callers' sign-in tokens may be sent to `address`, in words where they may not. `apis`
/// are the addresses of the service's own API. `Ok(true)` where the way there is encrypted.
///
/// The address passes the network rules like every address the gateway calls. It is encrypted,
/// unless it is inside the networks that the operator opened. And it is not the API itself, in any
/// spelling: the API is given the exchanged token, and never the one the caller came with.
pub async fn token_address_allowed(app: &App, address: &str, apis: &[&str]) -> Result<bool, String> {
    let encrypted = encrypted_way(app, address, "Every caller's sign-in token and the client secret are sent there").await?;
    let there = host_and_port(address);
    if there.is_some() && apis.iter().any(|a| host_and_port(a) == there) {
        return Err("it is the address of the service's own API. Every caller's sign-in token is sent to the token address, and the API must never be given it".into());
    }
    Ok(encrypted)
}

/// The most characters of an identity provider's own words that are passed on.
const PROVIDER_WORDS_MOST: usize = 300;

/// A run of characters that is long enough to be a token or a key, whatever it is.
static TOKEN_SHAPED: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"[A-Za-z0-9_+=~-]{32,}").expect("static pattern"));

/// The error code and the description in an identity provider's refusal, made safe to show.
///
/// They are text from outside. A provider may repeat in them what it was sent, so everything in
/// `never` (the caller's token, the client secret) is taken out first, then whatever has the shape
/// of a credential, then any long run without a space. Control characters and quotation marks
/// go, and what is left is cut. The code is one of a few plain words (RFC 6749, 5.2).
fn provider_words(v: &Value, never: &[&str]) -> (String, String) {
    // The code is cleaned of what the gateway sent before anything else is done to it: a filter
    // that runs first would change a secret just enough that it is no longer found.
    let mut code = v["error"].as_str().unwrap_or_default().to_string();
    let had = !code.is_empty();
    for secret in never.iter().filter(|s| !s.is_empty()) {
        code = code.replace(secret, " ");
    }
    let code: String = code.chars().filter(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.')).take(60).collect();
    let code = TOKEN_SHAPED.replace_all(&code, "[redacted]").into_owned();
    // A code that was nothing but what the gateway sent is still a refusal, and says so.
    let code = if had && code.trim_matches(|c| matches!(c, '_' | '-' | '.')).is_empty() { "[redacted]".to_string() } else { code };
    let mut words = v["error_description"].as_str().unwrap_or_default().to_string();
    for secret in never.iter().filter(|s| !s.is_empty()) {
        words = words.replace(secret, "[redacted]");
    }
    // Characters that draw nothing or turn the direction of the text would let the words show as something else.
    words.retain(|c| !crate::signin::unseen(c));
    let words = crate::redact::Redactor::new(&[kronborg_compiler::DataClass::Credential]).text(&words);
    let words = TOKEN_SHAPED.replace_all(&words, "[redacted]");
    let words: String = words
        .chars()
        .map(|c| match c {
            c if c.is_control() => ' ',
            '"' => '\'',
            c => c,
        })
        .take(PROVIDER_WORDS_MOST)
        .collect();
    (code, words.trim().to_string())
}

/// The `sub` that a token names, exactly as the token says it, where the token is a JWT. Nothing
/// is verified: the API verifies the token. It is text from outside and is shown nowhere as it
/// is: `subject_of` is what a record and a page get.
pub(crate) fn raw_subject(token: &str) -> Option<String> {
    let payload = token.split('.').nth(1)?;
    let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(payload.trim_end_matches('=')).ok()?;
    let v: Value = serde_json::from_slice(&bytes).ok()?;
    v["sub"].as_str().map(String::from)
}

/// The `sub` that a token names, for the record and for a page: cleaned like every text from
/// outside that is shown (`signin::shown`) and cut short. A subject of nothing that draws is none.
pub(crate) fn subject_of(token: &str) -> Option<String> {
    raw_subject(token).map(|s| crate::signin::shown(&s, 200)).filter(|s| !s.is_empty())
}

async fn client_token(
    egress: &Egress,
    rt: &ServiceRuntime,
    url: &str,
    id: &str,
    scope: &str,
    secret: &str,
) -> Result<String, UpstreamError> {
    // The key covers every input, so a changed setting never reuses an old token.
    let key = crate::crypto::token_hash(&format!("{url}\n{id}\n{scope}\n{secret}"));
    let mut cached = rt.token.lock().await;
    if let Some((k, t, until)) = &*cached
        && *k == key
        && Instant::now() < *until
    {
        return Ok(t.clone());
    }
    let fail = |m: String| UpstreamError::Config(format!("the token endpoint did not issue a token ({m})."));
    egress.check(url).map_err(|e| fail(e.to_string()))?;
    let mut form = vec![("grant_type", "client_credentials")];
    if !scope.is_empty() {
        form.push(("scope", scope));
    }
    let res = egress
        .client
        .post(url)
        .basic_auth(encode(id), Some(encode(secret)))
        .form(&form)
        .timeout(Duration::from_secs(10))
        .send()
        .await
        .map_err(|e| fail(explain(&e.without_url())))?;
    let status = res.status();
    let (body, _) = read_capped(res, 65_536).await.map_err(|e| fail(explain(&e.without_url())))?;
    let v: Value = serde_json::from_slice(&body).unwrap_or_default();
    let token = v["access_token"].as_str().filter(|_| status.is_success()).ok_or_else(|| fail(format!("HTTP {status}")))?;
    let ttl = v["expires_in"].as_u64().unwrap_or(300);
    *cached = Some((key, token.into(), Instant::now() + Duration::from_secs(ttl.saturating_sub(30).max(5))));
    Ok(token.into())
}

async fn http_call(
    app: &App,
    rt: &ServiceRuntime,
    svc: &LiveService,
    tool: &Tool,
    args: &Map<String, Value>,
    traceparent: &str,
    as_caller: Option<&AsCaller>,
) -> Result<Reply, UpstreamError> {
    let Binding::Http { method, path, params, body } = &tool.binding else { unreachable!("checked by the caller") };
    let url = build_url(&svc.base_url, path, params, args)?;
    app.egress.check(url.as_str()).map_err(|e| UpstreamError::Config(e.to_string()))?;
    let method = Method::from_bytes(method.as_bytes()).map_err(|e| UpstreamError::Config(e.to_string()))?;
    let mut headers = HeaderMap::new();
    for p in params.iter().filter(|p| p.location == Location::Header) {
        if let Some(v) = args.get(&p.arg).filter(|v| !v.is_null()) {
            let name = HeaderName::try_from(&p.wire).map_err(|e| UpstreamError::Config(e.to_string()))?;
            let value = HeaderValue::from_str(&simple(v, p.explode))
                .map_err(|_| UpstreamError::Arguments(format!("{} contains characters a header cannot carry.", p.arg)))?;
            headers.insert(name, value);
        }
    }
    headers.insert("accept", HeaderValue::from_static("application/json, text/*;q=0.8, */*;q=0.5"));
    if let Ok(v) = HeaderValue::from_str(traceparent) {
        headers.insert("traceparent", v);
    }
    if !tool.idempotent {
        // Lets upstreams that support it drop a duplicate.
        let k = uuid::Uuid::new_v4().to_string();
        headers.insert("idempotency-key", HeaderValue::from_str(&k).expect("a UUID is a valid header"));
    }
    let attempts = if tool.idempotent { svc.service.settings.retries + 1 } else { 1 };
    let mut attempt = 1;
    loop {
        let mut req = app.egress.client.request(method.clone(), url.clone()).headers(headers.clone());
        if let (Some(ct), Some(b)) = (body, args.get("body")) {
            req = match ct.as_str() {
                "application/x-www-form-urlencoded" => {
                    let mut pairs = vec![];
                    for (k, v) in b.as_object().into_iter().flatten() {
                        match v {
                            Value::Null => {}
                            Value::Array(a) => pairs.extend(a.iter().map(|x| (k.clone(), scalar(x)))),
                            _ => pairs.push((k.clone(), scalar(v))),
                        }
                    }
                    req.form(&pairs)
                }
                "text/plain" => req.header("content-type", "text/plain; charset=utf-8").body(scalar(b)),
                ct => req.header("content-type", ct).body(b.to_string()),
            };
        }
        req = match as_caller {
            // The caller's own token and nothing else: the stored secret is the client secret, which the API never sees.
            Some(t) => {
                let mut v = HeaderValue::from_str(&format!("Bearer {}", t.token()))
                    .map_err(|_| UpstreamError::Identity("the token for this caller is one that a header cannot carry.".into()))?;
                v.set_sensitive(true);
                req.header("authorization", v)
            }
            None => authorize(&app.egress, rt, &svc.service.auth, svc.secret.as_deref(), req).await?,
        };
        let again = attempt < attempts;
        match req.send().await {
            Ok(res) if again && matches!(res.status().as_u16(), 429 | 502 | 503 | 504) => {}
            Ok(res) => {
                match as_caller.filter(|_| res.status().as_u16() == 401) {
                    // The API no longer takes this token. The next call asks the identity provider again.
                    Some(AsCaller::Exchanged(t)) => _ = rt.exchanged.lock().expect("no code panics while holding this lock").remove(&t.key),
                    // The next call renews the connection's token first.
                    Some(AsCaller::Connected(c)) => crate::connections::refused_by_api(app, c).await,
                    None => {}
                }
                let mut r = reply(res, svc.service.settings.max_response_bytes).await?;
                r.acted_as = as_caller.and_then(AsCaller::subject);
                return Ok(r);
            }
            Err(_) if again => {}
            Err(e) => return Err(UpstreamError::Unreachable(explain(&e.without_url()))),
        }
        let jitter: f64 = rand::random();
        tokio::time::sleep(Duration::from_millis((100.0 * f64::from(1 << attempt.min(5)) * (0.5 + jitter)) as u64)).await;
        attempt += 1;
    }
}

async fn reply(res: reqwest::Response, limit: usize) -> Result<Reply, UpstreamError> {
    let status = res.status();
    let mime = res
        .headers()
        .get("content-type")
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default()
        .split(';')
        .next()
        .unwrap_or_default()
        .trim()
        .to_lowercase();
    if status.is_redirection() {
        let mut r =
            Reply::text(format!("The service answered HTTP {} with a redirect, which the gateway does not follow.", status.as_u16()));
        (r.is_error, r.status) = (true, Some(status.as_u16()));
        return Ok(r);
    }
    let (body, cut) = read_capped(res, limit).await.map_err(|e| UpstreamError::Unreachable(explain(&e.without_url())))?;
    if cut {
        return Err(UpstreamError::TooLarge(limit));
    }
    let json: Option<Value> = if mime.contains("json") || mime.is_empty() { serde_json::from_slice(&body).ok() } else { None };
    let mut r = if let Some(v) = json {
        Reply { structured: Some(v), ..Default::default() }
    } else if body.is_empty() {
        Reply::text(format!("HTTP {}, no content.", status.as_u16()))
    } else if mime.starts_with("image/") || mime.starts_with("audio/") {
        let kind = mime.split('/').next().unwrap_or("image");
        Reply { content: vec![json!({ "type": kind, "data": STANDARD.encode(&body), "mimeType": mime })], ..Default::default() }
    } else {
        match std::str::from_utf8(&body) {
            Ok(s) => Reply::text(s),
            Err(_) => Reply::text(format!("The service returned {} bytes of {mime}, which is not text.", body.len())),
        }
    };
    if !status.is_success() {
        r.content.insert(0, json!({ "type": "text", "text": format!("The service answered HTTP {}.", status.as_u16()) }));
        r.is_error = true;
    }
    (r.status, r.bytes) = (Some(status.as_u16()), body.len());
    Ok(r)
}

/// Downloads an API definition. If `url` is a bare API address, looks in the usual places.
pub async fn fetch_definition(app: &App, url: &str, creds: Option<(&UpstreamAuth, &str, &str)>) -> anyhow::Result<(String, String)> {
    const USUAL: &[&str] = &[
        "/openapi.json",
        "/openapi.yaml",
        "/v3/api-docs",
        "/swagger.json",
        "/swagger/v1/swagger.json",
        "/api-docs",
        "/api/openapi.json",
        "/docs/openapi.json",
        "/.well-known/openapi.json",
    ];
    let base = url.trim_end_matches('/');
    let mut last = anyhow::anyhow!("nothing was found");
    let candidates = std::iter::once(url.to_string()).chain(USUAL.iter().map(|p| format!("{base}{p}")));
    for (i, candidate) in candidates.enumerate() {
        app.egress.check(&candidate)?;
        let mut req = app.egress.client.get(&candidate).timeout(Duration::from_secs(20));
        // The credential goes only to the origin it was stored for.
        if let Some((auth, secret, bound)) = creds
            && origin(&candidate).as_deref() == Some(bound)
        {
            req = authorize(&app.egress, &ServiceRuntime::default(), auth, Some(secret), req).await?;
        }
        let res = match req.send().await {
            Ok(r) => r,
            // If the host cannot be reached at all, the other paths will not help.
            Err(e) => anyhow::bail!("{}", explain(&e.without_url())),
        };
        let status = res.status();
        if !status.is_success() {
            if i == 0 {
                last = anyhow::anyhow!("{candidate} answered HTTP {status}, and no definition was found in the usual places");
            }
            continue;
        }
        let (body, cut) = read_capped(res, 32 << 20).await?;
        anyhow::ensure!(!cut, "the definition is over 32 MiB");
        let text = String::from_utf8(body).unwrap_or_default();
        match kronborg_compiler::compile(&text) {
            Ok(_) => return Ok((candidate, text)),
            Err(e) if i == 0 => {
                last = anyhow::anyhow!("{candidate} is not an API definition ({e}), and none was found in the usual places")
            }
            Err(_) => {}
        }
    }
    Err(last)
}

// ---------- MCP ----------

struct Rpc<'a> {
    app: &'a App,
    rt: &'a ServiceRuntime,
    base_url: &'a str,
    auth: &'a UpstreamAuth,
    secret: Option<&'a str>,
    /// The token of one connected account. With it, the request carries this token and nothing
    /// else: the service's own credential is not sent.
    bearer: Option<&'a str>,
    /// Where the session with the server is kept: the service's, or one connection's.
    session: &'a Mutex<Option<McpSession>>,
    limit: usize,
}

struct RpcReply {
    status: u16,
    session: Option<String>,
    body: Option<Value>,
    /// What the server's refusal says a bearer token lacks (`WWW-Authenticate`).
    challenge: Option<String>,
}

/// Header values outside printable ASCII travel as `=?base64?...?=`.
pub fn header_value(s: &str) -> String {
    let plain = s.bytes().all(|b| (0x20..0x7f).contains(&b)) && s.trim() == s && !(s.starts_with("=?base64?") && s.ends_with("?="));
    if plain && !s.is_empty() { s.into() } else { format!("=?base64?{}?=", STANDARD.encode(s)) }
}

impl Rpc<'_> {
    async fn post(&self, session: &McpSession, body: Value, extra: &[(String, String)]) -> Result<RpcReply, UpstreamError> {
        self.app.egress.check(self.base_url).map_err(|e| UpstreamError::Config(e.to_string()))?;
        let mut req = self
            .app
            .egress
            .client
            .post(self.base_url)
            .header("content-type", "application/json")
            .header("accept", "application/json, text/event-stream");
        if body["method"] != "initialize" {
            req = req.header("mcp-protocol-version", &session.version);
        }
        if let Some(id) = &session.id {
            req = req.header("mcp-session-id", id);
        }
        for (k, v) in extra {
            req = req.header(k, v);
        }
        req = match self.bearer {
            Some(token) => {
                let mut v = HeaderValue::from_str(&format!("Bearer {token}"))
                    .map_err(|_| UpstreamError::Identity("the token of the connected account is one that a header cannot carry.".into()))?;
                v.set_sensitive(true);
                req.header("authorization", v)
            }
            None => authorize(&self.app.egress, self.rt, self.auth, self.secret, req).await?,
        };
        let want = body.get("id").cloned();
        let mut res = req.body(body.to_string()).send().await.map_err(|e| UpstreamError::Unreachable(explain(&e.without_url())))?;
        let status = res.status().as_u16();
        let get = |k: &str| res.headers().get(k).and_then(|v| v.to_str().ok()).map(String::from);
        let session = get("mcp-session-id");
        let challenge = get("www-authenticate");
        let sse = get("content-type").is_some_and(|c| c.starts_with("text/event-stream"));
        let broken = |e: reqwest::Error| UpstreamError::Unreachable(explain(&e.without_url()));
        if !sse {
            let (b, cut) = read_capped(res, self.limit).await.map_err(broken)?;
            if cut {
                return Err(UpstreamError::TooLarge(self.limit));
            }
            return Ok(RpcReply { status, session, body: serde_json::from_slice(&b).ok(), challenge });
        }
        // The stream may carry notifications first. Stop at the response to this request.
        let (mut buf, mut total) = (Vec::<u8>::new(), 0);
        while let Some(chunk) = res.chunk().await.map_err(broken)? {
            total += chunk.len();
            if total > self.limit {
                return Err(UpstreamError::TooLarge(self.limit));
            }
            buf.extend(chunk.iter().filter(|b| **b != b'\r'));
            while let Some(end) = buf.windows(2).position(|w| w == b"\n\n") {
                let event: Vec<u8> = buf.drain(..end + 2).collect();
                let data: Vec<String> = String::from_utf8_lossy(&event)
                    .lines()
                    .filter_map(|l| l.strip_prefix("data:").map(|d| d.strip_prefix(' ').unwrap_or(d).to_string()))
                    .collect();
                if let Ok(v) = serde_json::from_str::<Value>(&data.join("\n"))
                    && v.get("id") == want.as_ref()
                    && (v.get("result").is_some() || v.get("error").is_some())
                {
                    return Ok(RpcReply { status, session, body: Some(v), challenge });
                }
            }
        }
        Ok(RpcReply { status, session, body: None, challenge })
    }

    /// Tries the stateless protocol first and falls back to the `initialize` handshake.
    async fn connect(&self) -> Result<(McpSession, Value), UpstreamError> {
        let mut s = McpSession { version: MODERN.into(), id: None, base_url: self.base_url.into() };
        let r = self.post(&s, envelope("server/discover", json!({})), &[("mcp-method".into(), "server/discover".into())]).await?;
        if let Some(result) = r.body.as_ref().and_then(|b| b.get("result"))
            && result["supportedVersions"].as_array().is_some_and(|v| v.contains(&MODERN.into()))
        {
            return Ok((s, result.pointer("/_meta/io.modelcontextprotocol~1serverInfo").cloned().unwrap_or_default()));
        }
        if matches!(r.status, 401 | 403) {
            return Err(match self.bearer {
                None => UpstreamError::Config(format!("the MCP server answered HTTP {}. Check the credential.", r.status)),
                Some(_) => {
                    self.turned_away(&r).unwrap_or_else(|| rpc_result(r.body, r.status).err().unwrap_or(UpstreamError::AccountRefused))
                }
            });
        }
        let init = json!({ "jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {
            "protocolVersion": LEGACY[0], "capabilities": {}, "clientInfo": client_info() } });
        let r = self.post(&s, init, &[]).await?;
        if let Some(refusal) = self.turned_away(&r) {
            return Err(refusal);
        }
        let result = rpc_result(r.body, r.status)?;
        s.version = result["protocolVersion"].as_str().unwrap_or(LEGACY[0]).into();
        s.id = r.session;
        self.post(&s, json!({ "jsonrpc": "2.0", "method": "notifications/initialized" }), &[]).await?;
        Ok((s, result["serverInfo"].clone()))
    }

    async fn request(
        &self,
        method: &str,
        params: Value,
        name: Option<&str>,
        mirrored: &[(String, String)],
    ) -> Result<Value, UpstreamError> {
        for fresh in [false, true] {
            let session = {
                let mut slot = self.session.lock().await;
                match &*slot {
                    Some(s) if !fresh && s.base_url == self.base_url => s.clone(),
                    _ => {
                        let s = self.connect().await?.0;
                        *slot = Some(s.clone());
                        s
                    }
                }
            };
            let modern = session.version == MODERN;
            let (body, headers) = if modern {
                let mut h = vec![("mcp-method".to_string(), method.to_string())];
                h.extend(name.map(|n| ("mcp-name".to_string(), header_value(n))));
                h.extend_from_slice(mirrored);
                (envelope(method, params.clone()), h)
            } else {
                (json!({ "jsonrpc": "2.0", "id": 2, "method": method, "params": params }), vec![])
            };
            let r = self.post(&session, body, &headers).await?;
            // 404 with a session id means the session ended before the request was handled.
            if r.status == 404 && session.id.is_some() && !fresh {
                continue;
            }
            if let Some(refusal) = self.turned_away(&r) {
                return Err(refusal);
            }
            return rpc_result(r.body, r.status);
        }
        Err(UpstreamError::Unreachable("the MCP session could not be re-established".into()))
    }

    /// What it means for this request that the server answered 401 or 403: for the credential
    /// that the gateway holds, or for the caller's own connected account.
    fn turned_away(&self, r: &RpcReply) -> Option<UpstreamError> {
        match self.bearer {
            None => turned_away(r.status, r.body.as_ref()),
            Some(_) => own_account_turned_away(r.status, r.body.as_ref(), r.challenge.as_deref()),
        }
    }
}

fn client_info() -> Value {
    json!({ "name": "kronborg", "version": env!("CARGO_PKG_VERSION") })
}

fn envelope(method: &str, mut params: Value) -> Value {
    let meta = params.get("_meta").cloned().unwrap_or(json!({}));
    params["_meta"] = meta;
    params["_meta"]["io.modelcontextprotocol/protocolVersion"] = MODERN.into();
    params["_meta"]["io.modelcontextprotocol/clientInfo"] = client_info();
    params["_meta"]["io.modelcontextprotocol/clientCapabilities"] = json!({});
    json!({ "jsonrpc": "2.0", "id": 2, "method": method, "params": params })
}

/// What it means for a call that an MCP server answered 401 or 403. A server that turns a request
/// away like this says so in HTTP, and not as a JSON-RPC error with words of its own. Without
/// this, the caller would be told of an error and no reason.
fn turned_away(status: u16, body: Option<&Value>) -> Option<UpstreamError> {
    let said = body.and_then(|b| b.pointer("/error/message")).and_then(Value::as_str).is_some_and(|m| !m.trim().is_empty());
    match status {
        401 => Some(UpstreamError::Config(
            "the MCP server answered HTTP 401. It no longer accepts the credential that the gateway holds for it, which may have run out. \
             An operator has to store a new one, and calling again will not help until then."
                .into(),
        )),
        403 if !said => {
            Some(UpstreamError::Rpc("HTTP 403. The account that the gateway uses at this server is not allowed to do this.".into()))
        }
        _ => None,
    }
}

/// The same for a request that carried the token of the caller's own connected account. A 401
/// says that the server does not take the token: the gateway renews it and asks once more, so
/// this is no sentence yet. A 403 says that the account is signed in and may not do this, and
/// where the server names a scope that is missing, the caller is told which.
fn own_account_turned_away(status: u16, body: Option<&Value>, challenge: Option<&str>) -> Option<UpstreamError> {
    match status {
        401 => Some(UpstreamError::AccountRefused),
        403 => {
            let asked = challenge.map(crate::discovery::challenge).unwrap_or_default();
            let said = body.and_then(|b| b.pointer("/error/message")).and_then(Value::as_str).map(|m| crate::signin::shown(m, 300));
            let mut words = "HTTP 403. Your own account at this server is not allowed to do this.".to_string();
            if asked.error.as_deref() == Some("insufficient_scope") {
                words.push_str(" The server says that the connection lacks a permission");
                if let Some(scope) = asked.scope.filter(|s| !s.is_empty()) {
                    words.push_str(&format!(" (scope {scope})"));
                }
                words.push_str(". If you were asked for fewer permissions than this tool needs when you connected, an administrator has to add the scope to the service, and you connect again.");
            }
            if let Some(said) = said.filter(|s| !s.is_empty()) {
                words.push_str(&format!(" The server's own words: {said}"));
            }
            Some(UpstreamError::Rpc(words))
        }
        _ => None,
    }
}

fn rpc_result(body: Option<Value>, status: u16) -> Result<Value, UpstreamError> {
    let mut body = body.ok_or_else(|| UpstreamError::Rpc(format!("HTTP {status} without a JSON-RPC reply")))?;
    if let Some(e) = body.get("error") {
        // Its own words where it has any, without what cannot be seen in them. Some servers put one word there and no object.
        let words = e["message"].as_str().or_else(|| e.as_str()).map(|m| crate::signin::shown(m, 500)).filter(|m| !m.is_empty());
        return Err(UpstreamError::Rpc(match words {
            Some(words) => words,
            // The status says something only where it is not the one of an answer that arrived as it should.
            None if (200..300).contains(&status) => "it gave no reason".into(),
            None => format!("HTTP {status}, and it gave no reason"),
        }));
    }
    body.get_mut("result").map(Value::take).ok_or_else(|| UpstreamError::Rpc(format!("HTTP {status} without a result")))
}

/// Collects `x-mcp-header` parameters. Only properties reachable through `properties` count.
fn mirrored(schema: &Value, args: &Value, out: &mut Vec<(String, String)>) {
    for (k, p) in schema.get("properties").and_then(Value::as_object).into_iter().flatten() {
        let Some(v) = args.get(k).filter(|v| !v.is_null()) else { continue };
        if let Some(h) = p.get("x-mcp-header").and_then(Value::as_str) {
            out.push((format!("mcp-param-{h}"), header_value(&scalar(v))));
        }
        mirrored(p, v, out);
    }
}

#[allow(clippy::too_many_arguments)]
async fn mcp_call(
    app: &App,
    rt: &ServiceRuntime,
    svc: &LiveService,
    tool: &Tool,
    name: &str,
    args: &Map<String, Value>,
    traceparent: &str,
    account: Option<&crate::connections::Connected>,
) -> Result<Reply, UpstreamError> {
    let limit = svc.service.settings.max_response_bytes;
    // A connected account has a session of its own at the server, and never the one that another account opened.
    let own = account.map(|a| rt.own_session(&a.id));
    let rpc = Rpc {
        app,
        rt,
        base_url: &svc.base_url,
        auth: &svc.service.auth,
        secret: svc.secret.as_deref(),
        bearer: account.map(|a| &*a.token),
        session: own.as_deref().unwrap_or(&rt.session),
        limit,
    };
    let args = Value::Object(args.clone());
    let mut headers = vec![];
    mirrored(&tool.input_schema, &args, &mut headers);
    let params = json!({ "name": name, "arguments": args, "_meta": { "traceparent": traceparent } });
    let mut r = rpc.request("tools/call", params, Some(name), &headers).await?;
    if r["resultType"].as_str().is_some_and(|t| t != "complete") {
        return Err(UpstreamError::Rpc("it asked for interactive input, which this gateway does not relay yet".into()));
    }
    let bytes = r.to_string().len();
    Ok(Reply {
        content: match r["content"].take() {
            Value::Array(a) => a,
            _ => vec![],
        },
        structured: r.get_mut("structuredContent").map(Value::take).filter(|v| !v.is_null()),
        is_error: r["isError"].as_bool().unwrap_or(false),
        status: None,
        bytes,
        acted_as: account.and_then(|a| a.subject.clone()),
    })
}

/// Lists an upstream MCP server's tools. Returns its `serverInfo` and the tools.
///
/// With `bearer`, the list is asked for with that token and nothing else: the token of the
/// reading account, at a server where people sign in.
pub async fn fetch_tools(
    app: &App,
    base_url: &str,
    auth: &UpstreamAuth,
    secret: Option<&str>,
    bearer: Option<&str>,
) -> Result<(Value, Vec<Value>), UpstreamError> {
    let rt = ServiceRuntime::default();
    let rpc = Rpc { app, rt: &rt, base_url, auth, secret, bearer, session: &rt.session, limit: 32 << 20 };
    let work = async {
        let (session, info) = rpc.connect().await?;
        *rt.session.lock().await = Some(session);
        let (mut tools, mut cursor) = (vec![], Value::Null);
        for _ in 0..100 {
            let params = if cursor.is_null() { json!({}) } else { json!({ "cursor": cursor }) };
            let mut r = rpc.request("tools/list", params, None, &[]).await?;
            if let Value::Array(a) = r["tools"].take() {
                tools.extend(a);
            }
            cursor = r["nextCursor"].take();
            if cursor.is_null() {
                break;
            }
        }
        Ok((info, tools))
    };
    tokio::time::timeout(Duration::from_secs(30), work).await.unwrap_or(Err(UpstreamError::Timeout(30_000)))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn p(arg: &str, location: Location, style: &str, explode: bool) -> ParamBinding {
        ParamBinding { arg: arg.into(), wire: arg.into(), location, style: style.into(), explode }
    }
    fn url(path: &str, params: &[ParamBinding], args: Value) -> Result<String, UpstreamError> {
        build_url("https://api.test/v1", path, params, args.as_object().unwrap()).map(|u| u.to_string())
    }

    #[test]
    fn path_arguments_cannot_escape() {
        let ps = [p("id", Location::Path, "simple", false)];
        for (v, want) in [
            ("a/../../admin", "https://api.test/v1/x/a%2F..%2F..%2Fadmin"),
            ("a?b#c", "https://api.test/v1/x/a%3Fb%23c"),
            ("%2e%2e", "https://api.test/v1/x/%252e%252e"),
            ("@evil.test", "https://api.test/v1/x/%40evil.test"),
        ] {
            assert_eq!(url("/x/{id}", &ps, json!({ "id": v })).unwrap(), want);
        }
        for v in ["..", ".", ""] {
            assert!(url("/x/{id}", &ps, json!({ "id": v })).is_err());
        }
    }

    #[test]
    fn query_styles() {
        let q = |s: &str, e, v: Value| {
            url("/s", &[p("q", Location::Query, s, e)], json!({ "q": v })).unwrap().split_once('?').unwrap().1.to_string()
        };
        assert_eq!(q("form", true, json!(["a", "b"])), "q=a&q=b");
        assert_eq!(q("form", false, json!(["a", "b"])), "q=a%2Cb");
        assert_eq!(q("pipeDelimited", false, json!(["a", "b"])), "q=a%7Cb");
        assert_eq!(q("deepObject", true, json!({ "x": 1, "y": true })), "q%5Bx%5D=1&q%5By%5D=true");
        assert_eq!(q("json", false, json!({ "x": 1 })), "q=%7B%22x%22%3A1%7D");
        assert_eq!(q("form", true, json!("a&b=c")), "q=a%26b%3Dc");
    }

    #[test]
    fn header_values_follow_the_spec_examples() {
        assert_eq!(header_value("us-west1"), "us-west1");
        assert_eq!(header_value("Hello, 世界"), "=?base64?SGVsbG8sIOS4lueVjA==?=");
        assert_eq!(header_value(" padded "), "=?base64?IHBhZGRlZCA=?=");
        assert_eq!(header_value("=?base64?literal?="), "=?base64?PT9iYXNlNjQ/bGl0ZXJhbD89?=");
    }
}
