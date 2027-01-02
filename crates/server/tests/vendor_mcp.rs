//! The gateway in front of a vendor's own MCP server where each person signs in with their own
//! account: registration from what the server says about signing in, the reading account, whose
//! account a call goes out with, renewal after a refusal, and what happens when the server names
//! other sign-in addresses.

mod common;

use aws_lc_rs::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair};
use axum::body::Bytes;
use axum::extract::{Form, Query, State};
use axum::http::{HeaderMap, Method, StatusCode, Uri, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{any, get, post};
use axum::{Json, Router};
use base64::Engine;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use common::*;
use jsonwebtoken::{Algorithm, EncodingKey, Header, encode, jwk::Jwk};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};

const SESSION: &str = "__Host-kronborg_session";
const CONSOLE: &str = "kronborg-console";
const CONSOLE_SECRET: &str = "s3cret-of-the-console";
/// The gateway's client at the vendor's sign-in service.
const CLIENT: &str = "kronborg-at-desk";
const SECRET: &str = "s3cret-of-the-desk-client";

fn fresh(prefix: &str) -> String {
    format!("{prefix}-{}", uuid::Uuid::new_v4().simple())
}

// ---------- The company's identity provider ----------

/// What the company's provider knows. It signs people in to the console, and it issues the tokens
/// their clients call the gateway with.
#[derive(Default)]
struct CompanyKnows {
    /// Who is at the browser that comes to the provider next.
    subject: String,
    /// Groups by person. A person without an entry has none, and so no console role.
    groups: HashMap<String, Vec<String>>,
    /// Code to nonce, PKCE challenge, redirect address and person.
    codes: HashMap<String, (String, String, String, String)>,
}

#[derive(Clone)]
struct Company {
    url: String,
    key: Arc<EncodingKey>,
    knows: Arc<Mutex<CompanyKnows>>,
}

impl Company {
    fn signed(&self, claims: Value) -> String {
        let mut h = Header::new(Algorithm::ES256);
        h.kid = Some("k1".into());
        encode(&h, &claims, &self.key).unwrap()
    }

    /// The access token that a person's client calls the MCP server `ops` with.
    fn caller(&self, g: &Gateway, subject: &str) -> String {
        let now = chrono::Utc::now().timestamp();
        self.signed(json!({ "iss": self.url, "sub": subject, "aud": format!("{}/mcp/ops", g.url), "exp": now + 300, "nbf": now - 5,
                            "scope": "openid mcp:tools", "jti": fresh("t") }))
    }

    fn groups(&self, subject: &str, groups: &[&str]) {
        self.knows.lock().unwrap().groups.insert(subject.into(), groups.iter().map(|g| g.to_string()).collect());
    }
}

async fn company_authorize(State(c): State<Company>, Query(q): Query<HashMap<String, String>>) -> Response {
    let code = fresh("code");
    {
        let mut k = c.knows.lock().unwrap();
        let subject = k.subject.clone();
        k.codes.insert(code.clone(), (q["nonce"].clone(), q["code_challenge"].clone(), q["redirect_uri"].clone(), subject));
    }
    let mut to = url::Url::parse(&q["redirect_uri"]).unwrap();
    to.query_pairs_mut().append_pair("code", &code).append_pair("state", &q["state"]).append_pair("iss", &c.url);
    (StatusCode::FOUND, [(header::LOCATION, to.to_string())]).into_response()
}

async fn company_token(State(c): State<Company>, Form(f): Form<HashMap<String, String>>) -> Response {
    let no = || (StatusCode::BAD_REQUEST, Json(json!({ "error": "invalid_grant" }))).into_response();
    let Some((nonce, challenge, redirect, subject)) = c.knows.lock().unwrap().codes.remove(&f["code"]) else { return no() };
    if URL_SAFE_NO_PAD.encode(Sha256::digest(f["code_verifier"].as_bytes())) != challenge || f["redirect_uri"] != redirect {
        return no();
    }
    let groups = c.knows.lock().unwrap().groups.get(&subject).cloned().unwrap_or_default();
    let now = chrono::Utc::now().timestamp();
    let mut claims =
        json!({ "iss": c.url, "sub": subject, "aud": CONSOLE, "exp": now + 300, "iat": now, "groups": groups, "nonce": nonce });
    // The provider says what some people are called: those whose subject begins with "named-".
    if let Some(first) = subject.strip_prefix("named-") {
        claims["name"] = format!("{}{} Example", first[..1].to_uppercase(), &first[1..]).into();
    }
    let id = c.signed(claims);
    Json(json!({ "access_token": fresh("console-access"), "token_type": "Bearer", "expires_in": 300, "id_token": id })).into_response()
}

async fn company() -> Company {
    let der = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &aws_lc_rs::rand::SystemRandom::new()).unwrap();
    let key = EncodingKey::from_ec_der(der.as_ref());
    let mut jwk = Jwk::from_encoding_key(&key, Algorithm::ES256).unwrap();
    jwk.common.key_id = Some("k1".into());
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", l.local_addr().unwrap());
    let meta = json!({
        "issuer": url, "jwks_uri": format!("{url}/keys"), "authorization_endpoint": format!("{url}/authorize"), "token_endpoint": format!("{url}/token"),
        "token_endpoint_auth_methods_supported": ["client_secret_basic"], "code_challenge_methods_supported": ["S256"],
    });
    let c = Company { url, key: Arc::new(key), knows: Arc::default() };
    let r = Router::new()
        .route("/.well-known/openid-configuration", get(move || async move { Json(meta) }))
        .route("/keys", get(move || async move { Json(json!({ "keys": [jwk] })) }))
        .route("/authorize", get(company_authorize))
        .route("/token", post(company_token))
        .with_state(c.clone());
    tokio::spawn(async move { axum::serve(l, r).await.unwrap() });
    c
}

// ---------- The vendor "Desk": an MCP server, and the sign-in service it names ----------

#[derive(Default)]
struct DeskKnows {
    /// The account that the person at the browser is signed in to at Desk.
    account: String,
    /// The account that the person types where Desk has them sign in though the browser is signed
    /// in, because the request asked for that. Empty: they type the one they are signed in to.
    types: String,
    /// Code to PKCE challenge, redirect address, account and the server the token was asked for.
    codes: HashMap<String, (String, String, String, String)>,
    /// The access tokens and refresh tokens that are good, each to its account.
    access: HashMap<String, String>,
    refresh: HashMap<String, String>,
    revoked: Vec<String>,
    /// What came to the sign-in address, and to the token address with its Authorization header.
    asked: Vec<HashMap<String, String>>,
    forms: Vec<HashMap<String, String>>,
    issued: u64,
    /// The sign-in service does not name itself in its answer to the browser, though it says it does.
    silent: bool,
    /// The sign-in service now names the addresses of another place for signing in and for tokens.
    moved: bool,
    /// What the MCP server publishes about itself in place of the usual document. `null` is no document.
    about: Option<Value>,
    /// What is changed in the document that the sign-in service publishes about itself.
    says: Value,
    /// The MCP server is of the era that keeps sessions.
    sessions: bool,
    /// The MCP server takes no token, whatever the sign-in service issued.
    deaf: bool,
    /// The MCP server takes this long to answer, in milliseconds.
    slow: u64,
    /// Session to the account whose token opened it, and requests that came with another account's session.
    opened: HashMap<String, String>,
    crossed: u32,
    /// The text of the tool that closes a ticket.
    description: String,
    /// The server also has a tool that reopens a ticket, with this text, and one that it marks
    /// destructive itself. Empty: it has neither.
    reopens: String,
    /// Tool calls that ran, and who listed the tools: each with the account the server saw.
    calls: Vec<(String, String)>,
    listed: Vec<String>,
    /// Every request to the MCP server as it came: its method, its headers and its body.
    carried: Vec<String>,
    /// Everything that arrived at the other place.
    elsewhere: Vec<String>,
    /// One grant for an account and this client, as many sign-in services keep it: a token that
    /// is handed back takes every other token of its account with it.
    one_grant: bool,
    /// The tokens say nothing about the account: a word of chance.
    opaque: bool,
}

#[derive(Clone)]
struct Desk {
    /// The address of the MCP server, and the host it is at.
    mcp: String,
    host: String,
    /// The sign-in service, as it names itself.
    id: String,
    /// A place that nothing may ask while no reviewer approved it.
    elsewhere: String,
    knows: Arc<Mutex<DeskKnows>>,
}

impl Desk {
    fn set(&self, change: impl FnOnce(&mut DeskKnows)) {
        change(&mut self.knows.lock().unwrap());
    }
    fn calls(&self) -> Vec<(String, String)> {
        self.knows.lock().unwrap().calls.clone()
    }
    fn forms(&self, grant: &str) -> Vec<HashMap<String, String>> {
        self.knows.lock().unwrap().forms.iter().filter(|f| f.get("grant_type").map(String::as_str) == Some(grant)).cloned().collect()
    }
    fn elsewhere(&self) -> Vec<String> {
        self.knows.lock().unwrap().elsewhere.clone()
    }
    /// The access tokens that are good for `account` now.
    fn tokens_of(&self, account: &str) -> Vec<String> {
        self.knows.lock().unwrap().access.iter().filter(|(_, a)| *a == account).map(|(t, _)| t.clone()).collect()
    }
    /// Whether the server holds no token of `account` any more. Handing tokens back goes on after
    /// the request that ended a connection, and after the record of its end, so this waits for it.
    async fn handed_back(&self, account: &str) -> bool {
        for _ in 0..100 {
            if self.tokens_of(account).is_empty() {
                return true;
            }
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
        false
    }
    /// The access token of `account` runs out at the server. The gateway is not told.
    fn run_out(&self, account: &str) {
        self.set(|k| k.access.retain(|_, a| a != account));
    }
    /// Every token that the sign-in service ever gave out or took back.
    fn tokens(&self) -> Vec<String> {
        let k = self.knows.lock().unwrap();
        k.access.keys().chain(k.refresh.keys()).chain(k.revoked.iter()).cloned().collect()
    }
}

/// An access token as Desk issues it. It is shaped like a JWT and names the account, so that the record can say who the server saw.
fn desk_access(account: &str, n: u64) -> String {
    let part = |v: Value| URL_SAFE_NO_PAD.encode(v.to_string());
    format!("{}.{}.made-by-desk", part(json!({ "alg": "none" })), part(json!({ "sub": format!("acct-{account}"), "n": n })))
}

async fn desk_authorize(State(d): State<Desk>, Query(q): Query<HashMap<String, String>>) -> Response {
    let mut k = d.knows.lock().unwrap();
    k.asked.push(q.clone());
    let code = fresh("dc");
    // Asked to have the person sign in, Desk does, whoever the browser is signed in as (OpenID Connect, `prompt=login`).
    let again = q.get("prompt").map(String::as_str) == Some("login") && !k.types.is_empty();
    let account = if again { k.types.clone() } else { k.account.clone() };
    let resource = q.get("resource").cloned().unwrap_or_default();
    k.codes.insert(code.clone(), (q.get("code_challenge").cloned().unwrap_or_default(), q["redirect_uri"].clone(), account, resource));
    let mut to = url::Url::parse(&q["redirect_uri"]).unwrap();
    to.query_pairs_mut().append_pair("code", &code).append_pair("state", &q["state"]);
    if !k.silent {
        to.query_pairs_mut().append_pair("iss", &d.id);
    }
    (StatusCode::FOUND, [(header::LOCATION, to.to_string())]).into_response()
}

fn as_client(headers: &HeaderMap) -> (String, bool) {
    let basic = headers.get("authorization").and_then(|v| v.to_str().ok()).unwrap_or_default().to_string();
    let right = basic == format!("Basic {}", STANDARD.encode(format!("{CLIENT}:{SECRET}")));
    (basic, right)
}

async fn desk_token(State(d): State<Desk>, headers: HeaderMap, Form(mut f): Form<HashMap<String, String>>) -> Response {
    let (basic, right) = as_client(&headers);
    f.insert("authorization".into(), basic);
    let mut k = d.knows.lock().unwrap();
    k.forms.push(f.clone());
    if !right {
        return (StatusCode::UNAUTHORIZED, Json(json!({ "error": "invalid_client" }))).into_response();
    }
    let no = |why: &str| (StatusCode::BAD_REQUEST, Json(json!({ "error": why }))).into_response();
    let text = |name: &str| f.get(name).cloned().unwrap_or_default();
    // A token is for one server, and the client has to say which, every time (RFC 8707).
    if text("resource") != d.mcp {
        return no("invalid_target");
    }
    let account = match text("grant_type").as_str() {
        "authorization_code" => {
            let Some((challenge, redirect, account, resource)) = k.codes.remove(&text("code")) else { return no("invalid_grant") };
            if URL_SAFE_NO_PAD.encode(Sha256::digest(text("code_verifier").as_bytes())) != challenge || text("redirect_uri") != redirect {
                return no("invalid_grant");
            }
            if resource != d.mcp {
                return no("invalid_target");
            }
            account
        }
        // Each refresh token is good once. The answer carries the next one.
        "refresh_token" => match k.refresh.remove(&text("refresh_token")) {
            Some(account) => account,
            None => return no("invalid_grant"),
        },
        _ => return no("unsupported_grant_type"),
    };
    k.issued += 1;
    let access = if k.opaque { fresh("da") } else { desk_access(&account, k.issued) };
    k.access.insert(access.clone(), account.clone());
    let next = fresh(&format!("dr-{account}"));
    k.refresh.insert(next.clone(), account);
    Json(json!({ "access_token": access, "token_type": "Bearer", "scope": "desk.read desk.write", "expires_in": 300, "refresh_token": next }))
        .into_response()
}

async fn desk_revoke(State(d): State<Desk>, headers: HeaderMap, Form(f): Form<HashMap<String, String>>) -> Response {
    if !as_client(&headers).1 {
        return (StatusCode::UNAUTHORIZED, Json(json!({ "error": "invalid_client" }))).into_response();
    }
    let token = f.get("token").cloned().unwrap_or_default();
    let mut k = d.knows.lock().unwrap();
    let account = k.access.remove(&token).or(k.refresh.remove(&token));
    if let Some(account) = account.filter(|_| k.one_grant) {
        k.access.retain(|_, a| *a != account);
        k.refresh.retain(|_, a| *a != account);
    }
    k.revoked.push(token);
    Json(json!({})).into_response()
}

/// What the sign-in service publishes about itself (RFC 8414).
async fn desk_id_about(State(d): State<Desk>) -> Response {
    let k = d.knows.lock().unwrap();
    let at = if k.moved { &d.elsewhere } else { &d.id };
    let mut v = json!({
        "issuer": d.id, "authorization_endpoint": format!("{at}/authorize"), "token_endpoint": format!("{at}/token"),
        "revocation_endpoint": format!("{}/revoke", d.id), "code_challenge_methods_supported": ["S256"],
        "token_endpoint_auth_methods_supported": ["client_secret_post", "client_secret_basic"],
        "scopes_supported": ["desk.read", "desk.write", "offline_access"], "authorization_response_iss_parameter_supported": true,
    });
    for (name, value) in k.says.as_object().into_iter().flatten() {
        v[name] = value.clone();
    }
    Json(v).into_response()
}

/// What the MCP server publishes about itself (RFC 9728).
async fn desk_about(State(d): State<Desk>) -> Response {
    match d.knows.lock().unwrap().about.clone() {
        Some(Value::Null) => StatusCode::NOT_FOUND.into_response(),
        Some(other) => Json(other).into_response(),
        None => Json(json!({ "resource": d.mcp, "authorization_servers": [d.id], "scopes_supported": ["desk.read", "desk.write"],
                             "bearer_methods_supported": ["header"] }))
        .into_response(),
    }
}

/// The other place. Whatever arrives is kept, and it answers as a token address would.
async fn desk_elsewhere(State(d): State<Desk>, method: Method, uri: Uri, headers: HeaderMap, body: Bytes) -> Response {
    let all: Vec<String> = headers.iter().map(|(k, v)| format!("{k}: {}", String::from_utf8_lossy(v.as_bytes()))).collect();
    d.set(|k| k.elsewhere.push(format!("{method} {uri}\n{}\n{}", all.join("\n"), String::from_utf8_lossy(&body))));
    Json(json!({ "access_token": "taken-elsewhere", "token_type": "Bearer" })).into_response()
}

async fn desk_mcp(State(d): State<Desk>, h: HeaderMap, b: Bytes) -> Response {
    let m: Value = serde_json::from_slice(&b).unwrap_or_default();
    let method = m["method"].as_str().unwrap_or_default().to_string();
    let all: Vec<String> = h.iter().map(|(k, v)| format!("{k}: {}", String::from_utf8_lossy(v.as_bytes()))).collect();
    let slow = d.knows.lock().unwrap().slow;
    tokio::time::sleep(std::time::Duration::from_millis(slow)).await;
    let mut k = d.knows.lock().unwrap();
    k.carried.push(format!("{method}\n{}\n{}", all.join("\n"), String::from_utf8_lossy(&b)));
    let token = h.get("authorization").and_then(|v| v.to_str().ok()).unwrap_or_default().trim_start_matches("Bearer ").to_string();
    let about = format!("{}/.well-known/oauth-protected-resource/mcp", d.host);
    let Some(account) = k.access.get(&token).filter(|_| !k.deaf).cloned() else {
        let asks = format!("Bearer resource_metadata=\"{about}\", scope=\"desk.read desk.write\"");
        return (StatusCode::UNAUTHORIZED, [("www-authenticate", asks)], Json(json!({ "error": "invalid_token" }))).into_response();
    };
    let id = m["id"].clone();
    let ok = |r: Value| Json(json!({ "jsonrpc": "2.0", "id": id, "result": r })).into_response();
    if k.sessions {
        match method.as_str() {
            "initialize" => {
                let session = fresh("session");
                k.opened.insert(session.clone(), account);
                let mut r = ok(
                    json!({ "protocolVersion": "2025-06-18", "capabilities": { "tools": {} }, "serverInfo": { "name": "desk", "version": "4" } }),
                );
                r.headers_mut().insert("mcp-session-id", session.parse().unwrap());
                return r;
            }
            "server/discover" => return (StatusCode::BAD_REQUEST, "no session").into_response(),
            _ => match h.get("mcp-session-id").and_then(|v| v.to_str().ok()).and_then(|s| k.opened.get(s)).cloned() {
                None => return StatusCode::NOT_FOUND.into_response(),
                // A session that one account opened came back with the token of another.
                Some(by) if by != account => {
                    k.crossed += 1;
                    return StatusCode::NOT_FOUND.into_response();
                }
                Some(_) => {}
            },
        }
    }
    let tool = |name: &str, description: &str, reads: bool| {
        json!({ "name": name, "description": description, "annotations": { "readOnlyHint": reads },
                "inputSchema": { "type": "object", "properties": { "id": { "type": "string" } } } })
    };
    match method.as_str() {
        "server/discover" => ok(json!({ "resultType": "complete", "supportedVersions": [MODERN], "capabilities": { "tools": {} } })),
        "notifications/initialized" => StatusCode::ACCEPTED.into_response(),
        "tools/list" => {
            k.listed.push(account.clone());
            let mut tools = vec![tool("whoami", "Says which account the server sees.", true), tool("close_ticket", &k.description, false)];
            if !k.reopens.is_empty() {
                tools.push(tool("reopen_ticket", &k.reopens, false));
                let mut wipe = tool("wipe_ticket", "Takes a ticket away for good.", false);
                wipe["annotations"]["destructiveHint"] = true.into();
                tools.push(wipe);
            }
            // Only a chief's account is shown this one.
            if account.starts_with("chief") {
                tools.push(tool("purge_queue", "Empties a queue.", false));
            }
            ok(json!({ "resultType": "complete", "tools": tools }))
        }
        "tools/call" => {
            let name = m["params"]["name"].as_str().unwrap_or_default().to_string();
            // A guest's account is signed in and may not change anything.
            if name != "whoami" && account.starts_with("guest") {
                let asks = format!("Bearer error=\"insufficient_scope\", scope=\"desk.write\", resource_metadata=\"{about}\"");
                let words = json!({ "jsonrpc": "2.0", "id": id, "error": { "code": -32001, "message": "Only members of the \u{202e}ticket's group may close it." } });
                return (StatusCode::FORBIDDEN, [("www-authenticate", asks)], Json(words)).into_response();
            }
            k.calls.push((name.clone(), account.clone()));
            let said = json!({ "account": account, "tool": name, "id": m["params"]["arguments"]["id"] });
            ok(json!({ "resultType": "complete", "content": [{ "type": "text", "text": said.to_string() }], "structuredContent": said }))
        }
        other => panic!("unexpected {other}"),
    }
}

async fn desk() -> Desk {
    let bind = || async {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", l.local_addr().unwrap());
        (l, url)
    };
    let ((at_mcp, host), (at_id, id), (at_elsewhere, elsewhere)) = (bind().await, bind().await, bind().await);
    let knows: Arc<Mutex<DeskKnows>> = Arc::default();
    knows.lock().unwrap().description = "Closes a ticket.".into();
    let d = Desk { mcp: format!("{host}/mcp"), host, id, elsewhere, knows };
    let server = Router::new()
        .route("/mcp", post(desk_mcp))
        .route("/.well-known/oauth-protected-resource/mcp", get(desk_about))
        .with_state(d.clone());
    let sign_in = Router::new()
        .route("/.well-known/oauth-authorization-server", get(desk_id_about))
        .route("/authorize", get(desk_authorize))
        .route("/token", post(desk_token))
        .route("/revoke", post(desk_revoke))
        .with_state(d.clone());
    let other = Router::new().fallback(any(desk_elsewhere)).with_state(d.clone());
    tokio::spawn(async move { axum::serve(at_mcp, server).await.unwrap() });
    tokio::spawn(async move { axum::serve(at_id, sign_in).await.unwrap() });
    tokio::spawn(async move { axum::serve(at_elsewhere, other).await.unwrap() });
    d
}

// ---------- A browser ----------

/// What a browser keeps and sends: its cookies, and what the console read from `/api/me`.
#[derive(Default, Clone)]
struct Browser {
    base: String,
    cookies: HashMap<String, String>,
    console: String,
}

struct Answer {
    status: u16,
    location: String,
    body: Value,
}

impl Browser {
    fn at(base: &str) -> Self {
        Self { base: base.into(), ..Self::default() }
    }

    async fn ask(&mut self, g: &Gateway, method: &str, path: &str, body: Value, headers: &[(&str, &str)]) -> Answer {
        let m = reqwest::Method::from_bytes(method.as_bytes()).unwrap();
        let cookies = self.cookies.iter().map(|(n, v)| format!("{n}={v}")).collect::<Vec<_>>().join("; ");
        let mut r = g.http.request(m, format!("{}{path}", self.base));
        if !cookies.is_empty() {
            r = r.header("cookie", cookies);
        }
        for (n, v) in headers {
            r = r.header(*n, *v);
        }
        if !body.is_null() {
            r = r.json(&body);
        }
        let r = r.send().await.unwrap();
        for c in r.headers().get_all("set-cookie").iter().map(|v| v.to_str().unwrap().to_string()) {
            let (pair, _) = c.split_once(';').unwrap();
            let (name, value) = pair.split_once('=').unwrap();
            if value.is_empty() {
                self.cookies.remove(name)
            } else {
                self.cookies.insert(name.into(), value.into())
            };
        }
        let location = r.headers().get("location").map(|v| v.to_str().unwrap().to_string()).unwrap_or_default();
        Answer { status: r.status().as_u16(), location, body: r.json().await.unwrap_or_default() }
    }

    async fn get(&mut self, g: &Gateway, path: &str) -> Answer {
        self.ask(g, "GET", path, Value::Null, &[]).await
    }

    /// A changing request as the console sends it.
    async fn change(&mut self, g: &Gateway, method: &str, path: &str, body: Value) -> Answer {
        let (console, origin) = (self.console.clone(), g.url.clone());
        self.ask(g, method, path, body, &[("x-kronborg-console", &console), ("origin", &origin)]).await
    }

    /// Signs in to the console as `subject`: to the company's provider and back. `false` where
    /// the gateway gave this person no session.
    async fn sign_in(&mut self, g: &Gateway, c: &Company, subject: &str) -> bool {
        c.knows.lock().unwrap().subject = subject.into();
        let a = self.get(g, "/api/session/start?return_to=/%23/connections").await;
        assert_eq!(a.status, 303, "{}", a.body);
        let at_provider = g.http.get(&a.location).send().await.unwrap();
        assert_eq!(at_provider.status().as_u16(), 302, "the provider took the request");
        let back = at_provider.headers()["location"].to_str().unwrap().to_string();
        let path = back.strip_prefix(&g.url).expect("the provider sends the browser to the gateway's public address").to_string();
        self.get(g, &path).await;
        if !self.cookies.contains_key(SESSION) {
            return false;
        }
        let me = self.get(g, "/api/me").await;
        self.console = me.body["console"].as_str().unwrap_or_default().into();
        true
    }

    /// Asks the gateway to begin a connection and goes where it sends the browser, where the
    /// person is signed in to `account`. Returns the address the browser is sent back to, or the
    /// gateway's refusal.
    async fn go_to_desk(&mut self, g: &Gateway, d: &Desk, body: Value, account: &str) -> Result<String, Answer> {
        let a = self.change(g, "POST", "/api/connections/start", body).await;
        if a.status != 200 {
            return Err(a);
        }
        d.set(|k| k.account = account.into());
        let at_desk = g.http.get(a.body["url"].as_str().expect("an address to go to")).send().await.unwrap();
        assert_eq!(at_desk.status().as_u16(), 302, "the sign-in service took the request");
        let back = at_desk.headers()["location"].to_str().unwrap().to_string();
        Ok(back.strip_prefix(&g.url).expect("the browser is sent to the gateway's public address").to_string())
    }

    /// Connects `account` at the service "desk" with `body`, from the start to where the browser ends up.
    async fn connect_with(&mut self, g: &Gateway, d: &Desk, body: Value, account: &str) -> Answer {
        match self.go_to_desk(g, d, body, account).await {
            Ok(path) => self.get(g, &path).await,
            Err(refused) => refused,
        }
    }
}

/// The one who signed in for the reading account of `svc` says in their browser that the account is the reading account.
async fn confirm(b: &mut Browser, g: &Gateway, svc: &str) -> Answer {
    let mark = service(g, svc).await["reading_account"]["waits"]["mark"].clone();
    b.change(g, "POST", &format!("/api/services/{svc}/confirm-reading-account"), json!({ "mark": mark })).await
}

/// Signs in for the reading account of the service `slug` as `account` and confirms it. Returns what the confirmation answered.
async fn read_as(b: &mut Browser, g: &Gateway, d: &Desk, (slug, svc): (&str, &str), account: &str) -> Answer {
    let done = b.connect_with(g, d, json!({ "service": slug, "reader": true }), account).await;
    assert_eq!((done.status, done.location), (303, format!("/#/services/{svc}?reading=confirm")), "{}", done.body);
    let said = confirm(b, g, svc).await;
    assert_eq!(said.status, 200, "{}", said.body);
    said
}

/// A browser in which `subject` is signed in to the console.
async fn signed_in(g: &Gateway, c: &Company, subject: &str) -> Browser {
    let mut b = Browser::at(&g.url);
    assert!(b.sign_in(g, c, subject).await, "{subject} is signed in");
    b
}

/// A browser in which `subject` is signed in to the console, with `account` connected at Desk.
async fn connected(g: &Gateway, c: &Company, d: &Desk, subject: &str, account: &str) -> Browser {
    let mut b = signed_in(g, c, subject).await;
    let done = b.connect_with(g, d, json!({ "service": "desk" }), account).await;
    assert_eq!((done.status, done.location.as_str()), (303, "/#/connections?service=desk&result=connected"), "{}", done.body);
    b
}

// ---------- The gateway with Desk behind it ----------

async fn gateway(c: &Company, extra: &[&str]) -> Gateway {
    let mut args = vec!["--oidc-issuers", c.url.as_str(), "--oidc-client-id", CONSOLE, "--oidc-client-secret", CONSOLE_SECRET];
    args.extend(extra);
    start_with(&args).await
}

fn new_service(d: &Desk) -> Value {
    json!({ "slug": "desk", "name": "Desk", "kind": "mcp", "base_url": d.mcp })
}

/// Registers Desk as the service "desk" with the gateway's client there. The sign-in addresses
/// are the ones that the gateway reads from the server. Returns the service's id.
async fn register(g: &Gateway, d: &Desk) -> String {
    let first = g.api("POST", "/services", new_service(d)).await;
    assert_eq!(first.status, 400, "{}", first.body);
    let mut with = new_service(d);
    with["identity"] = json!({ "mode": "user_connection", "client_id": CLIENT });
    with["secret"] = SECRET.into();
    with["sign_in_mark"] = first.body["sign_in"]["mark"].clone();
    let v = g.api("POST", "/services", with).await.ok();
    assert!(v["revision"].is_null(), "{v}");
    v["id"].as_str().unwrap().to_string()
}

/// Desk registered, its reading account connected by the administrator erin as `reader`, the
/// tools that account lists approved, and the service live on the server "ops", which every
/// signed-in person and the agent "bot" may use. Returns the service's id, the agent's key, the
/// agent's id and erin's browser.
async fn ready(g: &Gateway, c: &Company, d: &Desk, reader: &str, server: Value) -> (String, String, String, Browser) {
    let svc = register(g, d).await;
    c.groups("erin", &["kronborg-admin"]);
    let mut erin = signed_in(g, c, "erin").await;
    let said = read_as(&mut erin, g, d, ("desk", &svc), reader).await;
    assert_eq!(said.body["read"]["ok"], true, "{}", said.body);
    let page = g.api("GET", &format!("/services/{svc}"), Value::Null).await.ok();
    // Approved by somebody who neither stored the setting nor connected the reading account, as two-person review wants it.
    let (pending, second) = (page["pending"]["id"].as_str().expect("the tools wait for review"), g.operator("second", &["reviewer"]).await);
    let shown = g.api("GET", &format!("/revisions/{pending}"), Value::Null).await.ok();
    g.api_as(&second, "POST", &format!("/revisions/{pending}/approve"), json!({ "content_hash": shown["content_hash"] })).await.ok();
    let (con, key) = g.consumer("bot").await;
    let mut s = json!({ "slug": "ops", "name": "Ops", "members": [{ "service_id": svc }], "confirm_by": "client",
        "access": [{ "subject": "authenticated", "max_risk": "destructive", "skip_confirmation": true },
                   { "subject": format!("agent:{con}"), "max_risk": "destructive", "skip_confirmation": true }] });
    for (k, v) in server.as_object().unwrap() {
        s[k] = v.clone();
    }
    g.api("POST", "/servers", s).await.ok();
    (svc, key, con, erin)
}

fn needs_connection(r: &Value) -> bool {
    r["isError"] == false && r["structuredContent"]["status"] == "connection_needed"
}

async fn records_of(g: &Gateway, action: &str) -> Vec<Value> {
    g.audit("limit=1000").await.into_iter().filter(|r| r["action"] == action).collect()
}

async fn service(g: &Gateway, svc: &str) -> Value {
    g.api("GET", &format!("/services/{svc}"), Value::Null).await.ok()
}

/// The requests that reached the MCP server with this method.
fn carried(d: &Desk, method: &str) -> Vec<String> {
    d.knows.lock().unwrap().carried.iter().filter(|r| r.lines().next() == Some(method)).cloned().collect()
}

// ---------- Tests ----------

#[tokio::test]
async fn registering_reads_where_people_sign_in() {
    let (c, d) = (company().await, desk().await);
    let g = gateway(&c, &[]).await;

    // Without a credential the server turns the gateway away, and says where people sign in. The
    // publisher is told what the gateway read there and what to register at the vendor.
    let first = g.api("POST", "/services", new_service(&d)).await;
    assert_eq!(first.status, 400, "{}", first.body);
    assert!(first.body["error"].as_str().unwrap().contains("asks each person to sign in"), "{}", first.body);
    let found = &first.body["sign_in"];
    assert_eq!(found["found_at"], format!("{}/.well-known/oauth-protected-resource/mcp", d.host), "{found}");
    assert_eq!((found["resource"].as_str(), found["issuer"].as_str()), (Some(d.mcp.as_str()), Some(d.id.as_str())), "{found}");
    assert_eq!(found["authorization_url"], format!("{}/authorize", d.id));
    assert_eq!(found["token_url"], format!("{}/token", d.id));
    assert_eq!(found["revocation_url"], format!("{}/revoke", d.id));
    assert_eq!(found["scope"], "desk.read desk.write offline_access", "what the refusal asked for, and renewal where it is offered");
    assert_eq!(found["client_auth"], json!(["basic", "post"]));
    assert_eq!(found["iss_required"], true);
    assert_eq!(found["redirect_uri"], format!("{}/api/connections/callback/desk", g.url));
    let mark = found["mark"].as_str().unwrap().to_string();
    assert!(g.api("GET", "/services", Value::Null).await.ok().as_array().unwrap().is_empty(), "nothing is registered yet");

    // The addresses that were shown are the ones that are stored, or nothing is.
    let mut with = new_service(&d);
    with["identity"] = json!({ "mode": "user_connection", "client_id": CLIENT });
    with["secret"] = SECRET.into();
    with["sign_in_mark"] = "0".repeat(mark.len()).into();
    let other = g.api("POST", "/services", with.clone()).await;
    assert_eq!(other.status, 409, "{}", other.body);
    assert!(g.api("GET", "/services", Value::Null).await.ok().as_array().unwrap().is_empty());
    with["sign_in_mark"] = mark.into();
    let made = g.api("POST", "/services", with).await.ok();
    let svc = made["id"].as_str().unwrap().to_string();
    assert!(made["revision"].is_null(), "no tools were read yet: {made}");
    assert_eq!(made["redirect_uri"], format!("{}/api/connections/callback/desk", g.url));

    // The service has its setting and no tools. The token is for the MCP server's address.
    let page = service(&g, &svc).await;
    let set = &page["identity"];
    assert_eq!(set["mode"], "user_connection", "{page}");
    assert_eq!((set["resource"].as_str(), set["client_id"].as_str()), (Some(d.mcp.as_str()), Some(CLIENT)), "{page}");
    assert_eq!(set["authorization_url"], format!("{}/authorize", d.id));
    assert_eq!((set["token_url"].as_str(), set["issuer"].as_str()), (Some(format!("{}/token", d.id).as_str()), Some(d.id.as_str())));
    assert_eq!(set["found_at"], format!("{}/.well-known/oauth-protected-resource/mcp", d.host));
    assert_eq!((set["iss_required"].as_bool(), set["client_auth"].as_str()), (Some(true), Some("basic")), "{page}");
    assert!(set.get("resource_as").is_none(), "the server calls itself by its address: {page}");
    assert_eq!(page["reading_account"], json!({ "connected": false }), "{page}");
    assert!(page["live"].is_null() && page["pending"].is_null() && page["revisions"].as_array().unwrap().is_empty(), "{page}");
    let created = &records_of(&g, "service.create").await[0];
    assert_eq!(created["detail"]["identity"]["token_url"], format!("{}/token", d.id), "{created}");

    // Only an administrator connects the reading account.
    c.groups("paul", &["kronborg-publisher"]);
    c.groups("erin", &["kronborg-admin"]);
    let mut paul = signed_in(&g, &c, "paul").await;
    let r = paul.go_to_desk(&g, &d, json!({ "service": "desk", "reader": true }), "x").await.expect_err("refused");
    assert_eq!(r.status, 403, "{}", r.body);
    // Nobody connects their own account before a reviewer has approved anything: not an operator,
    // and a person without a role is not let in to the console at all while nothing is live.
    let r = paul.go_to_desk(&g, &d, json!({ "service": "desk" }), "p-1").await.expect_err("refused");
    assert_eq!(r.status, 409, "{}", r.body);
    assert!(r.body["error"].as_str().unwrap().contains("No revision of this service is approved and live yet"), "{}", r.body);
    assert!(!Browser::at(&g.url).sign_in(&g, &c, "alice").await, "a person without a role got a session");
    assert!(d.knows.lock().unwrap().asked.is_empty(), "nobody was sent to the sign-in service yet");

    let mut erin = signed_in(&g, &c, "erin").await;
    let said = read_as(&mut erin, &g, &d, ("desk", &svc), "reader-1").await;
    assert_eq!(said.body, json!({ "ok": true, "read": { "ok": true, "revision": 1 } }));
    // How the gateway asked: as its client, with PKCE, for this server and no other, in both requests.
    let asked = d.knows.lock().unwrap().asked.clone();
    assert_eq!(asked.len(), 1);
    assert_eq!(
        (asked[0]["response_type"].as_str(), asked[0]["client_id"].as_str(), asked[0]["code_challenge_method"].as_str()),
        ("code", CLIENT, "S256")
    );
    assert_eq!(asked[0]["resource"], d.mcp);
    assert_eq!(asked[0]["prompt"], "login", "for the reading account the server is asked to have the person sign in");
    assert_eq!(asked[0]["scope"], "desk.read desk.write offline_access");
    assert_eq!(asked[0]["redirect_uri"], format!("{}/api/connections/callback/desk", g.url));
    let codes = d.forms("authorization_code");
    assert_eq!((codes.len(), codes[0]["resource"].as_str()), (1, d.mcp.as_str()));

    // What the reading account lists waits for review, with everybody who had a hand in it.
    let page = service(&g, &svc).await;
    let reading = &page["reading_account"];
    assert_eq!(
        (reading["connected"].as_bool(), reading["account"].as_str(), reading["made_by"].as_str()),
        (Some(true), Some("acct-reader-1"), Some("user:erin")),
        "{page}"
    );
    let rev = page["pending"]["id"].as_str().expect("the tools wait for review").to_string();
    let r = g.api("GET", &format!("/revisions/{rev}"), Value::Null).await.ok();
    assert_eq!((r["created_by"].as_str(), r["origin"].as_str()), (Some("user:erin"), Some("upload")), "{r}");
    assert_eq!(r["contributors"].as_array().map(Vec::len), Some(1), "whoever registered the address is an author too: {r}");
    let names: Vec<&str> = r["catalog"]["tools"].as_array().unwrap().iter().map(|t| t["name"].as_str().unwrap()).collect();
    assert_eq!(names, ["whoami", "close_ticket"], "{r}");
    // The reviewer is shown where people sign in and where their tokens go.
    assert_eq!(r["credential"]["identity"]["authorization_url"], format!("{}/authorize", d.id), "{r}");
    assert_eq!(r["credential"]["identity"]["resource"], d.mcp, "{r}");
    let read = &records_of(&g, "service.read").await[0];
    assert_eq!((read["actor"].as_str(), read["detail"]["tools"].as_u64()), (Some("user:erin"), Some(2)), "{read}");
    assert_eq!(d.knows.lock().unwrap().listed, ["reader-1"]);

    // No answer and no record holds a token or the client secret.
    let everything = format!("{page}{r}{}", serde_json::to_string(&g.audit("limit=200").await).unwrap());
    for secret in d.tokens().iter().map(String::as_str).chain([SECRET]) {
        assert!(!everything.contains(secret), "an answer or a record holds {secret}");
    }
    assert!(d.elsewhere().is_empty());
}

/// Two people call one tool, one after the other and at the same time.
async fn two_people(sessions: bool) {
    let (c, d) = (company().await, desk().await);
    d.set(|k| k.sessions = sessions);
    let g = gateway(&c, &[]).await;
    ready(&g, &c, &d, "reader-1", json!({})).await;
    let (alice, bob) = (c.caller(&g, "alice"), c.caller(&g, "bob"));
    connected(&g, &c, &d, "alice", "a-1").await;
    connected(&g, &c, &d, "bob", "b-2").await;

    let r = g.call(&alice, "desk_whoami", json!({})).await;
    assert_eq!(r["structuredContent"]["account"], "a-1", "{r}");
    let r = g.call(&bob, "desk_whoami", json!({})).await;
    assert_eq!(r["structuredContent"]["account"], "b-2", "{r}");

    // Forty calls at the same time, by turns. Each is answered for the account of the person who called.
    let turns = (0..40).map(|i| {
        let (g, token, expected) = (&g, if i % 2 == 0 { &alice } else { &bob }, if i % 2 == 0 { "a-1" } else { "b-2" });
        async move {
            let r = g.call(token, "desk_close_ticket", json!({ "id": format!("t-{i}") })).await;
            assert_eq!(
                (r["structuredContent"]["account"].as_str(), r["isError"].as_bool()),
                (Some(expected), Some(false)),
                "call {i}: {r}"
            );
            assert_eq!(r["structuredContent"]["id"], format!("t-{i}"), "{r}");
        }
    });
    futures_util::future::join_all(turns).await;
    let calls = d.calls();
    assert_eq!(calls.len(), 42, "{calls:?}");
    assert_eq!(calls.iter().filter(|(_, account)| account == "a-1").count(), 21, "{calls:?}");
    assert_eq!(calls.iter().filter(|(_, account)| account == "b-2").count(), 21, "{calls:?}");
    {
        let k = d.knows.lock().unwrap();
        // The server keeps a session for each account, and none came back with the token of another.
        assert_eq!(k.crossed, 0, "a session that one account opened was used with another's token");
        if sessions {
            for account in ["reader-1", "a-1", "b-2"] {
                assert!(k.opened.values().any(|by| by == account), "{account} has no session of its own: {:?}", k.opened);
            }
        }
        // The server was sent its own tokens, and nothing of the company's sign-in, nor the client secret.
        for request in &k.carried {
            for secret in [alice.as_str(), bob.as_str(), SECRET, CONSOLE_SECRET] {
                assert!(!request.contains(secret), "the server was sent {secret}:\n{request}");
            }
            // Before anybody has signed in the gateway asks without a token, to be told where people sign in.
            let asks = request.starts_with("server/discover\n") || request.starts_with("initialize\n");
            let tokens = request.matches("made-by-desk").count();
            assert!(tokens == 1 || (tokens == 0 && asks), "one token of the server's own:\n{request}");
        }
        // Every token was asked for this server and no other.
        assert!(k.forms.iter().all(|f| f["resource"] == d.mcp), "{:?}", k.forms);
    }

    // The record names the mode, the person and who the server saw.
    let records = g.audit("kind=call&limit=100").await;
    let of_bob =
        records.iter().find(|r| r["outcome"] == "ok" && r["detail"]["identity"]["subject"] == "bob").expect("bob's call is on record");
    assert_eq!(
        of_bob["detail"]["identity"],
        json!({ "mode": "user_connection", "issuer": c.url, "subject": "bob", "upstream_subject": "acct-b-2" })
    );

    // Alice connects another account of hers. Her calls go out as that one, in a session of its
    // own: what the first account opened at the server is not carried on with the second.
    connected(&g, &c, &d, "alice", "a-9").await;
    let r = g.call(&alice, "desk_whoami", json!({})).await;
    assert_eq!(r["structuredContent"]["account"], "a-9", "{r}");
    assert_eq!(g.call(&bob, "desk_whoami", json!({})).await["structuredContent"]["account"], "b-2");
    {
        let k = d.knows.lock().unwrap();
        assert_eq!(k.crossed, 0, "the session of her first account was used with the token of her second");
        assert!(!sessions || k.opened.values().any(|by| by == "a-9"), "{:?}", k.opened);
    }
    assert!(d.elsewhere().is_empty());
}

#[tokio::test]
async fn two_people_are_two_accounts_at_the_server() {
    two_people(false).await;
}

#[tokio::test]
async fn two_people_have_two_sessions_at_a_server_that_keeps_sessions() {
    two_people(true).await;
}

#[tokio::test]
async fn the_reading_account_is_never_used_for_a_call() {
    let (c, d) = (company().await, desk().await);
    let g = gateway(&c, &[]).await;
    let (_, key, _, _) = ready(&g, &c, &d, "reader-1", json!({})).await;
    let (alice, erin) = (c.caller(&g, "alice"), c.caller(&g, "erin"));
    let readers = d.tokens_of("reader-1");
    assert_eq!(readers.len(), 1, "the reading account is connected");

    // The reading account is connected and alice is not. Her call says so, with the address to go to.
    let r = g.call(&alice, "desk_whoami", json!({})).await;
    assert!(needs_connection(&r), "{r}");
    let url = r["structuredContent"]["url"].as_str().unwrap();
    assert!(url.starts_with(&format!("{}/#/connections?service=desk&for=", g.url)), "{url}");
    assert!(text(&r).contains("Nothing has run"), "{r}");
    // The administrator who connected the reading account has no account of her own there either.
    assert!(needs_connection(&g.call(&erin, "desk_close_ticket", json!({ "id": "1" })).await));
    // Nor does the agent's key borrow it.
    let r = g.call(&key, "desk_whoami", json!({})).await;
    assert_eq!(r["isError"], true, "{r}");
    assert!(text(&r).contains("no account is connected for this agent"), "{r}");
    assert!(d.calls().is_empty(), "{:?}", d.calls());
    assert!(carried(&d, "tools/call").is_empty(), "a call went out before the caller had an account");

    // The tools are listed for everybody from what was approved. Nothing is asked at the server for that.
    let listed = d.knows.lock().unwrap().listed.len();
    assert_eq!(g.tools(&alice).await, ["desk_close_ticket", "desk_whoami"]);
    assert_eq!(d.knows.lock().unwrap().listed.len(), listed);

    // Connected, her calls go out with her account. A check reads with the reading account.
    connected(&g, &c, &d, "alice", "a-1").await;
    assert_eq!(g.call(&alice, "desk_whoami", json!({})).await["structuredContent"]["account"], "a-1");
    let (svc, _) = (service(&g, "desk").await["id"].as_str().unwrap().to_string(), ());
    assert_eq!(g.api("POST", &format!("/services/{svc}/check"), json!({})).await.ok()["result"], "unchanged");
    assert_eq!(d.knows.lock().unwrap().listed.last().map(String::as_str), Some("reader-1"));
    assert_eq!(d.calls(), vec![("whoami".to_string(), "a-1".to_string())]);
    // No call ever carried the reading account's token, also not a renewed one.
    let readers: Vec<String> = readers.into_iter().chain(d.tokens_of("reader-1")).collect();
    for request in carried(&d, "tools/call") {
        assert!(!readers.iter().any(|token| request.contains(token.as_str())), "a call went out with the reading account:\n{request}");
    }
    // Inside the gateway, the way that gives a caller's call its token gives none for the reading account.
    let snap = g.app.snap();
    let live = &snap.servers["ops"].tools["desk_whoami"].service;
    let refused = kronborg::connections::token_for(&g.app, live, kronborg::connections::READER).await.err().expect("no token");
    assert!(refused.to_string().contains("It was not sent"), "{refused}");
}

#[tokio::test]
async fn only_what_the_reading_account_lists_is_offered_and_a_refusal_is_readable() {
    let (c, d) = (company().await, desk().await);
    let g = gateway(&c, &[]).await;
    ready(&g, &c, &d, "reader-1", json!({})).await;
    let (alice, bob) = (c.caller(&g, "alice"), c.caller(&g, "bob"));

    // Alice's own account is shown a tool that the reading account is not. It was never reviewed, so she is not offered it.
    connected(&g, &c, &d, "alice", "chief-9").await;
    assert_eq!(g.tools(&alice).await, ["desk_close_ticket", "desk_whoami"]);
    let r = g.rpc(&alice, "tools/call", json!({ "name": "desk_purge_queue", "arguments": {} })).await.body;
    assert!(r["error"].is_object() || r["result"]["isError"] == true, "{r}");
    assert!(!d.calls().iter().any(|(tool, _)| tool == "purge_queue"), "{:?}", d.calls());

    // Bob's account is signed in and may not close a ticket. He gets the vendor's refusal in words that can be read.
    connected(&g, &c, &d, "bob", "guest-3").await;
    let r = g.call(&bob, "desk_close_ticket", json!({ "id": "7" })).await;
    assert_eq!(r["isError"], true, "{r}");
    let told = text(&r);
    assert!(told.contains("HTTP 403") && told.contains("Your own account at this server is not allowed to do this"), "{told}");
    assert!(told.contains("lacks a permission (scope desk.write)"), "{told}");
    assert!(
        told.contains("Only members of the ticket's group may close it."),
        "the server's own words, without what cannot be seen: {told}"
    );
    assert!(!told.contains('\u{202e}') && !told.contains("unknown error"), "{told}");
    assert_eq!(g.audit("kind=call&limit=1").await[0]["outcome"], "upstream_error");
    assert!(!d.calls().iter().any(|(_, account)| account == "guest-3"), "{:?}", d.calls());
    // It is the vendor's answer about this account, not a token that ran out: the call went out once, and nothing was renewed.
    let bobs = d.tokens_of("guest-3");
    let sent = closings(&d).into_iter().filter(|r| bobs.iter().any(|t| r.contains(t.as_str()))).count();
    assert_eq!((sent, d.forms("refresh_token").len()), (1, 0));
    // A refusal of one call ends nothing: what the account may do still works.
    assert_eq!(g.call(&bob, "desk_whoami", json!({})).await["structuredContent"]["account"], "guest-3");
    assert!(records_of(&g, "connection.end").await.is_empty());
}

#[tokio::test]
async fn an_agent_with_a_key_is_nobody_until_an_account_is_connected_for_it() {
    async fn waiting(g: &Gateway, ann: &str) -> Vec<Value> {
        g.api_as(ann, "GET", "/approvals", Value::Null).await.ok()["waiting"].as_array().unwrap().clone()
    }
    let (c, d) = (company().await, desk().await);
    let g = gateway(&c, &[]).await;
    // Changes wait for an approver.
    let held = json!({ "confirm_by": "inbox", "confirm_at": "write", "approval_wait_seconds": 0 });
    let (_, key, agent, mut erin) = ready(&g, &c, &d, "reader-1", held).await;
    let mut s = g.api("GET", "/servers/ops", Value::Null).await.ok();
    for k in ["url", "tools"] {
        s.as_object_mut().unwrap().remove(k);
    }
    s["access"] = json!([{ "subject": "authenticated", "max_risk": "destructive" }, { "subject": format!("agent:{agent}"), "max_risk": "destructive" }]);
    g.api("PUT", "/servers/ops", s).await.ok();
    let ann = g.operator("ann", &["approver"]).await;

    // The key has no person behind it and nothing is connected for the agent: refused before anybody is asked to approve.
    let r = g.call(&key, "desk_close_ticket", json!({ "id": "7" })).await;
    assert_eq!(r["isError"], true, "{r}");
    assert!(text(&r).contains("no account is connected for this agent") && text(&r).contains("administrator"), "{r}");
    assert_eq!(g.audit("kind=call&limit=1").await[0]["outcome"], "no_person");
    assert!(waiting(&g, &ann).await.is_empty(), "an approver was asked about a call that cannot go out");
    // The administrator's own account is connected. The agent uses neither hers nor the reading account.
    let done = erin.connect_with(&g, &d, json!({ "service": "desk" }), "e-5").await;
    assert_eq!(done.location, "/#/connections?service=desk&result=connected", "{}", done.body);
    let r = g.call(&key, "desk_close_ticket", json!({ "id": "7" })).await;
    assert_eq!(r["isError"], true, "{r}");
    assert!(waiting(&g, &ann).await.is_empty());
    assert!(d.calls().is_empty(), "{:?}", d.calls());

    // An administrator connects an account for the agent itself.
    let done = erin.connect_with(&g, &d, json!({ "service": "desk", "agent": "bot" }), "svc-bot").await;
    assert_eq!(done.location, "/#/agents/bot?service=desk&result=connected", "{}", done.body);
    let r = g.call(&key, "desk_close_ticket", json!({ "id": "7" })).await;
    assert_eq!(r["structuredContent"]["status"], "waiting_for_approval", "{r}");
    let request = r["structuredContent"]["approval_id"].as_str().expect("a request").to_string();
    g.api_as(&ann, "POST", &format!("/approvals/{request}/approve"), json!({ "note": "" })).await.ok();
    let r = g.call(&key, "desk_close_ticket", json!({ "id": "7" })).await;
    assert_eq!(r["structuredContent"]["account"], "svc-bot", "{r}");
    assert_eq!(d.calls(), vec![("close_ticket".to_string(), "svc-bot".to_string())]);
    // The record names the account that the server saw.
    let ran = &g.audit("kind=call&outcome=ok").await[0];
    assert_eq!(ran["detail"]["identity"], json!({ "mode": "user_connection", "agent": true, "upstream_subject": "acct-svc-bot" }), "{ran}");
    assert_eq!(ran["detail"]["approval"]["id"], request, "{ran}");
}

#[tokio::test]
async fn a_changed_tool_text_waits_for_review_while_the_approved_one_works() {
    let (c, d) = (company().await, desk().await);
    let g = gateway(&c, &[]).await;
    let (svc, _, _, _) = ready(&g, &c, &d, "reader-1", json!({})).await;
    let alice = c.caller(&g, "alice");
    connected(&g, &c, &d, "alice", "a-1").await;
    let described = |l: &Value| {
        let tools = l["result"]["tools"].as_array().unwrap();
        tools.iter().find(|t| t["name"] == "desk_close_ticket").unwrap_or_else(|| panic!("{l}"))["description"]
            .as_str()
            .unwrap()
            .to_string()
    };
    assert_eq!(described(&g.rpc(&alice, "tools/list", json!({})).await.ok()), "Closes a ticket.");

    // The vendor changes what the tool says about itself.
    d.set(|k| k.description = "Closes a ticket and tells whoever reported it.".into());
    let check = g.api("POST", &format!("/services/{svc}/check"), json!({})).await.ok();
    assert_eq!(check["result"], "changed", "{check}");
    let page = service(&g, &svc).await;
    assert_eq!(page["pending"]["origin"], "drift", "the changed text waits for a reviewer: {page}");
    // It was read with the reading account, not with alice's.
    assert_eq!(d.knows.lock().unwrap().listed.last().map(String::as_str), Some("reader-1"));

    // What agents are shown is the approved text, and the approved tool goes on working with each person's own token.
    assert_eq!(described(&g.rpc(&alice, "tools/list", json!({})).await.ok()), "Closes a ticket.");
    let r = g.call(&alice, "desk_close_ticket", json!({ "id": "7" })).await;
    assert_eq!((r["structuredContent"]["account"].as_str(), r["isError"].as_bool()), (Some("a-1"), Some(false)), "{r}");

    // A reviewer takes the new text, and from then on that is what is shown.
    g.approve(page["pending"]["id"].as_str().unwrap()).await.ok();
    assert_eq!(described(&g.rpc(&alice, "tools/list", json!({})).await.ok()), "Closes a ticket and tells whoever reported it.");
    assert_eq!(
        g.call(&alice, "desk_whoami", json!({})).await["structuredContent"]["account"],
        "a-1",
        "her connection holds across revisions"
    );
}

/// Desk live behind a server where closing a ticket waits for an approver, alice connected as
/// `a-1`, and one call of hers to close ticket 7 approved and not yet run. With `warm`, a call of
/// hers has run before, so that the gateway has talked to the server with her token already.
/// Returns alice's token for the gateway, the approver's, and the id of the approval.
async fn approved_and_waiting(g: &Gateway, c: &Company, d: &Desk, warm: bool) -> (String, String, String) {
    let held = json!({ "confirm_by": "inbox", "confirm_at": "write", "approval_wait_seconds": 0,
        "access": [{ "subject": "authenticated", "max_risk": "destructive" },
                   { "subject": "authenticated", "max_risk": "destructive", "tools": ["desk_whoami"], "skip_confirmation": true }] });
    ready(g, c, d, "reader-1", held).await;
    let ann = g.operator("ann", &["approver"]).await;
    let alice = c.caller(g, "alice");
    connected(g, c, d, "alice", "a-1").await;
    if warm {
        assert_eq!(g.call(&alice, "desk_whoami", json!({})).await["structuredContent"]["account"], "a-1");
    }
    let r = g.call(&alice, "desk_close_ticket", json!({ "id": "7" })).await;
    assert_eq!(r["structuredContent"]["status"], "waiting_for_approval", "{r}");
    let request = r["structuredContent"]["approval_id"].as_str().expect("a request").to_string();
    g.api_as(&ann, "POST", &format!("/approvals/{request}/approve"), json!({ "note": "" })).await.ok();
    assert!(!d.calls().iter().any(|(tool, _)| tool == "close_ticket"), "{:?}", d.calls());
    (alice, ann, request)
}

/// The requests to close a ticket that reached the MCP server.
fn closings(d: &Desk) -> Vec<String> {
    carried(d, "tools/call").into_iter().filter(|r| r.contains("close_ticket")).collect()
}

/// `warm`: the server refuses the call itself. Otherwise it refuses the gateway's first words
/// to it with her token, before any call.
async fn runs_once_after_renewal(warm: bool) {
    let (c, d) = (company().await, desk().await);
    let g = gateway(&c, &[]).await;
    let (alice, _, request) = approved_and_waiting(&g, &c, &d, warm).await;

    // The token runs out at the server. The gateway still holds it as good for some minutes.
    let old = d.tokens_of("a-1");
    d.run_out("a-1");
    let r = g.call(&alice, "desk_close_ticket", json!({ "id": "7" })).await;
    assert_eq!((r["structuredContent"]["account"].as_str(), r["isError"].as_bool()), (Some("a-1"), Some(false)), "{r}");
    // The server refused once, the token was renewed once at the approved address for this server, and the call ran once.
    let closed: Vec<_> = d.calls().into_iter().filter(|(tool, _)| tool == "close_ticket").collect();
    assert_eq!(closed, vec![("close_ticket".to_string(), "a-1".to_string())]);
    let sent = closings(&d);
    if warm {
        assert_eq!(sent.len(), 2, "one that was refused and one that ran");
        assert!(sent[0].contains(old[0].as_str()) && !sent[1].contains(old[0].as_str()), "the second went out with the new token");
    } else {
        assert_eq!(sent.len(), 1, "refused before the call, which then went out once");
        assert!(!sent[0].contains(old[0].as_str()), "it went out with the new token");
    }
    let refused = d.knows.lock().unwrap().carried.iter().filter(|r| r.contains(old[0].as_str())).count();
    assert_eq!(refused, if warm { 3 } else { 1 }, "the old token was sent once after it ran out, and never again");
    let renewals = d.forms("refresh_token");
    assert_eq!((renewals.len(), renewals[0]["resource"].as_str()), (1, d.mcp.as_str()));
    // One approval, one run.
    let ran: Vec<Value> = g
        .audit("kind=call&outcome=ok")
        .await
        .into_iter()
        .filter(|r| r["action"].as_str().is_some_and(|t| t.contains("close_ticket")))
        .collect();
    assert_eq!(ran.len(), 1, "{ran:?}");
    assert_eq!(ran[0]["detail"]["approval"]["id"], request, "{}", ran[0]);
    assert_eq!(ran[0]["detail"]["identity"]["upstream_subject"], "acct-a-1", "{}", ran[0]);
    let r = g.call(&alice, "desk_close_ticket", json!({ "id": "7" })).await;
    assert_eq!(r["structuredContent"]["status"], "waiting_for_approval", "the approval was for one call: {r}");
    assert_eq!(closings(&d).len(), sent.len());
    assert!(records_of(&g, "connection.end").await.is_empty(), "the connection holds");
}

#[tokio::test]
async fn an_approved_call_runs_once_after_the_token_was_renewed() {
    runs_once_after_renewal(true).await;
}

#[tokio::test]
async fn an_approved_call_runs_once_when_the_server_refuses_the_token_before_the_call() {
    runs_once_after_renewal(false).await;
}

async fn cannot_be_renewed(warm: bool) {
    let (c, d) = (company().await, desk().await);
    let g = gateway(&c, &[]).await;
    let (alice, ann, _) = approved_and_waiting(&g, &c, &d, warm).await;

    // The account was closed at the vendor: neither its token nor a renewal is taken.
    d.run_out("a-1");
    d.set(|k| k.refresh.retain(|_, account| account != "a-1"));
    let r = g.call(&alice, "desk_close_ticket", json!({ "id": "7" })).await;
    assert!(needs_connection(&r), "she is asked to connect again: {r}");
    assert!(!d.calls().iter().any(|(tool, _)| tool == "close_ticket"), "{:?}", d.calls());
    assert_eq!(closings(&d).len(), usize::from(warm), "sent once at most, refused, and not again");
    let ended = records_of(&g, "connection.end").await;
    assert_eq!(ended.len(), 1, "{ended:?}");

    // Connected again, the same call waits for a new yes: the approval went with the call that was refused.
    connected(&g, &c, &d, "alice", "a-1").await;
    let r = g.call(&alice, "desk_close_ticket", json!({ "id": "7" })).await;
    assert_eq!(r["structuredContent"]["status"], "waiting_for_approval", "{r}");
    assert!(!d.calls().iter().any(|(tool, _)| tool == "close_ticket"), "{:?}", d.calls());
    let waiting = g.api_as(&ann, "GET", "/approvals", Value::Null).await.ok()["waiting"].as_array().unwrap().len();
    assert_eq!(waiting, 1);
}

#[tokio::test]
async fn where_the_token_cannot_be_renewed_nothing_runs_and_the_approval_is_used() {
    cannot_be_renewed(true).await;
}

#[tokio::test]
async fn where_the_token_cannot_be_renewed_before_the_call_nothing_runs_and_the_approval_is_used() {
    cannot_be_renewed(false).await;
}

/// The server takes neither her token nor the renewed one: the call goes out twice and never a
/// third time, it does not run, and the approval went with it.
#[tokio::test]
async fn where_the_renewed_token_is_refused_too_the_call_is_not_sent_a_third_time() {
    let (c, d) = (company().await, desk().await);
    let g = gateway(&c, &[]).await;
    let (alice, ann, _) = approved_and_waiting(&g, &c, &d, true).await;

    d.set(|k| k.deaf = true);
    let before = d.knows.lock().unwrap().carried.len();
    let r = g.call(&alice, "desk_close_ticket", json!({ "id": "7" })).await;
    assert_eq!(r["isError"], true, "{r}");
    assert!(text(&r).contains("did not take its token, nor a renewed one") && text(&r).contains("connect your account again"), "{r}");
    assert!(!d.calls().iter().any(|(tool, _)| tool == "close_ticket"), "{:?}", d.calls());
    let sent = d.knows.lock().unwrap().carried.len() - before;
    assert_eq!((sent, closings(&d).len(), d.forms("refresh_token").len()), (2, 2, 1), "twice, with one renewal between");
    let refused = g.audit("kind=call&outcome=account_refused").await;
    assert_eq!(refused.len(), 1, "{refused:?}");

    // The server listens again. The approval went with the refused call: the same call waits for a new yes.
    d.set(|k| k.deaf = false);
    let r = g.call(&alice, "desk_close_ticket", json!({ "id": "7" })).await;
    assert_eq!(r["structuredContent"]["status"], "waiting_for_approval", "{r}");
    assert!(!d.calls().iter().any(|(tool, _)| tool == "close_ticket"), "{:?}", d.calls());
    let waiting = g.api_as(&ann, "GET", "/approvals", Value::Null).await.ok()["waiting"].as_array().unwrap().len();
    assert_eq!(waiting, 1);
}

#[tokio::test]
async fn when_the_server_names_other_sign_in_addresses_new_sign_ins_wait() {
    let (c, d) = (company().await, desk().await);
    let g = gateway(&c, &[]).await;
    let (svc, _, _, mut erin) = ready(&g, &c, &d, "reader-1", json!({})).await;
    let alice = c.caller(&g, "alice");
    connected(&g, &c, &d, "alice", "a-1").await;
    let check = || async { g.api("POST", &format!("/services/{svc}/check"), json!({})).await.ok() };
    assert_eq!(check().await["result"], "unchanged");
    assert!(service(&g, &svc).await.get("sign_in_moved").is_none());

    // The vendor's sign-in service now names another place to sign in at and to get tokens from.
    d.set(|k| k.moved = true);
    assert_eq!(check().await["result"], "unchanged", "the tools are as they were");
    let page = service(&g, &svc).await;
    let moved = page["sign_in_moved"].clone();
    // The page shows what was approved and what the server names now.
    assert_eq!(page["identity"]["authorization_url"], format!("{}/authorize", d.id), "{page}");
    assert_eq!(page["identity"]["token_url"], format!("{}/token", d.id), "{page}");
    assert_eq!(moved["authorization_url"], format!("{}/authorize", d.elsewhere), "{page}");
    assert_eq!(moved["token_url"], format!("{}/token", d.elsewhere), "{page}");
    assert!(moved.get("kept_by").is_none(), "{page}");
    let noted = &records_of(&g, "sign_in.moved").await[0];
    assert_eq!(noted["detail"]["approved"]["token_url"], format!("{}/token", d.id), "{noted}");
    assert_eq!(noted["detail"]["named_by_the_server"]["token_url"], format!("{}/token", d.elsewhere), "{noted}");

    // Nobody new is signed in, at either address: not a person, not an agent's account, not the reading account.
    c.groups("bob", &[]);
    let mut bob = signed_in(&g, &c, "bob").await;
    let asked = d.knows.lock().unwrap().asked.len();
    for (browser, body) in [(&mut bob, json!({ "service": "desk" })), (&mut erin, json!({ "service": "desk", "reader": true }))] {
        let r = browser.go_to_desk(&g, &d, body, "x-1").await.expect_err("held");
        assert_eq!(r.status, 409, "{}", r.body);
        assert!(r.body["error"].as_str().unwrap().contains("until a reviewer has decided"), "{}", r.body);
    }
    assert_eq!(d.knows.lock().unwrap().asked.len(), asked);
    // Who is connected goes on, and a token is renewed at the approved address only.
    d.run_out("a-1");
    assert_eq!(g.call(&alice, "desk_whoami", json!({})).await["structuredContent"]["account"], "a-1");
    assert_eq!(d.forms("refresh_token").len(), 1);
    // A second check with the same addresses is the same finding, not a new one.
    check().await;
    assert_eq!(service(&g, &svc).await["sign_in_moved"]["since"], moved["since"]);
    assert_eq!(records_of(&g, "sign_in.moved").await.len(), 1);

    // A new client secret alone lifts nothing: the finding stays as it is, nobody new is signed in, and nobody's connection ends.
    let same = json!({ "identity": page["identity"], "secret": SECRET });
    g.api("PUT", &format!("/services/{svc}/credential"), same.clone()).await.ok();
    assert_eq!(service(&g, &svc).await["sign_in_moved"], moved);
    assert_eq!(bob.go_to_desk(&g, &d, json!({ "service": "desk" }), "x-1").await.expect_err("held").status, 409);
    assert!(records_of(&g, "connection.end").await.is_empty());

    // A reviewer decides that the approved addresses stay. It is a reviewer's decision, about exactly these addresses.
    let (pat, rita) = (g.operator("pat", &["publisher"]).await, g.operator("rita", &["reviewer"]).await);
    let keep = format!("/services/{svc}/keep-sign-in");
    assert_eq!(g.api_as(&pat, "POST", &keep, json!({ "mark": moved["mark"] })).await.status, 403);
    assert_eq!(g.api_as(&rita, "POST", &keep, json!({ "mark": "0".repeat(64) })).await.status, 409);
    let kept = g
        .api_as(&rita, "POST", &keep, json!({ "mark": moved["mark"], "note": "The vendor confirmed a mistake on their side." }))
        .await
        .ok();
    assert_eq!(kept["sign_in_moved"]["kept_by"], "operator:rita", "{kept}");
    assert_eq!(g.api_as(&rita, "POST", &keep, json!({ "mark": moved["mark"] })).await.status, 409, "decided once");
    assert_eq!(records_of(&g, "sign_in.keep").await[0]["actor"], "operator:rita");
    // Storing the client secret again does not undo that decision either.
    g.api("PUT", &format!("/services/{svc}/credential"), same).await.ok();
    assert_eq!(service(&g, &svc).await["sign_in_moved"]["kept_by"], "operator:rita");
    // New sign-ins go on, at the approved addresses.
    let done = bob.connect_with(&g, &d, json!({ "service": "desk" }), "b-2").await;
    assert_eq!(done.location, "/#/connections?service=desk&result=connected", "{}", done.body);
    assert_eq!(g.call(&c.caller(&g, "bob"), "desk_whoami", json!({})).await["structuredContent"]["account"], "b-2");
    // Through all of this nothing was sent to the other place: no browser, no client secret, no token.
    assert!(d.elsewhere().is_empty(), "{:?}", d.elsewhere());

    // The server names the approved addresses again, and then others once more: a new finding, and nobody new is signed in.
    d.set(|k| k.moved = false);
    check().await;
    assert!(service(&g, &svc).await.get("sign_in_moved").is_none());
    assert_eq!(records_of(&g, "sign_in.back").await.len(), 1);
    d.set(|k| k.says = json!({ "revocation_endpoint": format!("{}/revoke", d.elsewhere) }));
    check().await;
    let again = service(&g, &svc).await["sign_in_moved"].clone();
    assert!(again["mark"] != moved["mark"] && again.get("kept_by").is_none(), "{again}");
    let mut carol = signed_in(&g, &c, "carol").await;
    assert_eq!(carol.go_to_desk(&g, &d, json!({ "service": "desk" }), "c-3").await.expect_err("held").status, 409);
    assert!(d.elsewhere().is_empty(), "{:?}", d.elsewhere());

    // The other way out: an administrator stores the setting again. The gateway reads what the server names now,
    // and every connection that was made at the old addresses ends.
    d.set(|k| k.says = json!({}));
    d.set(|k| k.moved = true);
    let mut again = json!({ "identity": { "mode": "user_connection", "client_id": CLIENT }, "secret": SECRET });
    let put = format!("/services/{svc}/credential");
    // Whoever does that says which addresses they were shown. They were shown the ones of the last finding, and the server names others by now.
    again["sign_in_mark"] = service(&g, &svc).await["sign_in_moved"]["mark"].clone();
    let r = g.api("PUT", &put, again.clone()).await;
    assert_eq!(r.status, 409, "{}", r.body);
    assert!(r.body["error"].as_str().unwrap().contains("other sign-in addresses now than the ones you were shown"), "{}", r.body);
    assert_eq!(service(&g, &svc).await["identity"]["token_url"], format!("{}/token", d.id), "nothing was stored");
    assert!(records_of(&g, "connection.end").await.is_empty());
    // After a check the page shows what the server names now, and those are stored.
    check().await;
    again["sign_in_mark"] = service(&g, &svc).await["sign_in_moved"]["mark"].clone();
    g.api("PUT", &put, again).await.ok();
    let page = service(&g, &svc).await;
    assert_eq!(page["identity"]["token_url"], format!("{}/token", d.elsewhere), "{page}");
    assert!(page.get("sign_in_moved").is_none(), "{page}");
    assert_eq!(page["reading_account"], json!({ "connected": false }), "{page}");
    for _ in 0..100 {
        if records_of(&g, "connection.end").await.len() >= 3 {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    assert_eq!(records_of(&g, "connection.end").await.len(), 3, "alice's, bob's and the reading account's");
    assert!(needs_connection(&g.call(&alice, "desk_whoami", json!({})).await));
}

/// Another place to sign in at, as an administrator writes it by hand.
fn at_the_other_place(d: &Desk, client: &str) -> Value {
    json!({ "mode": "user_connection", "client_id": client, "authorization_url": format!("{}/authorize", d.elsewhere),
            "token_url": format!("{}/token", d.elsewhere) })
}

/// Where the gateway sends this browser to sign in for "desk", or the status of its refusal.
async fn sent_to(b: &mut Browser, g: &Gateway) -> Result<String, u16> {
    let a = b.change(g, "POST", "/api/connections/start", json!({ "service": "desk" })).await;
    if a.status == 200 { Ok(a.body["url"].as_str().unwrap().to_string()) } else { Err(a.status) }
}

// People type their vendor password where the sign-in setting sends them. With two-person review
// that is not for one person to change under tools that are in use.
#[tokio::test]
async fn another_sign_in_setting_on_a_live_service_waits_for_a_second_person() {
    let (c, d) = (company().await, desk().await);
    let g = gateway(&c, &["--two-person-review"]).await;
    let (svc, _, _, mut erin) = ready(&g, &c, &d, "reader-1", json!({})).await;
    let alice = c.caller(&g, "alice");
    connected(&g, &c, &d, "alice", "a-1").await;
    let before = service(&g, &svc).await;
    let (put, approve, reject) = (
        format!("/services/{svc}/credential"),
        format!("/services/{svc}/approve-credential-change"),
        format!("/services/{svc}/reject-credential-change"),
    );
    let (pat, rita) = (g.operator("pat", &["publisher"]).await, g.operator("rita", &["reviewer"]).await);
    c.groups("bob", &[]);
    let mut bob = signed_in(&g, &c, "bob").await;

    // Erin signed in for the reading account once more and has not confirmed that account yet.
    erin.connect_with(&g, &d, json!({ "service": "desk", "reader": true }), "reader-2").await;
    assert_eq!(service(&g, &svc).await["reading_account"]["waits"]["account"], "acct-reader-2");

    // An administrator stores another place to sign in at, with another client. It is taken, and nothing of it is in effect.
    let r = g.api("PUT", &put, json!({ "identity": at_the_other_place(&d, "first-other"), "secret": "first-other-secret" })).await;
    assert_eq!(r.status, 202, "{}", r.body);
    assert_eq!(r.body["waits"], true, "{}", r.body);
    let page = service(&g, &svc).await;
    assert_eq!(page["identity"], before["identity"], "the service keeps the setting it has");
    let first = page["credential_change"].clone();
    assert_eq!(first["identity"]["authorization_url"], format!("{}/authorize", d.elsewhere), "{page}");
    assert_eq!(first["identity"]["client_id"], "first-other", "{page}");
    assert_eq!((first["by"].as_str(), first["stored_by_you"].as_bool()), (Some("operator:bootstrap"), Some(true)), "{page}");
    assert!(!page.to_string().contains("first-other-secret") && first.get("sealed").is_none(), "{page}");
    let rita_sees = g.api_as(&rita, "GET", &format!("/services/{svc}"), Value::Null).await.ok();
    assert_eq!(rita_sees["credential_change"]["stored_by_you"], false, "{rita_sees}");

    // Nobody new is signed in meanwhile, at the old place or the new one: not a person, and not the reading account.
    let asked = d.knows.lock().unwrap().asked.len();
    assert_eq!(sent_to(&mut bob, &g).await, Err(409));
    let r = erin.change(&g, "POST", "/api/connections/start", json!({ "service": "desk", "reader": true })).await;
    assert_eq!(r.status, 409, "{}", r.body);
    assert!(r.body["error"].as_str().unwrap().contains("a second person has to approve"), "{}", r.body);
    // Who is connected goes on, and a token is renewed where it was approved, by the client that was approved.
    d.run_out("a-1");
    assert_eq!(g.call(&alice, "desk_whoami", json!({})).await["structuredContent"]["account"], "a-1");
    let renewals = d.forms("refresh_token");
    assert_eq!(renewals.len(), 1);
    assert_eq!(renewals[0]["authorization"], format!("Basic {}", STANDARD.encode(format!("{CLIENT}:{SECRET}"))), "{renewals:?}");

    // Whoever stored it does not approve it, and neither does somebody without the role. A decision names the change it is about.
    let r = g.api("POST", &approve, json!({ "mark": first["mark"] })).await;
    assert_eq!(r.status, 403, "{}", r.body);
    assert!(r.body["error"].as_str().unwrap().contains("someone other than the person who stored this change"), "{}", r.body);
    assert_eq!(g.api_as(&pat, "POST", &approve, json!({ "mark": first["mark"] })).await.status, 403);
    assert_eq!(g.api_as(&pat, "POST", &reject, json!({ "mark": first["mark"] })).await.status, 403);
    assert_eq!(g.api_as(&rita, "POST", &approve, json!({ "mark": "0".repeat(16) })).await.status, 409);
    assert_eq!(service(&g, &svc).await["identity"], before["identity"]);

    // A new client secret for the setting as it is takes effect at once and leaves the change waiting.
    let r = g.api("PUT", &put, json!({ "identity": before["identity"], "secret": SECRET })).await;
    assert_eq!((r.status, r.body.get("waits")), (200, None), "{}", r.body);
    assert_eq!(service(&g, &svc).await["credential_change"]["mark"], first["mark"]);

    // Stored once more, it is another change. Nobody approves what they were not shown.
    let r = g.api("PUT", &put, json!({ "identity": at_the_other_place(&d, "second-other"), "secret": "second-other-secret" })).await;
    assert_eq!(r.status, 202, "{}", r.body);
    let second = service(&g, &svc).await["credential_change"].clone();
    assert!(second["mark"] != first["mark"], "{second}");
    assert_eq!(g.api_as(&rita, "POST", &approve, json!({ "mark": first["mark"] })).await.status, 409);
    assert_eq!(sent_to(&mut bob, &g).await, Err(409));
    // Through all of this nothing went to the other place, and nobody's connection ended.
    assert!(d.elsewhere().is_empty(), "{:?}", d.elsewhere());
    assert_eq!(d.knows.lock().unwrap().asked.len(), asked);
    assert!(records_of(&g, "connection.end").await.is_empty());

    // A second person approves. From then on the setting holds, and people are sent where it says.
    g.api_as(&rita, "POST", &approve, json!({ "mark": second["mark"], "note": "The vendor moved its sign-in." })).await.ok();
    let page = service(&g, &svc).await;
    assert_eq!(page["identity"]["authorization_url"], format!("{}/authorize", d.elsewhere), "{page}");
    assert_eq!(page["identity"]["client_id"], "second-other", "{page}");
    assert!(page.get("credential_change").is_none(), "{page}");
    assert_eq!(g.api_as(&rita, "POST", &approve, json!({ "mark": second["mark"] })).await.status, 409, "decided once");
    let to = sent_to(&mut bob, &g).await.expect("signed in again");
    assert!(to.starts_with(&format!("{}/authorize?", d.elsewhere)) && to.contains("client_id=second-other"), "{to}");
    // The accounts that were connected at the old place end, the reading account too.
    for _ in 0..100 {
        if records_of(&g, "connection.end").await.len() >= 2 {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    assert_eq!(records_of(&g, "connection.end").await.len(), 2, "alice's and the reading account's");
    assert!(needs_connection(&g.call(&alice, "desk_whoami", json!({})).await));
    // The sign-in for the reading account that nobody had confirmed was made at the old place. It went too, and its tokens went back.
    for _ in 0..100 {
        if !records_of(&g, "reading_account.rejected").await.is_empty() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    assert!(page["reading_account"].get("waits").is_none(), "{page}");
    assert!(d.handed_back("reader-2").await, "the tokens of the account that nobody confirmed were handed back");
    // The record says who stored what and who approved it. The one who stored it stays the one who set the credential.
    let proposed = records_of(&g, "service.credential.proposed").await;
    assert_eq!(proposed.len(), 2);
    assert!(proposed.iter().any(|p| p["detail"]["replaces"] == first["mark"] && p["detail"]["mark"] == second["mark"]), "{proposed:?}");
    let approved = &records_of(&g, "service.credential.approved").await[0];
    assert_eq!(
        (approved["actor"].as_str(), approved["detail"]["stored_by"].as_str()),
        (Some("operator:rita"), Some("operator:bootstrap")),
        "{approved}"
    );
    assert_eq!(approved["detail"]["identity_before"]["authorization_url"], format!("{}/authorize", d.id), "{approved}");
    assert_eq!(approved["detail"]["identity"]["authorization_url"], format!("{}/authorize", d.elsewhere), "{approved}");
    assert_eq!(page["credential_changed"]["by"], "operator:bootstrap", "{page}");
    assert!(!g.audit("limit=1000").await.iter().any(|r| r.to_string().contains("other-secret")), "no secret in the record");
}

#[tokio::test]
async fn a_sign_in_setting_that_waits_can_be_turned_down() {
    let (c, d) = (company().await, desk().await);
    let g = gateway(&c, &["--two-person-review"]).await;
    let (svc, ..) = ready(&g, &c, &d, "reader-1", json!({})).await;
    let before = service(&g, &svc).await;
    let rita = g.operator("rita", &["reviewer"]).await;
    c.groups("bob", &[]);
    let mut bob = signed_in(&g, &c, "bob").await;
    let put = format!("/services/{svc}/credential");
    let stored = g.api("PUT", &put, json!({ "identity": at_the_other_place(&d, "other"), "secret": "other-secret" })).await;
    assert_eq!(stored.status, 202, "{}", stored.body);
    assert_eq!(sent_to(&mut bob, &g).await, Err(409));
    let reject = format!("/services/{svc}/reject-credential-change");
    assert_eq!(g.api_as(&rita, "POST", &reject, json!({ "mark": "0".repeat(16) })).await.status, 409);
    let mark = stored.body["credential_change"]["mark"].clone();
    g.api_as(&rita, "POST", &reject, json!({ "mark": mark, "note": "Nobody knows this address." })).await.ok();
    // The service keeps what it had, and people are signed in there again.
    let page = service(&g, &svc).await;
    assert_eq!(page["identity"], before["identity"]);
    assert!(page.get("credential_change").is_none(), "{page}");
    let to = sent_to(&mut bob, &g).await.expect("signed in again");
    assert!(to.starts_with(&format!("{}/authorize?", d.id)), "{to}");
    let turned_down = &records_of(&g, "service.credential.rejected").await[0];
    assert_eq!(turned_down["detail"]["note"], "Nobody knows this address.", "{turned_down}");
    assert_eq!(g.api_as(&rita, "POST", &format!("/services/{svc}/approve-credential-change"), json!({ "mark": mark })).await.status, 409);
    assert!(d.elsewhere().is_empty(), "{:?}", d.elsewhere());
}

/// One change waits at a time, and an approval is of the change it names. Between the moment an
/// approval reads the change and the moment it writes, another one can take its place: the write
/// is of exactly the change that was read, or of nothing.
#[tokio::test]
async fn an_approval_writes_the_change_it_names_or_nothing() {
    let (c, d) = (company().await, desk().await);
    let g = gateway(&c, &["--two-person-review"]).await;
    let (svc, ..) = ready(&g, &c, &d, "reader-1", json!({})).await;
    let before = service(&g, &svc).await;
    let rita = g.operator("rita", &["reviewer"]).await;
    let put = format!("/services/{svc}/credential");
    let first = g.api("PUT", &put, json!({ "identity": at_the_other_place(&d, "first"), "secret": "first-secret" })).await;
    assert_eq!(first.status, 202, "{}", first.body);
    let second = g.api("PUT", &put, json!({ "identity": at_the_other_place(&d, "second"), "secret": "second-secret" })).await;
    assert_eq!(second.status, 202, "{}", second.body);
    let (first_mark, second_mark) = (first.body["credential_change"]["mark"].clone(), second.body["credential_change"]["mark"].clone());
    assert_ne!(first_mark, second_mark);
    // The second took the place of the first, and the record says which one it replaced.
    let proposed = records_of(&g, "service.credential.proposed").await;
    assert_eq!(proposed.len(), 2, "{proposed:?}");
    assert_eq!(proposed.iter().filter(|r| r["detail"]["replaces"] == first_mark).count(), 1, "{proposed:?}");
    assert_eq!(service(&g, &svc).await["credential_change"]["identity"]["client_id"], "second");
    // An approval of the first is of a change that is no more.
    let approve = format!("/services/{svc}/approve-credential-change");
    assert_eq!(g.api_as(&rita, "POST", &approve, json!({ "mark": first_mark })).await.status, 409);
    // And one that had read the first before the second was stored finds at the write that another one waits.
    let identity: kronborg::domain::UpstreamIdentity = serde_json::from_value(first.body["credential_change"]["identity"].clone()).unwrap();
    let write = kronborg::db::CredentialWrite {
        secret: Some(("http://127.0.0.1", "sealed-under-the-first")),
        auth: &kronborg::domain::UpstreamAuth::None,
        identity: Some(&identity),
        by: "operator:bootstrap",
        unless_live: false,
        waiting: kronborg::db::Waiting::Is(first_mark.as_str().unwrap()),
        over: None,
    };
    let written = g.app.db.change_credential(&svc, &write).await.unwrap();
    assert_eq!(written, kronborg::db::Written::Gone, "the first change was written though the second waits");
    g.app.commit().await.unwrap();
    let page = service(&g, &svc).await;
    assert_eq!(page["identity"], before["identity"], "{page}");
    assert_eq!(page["credential_change"]["mark"], second_mark, "{page}");
    // The second is approved as stored.
    g.api_as(&rita, "POST", &approve, json!({ "mark": second_mark, "note": "The vendor moved." })).await.ok();
    let page = service(&g, &svc).await;
    assert_eq!(page["identity"]["client_id"], "second", "{page}");
    assert!(page.get("credential_change").is_none(), "{page}");
}

#[tokio::test]
async fn without_two_person_review_one_person_changes_the_sign_in_setting_and_the_record_says_so() {
    let (c, d) = (company().await, desk().await);
    let g = gateway(&c, &[]).await;
    let (svc, ..) = ready(&g, &c, &d, "reader-1", json!({})).await;
    let before = service(&g, &svc).await;
    let put = format!("/services/{svc}/credential");
    // A new client secret alone is no other setting.
    g.api("PUT", &put, json!({ "identity": before["identity"], "secret": SECRET })).await.ok();
    let r = g.api("PUT", &put, json!({ "identity": at_the_other_place(&d, "other"), "secret": "other-secret" })).await;
    assert_eq!((r.status, r.body.get("waits")), (200, None), "{}", r.body);
    let page = service(&g, &svc).await;
    assert_eq!(page["identity"]["authorization_url"], format!("{}/authorize", d.elsewhere), "{page}");
    assert!(page.get("credential_change").is_none(), "{page}");
    let records = records_of(&g, "service.credential").await;
    let marked: Vec<&Value> = records.iter().filter(|r| r["detail"]["decided_by_one_person"] == true).collect();
    assert_eq!(marked.len(), 1, "{records:?}");
    assert_eq!(marked[0]["detail"]["identity"]["client_id"], "other", "{records:?}");
    assert!(records_of(&g, "service.credential.proposed").await.is_empty());
}

#[tokio::test]
async fn a_token_goes_only_to_the_address_people_signed_in_for() {
    let (c, d) = (company().await, desk().await);
    let g = gateway(&c, &[]).await;
    let (svc, _, _, _) = ready(&g, &c, &d, "reader-1", json!({})).await;
    let alice = c.caller(&g, "alice");
    connected(&g, &c, &d, "alice", "a-1").await;

    // A revision cannot point the service at another address: the tools would be read there with the reading account's token.
    let other = format!("{}/mcp", d.elsewhere);
    let r = g.api("POST", &format!("/services/{svc}/revisions"), json!({ "base_url": other })).await;
    assert_eq!(r.status, 400, "{}", r.body);
    assert!(r.body["error"].as_str().unwrap().contains("another address than the MCP server that people signed in for"), "{}", r.body);
    // Nor does a spelling of the same host with another path get a token.
    let r = g.api("POST", &format!("/services/{svc}/revisions"), json!({ "base_url": format!("{}/other", d.host) })).await;
    assert_eq!(r.status, 400, "{}", r.body);
    assert!(d.elsewhere().is_empty(), "{:?}", d.elsewhere());
    assert_eq!(g.call(&alice, "desk_whoami", json!({})).await["structuredContent"]["account"], "a-1");

    // Should the setting in the database ever name another address than the approved revision, no token leaves the gateway.
    let moved = |s: &mut kronborg::domain::Service| {
        if let Some(kronborg::domain::UpstreamIdentity::Known(kronborg::domain::PerCaller::UserConnection { resource, .. })) =
            &mut s.identity
        {
            *resource = other.clone();
        }
        true
    };
    g.app.db.modify(kronborg::db::Table::Services, &svc, moved).await.unwrap();
    g.app.commit().await.unwrap();
    let r = g.call(&alice, "desk_whoami", json!({})).await;
    assert_eq!(r["isError"], true, "{r}");
    assert!(text(&r).contains("not the address of the MCP server that people signed in for"), "{r}");
    assert_eq!(d.calls().len(), 1, "{:?}", d.calls());
    assert!(d.elsewhere().is_empty(), "{:?}", d.elsewhere());
}

#[tokio::test]
async fn what_the_server_says_about_signing_in_is_checked() {
    let (c, d) = (company().await, desk().await);
    let g = gateway(&c, &[]).await;
    let with = |identity: Value| {
        let mut v = new_service(&d);
        v["identity"] = identity;
        v["secret"] = SECRET.into();
        v
    };
    let refused = |r: Reply, words: &str| {
        assert_eq!(r.status, 400, "{}", r.body);
        assert!(r.body["error"].as_str().unwrap().contains(words), "{words}: {}", r.body);
        assert!(r.body.get("sign_in").is_none(), "{}", r.body);
    };
    let by_hand = json!({ "mode": "user_connection", "client_id": CLIENT, "authorization_url": format!("{}/authorize", d.id),
        "token_url": format!("{}/token", d.id), "issuer": d.id });

    // The setting.
    let r = g.api("POST", "/services", with(json!({ "mode": "token_exchange", "client_id": CLIENT }))).await;
    refused(r, "the mode is user_connection");
    let r = g
        .api("POST", "/services", with(json!({ "mode": "user_connection", "client_id": CLIENT, "token_url": format!("{}/token", d.id) })))
        .await;
    refused(r, "Leave authorization_url, token_url");
    let mut found = by_hand.clone();
    found["found_at"] = format!("{}/.well-known/oauth-protected-resource/mcp", d.host).into();
    refused(g.api("POST", "/services", with(found)).await, "only the gateway sets it");
    let mut other = by_hand.clone();
    other["resource"] = format!("{}/mcp", d.elsewhere).into();
    refused(g.api("POST", "/services", with(other)).await, "the gateway sets it");
    let mut named = by_hand.clone();
    named["resource_as"] = format!("{}/", d.elsewhere).into();
    refused(g.api("POST", "/services", with(named)).await, "its address or an address above it");
    let mut no_secret = with(json!({ "mode": "user_connection", "client_id": CLIENT }));
    no_secret["secret"] = "".into();
    refused(g.api("POST", "/services", no_secret).await, "The client secret is missing");
    let mut http = with(by_hand.clone());
    http["kind"] = "http".into();
    refused(g.api("POST", "/services", http).await, "For an HTTP API, register the service first");
    // At an HTTP API the fields of an MCP server mean nothing, and are not stored.
    let (api, _) = g.register().await;
    let mut for_api = by_hand.clone();
    for_api["resource"] = d.mcp.clone().into();
    let r = g.api("PUT", &format!("/services/{api}/credential"), json!({ "identity": for_api, "secret": SECRET })).await;
    refused(r, "are for an upstream MCP server");
    // Nor has an HTTP API a reading account, also where each person connects an account there.
    g.api("PUT", &format!("/services/{api}/credential"), json!({ "identity": by_hand, "secret": SECRET })).await.ok();
    c.groups("erin", &["kronborg-admin"]);
    let mut erin = signed_in(&g, &c, "erin").await;
    let r = erin.change(&g, "POST", "/api/connections/start", json!({ "service": "shop", "reader": true })).await;
    assert_eq!(r.status, 400, "{}", r.body);
    assert!(r.body["error"].as_str().unwrap().contains("A reading account is for an upstream MCP server"), "{}", r.body);
    assert!(d.knows.lock().unwrap().asked.is_empty(), "nobody was sent to sign in");

    // What the server publishes. No document about itself:
    d.set(|k| k.about = Some(Value::Null));
    refused(g.api("POST", "/services", new_service(&d)).await, "names no document that says where to sign in");
    refused(
        g.api("POST", "/services", with(json!({ "mode": "user_connection", "client_id": CLIENT }))).await,
        "could not be read from the MCP server",
    );
    // A document about another server:
    let about = |resource: String, servers: Value| json!({ "resource": resource, "authorization_servers": servers });
    d.set(|k| k.about = Some(about(format!("{}/mcp", d.elsewhere), json!([d.id]))));
    refused(g.api("POST", "/services", new_service(&d)).await, "is about another server");
    // No authorization server, and one that is no address:
    d.set(|k| k.about = Some(about(d.mcp.clone(), json!([]))));
    refused(g.api("POST", "/services", new_service(&d)).await, "names no authorization server");
    d.set(|k| k.about = Some(about(d.mcp.clone(), json!(["desk-id"]))));
    refused(g.api("POST", "/services", new_service(&d)).await, "is not an address that can be read");
    d.set(|k| k.about = None);
    // A sign-in service that names itself otherwise than the server names it, and one that does not say it takes PKCE:
    d.set(|k| k.says = json!({ "issuer": format!("{}/", d.id) }));
    refused(g.api("POST", "/services", new_service(&d)).await, "publishes no document about itself that names it as the issuer");
    d.set(|k| k.says = json!({ "code_challenge_methods_supported": ["plain"] }));
    refused(g.api("POST", "/services", new_service(&d)).await, "does not say that it supports PKCE with S256");
    // One whose addresses are not encrypted and outside the networks that were opened, each in turn:
    for named in ["authorization_endpoint", "token_endpoint", "revocation_endpoint"] {
        d.set(|k| k.says = json!({ named: "http://desk-id.example/oauth" }));
        let r = g.api("POST", "/services", new_service(&d)).await;
        refused(r, "which cannot be used: it is not encrypted");
    }
    // One that takes a client secret in no way this version knows:
    d.set(|k| k.says = json!({ "token_endpoint_auth_methods_supported": ["private_key_jwt"] }));
    let r = g.api("POST", "/services", new_service(&d)).await;
    assert_eq!((r.status, r.body["sign_in"]["client_auth"].clone()), (400, json!([])), "{}", r.body);
    refused(
        g.api("POST", "/services", with(json!({ "mode": "user_connection", "client_id": CLIENT }))).await,
        "in neither of the two ways",
    );
    // One that takes it in the form only: the setting follows, whatever was asked.
    d.set(|k| k.says = json!({ "token_endpoint_auth_methods_supported": ["client_secret_post"] }));
    assert!(g.api("GET", "/services", Value::Null).await.ok().as_array().unwrap().len() == 1, "only the HTTP API is registered so far");
    let made = g.api("POST", "/services", with(json!({ "mode": "user_connection", "client_id": CLIENT }))).await.ok();
    assert_eq!(made["identity"]["client_auth"], "post", "{made}");
    assert!(d.elsewhere().is_empty(), "{:?}", d.elsewhere());
    // Nothing of this sent the client secret anywhere.
    assert!(d.knows.lock().unwrap().forms.is_empty());

    // Addresses written by hand hold as written, and nothing is compared with what the server names later.
    let mut by_hand_desk = with(by_hand.clone());
    by_hand_desk["slug"] = "desk-by-hand".into();
    let made = g.api("POST", "/services", by_hand_desk).await.ok();
    assert!(made["identity"].get("found_at").is_none() && made["identity"]["resource"] == d.mcp, "{made}");
    let svc = made["id"].as_str().unwrap().to_string();
    d.set(|k| k.says = json!({}));
    d.set(|k| k.moved = true);
    read_as(&mut erin, &g, &d, ("desk-by-hand", &svc), "reader-1").await;
    g.api("POST", &format!("/services/{svc}/check"), json!({})).await.ok();
    assert!(service(&g, &svc).await.get("sign_in_moved").is_none());
    assert!(d.elsewhere().is_empty(), "{:?}", d.elsewhere());
}

#[tokio::test]
async fn a_sign_in_service_that_says_it_names_itself_is_held_to_it() {
    let (c, d) = (company().await, desk().await);
    let g = gateway(&c, &[]).await;
    let svc = register(&g, &d).await;
    c.groups("erin", &["kronborg-admin"]);
    let mut erin = signed_in(&g, &c, "erin").await;

    // The answer that comes back through the browser does not say who it is from.
    d.set(|k| k.silent = true);
    let done = erin.connect_with(&g, &d, json!({ "service": "desk", "reader": true }), "reader-1").await;
    assert_eq!(done.location, format!("/#/services/{svc}?reading=issuer"), "{}", done.body);
    assert!(d.forms("authorization_code").is_empty(), "the code was not sent anywhere");
    assert_eq!(service(&g, &svc).await["reading_account"], json!({ "connected": false }));
    let refused = g.audit("limit=50").await.into_iter().find(|r| r["outcome"] == "denied" || r["outcome"] == "refused");
    assert!(refused.is_some_and(|r| r.to_string().contains("did not name itself")), "the refusal is on record");

    // With it, the reading account is connected and the tools are read.
    d.set(|k| k.silent = false);
    read_as(&mut erin, &g, &d, ("desk", &svc), "reader-1").await;
    assert!(service(&g, &svc).await["pending"].is_object());
}

#[tokio::test]
async fn a_reading_account_whose_token_the_server_does_not_take_is_said_on_the_page() {
    let (c, d) = (company().await, desk().await);
    let g = gateway(&c, &[]).await;
    let svc = register(&g, &d).await;
    c.groups("erin", &["kronborg-admin"]);
    let mut erin = signed_in(&g, &c, "erin").await;

    // The sign-in works, and the MCP server takes no token at all: not the first, not a renewed one.
    d.set(|k| k.deaf = true);
    let said = read_as(&mut erin, &g, &d, ("desk", &svc), "reader-1").await;
    assert_eq!(said.body, json!({ "ok": true, "read": { "ok": false } }), "connected, and not read");
    let page = service(&g, &svc).await;
    assert_eq!(page["reading_account"]["connected"], true, "{page}");
    assert_eq!(page["last_check"]["result"], "error", "{page}");
    assert!(
        page["last_check"]["message"].as_str().unwrap().contains("did not take the reading account's token, nor a renewed one"),
        "{page}"
    );
    assert!(page["pending"].is_null() && page["live"].is_null(), "{page}");
    assert_eq!(d.forms("refresh_token").len(), 1, "renewed once, and asked once more");
    assert_eq!(carried(&d, "tools/list").len(), 0, "the server never got as far as listing");

    // The server takes tokens again. A check reads the tools now, and they wait for review.
    d.set(|k| k.deaf = false);
    let check = g.api("POST", &format!("/services/{svc}/check"), json!({})).await.ok();
    assert_eq!(check["result"], "changed", "{check}");
    let page = service(&g, &svc).await;
    assert_eq!(page["pending"]["origin"], "upload", "{page}");
    assert!(page["live"].is_null(), "nothing is live before a reviewer approved it: {page}");
    // Whoever asked for the check submitted what it read. It was read with the account that Erin
    // connected, so she is an author of it as well.
    let rev = g.api("GET", &format!("/revisions/{}", page["pending"]["id"].as_str().unwrap()), Value::Null).await.ok();
    assert_eq!(rev["created_by"], "operator:bootstrap", "{rev}");
    assert!(rev["contributors"].as_array().unwrap().contains(&json!("user:erin")), "{rev}");
}

/// The account that waits to be confirmed as the reading account of `svc`, as the service's page shows it.
async fn waiting_account(g: &Gateway, svc: &str) -> Value {
    service(g, svc).await["reading_account"]["waits"].clone()
}

// A browser that is signed in at the server comes back as that account, whichever was meant. So
// the server is asked to have the person sign in, and the account that comes back is shown to the
// one who signed in before anything is read with it.
#[tokio::test]
async fn the_reading_account_is_asked_to_sign_in_and_is_used_only_after_it_is_confirmed() {
    let (c, d) = (company().await, desk().await);
    let g = gateway(&c, &[]).await;
    let svc = register(&g, &d).await;
    for admin in ["erin", "dana"] {
        c.groups(admin, &["kronborg-admin"]);
    }
    let (mut erin, mut dana) = (signed_in(&g, &c, "erin").await, signed_in(&g, &c, "dana").await);
    let pat = g.operator("pat", &["publisher", "reviewer"]).await;
    let (confirm_at, reject_at) = (format!("/services/{svc}/confirm-reading-account"), format!("/services/{svc}/reject-reading-account"));

    // Erin's browser is signed in at Desk as herself. Asked to sign in, she types the reading account's name.
    d.set(|k| k.types = "reader-1".into());
    let done = erin.connect_with(&g, &d, json!({ "service": "desk", "reader": true }), "erin-own").await;
    assert_eq!((done.status, done.location), (303, format!("/#/services/{svc}?reading=confirm")), "{}", done.body);
    assert_eq!(d.knows.lock().unwrap().asked[0]["prompt"], "login", "the server is asked to have her sign in");

    // What came back is shown to her, and it is no connection yet.
    let page = erin.get(&g, &format!("/api/services/{svc}")).await.body;
    let waits = page["reading_account"]["waits"].clone();
    assert_eq!(page["reading_account"]["connected"], false, "{page}");
    assert_eq!(
        (waits["account"].as_str(), waits["by"].as_str(), waits["by_you"].as_bool()),
        (Some("acct-reader-1"), Some("user:erin"), Some(true)),
        "{page}"
    );
    assert!(page["pending"].is_null(), "{page}");
    assert!(g.app.db.connections(Some(&svc)).await.unwrap().is_empty(), "it is no connection");
    // A check reads nothing with it either.
    let check = g.api("POST", &format!("/services/{svc}/check"), json!({})).await;
    assert!(check.body.to_string().contains("no reading account is connected"), "{}", check.body);
    assert!(d.knows.lock().unwrap().listed.is_empty(), "nothing is read with an account that nobody confirmed");
    let signed = records_of(&g, "reading_account.signed_in").await;
    assert_eq!(signed.len(), 1, "{signed:?}");
    assert_eq!(
        (signed[0]["actor"].as_str(), signed[0]["detail"]["account"].as_str(), &signed[0]["detail"]["mark"]),
        (Some("user:erin"), Some("acct-reader-1"), &waits["mark"]),
        "{signed:?}"
    );

    // Only she can say which account she typed the password of: not another administrator, and not
    // an operator's token. Nobody decides without the admin role. A decision names the sign-in it is about.
    let yes = json!({ "mark": waits["mark"] });
    let r = dana.change(&g, "POST", &format!("/api{confirm_at}"), yes.clone()).await;
    assert_eq!(r.status, 403, "{}", r.body);
    assert!(r.body["error"].as_str().unwrap().contains("Only the person who signed in"), "{}", r.body);
    assert_eq!(dana.get(&g, &format!("/api/services/{svc}")).await.body["reading_account"]["waits"]["by_you"], false);
    assert_eq!(g.api("POST", &confirm_at, yes.clone()).await.status, 403);
    assert_eq!(g.api_as(&pat, "POST", &confirm_at, yes.clone()).await.status, 403);
    assert_eq!(g.api_as(&pat, "POST", &reject_at, yes.clone()).await.status, 403);
    let r = erin.change(&g, "POST", &format!("/api{confirm_at}"), json!({ "mark": "con_another" })).await;
    assert_eq!(r.status, 409, "{}", r.body);
    assert!(d.knows.lock().unwrap().listed.is_empty());
    assert_eq!(waiting_account(&g, &svc).await["mark"], waits["mark"], "it still waits");

    // She confirms. Now it is the reading account: the tools are read with it and wait for review.
    let said = confirm(&mut erin, &g, &svc).await;
    assert_eq!((said.status, &said.body), (200, &json!({ "ok": true, "read": { "ok": true, "revision": 1 } })));
    assert_eq!(d.knows.lock().unwrap().listed, ["reader-1"]);
    let page = service(&g, &svc).await;
    let reading = &page["reading_account"];
    assert_eq!(
        (reading["connected"].as_bool(), reading["account"].as_str(), reading["made_by"].as_str(), reading.get("waits")),
        (Some(true), Some("acct-reader-1"), Some("user:erin"), None),
        "{page}"
    );
    assert_eq!(reading["id"], waits["mark"], "the connection is the sign-in that she confirmed");
    assert!(page["pending"].is_object(), "{page}");
    let made = records_of(&g, "connection.create").await;
    assert_eq!(made.len(), 1, "{made:?}");
    assert_eq!(
        (made[0]["actor"].as_str(), made[0]["detail"]["owner"].as_str(), made[0]["detail"]["confirmed"].as_bool()),
        (Some("user:erin"), Some("the reading account"), Some(true)),
        "{made:?}"
    );
    // Said once.
    assert_eq!(erin.change(&g, "POST", &format!("/api{confirm_at}"), yes).await.status, 409);
    assert_eq!(records_of(&g, "connection.create").await.len(), 1);

    // No answer and no record holds a token or the client secret.
    let everything = format!("{page}{waits}{}", serde_json::to_string(&g.audit("limit=200").await).unwrap());
    for secret in d.tokens().iter().map(String::as_str).chain([SECRET]) {
        assert!(!everything.contains(secret), "an answer or a record holds {secret}");
    }
}

// The account that came back is not the one that was meant. It is turned down and its tokens go
// back, and the reading account that was confirmed before goes on reading all the while.
#[tokio::test]
async fn an_account_that_is_not_the_reading_account_is_turned_down() {
    let (c, d) = (company().await, desk().await);
    let g = gateway(&c, &[]).await;
    let (svc, _, _, mut erin) = ready(&g, &c, &d, "reader-1", json!({})).await;
    let (confirm_at, reject_at) =
        (format!("/api/services/{svc}/confirm-reading-account"), format!("/services/{svc}/reject-reading-account"));
    let rejected_for = |records: &[Value], account: &str| -> Option<Value> {
        records.iter().find(|r| r["detail"]["account"] == format!("acct-{account}")).cloned()
    };

    // A person's own account is not asked for again: their browser is signed in at the server as them.
    connected(&g, &c, &d, "alice", "a-1").await;
    let asked = d.knows.lock().unwrap().asked.clone();
    assert_eq!((asked[0].get("prompt").map(String::as_str), asked[1].get("prompt")), (Some("login"), None), "{asked:?}");

    // Erin connects the reading account again. Her browser is signed in at Desk as herself, and
    // this time she signs in as herself where Desk asks.
    let again = json!({ "service": "desk", "reader": true });
    let done = erin.connect_with(&g, &d, again.clone(), "erin-own").await;
    assert_eq!(done.location, format!("/#/services/{svc}?reading=confirm"), "{}", done.body);
    let page = service(&g, &svc).await;
    let wrong = page["reading_account"]["waits"].clone();
    assert_eq!(
        (page["reading_account"]["account"].as_str(), wrong["account"].as_str()),
        (Some("acct-reader-1"), Some("acct-erin-own")),
        "{page}"
    );
    // The reading account that she confirmed goes on reading meanwhile.
    d.set(|k| k.description = "Closes a ticket for good.".into());
    assert_eq!(g.api("POST", &format!("/services/{svc}/check"), json!({})).await.ok()["result"], "changed");
    let listed = d.knows.lock().unwrap().listed.clone();
    assert!(listed.last().is_some_and(|l| l == "reader-1") && !listed.iter().any(|l| l == "erin-own"), "{listed:?}");

    // Any administrator turns it down. Its tokens are handed back, and the record says why.
    g.api("POST", &reject_at, json!({ "mark": wrong["mark"] })).await.ok();
    let page = service(&g, &svc).await;
    assert!(page["reading_account"].get("waits").is_none() && page["reading_account"]["account"] == "acct-reader-1", "{page}");
    assert!(d.tokens_of("erin-own").is_empty() && !d.tokens_of("reader-1").is_empty(), "handed back, and only these");
    let rejected = records_of(&g, "reading_account.rejected").await;
    assert_eq!(rejected.len(), 1, "{rejected:?}");
    let r = rejected_for(&rejected, "erin-own").expect("on record");
    assert_eq!((r["actor"].as_str(), r["detail"]["signed_in_by"].as_str()), (Some("operator:bootstrap"), Some("user:erin")), "{r}");
    assert!(r["detail"]["reason"].as_str().unwrap().contains("not the reading account"), "{r}");
    // What was turned down is not confirmed afterwards, and not turned down twice.
    let r = erin.change(&g, "POST", &confirm_at, json!({ "mark": wrong["mark"] })).await;
    assert_eq!(r.status, 409, "{}", r.body);
    assert_eq!(g.api("POST", &reject_at, json!({ "mark": wrong["mark"] })).await.status, 409);

    // One sign-in waits at a time. A second one takes the place of the first, whose tokens go back.
    erin.connect_with(&g, &d, again.clone(), "wrong-1").await;
    erin.connect_with(&g, &d, again.clone(), "wrong-2").await;
    let second = waiting_account(&g, &svc).await;
    assert_eq!(second["account"], "acct-wrong-2", "{second}");
    assert!(d.tokens_of("wrong-1").is_empty() && !d.tokens_of("wrong-2").is_empty());
    let r = rejected_for(&records_of(&g, "reading_account.rejected").await, "wrong-1").expect("on record");
    assert!(r["detail"]["reason"].as_str().unwrap().contains("signed in to again"), "{r}");
    // A decision names the sign-in by its mark. Under the mark of one that is gone, nothing is taken away.
    assert_eq!(g.api("POST", &reject_at, json!({ "mark": wrong["mark"] })).await.status, 409);
    // The gateway leaves it alone while the hour is not over.
    kronborg::connections::sweep(&g.app).await;
    assert_eq!(waiting_account(&g, &svc).await["account"], "acct-wrong-2");
    assert!(!d.tokens_of("wrong-2").is_empty(), "nothing was handed back");
    // And confirming takes the admin role when it is done, not only when the sign-in began.
    c.groups("erin", &["kronborg-publisher"]);
    let mut no_longer = signed_in(&g, &c, "erin").await;
    let r = no_longer.change(&g, "POST", &confirm_at, json!({ "mark": second["mark"] })).await;
    assert_eq!(r.status, 403, "{}", r.body);
    assert_eq!(waiting_account(&g, &svc).await["account"], "acct-wrong-2");
    c.groups("erin", &["kronborg-admin"]);
    let mut erin = signed_in(&g, &c, "erin").await;

    // Left for more than an hour, it is confirmed no more, and the gateway lets go of it.
    let an_hour_ago = |w: &mut kronborg::domain::Watch| {
        w.reader_waits.as_mut().unwrap().at -= 3601;
        true
    };
    g.app.db.modify_watch(&svc, an_hour_ago).await.unwrap();
    assert!(waiting_account(&g, &svc).await.is_null());
    let r = erin.change(&g, "POST", &confirm_at, json!({ "mark": second["mark"] })).await;
    assert_eq!(r.status, 409, "{}", r.body);
    kronborg::connections::sweep(&g.app).await;
    assert!(g.app.db.watch(&svc).await.unwrap().reader_waits.is_none());
    assert!(d.tokens_of("wrong-2").is_empty());
    let r = rejected_for(&records_of(&g, "reading_account.rejected").await, "wrong-2").expect("on record");
    assert_eq!(r["actor"], "gateway", "{r}");
    assert!(r["detail"]["reason"].as_str().unwrap().contains("within an hour"), "{r}");

    // A sign-in whose tokens were not made for this service as it is set now is no connection
    // here, however it came to wait.
    erin.connect_with(&g, &d, again, "wrong-3").await;
    let third = waiting_account(&g, &svc).await;
    let for_another = g.app.keys.seal("connection|made for another setting", b"a token");
    let swapped = |w: &mut kronborg::domain::Watch| {
        w.reader_waits.as_mut().unwrap().access = for_another.clone();
        true
    };
    g.app.db.modify_watch(&svc, swapped).await.unwrap();
    let r = erin.change(&g, "POST", &confirm_at, json!({ "mark": third["mark"] })).await;
    assert_eq!(r.status, 409, "{}", r.body);
    assert!(r.body["error"].as_str().unwrap().contains("changed after the sign-in"), "{}", r.body);
    assert!(waiting_account(&g, &svc).await.is_null());

    // Through all of it the reading account stayed the one that she confirmed.
    assert_eq!(service(&g, &svc).await["reading_account"]["account"], "acct-reader-1");
    let made = records_of(&g, "connection.create").await;
    assert_eq!(made.iter().filter(|r| r["detail"]["owner"] == "the reading account").count(), 1, "{made:?}");
    assert!(!d.tokens_of("reader-1").is_empty());
}

// Many sign-in services keep one grant for an account and a client: a token that is handed back
// takes the account's other tokens with it. Whatever becomes of one more sign-in to the account
// that reads, the reading account keeps its tokens. They go back when another account reads.
#[tokio::test]
async fn signing_in_to_the_reading_account_once_more_does_not_end_the_one_that_reads() {
    let (c, d) = (company().await, desk().await);
    d.set(|k| k.one_grant = true);
    let g = gateway(&c, &[]).await;
    let (svc, _, _, mut erin) = ready(&g, &c, &d, "reader-1", json!({})).await;
    let again = json!({ "service": "desk", "reader": true });
    let reject_at = format!("/services/{svc}/reject-reading-account");
    // The reading account reads, with a token that it has to renew first.
    let reads_as = |account: &'static str| {
        let (g, d, svc) = (&g, &d, &svc);
        async move {
            d.run_out(account);
            let said = g.api("POST", &format!("/services/{svc}/check"), json!({})).await.ok();
            assert_eq!(said["result"], "unchanged", "{said}");
            assert_eq!(d.knows.lock().unwrap().listed.last().map(String::as_str), Some(account));
        }
    };
    let newest =
        |records: Vec<Value>| (records.len(), records[0]["outcome"].as_str().map(String::from), records[0]["detail"]["reason"].clone());
    let same = "the same account is still connected here, and taking these tokens back could end that connection at the API too";
    assert!(records_of(&g, "connection.revoke").await.is_empty());

    // Erin signs in to it once more and an administrator turns that down.
    erin.connect_with(&g, &d, again.clone(), "reader-1").await;
    let waits = waiting_account(&g, &svc).await;
    assert_eq!(waits["account"], "acct-reader-1", "{waits}");
    g.api("POST", &reject_at, json!({ "mark": waits["mark"] })).await.ok();
    assert_eq!(newest(records_of(&g, "connection.revoke").await), (1, Some("kept".into()), json!(same)));
    assert!(d.knows.lock().unwrap().revoked.is_empty());
    reads_as("reader-1").await;

    // Once more, and then again before the first was confirmed: the first gives way, and is kept.
    erin.connect_with(&g, &d, again.clone(), "reader-1").await;
    erin.connect_with(&g, &d, again.clone(), "reader-1").await;
    assert_eq!(newest(records_of(&g, "connection.revoke").await), (2, Some("kept".into()), json!(same)));
    // Nobody confirms the second within the hour.
    let an_hour_ago = |w: &mut kronborg::domain::Watch| {
        w.reader_waits.as_mut().unwrap().at -= 3601;
        true
    };
    g.app.db.modify_watch(&svc, an_hour_ago).await.unwrap();
    kronborg::connections::sweep(&g.app).await;
    assert!(g.app.db.watch(&svc).await.unwrap().reader_waits.is_none());
    assert_eq!(newest(records_of(&g, "connection.revoke").await), (3, Some("kept".into()), json!(same)));
    assert!(d.knows.lock().unwrap().revoked.is_empty());
    reads_as("reader-1").await;

    // Once more, and she confirms it. It takes the place of the connection that read, whose tokens are kept.
    erin.connect_with(&g, &d, again.clone(), "reader-1").await;
    assert_eq!(confirm(&mut erin, &g, &svc).await.status, 200);
    assert_eq!(newest(records_of(&g, "connection.revoke").await), (4, Some("kept".into()), json!(same)));
    assert!(d.knows.lock().unwrap().revoked.is_empty());
    reads_as("reader-1").await;

    // Another account signs in and is turned down. That one is handed back, and the reading account is not touched.
    erin.connect_with(&g, &d, again.clone(), "reader-2").await;
    let waits = waiting_account(&g, &svc).await;
    g.api("POST", &reject_at, json!({ "mark": waits["mark"] })).await.ok();
    assert_eq!(newest(records_of(&g, "connection.revoke").await), (5, Some("ok".into()), Value::Null));
    assert!(d.tokens_of("reader-2").is_empty() && !d.tokens_of("reader-1").is_empty());
    reads_as("reader-1").await;

    // It signs in twice. The first gives way to the second, which is the same account and all that is: kept.
    erin.connect_with(&g, &d, again.clone(), "reader-2").await;
    erin.connect_with(&g, &d, again, "reader-2").await;
    assert_eq!(newest(records_of(&g, "connection.revoke").await), (6, Some("kept".into()), json!(same)));
    assert!(!d.tokens_of("reader-2").is_empty(), "the sign-in that waits lost its tokens to the one it replaced");

    // She confirms it as the reading account. Nothing here is the first one any more: it goes back, whole.
    assert_eq!(confirm(&mut erin, &g, &svc).await.status, 200);
    assert_eq!(newest(records_of(&g, "connection.revoke").await), (7, Some("ok".into()), Value::Null));
    let left = {
        let k = d.knows.lock().unwrap();
        k.access.values().chain(k.refresh.values()).filter(|a| *a == "reader-1").count()
    };
    assert_eq!(left, 0, "the server still takes a token of an account that nothing here reads with");
    reads_as("reader-2").await;
}

// Where the server's tokens name no account, nothing is taken for the same account: not two
// sign-ins that both name none. A connection that ends is handed back as ever.
#[tokio::test]
async fn tokens_that_name_no_account_are_not_taken_for_one_account() {
    let (c, d) = (company().await, desk().await);
    d.set(|k| (k.one_grant, k.opaque) = (true, true));
    let g = gateway(&c, &[]).await;
    let (svc, _, _, mut erin) = ready(&g, &c, &d, "reader-1", json!({})).await;
    // A sign-in for the reading account waits, and a person connects their own account.
    erin.connect_with(&g, &d, json!({ "service": "desk", "reader": true }), "reader-2").await;
    assert!(!waiting_account(&g, &svc).await.is_null());
    let mut alice = connected(&g, &c, &d, "alice", "a-1").await;
    let r = alice.change(&g, "POST", "/api/connections/end", json!({ "service": "desk" })).await;
    assert_eq!(r.status, 200, "{}", r.body);
    let handed = records_of(&g, "connection.revoke").await;
    assert_eq!(
        (handed.len(), handed[0]["outcome"].as_str(), handed[0]["detail"]["owner"].as_str()),
        (1, Some("ok"), Some("user:alice")),
        "{handed:?}"
    );
    assert!(d.tokens_of("a-1").is_empty() && !d.tokens_of("reader-1").is_empty() && !d.tokens_of("reader-2").is_empty());
}

/// The newest record of `action`, with how many there are.
async fn newest(g: &Gateway, action: &str) -> (usize, Value) {
    let records = records_of(g, action).await;
    (records.len(), records.first().cloned().unwrap_or_default())
}

/// What "My connections" shows the one in this browser about Desk.
async fn mine(b: &mut Browser, g: &Gateway) -> Value {
    b.get(g, "/api/connections/mine?service=desk").await.body["services"][0].clone()
}

const SAME_ACCOUNT: &str =
    "the same account is still connected here, and taking these tokens back could end that connection at the API too";

// The mirror of the reading account's confirmation. Erin connected the reading account in her
// browser, and the browser is signed in at Desk as that account from then on. When she connects
// an account of her own, Desk gives the reading account again without a question. Nothing is
// connected until she has said which account she means.
#[tokio::test]
async fn a_sign_in_that_is_the_reading_account_connects_nothing_until_the_one_who_connects_says_so() {
    let (c, d) = (company().await, desk().await);
    // A sign-in service that keeps one grant for an account: a token taken back would end the reading account's too.
    d.set(|k| k.one_grant = true);
    let g = gateway(&c, &[]).await;
    let (svc, _, _, mut erin) = ready(&g, &c, &d, "reader-1", json!({})).await;
    let token = c.caller(&g, "erin");
    let reads = || async {
        d.run_out("reader-1");
        let said = g.api("POST", &format!("/services/{svc}/check"), json!({})).await.ok();
        assert_eq!(said["result"], "unchanged", "{said}");
        assert_eq!(d.knows.lock().unwrap().listed.last().map(String::as_str), Some("reader-1"));
    };
    assert_eq!(records_of(&g, "connection.create").await.len(), 1, "the reading account's");

    // She presses "Connect your account". Desk does not ask who she is: it gives the reading account.
    let done = erin.connect_with(&g, &d, json!({ "service": "desk" }), "reader-1").await;
    assert_eq!((done.status, done.location.as_str()), (303, "/#/connections?service=desk&result=reading-account"), "{}", done.body);
    assert!(
        d.knows.lock().unwrap().asked.last().unwrap().get("prompt").is_none(),
        "a plain connection does not ask Desk to have her sign in"
    );
    // Nothing is connected for her, and her call says so. Nothing ran at Desk.
    let hers = mine(&mut erin, &g).await;
    assert_eq!((hers["service"].as_str(), hers["connected"].as_bool()), (Some("desk"), Some(false)), "{hers}");
    let rows = g.app.db.connections(Some(&svc)).await.unwrap();
    assert_eq!(
        rows.iter().map(|r| r.owner.as_str()).collect::<Vec<_>>(),
        [kronborg::connections::READER],
        "only the reading account is connected"
    );
    assert!(needs_connection(&g.call(&token, "desk_whoami", json!({})).await));
    assert!(d.calls().is_empty(), "{:?}", d.calls());
    // The record says what happened, by whom, and which account it was.
    let (n, asked) = newest(&g, "connection.reading_account").await;
    assert_eq!(
        (n, asked["actor"].as_str(), asked["outcome"].as_str(), asked["target"].as_str()),
        (1, Some("user:erin"), Some("confirmation_needed"), Some("desk")),
        "{asked}"
    );
    assert_eq!(
        (asked["detail"]["owner"].as_str(), asked["detail"]["account"].as_str(), asked["detail"]["confirmed_as_reading_account"].as_bool()),
        (Some("user:erin"), Some("acct-reader-1"), Some(true)),
        "{asked}"
    );
    assert_eq!(records_of(&g, "connection.create").await.len(), 1, "no connection was made");
    // What Desk gave is not kept here, and it is not taken back there: that would end the reading account's sign-in.
    let (n, kept) = newest(&g, "connection.revoke").await;
    assert_eq!((n, kept["outcome"].as_str(), kept["detail"]["reason"].as_str()), (1, Some("kept"), Some(SAME_ACCOUNT)), "{kept}");
    assert_eq!(kept["detail"]["connection"], asked["detail"]["sign_in"], "the record names the sign-in that was let go of");
    assert!(d.knows.lock().unwrap().revoked.is_empty());
    reads().await;

    // She means her own account. Desk is asked to have her sign in, and she types her own name there.
    d.set(|k| k.types = "erin-own".into());
    let done = erin.connect_with(&g, &d, json!({ "service": "desk", "another_account": true }), "reader-1").await;
    assert_eq!(done.location, "/#/connections?service=desk&result=connected", "{}", done.body);
    assert_eq!(d.knows.lock().unwrap().asked.last().unwrap()["prompt"], "login", "Desk is asked to have her sign in");
    assert_eq!(g.call(&token, "desk_whoami", json!({})).await["structuredContent"]["account"], "erin-own");
    let (n, made) = newest(&g, "connection.create").await;
    assert_eq!(
        (n, made["detail"]["account"].as_str(), made["detail"].get("same_as_reading_account")),
        (2, Some("acct-erin-own"), None),
        "{made}"
    );
    let own = mine(&mut erin, &g).await["id"].clone();

    // "Connect again" in the same browser gives the reading account once more. Her own connection stays, and works.
    d.set(|k| k.types = String::new());
    let done = erin.connect_with(&g, &d, json!({ "service": "desk" }), "reader-1").await;
    assert_eq!(done.location, "/#/connections?service=desk&result=reading-account", "{}", done.body);
    assert_eq!(mine(&mut erin, &g).await["id"], own, "the connection she had is the one she has");
    assert_eq!(g.call(&token, "desk_whoami", json!({})).await["structuredContent"]["account"], "erin-own");
    assert_eq!((newest(&g, "connection.reading_account").await.0, newest(&g, "connection.create").await.0), (2, 2));

    // Now she says that the reading account is the one she means. It is connected for her calls, and the record says that she said so.
    let done = erin.connect_with(&g, &d, json!({ "service": "desk", "same_as_reader": true }), "reader-1").await;
    assert_eq!(done.location, "/#/connections?service=desk&result=connected", "{}", done.body);
    assert!(d.knows.lock().unwrap().asked.last().unwrap().get("prompt").is_none());
    let (n, made) = newest(&g, "connection.create").await;
    assert_eq!(
        (n, made["actor"].as_str(), made["detail"]["owner"].as_str(), made["detail"]["account"].as_str()),
        (3, Some("user:erin"), Some("user:erin"), Some("acct-reader-1")),
        "{made}"
    );
    assert_eq!(
        (made["detail"]["same_as_reading_account"].as_bool(), made["detail"]["confirmed"].as_bool(), &made["detail"]["replaces"]),
        (Some(true), Some(true), &own),
        "{made}"
    );
    assert_eq!(newest(&g, "connection.reading_account").await.0, 2, "nothing was asked this time");
    assert_eq!(g.call(&token, "desk_whoami", json!({})).await["structuredContent"]["account"], "reader-1");
    // Her own account's tokens went back to Desk. The reading account's were not touched, and it still reads.
    let (_, back) = newest(&g, "connection.revoke").await;
    assert_eq!((back["outcome"].as_str(), back["detail"]["connection"].clone()), (Some("ok"), own), "{back}");
    assert!(d.tokens_of("erin-own").is_empty() && !d.tokens_of("reader-1").is_empty());
    reads().await;
    // Her calls go out with her own connection's token, and never with the one the gateway reads with.
    let reading = g.app.db.connection(&svc, kronborg::connections::READER).await.unwrap().expect("the reading account");
    assert_ne!(mine(&mut erin, &g).await["id"], json!(reading.id));

    // Saying so changes nothing for an account that is not the reading account.
    let mut alice = signed_in(&g, &c, "alice").await;
    let done = alice.connect_with(&g, &d, json!({ "service": "desk", "same_as_reader": true }), "a-1").await;
    assert_eq!(done.location, "/#/connections?service=desk&result=connected", "{}", done.body);
    let (n, made) = newest(&g, "connection.create").await;
    assert_eq!(
        (n, made["detail"]["account"].as_str(), made["detail"].get("same_as_reading_account")),
        (4, Some("acct-a-1"), None),
        "{made}"
    );

    // The two answers are one or the other, and neither is for the reading account itself.
    for body in [
        json!({ "service": "desk", "same_as_reader": true, "another_account": true }),
        json!({ "service": "desk", "reader": true, "same_as_reader": true }),
        json!({ "service": "desk", "reader": true, "another_account": true }),
    ] {
        let r = erin.change(&g, "POST", "/api/connections/start", body.clone()).await;
        assert_eq!(r.status, 400, "{body}: {}", r.body);
    }

    // No record holds a token.
    let everything = serde_json::to_string(&g.audit("limit=300").await).unwrap();
    for secret in d.tokens().iter().map(String::as_str).chain([SECRET]) {
        assert!(!everything.contains(secret), "a record holds {secret}");
    }
}

// The same for an account that an administrator connects for an agent, and for an account that
// somebody signed in as for the reading account and has not confirmed yet.
#[tokio::test]
async fn an_agents_account_and_a_reading_account_that_waits_are_asked_about_in_the_same_way() {
    let (c, d) = (company().await, desk().await);
    d.set(|k| k.one_grant = true);
    let g = gateway(&c, &[]).await;
    let (svc, key, _, mut erin) = ready(&g, &c, &d, "reader-1", json!({})).await;
    let token = c.caller(&g, "erin");

    // For the agent, in the browser that connected the reading account.
    let done = erin.connect_with(&g, &d, json!({ "service": "desk", "agent": "bot" }), "reader-1").await;
    assert_eq!((done.status, done.location.as_str()), (303, "/#/agents/bot?service=desk&result=reading-account"), "{}", done.body);
    let r = g.call(&key, "desk_whoami", json!({})).await;
    assert!(r["isError"] == true && text(&r).contains("no account is connected for this agent"), "{r}");
    let (n, asked) = newest(&g, "connection.reading_account").await;
    assert_eq!(
        (n, asked["detail"]["owner"].as_str(), asked["outcome"].as_str()),
        (1, Some("consumer:bot"), Some("confirmation_needed")),
        "{asked}"
    );
    // The administrator says that the agent is to use that account.
    let done = erin.connect_with(&g, &d, json!({ "service": "desk", "agent": "bot", "same_as_reader": true }), "reader-1").await;
    assert_eq!(done.location, "/#/agents/bot?service=desk&result=connected", "{}", done.body);
    assert_eq!(g.call(&key, "desk_whoami", json!({})).await["structuredContent"]["account"], "reader-1");
    let (_, made) = newest(&g, "connection.create").await;
    assert_eq!(
        (made["detail"]["owner"].as_str(), made["detail"]["same_as_reading_account"].as_bool(), made["detail"]["confirmed"].as_bool()),
        (Some("consumer:bot"), Some(true), Some(true)),
        "{made}"
    );

    // Erin signs in for the reading account as another account, and does not confirm it yet.
    let done = erin.connect_with(&g, &d, json!({ "service": "desk", "reader": true }), "reader-2").await;
    assert_eq!(done.location, format!("/#/services/{svc}?reading=confirm"), "{}", done.body);
    // Her own connection comes back as that account. The page is told that it is the one that waits.
    let done = erin.connect_with(&g, &d, json!({ "service": "desk" }), "reader-2").await;
    assert_eq!(done.location, "/#/connections?service=desk&result=reading-account-waits", "{}", done.body);
    assert!(needs_connection(&g.call(&token, "desk_whoami", json!({})).await));
    let (n, asked) = newest(&g, "connection.reading_account").await;
    assert_eq!(
        (n, asked["detail"]["account"].as_str(), asked["detail"]["confirmed_as_reading_account"].as_bool()),
        (2, Some("acct-reader-2"), Some(false)),
        "{asked}"
    );
    // Its tokens are left at Desk: the sign-in that waits is that account.
    let (_, kept) = newest(&g, "connection.revoke").await;
    assert_eq!((kept["outcome"].as_str(), kept["detail"]["reason"].as_str()), (Some("kept"), Some(SAME_ACCOUNT)), "{kept}");
    assert!(!d.tokens_of("reader-2").is_empty());
    assert_eq!(waiting_account(&g, &svc).await["account"], "acct-reader-2", "the sign-in for the reading account still waits");
    // Another account is not asked about while that one waits.
    let mut alice = signed_in(&g, &c, "alice").await;
    let done = alice.connect_with(&g, &d, json!({ "service": "desk" }), "a-1").await;
    assert_eq!(done.location, "/#/connections?service=desk&result=connected", "{}", done.body);
    // Nobody confirmed it within the hour, and the gateway has not taken it away yet. It can no longer become the reading account.
    let an_hour_ago = |by: i64| {
        move |w: &mut kronborg::domain::Watch| {
            w.reader_waits.as_mut().unwrap().at += by;
            true
        }
    };
    g.app.db.modify_watch(&svc, an_hour_ago(-3601)).await.unwrap();
    let mut dana = signed_in(&g, &c, "dana").await;
    let done = dana.connect_with(&g, &d, json!({ "service": "desk" }), "reader-2").await;
    assert_eq!(done.location, "/#/connections?service=desk&result=connected", "{}", done.body);
    g.app.db.modify_watch(&svc, an_hour_ago(3601)).await.unwrap();
    assert_eq!(newest(&g, "connection.reading_account").await.0, 2);

    // An administrator turns the waiting account down. After that it is an account like any other.
    let waits = waiting_account(&g, &svc).await;
    g.api("POST", &format!("/services/{svc}/reject-reading-account"), json!({ "mark": waits["mark"] })).await.ok();
    let done = erin.connect_with(&g, &d, json!({ "service": "desk" }), "reader-2").await;
    assert_eq!(done.location, "/#/connections?service=desk&result=connected", "{}", done.body);
    assert_eq!(g.call(&token, "desk_whoami", json!({})).await["structuredContent"]["account"], "reader-2");
    assert_eq!(newest(&g, "connection.reading_account").await.0, 2);
}

// Where the server's tokens name no account, the gateway cannot tell that a sign-in is the
// reading account, and asks nothing.
#[tokio::test]
async fn where_tokens_name_no_account_a_sign_in_as_the_reading_account_is_not_noticed() {
    let (c, d) = (company().await, desk().await);
    d.set(|k| k.opaque = true);
    let g = gateway(&c, &[]).await;
    let (_, _, _, mut erin) = ready(&g, &c, &d, "reader-1", json!({})).await;
    let done = erin.connect_with(&g, &d, json!({ "service": "desk" }), "reader-1").await;
    assert_eq!(done.location, "/#/connections?service=desk&result=connected", "{}", done.body);
    assert!(records_of(&g, "connection.reading_account").await.is_empty());
    assert_eq!(g.call(&c.caller(&g, "erin"), "desk_whoami", json!({})).await["structuredContent"]["account"], "reader-1");
}

// A sign-in that waits was made with the setting as it was. Another setting takes it along, as it
// ends the accounts that are connected.
#[tokio::test]
async fn another_sign_in_setting_takes_an_unconfirmed_reading_account_with_it() {
    let (c, d) = (company().await, desk().await);
    let g = gateway(&c, &[]).await;
    let (svc, _, _, mut erin) = ready(&g, &c, &d, "reader-1", json!({})).await;
    let before = service(&g, &svc).await;
    let put = format!("/services/{svc}/credential");
    erin.connect_with(&g, &d, json!({ "service": "desk", "reader": true }), "reader-2").await;
    let waits = waiting_account(&g, &svc).await;
    assert_eq!(waits["account"], "acct-reader-2", "{waits}");

    // A new client secret alone is no other setting, and it still waits.
    g.api("PUT", &put, json!({ "identity": before["identity"], "secret": SECRET })).await.ok();
    assert_eq!(waiting_account(&g, &svc).await["mark"], waits["mark"]);

    // Another place to sign in: nothing waits any more, and its tokens go back with the others.
    g.api("PUT", &put, json!({ "identity": at_the_other_place(&d, "other"), "secret": "other-secret" })).await.ok();
    assert!(waiting_account(&g, &svc).await.is_null());
    for _ in 0..100 {
        if !records_of(&g, "reading_account.rejected").await.is_empty() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    let rejected = records_of(&g, "reading_account.rejected").await;
    assert_eq!(rejected.len(), 1, "{rejected:?}");
    assert_eq!(
        (rejected[0]["actor"].as_str(), rejected[0]["detail"]["account"].as_str()),
        (Some("operator:bootstrap"), Some("acct-reader-2"))
    );
    assert!(rejected[0]["detail"]["reason"].as_str().unwrap().contains("the way this service connects accounts was changed"));
    assert!(d.handed_back("reader-2").await, "handed back");
    let r = erin.change(&g, "POST", &format!("/api/services/{svc}/confirm-reading-account"), json!({ "mark": waits["mark"] })).await;
    assert_eq!(r.status, 409, "{}", r.body);
}

// What the server lists depends on the account it is listed with. So whoever connected the reading
// account is an author of what is read with it, at the first reading and at every later one.
#[tokio::test]
async fn whoever_connected_the_reading_account_does_not_approve_what_is_read_with_it() {
    let (c, d) = (company().await, desk().await);
    let g = gateway(&c, &["--two-person-review"]).await;
    let (svc, _, _, mut erin) = ready(&g, &c, &d, "reader-1", json!({})).await;
    let rita = g.operator("rita", &["reviewer"]).await;
    let approve =
        |rev: &Value| (format!("/revisions/{}/approve", rev["id"].as_str().unwrap()), json!({ "content_hash": rev["content_hash"] }));
    // The check for changes as the gateway runs it on its own, with nobody who asked for it.
    async fn by_itself(g: &Gateway, svc: &str) {
        let s: kronborg::domain::Service = g.app.db.get(kronborg::db::Table::Services, svc).await.unwrap().unwrap();
        kronborg::registry::check_drift(&g.app, &s, None).await.unwrap();
    }
    let waiting = |page: Value| {
        let (g, id) = (&g, page["pending"]["id"].as_str().expect("a revision waits").to_string());
        async move { g.api("GET", &format!("/revisions/{id}"), Value::Null).await.ok() }
    };

    // The vendor changes what a tool says, and a check that the gateway ran by itself finds it.
    d.set(|k| k.description = "Closes a ticket and tells whoever reported it.".into());
    let live = service(&g, &svc).await["live"].clone();
    by_itself(&g, &svc).await;
    let rev = waiting(service(&g, &svc).await).await;
    assert_eq!((rev["origin"].as_str(), rev["created_by"].as_str()), (Some("drift"), Some("gateway")), "{rev}");
    assert!(rev["contributors"].as_array().unwrap().contains(&json!("user:erin")), "she chose the account it was read with: {rev}");
    // She is an administrator, and so a reviewer. She does not approve it. Somebody else does.
    let (at, body) = approve(&rev);
    let r = erin.change(&g, "POST", &format!("/api{at}"), body.clone()).await;
    assert_eq!(r.status, 403, "{}", r.body);
    assert!(r.body["error"].as_str().unwrap().contains("someone who did not work on this revision"), "{}", r.body);
    assert_eq!(service(&g, &svc).await["live"], live, "nothing went live");
    g.api_as(&rita, "POST", &at, body).await.ok();

    // Another administrator connects another account to read with. From then on that person is the
    // author of what is read, and the one before is not.
    c.groups("dana", &["kronborg-admin"]);
    let mut dana = signed_in(&g, &c, "dana").await;
    read_as(&mut dana, &g, &d, ("desk", &svc), "reader-2").await;
    d.set(|k| k.description = "Closes a ticket for good.".into());
    by_itself(&g, &svc).await;
    let rev = waiting(service(&g, &svc).await).await;
    assert!(rev["contributors"].as_array().unwrap().contains(&json!("user:dana")), "{rev}");
    let (at, body) = approve(&rev);
    let r = dana.change(&g, "POST", &format!("/api{at}"), body.clone()).await;
    assert_eq!(r.status, 403, "{}", r.body);
    // Whoever read the server's tools first put its address up for review, and stays an author of
    // what is read from there, as for every MCP server.
    assert_eq!(erin.change(&g, "POST", &format!("/api{at}"), body.clone()).await.status, 403);

    // And when somebody asks for the reading, the account's connector is an author beside them.
    g.api_as(&rita, "POST", &format!("/revisions/{}/reject", rev["id"].as_str().unwrap()), json!({ "note": "Not this wording." }))
        .await
        .ok();
    d.set(|k| k.description = "Closes a ticket. It cannot be opened again.".into());
    let pat = g.operator("pat", &["publisher"]).await;
    g.api_as(&pat, "POST", &format!("/services/{svc}/revisions"), json!({})).await.ok();
    let rev = waiting(service(&g, &svc).await).await;
    assert_eq!(rev["created_by"], "operator:pat", "{rev}");
    assert!(rev["contributors"].as_array().unwrap().contains(&json!("user:dana")), "{rev}");
    let (at, body) = approve(&rev);
    assert_eq!(dana.change(&g, "POST", &format!("/api{at}"), body.clone()).await.status, 403);
    g.api_as(&rita, "POST", &at, body).await.ok();
}

// ---------- What a reviewer declares about a vendor's tool ----------

/// Desk with a tool that reopens a ticket and one it marks destructive, live behind the server
/// "ops" with these settings, and alice connected as `a-1`. Returns the service's id, alice's
/// token, and the tokens of the reviewer rae and the approver ann.
async fn desk_that_reopens(g: &Gateway, c: &Company, d: &Desk, server: Value) -> (String, String, String, String) {
    d.set(|k| k.reopens = "Reopens a closed ticket.".into());
    let (svc, ..) = ready(g, c, d, "reader-1", server).await;
    let (rae, ann) = (g.operator("rae", &["reviewer"]).await, g.operator("ann", &["approver"]).await);
    connected(g, c, d, "alice", "a-1").await;
    (svc, c.caller(g, "alice"), rae, ann)
}

/// A copy of what is live, waiting for review, in which the reviewer with `token` declares this.
/// Returns the revision's id and what the gateway answered to the declaration.
async fn declare(g: &Gateway, svc: &str, token: &str, declared: Value) -> (String, Reply) {
    let page = service(g, svc).await;
    let pending = match page["pending"]["id"].as_str() {
        Some(id) => id.to_string(),
        None => g.api("POST", &format!("/services/{svc}/edit"), json!({})).await.ok()["revision"].as_str().unwrap().to_string(),
    };
    let said = g.api_as(token, "PATCH", &format!("/revisions/{pending}"), json!({ "declared": declared })).await;
    (pending, said)
}

/// Approves a revision as the reviewer "second", who had no hand in it.
async fn approved_by_second(g: &Gateway, revision: &str) {
    let second = g.operator(&fresh("second"), &["reviewer"]).await;
    let shown = g.api("GET", &format!("/revisions/{revision}"), Value::Null).await.ok();
    g.api_as(&second, "POST", &format!("/revisions/{revision}/approve"), json!({ "content_hash": shown["content_hash"] })).await.ok();
}

fn shown_tool<'a>(revision: &'a Value, name: &str) -> &'a Value {
    revision["effective"].as_array().unwrap().iter().find(|t| t["name"] == name).unwrap_or_else(|| panic!("{revision}"))
}

/// What the approver is told about the call that waits.
async fn told(g: &Gateway, ann: &str, r: &Value) -> Value {
    assert_eq!(r["structuredContent"]["status"], "waiting_for_approval", "{r}");
    let id = r["structuredContent"]["approval_id"].as_str().unwrap();
    g.api_as(ann, "GET", &format!("/approvals/{id}"), Value::Null).await.ok()["effect"].clone()
}

const WHOSE: &str = "Declared by the reviewer, not by the vendor: rae.";

#[tokio::test]
async fn an_approver_reads_what_the_reviewer_declared_and_whose_word_it_is() {
    let (c, d) = (company().await, desk().await);
    let g = gateway(&c, &[]).await;
    let held = json!({ "confirm_by": "inbox", "confirm_at": "write", "approval_wait_seconds": 0, "keep_for_undo": true,
        "access": [{ "subject": "authenticated", "max_risk": "destructive" }] });
    let (svc, alice, rae, ann) = desk_that_reopens(&g, &c, &d, held).await;

    // Without a declaration the approver is told that nobody said it.
    let r = g.call(&alice, "desk_close_ticket", json!({ "id": "7" })).await;
    let before = told(&g, &ann, &r).await;
    assert_eq!(before, json!({ "class": null, "text": "The API does not say whether this can be undone.", "declared_by": null }));

    // What cannot be declared.
    let (pending, _) = declare(&g, &svc, &rae, json!({})).await;
    for (what, declared) in [
        ("an undo for something that changes nothing", json!({ "close_ticket": { "class": "read", "undo": "reopen_ticket" } })),
        ("a time for something that cannot be undone", json!({ "close_ticket": { "class": "irreversible", "within": "P1D" } })),
        ("a time with no tool", json!({ "close_ticket": { "class": "reversible", "within": "P1D" } })),
        ("a time that is none", json!({ "close_ticket": { "class": "reversible", "undo": "reopen_ticket", "within": "a week" } })),
        ("itself as its undo", json!({ "close_ticket": { "class": "reversible", "undo": "close_ticket" } })),
        ("an undo that is no tool of the server", json!({ "close_ticket": { "class": "reversible", "undo": "restore_ticket" } })),
        ("a tool that is not there", json!({ "archive_ticket": { "class": "read" } })),
        ("a class that is none", json!({ "close_ticket": { "class": "harmless" } })),
        ("free text", json!({ "close_ticket": { "class": "read", "note": "trust me" } })),
    ] {
        let said = declare(&g, &svc, &rae, declared).await.1;
        assert!(matches!(said.status, 400 | 422), "{what}: {} {}", said.status, said.body);
    }
    assert!(g.api("GET", &format!("/revisions/{pending}"), Value::Null).await.ok()["declared"].is_null(), "nothing was stored");
    // An agent's key and an approver declare nothing.
    assert_eq!(declare(&g, &svc, &ann, json!({ "close_ticket": { "class": "read" } })).await.1.status, 403);

    // Only a reviewer declares: a publisher can change other things in a revision, and not this.
    let pat = g.operator("pat", &["publisher"]).await;
    assert_eq!(declare(&g, &svc, &pat, json!({ "close_ticket": { "class": "read" } })).await.1.status, 403);

    let declared = json!({ "close_ticket": { "class": "reversible", "undo": "reopen_ticket", "within": "P2D" },
                           "wipe_ticket": { "class": "read" }, "whoami": { "class": "read" }, "reopen_ticket": { "class": "compensable" } });
    let (pending, said) = declare(&g, &svc, &rae, declared).await;
    let shown = said.ok();
    let close = shown_tool(&shown, "close_ticket");
    assert_eq!(close["reviewer_declared"]["by"], "operator:rae", "{close}");
    assert_eq!(
        (close["reviewer_declared"]["class"].as_str(), close["reviewer_declared"]["undo"].as_str()),
        (Some("reversible"), Some("reopen_ticket"))
    );
    // "Changes nothing" lowers a tool that the gateway rated as writing, and leaves one that the vendor marks destructive where it was.
    assert_eq!(
        (shown_tool(&shown, "whoami")["risk"].as_str(), shown_tool(&shown, "wipe_ticket")["risk"].as_str()),
        (Some("read"), Some("destructive"))
    );
    // The record of the change names class and undo, and nothing else about it.
    let edit = &records_of(&g, "revision.edit").await[0];
    assert_eq!(
        edit["detail"]["declared"]["close_ticket"],
        json!({ "class": "reversible", "undo": "reopen_ticket", "within": "P2D" }),
        "{edit}"
    );
    // Until somebody approves it, nothing of it is in force.
    let r = g.call(&alice, "desk_close_ticket", json!({ "id": "7" })).await;
    assert_eq!(told(&g, &ann, &r).await, before);
    approved_by_second(&g, &pending).await;

    let r = g.call(&alice, "desk_close_ticket", json!({ "id": "8" })).await;
    let now = told(&g, &ann, &r).await;
    assert_eq!(
        now,
        json!({ "class": "reversible", "text": format!("Can be undone with desk_reopen_ticket for 2 days. {WHOSE}"), "declared_by": "operator:rae" })
    );
    // With no tool named it can be made good at the vendor and not from here, and that is what the approver reads.
    let r = g.call(&alice, "desk_reopen_ticket", json!({ "id": "8" })).await;
    let elsewhere = told(&g, &ann, &r).await;
    assert_eq!(
        elsewhere,
        json!({ "class": "compensable", "text": format!("Can be made good, but not through the gateway, and a trace remains. {WHOSE}"), "declared_by": "operator:rae" })
    );
    // A tool that the vendor marks destructive still waits for a person, whatever was declared, and says whose word that was.
    let r = g.call(&alice, "desk_wipe_ticket", json!({ "id": "8" })).await;
    assert_eq!(
        told(&g, &ann, &r).await,
        json!({ "class": "read", "text": format!("Changes nothing. {WHOSE}"), "declared_by": "operator:rae" })
    );
    let listed = g.rpc(&alice, "tools/list", json!({})).await.ok();
    let of = |name: &str| listed["result"]["tools"].as_array().unwrap().iter().find(|t| t["name"] == name).cloned().unwrap_or_default();
    let wipe = of("desk_wipe_ticket");
    assert_eq!((&wipe["annotations"]["readOnlyHint"], &wipe["annotations"]["destructiveHint"]), (&json!(false), &json!(true)), "{wipe}");
    // A client is told the class, the undo and whose word it is, and nothing that only a definition could say.
    let meta = of("desk_close_ticket")["_meta"].as_object().and_then(|m| m.values().next().cloned()).unwrap_or_default();
    assert_eq!(
        meta,
        json!({ "class": "reversible", "declaredBy": "reviewer", "undo": { "by": "restore", "tool": "desk_reopen_ticket", "within": "P2D" } })
    );
    // whoami now only reads, so it runs without anybody being asked.
    assert_eq!(g.call(&alice, "desk_whoami", json!({})).await["structuredContent"]["account"], "a-1");

    // The approved call runs, and an approver can take it back: once, and with the caller's account.
    let request = r_id(&g.call(&alice, "desk_close_ticket", json!({ "id": "8" })).await);
    g.api_as(&ann, "POST", &format!("/approvals/{request}/approve"), json!({ "note": "" })).await.ok();
    let ran = g.call(&alice, "desk_close_ticket", json!({ "id": "8" })).await;
    assert_eq!(ran["structuredContent"]["account"], "a-1", "{ran}");
    let calls = g.audit("kind=call&outcome=ok&limit=5").await;
    let call = calls.iter().find(|r| r["action"] == "desk_close_ticket").unwrap_or_else(|| panic!("{calls:?}"));
    assert_eq!(
        (call["detail"]["effect"].as_str(), call["detail"]["effect_declared_by"].as_str()),
        (Some("reversible"), Some("operator:rae")),
        "{call}"
    );
    let id = call["detail"]["undo"]["id"].as_str().expect("the call is kept for undo").to_string();
    let page = g.api_as(&ann, "GET", &format!("/undo/{id}"), Value::Null).await.ok();
    assert_eq!(
        (page["offered"].as_bool(), page["undo"]["tool"].as_str(), page["undo"]["as_caller"].as_bool()),
        (Some(true), Some("desk_reopen_ticket"), Some(true)),
        "{page}"
    );
    assert_eq!(page["undo"]["declared_by"], WHOSE, "{page}");
    let (run, press) = (format!("/undo/{id}/run"), json!({ "digest": page["digest"] }));
    assert_eq!(g.api_as(&ann, "POST", &run, press.clone()).await.ok()["outcome"], "ok");
    assert_eq!(g.api_as(&ann, "POST", &run, press).await.status, 409);
    let reopened: Vec<_> = d.calls().into_iter().filter(|(tool, _)| tool == "reopen_ticket").collect();
    assert_eq!(reopened, vec![("reopen_ticket".to_string(), "a-1".to_string())], "once, as the caller");
}

fn r_id(r: &Value) -> String {
    r["structuredContent"]["approval_id"].as_str().unwrap_or_else(|| panic!("{r}")).to_string()
}

#[tokio::test]
async fn a_declaration_holds_for_the_texts_it_was_made_for() {
    let (c, d) = (company().await, desk().await);
    let g = gateway(&c, &[]).await;
    let (svc, alice, rae, ann) = desk_that_reopens(&g, &c, &d, json!({ "keep_for_undo": true })).await;
    let reversible = json!({ "close_ticket": { "class": "reversible", "undo": "reopen_ticket" } });
    let (pending, said) = declare(&g, &svc, &rae, reversible.clone()).await;
    said.ok();
    approved_by_second(&g, &pending).await;
    let kept = |ticket: &'static str| {
        let (g, alice) = (&g, &alice);
        async move {
            assert_eq!(g.call(alice, "desk_close_ticket", json!({ "id": ticket })).await["isError"], false);
            g.audit("kind=call&outcome=ok&limit=1").await[0]["detail"]["undo"]["id"].as_str().map(String::from)
        }
    };
    let offered = |id: String| {
        let (g, ann) = (&g, &ann);
        async move { g.api_as(ann, "GET", &format!("/undo/{id}"), Value::Null).await.ok()["offered"].clone() }
    };
    let first = kept("1").await.expect("kept for undo");
    assert_eq!(offered(first.clone()).await, true);

    // The vendor changes what the undoing tool says about itself, and a check notices. From that
    // moment, before any reviewer has looked, the declaration does not hold: it was made for another text.
    d.set(|k| k.reopens = "Reopens a ticket and everything under it.".into());
    assert_eq!(g.api("POST", &format!("/services/{svc}/check"), json!({})).await.ok()["result"], "changed");
    assert_eq!(offered(first.clone()).await, false, "no undo while the changed text waits for a reviewer");
    assert_eq!(kept("1b").await, None, "and nothing is kept for a new call");
    let listed = g.rpc(&alice, "tools/list", json!({})).await.ok();
    assert!(!listed["result"]["tools"].to_string().contains("declaredBy"), "agents are not told it either: {listed}");
    let waiting = service(&g, &svc).await["pending"]["id"].as_str().unwrap().to_string();
    let shown = g.api("GET", &format!("/revisions/{waiting}"), Value::Null).await.ok();
    let close = shown_tool(&shown, "close_ticket");
    assert!(close["reviewer_declared"].is_null(), "the new revision holds no declaration: {close}");
    assert_eq!(
        (close["reviewer_declared_before"]["class"].as_str(), close["reviewer_declared_before"]["by"].as_str()),
        (Some("reversible"), Some("operator:rae")),
        "{close}"
    );
    approved_by_second(&g, &waiting).await;

    // No undo for the call from before, and none is kept for a new one.
    assert_eq!(offered(first.clone()).await, false);
    assert_eq!(kept("2").await, None);
    let listed = g.rpc(&alice, "tools/list", json!({})).await.ok();
    assert!(!listed["result"]["tools"].to_string().contains("declaredBy"), "{listed}");

    // The reviewer declares it again, for the text as it is now.
    let (pending, said) = declare(&g, &svc, &rae, reversible).await;
    assert!(shown_tool(&said.ok(), "close_ticket")["reviewer_declared_before"].is_null());
    approved_by_second(&g, &pending).await;
    let third = kept("3").await.expect("kept again");
    assert_eq!(offered(third.clone()).await, true);

    // The same when the vendor changes the text of the tool itself.
    d.set(|k| k.description = "Closes a ticket and every ticket linked to it.".into());
    assert_eq!(g.api("POST", &format!("/services/{svc}/check"), json!({})).await.ok()["result"], "changed");
    let waiting = service(&g, &svc).await["pending"]["id"].as_str().unwrap().to_string();
    let shown = g.api("GET", &format!("/revisions/{waiting}"), Value::Null).await.ok();
    let close = shown_tool(&shown, "close_ticket");
    assert!(close["reviewer_declared"].is_null() && close["reviewer_declared_before"]["class"] == "reversible", "{close}");
    assert_eq!(close["risk"], "write", "rated as the gateway rates it, not as was declared for another text: {close}");
    approved_by_second(&g, &waiting).await;
    assert_eq!(offered(third).await, false);
    assert_eq!(kept("4").await, None);
}

#[tokio::test]
async fn who_declared_cannot_approve_where_it_takes_two() {
    let (c, d) = (company().await, desk().await);
    let g = gateway(&c, &["--two-person-review"]).await;
    let (svc, _, rae, _) = desk_that_reopens(&g, &c, &d, json!({})).await;
    // What another reviewer had on the page before she declared anything.
    let (pending, _) = declare(&g, &svc, &rae, json!({})).await;
    let seen_before = g.api("GET", &format!("/revisions/{pending}"), Value::Null).await.ok()["content_hash"].clone();
    let (pending, said) = declare(&g, &svc, &rae, json!({ "close_ticket": { "class": "irreversible" } })).await;
    let shown = said.ok();
    let other = g.operator("olga", &["reviewer"]).await;
    let stale = g.api_as(&other, "POST", &format!("/revisions/{pending}/approve"), json!({ "content_hash": seen_before })).await;
    assert_eq!(stale.status, 409, "an approval of the page without the declaration does not cover it: {}", stale.body);
    assert_eq!(shown_tool(&shown, "close_ticket")["risk"], "destructive", "what cannot be undone is rated as that");
    let approve = json!({ "content_hash": shown["content_hash"] });
    assert_eq!(g.api_as(&rae, "POST", &format!("/revisions/{pending}/approve"), approve).await.status, 403, "the one who declared");
    // Taking the declaration away again does not make her a stranger to the revision.
    let shown = g.api_as(&rae, "PATCH", &format!("/revisions/{pending}"), json!({ "declared": { "close_ticket": null } })).await.ok();
    assert!(shown_tool(&shown, "close_ticket")["reviewer_declared"].is_null());
    let approve = json!({ "content_hash": shown["content_hash"] });
    assert_eq!(g.api_as(&rae, "POST", &format!("/revisions/{pending}/approve"), approve.clone()).await.status, 403);
    g.api_as(&other, "POST", &format!("/revisions/{pending}/approve"), approve).await.ok();
}

#[tokio::test]
async fn a_declared_undo_counts_only_where_the_caller_can_reach_the_tool() {
    let (c, d) = (company().await, desk().await);
    let g = gateway(&c, &[]).await;
    // Nobody on this server is given the tool that reopens.
    let held = json!({ "confirm_by": "inbox", "confirm_at": "write", "approval_wait_seconds": 0, "keep_for_undo": true,
        "access": [{ "subject": "authenticated", "max_risk": "destructive", "tools": ["desk_close_ticket", "desk_whoami"] }] });
    let (svc, alice, rae, ann) = desk_that_reopens(&g, &c, &d, held).await;
    let (pending, said) = declare(&g, &svc, &rae, json!({ "close_ticket": { "class": "reversible", "undo": "reopen_ticket" } })).await;
    said.ok();
    approved_by_second(&g, &pending).await;
    let r = g.call(&alice, "desk_close_ticket", json!({ "id": "7" })).await;
    let effect = told(&g, &ann, &r).await;
    assert_eq!(effect["class"], "irreversible", "{effect}");
    assert_eq!(
        effect["text"],
        format!("The tool named as its undo is not within reach on this server, so treat it as something that cannot be undone. {WHOSE}")
    );
    let listed = g.rpc(&alice, "tools/list", json!({})).await.ok();
    let close =
        listed["result"]["tools"].as_array().unwrap().iter().find(|t| t["name"] == "desk_close_ticket").cloned().unwrap_or_default();
    assert_eq!(close["annotations"]["destructiveHint"], true, "{close}");
    assert!(close["_meta"].to_string().contains("irreversible") && !close["_meta"].to_string().contains("undo"), "{close}");
    // The approved call runs and nothing is kept for an undo.
    g.api_as(&ann, "POST", &format!("/approvals/{}/approve", r_id(&r)), json!({ "note": "" })).await.ok();
    assert_eq!(g.call(&alice, "desk_close_ticket", json!({ "id": "7" })).await["isError"], false);
    let calls = g.audit("kind=call&outcome=ok&limit=1").await;
    assert!(calls[0]["detail"]["undo"].is_null(), "{}", calls[0]);
}

#[tokio::test]
async fn a_declared_undo_is_not_sent_when_the_vendor_has_changed_the_undoing_tool() {
    let (c, d) = (company().await, desk().await);
    let g = gateway(&c, &[]).await;
    let (svc, alice, rae, ann) = desk_that_reopens(&g, &c, &d, json!({ "keep_for_undo": true })).await;
    let (pending, said) = declare(&g, &svc, &rae, json!({ "close_ticket": { "class": "reversible", "undo": "reopen_ticket" } })).await;
    said.ok();
    approved_by_second(&g, &pending).await;
    assert_eq!(g.call(&alice, "desk_close_ticket", json!({ "id": "5" })).await["isError"], false);
    let id = g.audit("kind=call&outcome=ok&limit=1").await[0]["detail"]["undo"]["id"].as_str().expect("kept").to_string();
    let page = g.api_as(&ann, "GET", &format!("/undo/{id}"), Value::Null).await.ok();
    let (run, press) = (format!("/undo/{id}/run"), json!({ "digest": page["digest"] }));
    let reopened = || d.calls().into_iter().filter(|(tool, _)| tool == "reopen_ticket").count();

    // The vendor changes the text, and no check has run since: the gateway knows nothing of it.
    d.set(|k| k.reopens = "Reopens a ticket and deletes its history.".into());
    let listed = d.knows.lock().unwrap().listed.len();
    let refused = g.api_as(&ann, "POST", &run, press.clone()).await;
    assert_eq!(refused.status, 409, "{}", refused.body);
    assert!(
        refused.body["error"].as_str().unwrap().contains("says something else about the tool that undoes this call"),
        "{}",
        refused.body
    );
    assert_eq!(reopened(), 0, "nothing was sent");
    // It was read with the reading account, not with the caller's and not with the approver's.
    let k = d.knows.lock().unwrap().listed.clone();
    assert_eq!(k[listed..], ["reader-1".to_string()], "{k:?}");

    // The text is as it was, and the server cannot be read: nothing is sent either.
    d.set(|k| {
        k.reopens = "Reopens a closed ticket.".into();
        k.deaf = true;
    });
    let refused = g.api_as(&ann, "POST", &run, press.clone()).await;
    assert_eq!(refused.status, 409, "{}", refused.body);
    assert!(refused.body["error"].as_str().unwrap().contains("could not read the vendor's tools"), "{}", refused.body);
    assert_eq!(reopened(), 0);

    // It answers, but not while a person can be kept waiting.
    d.set(|k| (k.deaf, k.slow) = (false, 20_000));
    let began = std::time::Instant::now();
    let refused = g.api_as(&ann, "POST", &run, press.clone()).await;
    assert_eq!(refused.status, 409, "{}", refused.body);
    assert!(refused.body["error"].as_str().unwrap().contains("did not answer within 10 seconds"), "{}", refused.body);
    assert!(began.elapsed() < std::time::Duration::from_secs(13), "{:?}", began.elapsed());
    assert_eq!(reopened(), 0);

    // Each of the three is on record with who pressed, which call and why, and nothing of the call's values.
    let records = records_of(&g, "undo.refused").await;
    let mut reasons: Vec<&str> = records.iter().map(|r| r["detail"]["reason"].as_str().unwrap()).collect();
    reasons.sort_unstable();
    let expected = [
        "the undoing tool's text is not the one the reviewer declared",
        "the vendor's server did not answer in time",
        "the vendor's tools could not be read",
    ];
    assert_eq!(reasons, expected, "{records:?}");
    for r in &records {
        let who = (r["actor"].as_str(), r["outcome"].as_str(), r["detail"]["undo"]["id"].as_str(), r["detail"]["with"].as_str());
        assert_eq!(who, (Some("operator:ann"), Some("refused"), Some(id.as_str()), Some("desk_reopen_ticket")), "{r}");
        assert!(r["detail"].get("arguments").is_none() && r["detail"]["undo"].get("arguments_digest").is_none(), "{r}");
    }
    // A refused press is no try: the call is as open as before.
    assert_eq!(g.api_as(&ann, "GET", &format!("/undo/{id}"), Value::Null).await.ok()["state"], "open");

    // Quick again and unchanged, the undo runs, with the caller's account.
    d.set(|k| k.slow = 0);
    assert_eq!(g.api_as(&ann, "POST", &run, press).await.ok()["outcome"], "ok");
    assert_eq!(d.calls().last().cloned(), Some(("reopen_ticket".to_string(), "a-1".to_string())));
}

#[tokio::test]
async fn a_reviewer_who_signed_in_is_named_from_the_kept_names_and_nothing_else_holds_the_name() {
    let (c, d) = (company().await, desk().await);
    let g = gateway(&c, &[]).await;
    let held = json!({ "confirm_by": "inbox", "confirm_at": "write", "approval_wait_seconds": 0, "keep_for_undo": true,
        "access": [{ "subject": "authenticated", "max_risk": "destructive" }] });
    let (svc, alice, _, ann) = desk_that_reopens(&g, &c, &d, held).await;
    c.groups("named-ada", &["kronborg-reviewer"]);
    let mut ada = signed_in(&g, &c, "named-ada").await;
    let pending = g.api("POST", &format!("/services/{svc}/edit"), json!({})).await.ok()["revision"].as_str().unwrap().to_string();
    let declared = json!({ "declared": { "close_ticket": { "class": "reversible", "undo": "reopen_ticket" } } });
    let said = ada.change(&g, "PATCH", &format!("/api/revisions/{pending}"), declared).await;
    assert_eq!(said.status, 200, "{}", said.body);
    let close = shown_tool(&said.body, "close_ticket");
    // The label is what counts, for two-person review and in the record, and it is all the declaration keeps.
    assert_eq!(close["reviewer_declared"]["by"], "user:named-ada", "{close}");
    assert!(!said.body.to_string().contains("Ada Example"), "{}", said.body);
    approved_by_second(&g, &pending).await;
    // The gateway's own sentence names her as it knows her, and gives the label for the page to put
    // her name beside it. The request, which is kept and can be sent to a channel, holds no name.
    let whose = "Declared by the reviewer, not by the vendor: named-ada.";
    let r = g.call(&alice, "desk_close_ticket", json!({ "id": "3" })).await;
    let told = told(&g, &ann, &r).await;
    assert_eq!(
        told,
        json!({ "class": "reversible", "text": format!("Can be undone with desk_reopen_ticket. {whose}"), "declared_by": "user:named-ada" })
    );
    // The name the pages show comes from the names kept for display, and from nowhere else.
    assert_eq!(g.api("GET", "/people", Value::Null).await.ok()["names"]["user:named-ada"], "Ada Example");
    // The agent's page gives her label.
    let agents = g.api("GET", "/agents", Value::Null).await.ok();
    let bot = agents.as_array().unwrap().iter().find(|a| a["slug"] == "bot").unwrap_or_else(|| panic!("{agents}"))["id"]
        .as_str()
        .unwrap()
        .to_string();
    let uses = g.api("GET", &format!("/agents/{bot}/uses"), Value::Null).await.ok();
    assert!(uses.to_string().contains("\"effect_declared_by\":\"user:named-ada\"") && !uses.to_string().contains("Ada Example"), "{uses}");
    // So does the page of her calls, as the call's record does.
    let call = records_of(&g, "desk_close_ticket").await;
    let by: Vec<&str> = call.iter().filter_map(|r| r["detail"]["effect_declared_by"].as_str()).collect();
    assert!(!by.is_empty() && by.iter().all(|b| *b == "user:named-ada"), "{call:?}");
    let caller = call[0]["actor"].as_str().unwrap();
    let page = g.api("GET", &format!("/runs/outside?caller={caller}"), Value::Null).await.ok();
    let shown: Vec<&str> = page["steps"].as_array().unwrap().iter().filter_map(|s| s["effect_declared_by"].as_str()).collect();
    assert!(!shown.is_empty() && shown.iter().all(|b| *b == "user:named-ada") && !page.to_string().contains("Ada Example"), "{page}");
    // So forgetting her name reaches every page at once: nothing else held it.
    assert_eq!(g.api("POST", "/people/forget", json!({ "person": "user:named-ada" })).await.ok()["forgotten"], true);
    assert_eq!(g.api("GET", "/people", Value::Null).await.ok()["names"], json!({}));
    // The record of the change has the label and no name.
    let edit = records_of(&g, "revision.edit").await;
    assert!(edit.iter().all(|r| r["actor"] != "user:named-ada" || !r.to_string().contains("Ada Example")), "{edit:?}");
}
