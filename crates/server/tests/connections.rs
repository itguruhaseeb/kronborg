//! Accounts that people connect at an API: the flow, whose account a call goes out with, renewal,
//! ending, undo, and the session of a person who has no console role.

mod common;

use aws_lc_rs::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair};
use axum::extract::{Form, Query, State};
use axum::http::{HeaderMap, Method, StatusCode, Uri, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use base64::Engine;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use common::*;
use jsonwebtoken::{Algorithm, EncodingKey, Header, encode, jwk::Jwk};
use kronborg::{connections, upstream};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};

const SESSION: &str = "__Host-kronborg_session";
const PENDING: &str = "__Host-kronborg_connect";
const CONSOLE: &str = "kronborg-console";
const CONSOLE_SECRET: &str = "s3cret-of-the-console";
/// The gateway's client at the API's authorization server.
const CLIENT: &str = "kronborg-at-ledger";
const SECRET: &str = "s3cret-of-the-ledger-client";
/// A second client that Ledger knows, with the same secret.
const CLIENT_TWO: &str = "kronborg-notes-at-ledger";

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
    /// Refresh token to person. Each is good once.
    refresh: HashMap<String, String>,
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

    fn id_token(&self, subject: &str, nonce: Option<&str>) -> String {
        let groups = self.knows.lock().unwrap().groups.get(subject).cloned().unwrap_or_default();
        let now = chrono::Utc::now().timestamp();
        let mut c = json!({ "iss": self.url, "sub": subject, "aud": CONSOLE, "exp": now + 300, "iat": now, "groups": groups });
        if let Some(n) = nonce {
            c["nonce"] = n.into();
        }
        self.signed(c)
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
    let (subject, nonce) = match f["grant_type"].as_str() {
        "authorization_code" => {
            let Some((nonce, challenge, redirect, subject)) = c.knows.lock().unwrap().codes.remove(&f["code"]) else { return no() };
            if URL_SAFE_NO_PAD.encode(Sha256::digest(f["code_verifier"].as_bytes())) != challenge || f["redirect_uri"] != redirect {
                return no();
            }
            (subject, Some(nonce))
        }
        "refresh_token" => {
            let Some(subject) = c.knows.lock().unwrap().refresh.remove(&f["refresh_token"]) else { return no() };
            (subject, None)
        }
        _ => return no(),
    };
    let next = fresh("refresh");
    c.knows.lock().unwrap().refresh.insert(next.clone(), subject.clone());
    Json(json!({ "access_token": fresh("console-access"), "token_type": "Bearer", "expires_in": 300,
                 "id_token": c.id_token(&subject, nonce.as_deref()), "refresh_token": next }))
    .into_response()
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

// ---------- The API "Ledger" and its own authorization server ----------

#[derive(Default)]
struct LedgerKnows {
    /// The account that the person at the browser is signed in to at the API.
    account: String,
    /// Whether that person says no on the API's consent page.
    declines: bool,
    /// Code to PKCE challenge, redirect address and account.
    codes: HashMap<String, (String, String, String)>,
    /// The access tokens and refresh tokens that are good, each to its account.
    access: HashMap<String, String>,
    refresh: HashMap<String, String>,
    /// Tokens that were handed back.
    revoked: Vec<String>,
    /// What came to the authorization address, to the token address (with its Authorization header) and to the API.
    asked: Vec<HashMap<String, String>>,
    forms: Vec<HashMap<String, String>>,
    calls: Vec<(String, String)>,
    /// Every request to the API as it came, to look for what must never be in one.
    carried: Vec<String>,
    /// What the token address answers instead of doing its work.
    answer: Option<(u16, Value)>,
    /// The name the authorization server gives itself in its answer to the browser, if it gives one.
    says_iss: Option<String>,
    /// Seconds an access token lasts (0: it does not say), and whether a refresh token comes with it.
    lasts: i64,
    no_refresh: bool,
    issued: u64,
    /// Requests to a place that nothing may ask.
    elsewhere: u32,
    /// The status the revocation address answers with instead of taking a token back.
    keeps: Option<u16>,
    /// The scope the token address names in its answer, in place of the usual one.
    scope: Option<String>,
    /// One grant for an account and a client, as many authorization servers keep it: a token
    /// that is handed back takes every other token of its account and client with it.
    one_grant: bool,
    /// The client that each token was given to.
    given_to: HashMap<String, String>,
    /// The tokens say nothing about the account: a word of chance, and no ID token beside it.
    opaque: bool,
}

#[derive(Clone)]
struct Ledger {
    api: String,
    auth: String,
    knows: Arc<Mutex<LedgerKnows>>,
}

impl Ledger {
    fn set(&self, change: impl FnOnce(&mut LedgerKnows)) {
        change(&mut self.knows.lock().unwrap());
    }
    fn calls(&self) -> Vec<(String, String)> {
        self.knows.lock().unwrap().calls.clone()
    }
    fn forms(&self, grant: &str) -> Vec<HashMap<String, String>> {
        self.knows.lock().unwrap().forms.iter().filter(|f| f.get("grant_type").map(String::as_str) == Some(grant)).cloned().collect()
    }
    fn revoked(&self) -> Vec<String> {
        self.knows.lock().unwrap().revoked.clone()
    }
    /// Every token that the authorization server ever gave out or took back.
    fn tokens(&self) -> Vec<String> {
        let k = self.knows.lock().unwrap();
        k.access.keys().chain(k.refresh.keys()).chain(k.revoked.iter()).cloned().collect()
    }
}

/// An access token as Ledger issues it. It is shaped like a JWT and names the account, so that the record can say who the API saw.
fn ledger_access(account: &str, n: u64) -> String {
    let part = |v: Value| URL_SAFE_NO_PAD.encode(v.to_string());
    format!("{}.{}.made-by-ledger", part(json!({ "alg": "none" })), part(json!({ "sub": format!("acct-{account}"), "n": n })))
}

async fn ledger_authorize(State(l): State<Ledger>, Query(q): Query<HashMap<String, String>>) -> Response {
    let mut k = l.knows.lock().unwrap();
    k.asked.push(q.clone());
    let mut to = url::Url::parse(&q["redirect_uri"]).unwrap();
    if k.declines {
        to.query_pairs_mut().append_pair("error", "access_denied").append_pair("state", &q["state"]);
    } else {
        let code = fresh("lc");
        let account = k.account.clone();
        k.codes.insert(code.clone(), (q.get("code_challenge").cloned().unwrap_or_default(), q["redirect_uri"].clone(), account));
        to.query_pairs_mut().append_pair("code", &code).append_pair("state", &q["state"]);
    }
    if let Some(iss) = &k.says_iss {
        to.query_pairs_mut().append_pair("iss", iss);
    }
    (StatusCode::FOUND, [(header::LOCATION, to.to_string())]).into_response()
}

fn as_client(headers: &HeaderMap) -> (String, bool) {
    let basic = headers.get("authorization").and_then(|v| v.to_str().ok()).unwrap_or_default().to_string();
    let right = client_named(&basic).is_some();
    (basic, right)
}

/// Which of the clients that Ledger knows sent this Authorization header.
fn client_named(basic: &str) -> Option<&'static str> {
    [CLIENT, CLIENT_TWO].into_iter().find(|c| basic == format!("Basic {}", STANDARD.encode(format!("{c}:{SECRET}"))))
}

async fn ledger_token(State(l): State<Ledger>, headers: HeaderMap, Form(mut f): Form<HashMap<String, String>>) -> Response {
    let (basic, right) = as_client(&headers);
    f.insert("authorization".into(), basic);
    let mut k = l.knows.lock().unwrap();
    k.forms.push(f.clone());
    if let Some((status, body)) = k.answer.clone() {
        let mut res = (StatusCode::from_u16(status).unwrap(), Json(body)).into_response();
        if (300..400).contains(&status) {
            res.headers_mut().insert("location", "/elsewhere".parse().unwrap());
        }
        return res;
    }
    if !right {
        return (StatusCode::UNAUTHORIZED, Json(json!({ "error": "invalid_client" }))).into_response();
    }
    let no = |why: &str| (StatusCode::BAD_REQUEST, Json(json!({ "error": why }))).into_response();
    let text = |name: &str| f.get(name).cloned().unwrap_or_default();
    let account = match text("grant_type").as_str() {
        "authorization_code" => {
            let Some((challenge, redirect, account)) = k.codes.remove(&text("code")) else { return no("invalid_grant") };
            if URL_SAFE_NO_PAD.encode(Sha256::digest(text("code_verifier").as_bytes())) != challenge || text("redirect_uri") != redirect {
                return no("invalid_grant");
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
    let access = if k.opaque { fresh("la") } else { ledger_access(&account, k.issued) };
    k.access.insert(access.clone(), account.clone());
    let client = client_named(&text("authorization")).unwrap_or_default().to_string();
    k.given_to.insert(access.clone(), client.clone());
    // Beside the access token, what the server calls the account, as a sign-in server with OpenID Connect gives it.
    let named = |v: Value| URL_SAFE_NO_PAD.encode(v.to_string());
    let name = format!("\u{202e}{account}\n@ledger");
    let about =
        format!("{}.{}.x", named(json!({ "alg": "none" })), named(json!({ "sub": format!("acct-{account}"), "preferred_username": name })));
    let scope = k.scope.clone().unwrap_or_else(|| "ledger.read ledger.write".into());
    let mut v = json!({ "access_token": access, "token_type": "Bearer", "scope": scope, "id_token": about });
    if k.opaque {
        v.as_object_mut().unwrap().remove("id_token");
    }
    if k.lasts > 0 {
        v["expires_in"] = k.lasts.into();
    }
    if !k.no_refresh {
        let next = fresh(&format!("lr-{account}"));
        k.refresh.insert(next.clone(), account);
        k.given_to.insert(next.clone(), client);
        v["refresh_token"] = next.into();
    }
    Json(v).into_response()
}

async fn ledger_revoke(State(l): State<Ledger>, headers: HeaderMap, Form(f): Form<HashMap<String, String>>) -> Response {
    if !as_client(&headers).1 {
        return (StatusCode::UNAUTHORIZED, Json(json!({ "error": "invalid_client" }))).into_response();
    }
    let token = f.get("token").cloned().unwrap_or_default();
    let mut k = l.knows.lock().unwrap();
    if let Some(status) = k.keeps {
        return (StatusCode::from_u16(status).unwrap(), Json(json!({ "error": "temporarily_unavailable" }))).into_response();
    }
    let account = k.access.remove(&token).or(k.refresh.remove(&token));
    if let Some(account) = account.filter(|_| k.one_grant) {
        let client = k.given_to.get(&token).cloned();
        let LedgerKnows { access, refresh, given_to, .. } = &mut *k;
        access.retain(|t, a| *a != account || given_to.get(t) != client.as_ref());
        refresh.retain(|t, a| *a != account || given_to.get(t) != client.as_ref());
    }
    k.revoked.push(token);
    Json(json!({})).into_response()
}

async fn ledger_api(State(l): State<Ledger>, method: Method, uri: Uri, headers: HeaderMap) -> Response {
    let auth = headers.get("authorization").and_then(|v| v.to_str().ok()).unwrap_or_default().to_string();
    let all: Vec<String> = headers.iter().map(|(k, v)| format!("{k}: {}", String::from_utf8_lossy(v.as_bytes()))).collect();
    let mut k = l.knows.lock().unwrap();
    k.carried.push(format!("{uri}\n{}", all.join("\n")));
    let who = k.access.get(auth.trim_start_matches("Bearer ")).cloned();
    k.calls.push((format!("{method} {}", uri.path()), who.clone().unwrap_or_else(|| "refused".into())));
    match who {
        Some(account) => Json(json!({ "account": account })).into_response(),
        None => (StatusCode::UNAUTHORIZED, Json(json!({ "error": "this token is not good here" }))).into_response(),
    }
}

async fn ledger() -> Ledger {
    let knows: Arc<Mutex<LedgerKnows>> = Arc::default();
    knows.lock().unwrap().lasts = 300;
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let auth = format!("http://{}", l.local_addr().unwrap());
    let a = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let api = format!("http://{}", a.local_addr().unwrap());
    let ledger = Ledger { api, auth, knows };
    let elsewhere = ledger.clone();
    let server = Router::new()
        .route("/authorize", get(ledger_authorize))
        .route("/token", post(ledger_token))
        .route("/revoke", post(ledger_revoke))
        .route(
            "/elsewhere",
            post(move || {
                elsewhere.set(|k| k.elsewhere += 1);
                async { "no" }
            }),
        )
        .with_state(ledger.clone());
    let the_api = Router::new()
        .route("/balance", get(ledger_api))
        .route("/entries/{id}/archive", post(ledger_api))
        .route("/entries/{id}/restore", post(ledger_api))
        .with_state(ledger.clone());
    tokio::spawn(async move { axum::serve(l, server).await.unwrap() });
    tokio::spawn(async move { axum::serve(a, the_api).await.unwrap() });
    ledger
}

fn spec() -> Value {
    let ok = json!({ "200": { "description": "ok" } });
    let id = json!([{ "name": "id", "in": "path", "required": true, "schema": { "type": "string" } }]);
    json!({ "openapi": "3.0.3", "info": { "title": "Ledger", "version": "1" }, "paths": {
        "/balance": { "get": { "operationId": "balance", "summary": "Says whose balance the API shows", "responses": ok } },
        "/entries/{id}/archive": { "post": { "operationId": "archiveEntry", "summary": "Archives an entry", "responses": ok,
            "description": "Puts an entry away. It can be restored.",
            "x-effect": { "state": "change", "idempotent": true, "undo": { "by": "restore", "operationId": "restoreEntry", "within": "P1D" } },
            "parameters": id } },
        "/entries/{id}/restore": { "post": { "operationId": "restoreEntry", "summary": "Restores an entry", "responses": ok,
            "description": "Brings an archived entry back.",
            "x-effect": { "state": "change", "idempotent": true, "undo": { "by": "restore", "operationId": "archiveEntry" } },
            "parameters": id } } } })
}

/// The setting of a service where each person connects their own account at Ledger.
fn connects(l: &Ledger) -> Value {
    json!({ "mode": "user_connection", "authorization_url": format!("{}/authorize", l.auth), "token_url": format!("{}/token", l.auth),
            "revocation_url": format!("{}/revoke", l.auth), "client_id": CLIENT, "scope": "ledger.read ledger.write" })
}

async fn gateway(c: &Company, extra: &[&str]) -> Gateway {
    let mut args = vec!["--oidc-issuers", c.url.as_str(), "--oidc-client-id", CONSOLE, "--oidc-client-secret", CONSOLE_SECRET];
    args.extend(extra);
    start_with(&args).await
}

/// The service "ledger" where each person connects an account, live, on the server "ops", which
/// every signed-in person and the agent "bot" may use. Returns the service's id, the agent's key
/// and the agent's id.
async fn ready(g: &Gateway, l: &Ledger, server: Value) -> (String, String, String) {
    let new = json!({ "slug": "ledger", "name": "Ledger", "spec": spec().to_string(), "base_url": l.api });
    let v = g.api("POST", "/services", new).await.ok();
    let (svc, rev) = (v["id"].as_str().unwrap().to_string(), v["revision"].as_str().unwrap().to_string());
    g.api("PUT", &format!("/services/{svc}/credential"), json!({ "identity": connects(l), "secret": SECRET })).await.ok();
    let accept = json!({ "overrides": { "archiveEntry": { "accept_effect": true }, "restoreEntry": { "accept_effect": true } } });
    g.api("PATCH", &format!("/revisions/{rev}"), accept).await.ok();
    g.approve(&rev).await.ok();
    let (con, key) = g.consumer("bot").await;
    let mut s = json!({ "slug": "ops", "name": "Ops", "members": [{ "service_id": svc }], "confirm_by": "client",
        "access": [{ "subject": "authenticated", "max_risk": "destructive", "skip_confirmation": true },
                   { "subject": format!("agent:{con}"), "max_risk": "destructive", "skip_confirmation": true }] });
    for (k, v) in server.as_object().unwrap() {
        s[k] = v.clone();
    }
    g.api("POST", "/servers", s).await.ok();
    (svc, key, con)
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

    /// Signs in to the console as `subject`: to the company's provider and back.
    async fn sign_in(&mut self, g: &Gateway, c: &Company, subject: &str) -> Answer {
        self.sign_in_for(g, c, subject, "/%23/connections").await
    }

    /// Signs in as `subject`, asking to come back to `return_to`.
    async fn sign_in_for(&mut self, g: &Gateway, c: &Company, subject: &str, return_to: &str) -> Answer {
        c.knows.lock().unwrap().subject = subject.into();
        let a = self.get(g, &format!("/api/session/start?return_to={return_to}")).await;
        assert_eq!(a.status, 303, "{}", a.body);
        let at_provider = g.http.get(&a.location).send().await.unwrap();
        assert_eq!(at_provider.status().as_u16(), 302, "the provider took the request");
        let back = at_provider.headers()["location"].to_str().unwrap().to_string();
        let path = back.strip_prefix(&g.url).expect("the provider sends the browser to the gateway's public address").to_string();
        let a = self.get(g, &path).await;
        if self.cookies.contains_key(SESSION) {
            let me = self.get(g, "/api/me").await;
            self.console = me.body["console"].as_str().unwrap_or_default().into();
        }
        a
    }

    /// Asks the gateway to begin a connection and goes to Ledger, where the person is signed in to
    /// `account`. Returns the address that Ledger sends the browser back to, or the gateway's refusal.
    async fn go_to_ledger(&mut self, g: &Gateway, l: &Ledger, body: Value, account: &str) -> Result<String, Answer> {
        let a = self.change(g, "POST", "/api/connections/start", body).await;
        if a.status != 200 {
            return Err(a);
        }
        l.set(|k| k.account = account.into());
        let at_ledger = g.http.get(a.body["url"].as_str().expect("an address to go to")).send().await.unwrap();
        assert_eq!(at_ledger.status().as_u16(), 302, "Ledger took the request");
        let back = at_ledger.headers()["location"].to_str().unwrap().to_string();
        Ok(back.strip_prefix(&g.url).expect("Ledger sends the browser to the gateway's public address").to_string())
    }

    /// Connects `account` at the service "ledger", from the start to where the browser ends up.
    async fn connect(&mut self, g: &Gateway, l: &Ledger, account: &str) -> Answer {
        match self.go_to_ledger(g, l, json!({ "service": "ledger" }), account).await {
            Ok(path) => self.get(g, &path).await,
            Err(refused) => refused,
        }
    }
}

/// A browser in which `subject` is signed in to the console, with `account` connected at Ledger.
async fn connected(g: &Gateway, c: &Company, l: &Ledger, subject: &str, account: &str) -> Browser {
    let mut b = Browser::at(&g.url);
    b.sign_in(g, c, subject).await;
    let done = b.connect(g, l, account).await;
    assert_eq!((done.status, done.location.as_str()), (303, "/#/connections?service=ledger&result=connected"), "{}", done.body);
    b
}

fn needs_connection(r: &Value) -> bool {
    r["isError"] == false && r["structuredContent"]["status"] == "connection_needed"
}

/// A call from a client that says it can open an address for the person.
async fn call_with_url(g: &Gateway, token: &str, tool: &str, more: Value) -> Value {
    let mut p = json!({ "name": tool, "arguments": {}, "_meta": { "io.modelcontextprotocol/clientCapabilities": { "elicitation": { "url": {} } } } });
    for (k, v) in more.as_object().unwrap() {
        p[k] = v.clone();
    }
    g.rpc(token, "tools/call", p).await.ok()["result"].clone()
}

async fn connection_rows(g: &Gateway) -> Vec<Value> {
    g.api("GET", "/connections", Value::Null).await.ok()["connections"].as_array().unwrap().clone()
}

/// The records of one action, newest first.
/// The records of tokens handed back, once there are as many as expected. After a service is
/// changed or deleted the gateway hands back after it has answered.
async fn handed_back(g: &Gateway, expected: usize) -> Vec<Value> {
    for _ in 0..100 {
        let handed = records_of(g, "connection.revoke").await;
        if handed.len() >= expected {
            return handed;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    panic!("fewer than {expected} connections were handed back: {:?}", records_of(g, "connection.revoke").await);
}

async fn records_of(g: &Gateway, action: &str) -> Vec<Value> {
    g.audit("limit=1000").await.into_iter().filter(|r| r["action"] == action).collect()
}

// ---------- Tests ----------

#[tokio::test]
async fn two_people_use_two_accounts() {
    let (c, l) = (company().await, ledger().await);
    let g = gateway(&c, &[]).await;
    ready(&g, &l, json!({})).await;
    let (alice, bob) = (c.caller(&g, "alice"), c.caller(&g, "bob"));

    // Nobody is connected. The call says so as a normal result with the address to go to, and nothing reaches the API.
    let r = g.call(&alice, "ledger_balance", json!({})).await;
    assert!(needs_connection(&r), "{r}");
    assert_eq!(r["structuredContent"]["service"], "ledger");
    let url = r["structuredContent"]["url"].as_str().unwrap().to_string();
    assert!(url.starts_with(&format!("{}/#/connections?service=ledger&for=", g.url)), "{url}");
    assert!(text(&r).contains(&url) && text(&r).contains("Nothing has run"), "{r}");
    // The address says for whom it was made without naming them, and bob's is another.
    let for_alice = url.rsplit_once("for=").unwrap().1.to_string();
    assert!(for_alice.len() == 16 && for_alice.bytes().all(|b| b.is_ascii_hexdigit()), "{for_alice}");
    let rb = g.call(&bob, "ledger_balance", json!({})).await;
    assert_ne!(rb["structuredContent"]["url"], url);
    assert!(l.calls().is_empty(), "a call reached the API before anybody connected: {:?}", l.calls());

    // A client that can open an address for the person is asked to, once.
    let r = call_with_url(&g, &alice, "ledger_balance", json!({})).await;
    assert_eq!(r["resultType"], "input_required", "{r}");
    let asked = &r["inputRequests"]["connect_account"];
    assert_eq!(asked["method"], "elicitation/create");
    assert_eq!((asked["params"]["mode"].as_str(), asked["params"]["url"].as_str()), (Some("url"), Some(url.as_str())), "{r}");
    // The person said yes and has not connected yet: the plain words, not the question again.
    let r = call_with_url(&g, &alice, "ledger_balance", json!({ "inputResponses": { "connect_account": { "action": "accept" } } })).await;
    assert!(needs_connection(&r), "{r}");
    // The person said no.
    let r = call_with_url(&g, &alice, "ledger_balance", json!({ "inputResponses": { "connect_account": { "action": "decline" } } })).await;
    assert_eq!(r["isError"], true, "{r}");
    assert!(text(&r).contains("chose not to connect"), "{r}");
    assert!(l.calls().is_empty());

    // Each signs in to the console, with no role there, and connects an account.
    let mut a = connected(&g, &c, &l, "alice", "a-100").await;
    let mut b = connected(&g, &c, &l, "bob", "b-200").await;
    let r = g.call(&alice, "ledger_balance", json!({})).await;
    assert_eq!(r["structuredContent"]["account"], "a-100", "{r}");
    let r = g.call(&bob, "ledger_balance", json!({})).await;
    assert_eq!(r["structuredContent"]["account"], "b-200", "{r}");
    // A call of alice's that carries the answer to the question goes on now.
    let r = call_with_url(&g, &alice, "ledger_balance", json!({ "inputResponses": { "connect_account": { "action": "accept" } } })).await;
    assert_eq!(r["structuredContent"]["account"], "a-100", "{r}");
    assert_eq!(
        l.calls(),
        vec![
            ("GET /balance".to_string(), "a-100".to_string()),
            ("GET /balance".into(), "b-200".into()),
            ("GET /balance".into(), "a-100".into())
        ]
    );

    // How the gateway asked: the code flow with PKCE, as its client, and the answer only at the address it named.
    let asked = l.knows.lock().unwrap().asked.clone();
    assert_eq!(asked.len(), 2);
    assert_eq!(
        (asked[0]["response_type"].as_str(), asked[0]["client_id"].as_str(), asked[0]["code_challenge_method"].as_str()),
        ("code", CLIENT, "S256")
    );
    assert_eq!(asked[0]["redirect_uri"], format!("{}/api/connections/callback/ledger", g.url));
    assert_eq!(asked[0]["scope"], "ledger.read ledger.write");
    assert!(asked[0]["state"].len() >= 43 && asked[0]["state"] != asked[1]["state"]);
    let codes = l.forms("authorization_code");
    assert_eq!(codes.len(), 2);
    assert_eq!(URL_SAFE_NO_PAD.encode(Sha256::digest(codes[0]["code_verifier"].as_bytes())), asked[0]["code_challenge"]);
    assert_eq!(codes[0]["redirect_uri"], asked[0]["redirect_uri"]);

    // The API was sent its own tokens and nothing of the company's sign-in, nor the client secret.
    for request in l.knows.lock().unwrap().carried.iter() {
        for secret in [alice.as_str(), bob.as_str(), SECRET, CONSOLE_SECRET] {
            assert!(!request.contains(secret), "the API was sent {secret}:\n{request}");
        }
        assert_eq!(request.matches("made-by-ledger").count(), 1, "one token of the API's own:\n{request}");
    }

    // The record names the mode, the person and who the API saw.
    let records = g.audit("kind=call&limit=50").await;
    let of_bob =
        records.iter().find(|r| r["outcome"] == "ok" && r["detail"]["identity"]["subject"] == "bob").expect("bob's call is on record");
    assert_eq!(
        of_bob["detail"]["identity"],
        json!({ "mode": "user_connection", "issuer": c.url, "subject": "bob", "upstream_subject": "acct-b-200" })
    );
    let unconnected: Vec<&Value> = records.iter().filter(|r| r["outcome"] == "connection_needed").collect();
    assert_eq!(unconnected.len(), 5, "{records:?}");
    assert!(
        unconnected.iter().any(|r| r["detail"]["identity"]["asked"] == "url")
            && unconnected.iter().any(|r| r["detail"]["identity"]["asked"] == "declined")
    );

    // Each sees their own connection and not the other's.
    let mine = a.get(&g, "/api/connections/mine").await.body;
    let list = mine["services"].as_array().unwrap();
    assert_eq!(list.len(), 1, "{mine}");
    assert_eq!(
        (list[0]["service"].as_str(), list[0]["connected"].as_bool(), list[0]["account"].as_str()),
        (Some("ledger"), Some(true), Some("acct-a-100"))
    );
    // What the API's sign-in server calls the account is shown for reading, without characters that nobody sees.
    assert_eq!(list[0]["account_name"], "a-100@ledger", "{mine}");
    assert_eq!(mine["for"], for_alice);
    let his = b.get(&g, "/api/connections/mine").await.body;
    assert_eq!(his["services"][0]["account"], "acct-b-200", "{his}");

    // An operator sees who is connected where. No answer and no record holds a token or the client secret.
    let rows = connection_rows(&g).await;
    assert_eq!(rows.len(), 2, "{rows:?}");
    assert!(
        rows.iter()
            .any(|r| r["owner"] == "user:alice" && r["made_by"] == "user:alice" && r["account"] == "acct-a-100" && r["renews"] == true),
        "{rows:?}"
    );
    let created = records_of(&g, "connection.create").await;
    assert_eq!(created.len(), 2, "{created:?}");
    assert_eq!(created[0]["detail"]["owner"], "user:bob");
    let everything = format!("{mine}{his}{rows:?}{}", serde_json::to_string(&g.audit("limit=200").await).unwrap());
    for secret in l.tokens().iter().map(String::as_str).chain([SECRET, alice.as_str()]) {
        assert!(!everything.contains(secret), "an answer or a record holds {secret}");
    }
}

#[tokio::test]
async fn the_tokens_are_stored_sealed() {
    let (c, l) = (company().await, ledger().await);
    let g = gateway(&c, &[]).await;
    let (svc, _, agent) = ready(&g, &l, json!({})).await;
    let mut alice = connected(&g, &c, &l, "alice", "a-100").await;
    g.call(&c.caller(&g, "alice"), "ledger_balance", json!({})).await;
    flush(&g.app).await;
    sqlx::any::install_default_drivers();
    let pool = sqlx::AnyPool::connect(&g.db).await.unwrap();
    let mut all = String::new();
    for table in ["connections", "audit", "secrets", "sessions", "services"] {
        let rows = sqlx::query(sqlx::AssertSqlSafe(format!("SELECT * FROM {table}"))).fetch_all(&pool).await.unwrap();
        for row in rows {
            use sqlx::{Column, Row};
            for col in row.columns() {
                if let Ok(Some(t)) = row.try_get::<Option<String>, _>(col.ordinal()) {
                    all.push_str(&t);
                    all.push('\n');
                }
            }
        }
    }
    assert!(all.contains("user:") && all.contains("ledger"), "the tables were read");
    let tokens = l.tokens();
    assert!(tokens.len() >= 2, "an access token and a refresh token were issued");
    for secret in tokens.iter().map(String::as_str).chain([SECRET, "made-by-ledger"]) {
        assert!(!all.contains(secret), "the database holds {secret} in clear");
    }

    // Nor are they in any answer: to an administrator, to the person herself, or in the metrics.
    let mut said = String::new();
    let asked = [
        "/connections".to_string(),
        "/services".into(),
        format!("/services/{svc}"),
        format!("/agents/{agent}"),
        "/sessions".into(),
        "/audit?limit=200".into(),
        "/me".into(),
    ];
    for path in asked {
        let r = g.api("GET", &path, Value::Null).await;
        assert_eq!(r.status, 200, "{path}: {}", r.body);
        said.push_str(&r.body.to_string());
    }
    for path in ["/api/connections/mine", "/api/me"] {
        let r = alice.get(&g, path).await;
        assert_eq!(r.status, 200, "{path}: {}", r.body);
        said.push_str(&r.body.to_string());
    }
    said.push_str(&g.http.get(format!("{}/metrics", g.url)).bearer_auth(ADMIN).send().await.unwrap().text().await.unwrap());
    assert!(
        said.contains("a-100") && said.contains("kronborg_"),
        "the answers were read: they name the account, and the metrics are among them"
    );
    for secret in tokens.iter().map(String::as_str).chain([SECRET, "made-by-ledger"]) {
        assert!(!said.contains(secret), "an answer of the management API or the metrics holds {secret}");
    }
}

/// Somebody who can write to the database puts bob's stored tokens into alice's row, and hers into his.
/// The tokens are sealed for their owner: the gateway cannot open them in the other row, sends nothing with them,
/// and ends both connections.
#[tokio::test]
async fn stored_tokens_moved_to_another_persons_row_are_of_no_use() {
    let (c, l) = (company().await, ledger().await);
    let g = gateway(&c, &[]).await;
    ready(&g, &l, json!({})).await;
    connected(&g, &c, &l, "alice", "a-100").await;
    connected(&g, &c, &l, "bob", "b-200").await;
    let (alice, bob) = (c.caller(&g, "alice"), c.caller(&g, "bob"));
    assert_eq!(g.call(&alice, "ledger_balance", json!({})).await["structuredContent"]["account"], "a-100");

    sqlx::any::install_default_drivers();
    let pool = sqlx::AnyPool::connect(&g.db).await.unwrap();
    let rows = sqlx::query("SELECT id, owner, access, refresh FROM connections ORDER BY owner").fetch_all(&pool).await.unwrap();
    assert_eq!(rows.len(), 2);
    let read = |i: usize, col: &str| -> String {
        use sqlx::Row;
        rows[i].get::<String, _>(col)
    };
    assert!(read(0, "owner").ends_with("alice") && read(1, "owner").ends_with("bob"), "{} {}", read(0, "owner"), read(1, "owner"));
    assert_ne!(read(0, "access"), read(1, "access"));
    for (to, from) in [(0, 1), (1, 0)] {
        let done = sqlx::query("UPDATE connections SET access = $1, refresh = $2 WHERE id = $3")
            .bind(read(from, "access"))
            .bind(read(from, "refresh"))
            .bind(read(to, "id"))
            .execute(&pool)
            .await
            .unwrap();
        assert_eq!(done.rows_affected(), 1);
    }

    let before = l.calls().len();
    let r = g.call(&alice, "ledger_balance", json!({})).await;
    assert!(needs_connection(&r), "alice's call went on with tokens stored for bob: {r}");
    let r = g.call(&bob, "ledger_balance", json!({})).await;
    assert!(needs_connection(&r), "bob's call went on with tokens stored for alice: {r}");
    assert_eq!(l.calls().len(), before, "a call reached the API with a moved token: {:?}", l.calls());
    assert!(l.forms("refresh_token").is_empty(), "a moved token was used to renew");
    assert!(connection_rows(&g).await.is_empty(), "a connection with moved tokens was kept");
    let ends = records_of(&g, "connection.end").await;
    assert_eq!(ends.len(), 2, "{ends:?}");
    assert!(ends.iter().all(|e| e["actor"] == "gateway"), "{ends:?}");
}

#[tokio::test]
async fn an_address_made_for_one_person_connects_nothing_for_another() {
    let (c, l) = (company().await, ledger().await);
    let g = gateway(&c, &[]).await;
    ready(&g, &l, json!({})).await;
    let alice = c.caller(&g, "alice");
    let r = g.call(&alice, "ledger_balance", json!({})).await;
    let for_alice = r["structuredContent"]["url"].as_str().unwrap().rsplit_once("for=").unwrap().1.to_string();

    // Bob is sent alice's address and opens it, signed in as himself. Nothing is connected, for either of them.
    let mut b = Browser::at(&g.url);
    b.sign_in(&g, &c, "bob").await;
    let refused = b.go_to_ledger(&g, &l, json!({ "service": "ledger", "for": for_alice }), "b-200").await.expect_err("refused");
    assert_eq!(refused.status, 403, "{}", refused.body);
    assert!(refused.body["error"].as_str().unwrap().contains("another person's call"), "{}", refused.body);
    assert!(l.knows.lock().unwrap().asked.is_empty(), "the browser was sent to the API's authorization server");
    assert!(connection_rows(&g).await.is_empty());
    assert!(needs_connection(&g.call(&alice, "ledger_balance", json!({})).await));
    let refusals = records_of(&g, "connection.refuse").await;
    assert_eq!(
        (refusals.len(), refusals[0]["actor"].as_str(), refusals[0]["outcome"].as_str()),
        (1, Some("user:bob"), Some("denied")),
        "{refusals:?}"
    );

    // Bob begins a connection of his own, and the answer comes back in a browser where alice is signed in:
    // the note of what was asked is bob's, the session is hers. Nothing is connected for her.
    let back = b.go_to_ledger(&g, &l, json!({ "service": "ledger" }), "b-200").await.ok().expect("bob's own connection begins");
    let mut a = Browser::at(&g.url);
    a.sign_in(&g, &c, "alice").await;
    a.cookies.insert(PENDING.into(), b.cookies[PENDING].clone());
    let end = a.get(&g, &back).await;
    assert_eq!((end.status, end.location.as_str()), (303, "/#/connections?service=ledger&result=other-person"));
    assert!(connection_rows(&g).await.is_empty());
    assert!(l.forms("authorization_code").is_empty(), "the code was exchanged for the wrong person");
    // And in a browser that started nothing, the answer is nobody's.
    let mut other = Browser::at(&g.url);
    other.sign_in(&g, &c, "alice").await;
    let end = other.get(&g, &back).await;
    assert_eq!(end.location, "/#/connections?service=ledger&result=expired");
    // Signed out, with the note: nothing either.
    let mut nobody = Browser::at(&g.url);
    nobody.cookies.insert(PENDING.into(), b.cookies[PENDING].clone());
    let end = nobody.get(&g, &back).await;
    assert_eq!(end.location, "/#/connections?service=ledger&result=signed-out");
    assert!(connection_rows(&g).await.is_empty());

    // With her own address alice connects, and bob in his own browser finishes what he began.
    let done = a.go_to_ledger(&g, &l, json!({ "service": "ledger", "for": for_alice }), "a-100").await.ok().expect("her own address");
    assert_eq!(a.get(&g, &done).await.location, "/#/connections?service=ledger&result=connected");
    assert_eq!(b.get(&g, &back).await.location, "/#/connections?service=ledger&result=connected");
    assert_eq!(g.call(&alice, "ledger_balance", json!({})).await["structuredContent"]["account"], "a-100");
    assert_eq!(g.call(&c.caller(&g, "bob"), "ledger_balance", json!({})).await["structuredContent"]["account"], "b-200");
}

#[tokio::test]
async fn state_pkce_issuer_and_redirect_are_each_checked() {
    let (c, l) = (company().await, ledger().await);
    let g = gateway(&c, &[]).await;
    let (svc, _, _) = ready(&g, &l, json!({})).await;
    // A second service that connects accounts at the same API, to send an answer to the wrong address.
    let other = json!({ "slug": "books", "name": "Books", "spec": spec().to_string(), "base_url": l.api });
    let v = g.api("POST", "/services", other).await.ok();
    g.api("PUT", &format!("/services/{}/credential", v["id"].as_str().unwrap()), json!({ "identity": connects(&l), "secret": SECRET }))
        .await
        .ok();
    let mut a = Browser::at(&g.url);
    a.sign_in(&g, &c, "alice").await;
    let nothing = |what: &'static str| {
        let (g, l) = (&g, &l);
        async move {
            assert!(connection_rows(g).await.is_empty(), "{what}: an account was connected");
            assert!(l.knows.lock().unwrap().access.is_empty(), "{what}: the API's authorization server gave out a token");
        }
    };

    // State: an answer that carries another state than this browser was given.
    let back = a.go_to_ledger(&g, &l, json!({ "service": "ledger" }), "a-100").await.ok().unwrap();
    let query: HashMap<String, String> = url::Url::parse(&format!("{}{back}", g.url)).unwrap().query_pairs().into_owned().collect();
    let forged = back.replace(&query["state"], "a-state-that-somebody-else-made-up-0123456789abc");
    let end = a.get(&g, &forged).await;
    assert_eq!(end.location, "/#/connections?service=ledger&result=refused");
    assert!(l.forms("authorization_code").is_empty(), "a code was sent to the token address without the right state");
    nothing("state").await;

    // PKCE: a code that was given to another browser's question is of no use here, because the
    // gateway proves with its verifier that it asked the question the code answers.
    let mut thief = Browser::at(&g.url);
    thief.sign_in(&g, &c, "mallory").await;
    let theirs = thief.go_to_ledger(&g, &l, json!({ "service": "ledger" }), "m-666").await.ok().unwrap();
    let their_code =
        url::Url::parse(&format!("{}{theirs}", g.url)).unwrap().query_pairs().find(|(k, _)| k == "code").unwrap().1.to_string();
    let back = a.go_to_ledger(&g, &l, json!({ "service": "ledger" }), "a-100").await.ok().unwrap();
    let query: HashMap<String, String> = url::Url::parse(&format!("{}{back}", g.url)).unwrap().query_pairs().into_owned().collect();
    let injected = back.replace(&query["code"], &their_code);
    let end = a.get(&g, &injected).await;
    assert_eq!(end.location, "/#/connections?service=ledger&result=refused");
    let sent = l.forms("authorization_code");
    assert_eq!(sent.len(), 1);
    assert!(sent[0]["code_verifier"].len() >= 43, "the gateway sent its verifier");
    nothing("PKCE").await;

    // Issuer: the answer names another authorization server than the service's settings do.
    l.set(|k| k.says_iss = Some("https://somebody-else.example".into()));
    let back = a.go_to_ledger(&g, &l, json!({ "service": "ledger" }), "a-100").await.ok().unwrap();
    let end = a.get(&g, &back).await;
    assert_eq!(end.location, "/#/connections?service=ledger&result=issuer");
    assert_eq!(l.forms("authorization_code").len(), 1, "a code from another issuer was sent to the token address");
    nothing("issuer").await;
    l.set(|k| k.says_iss = None);

    // Redirect: an answer to a question about one service that arrives at the address of another.
    let back = a.go_to_ledger(&g, &l, json!({ "service": "ledger" }), "a-100").await.ok().unwrap();
    let end = a.get(&g, &back.replace("/callback/ledger", "/callback/books")).await;
    assert_eq!(end.location, "/#/connections?service=books&result=refused");
    assert_eq!(l.forms("authorization_code").len(), 1);
    nothing("redirect").await;

    // The person says no at the API.
    l.set(|k| k.declines = true);
    let back = a.go_to_ledger(&g, &l, json!({ "service": "ledger" }), "a-100").await.ok().unwrap();
    assert_eq!(a.get(&g, &back).await.location, "/#/connections?service=ledger&result=declined");
    l.set(|k| k.declines = false);
    nothing("declined").await;

    // The settings change while the person is at the API: the answer to the old question is not taken.
    let back = a.go_to_ledger(&g, &l, json!({ "service": "ledger" }), "a-100").await.ok().unwrap();
    let mut changed = connects(&l);
    changed["scope"] = "ledger.read".into();
    g.api("PUT", &format!("/services/{svc}/credential"), json!({ "identity": changed, "secret": SECRET })).await.ok();
    assert_eq!(a.get(&g, &back).await.location, "/#/connections?service=ledger&result=changed");
    nothing("changed settings").await;

    // An answer is good once.
    let back = a.go_to_ledger(&g, &l, json!({ "service": "ledger" }), "a-100").await.ok().unwrap();
    assert_eq!(a.get(&g, &back).await.location, "/#/connections?service=ledger&result=connected");
    assert_eq!(a.get(&g, &back).await.location, "/#/connections?service=ledger&result=expired");
    assert_eq!(connection_rows(&g).await.len(), 1);

    // Each refusal after the person was known is on record under their name, with no code and no state in it.
    let refusals = records_of(&g, "connection.refuse").await;
    assert!(refusals.len() >= 5, "{refusals:?}");
    assert!(refusals.iter().all(|r| r["actor"] == "user:alice" && r["outcome"] == "denied"), "{refusals:?}");
    let words = serde_json::to_string(&refusals).unwrap();
    assert!(!words.contains(&their_code) && !words.contains(&query["state"]), "{words}");
}

#[tokio::test]
async fn ending_one_connection_leaves_the_others_and_holds_on_every_replica() {
    let (c, l) = (company().await, ledger().await);
    let g = gateway(&c, &[]).await;
    ready(&g, &l, json!({})).await;
    let (_two, second) = g.second(&["--oidc-issuers", &c.url, "--oidc-client-id", CONSOLE, "--oidc-client-secret", CONSOLE_SECRET]).await;
    let mut a = connected(&g, &c, &l, "alice", "a-100").await;
    let mut b = connected(&g, &c, &l, "bob", "b-200").await;
    let (alice, bob) = (c.caller(&g, "alice"), c.caller(&g, "bob"));
    let at = |base: &'static str, token: String| {
        let (g, second) = (&g, &second);
        async move {
            let base = if base == "two" { second.as_str() } else { g.url.as_str() };
            g.rpc_to(base, &token, "tools/call", json!({ "name": "ledger_balance", "arguments": {} })).await.ok()["result"].clone()
        }
    };
    assert_eq!(at("two", alice.clone()).await["structuredContent"]["account"], "a-100");
    assert_eq!(at("two", bob.clone()).await["structuredContent"]["account"], "b-200");
    let tokens_of_alice: Vec<String> = {
        let k = l.knows.lock().unwrap();
        k.access.iter().chain(k.refresh.iter()).filter(|(_, acct)| *acct == "a-100").map(|(t, _)| t.clone()).collect()
    };
    assert_eq!(tokens_of_alice.len(), 2);

    // Nobody ends another person's connection from "My connections": bob's request ends his own or nothing.
    let mut nobody = Browser::at(&g.url);
    nobody.sign_in(&g, &c, "carol").await;
    let r = nobody.change(&g, "POST", "/api/connections/end", json!({ "service": "ledger" })).await;
    assert_eq!(r.status, 404, "{}", r.body);
    // And a request that did not come from the console ends nothing.
    let r = a.ask(&g, "POST", "/api/connections/end", json!({ "service": "ledger" }), &[]).await;
    assert_eq!(r.status, 403, "{}", r.body);
    assert_eq!(connection_rows(&g).await.len(), 2);

    // Alice ends hers on one replica. The other has it within two seconds, and bob's goes on working on both.
    let began = std::time::Instant::now();
    let r = a.change(&g, "POST", "/api/connections/end", json!({ "service": "ledger" })).await;
    assert_eq!((r.status, r.body["ended"].as_bool()), (200, Some(true)), "{}", r.body);
    let gone = at("two", alice.clone()).await;
    assert!(needs_connection(&gone), "{gone}");
    assert!(began.elapsed() < std::time::Duration::from_secs(2));
    assert!(needs_connection(&at("one", alice.clone()).await));
    assert_eq!(at("one", bob.clone()).await["structuredContent"]["account"], "b-200");
    assert_eq!(at("two", bob.clone()).await["structuredContent"]["account"], "b-200");

    // Her tokens were handed back to the API's authorization server, and his were not.
    let revoked = l.revoked();
    assert_eq!(revoked.len(), 2, "{revoked:?}");
    assert!(tokens_of_alice.iter().all(|t| revoked.contains(t)), "{revoked:?}");
    assert!(revoked[0].starts_with("lr-"), "the refresh token goes first: {revoked:?}");
    let ended = records_of(&g, "connection.end").await;
    assert_eq!(
        (ended.len(), ended[0]["actor"].as_str(), ended[0]["detail"]["owner"].as_str()),
        (1, Some("user:alice"), Some("user:alice")),
        "{ended:?}"
    );
    assert_eq!(ended[0]["detail"]["reason"], "the person ended it");
    let handed = records_of(&g, "connection.revoke").await;
    assert_eq!((handed.len(), handed[0]["outcome"].as_str()), (1, Some("ok")), "{handed:?}");
    // A person without a role is shown the services where an account of theirs is connected, and
    // the one that an address names: not a list of what the company runs.
    assert_eq!(a.get(&g, "/api/connections/mine").await.body["services"], json!([]));
    let named = a.get(&g, "/api/connections/mine?service=ledger").await.body;
    assert_eq!(
        (named["services"][0]["service"].as_str(), named["services"][0]["connected"].as_bool()),
        (Some("ledger"), Some(false)),
        "{named}"
    );
    assert_eq!(a.get(&g, "/api/connections/mine?service=nothing-here").await.body["services"], json!([]));

    // An administrator ends bob's. A person without a role cannot, and an approver cannot.
    let id = connection_rows(&g).await[0]["id"].as_str().unwrap().to_string();
    let r = b.change(&g, "POST", &format!("/api/connections/{id}/end"), Value::Null).await;
    assert_eq!(r.status, 403, "{}", r.body);
    let approver = g.operator("dana", &["approver"]).await;
    assert_eq!(g.api_as(&approver, "POST", &format!("/connections/{id}/end"), Value::Null).await.status, 403);
    assert_eq!(g.api("POST", &format!("/connections/{id}/end"), Value::Null).await.ok()["ended"], true);
    assert!(needs_connection(&at("two", bob).await));
    assert_eq!(l.revoked().len(), 4);
    assert!(connection_rows(&g).await.is_empty());
    let ended = records_of(&g, "connection.end").await;
    assert_eq!(
        (ended[0]["actor"].as_str(), ended[0]["detail"]["reason"].as_str()),
        (Some("operator:bootstrap"), Some("an administrator ended it")),
        "{ended:?}"
    );
}

#[tokio::test]
async fn a_token_is_renewed_and_a_refused_renewal_ends_the_connection() {
    let (c, l) = (company().await, ledger().await);
    let g = gateway(&c, &[]).await;
    ready(&g, &l, json!({})).await;
    // Tokens that are due for renewal as soon as they are issued.
    l.set(|k| k.lasts = 20);
    connected(&g, &c, &l, "alice", "a-100").await;
    connected(&g, &c, &l, "bob", "b-200").await;
    let (alice, bob) = (c.caller(&g, "alice"), c.caller(&g, "bob"));
    let balance = |token: String| {
        let g = &g;
        async move { g.call(&token, "ledger_balance", json!({})).await }
    };

    // Each call renews first, with the refresh token that the last answer brought.
    assert_eq!(balance(alice.clone()).await["structuredContent"]["account"], "a-100");
    assert_eq!(balance(alice.clone()).await["structuredContent"]["account"], "a-100");
    let renewals = l.forms("refresh_token");
    assert_eq!(renewals.len(), 2);
    assert_ne!(renewals[0]["refresh_token"], renewals[1]["refresh_token"], "the second renewal used the new refresh token");
    assert!(renewals.iter().all(|f| f["refresh_token"].starts_with("lr-a-100")), "{renewals:?}");

    // The authorization server is down: the call says so, and the connection stays.
    l.set(|k| k.answer = Some((503, json!({ "error": "temporarily_unavailable" }))));
    let r = balance(alice.clone()).await;
    assert_eq!(r["isError"], true, "{r}");
    assert!(text(&r).contains("could not be asked"), "{r}");
    // It refuses the gateway itself: that is for an operator, and the connection stays.
    l.set(|k| k.answer = Some((401, json!({ "error": "invalid_client" }))));
    let r = balance(alice.clone()).await;
    assert!(text(&r).contains("not set up correctly") && text(&r).contains("invalid_client"), "{r}");
    // It answers with a redirect: not followed.
    l.set(|k| k.answer = Some((307, json!({}))));
    let r = balance(alice.clone()).await;
    assert_eq!(r["isError"], true, "{r}");
    assert_eq!(l.knows.lock().unwrap().elsewhere, 0, "a redirect from the token address was followed");
    assert_eq!(connection_rows(&g).await.len(), 2);
    let outcomes: Vec<String> = g.audit("kind=call&limit=3").await.iter().map(|r| r["outcome"].as_str().unwrap().to_string()).collect();
    assert_eq!(outcomes, ["misconfigured", "misconfigured", "identity_unavailable"]);
    l.set(|k| k.answer = None);
    assert_eq!(balance(alice.clone()).await["structuredContent"]["account"], "a-100");

    // The person took the access back at the API: the renewal is refused, the connection ends, and
    // the call says where to connect again. It is no error of the API's.
    let before = l.calls().len();
    l.set(|k| k.refresh.retain(|_, account| account != "a-100"));
    let r = balance(alice.clone()).await;
    assert!(needs_connection(&r), "{r}");
    assert_eq!(l.calls().len(), before, "a call reached the API with a token that could not be renewed");
    let rows = connection_rows(&g).await;
    assert_eq!((rows.len(), rows[0]["owner"].as_str()), (1, Some("user:bob")), "{rows:?}");
    let ended = records_of(&g, "connection.end").await;
    assert_eq!(
        (ended[0]["actor"].as_str(), ended[0]["detail"]["reason"].as_str()),
        (Some("gateway"), Some("the API's authorization server refused to renew it")),
        "{ended:?}"
    );
    assert!(needs_connection(&balance(alice.clone()).await));
    assert_eq!(balance(bob.clone()).await["structuredContent"]["account"], "b-200");

    // A token that the API stops taking before its time is renewed at the next call.
    l.set(|k| k.lasts = 3600);
    connected(&g, &c, &l, "alice", "a-100").await;
    assert_eq!(balance(alice.clone()).await["structuredContent"]["account"], "a-100");
    let renewals = l.forms("refresh_token").len();
    l.set(|k| k.access.retain(|_, account| account != "a-100"));
    let r = balance(alice.clone()).await;
    assert_eq!(r["isError"], true, "the API's refusal is passed on: {r}");
    assert_eq!(balance(alice.clone()).await["structuredContent"]["account"], "a-100");
    assert_eq!(l.forms("refresh_token").len(), renewals + 1);

    // Without a refresh token there is nothing to renew with: when the token is over, so is the connection.
    l.set(|k| (k.no_refresh, k.lasts) = (true, 20));
    connected(&g, &c, &l, "carol", "c-300").await;
    let r = balance(c.caller(&g, "carol")).await;
    assert!(needs_connection(&r), "{r}");
    let ended = records_of(&g, "connection.end").await;
    assert!(ended[0]["detail"]["reason"].as_str().unwrap().contains("gave nothing to renew it with"), "{ended:?}");
}

/// A connection that no call used for the days that are set ends, and its tokens go back to the API.
/// One that is used stays, and with 0 days nothing ends for that reason.
/// Makes the connection of the person whose name ends so look as if it was last used so many days ago.
async fn last_used(g: &Gateway, owner_ends: &str, days_ago: i64) {
    sqlx::any::install_default_drivers();
    let pool = sqlx::AnyPool::connect(&g.db).await.unwrap();
    let at = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs() as i64 - days_ago * 86_400;
    let done = sqlx::query("UPDATE connections SET used_at = $1 WHERE owner LIKE $2")
        .bind(at)
        .bind(format!("%#{owner_ends}"))
        .execute(&pool)
        .await
        .unwrap();
    assert_eq!(done.rows_affected(), 1, "{owner_ends}");
}

#[tokio::test]
async fn a_connection_that_nobody_uses_ends_after_the_days_that_are_set() {
    let (c, l) = (company().await, ledger().await);
    let g = gateway(&c, &[]).await;
    ready(&g, &l, json!({})).await;
    connected(&g, &c, &l, "alice", "a-100").await;
    connected(&g, &c, &l, "bob", "b-200").await;
    let (alice, bob) = (c.caller(&g, "alice"), c.caller(&g, "bob"));

    // 90 days is what the gateway starts with. Alice's was last used 91 days ago, bob's 89.
    last_used(&g, "alice", 91).await;
    last_used(&g, "bob", 89).await;
    kronborg::connections::sweep(&g.app).await;
    let rows = connection_rows(&g).await;
    assert_eq!(rows.len(), 1, "{rows:?}");
    assert!(rows[0]["owner"].as_str().unwrap().ends_with("bob"), "{rows:?}");
    let ended = records_of(&g, "connection.end").await;
    assert_eq!(
        (ended.len(), ended[0]["actor"].as_str(), ended[0]["detail"]["reason"].as_str()),
        (1, Some("gateway"), Some("it was not used for 90 days")),
        "{ended:?}"
    );
    let handed = records_of(&g, "connection.revoke").await;
    assert_eq!((handed.len(), handed[0]["outcome"].as_str()), (1, Some("ok")), "{handed:?}");
    assert_eq!(l.revoked().len(), 2, "her refresh token and her access token went back to the API: {:?}", l.revoked());
    assert!(needs_connection(&g.call(&alice, "ledger_balance", json!({})).await));

    // A call counts as use: bob's connection is 89 days old no longer, and a later look leaves it.
    assert_eq!(g.call(&bob, "ledger_balance", json!({})).await["structuredContent"]["account"], "b-200");
    let used = connection_rows(&g).await[0]["used"].as_str().unwrap().to_string();
    let since = connection_rows(&g).await[0]["since"].as_str().unwrap().to_string();
    assert!(used >= since, "used {used}, connected {since}");
    kronborg::connections::sweep(&g.app).await;
    assert_eq!(connection_rows(&g).await.len(), 1);
    assert_eq!(records_of(&g, "connection.end").await.len(), 1);

    // With 0 days a connection stays however long nobody used it.
    let kept = gateway(&c, &["--connection-idle-days", "0"]).await;
    ready(&kept, &l, json!({})).await;
    connected(&kept, &c, &l, "carol", "c-300").await;
    last_used(&kept, "carol", 3000).await;
    kronborg::connections::sweep(&kept.app).await;
    assert_eq!(connection_rows(&kept).await.len(), 1);
    assert!(records_of(&kept, "connection.end").await.is_empty());
    assert_eq!(kept.call(&c.caller(&kept, "carol"), "ledger_balance", json!({})).await["structuredContent"]["account"], "c-300");
}

#[tokio::test]
async fn an_agents_key_uses_only_an_account_connected_for_the_agent() {
    let (c, l) = (company().await, ledger().await);
    let g = gateway(&c, &[]).await;
    let (_, key, agent) = ready(&g, &l, json!({})).await;
    c.groups("erin", &["kronborg-admin"]);
    c.groups("paul", &["kronborg-publisher"]);

    // The agent's key has no person behind it, and nothing is connected for the agent: refused, with why.
    let r = g.call(&key, "ledger_balance", json!({})).await;
    assert_eq!(r["isError"], true, "{r}");
    assert!(text(&r).contains("no account is connected for this agent") && text(&r).contains("administrator"), "{r}");
    // Also from a client that could open an address: an agent is never asked to connect.
    let r = call_with_url(&g, &key, "ledger_balance", json!({})).await;
    assert_eq!(r["isError"], true, "{r}");
    // The administrator's own account is connected. The agent does not use it.
    let mut erin = connected(&g, &c, &l, "erin", "e-500").await;
    let r = g.call(&key, "ledger_balance", json!({})).await;
    assert_eq!(r["isError"], true, "{r}");
    assert_eq!(g.audit("kind=call&limit=1").await[0]["outcome"], "no_person");
    assert!(l.calls().is_empty());

    // Only an administrator connects an account for an agent.
    let mut alice = Browser::at(&g.url);
    alice.sign_in(&g, &c, "alice").await;
    let r = alice.go_to_ledger(&g, &l, json!({ "service": "ledger", "agent": agent }), "x-1").await.expect_err("refused");
    assert_eq!(r.status, 403, "{}", r.body);
    let mut paul = Browser::at(&g.url);
    paul.sign_in(&g, &c, "paul").await;
    let r = paul.go_to_ledger(&g, &l, json!({ "service": "ledger", "agent": agent }), "x-1").await.expect_err("refused");
    assert_eq!(r.status, 403, "{}", r.body);

    let back = erin
        .go_to_ledger(&g, &l, json!({ "service": "ledger", "agent": "bot" }), "svc-bot")
        .await
        .ok()
        .expect("an administrator begins it");
    let end = erin.get(&g, &back).await;
    assert_eq!(end.location, "/#/agents/bot?service=ledger&result=connected");
    let r = g.call(&key, "ledger_balance", json!({})).await;
    assert_eq!(r["structuredContent"]["account"], "svc-bot", "{r}");
    assert_eq!(g.call(&c.caller(&g, "erin"), "ledger_balance", json!({})).await["structuredContent"]["account"], "e-500");
    let call = &g.audit("kind=call&limit=2").await[1];
    assert_eq!(
        call["detail"]["identity"],
        json!({ "mode": "user_connection", "agent": true, "upstream_subject": "acct-svc-bot" }),
        "{call}"
    );

    // The connection is kept under the agent and says who made it.
    let rows = connection_rows(&g).await;
    let of_agent = rows.iter().find(|r| r["owner"] == "consumer:bot").expect("the agent's connection");
    assert_eq!(
        (of_agent["made_by"].as_str(), of_agent["agent"].as_str(), of_agent["account"].as_str()),
        (Some("user:erin"), Some(agent.as_str()), Some("acct-svc-bot"))
    );
    let created = records_of(&g, "connection.create").await;
    assert_eq!((created[0]["actor"].as_str(), created[0]["detail"]["owner"].as_str()), (Some("user:erin"), Some("consumer:bot")));
    let page = g.api("GET", &format!("/agents/{agent}"), Value::Null).await.ok();
    assert_eq!(page["connections"][0]["service"], "ledger", "{page}");
    assert_eq!(page["connections"][0]["made_by"], "user:erin", "{page}");
    // It is not among erin's own.
    let mine = erin.get(&g, "/api/connections/mine").await.body;
    assert_eq!(mine["services"].as_array().unwrap().len(), 1);
    assert_eq!(mine["services"][0]["account"], "acct-e-500");

    // When it ends, the agent is refused again.
    let id = of_agent["id"].as_str().unwrap();
    g.api("POST", &format!("/connections/{id}/end"), Value::Null).await.ok();
    let r = g.call(&key, "ledger_balance", json!({})).await;
    assert_eq!(r["isError"], true, "{r}");
    assert_eq!(g.call(&c.caller(&g, "erin"), "ledger_balance", json!({})).await["structuredContent"]["account"], "e-500");
}

#[tokio::test]
async fn an_undo_goes_out_with_the_callers_account() {
    let (c, l) = (company().await, ledger().await);
    let g = gateway(&c, &[]).await;
    ready(&g, &l, json!({ "keep_for_undo": true, "confirm_at": null })).await;
    c.groups("dana", &["kronborg-approver"]);
    let alice = c.caller(&g, "alice");
    connected(&g, &c, &l, "alice", "a-100").await;
    // The approver has an account of her own connected. It is never the one an undo goes out with.
    let mut dana = connected(&g, &c, &l, "dana", "d-400").await;

    let r = g.call(&alice, "ledger_archiveEntry", json!({ "id": "7" })).await;
    assert_eq!(r["structuredContent"]["account"], "a-100", "{r}");
    let calls = g.audit("kind=call&limit=5").await;
    let id = calls[0]["detail"]["undo"]["id"].as_str().expect("the call is kept for undo").to_string();
    let page = dana.get(&g, &format!("/api/undo/{id}")).await.body;
    assert_eq!((page["offered"].as_bool(), page["undo"]["as_caller"].as_bool()), (Some(true), Some(true)), "{page}");

    let r = dana.change(&g, "POST", &format!("/api/undo/{id}/run"), json!({ "digest": page["digest"] })).await;
    assert_eq!((r.status, r.body["outcome"].as_str()), (200, Some("ok")), "{}", r.body);
    assert_eq!(
        l.calls().last().unwrap(),
        &("POST /entries/7/restore".to_string(), "a-100".to_string()),
        "the undo went out with the caller's account"
    );
    // The record names the operator who did it and the caller it was done as.
    let start = &records_of(&g, "undo.start").await[0];
    assert_eq!((start["actor"].as_str(), start["detail"]["acting_as"].as_str()), (Some("user:dana"), Some("user:alice")), "{start}");
    let end = &records_of(&g, "undo.end").await[0];
    assert_eq!(end["detail"]["identity"], json!({ "mode": "user_connection", "upstream_subject": "acct-a-100" }), "{end}");

    // A second call, and then the caller's account is no longer connected: the page says so, and nothing is sent.
    g.call(&alice, "ledger_archiveEntry", json!({ "id": "8" })).await;
    let id = g.audit("kind=call&limit=1").await[0]["detail"]["undo"]["id"].as_str().unwrap().to_string();
    let offered = dana.get(&g, &format!("/api/undo/{id}")).await.body;
    assert_eq!(offered["offered"], true, "{offered}");
    let rows = connection_rows(&g).await;
    let hers = rows.iter().find(|r| r["owner"] == "user:alice").unwrap()["id"].as_str().unwrap().to_string();
    g.api("POST", &format!("/connections/{hers}/end"), Value::Null).await.ok();
    let before = l.calls().len();
    let page = dana.get(&g, &format!("/api/undo/{id}")).await.body;
    assert_eq!(page["offered"], false, "{page}");
    assert!(page["why_not"].as_str().unwrap().contains("not connected any more"), "{page}");
    let r = dana.change(&g, "POST", &format!("/api/undo/{id}/run"), json!({ "digest": offered["digest"] })).await;
    assert_eq!(r.status, 409, "{}", r.body);
    assert_eq!(l.calls().len(), before, "an undo reached the API without the caller's account");

    // She connects another account. The undo would go out with an account that the call did not run with: it is
    // not offered, the page says why, and a request that is sent all the same is refused before anything leaves.
    connected(&g, &c, &l, "alice", "a-999").await;
    let page = dana.get(&g, &format!("/api/undo/{id}")).await.body;
    assert_eq!(page["offered"], false, "{page}");
    assert!(page["why_not"].as_str().unwrap().contains("now connected as another account"), "{page}");
    let r = dana.change(&g, "POST", &format!("/api/undo/{id}/run"), json!({ "digest": offered["digest"] })).await;
    assert_eq!(r.status, 409, "{}", r.body);
    assert!(r.body["error"].as_str().unwrap().contains("another account"), "{}", r.body);
    // An account whose id reads the same on a page and is not the same is another account too.
    connected(&g, &c, &l, "alice", "a-1\u{200b}00").await;
    assert_eq!(connection_rows(&g).await.iter().find(|r| r["owner"] == "user:alice").unwrap()["account"], "acct-a-100");
    let page = dana.get(&g, &format!("/api/undo/{id}")).await.body;
    assert_eq!(page["offered"], false, "{page}");
    let r = dana.change(&g, "POST", &format!("/api/undo/{id}/run"), json!({ "digest": offered["digest"] })).await;
    assert_eq!(r.status, 409, "{}", r.body);
    assert_eq!(l.calls().len(), before, "an undo reached the API with another account than the call's");
    assert_eq!(records_of(&g, "undo.start").await.len(), 1, "a refused undo was recorded as started");

    // The same is asked once more of the connection whose token is about to be sent, so that an account that
    // changes between the page and the call does not get past it. Here the call is made as the gateway makes it.
    let snap = g.app.snap();
    let restore = snap.servers["ops"].tools["ledger_restoreEntry"].clone();
    let owner = connections::person_owner(&c.url, "alice");
    let args = json!({ "id": "8" }).as_object().unwrap().clone();
    let now = connections::account_at(&g.app, &restore.service.service.id, &owner).await.ok().flatten().expect("she is connected");
    let then = connections::Account { connection: "con_of_the_call".into(), key: "the-key-of-the-call's-account".into() };
    let trace = "00-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331-01";
    let whom = upstream::Whom { person: None, owner: Some(&owner), account: Some(&then) };
    let sent = upstream::call(&g.app, &restore.service, &restore.tool, &args, trace, whom).await;
    assert!(matches!(sent, Err(upstream::UpstreamError::AnotherAccount)), "{:?}", sent.map(|r| r.status));
    assert_eq!(l.calls().len(), before, "a call that had to go out with another account reached the API");
    // With the account it names, the same call goes out.
    let whom = upstream::Whom { person: None, owner: Some(&owner), account: Some(&now) };
    let sent = upstream::call(&g.app, &restore.service, &restore.tool, &args, trace, whom).await;
    assert_eq!(sent.ok().and_then(|r| r.status), Some(200));
    assert_eq!(l.calls().len(), before + 1);

    // She connects the account of the call again. It is a new connection of the same account, and the undo is offered.
    connected(&g, &c, &l, "alice", "a-100").await;
    let page = dana.get(&g, &format!("/api/undo/{id}")).await.body;
    assert_eq!(page["offered"], true, "{page}");
    let r = dana.change(&g, "POST", &format!("/api/undo/{id}/run"), json!({ "digest": page["digest"] })).await;
    assert_eq!((r.status, r.body["outcome"].as_str()), (200, Some("ok")), "{}", r.body);
    assert_eq!(l.calls().last().unwrap(), &("POST /entries/8/restore".to_string(), "a-100".to_string()));
    assert!(l.calls().iter().all(|(_, account)| account != "d-400"), "the approver's own account was used: {:?}", l.calls());
}

/// What the API's authorization server says about an account is text from outside, and pages and
/// records show it: the account's id, its name and the scope. Each is cleaned before it is stored,
/// so that nothing can be drawn as something it does not say, on any page and in any record.
#[tokio::test]
async fn what_the_api_says_about_an_account_is_cleaned_before_it_is_stored() {
    let (c, l) = (company().await, ledger().await);
    let g = gateway(&c, &[]).await;
    let (svc, _, _) = ready(&g, &l, json!({})).await;
    // Characters that turn the text, draw nothing, ring a bell, break the line or hide in a tag.
    let unseen = ['\u{202e}', '\u{200b}', '\u{2066}', '\u{0007}', '\u{2028}', '\u{e0041}', '\u{feff}', '\u{00ad}'];
    l.set(|k| k.scope = Some("\u{202e}ledger.read\u{200b}\n\tledger.write\u{0007} \u{2066}all\u{e0041}\u{2028}".into()));
    let mut alice = connected(&g, &c, &l, "alice", "a\u{202e}-1\u{200b}0\u{0007}0\u{feff}\u{00ad}").await;
    let r = g.call(&c.caller(&g, "alice"), "ledger_balance", json!({})).await;
    assert_eq!(r["isError"], false, "{r}");
    flush(&g.app).await;

    let row = connection_rows(&g).await[0].clone();
    assert_eq!((row["account"].as_str(), row["scope"].as_str()), (Some("acct-a-100"), Some("ledger.read ledger.write all")), "{row}");
    let mine = alice.get(&g, "/api/connections/mine").await.body;
    assert_eq!(
        (mine["services"][0]["account"].as_str(), mine["services"][0]["scope"].as_str()),
        (Some("acct-a-100"), Some("ledger.read ledger.write all"))
    );
    let made = &records_of(&g, "connection.create").await[0]["detail"];
    assert_eq!((made["account"].as_str(), made["scope"].as_str()), (Some("acct-a-100"), Some("ledger.read ledger.write all")), "{made}");
    let call = &g.audit("kind=call&limit=1").await[0];
    assert_eq!(call["detail"]["identity"]["upstream_subject"], "acct-a-100", "{call}");

    // Nowhere else either: every answer that could carry one of them, and the table itself.
    fn texts(v: &Value, out: &mut String) {
        match v {
            Value::String(s) => out.push_str(s),
            Value::Array(a) => a.iter().for_each(|x| texts(x, out)),
            Value::Object(o) => o.iter().for_each(|(k, x)| {
                out.push_str(k);
                texts(x, out);
            }),
            _ => {}
        }
    }
    let mut said = String::new();
    for path in ["/connections".to_string(), format!("/services/{svc}"), "/services".into(), "/sessions".into(), "/audit?limit=200".into()]
    {
        texts(&g.api("GET", &path, Value::Null).await.ok(), &mut said);
    }
    texts(&mine, &mut said);
    sqlx::any::install_default_drivers();
    let pool = sqlx::AnyPool::connect(&g.db).await.unwrap();
    for column in ["upstream_subject", "scope", "account_name"] {
        let stored: String =
            sqlx::query_scalar(sqlx::AssertSqlSafe(format!("SELECT {column} FROM connections"))).fetch_one(&pool).await.unwrap();
        said.push_str(&stored);
    }
    assert!(said.contains("acct-a-100") && said.contains("ledger.write"), "the answers were read");
    for c in unseen {
        assert!(!said.contains(c), "U+{:04X} is stored or shown", c as u32);
    }
    assert!(!said.chars().any(char::is_control), "a control character is stored or shown");
}

/// A setting that somebody saved on a service that no reviewer approved opens nothing. Nobody
/// without a role is let in for it, and nobody is sent to an authorization address that no
/// reviewer has seen.
#[tokio::test]
async fn a_setting_that_nobody_approved_lets_nobody_in() {
    let (c, l) = (company().await, ledger().await);
    let g = gateway(&c, &[]).await;
    c.groups("erin", &["kronborg-admin"]);
    let new = json!({ "slug": "ledger", "name": "Ledger", "spec": spec().to_string(), "base_url": l.api });
    let v = g.api("POST", "/services", new).await.ok();
    let (svc, rev) = (v["id"].as_str().unwrap().to_string(), v["revision"].as_str().unwrap().to_string());
    g.api("PUT", &format!("/services/{svc}/credential"), json!({ "identity": connects(&l), "secret": SECRET })).await.ok();

    // Saved and not approved: a person without a role gets no session.
    let mut alice = Browser::at(&g.url);
    let end = alice.sign_in(&g, &c, "alice").await;
    assert_eq!(end.location, "/?signin=nothing-to-connect");
    assert!(!alice.cookies.contains_key(SESSION));
    // An administrator is in by her role. She is offered nothing to connect there, and cannot begin.
    let mut erin = Browser::at(&g.url);
    erin.sign_in(&g, &c, "erin").await;
    let me = erin.get(&g, "/api/me").await.body;
    assert_eq!(me["connects"], false, "{me}");
    assert_eq!(erin.get(&g, "/api/connections/mine").await.body["services"], json!([]));
    let r = erin.change(&g, "POST", "/api/connections/start", json!({ "service": "ledger" })).await;
    assert_eq!(r.status, 409, "{}", r.body);
    assert!(r.body["error"].as_str().unwrap().contains("approved"), "{}", r.body);
    assert!(l.knows.lock().unwrap().asked.is_empty(), "somebody was sent to an authorization address that nobody approved");

    // Approved, it is offered, and she is let in and connects.
    let accept = json!({ "overrides": { "archiveEntry": { "accept_effect": true }, "restoreEntry": { "accept_effect": true } } });
    g.api("PATCH", &format!("/revisions/{rev}"), accept).await.ok();
    g.approve(&rev).await.ok();
    let end = alice.sign_in(&g, &c, "alice").await;
    assert_eq!((end.status, end.location.as_str()), (303, "/#/connections"));
    assert_eq!(erin.get(&g, "/api/me").await.body["connects"], true);
    let done = alice.connect(&g, &l, "a-100").await;
    assert_eq!((done.status, done.location.as_str()), (303, "/#/connections?service=ledger&result=connected"), "{}", done.body);
}

// People type their password where the setting sends them, at an API as much as at an MCP server,
// and whoever wrote the addresses. With two-person review another setting under tools that are in
// use waits for a second person.
#[tokio::test]
async fn another_sign_in_setting_for_a_live_api_waits_for_a_second_person() {
    let (c, l) = (company().await, ledger().await);
    let g = gateway(&c, &["--two-person-review"]).await;
    let new = json!({ "slug": "ledger", "name": "Ledger", "spec": spec().to_string(), "base_url": l.api });
    let v = g.api("POST", "/services", new).await.ok();
    let (svc, rev) = (v["id"].as_str().unwrap().to_string(), v["revision"].as_str().unwrap().to_string());
    let put = format!("/services/{svc}/credential");
    let other = |client: &str| {
        let mut i = connects(&l);
        i["client_id"] = client.into();
        json!({ "identity": i, "secret": "another-secret" })
    };
    // Before anything is live the setting is the publisher's to write. The review of the revision covers it.
    let pat = g.operator("pat", &["publisher"]).await;
    assert_eq!(g.api_as(&pat, "PUT", &put, other("draft")).await.status, 200);
    g.api("PUT", &put, json!({ "identity": connects(&l), "secret": SECRET })).await.ok();
    let accept = json!({ "overrides": { "archiveEntry": { "accept_effect": true }, "restoreEntry": { "accept_effect": true } } });
    g.api("PATCH", &format!("/revisions/{rev}"), accept).await.ok();
    let rita = g.operator("rita", &["reviewer"]).await;
    let shown = g.api("GET", &format!("/revisions/{rev}"), Value::Null).await.ok();
    g.api_as(&rita, "POST", &format!("/revisions/{rev}/approve"), json!({ "content_hash": shown["content_hash"] })).await.ok();
    let server = json!({ "slug": "ops", "name": "Ops", "members": [{ "service_id": svc }], "confirm_by": "client",
                         "access": [{ "subject": "authenticated", "max_risk": "destructive", "skip_confirmation": true }] });
    g.api("POST", "/servers", server).await.ok();
    connected(&g, &c, &l, "alice", "a-100").await;
    let page = || async { g.api("GET", &format!("/services/{svc}"), Value::Null).await.ok() };
    let before = page().await["identity"].clone();

    // Live: a publisher changes nothing, as before. An administrator's other client waits.
    assert_eq!(g.api_as(&pat, "PUT", &put, other("other-client")).await.status, 403);
    assert!(page().await.get("credential_change").is_none());
    let stored = g.api("PUT", &put, other("other-client")).await;
    assert_eq!((stored.status, &stored.body["waits"]), (202, &json!(true)), "{}", stored.body);
    let mark = stored.body["credential_change"]["mark"].clone();
    assert_eq!(page().await["identity"], before);
    let mut bob = Browser::at(&g.url);
    bob.sign_in(&g, &c, "bob").await;
    let r = bob.change(&g, "POST", "/api/connections/start", json!({ "service": "ledger" })).await;
    assert_eq!(r.status, 409, "{}", r.body);
    assert!(r.body["error"].as_str().unwrap().contains("a second person has to approve"), "{}", r.body);
    // Who is connected goes on.
    assert_eq!(g.call(&c.caller(&g, "alice"), "ledger_balance", json!({})).await["structuredContent"]["account"], "a-100");
    assert!(records_of(&g, "connection.end").await.is_empty());

    // The administrator then stores one shared credential instead. Under it every caller would act with
    // that credential's rights, so it waits for a second person too, in place of the change before.
    let shared = g.api("PUT", &put, json!({ "auth": { "type": "bearer" }, "secret": "one-for-all" })).await;
    assert_eq!((shared.status, &shared.body["waits"]), (202, &json!(true)), "{}", shared.body);
    let second = shared.body["credential_change"]["mark"].clone();
    let now = page().await;
    assert_eq!(now["identity"], before, "{now}");
    assert_eq!((&now["credential_change"]["mark"], &now["credential_change"]["auth"]["type"]), (&second, &json!("bearer")), "{now}");
    assert!(now["credential_change"].get("identity").is_none(), "{now}");
    let proposed = records_of(&g, "service.credential.proposed").await;
    assert!(proposed.iter().any(|p| p["detail"]["replaces"] == mark && p["detail"]["mark"] == second), "{proposed:?}");
    assert!(records_of(&g, "service.credential.ended").await.is_empty());
    // Nobody puts the first change in effect afterwards.
    let r = g.api_as(&rita, "POST", &format!("/services/{svc}/approve-credential-change"), json!({ "mark": mark })).await;
    assert_eq!(r.status, 409, "{}", r.body);
    // Nobody new is signed in while it waits, and the refusal says what waits. Who is connected goes on.
    let r = bob.change(&g, "POST", "/api/connections/start", json!({ "service": "ledger" })).await;
    assert_eq!(r.status, 409, "{}", r.body);
    assert!(r.body["error"].as_str().unwrap().contains("nobody signs in for this service any more"), "{}", r.body);
    assert_eq!(g.call(&c.caller(&g, "alice"), "ledger_balance", json!({})).await["structuredContent"]["account"], "a-100");
    assert!(records_of(&g, "connection.end").await.is_empty());

    // A second person says yes. From then on nobody's own account is used: the connections end.
    g.api_as(&rita, "POST", &format!("/services/{svc}/approve-credential-change"), json!({ "mark": second })).await.ok();
    let now = page().await;
    assert!(now["identity"].is_null() && now.get("credential_change").is_none(), "{now}");
    assert_eq!(now["auth"]["type"], "bearer", "{now}");
    assert_eq!(records_of(&g, "connection.end").await.len(), 1);
    let approved = records_of(&g, "service.credential.approved").await;
    assert_eq!(approved.len(), 1, "{approved:?}");
    assert_eq!(
        (&approved[0]["detail"]["identity_before"], &approved[0]["detail"]["identity"], approved[0]["detail"]["stored_by"].as_str()),
        (&before, &Value::Null, Some("operator:bootstrap")),
        "{approved:?}"
    );
    assert!(!approved[0].to_string().contains("one-for-all"), "{approved:?}");
}

/// A change that can no longer be put in effect holds nobody back. Here another version wrote the
/// service's sign-in setting under the change that waited: the page says that the change fits no
/// more, and people are signed in again where the service holds now.
#[tokio::test]
async fn a_change_that_fits_the_setting_no_more_holds_no_new_sign_in_back() {
    let (c, l) = (company().await, ledger().await);
    let g = gateway(&c, &["--two-person-review"]).await;
    let new = json!({ "slug": "ledger", "name": "Ledger", "spec": spec().to_string(), "base_url": l.api });
    let v = g.api("POST", "/services", new).await.ok();
    let (svc, rev) = (v["id"].as_str().unwrap().to_string(), v["revision"].as_str().unwrap().to_string());
    let put = format!("/services/{svc}/credential");
    g.api("PUT", &put, json!({ "identity": connects(&l), "secret": SECRET })).await.ok();
    let accept = json!({ "overrides": { "archiveEntry": { "accept_effect": true }, "restoreEntry": { "accept_effect": true } } });
    g.api("PATCH", &format!("/revisions/{rev}"), accept).await.ok();
    let rita = g.operator("rita", &["reviewer"]).await;
    let shown = g.api("GET", &format!("/revisions/{rev}"), Value::Null).await.ok();
    g.api_as(&rita, "POST", &format!("/revisions/{rev}/approve"), json!({ "content_hash": shown["content_hash"] })).await.ok();

    let mut other = connects(&l);
    other["client_id"] = "other-client".into();
    let stored = g.api("PUT", &put, json!({ "identity": other, "secret": "another-secret" })).await;
    assert_eq!((stored.status, &stored.body["waits"]), (202, &json!(true)), "{}", stored.body);
    let mut bob = Browser::at(&g.url);
    bob.sign_in(&g, &c, "bob").await;
    let start = json!({ "service": "ledger" });
    assert_eq!(bob.change(&g, "POST", "/api/connections/start", start.clone()).await.status, 409);

    let mut narrower = connects(&l);
    narrower["scope"] = "ledger.read".into();
    let written: kronborg::domain::UpstreamIdentity = serde_json::from_value(narrower).unwrap();
    let by_another_version = |s: &mut kronborg::domain::Service| {
        s.identity = Some(written.clone());
        true
    };
    g.app.db.modify(kronborg::db::Table::Services, &svc, by_another_version).await.unwrap();
    g.app.commit().await.unwrap();
    let page = g.api("GET", &format!("/services/{svc}"), Value::Null).await.ok();
    assert_eq!(page["credential_change"]["lapsed"], true, "{page}");
    let r = bob.change(&g, "POST", "/api/connections/start", start).await;
    assert_eq!(r.status, 200, "{}", r.body);
}

// Token exchange in place of connected accounts sends every caller's company token to a token
// address. That waits in the same way. The accounts that people connected go on until a second
// person approved it, and end then, as with every other setting.
#[tokio::test]
async fn token_exchange_in_place_of_connected_accounts_waits_and_then_ends_them() {
    const EXCHANGE: &str = "urn:ietf:params:oauth:grant-type:token-exchange";
    let (c, l) = (company().await, ledger().await);
    let g = gateway(&c, &["--two-person-review"]).await;
    let new = json!({ "slug": "ledger", "name": "Ledger", "spec": spec().to_string(), "base_url": l.api });
    let v = g.api("POST", "/services", new).await.ok();
    let (svc, rev) = (v["id"].as_str().unwrap().to_string(), v["revision"].as_str().unwrap().to_string());
    let put = format!("/services/{svc}/credential");
    g.api("PUT", &put, json!({ "identity": connects(&l), "secret": SECRET })).await.ok();
    let accept = json!({ "overrides": { "archiveEntry": { "accept_effect": true }, "restoreEntry": { "accept_effect": true } } });
    g.api("PATCH", &format!("/revisions/{rev}"), accept).await.ok();
    let rita = g.operator("rita", &["reviewer"]).await;
    let shown = g.api("GET", &format!("/revisions/{rev}"), Value::Null).await.ok();
    g.api_as(&rita, "POST", &format!("/revisions/{rev}/approve"), json!({ "content_hash": shown["content_hash"] })).await.ok();
    let server = json!({ "slug": "ops", "name": "Ops", "members": [{ "service_id": svc }], "confirm_by": "client",
                         "access": [{ "subject": "authenticated", "max_risk": "destructive", "skip_confirmation": true }] });
    g.api("POST", "/servers", server).await.ok();
    connected(&g, &c, &l, "alice", "a-100").await;
    let alice = c.caller(&g, "alice");
    let exchanges = || l.knows.lock().unwrap().forms.iter().filter(|f| f.get("grant_type").is_some_and(|t| t == EXCHANGE)).count();

    let exchange = json!({ "mode": "token_exchange", "token_url": format!("{}/token", l.auth), "client_id": CLIENT, "audience": "ledger" });
    let waits = g.api("PUT", &put, json!({ "identity": exchange, "secret": SECRET })).await;
    assert_eq!((waits.status, &waits.body["waits"]), (202, &json!(true)), "{}", waits.body);
    let page = g.api("GET", &format!("/services/{svc}"), Value::Null).await.ok();
    assert_eq!(
        (page["identity"]["mode"].as_str(), page["credential_change"]["identity"]["mode"].as_str()),
        (Some("user_connection"), Some("token_exchange")),
        "{page}"
    );
    // Her connection goes on, her call runs with her own account, and her company token went nowhere.
    assert_eq!(g.call(&alice, "ledger_balance", json!({})).await["structuredContent"]["account"], "a-100");
    assert_eq!(connection_rows(&g).await.len(), 1);
    assert!(records_of(&g, "connection.end").await.is_empty());
    assert_eq!(exchanges(), 0, "a caller's token was sent to an address that nobody approved");
    // Nobody new is signed in while it waits, and the refusal says what waits.
    let mut bob = Browser::at(&g.url);
    bob.sign_in(&g, &c, "bob").await;
    let r = bob.change(&g, "POST", "/api/connections/start", json!({ "service": "ledger" })).await;
    assert_eq!(r.status, 409, "{}", r.body);
    assert!(r.body["error"].as_str().unwrap().contains("token exchange in place of people's own sign-in"), "{}", r.body);

    let yes = json!({ "mark": waits.body["credential_change"]["mark"] });
    g.api_as(&rita, "POST", &format!("/services/{svc}/approve-credential-change"), yes).await.ok();
    assert!(connection_rows(&g).await.is_empty());
    let ended = records_of(&g, "connection.end").await;
    assert_eq!(
        (ended[0]["actor"].as_str(), ended[0]["detail"]["reason"].as_str()),
        (Some("operator:rita"), Some("the way this service connects accounts was changed")),
        "{ended:?}"
    );
    let now = g.api("GET", &format!("/services/{svc}"), Value::Null).await.ok();
    assert_eq!(now["identity"]["mode"], "token_exchange", "{now}");
    assert!(now.get("credential_change").is_none_or(Value::is_null), "{now}");
    // From then on her company token is what is exchanged, at the address that was approved.
    g.call(&alice, "ledger_balance", json!({})).await;
    assert_eq!(exchanges(), 1);
}

#[tokio::test]
async fn a_held_call_runs_with_the_account_as_it_is_when_it_runs() {
    async fn waiting(g: &Gateway, ann: &str) -> Vec<Value> {
        g.api_as(ann, "GET", "/approvals", Value::Null).await.ok()["waiting"].as_array().unwrap().clone()
    }
    let (c, l) = (company().await, ledger().await);
    let g = gateway(&c, &[]).await;
    // Changes wait for an approver.
    let held = json!({ "confirm_by": "inbox", "confirm_at": "write", "approval_wait_seconds": 0, "access": [{ "subject": "authenticated", "max_risk": "destructive" }] });
    ready(&g, &l, held).await;
    let ann = g.operator("ann", &["approver"]).await;
    let alice = c.caller(&g, "alice");

    // Nobody is asked to approve a call that has no account to go out with.
    let r = g.call(&alice, "ledger_archiveEntry", json!({ "id": "7" })).await;
    assert!(needs_connection(&r), "{r}");
    assert!(waiting(&g, &ann).await.is_empty(), "an approver was asked about a call that cannot go out");

    connected(&g, &c, &l, "alice", "a-100").await;
    let r = g.call(&alice, "ledger_archiveEntry", json!({ "id": "7" })).await;
    assert_eq!((r["structuredContent"]["status"].as_str(), r["isError"].as_bool()), (Some("waiting_for_approval"), Some(false)), "{r}");
    let request = r["structuredContent"]["approval_id"].as_str().expect("a request").to_string();
    assert_eq!(waiting(&g, &ann).await.len(), 1);
    // The account is ended while the call waits. The approval comes, and the call still has nothing to go out with.
    let row = connection_rows(&g).await[0]["id"].as_str().unwrap().to_string();
    g.api("POST", &format!("/connections/{row}/end"), Value::Null).await.ok();
    g.api_as(&ann, "POST", &format!("/approvals/{request}/approve"), json!({ "note": "" })).await.ok();
    let r = g.call(&alice, "ledger_archiveEntry", json!({ "id": "7" })).await;
    assert!(needs_connection(&r), "{r}");
    assert!(l.calls().is_empty(), "{:?}", l.calls());
    // Connected again, the approved call runs, once, with the account as it is now.
    connected(&g, &c, &l, "alice", "a-101").await;
    let r = g.call(&alice, "ledger_archiveEntry", json!({ "id": "7" })).await;
    assert_eq!(r["structuredContent"]["account"], "a-101", "{r}");
    assert_eq!(l.calls(), vec![("POST /entries/7/archive".to_string(), "a-101".to_string())]);
    let r = g.call(&alice, "ledger_archiveEntry", json!({ "id": "7" })).await;
    assert_eq!(r["structuredContent"]["status"], "waiting_for_approval", "the approval was for one call: {r}");
    let ran = &g.audit("kind=call&outcome=ok").await[0];
    assert_eq!(ran["detail"]["approval"]["id"], request, "{ran}");
    assert_eq!(ran["detail"]["identity"]["upstream_subject"], "acct-a-101", "{ran}");
}

#[tokio::test]
async fn under_load_on_two_replicas_nobody_uses_anothers_account() {
    let (c, l) = (company().await, ledger().await);
    let g = gateway(&c, &[]).await;
    ready(&g, &l, json!({ "rate_per_minute": 100000 })).await;
    let (_two, second) = g.second(&["--oidc-issuers", &c.url, "--oidc-client-id", CONSOLE, "--oidc-client-secret", CONSOLE_SECRET]).await;
    // Tokens that are always due, so that every call renews, on two replicas at once, at a server
    // that takes each refresh token only once.
    l.set(|k| k.lasts = 20);
    connected(&g, &c, &l, "alice", "a-100").await;
    connected(&g, &c, &l, "bob", "b-200").await;
    let people = [("alice", "a-100", c.caller(&g, "alice")), ("bob", "b-200", c.caller(&g, "bob"))];
    let mut work = vec![];
    for n in 0..80 {
        let (_, account, token) = people[n % 2].clone();
        let base = if (n / 2) % 2 == 0 { g.url.clone() } else { second.clone() };
        let g = &g;
        work.push(async move {
            let r =
                g.rpc_to(&base, &token, "tools/call", json!({ "name": "ledger_balance", "arguments": {} })).await.ok()["result"].clone();
            (account, r)
        });
    }
    let done = futures_util::future::join_all(work).await;
    for (account, r) in &done {
        assert_eq!(r["structuredContent"]["account"], *account, "{r}");
    }
    assert_eq!(l.calls().len(), 80);
    // No renewal was refused: two replicas never sent the same refresh token.
    assert_eq!(connection_rows(&g).await.len(), 2);
    assert!(records_of(&g, "connection.end").await.is_empty());
}

#[tokio::test]
async fn the_setting_is_checked() {
    let (c, l) = (company().await, ledger().await);
    let g = gateway(&c, &["--egress-allow", "127.0.0.0/8", "--two-person-review"]).await;
    let new = json!({ "slug": "ledger", "name": "Ledger", "spec": spec().to_string(), "base_url": l.api });
    let v = g.api("POST", "/services", new).await.ok();
    let (svc, rev) = (v["id"].as_str().unwrap().to_string(), v["revision"].as_str().unwrap().to_string());
    let put = format!("/services/{svc}/credential");
    let with = |change: Value| {
        let mut i = connects(&l);
        for (k, v) in change.as_object().unwrap() {
            i[k] = v.clone();
        }
        json!({ "identity": i, "secret": SECRET })
    };
    for (what, change, words) in [
        (
            "an authorization address that is not encrypted, at a public host",
            json!({ "authorization_url": "http://login.example.com/authorize" }),
            "Authorization URL",
        ),
        ("an authorization address that is no address", json!({ "authorization_url": "login" }), "Authorization URL"),
        ("an authorization address with a fragment", json!({ "authorization_url": "https://login.example.com/authorize#x" }), "fragment"),
        (
            "an authorization address at the metadata service",
            json!({ "authorization_url": "http://169.254.169.254/authorize" }),
            "Authorization URL",
        ),
        ("a token address that is not encrypted, at a public host", json!({ "token_url": "http://login.example.com/token" }), "Token URL"),
        ("a token address at the metadata service", json!({ "token_url": "https://169.254.169.254/token" }), "Token URL"),
        ("no token address", json!({ "token_url": "" }), "token URL"),
        (
            "a revocation address that is not encrypted, at a public host",
            json!({ "revocation_url": "http://login.example.com/revoke" }),
            "Revocation URL",
        ),
        ("a token address with a fragment", json!({ "token_url": "https://login.example.com/token#x" }), "fragment"),
        ("a revocation address with a fragment", json!({ "revocation_url": "https://login.example.com/revoke#x" }), "fragment"),
        (
            "an authorization address that sets where the answer goes",
            json!({ "authorization_url": "https://login.example.com/authorize?redirect_uri=https%3A%2F%2Felsewhere.example%2F" }),
            "must not set redirect_uri",
        ),
        (
            "an authorization address that sets the state",
            json!({ "authorization_url": "https://login.example.com/authorize?tenant=t1&state=fixed" }),
            "must not set state",
        ),
        (
            "an authorization address that sets the client",
            json!({ "authorization_url": "https://login.example.com/authorize?client_id=other" }),
            "must not set client_id",
        ),
        ("no client ID", json!({ "client_id": " " }), "client ID"),
        ("a client ID with a line break", json!({ "client_id": "kronborg\nx" }), "cannot be seen"),
        ("a client ID with a character that turns the text", json!({ "client_id": "kron\u{202e}borg" }), "cannot be seen"),
        ("a scope with a character that draws nothing", json!({ "scope": "ledger.read\u{200b} ledger.write" }), "cannot be seen"),
        ("a scope with a bell", json!({ "scope": "ledger.read\u{0007}" }), "cannot be seen"),
        ("a client without a secret", json!({ "client_auth": "none" }), "client_auth"),
        ("a setting that nobody knows", json!({ "resource": "x" }), ""),
    ] {
        let r = g.api("PUT", &put, with(change)).await;
        assert!((400..500).contains(&r.status) && r.body.to_string().contains(words), "{what}: {} {}", r.status, r.body);
    }
    let r = g.api("PUT", &put, json!({ "identity": connects(&l), "secret": "" })).await;
    assert_eq!(r.status, 400, "no client secret: {}", r.body);
    let r = g.api("PUT", &put, json!({ "identity": connects(&l), "secret": SECRET, "auth": { "type": "bearer" } })).await;
    assert_eq!(r.status, 400, "a shared credential beside it: {}", r.body);
    assert!(g.api("GET", &format!("/services/{svc}"), Value::Null).await.ok()["identity"].is_null(), "a refused setting was stored");
    // What an authorization server needs besides stays on its address, and the scopes are stored with one space between them.
    let tenant = format!("{}/authorize?tenant=t1", l.auth);
    g.api("PUT", &put, with(json!({ "authorization_url": tenant, "scope": " ledger.read\n\tledger.write " }))).await.ok();
    let stored = g.api("GET", &format!("/services/{svc}"), Value::Null).await.ok()["identity"].clone();
    assert_eq!(
        (stored["authorization_url"].as_str(), stored["scope"].as_str()),
        (Some(tenant.as_str()), Some("ledger.read ledger.write")),
        "{stored}"
    );

    // Stored, it is what a reviewer reads and what an approval is bound to.
    g.api("PUT", &put, with(json!({ "issuer": "https://ledger.example" }))).await.ok();
    let seen = g.api("GET", &format!("/revisions/{rev}"), Value::Null).await.ok();
    let shown = &seen["credential"]["identity"];
    assert_eq!(
        (shown["mode"].as_str(), shown["client_id"].as_str(), shown["issuer"].as_str()),
        (Some("user_connection"), Some(CLIENT), Some("https://ledger.example")),
        "{seen}"
    );
    assert_eq!(shown["authorization_url"], format!("{}/authorize", l.auth));
    assert!(!seen.to_string().contains(SECRET));
    // Whoever set it is an author and cannot approve it. A second person can, and an approval that
    // was read before a change to the setting no longer holds.
    assert_eq!(g.approve(&rev).await.status, 403);
    let reviewer = g.operator("rita", &["reviewer"]).await;
    let old = g.api("GET", &format!("/revisions/{rev}"), Value::Null).await.ok()["content_hash"].clone();
    g.api("PUT", &put, with(json!({ "scope": "ledger.read" }))).await.ok();
    let r = g.api_as(&reviewer, "POST", &format!("/revisions/{rev}/approve"), json!({ "content_hash": old })).await;
    assert_eq!(r.status, 409, "{}", r.body);
    let now = g.api("GET", &format!("/revisions/{rev}"), Value::Null).await.ok()["content_hash"].clone();
    g.api_as(&reviewer, "POST", &format!("/revisions/{rev}/approve"), json!({ "content_hash": now })).await.ok();
    // Live: a publisher can no longer change it. An administrator can, and with two-person review
    // another setting of hers waits for a second person.
    let publisher = g.operator("pia", &["publisher"]).await;
    let r = g.api_as(&publisher, "PUT", &put, with(json!({ "scope": "ledger.read ledger.write" }))).await;
    assert_eq!(r.status, 403, "{}", r.body);

    // People who connected under settings that are replaced connect again: their tokens were given for other access.
    let server = json!({ "slug": "ops", "name": "Ops", "members": [{ "service_id": svc }], "confirm_by": "client",
                         "access": [{ "subject": "authenticated", "max_risk": "destructive", "skip_confirmation": true }] });
    g.api("POST", "/servers", server).await.ok();
    connected(&g, &c, &l, "alice", "a-100").await;
    let alice = c.caller(&g, "alice");
    assert_eq!(g.call(&alice, "ledger_balance", json!({})).await["structuredContent"]["account"], "a-100");
    // The client secret alone is replaced: the connection goes on.
    g.api("PUT", &put, with(json!({ "scope": "ledger.read" }))).await.ok();
    assert_eq!(connection_rows(&g).await.len(), 1);
    let waits = g.api("PUT", &put, with(json!({ "scope": "ledger.read ledger.write" }))).await;
    assert_eq!(waits.status, 202, "{}", waits.body);
    assert_eq!(connection_rows(&g).await.len(), 1, "nothing of it is in effect yet");
    let yes = json!({ "mark": waits.body["credential_change"]["mark"] });
    g.api_as(&reviewer, "POST", &format!("/services/{svc}/approve-credential-change"), yes).await.ok();
    assert!(connection_rows(&g).await.is_empty());
    let ended = records_of(&g, "connection.end").await;
    assert_eq!(
        (ended[0]["actor"].as_str(), ended[0]["detail"]["reason"].as_str()),
        (Some("operator:rita"), Some("the way this service connects accounts was changed")),
        "{ended:?}"
    );
    assert!(needs_connection(&g.call(&alice, "ledger_balance", json!({})).await));
    // Her tokens go back to the API, as the client they were given to: the gateway read them before the change.
    let handed = handed_back(&g, 1).await;
    assert_eq!(handed[0]["outcome"], "ok", "{handed:?}");
    assert_eq!(l.revoked().len(), 2, "{:?}", l.revoked());
    assert!(l.knows.lock().unwrap().access.is_empty(), "the API still takes a token of a connection that ended");
}

/// A connection that ends is gone here whether or not the API takes its tokens back, and the
/// record says which happened: the API answers with an error, or it cannot be reached at all.
#[tokio::test]
async fn a_connection_ends_here_also_when_the_api_does_not_take_its_tokens_back() {
    let (c, l) = (company().await, ledger().await);
    let g = gateway(&c, &["--egress-allow", "127.0.0.0/8"]).await;
    let (svc, _, _) = ready(&g, &l, json!({})).await;
    let mut a = connected(&g, &c, &l, "alice", "a-100").await;
    connected(&g, &c, &l, "bob", "b-200").await;
    connected(&g, &c, &l, "carol", "c-300").await;
    let (alice, bob, carol) = (c.caller(&g, "alice"), c.caller(&g, "bob"), c.caller(&g, "carol"));

    // The API's authorization server is there and answers with an error. Alice disconnects.
    l.set(|k| k.keeps = Some(503));
    let r = a.change(&g, "POST", "/api/connections/end", json!({ "service": "ledger" })).await;
    assert_eq!((r.status, r.body["ended"].as_bool()), (200, Some(true)), "{}", r.body);
    assert_eq!(connection_rows(&g).await.len(), 2);
    assert!(needs_connection(&g.call(&alice, "ledger_balance", json!({})).await));
    let handed = handed_back(&g, 1).await;
    assert_eq!((handed[0]["outcome"].as_str(), handed[0]["actor"].as_str()), (Some("failed"), Some("user:alice")), "{handed:?}");
    assert_eq!(
        handed[0]["detail"]["reason"], "the API's authorization server did not take the tokens back: status 503, temporarily_unavailable",
        "{handed:?}"
    );
    assert!(l.revoked().is_empty());

    // The same when an administrator changes how the service connects accounts: the two that are
    // left are gone from the database, and each record says that the API did not take the tokens.
    let mut changed = connects(&l);
    changed["scope"] = "ledger.read".into();
    g.api("PUT", &format!("/services/{svc}/credential"), json!({ "identity": changed, "secret": SECRET })).await.ok();
    assert!(connection_rows(&g).await.is_empty());
    let handed = handed_back(&g, 3).await;
    assert!(handed.iter().all(|h| h["outcome"] == "failed"), "{handed:?}");
    for who in [&bob, &carol] {
        assert!(needs_connection(&g.call(who, "ledger_balance", json!({})).await));
    }
    sqlx::any::install_default_drivers();
    let pool = sqlx::AnyPool::connect(&g.db).await.unwrap();
    let left = sqlx::query("SELECT id FROM connections").fetch_all(&pool).await.unwrap();
    assert!(left.is_empty(), "a connection's tokens stayed in the database");

    // And when nothing answers at the revocation address at all.
    l.set(|k| k.keeps = None);
    let mut unreachable = connects(&l);
    unreachable["revocation_url"] = format!("http://{NOWHERE}/revoke").into();
    g.api("PUT", &format!("/services/{svc}/credential"), json!({ "identity": unreachable, "secret": SECRET })).await.ok();
    let mut b = connected(&g, &c, &l, "bob", "b-200").await;
    assert_eq!(g.call(&bob, "ledger_balance", json!({})).await["structuredContent"]["account"], "b-200");
    let r = b.change(&g, "POST", "/api/connections/end", json!({ "service": "ledger" })).await;
    assert_eq!((r.status, r.body["ended"].as_bool()), (200, Some(true)), "{}", r.body);
    assert!(connection_rows(&g).await.is_empty());
    assert!(needs_connection(&g.call(&bob, "ledger_balance", json!({})).await));
    let handed = handed_back(&g, 4).await;
    let last = handed.iter().find(|h| h["actor"] == "user:bob" && h["detail"]["reason"].as_str().is_some_and(|r| !r.contains("503")));
    let last = last.unwrap_or_else(|| panic!("no record of bob's: {handed:?}"));
    assert_eq!(
        (last["outcome"].as_str(), last["detail"]["reason"].as_str()),
        (Some("failed"), Some("the API's authorization server did not take the tokens back: it could not be reached")),
        "{handed:?}"
    );
    // No record of a hand-back carries a token.
    let words = serde_json::to_string(&handed).unwrap();
    for token in l.tokens() {
        assert!(!words.contains(&token), "a record of handing back holds a token");
    }
}

/// The tokens that Ledger still takes for `account`.
fn good_for(l: &Ledger, account: &str) -> usize {
    let k = l.knows.lock().unwrap();
    k.access.values().chain(k.refresh.values()).filter(|a| *a == account).count()
}

/// Many authorization servers keep one grant for an account and a client, so that a token handed
/// back takes the account's other tokens with it. A person who connects the same account once
/// more keeps the connection they just made: the old tokens stay where they are, and the record
/// says so. They go back once nothing here is that account any more.
#[tokio::test]
async fn connecting_the_same_account_again_does_not_end_the_new_connection() {
    let (c, l) = (company().await, ledger().await);
    // Tokens that are due for renewal as soon as they are issued: each call needs a refresh token that is still good.
    l.set(|k| (k.one_grant, k.lasts) = (true, 20));
    let g = gateway(&c, &[]).await;
    ready(&g, &l, json!({})).await;
    let mut a = connected(&g, &c, &l, "alice", "a-100").await;
    let alice = c.caller(&g, "alice");
    assert_eq!(g.call(&alice, "ledger_balance", json!({})).await["structuredContent"]["account"], "a-100");
    assert!(records_of(&g, "connection.revoke").await.is_empty());

    let done = a.connect(&g, &l, "a-100").await;
    assert_eq!((done.status, done.location.as_str()), (303, "/#/connections?service=ledger&result=connected"), "{}", done.body);
    let handed = handed_back(&g, 1).await;
    assert_eq!(
        (handed.len(), handed[0]["outcome"].as_str(), handed[0]["actor"].as_str(), handed[0]["target"].as_str()),
        (1, Some("kept"), Some("user:alice"), Some("ledger")),
        "{handed:?}"
    );
    assert_eq!(
        handed[0]["detail"]["reason"],
        "the same account is still connected here, and taking these tokens back could end that connection at the API too"
    );
    assert!(l.revoked().is_empty(), "{:?}", l.revoked());
    assert_eq!(connection_rows(&g).await.len(), 1);
    // The connection that was just made works, and its token is renewed.
    let renewed = l.forms("refresh_token").len();
    assert_eq!(g.call(&alice, "ledger_balance", json!({})).await["structuredContent"]["account"], "a-100");
    assert_eq!(g.call(&alice, "ledger_balance", json!({})).await["structuredContent"]["account"], "a-100");
    assert_eq!(l.forms("refresh_token").len(), renewed + 2);

    // She connects another account. Nothing here is the first account any more, so its tokens go
    // back: the ones of the connection that was replaced, and with them whatever was left of it.
    let replaced: Vec<String> = {
        let k = l.knows.lock().unwrap();
        k.refresh.iter().chain(k.access.iter()).filter(|(_, a)| *a == "a-100").map(|(t, _)| t.clone()).collect()
    };
    let done = a.connect(&g, &l, "a-999").await;
    assert_eq!(done.location, "/#/connections?service=ledger&result=connected", "{}", done.body);
    let handed = handed_back(&g, 2).await;
    assert_eq!((handed.len(), handed[0]["outcome"].as_str(), handed[0]["detail"]["reason"].as_str()), (2, Some("ok"), None), "{handed:?}");
    assert!(!l.revoked().is_empty() && l.revoked().iter().all(|t| replaced.contains(t)), "{:?}", l.revoked());
    assert_eq!(good_for(&l, "a-100"), 0, "the API still takes a token of an account that nothing here is connected as");
    assert_eq!(g.call(&alice, "ledger_balance", json!({})).await["structuredContent"]["account"], "a-999");

    // Ending it hands its tokens back, as before.
    let r = a.change(&g, "POST", "/api/connections/end", json!({ "service": "ledger" })).await;
    assert_eq!(r.status, 200, "{}", r.body);
    let handed = handed_back(&g, 3).await;
    assert_eq!(handed[0]["outcome"], "ok", "{handed:?}");
    assert_eq!(good_for(&l, "a-999"), 0);
    // No record of what was kept or handed back holds a token.
    let words = serde_json::to_string(&handed).unwrap();
    for token in l.tokens() {
        assert!(!words.contains(&token), "a record of handing back holds a token");
    }
}

/// Two people may be connected as one account at the API. One of them ending their connection
/// does not take the other's away: the tokens go back with the last connection of that account.
#[tokio::test]
async fn ending_one_of_two_connections_of_one_account_leaves_the_other_working() {
    let (c, l) = (company().await, ledger().await);
    l.set(|k| (k.one_grant, k.lasts) = (true, 20));
    let g = gateway(&c, &[]).await;
    ready(&g, &l, json!({})).await;
    let mut a = connected(&g, &c, &l, "alice", "team-1").await;
    connected(&g, &c, &l, "bob", "team-1").await;
    connected(&g, &c, &l, "carol", "c-300").await;
    let (alice, bob, carol) = (c.caller(&g, "alice"), c.caller(&g, "bob"), c.caller(&g, "carol"));

    // What is asked of the database: where else an account is connected. A connection is not
    // somewhere else for itself, and an account of no name is nobody's.
    let rows = g.app.db.connections(None).await.unwrap();
    let shared = |r: &&kronborg::db::ConnectionRow| rows.iter().filter(|o| o.account_key == r.account_key).count() == 2;
    let (hers, carols) = (rows.iter().find(shared).expect("of the shared account"), rows.iter().find(|r| !shared(r)).expect("carol's"));
    let elsewhere = |key: &'static str, except: &'static str| {
        let (g, hers, carols) = (&g, hers, carols);
        async move {
            let key = if key == "shared" { &hers.account_key } else { &carols.account_key };
            let except = if except == "own" { &carols.id } else { &hers.id };
            g.app.db.services_with_account(key, except).await.unwrap()
        }
    };
    assert_eq!(elsewhere("shared", "hers").await, vec![hers.service.clone()], "the other connection of the shared account");
    assert!(elsewhere("carols", "own").await.is_empty(), "a connection is nowhere else for itself");
    assert_eq!(elsewhere("carols", "hers").await, vec![carols.service.clone()]);
    assert!(g.app.db.services_with_account("", "").await.unwrap().is_empty());

    let r = a.change(&g, "POST", "/api/connections/end", json!({ "service": "ledger" })).await;
    assert_eq!((r.status, r.body["ended"].as_bool()), (200, Some(true)), "{}", r.body);
    let handed = handed_back(&g, 1).await;
    assert_eq!((handed[0]["outcome"].as_str(), handed[0]["detail"]["owner"].as_str()), (Some("kept"), Some("user:alice")), "{handed:?}");
    assert!(l.revoked().is_empty(), "{:?}", l.revoked());
    // Hers is gone here all the same, and his works, with a token that is renewed for each call.
    assert!(needs_connection(&g.call(&alice, "ledger_balance", json!({})).await));
    assert_eq!(g.call(&bob, "ledger_balance", json!({})).await["structuredContent"]["account"], "team-1");
    assert_eq!(g.call(&bob, "ledger_balance", json!({})).await["structuredContent"]["account"], "team-1");

    // An administrator ends his, the last one of that account: now the tokens go back.
    let id =
        connection_rows(&g).await.iter().find(|r| r["owner"] == "user:bob").expect("bob's connection")["id"].as_str().unwrap().to_string();
    assert_eq!(g.api("POST", &format!("/connections/{id}/end"), Value::Null).await.ok()["ended"], true);
    let handed = handed_back(&g, 2).await;
    assert_eq!((handed[0]["outcome"].as_str(), handed[0]["detail"]["owner"].as_str()), (Some("ok"), Some("user:bob")), "{handed:?}");
    assert_eq!(good_for(&l, "team-1"), 0, "the API still takes a token of an account that nothing here is connected as");
    // Another account was never touched.
    assert_eq!(g.call(&carol, "ledger_balance", json!({})).await["structuredContent"]["account"], "c-300");
}

/// Where a token does not say which account it is for, the gateway cannot tell whether a person
/// connected the same account again. It then leaves the old tokens, and says why. A connection
/// that simply ends still hands its tokens back.
#[tokio::test]
async fn where_a_token_names_no_account_a_replaced_connection_is_not_handed_back() {
    let (c, l) = (company().await, ledger().await);
    l.set(|k| k.one_grant = true);
    let g = gateway(&c, &[]).await;
    ready(&g, &l, json!({})).await;
    let mut a = connected(&g, &c, &l, "alice", "a-100").await;
    let alice = c.caller(&g, "alice");
    // The new sign-in names no account, then the old one names none, then neither does.
    for (nth, opaque) in [(1, true), (2, false), (3, true)] {
        l.set(|k| k.opaque = opaque);
        let done = a.connect(&g, &l, "a-100").await;
        assert_eq!(done.location, "/#/connections?service=ledger&result=connected", "{}", done.body);
        let handed = handed_back(&g, nth).await;
        assert_eq!((handed.len(), handed[0]["outcome"].as_str()), (nth, Some("kept")), "{handed:?}");
        assert_eq!(
            handed[0]["detail"]["reason"],
            "the tokens do not say which account they are for, so the gateway cannot tell whether the new sign-in is the same \
             account, and taking these tokens back could end it",
            "{handed:?}"
        );
        assert!(l.revoked().is_empty());
        assert_eq!(g.call(&alice, "ledger_balance", json!({})).await["structuredContent"]["account"], "a-100");
    }

    // Bob is connected as the same account, which nothing here can know. Alice ends hers: it is handed back.
    connected(&g, &c, &l, "bob", "b-200").await;
    let r = a.change(&g, "POST", "/api/connections/end", json!({ "service": "ledger" })).await;
    assert_eq!(r.status, 200, "{}", r.body);
    let handed = handed_back(&g, 4).await;
    assert_eq!((handed[0]["outcome"].as_str(), handed[0]["detail"]["owner"].as_str()), (Some("ok"), Some("user:alice")), "{handed:?}");
    assert_eq!(good_for(&l, "a-100"), 0);
    assert_eq!(good_for(&l, "b-200"), 2);
}

/// The same account connected at two services through one client at one authorization server is
/// one grant there. Ending it at one service leaves the other working. An account with the same
/// id at another authorization server is another account: its connection keeps nothing back.
#[tokio::test]
async fn one_account_at_two_services_of_one_client_goes_back_with_the_last_of_them() {
    let (c, l, other) = (company().await, ledger().await, ledger().await);
    l.set(|k| k.one_grant = true);
    let g = gateway(&c, &[]).await;
    ready(&g, &l, json!({})).await;
    // "books" signs people in at the same authorization server as the same client. "vault" does at
    // another one, and "notes" at the same one as another client.
    for (slug, at, client) in [("books", &l, CLIENT), ("vault", &other, CLIENT), ("notes", &l, CLIENT_TWO)] {
        let new = json!({ "slug": slug, "name": slug, "spec": spec().to_string(), "base_url": at.api });
        let v = g.api("POST", "/services", new).await.ok();
        let (svc, rev) = (v["id"].as_str().unwrap().to_string(), v["revision"].as_str().unwrap().to_string());
        let mut identity = connects(at);
        identity["client_id"] = client.into();
        g.api("PUT", &format!("/services/{svc}/credential"), json!({ "identity": identity, "secret": SECRET })).await.ok();
        let accept = json!({ "overrides": { "archiveEntry": { "accept_effect": true }, "restoreEntry": { "accept_effect": true } } });
        g.api("PATCH", &format!("/revisions/{rev}"), accept).await.ok();
        g.approve(&rev).await.ok();
    }
    let mut a = connected(&g, &c, &l, "alice", "a-100").await;
    let alice = c.caller(&g, "alice");
    for (slug, at) in [("books", &l), ("vault", &other), ("notes", &l)] {
        let path = a.go_to_ledger(&g, at, json!({ "service": slug }), "a-100").await.ok().expect("an address to come back to");
        let done = a.get(&g, &path).await;
        assert_eq!(done.location, format!("/#/connections?service={slug}&result=connected"), "{}", done.body);
    }
    assert_eq!((connection_rows(&g).await.len(), good_for(&l, "a-100")), (4, 6));

    // At "vault" the account only has the same id. It is handed back, though "ledger" and "books" hold that id too.
    let r = a.change(&g, "POST", "/api/connections/end", json!({ "service": "vault" })).await;
    assert_eq!(r.status, 200, "{}", r.body);
    let handed = handed_back(&g, 1).await;
    assert_eq!((handed[0]["outcome"].as_str(), handed[0]["target"].as_str()), (Some("ok"), Some("vault")), "{handed:?}");
    assert_eq!((other.revoked().len(), good_for(&other, "a-100")), (2, 0));

    // At "notes" the account was connected through another client, which is a grant of its own: handed back.
    let r = a.change(&g, "POST", "/api/connections/end", json!({ "service": "notes" })).await;
    assert_eq!(r.status, 200, "{}", r.body);
    let handed = handed_back(&g, 2).await;
    assert_eq!((handed[0]["outcome"].as_str(), handed[0]["target"].as_str()), (Some("ok"), Some("notes")), "{handed:?}");
    assert_eq!((l.revoked().len(), good_for(&l, "a-100")), (2, 4));

    // At "books" it is the account that "ledger" is connected as, at the same client: kept, and "ledger" goes on working.
    let r = a.change(&g, "POST", "/api/connections/end", json!({ "service": "books" })).await;
    assert_eq!(r.status, 200, "{}", r.body);
    let handed = handed_back(&g, 3).await;
    assert_eq!((handed[0]["outcome"].as_str(), handed[0]["target"].as_str()), (Some("kept"), Some("books")), "{handed:?}");
    assert_eq!(l.revoked().len(), 2, "{:?}", l.revoked());
    assert_eq!(g.call(&alice, "ledger_balance", json!({})).await["structuredContent"]["account"], "a-100");

    // The last one takes the grant with it.
    let r = a.change(&g, "POST", "/api/connections/end", json!({ "service": "ledger" })).await;
    assert_eq!(r.status, 200, "{}", r.body);
    let handed = handed_back(&g, 4).await;
    assert_eq!((handed[0]["outcome"].as_str(), handed[0]["target"].as_str()), (Some("ok"), Some("ledger")), "{handed:?}");
    assert_eq!(good_for(&l, "a-100"), 0, "the API still takes a token of an account that nothing here is connected as");
}

/// A service that is deleted takes its connections with it, and the API gets the tokens back:
/// afterwards the gateway has neither the service's client secret nor the tokens to do that with.
#[tokio::test]
async fn deleting_a_service_ends_its_connections_and_hands_the_tokens_back() {
    let (c, l) = (company().await, ledger().await);
    let g = gateway(&c, &[]).await;
    let (svc, _, _) = ready(&g, &l, json!({})).await;
    connected(&g, &c, &l, "alice", "a-100").await;
    connected(&g, &c, &l, "bob", "b-200").await;
    assert_eq!(l.knows.lock().unwrap().access.len(), 2);

    // While a server still uses it, it is not deleted and nothing ends.
    let r = g.api("DELETE", &format!("/services/{svc}"), Value::Null).await;
    assert_eq!(r.status, 409, "{}", r.body);
    assert_eq!(connection_rows(&g).await.len(), 2);
    assert!(l.revoked().is_empty());

    let servers = g.api("GET", "/servers", Value::Null).await.ok();
    for server in servers.as_array().unwrap() {
        g.api("DELETE", &format!("/servers/{}", server["id"].as_str().unwrap()), Value::Null).await.ok();
    }
    let r = g.api("DELETE", &format!("/services/{svc}"), Value::Null).await;
    assert_eq!(r.status, 204, "{}", r.body);
    assert!(connection_rows(&g).await.is_empty());
    let ended = records_of(&g, "connection.end").await;
    assert_eq!(ended.len(), 2, "{ended:?}");
    assert!(
        ended
            .iter()
            .all(|e| e["actor"] == "operator:bootstrap" && e["target"] == "ledger" && e["detail"]["reason"] == "the service was deleted"),
        "{ended:?}"
    );
    let handed = handed_back(&g, 2).await;
    assert!(handed.iter().all(|h| h["outcome"] == "ok" && h["target"] == "ledger"), "{handed:?}");
    assert_eq!(l.revoked().len(), 4, "two refresh tokens and two access tokens: {:?}", l.revoked());
    let k = l.knows.lock().unwrap();
    assert!(k.access.is_empty() && k.refresh.is_empty(), "the API still takes a token of a connection that ended");
}

/// Everything that ever reached Ledger: its authorization address, its token address, its
/// revocation address (also where it kept the token) and its API.
fn reached(l: &Ledger) -> (usize, usize, usize, usize) {
    let k = l.knows.lock().unwrap();
    (k.asked.len(), k.forms.len(), k.revoked.len(), k.calls.len())
}

/// How many access tokens and refresh tokens are good at Ledger.
fn good_at(l: &Ledger) -> (usize, usize) {
    let k = l.knows.lock().unwrap();
    (k.access.len(), k.refresh.len())
}

const KEPT_AT_THE_API: &str = "the service was stopped";

/// A service is stopped because its API or its credential is in doubt. Until it is started again
/// the gateway sends nothing of value there: nobody is sent to sign in, a sign-in that was under
/// way is not finished, and no token is handed back. A person can still take their account away
/// from the gateway, and the record says that the API was not told.
#[tokio::test]
async fn a_stopped_service_signs_nobody_in_and_is_handed_no_token_back() {
    let (c, l) = (company().await, ledger().await);
    let g = gateway(&c, &[]).await;
    let (svc, _, _) = ready(&g, &l, json!({})).await;
    let mut alice = connected(&g, &c, &l, "alice", "a-100").await;
    connected(&g, &c, &l, "bob", "b-200").await;
    connected(&g, &c, &l, "erin", "e-500").await;
    // Carol is at Ledger's sign-in page when the service is stopped.
    let mut carol = Browser::at(&g.url);
    carol.sign_in(&g, &c, "carol").await;
    let carol_comes_back = carol.go_to_ledger(&g, &l, json!({ "service": "ledger" }), "c-300").await.ok().expect("she was sent to Ledger");

    let why = "Ledger reported a break-in";
    g.api("POST", &format!("/services/{svc}/stop"), json!({ "reason": why })).await.ok();
    let before = reached(&l);
    let good = good_at(&l);

    // Nobody new is sent to sign in, and is told why in words. The reason of the stop is the operators'.
    let mut dave = Browser::at(&g.url);
    dave.sign_in(&g, &c, "dave").await;
    let refused = dave.change(&g, "POST", "/api/connections/start", json!({ "service": "ledger" })).await;
    assert_eq!(refused.status, 409, "{}", refused.body);
    let said = refused.body["error"].as_str().unwrap_or_default();
    assert!(said.starts_with("Ledger is stopped") && said.contains("starts the service again"), "{said}");
    assert!(!refused.body.to_string().contains(why) && refused.body["url"].is_null(), "{}", refused.body);
    assert!(!dave.cookies.contains_key(PENDING), "nothing is remembered for a sign-in that was not begun");
    // A person who is connected is refused the same way when they want to connect again.
    let again = alice.change(&g, "POST", "/api/connections/start", json!({ "service": "ledger" })).await;
    assert_eq!(again.status, 409, "{}", again.body);

    // Carol comes back from Ledger with a code. It is not sent to Ledger's token address, and she is told.
    let back = carol.get(&g, &carol_comes_back).await;
    assert_eq!((back.status, back.location.as_str()), (303, "/#/connections?service=ledger&result=stopped"), "{}", back.body);
    assert!(l.forms("authorization_code").len() == 3, "only the three sign-ins from before the stop: {:?}", l.forms("authorization_code"));
    assert!(!connection_rows(&g).await.iter().any(|r| r["owner"].as_str().unwrap().ends_with("carol")));
    let not_finished = records_of(&g, "connection.refuse").await;
    assert_eq!(not_finished.len(), 1, "{not_finished:?}");
    assert!(not_finished[0]["actor"].as_str().unwrap().ends_with("carol"), "{not_finished:?}");
    assert!(not_finished[0]["detail"]["reason"].as_str().unwrap().contains("the service was stopped before the sign-in came back"));

    // Their own page says that the service is stopped, so that it offers no sign-in.
    let mine = alice.get(&g, "/api/connections/mine").await.body;
    assert_eq!((&mine["services"][0]["stopped"], &mine["services"][0]["connected"]), (&json!(true), &json!(true)), "{mine}");

    // Alice takes her account away. It is gone here, and Ledger is not told: its tokens stay good there.
    let ended = alice.change(&g, "POST", "/api/connections/end", json!({ "service": "ledger" })).await;
    assert_eq!((ended.status, &ended.body["ended"]), (200, &json!(true)), "{}", ended.body);
    assert!(!connection_rows(&g).await.iter().any(|r| r["owner"].as_str().unwrap().ends_with("alice")));
    // An administrator ends bob's. The same.
    let bobs = connection_rows(&g).await.into_iter().find(|r| r["owner"].as_str().unwrap().ends_with("bob")).unwrap();
    g.api("POST", &format!("/connections/{}/end", bobs["id"].as_str().unwrap()), Value::Null).await.ok();
    let kept = handed_back(&g, 2).await;
    assert_eq!(kept.len(), 2, "{kept:?}");
    for k in &kept {
        assert_eq!(
            (k["outcome"].as_str(), k["detail"]["stopped"].as_str(), k["target"].as_str()),
            (Some("kept"), Some("service"), Some("ledger")),
            "{k}"
        );
        let reason = k["detail"]["reason"].as_str().unwrap();
        assert!(reason.starts_with(KEPT_AT_THE_API) && reason.contains("stay valid there"), "{reason}");
    }
    assert_eq!(records_of(&g, "connection.end").await.len(), 2);

    // Erin's was not used for longer than the days that are set. It is left until the service is
    // started again, since ending it now would leave her tokens good at Ledger for nothing.
    last_used(&g, "erin", 91).await;
    kronborg::connections::sweep(&g.app).await;
    assert_eq!(connection_rows(&g).await.len(), 1, "erin's is still there");
    assert_eq!(records_of(&g, "connection.end").await.len(), 2);

    // In all of this nothing reached Ledger: not its sign-in, its token address, its revocation address or its API.
    assert_eq!(reached(&l), before, "something was sent to a stopped service");
    assert!(l.revoked().is_empty(), "{:?}", l.revoked());
    assert_eq!(good_at(&l), good, "the tokens are still good at Ledger");

    // Started again, everything is as before the stop: erin's idle connection ends and goes back,
    // people connect, and a disconnect hands the tokens back.
    g.api("POST", &format!("/services/{svc}/start"), json!({ "reason": "Ledger says that it is over" })).await.ok();
    assert!(alice.get(&g, "/api/connections/mine").await.body["services"][0]["stopped"].is_null());
    kronborg::connections::sweep(&g.app).await;
    assert!(connection_rows(&g).await.is_empty());
    let back = records_of(&g, "connection.revoke").await;
    assert_eq!((back.len(), back[0]["outcome"].as_str(), back[0]["detail"]["stopped"].as_str()), (3, Some("ok"), None), "{back:?}");
    assert_eq!(l.revoked().len(), 2, "erin's refresh token and access token: {:?}", l.revoked());
    let done = dave.connect(&g, &l, "d-400").await;
    assert_eq!((done.status, done.location.as_str()), (303, "/#/connections?service=ledger&result=connected"), "{}", done.body);
    let ended = dave.change(&g, "POST", "/api/connections/end", json!({ "service": "ledger" })).await;
    assert_eq!(ended.body["ended"], true, "{}", ended.body);
    assert_eq!(handed_back(&g, 4).await[0]["outcome"], "ok");
    assert_eq!(l.revoked().len(), 4, "{:?}", l.revoked());
}

/// A stop ends with the service it was on. Its rule holds for what the service leaves behind:
/// the connections end, and their tokens are not sent to the place that was in doubt.
#[tokio::test]
async fn deleting_a_stopped_service_hands_nothing_back() {
    let (c, l) = (company().await, ledger().await);
    let g = gateway(&c, &[]).await;
    let (svc, _, _) = ready(&g, &l, json!({})).await;
    connected(&g, &c, &l, "alice", "a-100").await;
    connected(&g, &c, &l, "bob", "b-200").await;
    let servers = g.api("GET", "/servers", Value::Null).await.ok();
    for server in servers.as_array().unwrap() {
        g.api("DELETE", &format!("/servers/{}", server["id"].as_str().unwrap()), Value::Null).await.ok();
    }
    g.api("POST", &format!("/services/{svc}/stop"), json!({ "reason": "its key may have leaked" })).await.ok();
    let before = reached(&l);

    let r = g.api("DELETE", &format!("/services/{svc}"), Value::Null).await;
    assert_eq!(r.status, 204, "{}", r.body);
    assert!(connection_rows(&g).await.is_empty());
    assert_eq!(records_of(&g, "connection.end").await.len(), 2);
    let kept = handed_back(&g, 2).await;
    assert!(
        kept.iter().all(|k| k["outcome"] == "kept"
            && k["detail"]["stopped"] == "service"
            && k["detail"]["reason"].as_str().unwrap().starts_with(KEPT_AT_THE_API)),
        "{kept:?}"
    );
    // The stop is gone with the service by now. What the gateway does afterwards still sends nothing.
    assert!(g.api("GET", "/pauses", Value::Null).await.ok()["services"].as_array().is_none_or(|s| s.is_empty()));
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    assert_eq!(reached(&l), before, "something was sent to the API of a service that was stopped when it was deleted");
    assert_eq!(good_at(&l).0, 2, "the tokens are still good at Ledger, as the record says");
}

/// Another credential is how a stopped service gets started again. Storing it ends the accounts
/// that people connected under the old one, and while the stop holds their tokens are not sent
/// anywhere.
#[tokio::test]
async fn another_setting_for_a_stopped_service_ends_the_connections_and_hands_nothing_back() {
    let (c, l) = (company().await, ledger().await);
    let g = gateway(&c, &[]).await;
    let (svc, _, _) = ready(&g, &l, json!({})).await;
    connected(&g, &c, &l, "alice", "a-100").await;
    g.api("POST", &format!("/services/{svc}/stop"), json!({ "reason": "the client secret was in a log" })).await.ok();
    let before = reached(&l);

    let mut other = connects(&l);
    other["client_id"] = CLIENT_TWO.into();
    g.api("PUT", &format!("/services/{svc}/credential"), json!({ "identity": other, "secret": "another-s3cret" })).await.ok();
    assert!(connection_rows(&g).await.is_empty());
    let kept = handed_back(&g, 1).await;
    assert_eq!(
        (kept.len(), kept[0]["outcome"].as_str(), kept[0]["detail"]["stopped"].as_str()),
        (1, Some("kept"), Some("service")),
        "{kept:?}"
    );
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    assert_eq!(reached(&l), before, "something was sent to a stopped service");
}

#[tokio::test]
async fn people_connect_only_where_the_console_signs_them_in() {
    let l = ledger().await;
    let idp = issuer().await;
    // Callers' tokens are trusted, and the console has no sign-in through the provider.
    let g = start_with(&["--oidc-issuers", &idp.url]).await;
    let new = json!({ "slug": "ledger", "name": "Ledger", "spec": spec().to_string(), "base_url": l.api });
    let svc = g.api("POST", "/services", new).await.ok()["id"].as_str().unwrap().to_string();
    let r = g.api("PUT", &format!("/services/{svc}/credential"), json!({ "identity": connects(&l), "secret": SECRET })).await;
    assert_eq!(r.status, 400, "{}", r.body);
    assert!(r.body.to_string().contains("sign in"), "{}", r.body);
    // An operator who signed in with a token has no person to connect an account for.
    let r = g.api("GET", "/connections/mine", Value::Null).await;
    assert_eq!(r.status, 401, "{}", r.body);
    let r = g.api("POST", "/connections/start", json!({ "service": "ledger" })).await;
    assert_eq!(r.status, 401, "{}", r.body);
}

/// Every address of the management API with the methods it takes, read from the source, so that an
/// address that is added later is tried without anybody adding it here.
fn management_addresses() -> Vec<(String, String)> {
    fn files(dir: &std::path::Path, out: &mut Vec<std::path::PathBuf>) {
        for entry in std::fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                files(&path, out);
            } else if path.extension().is_some_and(|e| e == "rs") {
                out.push(path);
            }
        }
    }
    let mut sources = vec![];
    files(&std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src"), &mut sources);
    // What is served beside the management API: the MCP and model addresses with their own sign-in,
    // the sample API and the stand-in model providers.
    let beside = ["app.rs", "demo.rs", "mock_models.rs"];
    let mut found = vec![];
    for path in sources.iter().filter(|p| !beside.contains(&p.file_name().unwrap().to_str().unwrap())) {
        let source = std::fs::read_to_string(path).unwrap();
        let source = source.split("#[cfg(test)]").next().unwrap();
        let mut rest = source;
        while let Some(at) = rest.find(".route(") {
            rest = &rest[at + ".route(".len()..];
            let Some(address) = rest.trim_start().strip_prefix('"').and_then(|r| r.split_once('"')).map(|(a, _)| a.to_string()) else {
                continue;
            };
            // The handlers: up to the parenthesis that closes `.route(`.
            let (mut depth, mut end) = (1, rest.len());
            for (i, ch) in rest.char_indices() {
                match ch {
                    '(' => depth += 1,
                    ')' => depth -= 1,
                    _ => {}
                }
                if depth == 0 {
                    end = i;
                    break;
                }
            }
            let handlers = &rest[..end];
            for method in ["get", "post", "put", "patch", "delete"] {
                if handlers.contains(&format!("{method}(")) {
                    found.push((method.to_uppercase(), address.clone()));
                }
            }
        }
    }
    found.sort();
    found.dedup();
    found
}

#[tokio::test]
async fn a_person_without_a_role_reaches_their_own_connections_and_nothing_else() {
    let (c, l) = (company().await, ledger().await);
    let g = gateway(&c, &[]).await;
    c.groups("erin", &["kronborg-admin"]);

    // While no service lets people connect an account, a person without a role is not let in.
    let mut a = Browser::at(&g.url);
    let end = a.sign_in_for(&g, &c, "alice", "/%23/services").await;
    assert_eq!(end.location, "/?signin=no-role");
    assert!(!a.cookies.contains_key(SESSION));
    // Where she followed an address to connect an account, she is told that nothing asks for one.
    let end = a.sign_in(&g, &c, "alice").await;
    assert_eq!(end.location, "/?signin=nothing-to-connect");
    assert!(!a.cookies.contains_key(SESSION));
    assert_eq!(records_of(&g, "session.refuse").await.len(), 2);

    // With such a service she is, and is told who she is and nothing about the gateway.
    let (svc, _, _) = ready(&g, &l, json!({})).await;
    let end = a.sign_in(&g, &c, "alice").await;
    assert_eq!((end.status, end.location.as_str()), (303, "/#/connections"));
    let me = a.get(&g, "/api/me").await.body;
    assert_eq!((me["label"].as_str(), me["member"].as_bool()), (Some("user:alice"), Some(true)), "{me}");
    assert_eq!(me["roles"], json!([]));
    let mut told: Vec<&str> = me.as_object().unwrap().keys().map(String::as_str).collect();
    told.sort();
    assert_eq!(told, ["console", "label", "member", "name", "roles", "through_provider", "version"], "{me}");
    let created = records_of(&g, "session.create").await;
    assert_eq!((created[0]["actor"].as_str(), &created[0]["detail"]["roles"]), (Some("user:alice"), &json!([])));

    // Every other address of the management API refuses her, whatever the method, also with the
    // console's header. The list is read from the source.
    let hers: HashMap<(&str, &str), u16> = HashMap::from([
        (("GET", "/me"), 200),
        (("GET", "/connections/mine"), 200),
        // Her own requests, with nothing in them that could be done.
        (("POST", "/connections/start"), 404),
        (("POST", "/connections/end"), 404),
        (("GET", "/connections/callback/{slug}"), 303),
    ]);
    // Addresses that ask nobody who they are: signing in, and what the sign-in page shows.
    let open: HashMap<(&str, &str), u16> = HashMap::from([
        // The body is not a token: refused before anybody is asked who they are.
        (("POST", "/session"), 422),
        (("GET", "/session/options"), 200),
        (("GET", "/session/start"), 303),
        (("GET", "/session/callback"), 303),
    ]);
    let addresses = management_addresses();
    assert!(addresses.len() > 90, "the source was read: {}", addresses.len());
    assert!(
        addresses.contains(&("PUT".into(), "/services/{id}/credential".into()))
            && addresses.contains(&("GET".into(), "/connections".into()))
    );
    let mut tried = 0;
    for (method, address) in &addresses {
        // Signing out is hers too. It is tried last, below.
        if (method.as_str(), address.as_str()) == ("DELETE", "/session") {
            continue;
        }
        let path = format!("/api{}", address.replace("{id}", "x").replace("{slug}", "ledger"));
        let body = if method == "GET" || method == "DELETE" { Value::Null } else { json!({ "service": "nothing-by-this-name" }) };
        let r = a.change(&g, method, &path, body).await;
        let key = (method.as_str(), address.as_str());
        let expected = hers.get(&key).or(open.get(&key)).copied().unwrap_or(403);
        assert_eq!(r.status, expected, "{method} {address} answered a person without a role with {} {}", r.status, r.body);
        if expected == 403 {
            assert_eq!(r.body["error"], "Your account has no role in this console.", "{method} {address}");
        }
        tried += 1;
    }
    assert_eq!(tried, addresses.len() - 1);
    assert!(a.cookies.contains_key(SESSION), "the session is still hers");

    // She is listed among those signed in, with no role, and an administrator can end her session.
    let mut erin = Browser::at(&g.url);
    erin.sign_in(&g, &c, "erin").await;
    let sessions = erin.get(&g, "/api/sessions").await.body;
    let row = sessions.as_array().unwrap().iter().find(|s| s["person"] == "user:alice").expect("her session is listed");
    assert_eq!(row["roles"], json!([]), "{sessions}");
    let r = erin.change(&g, "POST", "/api/sessions/end", json!({ "person": "user:alice" })).await;
    assert_eq!((r.status, r.body["ended"].as_i64()), (200, Some(1)), "{}", r.body);
    assert_eq!(a.get(&g, "/api/me").await.status, 401);
    assert_eq!(a.get(&g, "/api/connections/mine").await.status, 401);

    // Signed in again. When the last service that connects accounts stops doing so, her session
    // ends at its next renewal, and she is not let in again.
    a.sign_in(&g, &c, "alice").await;
    assert_eq!(a.get(&g, "/api/connections/mine").await.status, 200);
    g.api("PUT", &format!("/services/{svc}/credential"), json!({ "auth": { "type": "none" } })).await.ok();
    assert_eq!(a.get(&g, "/api/me").await.status, 200, "until the next renewal");
    sqlx::any::install_default_drivers();
    let pool = sqlx::AnyPool::connect(&g.db).await.unwrap();
    sqlx::query("UPDATE sessions SET renew_at = 1").execute(&pool).await.unwrap();
    let r = a.get(&g, "/api/me").await;
    assert_eq!(r.status, 401, "{}", r.body);
    let ended = records_of(&g, "session.end").await;
    assert!(ended[0]["detail"]["reason"].as_str().unwrap().contains("no service lets people connect an account any more"), "{ended:?}");
    // The administrator's session is renewed as before.
    assert_eq!(erin.get(&g, "/api/me").await.status, 200);
    // She followed an address to connect, so she is told that nothing asks for an account any more.
    let mut again = Browser::at(&g.url);
    assert_eq!(again.sign_in(&g, &c, "alice").await.location, "/?signin=nothing-to-connect");
    assert_eq!(records_of(&g, "session.refuse").await.len(), 3);

    // Signing out is hers as well.
    g.api("PUT", &format!("/services/{svc}/credential"), json!({ "identity": connects(&l), "secret": SECRET })).await.ok();
    let mut b = Browser::at(&g.url);
    b.sign_in(&g, &c, "bob").await;
    assert_eq!(b.change(&g, "DELETE", "/api/session", Value::Null).await.status, 200);
    assert_eq!(b.get(&g, "/api/me").await.status, 401);
}
