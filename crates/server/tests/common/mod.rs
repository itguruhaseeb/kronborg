//! Starts a real gateway and a real upstream on local ports.
#![allow(dead_code)]

use aws_lc_rs::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair};
use axum::{Json, Router, routing::get};
use clap::Parser;
use jsonwebtoken::{Algorithm, EncodingKey, Header, encode, jwk::Jwk};
use kronborg::demo::{self, Demo};
use kronborg::state::App;
use kronborg::{app, config::Config};
use serde_json::{Value, json};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

pub const ADMIN: &str = "kbo_test-administrator-token-0123456789abcdef";
pub const MODERN: &str = "2026-07-28";

#[derive(Parser)]
struct Cli {
    #[command(flatten)]
    config: Config,
}

pub struct Gateway {
    pub url: String,
    pub api: String,
    pub demo: Demo,
    pub demo_url: String,
    pub app: App,
    pub http: reqwest::Client,
    pub db: String,
    _dir: tempfile::TempDir,
}

/// A host and port on this machine where nothing listens, and where nothing comes to listen
/// while the tests run.
///
/// A test must not get such an address by binding a listener to any free port and closing it: the
/// system may give that port to the next listener that asks for any free port, which can be the
/// stand-in of a test that runs at the same time. That test then receives what was sent to nobody.
/// Port 1 is outside the range that free ports are taken from.
pub const NOWHERE: &str = "127.0.0.1:1";

pub async fn serve(router: axum::Router) -> String {
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(l, router).await.unwrap() });
    format!("http://{addr}")
}

/// A database of its own for each test: SQLite, or PostgreSQL when TEST_POSTGRES_URL is set.
pub async fn database(dir: &std::path::Path) -> String {
    match std::env::var("TEST_POSTGRES_URL") {
        Ok(base) => {
            let name = format!("t{}", uuid::Uuid::new_v4().simple());
            sqlx::any::install_default_drivers();
            let pool = sqlx::AnyPool::connect(&format!("{base}/postgres")).await.unwrap();
            sqlx::query(sqlx::AssertSqlSafe(format!("CREATE DATABASE {name}"))).execute(&pool).await.unwrap();
            format!("{base}/{name}")
        }
        Err(_) => format!("sqlite://{}?mode=rwc", dir.join("test.db").display()),
    }
}

pub async fn start() -> Gateway {
    start_with(&[]).await
}

pub async fn start_with(extra: &[&str]) -> Gateway {
    let dir = tempfile::tempdir().unwrap();
    let db = database(dir.path()).await;
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", l.local_addr().unwrap());
    let app = replica(&url, &db, extra).await;
    let router = app::router(app.clone());
    tokio::spawn(async move { axum::serve(l, router).await.unwrap() });
    let demo = Demo::default();
    let demo_url = serve(demo::router(demo.clone())).await;
    let http = reqwest::Client::builder().no_proxy().redirect(reqwest::redirect::Policy::none()).build().unwrap();
    Gateway { api: format!("{url}/api"), url, demo, demo_url, app, http, db, _dir: dir }
}

pub async fn replica(url: &str, db: &str, extra: &[&str]) -> App {
    let key = "11".repeat(32);
    let mut args =
        vec!["test", "--public-url", url, "--database-url", db, "--master-key", &key, "--bootstrap-token", ADMIN, "--drift-interval", "0"];
    if !extra.contains(&"--egress-allow") {
        args.extend(["--egress-allow", "127.0.0.0/8"]);
    }
    args.extend(extra);
    app::build(Cli::parse_from(args).config).await.unwrap().0
}

pub struct Reply {
    pub status: u16,
    pub headers: reqwest::header::HeaderMap,
    pub body: Value,
}

impl Reply {
    pub fn ok(self) -> Value {
        assert!((200..300).contains(&self.status), "HTTP {}: {}", self.status, self.body);
        self.body
    }
}

impl Gateway {
    pub async fn api_as(&self, token: &str, method: &str, path: &str, body: Value) -> Reply {
        let m = reqwest::Method::from_bytes(method.as_bytes()).unwrap();
        let mut r = self.http.request(m, format!("{}{path}", self.api)).bearer_auth(token);
        if !body.is_null() {
            r = r.json(&body);
        }
        let r = r.send().await.unwrap();
        Reply { status: r.status().as_u16(), headers: r.headers().clone(), body: r.json().await.unwrap_or_default() }
    }

    pub async fn api(&self, method: &str, path: &str, body: Value) -> Reply {
        self.api_as(ADMIN, method, path, body).await
    }

    /// Registers the demo API and returns `(service id, revision id)`.
    pub async fn register(&self) -> (String, String) {
        let v = self
            .api(
                "POST",
                "/services",
                json!({ "slug": "shop", "name": "Shop", "source_url": format!("{}/openapi.json", self.demo_url),
                "auth": { "type": "header", "name": "X-Api-Key" }, "secret": demo::API_KEY }),
            )
            .await
            .ok();
        (v["id"].as_str().unwrap().into(), v["revision"].as_str().unwrap().into())
    }

    pub async fn approve(&self, revision: &str) -> Reply {
        let r = self.api("GET", &format!("/revisions/{revision}"), Value::Null).await.ok();
        self.api("POST", &format!("/revisions/{revision}/approve"), json!({ "content_hash": r["content_hash"] })).await
    }

    /// A consumer with a key. Returns `(consumer id, key)`.
    pub async fn consumer(&self, slug: &str) -> (String, String) {
        let c = self.api("POST", "/consumers", json!({ "slug": slug, "name": slug })).await.ok();
        let id = c["id"].as_str().unwrap().to_string();
        let k = self.api("POST", &format!("/consumers/{id}/keys"), json!({ "name": "test" })).await.ok();
        (id, k["token"].as_str().unwrap().into())
    }

    /// The whole path: demo API registered, approved, published at `/mcp/ops`. Returns `(service id, key)`.
    pub async fn ready(&self, server: Value) -> (String, String) {
        let (svc, rev) = self.register().await;
        self.approve(&rev).await.ok();
        let (con, key) = self.consumer("bot").await;
        // The person at the client confirms, as on every server from before 0.2. The tests of the
        // approvals inbox name another setting.
        let mut s = json!({ "slug": "ops", "name": "Ops", "members": [{ "service_id": svc }], "confirm_by": "client",
                            "access": [{ "subject": format!("consumer:{con}"), "max_risk": "destructive" }] });
        for (k, v) in server.as_object().unwrap() {
            s[k] = v.clone();
        }
        self.api("POST", "/servers", s).await.ok();
        (svc, key)
    }

    pub async fn send(&self, slug: &str, token: &str, headers: &[(&str, &str)], body: String) -> Reply {
        self.send_to(&self.url, slug, token, headers, body).await
    }

    /// The same request to another replica, which serves at `base`.
    pub async fn send_to(&self, base: &str, slug: &str, token: &str, headers: &[(&str, &str)], body: String) -> Reply {
        let mut r = self
            .http
            .post(format!("{base}/mcp/{slug}"))
            .header("content-type", "application/json")
            .header("accept", "application/json, text/event-stream")
            .body(body);
        if !token.is_empty() {
            r = r.bearer_auth(token);
        }
        for (k, v) in headers {
            r = r.header(*k, *v);
        }
        let r = r.send().await.unwrap();
        Reply { status: r.status().as_u16(), headers: r.headers().clone(), body: r.json().await.unwrap_or_default() }
    }

    /// A stateless-protocol request with correct headers.
    pub async fn rpc(&self, token: &str, method: &str, params: Value) -> Reply {
        self.rpc_to(&self.url, token, method, params).await
    }

    /// The same request to another replica, which serves at `base`.
    pub async fn rpc_to(&self, base: &str, token: &str, method: &str, mut params: Value) -> Reply {
        if params["_meta"]["io.modelcontextprotocol/clientCapabilities"].is_null() {
            params["_meta"]["io.modelcontextprotocol/clientCapabilities"] = json!({});
        }
        params["_meta"]["io.modelcontextprotocol/protocolVersion"] = MODERN.into();
        params["_meta"]["io.modelcontextprotocol/clientInfo"] = json!({ "name": "test", "version": "1" });
        let name = params["name"].as_str().map(String::from);
        let mut h = vec![("mcp-protocol-version", MODERN), ("mcp-method", method)];
        if let Some(n) = &name {
            h.push(("mcp-name", n));
        }
        self.send_to(base, "ops", token, &h, json!({ "jsonrpc": "2.0", "id": 1, "method": method, "params": params }).to_string()).await
    }

    /// An operator token with the given roles.
    /// Under two-person review the providers of a route wait for a second person. This is that
    /// person, for tests that are about something else. Does nothing where nothing waits.
    pub async fn second_person_approves_route(&self, slug: &str) {
        let r = self.api("GET", &format!("/model-routes/{slug}"), Value::Null).await.ok();
        if let Some(mark) = r["providers_change"]["mark"].as_str() {
            let second = self.operator(&format!("second-for-{slug}"), &["reviewer"]).await;
            self.api_as(&second, "POST", &format!("/model-routes/{slug}/approve-providers"), json!({ "mark": mark })).await.ok();
        }
    }

    pub async fn operator(&self, name: &str, roles: &[&str]) -> String {
        self.api("POST", "/operators", json!({ "name": name, "roles": roles })).await.ok()["token"].as_str().unwrap().into()
    }

    /// A second replica on the same database. Returns it and the address it serves at.
    pub async fn second(&self, extra: &[&str]) -> (App, String) {
        let app = replica(&self.url, &self.db, extra).await;
        let url = serve(app::router(app.clone())).await;
        (app, url)
    }

    pub async fn call(&self, token: &str, tool: &str, args: Value) -> Value {
        self.rpc(token, "tools/call", json!({ "name": tool, "arguments": args })).await.ok()["result"].clone()
    }

    pub async fn tools(&self, token: &str) -> Vec<String> {
        let v = self.rpc(token, "tools/list", json!({})).await.ok();
        v["result"]["tools"].as_array().unwrap().iter().map(|t| t["name"].as_str().unwrap().into()).collect()
    }

    /// Waits until every record queued so far is committed, then returns the newest records.
    pub async fn audit(&self, query: &str) -> Vec<Value> {
        flush(&self.app).await;
        self.api("GET", &format!("/audit?{query}"), Value::Null).await.ok().as_array().unwrap().clone()
    }
}

/// Waits until the audit writer of one replica has committed everything queued before this call.
///
/// The writer commits in order, so once a marker that asks for confirmation is in, so is everything before it.
/// A fixed pause instead of this made tests fail now and then on a slow machine.
pub async fn flush(app: &App) {
    let marker = kronborg::audit::Event {
        kind: "system",
        actor: "test".into(),
        action: "test.flush".into(),
        target: "audit".into(),
        outcome: "ok".into(),
        detail: Value::Null,
    };
    app.audit.reserve().await.expect("the audit log accepts records").fill_sync(marker).await.expect("the marker is committed");
}

pub fn text(result: &Value) -> &str {
    result["content"].as_array().unwrap().last().unwrap()["text"].as_str().unwrap()
}

// ---------- Sign-in ----------

pub struct Issuer {
    pub url: String,
    pub key: jsonwebtoken::EncodingKey,
    /// How often the keys were asked for, and how long the issuer takes to answer, in milliseconds.
    pub asked: std::sync::Arc<std::sync::atomic::AtomicU64>,
    pub slow: std::sync::Arc<std::sync::atomic::AtomicU64>,
    /// The discovery document, which a test may add to before the gateway first reads it.
    pub published: std::sync::Arc<std::sync::Mutex<Value>>,
}

/// An OpenID Connect issuer with a key made for this test run.
pub async fn issuer() -> Issuer {
    let der = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &aws_lc_rs::rand::SystemRandom::new()).unwrap();
    let key = EncodingKey::from_ec_der(der.as_ref());
    let mut jwk = Jwk::from_encoding_key(&key, Algorithm::ES256).unwrap();
    jwk.common.key_id = Some("k1".into());
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", l.local_addr().unwrap());
    let meta = Arc::new(std::sync::Mutex::new(json!({ "issuer": url, "jwks_uri": format!("{url}/keys") })));
    let published = meta.clone();
    let (asked, slow) = (Arc::new(AtomicU64::new(0)), Arc::new(AtomicU64::new(0)));
    let (a, w) = (asked.clone(), slow.clone());
    let keys = move || async move {
        a.fetch_add(1, Ordering::SeqCst);
        tokio::time::sleep(Duration::from_millis(w.load(Ordering::SeqCst))).await;
        Json(json!({ "keys": [jwk] }))
    };
    let r = Router::new()
        .route("/.well-known/openid-configuration", get(move || async move { Json(meta.lock().unwrap().clone()) }))
        .route("/keys", get(keys));
    tokio::spawn(async move { axum::serve(l, r).await.unwrap() });
    Issuer { url, key, asked, slow, published }
}

impl Issuer {
    pub fn token(&self, change: Value) -> String {
        self.signed("k1", change)
    }
    /// A token that says it was signed with the key `kid`.
    pub fn signed(&self, kid: &str, change: Value) -> String {
        let now = chrono::Utc::now().timestamp();
        let mut c = json!({ "iss": self.url, "sub": "alice", "exp": now + 300, "nbf": now - 5, "scope": "openid mcp:tools", "groups": ["support"] });
        for (k, v) in change.as_object().unwrap() {
            c[k] = v.clone();
        }
        let mut h = Header::new(Algorithm::ES256);
        h.kid = Some(kid.into());
        encode(&h, &c, &self.key).unwrap()
    }
}
