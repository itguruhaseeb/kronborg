//! Console sign-in through a provider: the flow, the session, sign-out and the setting that switches operator tokens off.

mod common;

use aws_lc_rs::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair};
use axum::extract::{Form, Query, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use common::*;
use jsonwebtoken::{Algorithm, EncodingKey, Header, encode, jwk::Jwk};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};

const SESSION: &str = "__Host-kronborg_session";
const PENDING: &str = "__Host-kronborg_signin";

/// What the stand-in provider knows and what a test can change about it.
#[derive(Default)]
struct Knows {
    /// Code to the nonce, the PKCE challenge and the redirect address it was given for.
    codes: HashMap<String, (String, String, String)>,
    subject: String,
    groups: Vec<String>,
    /// The refresh token that is good now. Each use replaces it.
    refresh: String,
    refreshes: u32,
    /// The status the token address answers with instead of doing its work, when not 0.
    answer: u16,
    /// Milliseconds the token address waits before it answers a renewal.
    slow: u64,
    /// Set to put another nonce or issuer into the ID token, or to give no refresh token.
    nonce: Option<String>,
    iss: Option<String>,
    no_refresh: bool,
    /// Seconds an ID token lasts.
    lasts: i64,
    /// What the last code exchange sent, without its secret.
    sent: HashMap<String, String>,
    basic: bool,
    /// What the provider calls the person, if it says.
    name: Option<String>,
}

#[derive(Clone)]
struct Idp {
    url: String,
    key: Arc<EncodingKey>,
    knows: Arc<Mutex<Knows>>,
}

impl Idp {
    fn id_token(&self, nonce: Option<&str>) -> String {
        let k = self.knows.lock().unwrap();
        let now = chrono::Utc::now().timestamp();
        let mut c = json!({ "iss": k.iss.clone().unwrap_or(self.url.clone()), "sub": k.subject, "aud": "kronborg-console", "exp": now + k.lasts, "iat": now, "groups": k.groups });
        if let Some(n) = &k.name {
            c["name"] = json!(n);
        }
        if let Some(n) = k.nonce.as_deref().or(nonce) {
            c["nonce"] = json!(n);
        }
        let mut h = Header::new(Algorithm::ES256);
        h.kid = Some("k1".into());
        encode(&h, &c, &self.key).unwrap()
    }
    /// An access token of this person for the management API, as a script would send it.
    fn bearer(&self, audience: &str) -> String {
        let k = self.knows.lock().unwrap();
        let now = chrono::Utc::now().timestamp();
        let c = json!({ "iss": self.url, "sub": k.subject, "aud": audience, "exp": now + 300, "iat": now, "groups": k.groups });
        let mut h = Header::new(Algorithm::ES256);
        h.kid = Some("k1".into());
        encode(&h, &c, &self.key).unwrap()
    }
    fn set(&self, change: impl FnOnce(&mut Knows)) {
        change(&mut self.knows.lock().unwrap());
    }
    fn refreshes(&self) -> u32 {
        self.knows.lock().unwrap().refreshes
    }
}

async fn authorize(State(idp): State<Idp>, Query(q): Query<HashMap<String, String>>) -> Response {
    assert_eq!(
        (q["response_type"].as_str(), q["client_id"].as_str(), q["code_challenge_method"].as_str()),
        ("code", "kronborg-console", "S256")
    );
    assert!(q["scope"].split(' ').any(|s| s == "openid"));
    let code = format!("code-{}", uuid::Uuid::new_v4().simple());
    idp.set(|k| drop(k.codes.insert(code.clone(), (q["nonce"].clone(), q["code_challenge"].clone(), q["redirect_uri"].clone()))));
    let mut to = url::Url::parse(&q["redirect_uri"]).unwrap();
    to.query_pairs_mut().append_pair("code", &code).append_pair("state", &q["state"]).append_pair("iss", &idp.url);
    (StatusCode::FOUND, [(header::LOCATION, to.to_string())]).into_response()
}

async fn token(State(idp): State<Idp>, headers: HeaderMap, Form(f): Form<HashMap<String, String>>) -> Response {
    let no =
        |why: &str| (StatusCode::BAD_REQUEST, Json(json!({ "error": why, "error_description": format!("sent: {f:?}") }))).into_response();
    let basic = format!("Basic {}", base64::engine::general_purpose::STANDARD.encode("kronborg-console:s3cret-of-the-client"));
    if headers.get(header::AUTHORIZATION).and_then(|v| v.to_str().ok()) != Some(basic.as_str()) {
        return (StatusCode::UNAUTHORIZED, Json(json!({ "error": "invalid_client" }))).into_response();
    }
    let (answer, slow) = {
        let k = idp.knows.lock().unwrap();
        (k.answer, k.slow)
    };
    if answer != 0 {
        return (StatusCode::from_u16(answer).unwrap(), Json(json!({ "error": "invalid_grant" }))).into_response();
    }
    let nonce = match f["grant_type"].as_str() {
        "authorization_code" => {
            let Some((nonce, challenge, redirect)) = idp.knows.lock().unwrap().codes.remove(&f["code"]) else { return no("invalid_grant") };
            if URL_SAFE_NO_PAD.encode(Sha256::digest(f["code_verifier"].as_bytes())) != challenge || f["redirect_uri"] != redirect {
                return no("invalid_grant");
            }
            idp.set(|k| {
                k.sent = f.iter().filter(|(n, _)| n.as_str() != "code_verifier").map(|(n, v)| (n.clone(), v.clone())).collect();
                k.basic = true;
            });
            Some(nonce)
        }
        "refresh_token" => {
            tokio::time::sleep(std::time::Duration::from_millis(slow)).await;
            let mut k = idp.knows.lock().unwrap();
            if k.refresh.is_empty() || f["refresh_token"] != k.refresh {
                return no("invalid_grant");
            }
            k.refreshes += 1;
            None
        }
        _ => return no("unsupported_grant_type"),
    };
    let next = format!("refresh-{}", uuid::Uuid::new_v4().simple());
    let none = idp.knows.lock().unwrap().no_refresh;
    idp.set(|k| k.refresh = if none { String::new() } else { next.clone() });
    let mut v = json!({ "access_token": format!("access-{}", uuid::Uuid::new_v4().simple()), "token_type": "Bearer", "expires_in": 300, "id_token": idp.id_token(nonce.as_deref()) });
    if !none {
        v["refresh_token"] = json!(next);
    }
    Json(v).into_response()
}

/// An OpenID Connect provider that gives codes without asking anybody, for the person and groups a test sets.
async fn provider() -> Idp {
    let der = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &aws_lc_rs::rand::SystemRandom::new()).unwrap();
    let key = EncodingKey::from_ec_der(der.as_ref());
    let mut jwk = Jwk::from_encoding_key(&key, Algorithm::ES256).unwrap();
    jwk.common.key_id = Some("k1".into());
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", l.local_addr().unwrap());
    let meta = json!({
        "issuer": url, "jwks_uri": format!("{url}/keys"), "authorization_endpoint": format!("{url}/authorize"), "token_endpoint": format!("{url}/token"),
        "end_session_endpoint": format!("{url}/logout"), "token_endpoint_auth_methods_supported": ["client_secret_basic"], "code_challenge_methods_supported": ["S256"],
    });
    let knows = Knows { subject: "dana".into(), groups: vec!["kronborg-admin".into(), "sales".into()], lasts: 300, ..Knows::default() };
    let idp = Idp { url, key: Arc::new(key), knows: Arc::new(Mutex::new(knows)) };
    let r = Router::new()
        .route("/.well-known/openid-configuration", get(move || async move { Json(meta) }))
        .route("/keys", get(move || async move { Json(json!({ "keys": [jwk] })) }))
        .route("/authorize", get(authorize))
        .route("/token", post(token))
        .with_state(idp.clone());
    tokio::spawn(async move { axum::serve(l, r).await.unwrap() });
    idp
}

async fn gateway(idp: &Idp, extra: &[&str]) -> Gateway {
    let mut args =
        vec!["--oidc-issuers", idp.url.as_str(), "--oidc-client-id", "kronborg-console", "--oidc-client-secret", "s3cret-of-the-client"];
    args.extend(extra);
    start_with(&args).await
}

/// What a browser keeps and sends: its cookies, and what the console read from `/api/me`.
#[derive(Default, Clone)]
struct Browser {
    cookies: HashMap<String, String>,
    console: String,
}

struct Answer {
    status: u16,
    location: String,
    set: Vec<String>,
    body: Value,
}

impl Browser {
    async fn ask(&mut self, g: &Gateway, base: &str, method: &str, path: &str, body: Value, headers: &[(&str, &str)]) -> Answer {
        let m = reqwest::Method::from_bytes(method.as_bytes()).unwrap();
        let cookies = self.cookies.iter().map(|(n, v)| format!("{n}={v}")).collect::<Vec<_>>().join("; ");
        let mut r = g.http.request(m, format!("{base}{path}"));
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
        let set: Vec<String> = r.headers().get_all("set-cookie").iter().map(|v| v.to_str().unwrap().to_string()).collect();
        for c in &set {
            let (pair, _) = c.split_once(';').unwrap();
            let (name, value) = pair.split_once('=').unwrap();
            if value.is_empty() {
                self.cookies.remove(name)
            } else {
                self.cookies.insert(name.into(), value.into())
            };
        }
        let location = r.headers().get("location").map(|v| v.to_str().unwrap().to_string()).unwrap_or_default();
        Answer { status: r.status().as_u16(), location, set, body: r.json().await.unwrap_or_default() }
    }

    async fn get(&mut self, g: &Gateway, base: &str, path: &str) -> Answer {
        self.ask(g, base, "GET", path, Value::Null, &[]).await
    }

    /// A changing request as the console sends it.
    async fn change(&mut self, g: &Gateway, base: &str, method: &str, path: &str, body: Value) -> Answer {
        let (console, origin) = (self.console.clone(), g.url.clone());
        self.ask(g, base, method, path, body, &[("x-kronborg-console", &console), ("origin", &origin)]).await
    }

    /// Goes to the provider and comes back. `meddle` may change the address the provider sends the browser back to.
    async fn sign_in_with(&mut self, g: &Gateway, base: &str, meddle: impl FnOnce(&mut Browser, String) -> String) -> Answer {
        let a = self.get(g, base, "/api/session/start?return_to=/%23/approvals").await;
        assert_eq!(a.status, 303, "{}", a.body);
        let at_provider = g.http.get(&a.location).send().await.unwrap();
        assert_eq!(at_provider.status().as_u16(), 302, "the provider took the request");
        let back = meddle(self, at_provider.headers()["location"].to_str().unwrap().to_string());
        let path = back.strip_prefix(&g.url).expect("the provider sends the browser to the gateway's public address").to_string();
        let a = self.get(g, base, &path).await;
        if a.location == "/#/approvals" {
            let me = self.get(g, base, "/api/me").await;
            self.console = me.body["console"].as_str().unwrap_or_default().into();
        }
        a
    }

    async fn sign_in(&mut self, g: &Gateway) -> Answer {
        let url = g.url.clone();
        self.sign_in_with(g, &url, |_, back| back).await
    }
}

async fn pool(g: &Gateway) -> sqlx::AnyPool {
    sqlx::AnyPool::connect(&g.db).await.unwrap()
}

/// Makes every session due for renewal now.
async fn due(g: &Gateway) {
    sqlx::query("UPDATE sessions SET renew_at = 0").execute(&pool(g).await).await.unwrap();
}

fn with(query: &str, name: &str, value: &str) -> String {
    let mut u = url::Url::parse(query).unwrap();
    let kept: Vec<(String, String)> = u.query_pairs().filter(|(n, _)| n != name).map(|(n, v)| (n.into_owned(), v.into_owned())).collect();
    u.query_pairs_mut().clear().extend_pairs(kept).append_pair(name, value);
    u.to_string()
}

async fn records(g: &Gateway, action: &str) -> Vec<Value> {
    g.audit("limit=1000").await.into_iter().filter(|r| r["action"] == action).collect()
}

#[tokio::test]
async fn a_person_signs_in_through_the_provider_and_works_in_the_console() {
    let idp = provider().await;
    let g = gateway(&idp, &[]).await;
    let mut b = Browser::default();
    assert_eq!(b.get(&g, &g.url, "/api/session/options").await.body, json!({ "provider": true, "issuer": idp.url, "tokens": true }));
    assert_eq!(b.get(&g, &g.url, "/api/me").await.status, 401);

    let a = b.sign_in(&g).await;
    assert_eq!((a.status, a.location.as_str()), (303, "/#/approvals"), "back where the person wanted to go");
    let cookie = a.set.iter().find(|c| c.starts_with(SESSION)).expect("a session cookie");
    let id = b.cookies[SESSION].clone();
    assert_eq!(
        cookie,
        &format!("{SESSION}={id}; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age=43200"),
        "for this host, over HTTPS, not for scripts, 12 hours at most"
    );
    assert!(!b.cookies.contains_key(PENDING), "what remembered the sign-in is gone");
    // The provider got what the flow asks for, with the client's secret in the header and not in the form.
    let sent = idp.knows.lock().unwrap().sent.clone();
    assert_eq!(sent["redirect_uri"], format!("{}/api/session/callback", g.url));
    assert!(!sent.contains_key("client_secret"));

    let me = b.get(&g, &g.url, "/api/me").await;
    assert_eq!(
        (me.status, &me.body["label"], &me.body["roles"], &me.body["through_provider"]),
        (200, &json!("user:dana"), &json!(["admin"]), &json!(true))
    );
    // Reading and changing both work, and the change names the person.
    assert_eq!(b.get(&g, &g.url, "/api/operators").await.status, 200);
    let made = b.change(&g, &g.url, "POST", "/api/operators", json!({ "name": "ci", "roles": ["auditor"] })).await;
    assert_eq!(made.status, 201, "{}", made.body);
    assert_eq!(records(&g, "operator.create").await[0]["actor"], "user:dana");

    // The record says who signed in and from where. Neither it nor the database holds the cookie's value or a token.
    let r = &records(&g, "session.create").await[0];
    assert_eq!(
        (&r["actor"], &r["detail"]["issuer"], &r["detail"]["subject"], &r["detail"]["through"]),
        (&json!("user:dana"), &json!(idp.url), &json!("dana"), &json!("provider"))
    );
    let row: (String, String) = sqlx::query_as("SELECT id, refresh FROM sessions").fetch_one(&pool(&g).await).await.unwrap();
    let refresh = idp.knows.lock().unwrap().refresh.clone();
    assert!(row.0 != id && row.0.len() == 64, "the database keeps a hash of the session's id");
    assert!(!row.1.is_empty() && !row.1.contains(&refresh), "the refresh token is sealed");
    let all = g.audit("limit=1000").await;
    let everything = format!("{} {}", json!(all), me.body);
    for secret in [id.as_str(), refresh.as_str(), "s3cret-of-the-client", "access-", "code-"] {
        assert!(!everything.contains(secret), "{secret} is in a record or an answer");
    }
}

#[tokio::test]
async fn an_answer_the_gateway_did_not_ask_for_gives_no_session() {
    let idp = provider().await;
    let g = gateway(&idp, &[]).await;
    let refused = |a: &Answer, b: &Browser| {
        assert_eq!((a.status, a.location.as_str()), (303, "/?signin=refused"), "{}", a.body);
        assert!(!b.cookies.contains_key(SESSION));
    };

    // Another state than this browser's.
    let mut b = Browser::default();
    let a = b.sign_in_with(&g, &g.url, |_, back| with(&back, "state", "made-up")).await;
    refused(&a, &b);

    // The answer to somebody else's sign-in, brought to this browser: the state is theirs.
    let (mut victim, mut other) = (Browser::default(), Browser::default());
    victim.get(&g, &g.url, "/api/session/start").await;
    let a = other
        .sign_in_with(&g, &g.url, |o, back| {
            o.cookies = victim.cookies.clone();
            back
        })
        .await;
    refused(&a, &other);

    // No sign-in under way in this browser at all.
    let a = Browser::default()
        .sign_in_with(&g, &g.url, |b, back| {
            b.cookies.clear();
            back
        })
        .await;
    assert_eq!(a.location, "/?signin=expired");

    // An answer that says it comes from another provider.
    let mut b = Browser::default();
    let a = b.sign_in_with(&g, &g.url, |_, back| with(&back, "iss", "https://evil.example")).await;
    refused(&a, &b);

    // An ID token from another issuer, though signed with the right key.
    idp.set(|k| k.iss = Some("https://evil.example".into()));
    let mut b = Browser::default();
    let a = b.sign_in(&g).await;
    refused(&a, &b);
    idp.set(|k| k.iss = None);

    // An ID token made for another sign-in: the nonce is not this browser's.
    idp.set(|k| k.nonce = Some("of-another-sign-in".into()));
    let mut b = Browser::default();
    let a = b.sign_in(&g).await;
    refused(&a, &b);
    idp.set(|k| k.nonce = None);

    // A code that was given for another redirect address: the gateway sends its own, and the provider refuses.
    let mut b = Browser::default();
    let a = b.get(&g, &g.url, "/api/session/start").await;
    let elsewhere = with(&a.location, "redirect_uri", "https://evil.example/api/session/callback");
    let at = g.http.get(&elsewhere).send().await.unwrap();
    let back = at.headers()["location"].to_str().unwrap().replace("https://evil.example", "");
    let a = b.get(&g, &g.url, &back).await;
    refused(&a, &b);

    // A code used twice.
    let mut b = Browser::default();
    let mut kept = String::new();
    assert_eq!(
        b.sign_in_with(&g, &g.url, |_, back| {
            kept = back.clone();
            back
        })
        .await
        .location,
        "/#/approvals"
    );
    let mut again = Browser::default();
    let a = again
        .sign_in_with(&g, &g.url, |_, back| {
            with(&back, "code", &url::Url::parse(&kept).unwrap().query_pairs().find(|(n, _)| n == "code").unwrap().1)
        })
        .await;
    refused(&a, &again);

    // The provider says the person refused.
    let mut b = Browser::default();
    let a = b.sign_in_with(&g, &g.url, |_, back| with(&back, "error", "access_denied")).await;
    assert_eq!(a.location, "/?signin=provider");

    // Only the one good sign-in made a session. Each refusal is counted, and none of them wrote into the
    // audit log, which nobody may fill from an address that is open to everyone.
    assert!(records(&g, "session.refuse").await.is_empty());
    let metrics = g.http.get(format!("{}/metrics", g.url)).bearer_auth(ADMIN).send().await.unwrap().text().await.unwrap();
    assert!(
        metrics.lines().any(|l| l.starts_with("kronborg_auth_failures_total") && l.contains("signin") && l.ends_with(" 9")),
        "{metrics}"
    );
    assert_eq!(records(&g, "session.create").await.len(), 1);
    let n: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM sessions").fetch_one(&pool(&g).await).await.unwrap();
    assert_eq!(n, 1);
}

#[tokio::test]
async fn the_sign_in_goes_back_only_to_the_console() {
    let idp = provider().await;
    let g = gateway(&idp, &[]).await;
    for wanted in ["https://evil.example/", "//evil.example", "/api/stop", "/%5C%5Cevil.example"] {
        let mut b = Browser::default();
        let a = b.get(&g, &g.url, &format!("/api/session/start?return_to={wanted}")).await;
        let at = g.http.get(&a.location).send().await.unwrap();
        let back = at.headers()["location"].to_str().unwrap().strip_prefix(&g.url).unwrap().to_string();
        assert_eq!(b.get(&g, &g.url, &back).await.location, "/", "{wanted}");
    }
}

#[tokio::test]
async fn a_person_without_a_console_group_gets_no_session() {
    let idp = provider().await;
    let g = gateway(&idp, &[]).await;
    idp.set(|k| k.groups = vec!["sales".into(), "admin".into(), "kronborg-owner".into()]);
    let mut b = Browser::default();
    let a = b.sign_in(&g).await;
    assert_eq!(a.location, "/?signin=no-role");
    assert!(!b.cookies.contains_key(SESSION));
    let r = &records(&g, "session.refuse").await[0];
    assert_eq!((&r["actor"], &r["detail"]["subject"]), (&json!("user:dana"), &json!("dana")));
    assert_eq!(b.get(&g, &g.url, "/api/me").await.status, 401);
}

#[tokio::test]
async fn roles_come_only_from_the_operator_issuer() {
    let (staff, partners) = (provider().await, provider().await);
    let both = format!("{},{}", staff.url, partners.url);
    let g = start_with(&[
        "--oidc-issuers",
        &both,
        "--oidc-operator-issuer",
        &staff.url,
        "--oidc-client-id",
        "kronborg-console",
        "--oidc-client-secret",
        "s3cret-of-the-client",
    ])
    .await;
    let mut b = Browser::default();
    let a = b.get(&g, &g.url, "/api/session/start").await;
    assert!(a.location.starts_with(&format!("{}/authorize?", staff.url)), "the browser goes to the operator issuer");
    // An answer that names the other trusted issuer is refused, whatever groups it would give.
    let a = b.sign_in_with(&g, &g.url, |_, back| with(&back, "iss", &partners.url)).await;
    assert_eq!(a.location, "/?signin=refused");
    let a = b.sign_in(&g).await;
    assert_eq!(a.location, "/#/approvals");
    assert_eq!(b.get(&g, &g.url, "/api/me").await.body["label"], json!(format!("user:{}#dana", staff.url)));
}

#[tokio::test]
async fn a_changing_request_must_come_from_the_console() {
    let idp = provider().await;
    let g = gateway(&idp, &[]).await;
    let mut b = Browser::default();
    b.sign_in(&g).await;
    let body = json!({ "name": "planted", "roles": ["admin"] });
    let console = b.console.clone();
    assert!(console.len() >= 32);
    // What another site can make the browser send: the cookie, and nothing it would have to read first.
    for headers in [
        vec![],
        vec![("origin", "https://evil.example")],
        vec![("x-kronborg-console", "1")],
        vec![("x-kronborg-console", "1"), ("origin", g.url.as_str())],
        vec![("x-kronborg-console", console.as_str()), ("origin", "https://evil.example")],
        vec![("x-kronborg-console", console.as_str()), ("origin", "null")],
    ] {
        let a = b.ask(&g, &g.url, "POST", "/api/operators", body.clone(), &headers).await;
        assert_eq!(a.status, 403, "{headers:?}: {}", a.body);
    }
    assert!(g.api("GET", "/operators", Value::Null).await.ok().as_array().unwrap().iter().all(|o| o["name"] != "planted"));
    // The value of another session does not do either.
    let mut other = Browser::default();
    other.sign_in(&g).await;
    assert_ne!(other.console, console);
    let a = b.ask(&g, &g.url, "POST", "/api/operators", body.clone(), &[("x-kronborg-console", &other.console), ("origin", &g.url)]).await;
    assert_eq!(a.status, 403);
    // The console's own request goes through, and a request with a bearer token is as before.
    assert_eq!(b.change(&g, &g.url, "POST", "/api/operators", body).await.status, 201);
    assert_eq!(g.api("POST", "/operators", json!({ "name": "by-token", "roles": ["auditor"] })).await.status, 201);
}

#[tokio::test]
async fn a_session_works_on_another_replica_and_sign_out_ends_it_on_both() {
    let idp = provider().await;
    let g = gateway(&idp, &[]).await;
    let (two, second) = g
        .second(&["--oidc-issuers", &idp.url, "--oidc-client-id", "kronborg-console", "--oidc-client-secret", "s3cret-of-the-client"])
        .await;
    // The browser leaves from one replica and comes back to the other.
    let mut b = Browser::default();
    let a = b.get(&g, &g.url, "/api/session/start?return_to=/%23/approvals").await;
    let at = g.http.get(&a.location).send().await.unwrap();
    let back = at.headers()["location"].to_str().unwrap().strip_prefix(&g.url).unwrap().to_string();
    assert_eq!(b.get(&g, &second, &back).await.location, "/#/approvals");
    b.console = b.get(&g, &g.url, "/api/me").await.body["console"].as_str().unwrap().into();
    for base in [&g.url, &second] {
        assert_eq!(b.get(&g, base, "/api/me").await.body["label"], "user:dana");
        assert_eq!(b.change(&g, base, "PUT", "/api/settings/operator-tokens", json!({ "allowed": true })).await.status, 200);
    }

    // Signing out on the second ends it on the first at once, and says where the provider ends its own.
    let mut copy = b.clone();
    let out = b.change(&g, &second, "DELETE", "/api/session", Value::Null).await;
    assert_eq!(out.status, 200);
    let provider_address = out.body["provider"].as_str().unwrap();
    assert!(
        provider_address.starts_with(&format!("{}/logout?client_id=kronborg-console&post_logout_redirect_uri=", idp.url)),
        "{provider_address}"
    );
    assert!(!b.cookies.contains_key(SESSION), "the browser was told to forget the cookie");
    // A copy of the cookie taken before is worth nothing on either replica.
    for base in [&g.url, &second] {
        assert_eq!(copy.get(&g, base, "/api/me").await.status, 401);
        assert_eq!(copy.change(&g, base, "POST", "/api/operators", json!({ "name": "late", "roles": ["admin"] })).await.status, 401);
    }
    flush(&two).await;
    let r = &records(&g, "session.end").await[0];
    assert_eq!(
        (&r["actor"], &r["detail"]["issuer"], &r["detail"]["subject"], &r["detail"]["reason"]),
        (&json!("user:dana"), &json!(idp.url), &json!("dana"), &json!("the person signed out"))
    );
    let refresh: String = sqlx::query_scalar("SELECT refresh FROM sessions").fetch_one(&pool(&g).await).await.unwrap();
    assert_eq!(refresh, "", "nothing is left to renew it with");
}

#[tokio::test]
async fn sign_out_works_while_the_provider_is_away() {
    let idp = provider().await;
    let g = gateway(&idp, &[]).await;
    let mut b = Browser::default();
    b.sign_in(&g).await;
    let mut copy = b.clone();
    // The provider now refuses everything, and a renewal is due.
    idp.set(|k| k.answer = 503);
    due(&g).await;
    let started = std::time::Instant::now();
    let out = b.change(&g, &g.url, "DELETE", "/api/session", Value::Null).await;
    assert_eq!(out.status, 200);
    assert!(started.elapsed() < std::time::Duration::from_secs(3));
    assert_eq!(copy.get(&g, &g.url, "/api/me").await.status, 401);
    assert_eq!(records(&g, "session.end").await.len(), 1);
}

#[tokio::test]
async fn a_renewal_reads_the_groups_again_and_a_removed_group_ends_access_on_every_replica() {
    let idp = provider().await;
    let g = gateway(&idp, &[]).await;
    let (two, second) = g
        .second(&["--oidc-issuers", &idp.url, "--oidc-client-id", "kronborg-console", "--oidc-client-secret", "s3cret-of-the-client"])
        .await;
    let mut b = Browser::default();
    b.sign_in(&g).await;
    let renew_at: i64 = sqlx::query_scalar("SELECT renew_at FROM sessions").fetch_one(&pool(&g).await).await.unwrap();
    let now = chrono::Utc::now().timestamp();
    assert!((now + 290..=now + 300).contains(&renew_at), "due when the ID token runs out");

    // Nothing is asked of the provider before the renewal is due.
    assert_eq!(b.get(&g, &second, "/api/me").await.status, 200);
    assert_eq!(idp.refreshes(), 0);

    // The person moves from administrator to auditor. The next renewal, on the second replica, brings it.
    idp.set(|k| k.groups = vec!["kronborg-auditor".into()]);
    due(&g).await;
    assert_eq!(b.get(&g, &second, "/api/me").await.body["roles"], json!(["auditor"]));
    assert_eq!(b.get(&g, &g.url, "/api/me").await.body["roles"], json!(["auditor"]), "and the first replica has it as well");
    assert_eq!(b.change(&g, &g.url, "POST", "/api/operators", json!({ "name": "x", "roles": ["admin"] })).await.status, 403);
    assert_eq!(idp.refreshes(), 1, "one renewal, and the new refresh token replaced the old one");
    // The second replica wrote the record of it, with a writer of its own.
    flush(&two).await;
    let r = &records(&g, "session.renew").await[0];
    assert_eq!(
        (&r["detail"]["roles"], &r["detail"]["before"], &r["detail"]["subject"]),
        (&json!(["auditor"]), &json!(["admin"]), &json!("dana"))
    );

    // A renewal that changes nothing leaves no record.
    due(&g).await;
    assert_eq!(b.get(&g, &g.url, "/api/me").await.status, 200);
    assert_eq!((idp.refreshes(), records(&g, "session.renew").await.len()), (2, 1));

    // The group is taken away. The next renewal ends the session, and the other replica refuses it too.
    idp.set(|k| k.groups = vec!["sales".into()]);
    due(&g).await;
    assert_eq!(b.get(&g, &second, "/api/me").await.status, 401);
    assert_eq!(b.get(&g, &g.url, "/api/me").await.status, 401);
    assert_eq!(b.get(&g, &g.url, "/api/operators").await.status, 401);
    flush(&two).await;
    let ended = records(&g, "session.end").await;
    assert_eq!(ended.len(), 1);
    assert_eq!(ended[0]["detail"]["reason"], "none of the person's groups gives a console role any more");
}

#[tokio::test]
async fn a_session_that_cannot_be_renewed_is_not_extended() {
    let idp = provider().await;
    let g = gateway(&idp, &[]).await;
    let mut b = Browser::default();
    b.sign_in(&g).await;

    // The provider is down: the request is refused, the session stays, and it works again when the provider is back.
    idp.set(|k| k.answer = 503);
    due(&g).await;
    assert_eq!(b.get(&g, &g.url, "/api/me").await.status, 401);
    assert_eq!(b.get(&g, &g.url, "/api/operators").await.status, 401);
    idp.set(|k| k.answer = 0);
    assert_eq!(b.get(&g, &g.url, "/api/me").await.status, 200);
    assert!(records(&g, "session.end").await.is_empty());

    // The provider says no: the person was signed out or removed there. The session ends for good.
    idp.set(|k| k.answer = 400);
    due(&g).await;
    assert_eq!(b.get(&g, &g.url, "/api/me").await.status, 401);
    idp.set(|k| k.answer = 0);
    assert_eq!(b.get(&g, &g.url, "/api/me").await.status, 401);
    assert_eq!(records(&g, "session.end").await[0]["detail"]["reason"], "the provider did not renew it");

    // Without a refresh token a session ends when its ID token runs out.
    idp.set(|k| k.no_refresh = true);
    let mut b = Browser::default();
    b.sign_in(&g).await;
    assert_eq!(b.get(&g, &g.url, "/api/me").await.status, 200);
    due(&g).await;
    assert_eq!(b.get(&g, &g.url, "/api/me").await.status, 401);
    assert_eq!(records(&g, "session.end").await.len(), 2);
}

#[tokio::test]
async fn a_session_is_renewed_within_the_hour_whatever_the_token_says() {
    let idp = provider().await;
    let g = gateway(&idp, &[]).await;
    idp.set(|k| k.lasts = 7 * 86_400);
    let mut b = Browser::default();
    b.sign_in(&g).await;
    let (renew_at, hard_end): (i64, i64) =
        sqlx::query_as("SELECT renew_at, hard_end FROM sessions").fetch_one(&pool(&g).await).await.unwrap();
    let now = chrono::Utc::now().timestamp();
    assert!((now + 3590..=now + 3600).contains(&renew_at));
    assert!((now + 43_190..=now + 43_200).contains(&hard_end));
}

#[tokio::test]
async fn the_hard_end_holds_though_the_provider_would_renew() {
    let idp = provider().await;
    let g = gateway(&idp, &["--session-hours", "1"]).await;
    let mut b = Browser::default();
    let a = b.sign_in(&g).await;
    assert!(a.set.iter().any(|c| c.starts_with(SESSION) && c.ends_with("Max-Age=3600")));
    assert_eq!(b.get(&g, &g.url, "/api/me").await.status, 200);
    sqlx::query("UPDATE sessions SET hard_end = $1, renew_at = 0")
        .bind(chrono::Utc::now().timestamp() - 1)
        .execute(&pool(&g).await)
        .await
        .unwrap();
    assert_eq!(b.get(&g, &g.url, "/api/me").await.status, 401);
    assert_eq!(idp.refreshes(), 0, "the provider is not even asked");
    assert_eq!(records(&g, "session.end").await[0]["detail"]["reason"], "it reached the longest time a session lasts");
    // A renewal never moves the hard end.
    let mut b = Browser::default();
    b.sign_in(&g).await;
    let before: i64 = sqlx::query_scalar("SELECT hard_end FROM sessions WHERE ended_at = 0").fetch_one(&pool(&g).await).await.unwrap();
    due(&g).await;
    assert_eq!(b.get(&g, &g.url, "/api/me").await.status, 200);
    let after: i64 = sqlx::query_scalar("SELECT hard_end FROM sessions WHERE ended_at = 0").fetch_one(&pool(&g).await).await.unwrap();
    assert_eq!((idp.refreshes(), before), (1, after));
}

#[tokio::test]
async fn two_replicas_renew_a_session_once() {
    let idp = provider().await;
    let g = gateway(&idp, &[]).await;
    let (two, second) = g
        .second(&["--oidc-issuers", &idp.url, "--oidc-client-id", "kronborg-console", "--oidc-client-secret", "s3cret-of-the-client"])
        .await;
    let mut b = Browser::default();
    b.sign_in(&g).await;
    // The provider takes a while, and gives each refresh token once: a second renewal with the old one would be refused.
    idp.set(|k| k.slow = 400);
    due(&g).await;
    let mut asks = Vec::new();
    for i in 0..8 {
        let (mut b, g_url, second, http) = (b.clone(), g.url.clone(), second.clone(), g.http.clone());
        asks.push(tokio::spawn(async move {
            let base = if i % 2 == 0 { g_url } else { second };
            let cookies = b.cookies.drain().map(|(n, v)| format!("{n}={v}")).collect::<Vec<_>>().join("; ");
            http.get(format!("{base}/api/me")).header("cookie", cookies).send().await.unwrap().status().as_u16()
        }));
    }
    let mut got = Vec::new();
    for a in asks {
        got.push(a.await.unwrap());
    }
    assert_eq!(got, vec![200; 8], "every request waited for the one renewal");
    assert_eq!(idp.refreshes(), 1);
    flush(&two).await;
    assert!(records(&g, "session.end").await.is_empty());
}

#[tokio::test]
async fn operator_tokens_can_be_switched_off_except_the_first_administrators() {
    let idp = provider().await;
    let g = gateway(&idp, &[]).await;
    let (_, key) = g.ready(json!({})).await;
    let other = g.operator("erin", &["admin"]).await;
    let (two, second) = g
        .second(&["--oidc-issuers", &idp.url, "--oidc-client-id", "kronborg-console", "--oidc-client-secret", "s3cret-of-the-client"])
        .await;

    // Not with a token, whoever holds it: neither as a bearer token nor from a token sign-in in the browser.
    for token in [ADMIN, other.as_str()] {
        let a = g.api_as(token, "PUT", "/settings/operator-tokens", json!({ "allowed": false })).await;
        assert_eq!(a.status, 403, "{}", a.body);
    }
    let mut t = Browser::default();
    assert_eq!(t.ask(&g, &g.url, "POST", "/api/session", json!({ "token": other }), &[]).await.status, 200);
    assert_eq!(t.get(&g, &g.url, "/api/me").await.body["through_provider"], false);
    assert_eq!(
        t.ask(&g, &g.url, "PUT", "/api/settings/operator-tokens", json!({ "allowed": false }), &[("x-kronborg-console", "1")]).await.status,
        403
    );
    assert_eq!(g.api("GET", "/settings/operator-tokens", Value::Null).await.ok()["allowed"], true);

    // Not by a person signed in through the provider who is no administrator.
    idp.set(|k| k.groups = vec!["kronborg-approver".into()]);
    let mut approver = Browser::default();
    approver.sign_in(&g).await;
    assert_eq!(approver.change(&g, &g.url, "PUT", "/api/settings/operator-tokens", json!({ "allowed": false })).await.status, 403);

    // An administrator signed in through the provider switches them off.
    idp.set(|k| k.groups = vec!["kronborg-admin".into()]);
    let mut b = Browser::default();
    b.sign_in(&g).await;
    assert_eq!(b.change(&g, &g.url, "PUT", "/api/settings/operator-tokens", json!({ "allowed": false })).await.status, 200);
    assert_eq!(records(&g, "settings.operator_tokens").await[0]["detail"], json!({ "allowed": false }));

    // From now on an operator token is refused on both replicas: as a bearer token, at sign-in, and in a browser that signed in with it before.
    for base in [&g.url, &second] {
        let r = g.http.get(format!("{base}/api/operators")).bearer_auth(&other).send().await.unwrap();
        assert_eq!(r.status().as_u16(), 401);
        assert_eq!(t.get(&g, base, "/api/me").await.status, 401);
        assert_eq!(Browser::default().ask(&g, base, "POST", "/api/session", json!({ "token": other }), &[]).await.status, 401);
        assert_eq!(g.http.get(format!("{base}/metrics")).bearer_auth(&other).send().await.unwrap().status().as_u16(), 401);
        // The first administrator's token still works, and the person signed in through the provider does too.
        assert_eq!(g.http.get(format!("{base}/api/operators")).bearer_auth(ADMIN).send().await.unwrap().status().as_u16(), 200);
        assert_eq!(b.get(&g, base, "/api/operators").await.status, 200);
        assert_eq!(b.get(&g, base, "/api/session/options").await.body["tokens"], false);
    }
    // An agent's key still calls a tool.
    assert!(!g.tools(&key).await.is_empty());
    assert_eq!(g.call(&key, "shop_getOrder", json!({ "id": 1001 })).await["isError"], false);

    // Both are in the audit log: each refused use with the operator's name, each use of the first administrator's token.
    flush(&two).await;
    let refused = records(&g, "operator.refuse").await;
    assert_eq!(refused.len(), 8, "{refused:?}");
    assert!(refused.iter().all(|r| r["actor"] == "operator:erin" && r["outcome"] == "denied"));
    let used = records(&g, "emergency.use").await;
    assert!(used.len() >= 2 && used.iter().all(|r| r["actor"] == "operator:bootstrap"), "{used:?}");
    assert!(used.iter().any(|r| r["detail"] == json!({ "method": "GET", "path": "/api/operators" })));
    let all = json!(g.audit("limit=1000").await).to_string();
    assert!(!all.contains(&other) && !all.contains(ADMIN), "no token is in a record");

    // The first administrator's token can switch them on again, which is what it is kept for.
    assert_eq!(g.api("PUT", "/settings/operator-tokens", json!({ "allowed": true })).await.status, 200);
    assert_eq!(g.api_as(&other, "GET", "/operators", Value::Null).await.status, 200);
}

#[tokio::test]
async fn operator_tokens_go_off_only_while_an_emergency_token_works() {
    let idp = provider().await;
    let g = gateway(&idp, &[]).await;
    let erin = g.operator("erin", &["admin"]).await;
    let mut b = Browser::default();
    b.sign_in(&g).await;
    let setting = async |b: &mut Browser, base: &str| b.get(&g, base, "/api/settings/operator-tokens").await.body;
    let first = setting(&mut b, &g.url).await;
    assert_eq!(first["emergency"].as_array().unwrap().len(), 1);
    assert_eq!(first["emergency"][0]["name"], "bootstrap");

    // The first administrator's token is revoked, as a careful team does once everybody has a token of their own.
    let id = first["emergency"][0]["id"].as_str().unwrap().to_string();
    assert!(g.api_as(&erin, "DELETE", &format!("/credentials/{id}"), Value::Null).await.status < 300);
    assert_eq!(setting(&mut b, &g.url).await["emergency"], json!([]));

    // Now the switch is refused, and the answer says why and what to do.
    let off = json!({ "allowed": false });
    let a = b.change(&g, &g.url, "PUT", "/api/settings/operator-tokens", off.clone()).await;
    assert_eq!(a.status, 409, "{}", a.body);
    let said = a.body.to_string();
    assert!(said.contains("There is no emergency token") && said.contains("Issue an emergency token first"), "{said}");
    assert_eq!(setting(&mut b, &g.url).await["allowed"], true);
    assert_eq!(g.api_as(&erin, "GET", "/operators", Value::Null).await.status, 200);

    // A token of the same name cannot be made to stand in for it, and no field of a request marks one.
    assert!(g.api_as(&erin, "POST", "/operators", json!({ "name": "bootstrap", "roles": ["admin"] })).await.status >= 400);
    assert!(g.api_as(&erin, "POST", "/operators", json!({ "name": "spare", "roles": ["admin"], "emergency": true })).await.status >= 400);

    // After a new emergency token is issued, shown once, the switch works.
    let issued = b.change(&g, &g.url, "POST", "/api/settings/operator-tokens/emergency", Value::Null).await;
    assert_eq!(issued.status, 200, "{}", issued.body);
    let token = issued.body["token"].as_str().unwrap().to_string();
    assert!(token.starts_with("kbo_") && issued.body["name"] == "emergency");
    assert_eq!(b.change(&g, &g.url, "PUT", "/api/settings/operator-tokens", off.clone()).await.status, 200);
    assert_eq!(g.api_as(&erin, "GET", "/operators", Value::Null).await.status, 401);
    assert_eq!(g.api_as(&token, "GET", "/operators", Value::Null).await.status, 200);

    // With the switch on, the last emergency token cannot be revoked, by a person signed in or with the token itself.
    let now = setting(&mut b, &g.url).await;
    let id = now["emergency"][0]["id"].as_str().unwrap().to_string();
    let a = b.change(&g, &g.url, "DELETE", &format!("/api/credentials/{id}"), Value::Null).await;
    assert_eq!(a.status, 409, "{}", a.body);
    assert!(a.body.to_string().contains("this is the emergency token"), "{}", a.body);
    assert_eq!(g.api_as(&token, "DELETE", &format!("/credentials/{id}"), Value::Null).await.status, 409);
    assert_eq!(g.api_as(&token, "GET", "/operators", Value::Null).await.status, 200);

    // It can be replaced: the new one works and the old one is revoked in the same step.
    let again = b.change(&g, &g.url, "POST", "/api/settings/operator-tokens/emergency", Value::Null).await;
    let newer = again.body["token"].as_str().unwrap().to_string();
    assert_eq!(again.body["name"], "emergency-2");
    assert_eq!(again.body["replaces"], json!(["emergency"]));
    assert_eq!(g.api_as(&token, "GET", "/operators", Value::Null).await.status, 401);
    assert_eq!(g.api_as(&newer, "GET", "/operators", Value::Null).await.status, 200);
    let kept = setting(&mut b, &g.url).await["emergency"].clone();
    assert_eq!(kept.as_array().unwrap().len(), 1);
    assert_eq!(kept[0]["name"], "emergency-2");

    // Both issues are in the audit log, by the person, and no token is in any record.
    flush(&g.app).await;
    let log = g.api_as(&newer, "GET", "/audit?limit=1000", Value::Null).await.ok();
    let made: Vec<&Value> = log.as_array().unwrap().iter().filter(|r| r["action"] == "emergency.issue").collect();
    assert_eq!(made.len(), 2, "{made:?}");
    assert!(made.iter().all(|r| r["actor"].as_str().unwrap().starts_with("user:")), "{made:?}");
    let all = log.to_string();
    assert!(!all.contains(&token) && !all.contains(&newer) && !all.contains(&erin), "no token is in a record");
}

#[tokio::test]
async fn the_start_setting_takes_operator_tokens_again_and_says_so_in_the_audit_log() {
    let idp = provider().await;
    let g = gateway(&idp, &[]).await;
    let erin = g.operator("erin", &["admin"]).await;
    let mut b = Browser::default();
    b.sign_in(&g).await;
    assert_eq!(b.change(&g, &g.url, "PUT", "/api/settings/operator-tokens", json!({ "allowed": false })).await.status, 200);
    assert_eq!(g.api_as(&erin, "GET", "/operators", Value::Null).await.status, 401);

    // The provider is away and the emergency token is lost. Whoever runs the deployment starts the gateway with the setting.
    let client = ["--oidc-issuers", &idp.url, "--oidc-client-id", "kronborg-console", "--oidc-client-secret", "s3cret-of-the-client"];
    let (two, second) = g.second(&[&client[..], &["--operator-tokens-on"]].concat()).await;
    flush(&two).await;
    for base in [&g.url, &second] {
        assert_eq!(g.http.get(format!("{base}/api/operators")).bearer_auth(&erin).send().await.unwrap().status().as_u16(), 200);
    }
    let turned: Vec<Value> = records(&g, "settings.operator_tokens").await.into_iter().filter(|r| r["actor"] == "gateway").collect();
    assert_eq!(turned.len(), 1, "{turned:?}");
    assert_eq!(turned[0]["detail"], json!({ "allowed": true, "by": "the start setting KRONBORG_OPERATOR_TOKENS_ON" }));

    // While it is set, tokens stay: the switch is refused there and says which setting to remove.
    let a = b.change(&g, &second, "PUT", "/api/settings/operator-tokens", json!({ "allowed": false })).await;
    assert_eq!(a.status, 409, "{}", a.body);
    assert!(a.body.to_string().contains("KRONBORG_OPERATOR_TOKENS_ON"), "{}", a.body);
    assert_eq!(b.get(&g, &second, "/api/settings/operator-tokens").await.body["kept_on_at_start"], true);

    // A start with the setting while tokens are taken anyway writes nothing more.
    let (three, _) = g.second(&[&client[..], &["--operator-tokens-on"]].concat()).await;
    flush(&three).await;
    assert_eq!(records(&g, "settings.operator_tokens").await.into_iter().filter(|r| r["actor"] == "gateway").count(), 1);
}

#[tokio::test]
async fn nobody_is_signed_in_when_the_sign_in_cannot_be_recorded() {
    let idp = provider().await;
    let g = gateway(&idp, &[]).await;
    flush(&g.app).await;
    // The log cannot be written. At its start the gateway may still be building an index on the table, which PostgreSQL
    // does not let a rename cross: the rename is tried until that is over.
    let mut tries = 0;
    while let Err(e) = sqlx::query("ALTER TABLE audit RENAME TO audit_away").execute(&g.app.db.pool).await {
        tries += 1;
        assert!(tries < 50, "the audit table cannot be taken away: {e}");
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    let mut b = Browser::default();
    let a = b.sign_in(&g).await;
    sqlx::query("ALTER TABLE audit_away RENAME TO audit").execute(&g.app.db.pool).await.unwrap();
    assert_eq!(a.location, "/?signin=unreachable", "{}", a.body);
    assert_eq!(b.get(&g, &g.url, "/api/me").await.status, 401, "the browser got no session");
    assert!(g.app.db.sessions_open(0).await.unwrap().is_empty(), "and none is left open in the database");
    assert!(records(&g, "session.create").await.is_empty());
}

#[tokio::test]
async fn an_administrator_ends_all_sessions_of_one_person() {
    let idp = provider().await;
    let g = gateway(&idp, &[]).await;
    let (mut laptop, mut phone) = (Browser::default(), Browser::default());
    laptop.sign_in(&g).await;
    phone.sign_in(&g).await;
    idp.set(|k| k.subject = "erin".into());
    let mut erin = Browser::default();
    erin.sign_in(&g).await;
    let open = g.api("GET", "/sessions", Value::Null).await.ok();
    assert_eq!(open.as_array().unwrap().len(), 3);
    let text = open.to_string();
    assert!(!text.contains(&laptop.cookies[SESSION]) && !text.contains(&laptop.console) && !text.contains("refresh"), "{text}");

    assert_eq!(erin.change(&g, &g.url, "POST", "/api/sessions/end", json!({ "person": "user:dana" })).await.body, json!({ "ended": 2 }));
    assert_eq!(laptop.get(&g, &g.url, "/api/me").await.status, 401);
    assert_eq!(phone.get(&g, &g.url, "/api/me").await.status, 401);
    assert_eq!(erin.get(&g, &g.url, "/api/me").await.status, 200);
    let r = &records(&g, "session.end_all").await[0];
    assert_eq!((&r["actor"], &r["target"], &r["detail"]["sessions"]), (&json!("user:erin"), &json!("user:dana"), &json!(2)));
    // An auditor may not.
    let auditor = g.operator("aud", &["auditor"]).await;
    assert_eq!(g.api_as(&auditor, "POST", "/sessions/end", json!({ "person": "user:erin" })).await.status, 403);
    assert_eq!(g.api_as(&auditor, "GET", "/sessions", Value::Null).await.status, 403);
}

#[tokio::test]
async fn without_a_client_the_gateway_offers_no_provider_sign_in() {
    let idp = provider().await;
    let g = start_with(&["--oidc-issuers", &idp.url]).await;
    let mut b = Browser::default();
    assert_eq!(b.get(&g, &g.url, "/api/session/options").await.body, json!({ "provider": false, "issuer": null, "tokens": true }));
    assert_eq!(b.get(&g, &g.url, "/api/session/start").await.status, 404);
    // And the token sign-in is as it was.
    assert_eq!(b.ask(&g, &g.url, "POST", "/api/session", json!({ "token": ADMIN }), &[]).await.status, 200);
    assert_eq!(
        b.ask(&g, &g.url, "POST", "/api/operators", json!({ "name": "n", "roles": ["auditor"] }), &[("x-kronborg-console", "1")])
            .await
            .status,
        201
    );
}

#[tokio::test]
async fn with_named_role_groups_only_those_groups_give_a_role() {
    // A provider that names groups by an id, as Microsoft Entra ID does.
    let (admins, auditors) = ("4f0c2a9e-0000-4000-8000-000000000001", "91ab77d0-0000-4000-8000-000000000002");
    let idp = provider().await;
    let g = gateway(&idp, &["--role-groups", &format!("admin={admins},auditor={auditors},auditor=second-audit-group")]).await;
    let api = format!("{}/api", g.url);
    let roles = |status: u16, body: &Value| (status, body["roles"].clone());

    // A group that is merely called like a role gives nothing: neither to a bearer token nor at the console.
    idp.set(|k| k.groups = vec!["kronborg-admin".into(), "admin".into(), format!("x{admins}"), admins.to_uppercase()]);
    let r = g.api_as(&idp.bearer(&api), "GET", "/me", Value::Null).await;
    assert_eq!(r.status, 401, "{}", r.body);
    let mut b = Browser::default();
    assert_eq!(b.sign_in(&g).await.location, "/?signin=no-role");

    // The named group does, for both.
    idp.set(|k| k.groups = vec![admins.into(), "sales".into()]);
    let r = g.api_as(&idp.bearer(&api), "GET", "/me", Value::Null).await;
    assert_eq!(roles(r.status, &r.body), (200, json!(["admin"])));
    let mut b = Browser::default();
    assert_eq!(b.sign_in(&g).await.location, "/#/approvals");
    let me = b.get(&g, &g.url, "/api/me").await;
    assert_eq!(roles(me.status, &me.body), (200, json!(["admin"])));

    // Two groups of one role give it once, and a renewal reads the named groups as well.
    idp.set(|k| k.groups = vec![auditors.into(), "second-audit-group".into()]);
    let r = g.api_as(&idp.bearer(&api), "GET", "/me", Value::Null).await;
    assert_eq!(roles(r.status, &r.body), (200, json!(["auditor"])));
    due(&g).await;
    assert_eq!(b.get(&g, &g.url, "/api/me").await.body["roles"], json!(["auditor"]));
    idp.set(|k| k.groups = vec!["kronborg-auditor".into()]);
    due(&g).await;
    assert_eq!(b.get(&g, &g.url, "/api/me").await.status, 401);
}

#[tokio::test]
async fn without_named_role_groups_the_prefix_names_them() {
    let idp = provider().await;
    let g = gateway(&idp, &["--role-group-prefix", "gw-"]).await;
    let api = format!("{}/api", g.url);
    idp.set(|k| k.groups = vec!["gw-reviewer".into(), "kronborg-admin".into()]);
    let r = g.api_as(&idp.bearer(&api), "GET", "/me", Value::Null).await;
    assert_eq!((r.status, &r.body["roles"]), (200, &json!(["reviewer"])));
    let mut b = Browser::default();
    assert_eq!(b.sign_in(&g).await.location, "/#/approvals");
    assert_eq!(b.get(&g, &g.url, "/api/me").await.body["roles"], json!(["reviewer"]));
}

#[tokio::test]
async fn the_providers_name_is_shown_and_nothing_goes_by_it() {
    let idp = provider().await;
    let g = gateway(&idp, &[]).await;
    // Without a name from the provider there is none to show.
    let mut plain = Browser::default();
    plain.sign_in(&g).await;
    assert_eq!(plain.get(&g, &g.url, "/api/me").await.body["name"], Value::Null);

    // A name that tries to look like somebody else by a second line. One that begins like a label is not
    // taken at all: the test of kept names has that.
    idp.set(|k| k.name = Some("erin of\noperator:bootstrap".into()));
    let mut b = Browser::default();
    b.sign_in(&g).await;
    let me = b.get(&g, &g.url, "/api/me").await.body;
    assert_eq!(
        (&me["name"], &me["label"]),
        (&json!("erin ofoperator:bootstrap"), &json!("user:dana")),
        "one line, and the label is the person's own"
    );
    assert_eq!(b.change(&g, &g.url, "POST", "/api/operators", json!({ "name": "made", "roles": ["auditor"] })).await.status, 201);
    let all = g.audit("limit=1000").await;
    assert!(all.iter().filter(|r| r["action"] == "operator.create" || r["action"] == "session.create").all(|r| r["actor"] == "user:dana"));
    assert!(!json!(all).to_string().contains("erin"), "the name is in no record");
    let open = g.api("GET", "/sessions", Value::Null).await.ok();
    assert!(open.as_array().unwrap().iter().all(|s| s["person"] == "user:dana"));
    assert!(open.as_array().unwrap().iter().any(|s| s["name"] == "erin ofoperator:bootstrap"));
    // Sessions are ended by the person, not by the shown name.
    assert_eq!(g.api("POST", "/sessions/end", json!({ "person": "user:erin" })).await.ok()["ended"], 0);
    assert_eq!(b.get(&g, &g.url, "/api/me").await.status, 200);
}

#[tokio::test]
async fn a_name_is_kept_for_display_after_the_session_and_can_be_forgotten_at_once() {
    let idp = provider().await;
    let g = gateway(&idp, &[]).await;
    let names = |r: Value| r["names"].clone();
    idp.set(|k| k.name = Some("Dana Example".into()));
    let mut dana = Browser::default();
    dana.sign_in(&g).await;
    // Somebody the provider gives no name has none.
    idp.set(|k| (k.subject, k.name) = ("erin".into(), None));
    Browser::default().sign_in(&g).await;
    assert_eq!(names(g.api("GET", "/people", Value::Null).await.ok()), json!({ "user:dana": "Dana Example" }));

    // Her sessions end, and the pages still know what to call her.
    assert_eq!(g.api("POST", "/sessions/end", json!({ "person": "user:dana" })).await.ok()["ended"], 1);
    assert_eq!(dana.get(&g, &g.url, "/api/me").await.status, 401);
    let auditor = g.operator("aud", &["auditor"]).await;
    assert_eq!(names(g.api_as(&auditor, "GET", "/people", Value::Null).await.ok()), json!({ "user:dana": "Dana Example" }));
    assert_eq!(
        g.http.get(format!("{}/api/people", g.url)).send().await.unwrap().status().as_u16(),
        401,
        "nobody reads names without signing in"
    );

    // The newest name counts, and a renewal says she is still here.
    idp.set(|k| (k.subject, k.name) = ("dana".into(), Some("Dana E. Example".into())));
    dana.sign_in(&g).await;
    assert_eq!(names(g.api("GET", "/people", Value::Null).await.ok()), json!({ "user:dana": "Dana E. Example" }));
    let db = pool(&g).await;
    let long_ago = 91 * 86_400;
    sqlx::query("UPDATE people SET seen = seen - $1").bind(long_ago).execute(&db).await.unwrap();
    assert_eq!(names(g.api("GET", "/people", Value::Null).await.ok()), json!({}), "after 90 days the subject stands alone");
    due(&g).await;
    assert_eq!(dana.get(&g, &g.url, "/api/me").await.status, 200);
    assert_eq!(names(g.api("GET", "/people", Value::Null).await.ok()), json!({ "user:dana": "Dana E. Example" }));
    // What is past its time is removed, not only left out.
    sqlx::query("UPDATE people SET seen = seen - $1").bind(long_ago).execute(&db).await.unwrap();
    kronborg::signin::sweep(&g.app).await;
    let left: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM people").fetch_one(&db).await.unwrap();
    assert_eq!(left, 0);

    // An administrator forgets one person at once: the name is gone from the list and from her open session.
    dana.sign_in(&g).await;
    assert_eq!(dana.get(&g, &g.url, "/api/me").await.body["name"], "Dana E. Example");
    assert_eq!(g.api_as(&auditor, "POST", "/people/forget", json!({ "person": "user:dana" })).await.status, 403);
    assert_eq!(g.api("POST", "/people/forget", json!({ "person": "user:dana" })).await.ok(), json!({ "forgotten": true }));
    assert_eq!(names(g.api("GET", "/people", Value::Null).await.ok()), json!({}));
    assert_eq!(dana.get(&g, &g.url, "/api/me").await.body["name"], Value::Null);
    assert!(g.api("GET", "/sessions", Value::Null).await.ok().as_array().unwrap().iter().all(|s| s["name"] == ""));
    // Whoever nothing is kept for is not recorded: a name typed in place of the label reaches no record.
    for not_kept in ["user:dana", "Dana E. Example", "  Erin Example ", &"x".repeat(5_000)] {
        assert_eq!(g.api("POST", "/people/forget", json!({ "person": not_kept })).await.status, 404, "{not_kept}");
    }
    let r = &records(&g, "person.forget").await;
    assert_eq!(
        (r.len(), &r[0]["actor"], &r[0]["target"], &r[0]["detail"]),
        (1, &json!("operator:bootstrap"), &json!("user:dana"), &json!({})),
        "{r:?}"
    );
    // A name that reads like one of the gateway's labels is not taken: the subject stands alone.
    idp.set(|k| (k.subject, k.name) = ("vic".into(), Some("operator:bootstrap".into())));
    let mut vic = Browser::default();
    vic.sign_in(&g).await;
    assert_eq!(vic.get(&g, &g.url, "/api/me").await.body["name"], Value::Null);
    assert_eq!(names(g.api("GET", "/people", Value::Null).await.ok()), json!({}));
    // No record, of this or of anything else, holds a name.
    assert!(!json!(g.audit("limit=1000").await).to_string().contains("Example"));
}
