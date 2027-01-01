//! Each caller's own identity at the API: token exchange, RFC 8693.
//!
//! The stand-ins here are an API that writes down the `Authorization` header of every request, and a
//! token endpoint that writes down every exchange it is asked for.

mod common;
use axum::extract::{Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::IntoResponse;
use axum::routing::{delete, get, post};
use axum::{Form, Json, Router};
use base64::Engine;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use common::*;
use serde_json::{Value, json};
use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

const CLIENT: &str = "kronborg-gateway";
const SECRET: &str = "client-secret-9f3b7c1d";

#[derive(Clone, Default)]
struct Seen {
    /// `(Authorization header, the "expect" argument)` of every request that reached the API.
    api: Arc<Mutex<Vec<(String, String)>>>,
    /// Everything else that such a request carried: its address and every header.
    carried: Arc<Mutex<Vec<String>>>,
    /// The form of every exchange, with the `Authorization` header under the name `authorization`.
    exchanges: Arc<Mutex<Vec<HashMap<String, String>>>>,
    /// What the token endpoint answers in place of a token.
    answer: Arc<Mutex<Option<(u16, Value)>>>,
    /// The status the API answers with in place of 200.
    api_status: Arc<AtomicU64>,
    /// Requests to the address that the token endpoint redirects to, which nothing may follow.
    elsewhere: Arc<AtomicU64>,
    issued: Arc<AtomicU64>,
}

/// The claims of a token, unverified.
fn claims(token: &str) -> Value {
    let payload = token.split('.').nth(1).unwrap_or_default();
    URL_SAFE_NO_PAD.decode(payload).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default()
}

/// A token as the stand-in identity provider issues it for the API: it names `up-<person>`.
fn for_the_api(sub: &str, n: u64) -> String {
    let part = |v: Value| URL_SAFE_NO_PAD.encode(v.to_string());
    format!("{}.{}.made-by-the-stand-in", part(json!({ "alg": "none" })), part(json!({ "sub": format!("up-{sub}"), "n": n })))
}

async fn token_endpoint(State(seen): State<Seen>, headers: HeaderMap, Form(mut form): Form<HashMap<String, String>>) -> impl IntoResponse {
    let basic = headers.get("authorization").and_then(|v| v.to_str().ok()).unwrap_or_default().to_string();
    form.insert("authorization".into(), basic.clone());
    let subject = claims(form.get("subject_token").map(String::as_str).unwrap_or_default());
    seen.exchanges.lock().unwrap().push(form);
    if let Some((status, body)) = seen.answer.lock().unwrap().clone() {
        let mut res = (StatusCode::from_u16(status).unwrap(), Json(body)).into_response();
        if (300..400).contains(&status) {
            res.headers_mut().insert("location", "/elsewhere".parse().unwrap());
        }
        return res;
    }
    if basic != format!("Basic {}", STANDARD.encode(format!("{CLIENT}:{SECRET}"))) {
        return (StatusCode::UNAUTHORIZED, Json(json!({ "error": "invalid_client" }))).into_response();
    }
    let n = seen.issued.fetch_add(1, Ordering::SeqCst);
    let token = for_the_api(subject["sub"].as_str().unwrap_or("nobody"), n);
    Json(json!({ "access_token": token, "issued_token_type": "urn:ietf:params:oauth:token-type:access_token",
                 "token_type": "Bearer", "expires_in": 300 }))
    .into_response()
}

async fn whoami(
    State(seen): State<Seen>,
    uri: axum::http::Uri,
    headers: HeaderMap,
    Query(q): Query<HashMap<String, String>>,
) -> impl IntoResponse {
    let auth = headers.get("authorization").and_then(|v| v.to_str().ok()).unwrap_or_default().to_string();
    let all: Vec<String> = headers.iter().map(|(k, v)| format!("{k}: {}", String::from_utf8_lossy(v.as_bytes()))).collect();
    seen.carried.lock().unwrap().push(format!("{uri}\n{}", all.join("\n")));
    let who = claims(auth.trim_start_matches("Bearer "))["sub"].clone();
    seen.api.lock().unwrap().push((auth, q.get("expect").cloned().unwrap_or_default()));
    let status = StatusCode::from_u16(seen.api_status.load(Ordering::SeqCst) as u16).unwrap();
    (status, Json(json!({ "you_are": who })))
}

fn spec() -> Value {
    let ok = json!({ "200": { "description": "ok" } });
    json!({ "openapi": "3.0.3", "info": { "title": "Who", "version": "1" }, "paths": {
        "/whoami": { "get": { "operationId": "whoami", "summary": "Says who the API sees", "responses": ok,
            "parameters": [{ "name": "expect", "in": "query", "schema": { "type": "string" } }] } },
        "/things/{id}": { "delete": { "operationId": "deleteThing", "summary": "Deletes a thing", "responses": ok,
            "parameters": [{ "name": "id", "in": "path", "required": true, "schema": { "type": "string" } }] } },
        "/things/{id}/archive": { "post": { "operationId": "archiveThing", "summary": "Archives a thing", "responses": ok,
            "description": "Puts a thing away. It can be restored.",
            "x-effect": { "state": "change", "idempotent": true, "undo": { "by": "restore", "operationId": "restoreThing", "within": "P1D" } },
            "parameters": [{ "name": "id", "in": "path", "required": true, "schema": { "type": "string" } }] } },
        "/things/{id}/restore": { "post": { "operationId": "restoreThing", "summary": "Restores a thing", "responses": ok,
            "description": "Brings an archived thing back.",
            "x-effect": { "state": "change", "idempotent": true, "undo": { "by": "restore", "operationId": "archiveThing" } },
            "parameters": [{ "name": "id", "in": "path", "required": true, "schema": { "type": "string" } }] } } } })
}

/// The API and the token endpoint, and a place that nothing may ask.
async fn stand_ins() -> (Seen, String) {
    let seen = Seen::default();
    seen.api_status.store(200, Ordering::SeqCst);
    let elsewhere = seen.elsewhere.clone();
    let r = Router::new()
        .route("/whoami", get(whoami))
        .route("/things/{id}", delete(whoami))
        .route("/things/{id}/archive", post(whoami))
        .route("/things/{id}/restore", post(whoami))
        .route("/token", post(token_endpoint))
        .route(
            "/elsewhere",
            post(move || {
                elsewhere.fetch_add(1, Ordering::SeqCst);
                async { "no" }
            }),
        )
        .with_state(seen.clone());
    (seen, serve(r).await)
}

fn exchange_at(base: &str) -> Value {
    json!({ "mode": "token_exchange", "token_url": format!("{base}/token"), "client_id": CLIENT,
            "audience": "who-api", "scope": "things.read" })
}

/// The service "who" with token exchange, live, on the server "ops", which every signed-in person
/// and the agent "bot" may use. Returns the service's id, the agent's key and the agent's id.
async fn ready(g: &Gateway, base: &str, server: Value) -> (String, String, String) {
    let new = json!({ "slug": "who", "name": "Who", "spec": spec().to_string(), "base_url": base });
    let v = g.api("POST", "/services", new).await.ok();
    let (svc, rev) = (v["id"].as_str().unwrap().to_string(), v["revision"].as_str().unwrap().to_string());
    g.api("PUT", &format!("/services/{svc}/credential"), json!({ "identity": exchange_at(base), "secret": SECRET })).await.ok();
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

fn person(idp: &Issuer, g: &Gateway, sub: &str, more: Value) -> String {
    let mut c = json!({ "aud": format!("{}/mcp/ops", g.url), "sub": sub });
    for (k, v) in more.as_object().unwrap() {
        c[k] = v.clone();
    }
    idp.token(c)
}

async fn tool(g: &Gateway, token: &str, name: &str, args: Value) -> Value {
    g.call(token, name, args).await
}

#[tokio::test]
async fn two_people_are_two_identities_at_the_api() {
    let idp = issuer().await;
    let g = start_with(&["--oidc-issuers", &idp.url]).await;
    let (seen, base) = stand_ins().await;
    ready(&g, &base, json!({})).await;
    let (alice, bob) = (person(&idp, &g, "alice", json!({})), person(&idp, &g, "bob", json!({})));

    let a = tool(&g, &alice, "who_whoami", json!({})).await;
    let b = tool(&g, &bob, "who_whoami", json!({})).await;
    assert_eq!(a["structuredContent"]["you_are"], "up-alice", "{a}");
    assert_eq!(b["structuredContent"]["you_are"], "up-bob", "{b}");

    // What the token endpoint was asked, and how.
    let asked = seen.exchanges.lock().unwrap().clone();
    assert_eq!(asked.len(), 2);
    assert_eq!(asked[0]["grant_type"], "urn:ietf:params:oauth:grant-type:token-exchange");
    assert_eq!(asked[0]["subject_token"], alice);
    assert_eq!(asked[1]["subject_token"], bob);
    assert_eq!(asked[0]["subject_token_type"], "urn:ietf:params:oauth:token-type:access_token");
    assert_eq!(asked[0]["requested_token_type"], "urn:ietf:params:oauth:token-type:access_token");
    assert_eq!((asked[0]["audience"].as_str(), asked[0]["scope"].as_str()), ("who-api", "things.read"));
    assert_eq!(asked[0]["authorization"], format!("Basic {}", STANDARD.encode(format!("{CLIENT}:{SECRET}"))));

    // The API got the exchanged tokens and never a caller's own token, nor the client secret.
    let api = seen.api.lock().unwrap().clone();
    assert_eq!(api.len(), 2);
    for (auth, _) in &api {
        assert!(auth.starts_with("Bearer ") && auth.ends_with(".made-by-the-stand-in"), "{auth}");
    }
    for request in seen.carried.lock().unwrap().iter() {
        for secret in [alice.as_str(), bob.as_str(), SECRET] {
            assert!(!request.contains(secret), "the API was sent {secret}:\n{request}");
        }
        assert_eq!(request.matches("made-by-the-stand-in").count(), 1, "the exchanged token is sent once:\n{request}");
    }

    // A second call of the same person with the same token asks nobody again. A new token of hers does.
    tool(&g, &alice, "who_whoami", json!({})).await;
    assert_eq!(seen.exchanges.lock().unwrap().len(), 2);
    let again = person(&idp, &g, "alice", json!({ "jti": "another" }));
    tool(&g, &again, "who_whoami", json!({})).await;
    assert_eq!(seen.exchanges.lock().unwrap().len(), 3);

    // The record names the mode and who the API saw, and holds no token.
    let records = g.audit("kind=call").await;
    let first = records.iter().find(|r| r["detail"]["identity"]["subject"] == "bob").expect("bob's call is on record");
    assert_eq!(first["outcome"], "ok");
    assert_eq!(
        first["detail"]["identity"],
        json!({ "mode": "token_exchange", "issuer": idp.url, "subject": "bob", "upstream_subject": "up-bob" })
    );
    let all = serde_json::to_string(&g.audit("").await).unwrap();
    for secret in [alice.as_str(), bob.as_str(), SECRET, "made-by-the-stand-in"] {
        assert!(!all.contains(secret), "the audit log holds {secret}");
    }
}

#[tokio::test]
async fn nothing_secret_is_stored_or_shown() {
    let idp = issuer().await;
    let g = start_with(&["--oidc-issuers", &idp.url]).await;
    let (_seen, base) = stand_ins().await;
    let (svc, _, _) = ready(&g, &base, json!({})).await;
    let alice = person(&idp, &g, "alice", json!({}));
    tool(&g, &alice, "who_whoami", json!({})).await;
    flush(&g.app).await;

    // Every answer of the management API that shows the service or its credential.
    let rev = g.api("GET", &format!("/services/{svc}"), Value::Null).await.ok();
    let shown = [
        g.api("GET", "/services", Value::Null).await.ok().to_string(),
        rev.to_string(),
        g.api("GET", &format!("/revisions/{}", rev["live_revision"].as_str().unwrap()), Value::Null).await.ok().to_string(),
        g.api("GET", "/audit", Value::Null).await.ok().to_string(),
        g.http.get(format!("{}/metrics", g.url)).send().await.unwrap().text().await.unwrap(),
    ];
    for page in &shown {
        for secret in [alice.as_str(), SECRET, "made-by-the-stand-in"] {
            assert!(!page.contains(secret), "an answer holds {secret}: {}", &page[..page.len().min(300)]);
        }
    }

    // The database. On SQLite the whole file is read; on PostgreSQL the tables that could hold it.
    if g.db.starts_with("sqlite:") {
        let path = g.db.trim_start_matches("sqlite://").trim_start_matches("sqlite:").split('?').next().unwrap().to_string();
        let mut bytes = std::fs::read(&path).unwrap();
        for extra in ["-wal", "-journal"] {
            bytes.extend(std::fs::read(format!("{path}{extra}")).unwrap_or_default());
        }
        let has = |needle: &str| bytes.windows(needle.len()).any(|w| w == needle.as_bytes());
        assert!(has("token_exchange"), "the test reads the file that the gateway writes");
        for secret in [alice.as_str(), SECRET, "made-by-the-stand-in"] {
            assert!(!has(secret), "the database holds {secret}");
        }
    }
}

#[tokio::test]
async fn a_token_of_another_issuer_goes_nowhere() {
    let (one, two) = (issuer().await, issuer().await);
    let both = format!("{},{}", one.url, two.url);
    let g = start_with(&["--oidc-issuers", &both]).await;
    let (seen, base) = stand_ins().await;

    // With two trusted issuers the service has to say whose tokens it exchanges.
    let new = json!({ "slug": "who", "name": "Who", "spec": spec().to_string(), "base_url": base });
    let v = g.api("POST", "/services", new).await.ok();
    let (svc, rev) = (v["id"].as_str().unwrap().to_string(), v["revision"].as_str().unwrap().to_string());
    let put = format!("/services/{svc}/credential");
    let r = g.api("PUT", &put, json!({ "identity": exchange_at(&base), "secret": SECRET })).await;
    assert_eq!(r.status, 400, "{}", r.body);
    assert!(r.body.to_string().contains("More than one issuer is trusted"), "{}", r.body);
    let mut identity = exchange_at(&base);
    identity["issuer"] = "https://unknown.example".into();
    let r = g.api("PUT", &put, json!({ "identity": identity, "secret": SECRET })).await;
    assert!(r.status == 400 && r.body.to_string().contains("not among the trusted ones"), "{}", r.body);
    identity["issuer"] = one.url.clone().into();
    g.api("PUT", &put, json!({ "identity": identity, "secret": SECRET })).await.ok();
    g.approve(&rev).await.ok();
    let access = json!([{ "subject": "authenticated", "max_risk": "destructive", "skip_confirmation": true }]);
    let server = json!({ "slug": "ops", "name": "Ops", "members": [{ "service_id": svc }], "confirm_by": "client", "access": access });
    g.api("POST", "/servers", server).await.ok();

    // The same subject at the two issuers is two people, and only one of them is let through.
    let right = person(&one, &g, "alice", json!({}));
    let wrong = person(&two, &g, "alice", json!({}));
    let r = tool(&g, &wrong, "who_whoami", json!({})).await;
    assert_eq!(r["isError"], true, "{r}");
    assert!(text(&r).contains("another identity provider"), "{r}");
    assert!(!text(&r).contains(&two.url) && !text(&r).contains(&one.url), "the answer names no issuer: {r}");
    assert_eq!(seen.exchanges.lock().unwrap().len(), 0, "the token was sent to the token endpoint");
    assert_eq!(seen.api.lock().unwrap().len(), 0);

    let r = tool(&g, &right, "who_whoami", json!({})).await;
    assert_eq!(r["structuredContent"]["you_are"], "up-alice", "{r}");
    // The other alice still gets nothing, also now that a token for "alice" is kept.
    let r = tool(&g, &wrong, "who_whoami", json!({})).await;
    assert_eq!(r["isError"], true, "{r}");
    assert_eq!(seen.exchanges.lock().unwrap().len(), 1);
    assert_eq!(seen.api.lock().unwrap().len(), 1);

    flush(&g.app).await;
    let refused = g.audit("outcome=identity_refused").await;
    assert_eq!(refused.len(), 2, "{refused:?}");
    assert_eq!(refused[0]["detail"]["identity"], json!({ "mode": "token_exchange" }));
}

/// What an identity provider says about a refusal is text from outside. It is shown cut and quoted,
/// and without anything that is a token or a secret or has the shape of one, also where the provider
/// repeats what it was sent.
#[tokio::test]
async fn the_identity_providers_words_carry_no_token() {
    let idp = issuer().await;
    let g = start_with(&["--oidc-issuers", &idp.url]).await;
    let (seen, base) = stand_ins().await;
    ready(&g, &base, json!({})).await;
    let alice = person(&idp, &g, "alice", json!({}));
    let another = for_the_api("somebody", 99).replace("made-by-the-stand-in", "c2lnbmF0dXJlLW9mLWFub3RoZXItdG9rZW4");
    let opaque = "9f8e7d6c5b4a39281706f5e4d3c2b1a09f8e7d6c5b4a3928";
    // A key of a kind the gateway knows by its shape, too short to be caught as a long run. It is the example key of AWS's own documents.
    let short = "AKIAIOSFODNN7EXAMPLE";
    let sent = STANDARD.encode(format!("{CLIENT}:{SECRET}"));
    let long = format!(
        "The token {alice} is not allowed here.\nClient secret {SECRET} or header {sent} or token {another} or key {opaque} or {short} \"quoted\" {}",
        "and more words ".repeat(200)
    );
    // The error code is a word. One that carries a token, and one that is a long text of short words, are not passed on.
    let code = format!("invalid_grant {alice} {}", "x".repeat(500));
    let wordy = format!("invalid_grant {}", "and \"more\"\n".repeat(300));
    for (error, outcome, so_far) in
        [(code.as_str(), "identity_refused", 1), (wordy.as_str(), "identity_refused", 2), ("invalid_client", "misconfigured", 1)]
    {
        *seen.answer.lock().unwrap() = Some((400, json!({ "error": error, "error_description": long })));
        let r = tool(&g, &alice, "who_whoami", json!({})).await;
        assert_eq!(r["isError"], true, "{r}");
        flush(&g.app).await;
        let records = g.audit(&format!("outcome={outcome}")).await;
        assert_eq!(records.len(), so_far, "{outcome}: {records:?}");
        assert!(text(&r).chars().count() < 700, "the whole message is short: {r}");
        assert!(!text(&r).contains("and \"more\""), "the error code is passed on as it came: {r}");
        for shown in [r.to_string(), Value::from(records).to_string()] {
            for secret in [alice.as_str(), SECRET, sent.as_str(), another.as_str(), opaque, short] {
                assert!(!shown.contains(secret), "{outcome}: {secret} is shown:\n{shown}");
            }
            // Not in pieces either: no part of the caller's token, and no long run of anything.
            for part in alice.split('.') {
                assert!(!shown.contains(part), "{outcome}: a part of the caller's token is shown:\n{shown}");
            }
            assert!(!shown.contains(&"x".repeat(61)), "{outcome}: the error code is not cut:\n{shown}");
        }
        // The words are there, as a quoted value of 300 characters at most, on one line.
        let said = text(&r);
        assert!(said.contains("The token [redacted] is not allowed here. Client secret [redacted]"), "{said}");
        assert!(said.contains("'quoted'"), "{said}");
        let quoted = said.split('"').nth(1).expect("the provider's words are quoted");
        assert!(quoted.chars().count() <= 300 && quoted.chars().count() > 200, "{} characters: {said}", quoted.chars().count());
        assert!(!quoted.contains('\n'), "{said}");
    }
    assert_eq!(seen.api.lock().unwrap().len(), 0);
}

/// A call that waits for an approver runs later, in a request of its caller. It runs as that caller, with
/// the token the caller holds then, and an approval given to one person runs nothing for another.
#[tokio::test]
async fn a_held_call_runs_as_its_caller_when_it_runs() {
    let idp = issuer().await;
    let g = start_with(&["--oidc-issuers", &idp.url]).await;
    let (seen, base) = stand_ins().await;
    ready(
        &g,
        &base,
        json!({ "confirm_by": "inbox", "approval_wait_seconds": 0,
        "access": [{ "subject": "authenticated", "max_risk": "destructive" }] }),
    )
    .await;
    let dana = g.operator("dana", &["approver"]).await;
    let (alice, bob) = (person(&idp, &g, "alice", json!({})), person(&idp, &g, "bob", json!({})));

    let r = tool(&g, &alice, "who_deleteThing", json!({ "id": "7" })).await;
    assert_eq!(r["structuredContent"]["status"], "waiting_for_approval", "{r}");
    // Nothing is exchanged for a call that may never run.
    assert_eq!(seen.exchanges.lock().unwrap().len(), 0);
    let waiting = g.api("GET", "/approvals", Value::Null).await.ok();
    let id = waiting["waiting"][0]["id"].as_str().expect("one request waits").to_string();
    g.api_as(&dana, "POST", &format!("/approvals/{id}/approve"), json!({ "note": "go ahead" })).await.ok();

    // Bob asks for the same thing. Alice's approval is not his, and nothing runs as her.
    let r = tool(&g, &bob, "who_deleteThing", json!({ "id": "7" })).await;
    assert_eq!(r["structuredContent"]["status"], "waiting_for_approval", "{r}");
    assert_eq!((seen.exchanges.lock().unwrap().len(), seen.api.lock().unwrap().len()), (0, 0));

    // Alice comes back with the token she holds now. That one is exchanged, and the API sees her.
    let now = person(&idp, &g, "alice", json!({ "jti": "later" }));
    let r = tool(&g, &now, "who_deleteThing", json!({ "id": "7" })).await;
    assert_eq!(r["structuredContent"]["you_are"], "up-alice", "{r}");
    let asked = seen.exchanges.lock().unwrap().clone();
    assert_eq!(asked.len(), 1);
    assert_eq!(asked[0]["subject_token"], now);
    assert_eq!(seen.api.lock().unwrap().len(), 1);

    flush(&g.app).await;
    let ran = g.audit("kind=call&outcome=ok").await;
    assert_eq!(ran.len(), 1, "{ran:?}");
    assert_eq!(ran[0]["detail"]["identity"]["subject"], "alice");
    assert_eq!(ran[0]["detail"]["identity"]["upstream_subject"], "up-alice");
    assert!(ran[0].to_string().contains("operator:dana"), "the record names who approved: {}", ran[0]);
}

#[tokio::test]
async fn an_agents_key_has_no_person() {
    let idp = issuer().await;
    let g = start_with(&["--oidc-issuers", &idp.url]).await;
    let (seen, base) = stand_ins().await;
    // The server asks an approver for what is destructive. A call that cannot be sent is not held for one.
    let (_, key, agent) = ready(
        &g,
        &base,
        json!({ "confirm_by": "inbox", "approval_wait_seconds": 0,
        "access": [{ "subject": "authenticated", "max_risk": "destructive" }] }),
    )
    .await;
    // The agent's own rule, without the skip.
    let mut s = g.api("GET", "/servers/ops", Value::Null).await.ok();
    s["access"].as_array_mut().unwrap().push(json!({ "subject": format!("agent:{agent}"), "max_risk": "destructive" }));
    g.api("PUT", "/servers/ops", s).await.ok();

    for (name, args) in [("who_whoami", json!({})), ("who_deleteThing", json!({ "id": "7" }))] {
        let r = tool(&g, &key, name, args).await;
        assert_eq!(r["isError"], true, "{r}");
        assert!(text(&r).contains("no person behind it"), "{r}");
    }
    assert_eq!(seen.exchanges.lock().unwrap().len(), 0);
    assert_eq!(seen.api.lock().unwrap().len(), 0);
    flush(&g.app).await;
    assert_eq!(g.audit("outcome=no_person").await.len(), 2);
    let waiting = g.api("GET", "/approvals", Value::Null).await.ok();
    assert_eq!(waiting["waiting"].as_array().map(Vec::len), Some(0), "{waiting}");

    // A person's destructive call is held, as on any server.
    let alice = person(&idp, &g, "alice", json!({}));
    let r = tool(&g, &alice, "who_deleteThing", json!({ "id": "7" })).await;
    assert_eq!(r["structuredContent"]["status"], "waiting_for_approval", "{r}");
    assert_eq!(seen.api.lock().unwrap().len(), 0);
}

#[tokio::test]
async fn what_the_identity_provider_refuses_is_not_sent() {
    let idp = issuer().await;
    let g = start_with(&["--oidc-issuers", &idp.url]).await;
    let (seen, base) = stand_ins().await;
    ready(&g, &base, json!({})).await;
    let mut n = 0;
    let mut fresh = || {
        n += 1;
        person(&idp, &g, "alice", json!({ "jti": n }))
    };

    let cases = [
        (
            400,
            json!({ "error": "invalid_grant", "error_description": "Client is not within the token audience" }),
            "identity_refused",
            "invalid_grant",
        ),
        (403, json!({ "error": "access_denied" }), "identity_refused", "access_denied"),
        (200, json!({ "access_token": "x.y.z", "token_type": "mac" }), "identity_refused", "not a bearer token"),
        (200, json!({ "token_type": "Bearer" }), "identity_refused", "HTTP 200"),
        (307, json!({}), "identity_refused", "HTTP 307"),
        (401, json!({ "error": "invalid_client" }), "misconfigured", "refused the gateway as a client (invalid_client)"),
        // Keycloak 26.4 answers an audience it does not know in these words.
        (
            400,
            json!({ "error": "invalid_client", "error_description": "Audience not found" }),
            "misconfigured",
            "invalid_client: \"Audience not found\"",
        ),
        (503, json!({}), "identity_unavailable", "Try again shortly"),
        (429, json!({}), "identity_unavailable", "Try again shortly"),
    ];
    for (status, body, outcome, says) in &cases {
        *seen.answer.lock().unwrap() = Some((*status, body.clone()));
        let r = tool(&g, &fresh(), "who_whoami", json!({})).await;
        assert_eq!(r["isError"], true, "{status}: {r}");
        assert!(text(&r).contains(says), "{status}: {r}");
        let last = g.audit("kind=call").await;
        assert_eq!(last[0]["outcome"], *outcome, "{status}: {}", last[0]);
    }
    assert_eq!(seen.api.lock().unwrap().len(), 0, "a call went to the API without an exchanged token");
    assert_eq!(seen.elsewhere.load(Ordering::SeqCst), 0, "a redirect of the token endpoint was followed");
    assert_eq!(seen.exchanges.lock().unwrap().len(), cases.len());

    // Refusals of the identity provider are no failures of the service: its calls are not paused.
    *seen.answer.lock().unwrap() = None;
    let r = tool(&g, &fresh(), "who_whoami", json!({})).await;
    assert_eq!(r["structuredContent"]["you_are"], "up-alice", "{r}");
}

#[tokio::test]
async fn a_token_the_api_refuses_is_asked_for_again() {
    let idp = issuer().await;
    let g = start_with(&["--oidc-issuers", &idp.url]).await;
    let (seen, base) = stand_ins().await;
    ready(&g, &base, json!({})).await;
    let alice = person(&idp, &g, "alice", json!({}));
    tool(&g, &alice, "who_whoami", json!({})).await;
    seen.api_status.store(401, Ordering::SeqCst);
    let r = tool(&g, &alice, "who_whoami", json!({})).await;
    assert_eq!(r["isError"], true, "{r}");
    assert_eq!(seen.exchanges.lock().unwrap().len(), 1, "the kept token was used for the call that the API refused");
    seen.api_status.store(200, Ordering::SeqCst);
    tool(&g, &alice, "who_whoami", json!({})).await;
    assert_eq!(seen.exchanges.lock().unwrap().len(), 2);
    let api = seen.api.lock().unwrap().clone();
    assert_ne!(api[1].0, api[2].0, "the refused token was sent again");
}

/// Two people at once, through two replicas. Each call says who it expects to be seen as, and the
/// API writes down who it saw.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn under_load_nobody_is_seen_as_somebody_else() {
    let idp = issuer().await;
    let g = start_with(&["--oidc-issuers", &idp.url]).await;
    let (seen, base) = stand_ins().await;
    ready(&g, &base, json!({ "rate_per_minute": 100000 })).await;
    let (_two, second) = g.second(&["--oidc-issuers", &idp.url]).await;
    let g = Arc::new(g);
    let mut work = vec![];
    for i in 0..120u32 {
        let who = ["alice", "bob"][(i % 2) as usize];
        // Every third call comes with a token of its own, so that kept and fresh tokens mix.
        let token = person(&idp, &g, who, if i % 3 == 0 { json!({ "jti": i }) } else { json!({}) });
        let (g, base) = (g.clone(), if i % 4 < 2 { g.url.clone() } else { second.clone() });
        work.push(tokio::spawn(async move {
            let params = json!({ "name": "who_whoami", "arguments": { "expect": who } });
            let r = g.rpc_to(&base, &token, "tools/call", params).await.ok();
            (who, r["result"]["structuredContent"]["you_are"].as_str().unwrap_or_default().to_string())
        }));
    }
    for w in work {
        let (who, saw) = w.await.unwrap();
        assert_eq!(saw, format!("up-{who}"));
    }
    let api = seen.api.lock().unwrap().clone();
    assert_eq!(api.len(), 120);
    for (auth, expect) in &api {
        assert_eq!(claims(auth.trim_start_matches("Bearer "))["sub"], format!("up-{expect}"), "a call carried another person's token");
    }
}

#[tokio::test]
async fn the_setting_is_checked() {
    let idp = issuer().await;
    let g = start_with(&["--oidc-issuers", &idp.url]).await;
    let (_seen, base) = stand_ins().await;
    let new = json!({ "slug": "who", "name": "Who", "spec": spec().to_string(), "base_url": base });
    let svc = g.api("POST", "/services", new).await.ok()["id"].as_str().unwrap().to_string();
    let put = format!("/services/{svc}/credential");
    let with = |change: Value| {
        let mut i = exchange_at(&base);
        for (k, v) in change.as_object().unwrap() {
            i[k] = v.clone();
        }
        i
    };
    for (name, body, says) in [
        ("no secret", json!({ "identity": exchange_at(&base) }), "client secret is missing"),
        ("a mode of a later version", json!({ "identity": { "mode": "user_connection" }, "secret": SECRET }), "does not know that way"),
        ("a setting that is not one", json!({ "identity": with(json!({ "resource": "x" })), "secret": SECRET }), "does not know that way"),
        ("auth beside it", json!({ "auth": { "type": "bearer" }, "identity": exchange_at(&base), "secret": SECRET }), "Set auth to none"),
        ("no client", json!({ "identity": with(json!({ "client_id": " " })), "secret": SECRET }), "client ID is missing"),
        (
            "a token endpoint that egress refuses",
            json!({ "identity": with(json!({ "token_url": "http://169.254.169.254/token" })), "secret": SECRET }),
            "Token URL",
        ),
        (
            "an issuer that is not trusted",
            json!({ "identity": with(json!({ "issuer": "https://other.example" })), "secret": SECRET }),
            "not among the trusted ones",
        ),
    ] {
        let r = g.api("PUT", &put, body).await;
        assert_eq!(r.status, 400, "{name}: {}", r.body);
        assert!(r.body.to_string().contains(says), "{name}: {}", r.body);
    }
    // The issuer is filled in where only one can be meant, and shown with the credential.
    g.api("PUT", &put, json!({ "identity": exchange_at(&base), "secret": SECRET })).await.ok();
    let rev = g.api("GET", &format!("/services/{svc}"), Value::Null).await.ok();
    assert_eq!(rev["identity"]["issuer"], idp.url, "{rev}");
    assert_eq!(rev["auth"], json!({ "type": "none" }));
    // The console sends the field empty, and a script may name the issuer. Both mean the same here.
    for issuer in ["", idp.url.as_str()] {
        g.api("PUT", &put, json!({ "identity": with(json!({ "issuer": issuer })), "secret": SECRET })).await.ok();
        assert_eq!(g.api("GET", &format!("/services/{svc}"), Value::Null).await.ok()["identity"]["issuer"], idp.url);
    }

    // Without a trusted issuer nobody signs in, and the setting says so.
    let plain = start().await;
    let there =
        plain.api("POST", "/services", json!({ "slug": "who", "name": "Who", "spec": spec().to_string(), "base_url": base })).await.ok();
    let at = format!("/services/{}/credential", there["id"].as_str().unwrap());
    let r = plain.api("PUT", &at, json!({ "identity": exchange_at(&base), "secret": SECRET })).await;
    assert!(r.status == 400 && r.body.to_string().contains("no issuer is trusted"), "{}", r.body);

    // An upstream MCP server is called with the service's credential.
    g.app
        .db
        .modify(kronborg::db::Table::Services, &svc, |s: &mut kronborg::domain::Service| {
            s.kind = kronborg::domain::ServiceKind::Mcp;
            true
        })
        .await
        .unwrap();
    g.app.commit().await.unwrap();
    let r = g.api("PUT", &put, json!({ "identity": exchange_at(&base), "secret": SECRET })).await;
    assert!(r.status == 400 && r.body.to_string().contains("HTTP API"), "{}", r.body);
}

#[tokio::test]
async fn the_mode_is_part_of_what_a_reviewer_approves() {
    let idp = issuer().await;
    let g = start_with(&["--oidc-issuers", &idp.url, "--two-person-review"]).await;
    let (_seen, base) = stand_ins().await;
    let publisher = g.operator("pat", &["publisher", "reviewer"]).await;
    let reviewer = g.operator("rae", &["reviewer"]).await;
    let new = json!({ "slug": "who", "name": "Who", "spec": spec().to_string(), "base_url": base });
    let v = g.api("POST", "/services", new).await.ok();
    let (svc, rev) = (v["id"].as_str().unwrap().to_string(), v["revision"].as_str().unwrap().to_string());
    let put = format!("/services/{svc}/credential");

    // The reviewer opens the page while every caller would share no credential at all.
    let before = g.api_as(&reviewer, "GET", &format!("/revisions/{rev}"), Value::Null).await.ok();
    assert!(before["credential"].get("identity").is_none(), "{before}");
    // Then the publisher makes the API see each caller as themselves.
    g.api_as(&publisher, "PUT", &put, json!({ "identity": exchange_at(&base), "secret": SECRET })).await.ok();
    let r = g.api_as(&reviewer, "POST", &format!("/revisions/{rev}/approve"), json!({ "content_hash": before["content_hash"] })).await;
    assert_eq!(r.status, 409, "an approval given before the change went through: {}", r.body);
    let after = g.api_as(&reviewer, "GET", &format!("/revisions/{rev}"), Value::Null).await.ok();
    assert_ne!(after["content_hash"], before["content_hash"]);
    assert_eq!(after["credential"]["identity"]["mode"], "token_exchange", "{after}");
    assert_eq!(after["credential"]["identity"]["audience"], "who-api");
    assert_eq!(after["credential"]["by"], "operator:pat");

    // A replica of 0.2 that writes the service back leaves the mode out, and does not count that as a
    // change of the credential. What the reviewer saw is then no longer what calls would do, and the
    // approval does not go through.
    let keep = |on: bool| {
        let (app, svc, identity) = (g.app.clone(), svc.clone(), exchange_at(&base));
        async move {
            let with = on.then(|| {
                let mut i = identity;
                i["issuer"] = app.config.issuers().next().unwrap().into();
                serde_json::from_value(i).unwrap()
            });
            let change = move |s: &mut kronborg::domain::Service| {
                s.identity = with.clone();
                true
            };
            app.db.modify(kronborg::db::Table::Services, &svc, change).await.unwrap();
            app.commit().await.unwrap();
        }
    };
    keep(false).await;
    let r = g.api_as(&reviewer, "POST", &format!("/revisions/{rev}/approve"), json!({ "content_hash": after["content_hash"] })).await;
    assert_eq!(r.status, 409, "an approval of token exchange went through for a service without it: {}", r.body);
    keep(true).await;
    let back = g.api_as(&reviewer, "GET", &format!("/revisions/{rev}"), Value::Null).await.ok();
    assert_eq!(back["content_hash"], after["content_hash"], "the same credential has the same hash");

    // Whoever set it is an author and cannot approve. Another setting is another hash.
    let mine = g.api_as(&publisher, "GET", &format!("/revisions/{rev}"), Value::Null).await.ok();
    let r = g.api_as(&publisher, "POST", &format!("/revisions/{rev}/approve"), json!({ "content_hash": mine["content_hash"] })).await;
    assert_eq!(r.status, 403, "{}", r.body);
    let mut wider = exchange_at(&base);
    wider["scope"] = "things.read things.write".into();
    g.api_as(&publisher, "PUT", &put, json!({ "identity": wider, "secret": SECRET })).await.ok();
    let r = g.api_as(&reviewer, "POST", &format!("/revisions/{rev}/approve"), json!({ "content_hash": after["content_hash"] })).await;
    assert_eq!(r.status, 409, "{}", r.body);
    let now = g.api_as(&reviewer, "GET", &format!("/revisions/{rev}"), Value::Null).await.ok();
    g.api_as(&reviewer, "POST", &format!("/revisions/{rev}/approve"), json!({ "content_hash": now["content_hash"] })).await.ok();

    // On a live service only an admin changes it, also back to a shared credential.
    for body in [json!({ "identity": exchange_at(&base), "secret": SECRET }), json!({ "auth": { "type": "none" } })] {
        let r = g.api_as(&publisher, "PUT", &put, body).await;
        assert_eq!(r.status, 403, "{}", r.body);
    }
    let live = g.api("GET", &format!("/services/{svc}"), Value::Null).await.ok();
    assert_eq!(live["identity"]["scope"], "things.read things.write", "{live}");
    g.api("PUT", &put, json!({ "auth": { "type": "none" } })).await.ok();
    let shared = g.api("GET", &format!("/services/{svc}"), Value::Null).await.ok();
    assert!(shared.get("identity").is_none(), "{shared}");
}

/// A service where every caller shares the credential keeps the hash that 0.2 gave it, so nothing
/// that was approved before has to be approved again.
#[test]
fn a_shared_credential_keeps_its_hash() {
    use kronborg::domain::{CredentialSeen, UpstreamAuth, UpstreamIdentity};
    let stored = Some(("https://api.example".to_string(), "2027-01-01T00:00:00.000Z".to_string()));
    let seen = CredentialSeen { version: 3, auth: UpstreamAuth::Bearer, identity: None, stored: stored.clone(), noted: None };
    let as_0_2 = kronborg::crypto::token_hash(&kronborg_compiler::canonical(&json!([3, { "type": "bearer" }, stored])));
    assert_eq!(seen.hash(), as_0_2);

    // What a later version writes is kept as it is written, and a service document of 0.2 reads as shared.
    let later = json!({ "mode": "user_connection", "authorize_url": "https://idp.example/authorize" });
    let read: UpstreamIdentity = serde_json::from_value(later.clone()).unwrap();
    assert!(matches!(read, UpstreamIdentity::Later(_)));
    assert_eq!(read.mode(), "user_connection");
    assert_eq!(serde_json::to_value(&read).unwrap(), later);
    let old = json!({ "id": "svc_1", "slug": "s", "name": "S", "kind": "http", "created_at": "2027-01-01T00:00:00Z" });
    let service: kronborg::domain::Service = serde_json::from_value(old).unwrap();
    assert!(service.identity.is_none());
    assert!(serde_json::to_value(&service).unwrap().get("identity").is_none());
}

#[tokio::test]
async fn a_mode_this_version_does_not_know_is_not_called() {
    let idp = issuer().await;
    let g = start_with(&["--oidc-issuers", &idp.url]).await;
    let (seen, base) = stand_ins().await;
    let (svc, _, _) = ready(&g, &base, json!({})).await;
    // Written by a later version into the same database.
    g.app
        .db
        .modify(kronborg::db::Table::Services, &svc, |s: &mut kronborg::domain::Service| {
            s.identity = Some(serde_json::from_value(json!({ "mode": "user_connection" })).unwrap());
            true
        })
        .await
        .unwrap();
    g.app.commit().await.unwrap();
    let alice = person(&idp, &g, "alice", json!({}));
    let r = tool(&g, &alice, "who_whoami", json!({})).await;
    assert_eq!(r["isError"], true, "{r}");
    assert!(text(&r).contains("does not know"), "{r}");
    assert_eq!(seen.api.lock().unwrap().len(), 0);
}

/// An undo would have to be made as the caller, and nothing of the caller's sign-in is kept. So
/// nothing is kept for one on such a service, and what was kept before is not undone as anybody else.
#[tokio::test]
async fn nothing_is_undone_as_somebody_else() {
    let idp = issuer().await;
    let g = start_with(&["--oidc-issuers", &idp.url]).await;
    let (seen, base) = stand_ins().await;
    // First a service where every caller shares no credential at all, on a server that keeps arguments for undo.
    let new = json!({ "slug": "who", "name": "Who", "spec": spec().to_string(), "base_url": base });
    let v = g.api("POST", "/services", new).await.ok();
    let (svc, rev) = (v["id"].as_str().unwrap().to_string(), v["revision"].as_str().unwrap().to_string());
    let accept = json!({ "overrides": { "archiveThing": { "accept_effect": true }, "restoreThing": { "accept_effect": true } } });
    g.api("PATCH", &format!("/revisions/{rev}"), accept).await.ok();
    g.approve(&rev).await.ok();
    let (agent, key) = g.consumer("bot").await;
    let access = json!([{ "subject": format!("agent:{agent}"), "max_risk": "destructive" }, { "subject": "authenticated", "max_risk": "destructive" }]);
    let server = json!({ "slug": "ops", "name": "Ops", "members": [{ "service_id": svc }], "keep_for_undo": true, "confirm_at": null, "access": access });
    g.api("POST", "/servers", server).await.ok();
    let dana = g.operator("dana", &["approver"]).await;
    let kept = |tool: &'static str| {
        let g = &g;
        async move {
            let calls = g.audit("kind=call&limit=50").await;
            calls.iter().find(|r| r["action"] == tool).and_then(|r| r["detail"]["undo"]["id"].as_str().map(String::from))
        }
    };

    assert_eq!(tool(&g, &key, "who_archiveThing", json!({ "id": "7" })).await["isError"], false);
    let id = kept("who_archiveThing").await.expect("a shared service keeps the call for undo");
    let page = g.api_as(&dana, "GET", &format!("/undo/{id}"), Value::Null).await.ok();
    assert_eq!(page["offered"], true, "{page}");

    // Then the API is to see each caller as themselves.
    g.api("PUT", &format!("/services/{svc}/credential"), json!({ "identity": exchange_at(&base), "secret": SECRET })).await.ok();
    let page = g.api_as(&dana, "GET", &format!("/undo/{id}"), Value::Null).await.ok();
    assert_eq!(page["offered"], false, "{page}");
    assert!(page["why_not"].as_str().unwrap_or_default().contains("sees each caller as themselves"), "{page}");
    let before = seen.api.lock().unwrap().len();
    let r = g.api_as(&dana, "POST", &format!("/undo/{id}/run"), json!({ "digest": page["digest"] })).await;
    assert!((400..500).contains(&r.status), "{}: {}", r.status, r.body);
    assert_eq!(seen.api.lock().unwrap().len(), before, "an undo reached the API");
    assert_eq!(seen.exchanges.lock().unwrap().len(), 0, "an undo asked the identity provider");

    // A person's call on it runs and leaves nothing behind for an undo.
    let alice = person(&idp, &g, "alice", json!({}));
    let r = tool(&g, &alice, "who_archiveThing", json!({ "id": "8" })).await;
    assert_eq!(r["structuredContent"]["you_are"], "up-alice", "{r}");
    let calls = g.audit("kind=call&limit=50").await;
    assert_eq!(calls[0]["detail"]["identity"]["subject"], "alice", "{}", calls[0]);
    assert!(calls[0]["detail"].get("undo").is_none(), "{}", calls[0]);
}
