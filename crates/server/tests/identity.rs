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

/// The API, and at an address of its own the token endpoint with a place that nothing may ask.
/// Returns what they saw, the address of the API and the address of the token endpoint's server.
async fn stand_ins() -> (Seen, String, String) {
    let seen = Seen::default();
    seen.api_status.store(200, Ordering::SeqCst);
    let elsewhere = seen.elsewhere.clone();
    let api = Router::new()
        .route("/whoami", get(whoami))
        .route("/things/{id}", delete(whoami))
        .route("/things/{id}/archive", post(whoami))
        .route("/things/{id}/restore", post(whoami))
        // The API's own address takes a form too, and writes it down: nothing may ever send it one.
        .route("/token", post(token_endpoint))
        .with_state(seen.clone());
    let provider = Router::new()
        .route("/token", post(token_endpoint))
        .route(
            "/elsewhere",
            post(move || {
                elsewhere.fetch_add(1, Ordering::SeqCst);
                async { "no" }
            }),
        )
        .with_state(seen.clone());
    (seen, serve(api).await, serve(provider).await)
}

/// The setting, with the token endpoint at the server `at`.
fn exchange_at(at: &str) -> Value {
    json!({ "mode": "token_exchange", "token_url": format!("{at}/token"), "client_id": CLIENT,
            "audience": "who-api", "scope": "things.read" })
}

/// The service "who" with token exchange, live, on the server "ops", which every signed-in person
/// and the agent "bot" may use. Returns the service's id, the agent's key and the agent's id.
async fn ready(g: &Gateway, base: &str, at: &str, server: Value) -> (String, String, String) {
    let new = json!({ "slug": "who", "name": "Who", "spec": spec().to_string(), "base_url": base });
    let v = g.api("POST", "/services", new).await.ok();
    let (svc, rev) = (v["id"].as_str().unwrap().to_string(), v["revision"].as_str().unwrap().to_string());
    g.api("PUT", &format!("/services/{svc}/credential"), json!({ "identity": exchange_at(at), "secret": SECRET })).await.ok();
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
    let (seen, base, at) = stand_ins().await;
    ready(&g, &base, &at, json!({})).await;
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
    let (_seen, base, at) = stand_ins().await;
    let (svc, _, _) = ready(&g, &base, &at, json!({})).await;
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
    let (seen, base, at) = stand_ins().await;

    // With two trusted issuers the service has to say whose tokens it exchanges.
    let new = json!({ "slug": "who", "name": "Who", "spec": spec().to_string(), "base_url": base });
    let v = g.api("POST", "/services", new).await.ok();
    let (svc, rev) = (v["id"].as_str().unwrap().to_string(), v["revision"].as_str().unwrap().to_string());
    let put = format!("/services/{svc}/credential");
    let r = g.api("PUT", &put, json!({ "identity": exchange_at(&at), "secret": SECRET })).await;
    assert_eq!(r.status, 400, "{}", r.body);
    assert!(r.body.to_string().contains("More than one issuer is trusted"), "{}", r.body);
    let mut identity = exchange_at(&at);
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

/// The subject of an exchanged token is text from the identity provider, and the record of every
/// call carries it. It is cleaned like every text from outside that a page shows.
#[tokio::test]
async fn the_subject_of_an_exchanged_token_is_cleaned_for_the_record() {
    let idp = issuer().await;
    let g = start_with(&["--oidc-issuers", &idp.url]).await;
    let (seen, base, at) = stand_ins().await;
    ready(&g, &base, &at, json!({})).await;
    // It turns the text, draws nothing, rings a bell, breaks the line and hides in a tag.
    let odd = for_the_api("\u{202e}bob\u{200b}\u{0007}\u{2028}\u{e0041}\u{2066}", 1);
    *seen.answer.lock().unwrap() = Some((
        200,
        json!({ "access_token": odd, "token_type": "Bearer", "expires_in": 300,
        "issued_token_type": "urn:ietf:params:oauth:token-type:access_token" }),
    ));
    let r = tool(&g, &person(&idp, &g, "bob", json!({})), "who_whoami", json!({})).await;
    assert_eq!(r["isError"], false, "{r}");
    flush(&g.app).await;
    let call = &g.audit("kind=call&limit=1").await[0];
    assert_eq!(call["detail"]["identity"]["upstream_subject"], "up-bob", "{call}");
    let all = serde_json::to_string(&g.audit("").await).unwrap();
    for c in ['\u{202e}', '\u{200b}', '\u{2028}', '\u{e0041}', '\u{2066}'] {
        assert!(!all.contains(c), "U+{:04X} is in the audit log", c as u32);
    }
    assert!(!all.contains("\\u0007"), "a control character is in the audit log");

    // A subject of nothing that draws is no subject.
    let nothing = {
        let part = |v: Value| URL_SAFE_NO_PAD.encode(v.to_string());
        format!("{}.{}.made-by-the-stand-in", part(json!({ "alg": "none" })), part(json!({ "sub": "\u{200b}\u{202e}" })))
    };
    *seen.answer.lock().unwrap() = Some((
        200,
        json!({ "access_token": nothing, "token_type": "Bearer", "expires_in": 300,
        "issued_token_type": "urn:ietf:params:oauth:token-type:access_token" }),
    ));
    let r = tool(&g, &person(&idp, &g, "carol", json!({})), "who_whoami", json!({})).await;
    assert_eq!(r["isError"], false, "{r}");
    flush(&g.app).await;
    let call = &g.audit("kind=call&limit=1").await[0];
    assert_eq!(call["detail"]["identity"], json!({ "mode": "token_exchange", "issuer": idp.url, "subject": "carol" }), "{call}");
}

/// What an identity provider says about a refusal is text from outside. It is shown cut and quoted,
/// and without anything that is a token or a secret or has the shape of one, also where the provider
/// repeats what it was sent.
#[tokio::test]
async fn the_identity_providers_words_carry_no_token() {
    let idp = issuer().await;
    let g = start_with(&["--oidc-issuers", &idp.url]).await;
    let (seen, base, at) = stand_ins().await;
    ready(&g, &base, &at, json!({})).await;
    let alice = person(&idp, &g, "alice", json!({}));
    let another = for_the_api("somebody", 99).replace("made-by-the-stand-in", "c2lnbmF0dXJlLW9mLWFub3RoZXItdG9rZW4");
    let opaque = "9f8e7d6c5b4a39281706f5e4d3c2b1a09f8e7d6c5b4a3928";
    // A key of a kind the gateway knows by its shape, too short to be caught as a long run. It is the example key of AWS's own documents.
    let short = "AKIAIOSFODNN7EXAMPLE";
    let sent = STANDARD.encode(format!("{CLIENT}:{SECRET}"));
    // Characters that draw nothing or turn the direction of the text, as a name could carry them too.
    let unseen = ['\u{202e}', '\u{200b}', '\u{2066}', '\u{feff}', '\u{061c}'];
    let long = format!(
        "The to\u{200b}ken {alice} is not allowed\u{202e} here.\nClient secret {SECRET} or header {sent} or token {another} or key {opaque} or {short} \"quoted\" \u{2066}\u{feff}\u{061c}{}",
        "and more words ".repeat(200)
    );
    // The error code is a word. One that carries a token, and one that is a long text of short words, are not passed on.
    let code = format!("invalid_grant {alice} {}", "x".repeat(500));
    let wordy = format!("invalid_grant {}", "and \"more\"\n".repeat(300));
    // A code that is the client secret with the start of the caller's token: short enough to pass as a word.
    let echoed = format!("{SECRET}.{}", &alice[..20]);
    for (error, outcome, so_far) in [
        (code.as_str(), "identity_refused", 1),
        (wordy.as_str(), "identity_refused", 2),
        (echoed.as_str(), "identity_refused", 3),
        (SECRET, "identity_refused", 4),
        ("invalid_client", "misconfigured", 1),
    ] {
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
            for c in unseen {
                assert!(!shown.contains(c), "{outcome}: U+{:04X} is shown:\n{shown:?}", c as u32);
            }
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
    let (seen, base, at) = stand_ins().await;
    ready(
        &g,
        &base,
        &at,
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
    let (seen, base, at) = stand_ins().await;
    // The server asks an approver for what is destructive. A call that cannot be sent is not held for one.
    let (_, key, agent) = ready(
        &g,
        &base,
        &at,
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
    let (seen, base, at) = stand_ins().await;
    ready(&g, &base, &at, json!({})).await;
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
        // Nothing that exchanges tokens is at the address: that is the service's setting, for an operator.
        (307, json!({}), "misconfigured", "HTTP 307 (a redirect, which the gateway does not follow"),
        (404, json!({ "error": "not_found" }), "misconfigured", "HTTP 404 (nothing is at that address). Check the token address"),
        (405, json!({}), "misconfigured", "HTTP 405"),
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
    let (seen, base, at) = stand_ins().await;
    ready(&g, &base, &at, json!({})).await;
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
    let (seen, base, at) = stand_ins().await;
    ready(&g, &base, &at, json!({ "rate_per_minute": 100000 })).await;
    let (_two, second) = g.second(&["--oidc-issuers", &idp.url]).await;
    // Each replica holds a token of alice's before the load begins, so that from the first call on
    // a kept token is there for whoever would be given somebody else's.
    let first = person(&idp, &g, "alice", json!({}));
    for replica in [g.url.clone(), second.clone()] {
        let r = g.rpc_to(&replica, &first, "tools/call", json!({ "name": "who_whoami", "arguments": { "expect": "alice" } })).await.ok();
        assert_eq!(r["result"]["structuredContent"]["you_are"], "up-alice", "{r}");
    }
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
    assert_eq!(api.len(), 122);
    for (auth, expect) in &api {
        assert_eq!(claims(auth.trim_start_matches("Bearer "))["sub"], format!("up-{expect}"), "a call carried another person's token");
    }
}

#[tokio::test]
async fn the_setting_is_checked() {
    let idp = issuer().await;
    let g = start_with(&["--oidc-issuers", &idp.url]).await;
    let (_seen, base, at) = stand_ins().await;
    let new = json!({ "slug": "who", "name": "Who", "spec": spec().to_string(), "base_url": base });
    let svc = g.api("POST", "/services", new).await.ok()["id"].as_str().unwrap().to_string();
    let put = format!("/services/{svc}/credential");
    let with = |change: Value| {
        let mut i = exchange_at(&at);
        for (k, v) in change.as_object().unwrap() {
            i[k] = v.clone();
        }
        i
    };
    for (name, body, says) in [
        ("no secret", json!({ "identity": exchange_at(&at) }), "client secret is missing"),
        ("a mode of a later version", json!({ "identity": { "mode": "user_connection" }, "secret": SECRET }), "does not know that way"),
        ("a setting that is not one", json!({ "identity": with(json!({ "resource": "x" })), "secret": SECRET }), "does not know that way"),
        ("auth beside it", json!({ "auth": { "type": "bearer" }, "identity": exchange_at(&at), "secret": SECRET }), "Set auth to none"),
        ("no client", json!({ "identity": with(json!({ "client_id": " " })), "secret": SECRET }), "client ID is missing"),
        (
            "a token endpoint that egress refuses",
            json!({ "identity": with(json!({ "token_url": "http://169.254.169.254/token" })), "secret": SECRET }),
            "Token URL",
        ),
        (
            "a token address that is not encrypted, at a public host",
            json!({ "identity": with(json!({ "token_url": "http://93.184.216.34/token" })), "secret": SECRET }),
            "it is not encrypted",
        ),
        (
            "a token address that is not encrypted, at a name",
            json!({ "identity": with(json!({ "token_url": "http://login.example.com/oauth/token" })), "secret": SECRET }),
            "it is not encrypted",
        ),
        (
            "the API's own address as the token address",
            json!({ "identity": with(json!({ "token_url": format!("{base}/token") })), "secret": SECRET }),
            "the address of the service's own API",
        ),
        (
            "the API's own address in another spelling",
            json!({ "identity": with(json!({ "token_url": format!("{}/token", base.replace("127.0.0.1", "[::ffff:127.0.0.1]")) })), "secret": SECRET }),
            "the address of the service's own API",
        ),
        (
            "the API's own address with another scheme",
            json!({ "identity": with(json!({ "token_url": format!("{}/token", base.replace("http://", "https://")) })), "secret": SECRET }),
            "the address of the service's own API",
        ),
        (
            "an issuer that is not trusted",
            json!({ "identity": with(json!({ "issuer": "https://other.example" })), "secret": SECRET }),
            "not among the trusted ones",
        ),
        (
            "a token address with a fragment",
            json!({ "identity": with(json!({ "token_url": format!("{at}/token#x") })), "secret": SECRET }),
            "fragment",
        ),
        (
            "a client ID with a line break",
            json!({ "identity": with(json!({ "client_id": "kronborg\nx" })), "secret": SECRET }),
            "Client ID: it contains",
        ),
        (
            "an audience with a character that turns the text",
            json!({ "identity": with(json!({ "audience": "who\u{202e}-api" })), "secret": SECRET }),
            "Audience: it contains",
        ),
        (
            "a scope with a character that draws nothing",
            json!({ "identity": with(json!({ "scope": "things\u{200b}.read" })), "secret": SECRET }),
            "Scope: it contains",
        ),
    ] {
        let r = g.api("PUT", &put, body).await;
        assert_eq!(r.status, 400, "{name}: {}", r.body);
        assert!(r.body.to_string().contains(says), "{name}: {}", r.body);
    }
    // The issuer is filled in where only one can be meant, and shown with the credential.
    g.api("PUT", &put, json!({ "identity": exchange_at(&at), "secret": SECRET })).await.ok();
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
    let put_there = format!("/services/{}/credential", there["id"].as_str().unwrap());
    let r = plain.api("PUT", &put_there, json!({ "identity": exchange_at(&at), "secret": SECRET })).await;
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
    let r = g.api("PUT", &put, json!({ "identity": exchange_at(&at), "secret": SECRET })).await;
    assert!(r.status == 400 && r.body.to_string().contains("HTTP API"), "{}", r.body);
}

#[tokio::test]
async fn the_mode_is_part_of_what_a_reviewer_approves() {
    let idp = issuer().await;
    let g = start_with(&["--oidc-issuers", &idp.url, "--two-person-review"]).await;
    let (_seen, base, at) = stand_ins().await;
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
    g.api_as(&publisher, "PUT", &put, json!({ "identity": exchange_at(&at), "secret": SECRET })).await.ok();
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
        let (app, svc, identity) = (g.app.clone(), svc.clone(), exchange_at(&at));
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
    let mut wider = exchange_at(&at);
    wider["scope"] = "things.read things.write".into();
    g.api_as(&publisher, "PUT", &put, json!({ "identity": wider, "secret": SECRET })).await.ok();
    let r = g.api_as(&reviewer, "POST", &format!("/revisions/{rev}/approve"), json!({ "content_hash": after["content_hash"] })).await;
    assert_eq!(r.status, 409, "{}", r.body);
    let now = g.api_as(&reviewer, "GET", &format!("/revisions/{rev}"), Value::Null).await.ok();
    g.api_as(&reviewer, "POST", &format!("/revisions/{rev}/approve"), json!({ "content_hash": now["content_hash"] })).await.ok();

    // On a live service only an admin changes it, also back to a shared credential. And that
    // waits for a second person too: every caller would act with the one credential's rights.
    for body in [json!({ "identity": exchange_at(&at), "secret": SECRET }), json!({ "auth": { "type": "none" } })] {
        let r = g.api_as(&publisher, "PUT", &put, body).await;
        assert_eq!(r.status, 403, "{}", r.body);
    }
    let live = g.api("GET", &format!("/services/{svc}"), Value::Null).await.ok();
    assert_eq!(live["identity"]["scope"], "things.read things.write", "{live}");
    let back = g.api("PUT", &put, json!({ "auth": { "type": "none" } })).await;
    assert_eq!((back.status, &back.body["waits"]), (202, &json!(true)), "{}", back.body);
    let kept = g.api("GET", &format!("/services/{svc}"), Value::Null).await.ok();
    assert_eq!(kept["identity"]["scope"], "things.read things.write", "{kept}");
    let yes = json!({ "mark": back.body["credential_change"]["mark"] });
    g.api_as(&reviewer, "POST", &format!("/services/{svc}/approve-credential-change"), yes).await.ok();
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
    let (seen, base, at) = stand_ins().await;
    let (svc, _, _) = ready(&g, &base, &at, json!({})).await;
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
    let (seen, base, at) = stand_ins().await;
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
    g.api("PUT", &format!("/services/{svc}/credential"), json!({ "identity": exchange_at(&at), "secret": SECRET })).await.ok();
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

/// Every caller's sign-in token goes to the token address. So it is encrypted unless it is inside
/// the networks the operator opened, it is never the API's own address, and a reviewer is shown it.
#[tokio::test]
async fn where_callers_tokens_go_is_checked_and_shown() {
    let idp = issuer().await;
    let g = start_with(&["--oidc-issuers", &idp.url]).await;
    let (_seen, _base, at) = stand_ins().await;
    // An API at a name, so that the spellings of a name can be tried.
    let new = json!({ "slug": "named", "name": "Named", "spec": spec().to_string(), "base_url": "https://api.example.com/v1" });
    let v = g.api("POST", "/services", new).await.ok();
    let (svc, rev) = (v["id"].as_str().unwrap().to_string(), v["revision"].as_str().unwrap().to_string());
    let put = format!("/services/{svc}/credential");
    let set = |token_url: &str| {
        let mut i = exchange_at(&at);
        i["token_url"] = token_url.into();
        json!({ "identity": i, "secret": SECRET })
    };
    for own in [
        "https://api.example.com/oauth/token",
        "https://API.Example.COM/oauth/token",
        "https://api.example.com:443/oauth/token",
        "https://api.example.com./oauth/token",
        "https://api.example.com/v1/../token",
    ] {
        let r = g.api("PUT", &put, set(own)).await;
        assert!(r.status == 400 && r.body.to_string().contains("the address of the service's own API"), "{own}: {} {}", r.status, r.body);
    }
    assert!(g.api("GET", &format!("/services/{svc}"), Value::Null).await.ok()["identity"].is_null(), "a refused setting was stored");

    // Another host of the same company is fine, and the reviewer reads where the tokens go and that the way is encrypted.
    g.api("PUT", &put, set("https://login.example.com/oauth/token")).await.ok();
    let seen = g.api("GET", &format!("/revisions/{rev}"), Value::Null).await.ok();
    assert_eq!(
        seen["credential"]["tokens_sent_to"],
        json!({ "address": "https://login.example.com/oauth/token", "published": false, "encrypted": true }),
        "{seen}"
    );
    // Inside the networks that the operator opened, plain http is taken, and the reviewer is told that it is not encrypted.
    g.api("PUT", &put, set(&format!("{at}/token"))).await.ok();
    let seen = g.api("GET", &format!("/revisions/{rev}"), Value::Null).await.ok();
    assert_eq!(
        seen["credential"]["tokens_sent_to"],
        json!({ "address": format!("{at}/token"), "published": false, "encrypted": false }),
        "{seen}"
    );
    // A service that shares its credential has no such line.
    g.api("PUT", &put, json!({ "auth": { "type": "none" } })).await.ok();
    let seen = g.api("GET", &format!("/revisions/{rev}"), Value::Null).await.ok();
    assert!(seen["credential"]["tokens_sent_to"].is_null(), "{seen}");
}

/// A token address that is another name for the API's own machine is taken: a sign-in provider and
/// an API behind one entry point are common. The reviewer is warned, an approval is taken only from
/// somebody who was shown the warning, and its record says so.
#[tokio::test]
async fn another_name_for_the_apis_machine_is_warned_of() {
    let idp = issuer().await;
    // Plain http is taken for a name only where everything it leads to is inside the opened networks, and on some
    // machines `localhost` leads to ::1 as well.
    let g = start_with(&["--oidc-issuers", &idp.url, "--egress-allow", "127.0.0.0/8,::1/128"]).await;
    let (seen, base, at) = stand_ins().await;
    let port = base.rsplit(':').next().unwrap().to_string();
    // The API at 127.0.0.1, and the token address at the name of the same machine, on the same port.
    let named = format!("http://localhost:{port}");
    let new = json!({ "slug": "who", "name": "Who", "spec": spec().to_string(), "base_url": base });
    let v = g.api("POST", "/services", new).await.ok();
    let (svc, rev) = (v["id"].as_str().unwrap().to_string(), v["revision"].as_str().unwrap().to_string());
    g.api("PUT", &format!("/services/{svc}/credential"), json!({ "identity": exchange_at(&named), "secret": SECRET })).await.ok();
    let both = json!({ "api": base, "at": format!("127.0.0.1:{port}") });
    let record = |action: &'static str, target: &'static str| {
        let g = &g;
        async move { g.audit("limit=100").await.into_iter().find(|r| r["action"] == action && r["target"] == target).unwrap_or_default() }
    };
    assert_eq!(record("service.credential", "who").await["detail"]["token_address_same_machine"], both, "the record of the setting");

    // The reviewer reads it, with the address that both lead to.
    let read = g.api("GET", &format!("/revisions/{rev}"), Value::Null).await.ok();
    assert_eq!(read["credential"]["tokens_sent_to"]["same_machine"], both, "{read}");
    assert_eq!(read["credential"]["tokens_sent_to"]["address"], format!("{named}/token"));
    // An approval that does not say the warning was read is refused, and nothing goes live.
    let approve = format!("/revisions/{rev}/approve");
    let r = g.api("POST", &approve, json!({ "content_hash": read["content_hash"] })).await;
    assert_eq!(r.status, 409, "{}", r.body);
    assert!(r.body["error"].as_str().unwrap().contains("same machine as its API"), "{}", r.body);
    assert_eq!(g.api("GET", &format!("/revisions/{rev}"), Value::Null).await.ok()["status"], "pending");
    assert!(record("revision.approve", "who").await.is_null(), "a refused approval left a record of an approval");
    // With it the revision is live, and the record of the approval names the warning and that it was shown.
    g.api("POST", &approve, json!({ "content_hash": read["content_hash"], "same_machine_seen": true })).await.ok();
    let mut shown = both.clone();
    shown["warning_shown"] = json!(true);
    assert_eq!(record("revision.approve", "who").await["detail"]["credential"]["token_address_same_machine"], shown);
    // The service's page says it too, for as long as it is so.
    let page = g.api("GET", &format!("/services/{svc}"), Value::Null).await.ok();
    assert_eq!(page["tokens_sent_to"]["same_machine"], both, "{page}");
    // It is a warning and not a refusal: a call is exchanged at that address and reaches the API.
    g.api(
        "POST",
        "/servers",
        json!({ "slug": "ops", "name": "Ops", "members": [{ "service_id": svc }], "confirm_by": "client",
        "access": [{ "subject": "authenticated", "max_risk": "destructive", "skip_confirmation": true }] }),
    )
    .await
    .ok();
    let r = tool(&g, &person(&idp, &g, "alice", json!({})), "who_whoami", json!({})).await;
    assert_eq!(r["isError"], false, "{r}");
    assert_eq!(seen.exchanges.lock().unwrap().len(), 1, "one exchange, at the name that was approved");

    // Two different machines: no warning anywhere, and an approval says nothing about one.
    let new = json!({ "slug": "apart", "name": "Apart", "spec": spec().to_string(), "base_url": base });
    let v = g.api("POST", "/services", new).await.ok();
    let (svc, rev) = (v["id"].as_str().unwrap().to_string(), v["revision"].as_str().unwrap().to_string());
    g.api("PUT", &format!("/services/{svc}/credential"), json!({ "identity": exchange_at(&at), "secret": SECRET })).await.ok();
    let read = g.api("GET", &format!("/revisions/{rev}"), Value::Null).await.ok();
    assert_eq!(
        read["credential"]["tokens_sent_to"],
        json!({ "address": format!("{at}/token"), "published": false, "encrypted": false }),
        "{read}"
    );
    g.approve(&rev).await.ok();
    let approved = record("revision.approve", "apart").await;
    assert_eq!(approved["detail"]["revision"], 1, "{approved}");
    assert!(approved["detail"]["credential"]["token_address_same_machine"].is_null(), "{approved}");
    assert!(record("service.credential", "apart").await["detail"]["token_address_same_machine"].is_null());
    assert!(g.api("GET", &format!("/services/{svc}"), Value::Null).await.ok()["tokens_sent_to"]["same_machine"].is_null());
}

/// With no token address written, the one that the issuer publishes is used, under the same rules.
#[tokio::test]
async fn the_token_address_comes_from_the_issuer_where_none_is_set() {
    let idp = issuer().await;
    let (seen, base, at) = stand_ins().await;
    idp.published.lock().unwrap()["token_endpoint"] = format!("{at}/token").into();
    let g = start_with(&["--oidc-issuers", &idp.url]).await;
    let (svc, _, _) = ready(&g, &base, &at, json!({})).await;
    let put = format!("/services/{svc}/credential");
    let mut unset = exchange_at(&at);
    unset.as_object_mut().unwrap().remove("token_url");
    g.api("PUT", &put, json!({ "identity": unset, "secret": SECRET })).await.ok();
    let service = g.api("GET", &format!("/services/{svc}"), Value::Null).await.ok();
    assert_eq!(service["identity"]["token_url"], "", "{service}");
    let live = service["revisions"].as_array().and_then(|r| r.first()).map(|r| r["id"].as_str().unwrap().to_string());
    if let Some(rev) = live {
        let shown = g.api("GET", &format!("/revisions/{rev}"), Value::Null).await.ok();
        assert_eq!(
            shown["credential"]["tokens_sent_to"],
            json!({ "address": format!("{at}/token"), "published": true, "encrypted": false }),
            "{shown}"
        );
    }
    let alice = person(&idp, &g, "alice", json!({}));
    let r = tool(&g, &alice, "who_whoami", json!({})).await;
    assert_eq!(r["structuredContent"]["you_are"], "up-alice", "{r}");
    assert_eq!(seen.exchanges.lock().unwrap().len(), 1);

    // The issuer later publishes the API's own address. A replica that reads that sends no caller's token there.
    idp.published.lock().unwrap()["token_endpoint"] = format!("{base}/token").into();
    let (two, second) = g.second(&["--oidc-issuers", &idp.url]).await;
    let bob = person(&idp, &g, "bob", json!({}));
    let r = g.rpc_to(&second, &bob, "tools/call", json!({ "name": "who_whoami", "arguments": {} })).await.ok()["result"].clone();
    assert_eq!(r["isError"], true, "{r}");
    assert!(text(&r).contains("its token address is the address of its own API"), "{r}");
    // The replica that took the call writes its record a moment after it answers.
    flush(&two).await;
    let last = g.audit("kind=call").await[0].clone();
    assert_eq!(
        (last["outcome"].as_str(), last["actor"].as_str().map(|a| a.ends_with("bob"))),
        (Some("misconfigured"), Some(true)),
        "{last}"
    );
    assert_eq!(seen.exchanges.lock().unwrap().len(), 1, "a caller's token was sent to the API's own address");
    assert_eq!(seen.api.lock().unwrap().len(), 1);

    // And a setting without an address is refused while what the issuer publishes would not pass.
    let (_app, third) = g.second(&["--oidc-issuers", &idp.url]).await;
    let r = reqwest::Client::new()
        .put(format!("{third}/api{put}"))
        .bearer_auth(ADMIN)
        .json(&json!({ "identity": unset_again(&at), "secret": SECRET }))
        .send()
        .await
        .unwrap();
    let (status, body) = (r.status().as_u16(), r.text().await.unwrap());
    assert!(status == 400 && body.contains("the address of the service's own API"), "{status} {body}");

    // Later still the issuer publishes an address that is not encrypted, outside the opened networks.
    // The rules of the setting are asked again when a call is made, so no caller's token is sent there.
    idp.published.lock().unwrap()["token_endpoint"] = "http://203.0.113.9:9/token".into();
    let (four, fourth) = g.second(&["--oidc-issuers", &idp.url]).await;
    let asked = std::time::Instant::now();
    let r = g.rpc_to(&fourth, &bob, "tools/call", json!({ "name": "who_whoami", "arguments": {} })).await.ok()["result"].clone();
    assert_eq!(r["isError"], true, "{r}");
    assert!(text(&r).contains("its token address cannot be used"), "{r}");
    assert!(asked.elapsed() < std::time::Duration::from_secs(5), "the address was tried before it was refused");
    flush(&four).await;
    let calls = g.audit("kind=call").await;
    assert_eq!((calls[0]["outcome"].as_str(), calls[1]["outcome"].as_str()), (Some("misconfigured"), Some("misconfigured")), "{calls:?}");
    assert_eq!(seen.exchanges.lock().unwrap().len(), 1);
    assert_eq!(seen.api.lock().unwrap().len(), 1);
}

fn unset_again(at: &str) -> Value {
    let mut i = exchange_at(at);
    i.as_object_mut().unwrap().remove("token_url");
    i
}

// ---------- Another token exchange setting on a live service waits for a second person ----------

/// The service "who" with token exchange, live, under two-person review: the administrator
/// stored the setting, so another person approved the revision. Every signed-in person may use
/// it on the server "ops". Returns the service's id and that reviewer's token.
async fn reviewed(g: &Gateway, base: &str, credential: Value) -> (String, String) {
    let rae = g.operator("rae", &["reviewer"]).await;
    let new = json!({ "slug": "who", "name": "Who", "spec": spec().to_string(), "base_url": base });
    let v = g.api("POST", "/services", new).await.ok();
    let (svc, rev) = (v["id"].as_str().unwrap().to_string(), v["revision"].as_str().unwrap().to_string());
    g.api("PUT", &format!("/services/{svc}/credential"), credential).await.ok();
    let r = g.api_as(&rae, "GET", &format!("/revisions/{rev}"), Value::Null).await.ok();
    g.api_as(&rae, "POST", &format!("/revisions/{rev}/approve"), json!({ "content_hash": r["content_hash"] })).await.ok();
    let s = json!({ "slug": "ops", "name": "Ops", "members": [{ "service_id": svc }], "confirm_by": "client",
        "access": [{ "subject": "authenticated", "max_risk": "destructive", "skip_confirmation": true }] });
    g.api("POST", "/servers", s).await.ok();
    (svc, rae)
}

/// Who the API sees when this person calls, with a token that the gateway has not seen before,
/// so that nothing kept from an earlier exchange answers.
async fn seen_as(g: &Gateway, idp: &Issuer, sub: &str) -> Value {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let token = person(idp, g, sub, json!({ "jti": format!("call-{}", NEXT.fetch_add(1, Ordering::SeqCst)) }));
    tool(g, &token, "who_whoami", json!({})).await["structuredContent"]["you_are"].clone()
}

async fn shown(g: &Gateway, svc: &str) -> Value {
    g.api("GET", &format!("/services/{svc}"), Value::Null).await.ok()
}

/// The newest record of an action.
async fn newest(g: &Gateway, action: &str) -> Value {
    g.audit("limit=1000").await.into_iter().find(|r| r["action"] == action).unwrap_or_else(|| panic!("no record of {action}"))
}

/// Every caller's company token is sent to the token address. So with two-person review another
/// one under tools that are in use is not for one person to decide, an administrator included.
#[tokio::test]
async fn another_token_address_on_a_live_service_waits_for_a_second_person() {
    let idp = issuer().await;
    let g = start_with(&["--oidc-issuers", &idp.url, "--two-person-review"]).await;
    let (seen, base, at) = stand_ins().await;
    // Another token endpoint, which writes down what it is asked in a list of its own.
    let (other, _, there) = stand_ins().await;
    let (svc, rae) = reviewed(&g, &base, json!({ "identity": exchange_at(&at), "secret": SECRET })).await;
    let put = format!("/services/{svc}/credential");
    assert_eq!(seen_as(&g, &idp, "erin").await, "up-erin");
    assert_eq!(seen.exchanges.lock().unwrap().len(), 1);

    // An administrator stores another token address. It is taken, and nothing of it is in effect.
    let r = g.api("PUT", &put, json!({ "identity": exchange_at(&there), "secret": SECRET })).await;
    assert_eq!(r.status, 202, "{}", r.body);
    assert_eq!(r.body["waits"], true, "{}", r.body);
    let mark = r.body["credential_change"]["mark"].as_str().unwrap().to_string();
    let page = shown(&g, &svc).await;
    assert_eq!(page["identity"]["token_url"], format!("{at}/token"), "{page}");
    assert_eq!(page["credential_change"]["identity"]["token_url"], format!("{there}/token"), "{page}");
    assert_eq!(page["credential_change"]["stored_by_you"], true, "{page}");
    assert!(!page.to_string().contains(SECRET), "the page shows the client secret");
    for who in ["erin", "frank"] {
        assert_eq!(seen_as(&g, &idp, who).await, format!("up-{who}"));
    }
    assert_eq!(seen.exchanges.lock().unwrap().len(), 3, "calls go on with the approved setting");
    assert!(other.exchanges.lock().unwrap().is_empty(), "a caller's token went to an address that nobody approved");

    // The one who stored it cannot approve it. A publisher decides nothing, and stores nothing.
    let decide = json!({ "mark": mark, "note": "the provider moved" });
    let approve = format!("/services/{svc}/approve-credential-change");
    let r = g.api("POST", &approve, decide.clone()).await;
    assert_eq!(r.status, 403, "{}", r.body);
    assert!(r.body.to_string().contains("Every caller's sign-in token is sent to the address it names"), "{}", r.body);
    let pat = g.operator("pat", &["publisher"]).await;
    for what in ["approve", "reject"] {
        let r = g.api_as(&pat, "POST", &format!("/services/{svc}/{what}-credential-change"), decide.clone()).await;
        assert_eq!(r.status, 403, "{}", r.body);
    }
    let r = g.api_as(&pat, "PUT", &put, json!({ "identity": exchange_at(&there), "secret": SECRET })).await;
    assert_eq!(r.status, 403, "{}", r.body);
    assert_eq!(shown(&g, &svc).await["credential_change"]["mark"], mark, "the change that waits is the administrator's");
    assert_eq!(seen_as(&g, &idp, "erin").await, "up-erin");
    assert!(other.exchanges.lock().unwrap().is_empty());

    // Another person approves. From then on callers' tokens are exchanged at the new address, and only there.
    g.api_as(&rae, "POST", &approve, decide.clone()).await.ok();
    let page = shown(&g, &svc).await;
    assert_eq!(page["identity"]["token_url"], format!("{there}/token"), "{page}");
    assert!(page["credential_change"].is_null(), "{page}");
    let before = seen.exchanges.lock().unwrap().len();
    assert_eq!(seen_as(&g, &idp, "gina").await, "up-gina");
    assert_eq!(other.exchanges.lock().unwrap().len(), 1);
    assert_eq!(seen.exchanges.lock().unwrap().len(), before, "the address that was replaced was asked again");
    // The decision is gone with it: nobody decides twice.
    let r = g.api_as(&rae, "POST", &approve, decide).await;
    assert_eq!(r.status, 409, "{}", r.body);

    // On record: who stored it, what it was and would be, and who approved. No secret and no token.
    let proposed = newest(&g, "service.credential.proposed").await;
    assert_eq!(proposed["detail"]["identity"]["token_url"], format!("{there}/token"), "{proposed}");
    assert_eq!(proposed["detail"]["identity_before"]["token_url"], format!("{at}/token"), "{proposed}");
    assert_eq!(proposed["detail"]["mark"], mark);
    let approved = newest(&g, "service.credential.approved").await;
    assert_eq!(approved["actor"], "operator:rae", "{approved}");
    assert_eq!(approved["detail"]["stored_by"], proposed["actor"], "{approved}");
    assert_eq!(approved["detail"]["note"], "the provider moved");
    let all = serde_json::to_string(&g.audit("limit=1000").await).unwrap();
    for secret in [SECRET, "made-by-the-stand-in"] {
        assert!(!all.contains(secret), "the audit log holds {secret}");
    }
}

/// The audience, the scope and the client decide what the exchanged token can do, so each of
/// them waits like the address. A new client secret for the same setting is no other setting.
#[tokio::test]
async fn every_part_of_the_setting_waits_and_a_new_secret_alone_does_not() {
    let idp = issuer().await;
    let g = start_with(&["--oidc-issuers", &idp.url, "--two-person-review"]).await;
    let (seen, base, at) = stand_ins().await;
    let (svc, rae) = reviewed(&g, &base, json!({ "identity": exchange_at(&at), "secret": SECRET })).await;
    let put = format!("/services/{svc}/credential");
    let mut marks = vec![];
    for (part, value) in [("audience", "another-api"), ("scope", "things.read things.write"), ("client_id", "another-client")] {
        let mut wider = exchange_at(&at);
        wider[part] = value.into();
        let r = g.api("PUT", &put, json!({ "identity": wider, "secret": SECRET })).await;
        assert_eq!((r.status, &r.body["waits"]), (202, &json!(true)), "another {part}: {}", r.body);
        let page = shown(&g, &svc).await;
        assert_eq!(page["identity"][part], exchange_at(&at)[part], "another {part} is in effect: {page}");
        assert_eq!(page["credential_change"]["identity"][part], value, "{page}");
        // One waits at a time: the later one took the earlier one's place, and the record says which.
        let proposed = newest(&g, "service.credential.proposed").await;
        assert_eq!(proposed["detail"]["replaces"], json!(marks.last()), "{proposed}");
        marks.push(page["credential_change"]["mark"].as_str().unwrap().to_string());
    }
    // Calls are still asked for as approved: the audience, the scope and the client.
    assert_eq!(seen_as(&g, &idp, "erin").await, "up-erin");
    let asked = seen.exchanges.lock().unwrap().last().cloned().unwrap();
    assert_eq!((asked["audience"].as_str(), asked["scope"].as_str()), ("who-api", "things.read"));
    assert_eq!(asked["authorization"], format!("Basic {}", STANDARD.encode(format!("{CLIENT}:{SECRET}"))));

    // The setting as it is, with its secret once more: in effect at once, and what waits stays.
    let r = g.api("PUT", &put, json!({ "identity": exchange_at(&at), "secret": SECRET })).await;
    assert_eq!(r.status, 200, "{}", r.body);
    assert!(r.body.get("waits").is_none(), "{}", r.body);
    assert_eq!(shown(&g, &svc).await["credential_change"]["mark"], marks[2]);

    // A reviewer turns it down. The service keeps what it has, and an earlier mark decides nothing.
    let reject = format!("/services/{svc}/reject-credential-change");
    let r = g.api_as(&rae, "POST", &reject, json!({ "mark": marks[1] })).await;
    assert_eq!(r.status, 409, "{}", r.body);
    g.api_as(&rae, "POST", &reject, json!({ "mark": marks[2], "note": "not our client" })).await.ok();
    let page = shown(&g, &svc).await;
    assert!(page["credential_change"].is_null(), "{page}");
    assert_eq!(page["identity"]["client_id"], CLIENT, "{page}");
    let rejected = newest(&g, "service.credential.rejected").await;
    assert!(rejected["detail"].get("lapsed").is_none(), "a change that fitted is recorded as one that did not: {rejected}");
    assert_eq!(rejected["detail"]["identity"]["client_id"], "another-client", "{rejected}");
    assert_eq!(rejected["detail"]["kept"]["client_id"], CLIENT, "{rejected}");
    assert_eq!(seen_as(&g, &idp, "erin").await, "up-erin");
}

/// The issuer says whose sign-ins are exchanged at all. Another one waits like the address.
#[tokio::test]
async fn another_issuer_on_a_live_service_waits_for_a_second_person() {
    let (one, two) = (issuer().await, issuer().await);
    let both = format!("{},{}", one.url, two.url);
    let g = start_with(&["--oidc-issuers", &both, "--two-person-review"]).await;
    let (seen, base, at) = stand_ins().await;
    let from = |idp: &Issuer| {
        let mut i = exchange_at(&at);
        i["issuer"] = idp.url.clone().into();
        i
    };
    let (svc, rae) = reviewed(&g, &base, json!({ "identity": from(&one), "secret": SECRET })).await;
    let r = g.api("PUT", &format!("/services/{svc}/credential"), json!({ "identity": from(&two), "secret": SECRET })).await;
    assert_eq!((r.status, &r.body["waits"]), (202, &json!(true)), "{}", r.body);
    // Until somebody else approved, the sign-ins of the approved issuer are exchanged and no others.
    assert_eq!(seen_as(&g, &one, "erin").await, "up-erin");
    assert!(seen_as(&g, &two, "mallory").await.is_null());
    assert_eq!(seen.exchanges.lock().unwrap().len(), 1, "a token of the issuer that waits was sent to the token address");

    let mark = r.body["credential_change"]["mark"].clone();
    g.api_as(&rae, "POST", &format!("/services/{svc}/approve-credential-change"), json!({ "mark": mark })).await.ok();
    assert_eq!(seen_as(&g, &two, "frank").await, "up-frank");
    assert!(seen_as(&g, &one, "erin").await.is_null(), "a sign-in of the issuer that was replaced is still exchanged");
    assert_eq!(seen.exchanges.lock().unwrap().len(), 2);
}

/// A service whose callers share one credential is changed to token exchange: from then on
/// every caller's token would go to the token address. That waits as well, and until it is
/// approved calls carry the shared credential and no caller's token goes anywhere.
#[tokio::test]
async fn a_live_service_changed_to_token_exchange_keeps_its_credential_until_a_second_person_approves() {
    const SHARED: &str = "one-for-all-5d2e91";
    let idp = issuer().await;
    let g = start_with(&["--oidc-issuers", &idp.url, "--two-person-review"]).await;
    let (seen, base, at) = stand_ins().await;
    let (svc, rae) = reviewed(&g, &base, json!({ "auth": { "type": "bearer" }, "secret": SHARED })).await;
    let sent = || seen.api.lock().unwrap().last().map(|(auth, _)| auth.clone()).unwrap();
    seen_as(&g, &idp, "erin").await;
    assert_eq!(sent(), format!("Bearer {SHARED}"));

    let r = g.api("PUT", &format!("/services/{svc}/credential"), json!({ "identity": exchange_at(&at), "secret": SECRET })).await;
    assert_eq!((r.status, &r.body["waits"]), (202, &json!(true)), "{}", r.body);
    let page = shown(&g, &svc).await;
    assert!(page.get("identity").is_none_or(Value::is_null), "{page}");
    assert_eq!(page["credential_change"]["identity"]["mode"], "token_exchange", "{page}");
    seen_as(&g, &idp, "erin").await;
    assert_eq!(sent(), format!("Bearer {SHARED}"), "the credential that was approved is no longer sent");
    assert!(seen.exchanges.lock().unwrap().is_empty(), "a caller's token went to an address that nobody approved");

    let mark = page["credential_change"]["mark"].clone();
    g.api_as(&rae, "POST", &format!("/services/{svc}/approve-credential-change"), json!({ "mark": mark })).await.ok();
    assert_eq!(seen_as(&g, &idp, "erin").await, "up-erin");
    assert_eq!(seen.exchanges.lock().unwrap().len(), 1);
    assert!(sent().ends_with(".made-by-the-stand-in"), "{}", sent());
    for request in seen.carried.lock().unwrap().iter().rev().take(1) {
        assert!(!request.contains(SHARED), "the shared credential went out with a caller's own token:\n{request}");
    }
}

/// Every record that says a waiting change ended without being decided, oldest first.
async fn ended(g: &Gateway) -> Vec<Value> {
    let mut all: Vec<Value> = g.audit("limit=1000").await.into_iter().filter(|r| r["action"] == "service.credential.ended").collect();
    all.reverse();
    all
}

/// A second person says yes to a change beside the setting the service had when it was stored.
/// A new secret alone is no other setting: it is in effect at once and the change stays. Another
/// setting that an administrator stores meanwhile waits like the first, and takes its place:
/// there is one change to decide about, and nobody puts the first in effect afterwards.
#[tokio::test]
async fn a_new_secret_leaves_a_waiting_change_and_the_next_change_takes_its_place() {
    const SHARED: &str = "one-for-all-5d2e91";
    const NEWER: &str = "another-one-for-all-83c1";
    let idp = issuer().await;
    let g = start_with(&["--oidc-issuers", &idp.url, "--two-person-review"]).await;
    let (seen, base, at) = stand_ins().await;
    let (svc, rae) = reviewed(&g, &base, json!({ "auth": { "type": "bearer" }, "secret": SHARED })).await;
    let put = format!("/services/{svc}/credential");
    let stored = g.api("PUT", &put, json!({ "identity": exchange_at(&at), "secret": SECRET })).await;
    assert_eq!((stored.status, &stored.body["waits"]), (202, &json!(true)), "{}", stored.body);
    let mark = stored.body["credential_change"]["mark"].clone();
    let carried = || seen.api.lock().unwrap().last().map(|(auth, _)| auth.clone());

    // A new secret of the same kind for the same host: in effect at once, by one administrator.
    let r = g.api("PUT", &put, json!({ "auth": { "type": "bearer" }, "secret": NEWER })).await;
    assert_eq!(r.status, 200, "{}", r.body);
    seen_as(&g, &idp, "erin").await;
    assert_eq!(carried(), Some(format!("Bearer {NEWER}")));
    let page = shown(&g, &svc).await;
    assert_eq!(page["credential_change"]["mark"], mark, "{page}");
    assert!(page["credential_change"].get("lapsed").is_none(), "{page}");
    assert!(ended(&g).await.is_empty());
    let record = newest(&g, "service.credential").await;
    assert!(record["detail"].get("decided_by_one_person").is_none(), "a new secret alone is no decision about the setting: {record}");

    // Another kind of shared credential is another setting. It waits too, in place of the first.
    let other = g.api("PUT", &put, json!({ "auth": { "type": "header", "name": "X-Key" }, "secret": SHARED })).await;
    assert_eq!((other.status, &other.body["waits"]), (202, &json!(true)), "{}", other.body);
    let second = other.body["credential_change"]["mark"].clone();
    assert_ne!(second, mark);
    let page = shown(&g, &svc).await;
    assert_eq!((&page["credential_change"]["mark"], &page["credential_change"]["auth"]["name"]), (&second, &json!("X-Key")), "{page}");
    assert!(page["credential_change"].get("identity").is_none(), "{page}");
    assert_eq!(page["auth"]["type"], "bearer", "{page}");
    let proposed = newest(&g, "service.credential.proposed").await;
    assert_eq!((&proposed["detail"]["replaces"], &proposed["detail"]["auth_before"]["type"]), (&mark, &json!("bearer")), "{proposed}");
    assert!(ended(&g).await.is_empty(), "the first was replaced, which the record of the second says");
    // Nobody puts the first in effect afterwards, no caller's token went anywhere, and the calls carry what they carried.
    let r = g.api_as(&rae, "POST", &format!("/services/{svc}/approve-credential-change"), json!({ "mark": mark })).await;
    assert_eq!(r.status, 409, "{}", r.body);
    seen_as(&g, &idp, "erin").await;
    assert_eq!(carried(), Some(format!("Bearer {NEWER}")));
    assert!(seen.exchanges.lock().unwrap().is_empty());
    for r in g.audit("limit=1000").await {
        assert!(!r.to_string().contains(SECRET) && !r.to_string().contains(SHARED) && !r.to_string().contains(NEWER), "{r}");
    }
}

/// Without two-person review one person replaces the setting, and the record says that one
/// person decided. A change that still waited from a time when review was on was about the
/// setting before: it ends with that replacement, and a record says why.
#[tokio::test]
async fn without_two_person_review_a_replaced_setting_ends_a_change_that_waited() {
    use kronborg::domain::{CredentialWaits, UpstreamAuth, Watch, setting_mark};
    const SHARED: &str = "one-for-all-5d2e91";
    let idp = issuer().await;
    let g = start_with(&["--oidc-issuers", &idp.url]).await;
    let (seen, base, at) = stand_ins().await;
    let (svc, rae) = reviewed(&g, &base, json!({ "auth": { "type": "bearer" }, "secret": SHARED })).await;
    let put = format!("/services/{svc}/credential");
    // What a gateway with two-person review left behind: a change that waits, stored beside the setting as it is.
    let bound = shown(&g, &svc).await["credential_origin"].as_str().expect("the host the secret is bound to").to_string();
    let identity: kronborg::domain::UpstreamIdentity = serde_json::from_value(exchange_at(&at)).unwrap();
    let left = CredentialWaits {
        auth: UpstreamAuth::None,
        identity: Some(identity),
        origin: None,
        sealed: None,
        by: "operator:bootstrap".into(),
        at: "2027-01-01T00:00:00.000Z".into(),
        mark: "left-from-before".into(),
        against: setting_mark(&UpstreamAuth::Bearer, None, Some(bound.as_str())),
    };
    let plant = |w: &mut Watch| {
        w.credential_change = Some(left.clone());
        true
    };
    g.app.db.modify_watch(&svc, plant).await.unwrap();
    g.app.commit().await.unwrap();
    let page = shown(&g, &svc).await;
    assert_eq!(page["credential_change"]["mark"], "left-from-before", "{page}");
    assert!(page["credential_change"].get("lapsed").is_none(), "it was stored beside the setting the service has: {page}");

    // Another kind of shared credential, stored by one person: in effect at once, and marked so.
    let r = g.api("PUT", &put, json!({ "auth": { "type": "header", "name": "X-Key" }, "secret": SHARED })).await;
    assert_eq!(r.status, 200, "{}", r.body);
    let record = newest(&g, "service.credential").await;
    assert_eq!(record["detail"]["decided_by_one_person"], true, "{record}");
    let page = shown(&g, &svc).await;
    assert!(page.get("credential_change").is_none_or(Value::is_null), "{page}");
    let records = ended(&g).await;
    assert_eq!(records.len(), 1, "{records:?}");
    let (record, detail) = (&records[0], &records[0]["detail"]);
    assert_eq!(record["actor"], "operator:bootstrap", "{record}");
    assert_eq!(
        (detail["mark"].as_str(), detail["reason"].as_str(), detail["stored_by"].as_str(), detail["identity"]["mode"].as_str()),
        (
            Some("left-from-before"),
            Some("the setting it was stored against was replaced"),
            Some("operator:bootstrap"),
            Some("token_exchange")
        ),
        "{record}"
    );
    assert!(!record.to_string().contains(SHARED), "{record}");
    // Nobody puts it in effect afterwards, and no caller's token went anywhere.
    let r = g.api_as(&rae, "POST", &format!("/services/{svc}/approve-credential-change"), json!({ "mark": "left-from-before" })).await;
    assert_eq!(r.status, 409, "{}", r.body);
    seen_as(&g, &idp, "erin").await;
    assert_eq!(
        seen.api.lock().unwrap().last().map(|(auth, _)| auth.clone()),
        Some(String::new()),
        "calls carry something else than the shared credential in its header"
    );
    assert!(seen.exchanges.lock().unwrap().is_empty());
    assert_eq!(ended(&g).await.len(), 1);
}

/// The setting can become another one without this gateway writing it: an older version wrote
/// the service during a way back, and dropped the setting it does not know. The change that
/// waited is still there afterwards. The page says that it cannot be put in effect, whoever
/// tries is refused, and the change ends with a record that says why.
#[tokio::test]
async fn a_change_stored_against_a_setting_that_an_older_version_dropped_cannot_be_put_in_effect() {
    use kronborg::domain::{Service, UpstreamAuth};
    let idp = issuer().await;
    let g = start_with(&["--oidc-issuers", &idp.url, "--two-person-review"]).await;
    let (seen, base, at) = stand_ins().await;
    let (other, _, there) = stand_ins().await;
    let (svc, rae) = reviewed(&g, &base, json!({ "identity": exchange_at(&at), "secret": SECRET })).await;
    let put = format!("/services/{svc}/credential");
    let approve = format!("/services/{svc}/approve-credential-change");
    // What a version does that knows no setting for each caller's own identity, when an
    // administrator stores a credential through it: it writes the service without that setting.
    let older_version_writes = |auth: UpstreamAuth| async {
        let as_it_knows = move |s: &mut Service| {
            s.identity = None;
            s.auth = auth.clone();
            true
        };
        g.app.db.modify(kronborg::db::Table::Services, &svc, as_it_knows).await.unwrap();
        g.app.commit().await.unwrap();
    };

    let stored = g.api("PUT", &put, json!({ "identity": exchange_at(&there), "secret": SECRET })).await;
    assert_eq!((stored.status, &stored.body["waits"]), (202, &json!(true)), "{}", stored.body);
    let mark = stored.body["credential_change"]["mark"].clone();
    assert!(stored.body["credential_change"].get("against").is_none(), "{}", stored.body);
    older_version_writes(UpstreamAuth::Bearer).await;
    // An approval that had read the service before that finds at the write that the change fits no more.
    // Nothing is written.
    let would: kronborg::domain::UpstreamIdentity = serde_json::from_value(stored.body["credential_change"]["identity"].clone()).unwrap();
    let write = kronborg::db::CredentialWrite {
        secret: Some(("http://127.0.0.1", "sealed-with-the-change")),
        auth: &UpstreamAuth::None,
        identity: Some(&would),
        by: "operator:bootstrap",
        unless_live: false,
        waiting: kronborg::db::Waiting::Is(mark.as_str().unwrap()),
        over: None,
    };
    assert_eq!(g.app.db.change_credential(&svc, &write).await.unwrap(), kronborg::db::Written::Lapsed);

    // The change still waits, as it was stored. The page says that it fits no more.
    let page = shown(&g, &svc).await;
    assert_eq!((&page["credential_change"]["mark"], &page["credential_change"]["lapsed"]), (&mark, &json!(true)), "{page}");
    assert!(page.get("identity").is_none_or(Value::is_null), "{page}");
    // The second person is refused, and that ends it.
    let r = g.api_as(&rae, "POST", &approve, json!({ "mark": mark, "note": "as it was shown to me" })).await;
    assert_eq!(r.status, 409, "{}", r.body);
    assert!(r.body["error"].as_str().unwrap().contains("a setting that the service no longer has"), "{}", r.body);
    let page = shown(&g, &svc).await;
    assert!(page.get("credential_change").is_none_or(Value::is_null), "{page}");
    assert!(page.get("identity").is_none_or(Value::is_null), "the change went in effect over a setting it was not stored against: {page}");
    let records = ended(&g).await;
    assert_eq!(records.len(), 1, "{records:?}");
    let (record, detail) = (&records[0], &records[0]["detail"]);
    assert_eq!(record["actor"], "operator:rae", "{record}");
    assert_eq!(
        (&detail["mark"], detail["reason"].as_str(), detail["stored_by"].as_str(), detail["note"].as_str()),
        (
            &mark,
            Some("the service no longer has the setting it was stored against"),
            Some("operator:bootstrap"),
            Some("as it was shown to me")
        ),
        "{record}"
    );
    assert_eq!((&detail["auth_now"]["type"], &detail["identity_now"]), (&json!("bearer"), &Value::Null), "{record}");
    assert_eq!(detail["identity"]["token_url"], format!("{there}/token"), "{record}");
    assert!(g.audit("limit=1000").await.iter().all(|r| r["action"] != "service.credential.approved"));
    // Deciding about it a second time finds nothing, and no second record.
    let r = g.api_as(&rae, "POST", &approve, json!({ "mark": mark })).await;
    assert_eq!(r.status, 409, "{}", r.body);
    assert_eq!(ended(&g).await.len(), 1);

    // Stored again, it is stored against the setting as it is now, and waits as any other.
    let again = g.api("PUT", &put, json!({ "identity": exchange_at(&there), "secret": SECRET })).await;
    assert_eq!((again.status, &again.body["waits"]), (202, &json!(true)), "{}", again.body);
    let second = again.body["credential_change"]["mark"].clone();
    assert!(shown(&g, &svc).await["credential_change"].get("lapsed").is_none());
    // Dropped once more under it. The one who stored it is told the same, not that somebody else has to approve:
    // nobody can.
    older_version_writes(UpstreamAuth::None).await;
    let r = g.api("POST", &approve, json!({ "mark": second })).await;
    assert_eq!(r.status, 409, "{}", r.body);
    assert!(r.body["error"].as_str().unwrap().contains("a setting that the service no longer has"), "{}", r.body);
    assert_eq!(ended(&g).await.len(), 2);

    // One that fits no more can be taken away like any other, and its record says what it was.
    older_version_writes(UpstreamAuth::Bearer).await;
    let third =
        g.api("PUT", &put, json!({ "identity": exchange_at(&there), "secret": SECRET })).await.body["credential_change"]["mark"].clone();
    older_version_writes(UpstreamAuth::None).await;
    g.api_as(&rae, "POST", &format!("/services/{svc}/reject-credential-change"), json!({ "mark": third })).await.ok();
    assert_eq!(newest(&g, "service.credential.rejected").await["detail"]["lapsed"], true);
    assert_eq!(ended(&g).await.len(), 2);
    // Through all of it no caller's token went to the address that waited.
    assert!(other.exchanges.lock().unwrap().is_empty());
    let _ = seen;
}

/// Without two-person review one administrator changes it, as everything else. The record says
/// that one person decided where every caller's token goes.
#[tokio::test]
async fn without_two_person_review_one_person_changes_it_and_the_record_says_so() {
    let idp = issuer().await;
    let g = start_with(&["--oidc-issuers", &idp.url]).await;
    let (seen, base, at) = stand_ins().await;
    let (other, _, there) = stand_ins().await;
    let (svc, ..) = ready(&g, &base, &at, json!({})).await;
    let put = format!("/services/{svc}/credential");
    // A new client secret for the setting as it is: nobody decided anything about where tokens go.
    g.api("PUT", &put, json!({ "identity": exchange_at(&at), "secret": SECRET })).await.ok();
    let same = newest(&g, "service.credential").await;
    assert!(same["detail"].get("decided_by_one_person").is_none(), "{same}");

    let r = g.api("PUT", &put, json!({ "identity": exchange_at(&there), "secret": SECRET })).await;
    assert_eq!(r.status, 200, "{}", r.body);
    assert!(r.body.get("waits").is_none(), "{}", r.body);
    assert_eq!(seen_as(&g, &idp, "erin").await, "up-erin");
    assert_eq!((seen.exchanges.lock().unwrap().len(), other.exchanges.lock().unwrap().len()), (0, 1));
    let changed = newest(&g, "service.credential").await;
    assert_eq!(changed["detail"]["decided_by_one_person"], true, "{changed}");
    assert_eq!(changed["detail"]["identity"]["token_url"], format!("{there}/token"), "{changed}");
    assert_eq!(changed["detail"]["identity_before"]["token_url"], format!("{at}/token"), "{changed}");
}
