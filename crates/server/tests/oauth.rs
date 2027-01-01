mod common;
use aws_lc_rs::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair};
use axum::{Json, Router, routing::get};
use common::*;
use jsonwebtoken::{Algorithm, EncodingKey, Header, encode, jwk::Jwk};
use kronborg::db::Table;
use kronborg::domain::{AccessRule, Server};
use serde_json::{Value, json};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

struct Issuer {
    url: String,
    key: EncodingKey,
    /// How often the keys were asked for, and how long the issuer takes to answer, in milliseconds.
    asked: Arc<AtomicU64>,
    slow: Arc<AtomicU64>,
}

/// An OpenID Connect issuer with a key made for this test run.
async fn issuer() -> Issuer {
    let der = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &aws_lc_rs::rand::SystemRandom::new()).unwrap();
    let key = EncodingKey::from_ec_der(der.as_ref());
    let mut jwk = Jwk::from_encoding_key(&key, Algorithm::ES256).unwrap();
    jwk.common.key_id = Some("k1".into());
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", l.local_addr().unwrap());
    let meta = Arc::new(json!({ "issuer": url, "jwks_uri": format!("{url}/keys") }));
    let (asked, slow) = (Arc::new(AtomicU64::new(0)), Arc::new(AtomicU64::new(0)));
    let (a, w) = (asked.clone(), slow.clone());
    let keys = move || async move {
        a.fetch_add(1, Ordering::SeqCst);
        tokio::time::sleep(Duration::from_millis(w.load(Ordering::SeqCst))).await;
        Json(json!({ "keys": [jwk] }))
    };
    let r = Router::new()
        .route("/.well-known/openid-configuration", get(move || async move { Json((*meta).clone()) }))
        .route("/keys", get(keys));
    tokio::spawn(async move { axum::serve(l, r).await.unwrap() });
    Issuer { url, key, asked, slow }
}

impl Issuer {
    fn token(&self, change: Value) -> String {
        self.signed("k1", change)
    }
    /// A token that says it was signed with the key `kid`.
    fn signed(&self, kid: &str, change: Value) -> String {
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

/// Gives the server "ops" these access rules through the management API: read, changed, sent back.
async fn rules(g: &Gateway, subjects: &[&str]) -> Reply {
    let mut s = g.api("GET", "/servers/ops", Value::Null).await.ok();
    s["access"] = subjects.iter().map(|x| json!({ "subject": x })).collect();
    g.api("PUT", "/servers/ops", s).await
}
/// Gives the server "ops" these access rules the way 0.1.0 stored them, without a check.
async fn rules_from_0_1_0(g: &Gateway, subjects: &[&str]) {
    let id = g.api("GET", "/servers/ops", Value::Null).await.ok()["id"].as_str().unwrap().to_string();
    let access: Vec<AccessRule> = subjects.iter().map(|x| serde_json::from_value(json!({ "subject": x })).unwrap()).collect();
    g.app
        .db
        .modify(Table::Servers, &id, |s: &mut Server| {
            s.access = access.clone();
            true
        })
        .await
        .unwrap();
    g.app.commit().await.unwrap();
}

#[tokio::test]
async fn tokens_are_checked_and_mapped_to_groups() {
    let idp = issuer().await;
    let g = start_with(&["--oidc-issuers", &idp.url]).await;
    let (svc, _) = g.ready(json!({})).await;
    let mut s = json!({ "slug": "ops", "name": "Ops", "members": [{ "service_id": svc }], "access": [{ "subject": "group:support" }] });
    g.api("PUT", "/servers/ops", s.clone()).await.ok();
    let aud = format!("{}/mcp/ops", g.url);
    let now = chrono::Utc::now().timestamp();

    let r = g.rpc("", "tools/list", json!({})).await;
    let www = r.headers["www-authenticate"].to_str().unwrap().to_string();
    assert_eq!(r.status, 401);
    let meta_url = format!("{}/.well-known/oauth-protected-resource/mcp/ops", g.url);
    assert!(www.contains(&format!("resource_metadata=\"{meta_url}\"")) && www.contains("scope=\"mcp:tools\""), "{www}");
    let m: Value = g.http.get(meta_url).send().await.unwrap().json().await.unwrap();
    assert_eq!(m["resource"], aud);
    assert_eq!(m["authorization_servers"], json!([idp.url]));

    for (name, change, want) in [
        ("valid", json!({ "aud": aud }), 200),
        ("audience list", json!({ "aud": ["x", aud] }), 200),
        ("another audience", json!({ "aud": "https://other.test" }), 401),
        ("the management audience", json!({ "aud": format!("{}/api", g.url) }), 401),
        ("no audience", json!({}), 401),
        ("expired", json!({ "aud": aud, "exp": now - 120 }), 401),
        ("not yet valid", json!({ "aud": aud, "nbf": now + 600 }), 401),
        ("another issuer", json!({ "aud": aud, "iss": "https://evil.test" }), 401),
        ("no scope", json!({ "aud": aud, "scope": "openid" }), 403),
        ("another group", json!({ "aud": aud, "groups": ["sales"] }), 404),
    ] {
        let r = g.rpc(&idp.token(change), "tools/list", json!({})).await;
        assert_eq!(r.status, want, "{name}: {}", r.body);
        if want == 403 {
            assert!(r.headers["www-authenticate"].to_str().unwrap().contains("insufficient_scope"));
        }
    }

    // Signed by someone else, and unsigned.
    let imposter = Issuer { key: issuer().await.key, ..issuer().await };
    let imposter = Issuer { url: idp.url.clone(), ..imposter };
    assert_eq!(g.rpc(&imposter.token(json!({ "aud": aud })), "tools/list", json!({})).await.status, 401);
    let good = idp.token(json!({ "aud": aud }));
    let parts: Vec<&str> = good.split('.').collect();
    let none = format!("eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0.{}.", parts[1]);
    assert_eq!(g.rpc(&none, "tools/list", json!({})).await.status, 401);

    let r = g.call(&good, "shop_getOrder", json!({ "id": 1001 })).await;
    assert_eq!(r["isError"], false);
    assert_eq!(g.audit("kind=call").await[0]["actor"], "user:alice");

    s["access"] = json!([{ "subject": "user:alice", "tools": ["shop_getOrder"] }]);
    g.api("PUT", "/servers/ops", s).await.ok();
    assert_eq!(g.tools(&good).await, ["shop_getOrder"]);
}

#[tokio::test]
async fn operators_can_sign_in_with_a_token_for_the_management_audience() {
    let idp = issuer().await;
    let g = start_with(&["--oidc-issuers", &idp.url]).await;
    let api = format!("{}/api", g.url);
    let t = idp.token(json!({ "aud": api, "groups": ["kronborg-publisher"] }));
    let me = g.api_as(&t, "GET", "/me", Value::Null).await.ok();
    assert_eq!(me["roles"], json!(["publisher"]));
    assert_eq!(g.api_as(&t, "GET", "/audit", Value::Null).await.status, 403);
    let t = idp.token(json!({ "aud": api, "groups": ["other"] }));
    assert_eq!(g.api_as(&t, "GET", "/me", Value::Null).await.status, 401);
    let t = idp.token(json!({ "aud": format!("{}/mcp/ops", g.url), "groups": ["kronborg-admin"] }));
    assert_eq!(g.api_as(&t, "GET", "/me", Value::Null).await.status, 401);
}

/// Two issuers, one subject: two people. A rule has to say which issuer it means.
///
/// The reviewer's test stored the rule `user:alice` through the API and asked that not both get
/// in. The API now refuses that rule, so the test stores it the way 0.1.0 did, and asks for more:
/// neither gets in, the console is told why, and a rule that names the issuer lets in one of them.
#[tokio::test]
async fn the_same_subject_from_two_issuers_is_two_people() {
    let (one, two) = (issuer().await, issuer().await);
    let g = start_with(&["--oidc-issuers", &format!("{},{}", one.url, two.url)]).await;
    g.ready(json!({})).await;
    let aud = format!("{}/mcp/ops", g.url);
    let status = |i: &Issuer, change: Value| {
        let (g, mut c) = (&g, json!({ "aud": aud }));
        c.as_object_mut().unwrap().extend(change.as_object().unwrap().clone());
        let t = i.token(c);
        async move { g.rpc(&t, "tools/list", json!({})).await.status }
    };

    // A rule from the time with one issuer names none. It lets nobody in, and says so.
    rules_from_0_1_0(&g, &["user:alice", "group:support"]).await;
    assert_eq!((status(&one, json!({})).await, status(&two, json!({})).await), (404, 404));
    let shown = g.api("GET", "/servers/ops", Value::Null).await.ok();
    let why = shown["unmatched"][0]["reason"].as_str().unwrap();
    assert_eq!((shown["unmatched"][0]["subject"].as_str(), shown["unmatched"].as_array().unwrap().len()), (Some("user:alice"), 2));
    assert!(why.contains("does not say which one") && why.contains(&format!("user:{}#alice", one.url)), "{why}");
    assert_eq!(g.api("GET", "/servers", Value::Null).await.ok()[0]["unmatched"].as_array().unwrap().len(), 2);

    // It can stay while something else about the server changes. A new rule like it is refused, with the reason.
    assert_eq!(rules(&g, &["user:alice", "group:support"]).await.status, 200);
    let r = rules(&g, &["user:bob"]).await;
    assert!(r.status == 400 && r.body["error"].as_str().unwrap().contains("does not say which one"), "{}", r.body);
    let r = rules(&g, &["group:https://login.elsewhere.example#support"]).await;
    assert!(r.status == 400 && r.body["error"].as_str().unwrap().contains("not among the trusted ones"), "{}", r.body);

    // A rule that names the issuer is about that issuer's alice only.
    rules(&g, &[&format!("user:{}#alice", one.url)]).await.ok();
    assert_eq!((status(&one, json!({})).await, status(&two, json!({})).await), (200, 404));
    assert!(g.api("GET", "/servers/ops", Value::Null).await.ok()["unmatched"].as_array().unwrap().is_empty());
    let t = one.token(json!({ "aud": aud }));
    assert_eq!(g.call(&t, "shop_getOrder", json!({ "id": 1001 })).await["isError"], false);
    assert_eq!(g.audit("kind=call").await[0]["actor"], format!("user:{}#alice", one.url));

    // The same for groups: both issuers have a group "support", and they are two groups.
    rules(&g, &[&format!("group:{}#support", two.url)]).await.ok();
    assert_eq!((status(&one, json!({})).await, status(&two, json!({})).await), (404, 200));
    assert_eq!(status(&two, json!({ "groups": ["sales"] })).await, 404);

    // Nobody becomes somebody else by having a name that reads like theirs.
    let posing = format!("{}#alice", one.url);
    rules(&g, &[&format!("user:{}#alice", one.url), &format!("group:{}#support", one.url)]).await.ok();
    assert_eq!(status(&two, json!({ "sub": posing, "groups": [format!("{}#support", one.url)] })).await, 404);
}

/// With one issuer, rules and records keep the names that 0.1.0 used.
#[tokio::test]
async fn one_issuer_keeps_the_names_of_0_1_0() {
    let idp = issuer().await;
    let g = start_with(&["--oidc-issuers", &idp.url]).await;
    g.ready(json!({})).await;
    let aud = format!("{}/mcp/ops", g.url);
    let t = idp.token(json!({ "aud": aud }));
    let status = |t: String| {
        let g = &g;
        async move { g.rpc(&t, "tools/list", json!({})).await.status }
    };
    for rule in ["user:alice", "group:support", &format!("user:{}#alice", idp.url), &format!("group:{}#support", idp.url)] {
        rules(&g, &[rule]).await.ok();
        assert_eq!(status(t.clone()).await, 200, "{rule}");
        assert!(g.api("GET", "/servers/ops", Value::Null).await.ok()["unmatched"].as_array().unwrap().is_empty(), "{rule}");
    }
    assert_eq!(g.call(&t, "shop_getOrder", json!({ "id": 1001 })).await["isError"], false);
    assert_eq!(g.audit("kind=call").await[0]["actor"], "user:alice");
    rules(&g, &["user:bob", "group:sales"]).await.ok();
    assert_eq!(status(t.clone()).await, 404);

    // A name with a # in it is a name like any other.
    rules(&g, &["group:#ops", "user:a#b"]).await.ok();
    assert_eq!(status(idp.token(json!({ "aud": aud, "groups": ["#ops"] }))).await, 200);
    assert_eq!(status(idp.token(json!({ "aud": aud, "sub": "a#b", "groups": [] }))).await, 200);

    // A rule for an issuer that is not trusted is refused. If it is in the database already, it is
    // flagged, and nobody gets in by having a subject or a group that reads like it.
    let other = "user:https://login.elsewhere.example#alice";
    assert_eq!(rules(&g, &[other]).await.status, 400);
    rules_from_0_1_0(&g, &[other, "group:https://login.elsewhere.example#support"]).await;
    assert_eq!(g.api("GET", "/servers/ops", Value::Null).await.ok()["unmatched"].as_array().unwrap().len(), 2);
    let posing =
        json!({ "aud": aud, "sub": "https://login.elsewhere.example#alice", "groups": ["https://login.elsewhere.example#support"] });
    assert_eq!(status(idp.token(posing)).await, 404);
}

/// Without an issuer, a rule for a group or a user waits for sign-in to be set up. Nothing about it
/// is wrong, and the sample data has one, so no server is marked for it.
#[tokio::test]
async fn without_an_issuer_a_rule_for_people_waits_and_is_no_fault() {
    let g = start().await;
    let (_, key) = g.ready(json!({})).await;
    let waiting = ["group:support", "user:alice", "user:https://login.example.com#alice"];
    let mut s = g.api("GET", "/servers/ops", Value::Null).await.ok();
    s["access"].as_array_mut().unwrap().extend(waiting.iter().map(|x| json!({ "subject": x })));
    g.api("PUT", "/servers/ops", s).await.ok();
    // The same for rules that an earlier version stored without a check.
    let (svc, _) = (g.api("GET", "/services", Value::Null).await.ok()[0]["id"].clone(), 0);
    g.api("POST", "/servers", json!({ "slug": "old", "name": "Old", "members": [{ "service_id": svc }], "access": [] })).await.ok();
    let id = g.api("GET", "/servers/old", Value::Null).await.ok()["id"].as_str().unwrap().to_string();
    let access: Vec<AccessRule> = waiting.iter().map(|x| serde_json::from_value(json!({ "subject": x })).unwrap()).collect();
    g.app
        .db
        .modify(Table::Servers, &id, |s: &mut Server| {
            s.access = access.clone();
            true
        })
        .await
        .unwrap();
    g.app.commit().await.unwrap();

    let list = g.api("GET", "/servers", Value::Null).await.ok();
    let shown = [
        g.api("GET", "/servers/ops", Value::Null).await.ok(),
        g.api("GET", "/servers/old", Value::Null).await.ok(),
        list[0].clone(),
        list[1].clone(),
    ];
    for s in &shown {
        assert_eq!((s["unmatched"].clone(), s["clashes"].clone()), (json!([]), json!([])), "{}", s["slug"]);
        assert!(s["access"].as_array().unwrap().len() >= 3, "the rules are kept: {}", s["access"]);
    }
    // They let nobody in, and the agent with a key is served as before.
    assert_eq!(g.rpc("not-a-key-and-no-token", "tools/list", json!({})).await.status, 401);
    assert!(!g.tools(&key).await.is_empty());
}

const PAUSED: &str = "An operator paused this agent.";

/// Whether this caller is refused as a paused one: the call, and the list of tools.
async fn is_paused(g: &Gateway, base: &str, token: &str) -> bool {
    let call = g.rpc_to(base, token, "tools/call", json!({ "name": "shop_getOrder", "arguments": { "id": 1001 } })).await.ok();
    let list = g.rpc_to(base, token, "tools/list", json!({})).await;
    let refused = call["result"]["isError"] == true && text(&call["result"]) == PAUSED;
    assert_eq!(refused, list.status == 403 && list.body["error"]["code"] == -32030, "the call and the list agree: {call} {}", list.body);
    assert!(refused || call["result"]["isError"] == false, "{call}");
    refused
}

/// A person who signs in is paused like an agent with a key. The stop is kept under the name with
/// the issuer, which that person carries however many issuers are trusted.
#[tokio::test]
async fn a_person_who_signs_in_can_be_paused() {
    let idp = issuer().await;
    let g = start_with(&["--oidc-issuers", &idp.url]).await;
    g.ready(json!({})).await;
    rules(&g, &[&format!("group:{}#support", idp.url)]).await.ok();
    let aud = format!("{}/mcp/ops", g.url);
    let (alice, bob) = (idp.token(json!({ "aud": aud })), idp.token(json!({ "aud": aud, "sub": "bob" })));
    assert!(!is_paused(&g, &g.url, &alice).await && !is_paused(&g, &g.url, &bob).await);

    let long = format!("user:{}#alice", idp.url);
    let p = g.api("POST", "/pauses", json!({ "subject": "user:alice", "reason": "Left the team" })).await.ok();
    assert_eq!((p["already"].clone(), p["pause"]["subject"].as_str()), (json!(false), Some(long.as_str())));
    let before = g.demo.with(|d| d.received);
    assert!(is_paused(&g, &g.url, &alice).await);
    assert!(
        is_paused(&g, &g.url, &idp.token(json!({ "aud": aud, "groups": ["support", "sales"] }))).await,
        "a new token is the same person"
    );
    assert_eq!(g.demo.with(|d| d.received), before);
    assert!(!is_paused(&g, &g.url, &bob).await);

    let all = g.api("GET", "/pauses", Value::Null).await.ok();
    assert_eq!(
        (all[0]["kind"].as_str(), all[0]["subject"].as_str(), all[0]["agent"].clone()),
        (Some("user"), Some(long.as_str()), Value::Null)
    );
    let log = g.audit("").await;
    let rec = log.iter().find(|r| r["action"] == "user.pause").expect("a record of the pause");
    assert_eq!(
        (rec["actor"].as_str(), rec["target"].as_str(), rec["detail"]["reason"].as_str()),
        (Some("operator:bootstrap"), Some(long.as_str()), Some("Left the team"))
    );
    assert_eq!(log.iter().find(|r| r["kind"] == "call" && r["outcome"] == "paused").expect("the refused call")["actor"], "user:alice");
    // Pausing under the other form of the name is pausing the same person again.
    assert_eq!(g.api("POST", "/pauses", json!({ "subject": long, "reason": "Again" })).await.ok()["already"], true);

    // An operator who signs in gets the approver role from a group, stops and does not start again.
    let api = format!("{}/api", g.url);
    let approver = idp.token(json!({ "aud": api, "sub": "carol", "groups": ["kronborg-approver"] }));
    assert_eq!(g.api_as(&approver, "GET", "/me", Value::Null).await.ok()["roles"], json!(["approver"]));
    let why = json!({ "subject": "user:bob", "reason": "Asked to by the owner" });
    g.api_as(&approver, "POST", "/pauses", why.clone()).await.ok();
    assert_eq!(g.api_as(&approver, "POST", "/pauses/resume", why.clone()).await.status, 403);
    assert!(is_paused(&g, &g.url, &bob).await);

    // What is not a person who signs in here is refused, with the reason. In particular this is
    // no way around the typed confirmation of the stop on everything.
    for nobody in [
        "alice",
        "user:",
        "user: ",
        "group:support",
        "agent:con_1",
        "consumer:bot",
        "everything",
        "user:https://login.elsewhere.example#alice",
    ] {
        let r = g.api("POST", "/pauses", json!({ "subject": nobody, "reason": "x" })).await;
        assert_eq!(r.status, 400, "{nobody}: {}", r.body);
    }
    assert_eq!(g.api("POST", "/pauses", json!({ "subject": "user:dave" })).await.status, 400, "a reason is needed");
    assert_eq!(g.api("GET", "/pauses", Value::Null).await.ok().as_array().unwrap().len(), 2);

    // A second issuer is trusted later, on a replica that starts then. The stop still holds there.
    let other = issuer().await;
    let (_later, url) = g.second(&["--oidc-issuers", &format!("{},{}", idp.url, other.url)]).await;
    assert!(is_paused(&g, &url, &alice).await);

    // An administrator lifts it, under either form of the name.
    let r = g.api("POST", "/pauses/resume", json!({ "subject": "user:alice", "reason": "Back" })).await.ok();
    assert_eq!((r["already"].clone(), r["was"]["reason"].as_str()), (json!(false), Some("Left the team")));
    g.api("POST", "/pauses/resume", json!({ "subject": format!("user:{}#bob", idp.url), "reason": "Back" })).await.ok();
    assert!(!is_paused(&g, &g.url, &alice).await && !is_paused(&g, &g.url, &bob).await);
    assert_eq!(g.audit("").await.iter().filter(|r| r["action"] == "user.resume").count(), 2);
}

/// With several issuers a stop says whose person it means, and holds for that one only.
#[tokio::test]
async fn with_two_issuers_a_pause_is_for_one_issuers_person() {
    let (one, two) = (issuer().await, issuer().await);
    let g = start_with(&["--oidc-issuers", &format!("{},{}", one.url, two.url)]).await;
    g.ready(json!({})).await;
    rules(&g, &[&format!("group:{}#support", one.url), &format!("group:{}#support", two.url)]).await.ok();
    let aud = format!("{}/mcp/ops", g.url);
    let (first, second) = (one.token(json!({ "aud": aud })), two.token(json!({ "aud": aud })));

    let r = g.api("POST", "/pauses", json!({ "subject": "user:alice", "reason": "Which one?" })).await;
    assert!(r.status == 400 && r.body["error"].as_str().unwrap().contains(&format!("user:{}#alice", one.url)), "{}", r.body);
    assert!(!is_paused(&g, &g.url, &first).await && !is_paused(&g, &g.url, &second).await);

    g.api("POST", "/pauses", json!({ "subject": format!("user:{}#alice", two.url), "reason": "The second one" })).await.ok();
    assert!(!is_paused(&g, &g.url, &first).await && is_paused(&g, &g.url, &second).await);
    assert_eq!(g.audit("kind=call&outcome=paused").await[0]["actor"], format!("user:{}#alice", two.url));
    // Nobody is paused, or gets around a pause, by having a subject that reads like another name.
    let posing = one.token(json!({ "aud": aud, "sub": format!("{}#alice", two.url) }));
    assert!(!is_paused(&g, &g.url, &posing).await);
}

/// A role is a group name, and a group name means what one issuer says it means.
#[tokio::test]
async fn with_two_issuers_one_of_them_signs_operators_in() {
    let (one, two) = (issuer().await, issuer().await);
    let both = format!("{},{}", one.url, two.url);
    let admin = |g: &Gateway, i: &Issuer| i.token(json!({ "aud": format!("{}/api", g.url), "groups": ["kronborg-admin"] }));

    // Nothing says which issuer's groups are roles, so no token is an operator. Operator tokens work as before.
    let g = start_with(&["--oidc-issuers", &both]).await;
    let r = g.api_as(&admin(&g, &one), "GET", "/me", Value::Null).await;
    assert_eq!((r.status, g.api_as(&admin(&g, &two), "GET", "/me", Value::Null).await.status), (401, 401));
    assert!(r.body["error"].as_str().unwrap().contains("do not name the one that signs operators in"), "{}", r.body);
    let me = g.api("GET", "/me", Value::Null).await.ok();
    assert_eq!((&me["operator_issuer"], me["issuers"].as_array().unwrap().len()), (&Value::Null, 2));

    // The settings name one. The other's group of the same name is no role.
    let g = start_with(&["--oidc-issuers", &both, "--oidc-operator-issuer", &two.url]).await;
    assert_eq!(g.api_as(&admin(&g, &one), "GET", "/me", Value::Null).await.status, 401);
    let me = g.api_as(&admin(&g, &two), "GET", "/me", Value::Null).await.ok();
    assert_eq!((me["roles"].clone(), me["label"].as_str().unwrap()), (json!(["admin"]), format!("user:{}#alice", two.url).as_str()));
    assert_eq!(me["operator_issuer"], two.url.as_str());
    // What she does is recorded under that name.
    g.api_as(&admin(&g, &two), "POST", "/consumers", json!({ "slug": "bot", "name": "bot" })).await.ok();
    assert_eq!(g.audit("kind=admin&q=consumer.create").await[0]["actor"], format!("user:{}#alice", two.url));
}

/// Two-person review knows a person across the change of names that a second issuer brings.
#[tokio::test]
async fn adding_an_issuer_does_not_let_an_author_approve_her_own_revision() {
    let (one, two) = (issuer().await, issuer().await);
    let g = start_with(&["--oidc-issuers", &one.url, "--two-person-review"]).await;
    let api = format!("{}/api", g.url);
    let token = |sub: &str| one.token(json!({ "aud": api, "sub": sub, "groups": ["kronborg-publisher", "kronborg-reviewer"] }));
    let body = json!({ "slug": "shop", "name": "Shop", "source_url": format!("{}/openapi.json", g.demo_url), "auth": { "type": "header", "name": "X-Api-Key" }, "secret": kronborg::demo::API_KEY });
    let made = g.api_as(&token("alice"), "POST", "/services", body).await.ok();
    let id = made["revision"].as_str().unwrap();
    let shown = g.api("GET", &format!("/revisions/{id}"), Value::Null).await.ok();
    assert_eq!(shown["created_by"], "user:alice");

    // The gateway is started again with a second issuer. Alice now goes by a longer name.
    let both = format!("{},{}", one.url, two.url);
    let later = replica(&g.url, &g.db, &["--oidc-issuers", &both, "--oidc-operator-issuer", &one.url, "--two-person-review"]).await;
    let url = serve(kronborg::app::router(later)).await;
    let approve = |sub: &str| {
        let req = g
            .http
            .post(format!("{url}/api/revisions/{id}/approve"))
            .bearer_auth(token(sub))
            .json(&json!({ "content_hash": shown["content_hash"] }));
        async move { req.send().await.unwrap().status().as_u16() }
    };
    assert_eq!(approve("alice").await, 403);
    assert_eq!(approve("bob").await, 200);
    let after = g.api("GET", &format!("/revisions/{id}"), Value::Null).await.ok();
    assert_eq!(after["decided_by"], format!("user:{}#bob", one.url));
}

/// An issuer that takes long to hand out its keys holds up nobody who signs in elsewhere, and
/// nobody whose key the gateway knows.
#[tokio::test]
async fn a_slow_issuer_holds_up_nobody_else() {
    let (slow, fast) = (issuer().await, issuer().await);
    let g = start_with(&["--oidc-issuers", &format!("{},{}", slow.url, fast.url)]).await;
    g.ready(json!({})).await;
    rules(&g, &["authenticated"]).await.ok();
    let aud = format!("{}/mcp/ops", g.url);
    let list = |t: String| {
        let g = &g;
        async move { g.rpc(&t, "tools/list", json!({})).await.status }
    };
    slow.slow.store(1500, Ordering::SeqCst);
    let waiting = list(slow.token(json!({ "aud": aud })));
    let meanwhile = async {
        tokio::time::sleep(Duration::from_millis(200)).await;
        let began = Instant::now();
        (list(fast.token(json!({ "aud": aud }))).await, began.elapsed())
    };
    let (first, (second, took)) = tokio::join!(waiting, meanwhile);
    assert_eq!((first, second), (200, 200));
    assert!(took < Duration::from_millis(1000), "the other issuer's caller waited {took:?}");

    // A token that names a key nobody has makes the gateway ask again, once. Meanwhile a caller
    // whose key is known is served at once.
    let asked = slow.asked.load(Ordering::SeqCst);
    let unknown = list(slow.signed("k2", json!({ "aud": aud })));
    let meanwhile = async {
        tokio::time::sleep(Duration::from_millis(200)).await;
        let began = Instant::now();
        (list(slow.token(json!({ "aud": aud }))).await, began.elapsed())
    };
    tokio::time::sleep(Duration::from_secs(31)).await;
    let (first, (second, took)) = tokio::join!(unknown, meanwhile);
    assert_eq!((first, second), (401, 200));
    assert!(took < Duration::from_millis(1000), "a caller with a known key waited {took:?}");
    assert_eq!(slow.asked.load(Ordering::SeqCst), asked + 1);
}

/// Tokens that name keys nobody has cannot make the gateway ask the issuer over and over.
#[tokio::test]
async fn made_up_key_ids_do_not_keep_the_gateway_asking() {
    let idp = issuer().await;
    let g = start_with(&["--oidc-issuers", &idp.url]).await;
    g.ready(json!({})).await;
    rules(&g, &["authenticated"]).await.ok();
    let aud = format!("{}/mcp/ops", g.url);
    assert_eq!(g.rpc(&idp.token(json!({ "aud": aud })), "tools/list", json!({})).await.status, 200);
    for i in 0..20 {
        assert_eq!(g.rpc(&idp.signed(&format!("made-up-{i}"), json!({ "aud": aud })), "tools/list", json!({})).await.status, 401);
    }
    assert_eq!(idp.asked.load(Ordering::SeqCst), 1);
    assert_eq!(g.rpc(&idp.token(json!({ "aud": aud })), "tools/list", json!({})).await.status, 200);
}
