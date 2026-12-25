mod common;
use aws_lc_rs::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair};
use axum::{Json, Router, routing::get};
use common::*;
use jsonwebtoken::{Algorithm, EncodingKey, Header, encode, jwk::Jwk};
use serde_json::{Value, json};
use std::sync::Arc;

struct Issuer {
    url: String,
    key: EncodingKey,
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
    let r = Router::new()
        .route("/.well-known/openid-configuration", get(move || async move { Json((*meta).clone()) }))
        .route("/keys", get(move || async move { Json(json!({ "keys": [jwk] })) }));
    tokio::spawn(async move { axum::serve(l, r).await.unwrap() });
    Issuer { url, key }
}

impl Issuer {
    fn token(&self, change: Value) -> String {
        let now = chrono::Utc::now().timestamp();
        let mut c = json!({ "iss": self.url, "sub": "alice", "exp": now + 300, "nbf": now - 5, "scope": "openid mcp:tools", "groups": ["support"] });
        for (k, v) in change.as_object().unwrap() {
            c[k] = v.clone();
        }
        let mut h = Header::new(Algorithm::ES256);
        h.kid = Some("k1".into());
        encode(&h, &c, &self.key).unwrap()
    }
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
    let imposter = Issuer { url: idp.url.clone(), key: issuer().await.key };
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
    let t = idp.token(json!({ "aud": api, "groups": ["toolgantry-publisher"] }));
    let me = g.api_as(&t, "GET", "/me", Value::Null).await.ok();
    assert_eq!(me["roles"], json!(["publisher"]));
    assert_eq!(g.api_as(&t, "GET", "/audit", Value::Null).await.status, 403);
    let t = idp.token(json!({ "aud": api, "groups": ["other"] }));
    assert_eq!(g.api_as(&t, "GET", "/me", Value::Null).await.status, 401);
    let t = idp.token(json!({ "aud": format!("{}/mcp/ops", g.url), "groups": ["toolgantry-admin"] }));
    assert_eq!(g.api_as(&t, "GET", "/me", Value::Null).await.status, 401);
}
