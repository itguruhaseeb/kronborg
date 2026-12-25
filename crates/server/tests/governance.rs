mod common;
use common::*;
use serde_json::{Value, json};

async fn operator(g: &Gateway, name: &str, roles: &[&str]) -> String {
    g.api("POST", "/operators", json!({ "name": name, "roles": roles })).await.ok()["token"].as_str().unwrap().into()
}

#[tokio::test]
async fn roles_limit_what_operators_can_do() {
    let g = start().await;
    let publisher = operator(&g, "pat", &["publisher"]).await;
    let reviewer = operator(&g, "rae", &["reviewer"]).await;
    let auditor = operator(&g, "ali", &["auditor"]).await;
    let (_, rev) = g.register().await;
    let svc = json!({ "slug": "x", "name": "X", "source_url": format!("{}/openapi.json", g.demo_url) });
    let ok = json!({ "content_hash": "" });
    let approve = format!("/revisions/{rev}/approve");
    for (who, method, path, body, want) in [
        (&publisher, "POST", "/services", svc.clone(), 201),
        (&reviewer, "POST", "/services", svc.clone(), 403),
        (&auditor, "POST", "/services", svc, 403),
        (&publisher, "POST", approve.as_str(), ok.clone(), 403),
        (&reviewer, "POST", approve.as_str(), ok, 409),
        (&publisher, "POST", "/servers", json!({ "slug": "s", "name": "S" }), 403),
        (&publisher, "GET", "/audit", Value::Null, 403),
        (&auditor, "GET", "/audit", Value::Null, 200),
        (&auditor, "GET", "/operators", Value::Null, 403),
        (&publisher, "POST", "/operators", json!({ "name": "me2", "roles": ["admin"] }), 403),
        (&auditor, "GET", "/services", Value::Null, 200),
    ] {
        let r = g.api_as(who, method, path, body).await;
        assert_eq!(r.status, want, "{method} {path}: {}", r.body);
    }
    for bad in ["", "tgo_wrong", "nonsense"] {
        assert_eq!(g.api_as(bad, "GET", "/services", Value::Null).await.status, 401);
    }
    // A consumer key is not an operator token.
    let (_, key) = g.consumer("bot").await;
    assert_eq!(g.api_as(&key, "GET", "/services", Value::Null).await.status, 401);
}

#[tokio::test]
async fn two_person_review_blocks_authors_and_editors() {
    let g = start_with(&["--two-person-review"]).await;
    let a = operator(&g, "ann", &["publisher", "reviewer"]).await;
    let b = operator(&g, "ben", &["publisher", "reviewer"]).await;
    let (_, rev) = g.register().await;
    assert_eq!(g.approve(&rev).await.status, 403, "the author");
    g.api_as(&a, "PATCH", &format!("/revisions/{rev}"), json!({ "overrides": { "refundOrder": { "enabled": false } } })).await.ok();
    let hash = g.api("GET", &format!("/revisions/{rev}"), Value::Null).await.ok()["content_hash"].clone();
    let d = json!({ "content_hash": hash });
    assert_eq!(g.api_as(&a, "POST", &format!("/revisions/{rev}/approve"), d.clone()).await.status, 403, "an editor");
    g.api_as(&b, "POST", &format!("/revisions/{rev}/approve"), d.clone()).await.ok();
    assert_eq!(g.api_as(&b, "POST", &format!("/revisions/{rev}/approve"), d).await.status, 409, "only once");
}

#[tokio::test]
async fn approval_covers_exactly_what_was_reviewed() {
    let g = start().await;
    let (_, rev) = g.register().await;
    let seen = g.api("GET", &format!("/revisions/{rev}"), Value::Null).await.ok()["content_hash"].clone();
    g.api("PATCH", &format!("/revisions/{rev}"), json!({ "overrides": { "deleteOrder": { "risk": "read" } } })).await.ok();
    let r = g.api("POST", &format!("/revisions/{rev}/approve"), json!({ "content_hash": seen })).await;
    assert_eq!(r.status, 409);
    g.approve(&rev).await.ok();
    let r = g.api("PATCH", &format!("/revisions/{rev}"), json!({ "overrides": {} })).await;
    assert_eq!(r.status, 409, "live revisions do not change");
}

#[tokio::test]
async fn a_poisoned_update_waits_for_review() {
    let g = start().await;
    let (svc, key) = g.ready(json!({})).await;
    let describe = async || {
        let v = g.rpc(&key, "tools/list", json!({})).await.ok();
        v["result"]["tools"].as_array().unwrap().iter().find(|t| t["name"] == "shop_getOrder").map(|t| t["description"].to_string())
    };
    let before = describe().await.unwrap();
    assert_eq!(g.api("POST", &format!("/services/{svc}/check"), json!({})).await.ok()["result"], "unchanged");

    g.demo.with(|d| d.spec_version = 2);
    assert_eq!(g.api("POST", &format!("/services/{svc}/check"), json!({})).await.ok()["result"], "changed");
    assert_eq!(describe().await.unwrap(), before, "agents still see the approved text");

    let p = g.api("GET", "/revisions", Value::Null).await.ok();
    let rev = g.api("GET", &format!("/revisions/{}", p[0]["id"].as_str().unwrap()), Value::Null).await.ok();
    assert_eq!((rev["origin"].as_str(), rev["created_by"].as_str()), (Some("drift"), Some("gateway")));
    assert_eq!(rev["diff"]["added"], json!(["shipOrder"]));
    let changed = rev["diff"]["changed"].as_array().unwrap();
    assert_eq!(changed.iter().map(|c| c["name"].as_str().unwrap()).collect::<Vec<_>>(), ["deleteOrder", "getOrder", "listOrders"]);
    assert_eq!(changed[2]["breaking"], json!(["limit is now required"]));
    // The new definition also claims that deleting can be undone. That asks for less caution, so it is called out.
    assert_eq!(changed[0]["fields"], json!(["effect"]));
    assert!(changed[0]["security"][0].as_str().unwrap().contains("less caution"), "{}", changed[0]);
    let delete = rev["effective"].as_array().unwrap().iter().find(|t| t["name"] == "deleteOrder").unwrap();
    assert_eq!((delete["risk"].as_str(), delete["declared"]["in_force"].as_bool()), (Some("destructive"), Some(false)));
    let tool = rev["effective"].as_array().unwrap().iter().find(|t| t["name"] == "getOrder").unwrap();
    assert_eq!(tool["enabled"], false, "a tool with a high-severity finding starts switched off");
    assert!(rev["previous"]["getOrder"]["description"].as_str().unwrap().starts_with("Get one order"));

    // Checking again does not pile up revisions, and neither does it after a rejection.
    g.api("POST", &format!("/services/{svc}/check"), json!({})).await.ok();
    assert_eq!(g.api("GET", "/revisions", Value::Null).await.ok().as_array().unwrap().len(), 1);
    g.api("POST", &format!("/revisions/{}/reject", rev["id"].as_str().unwrap()), json!({ "note": "poisoned" })).await.ok();
    g.api("POST", &format!("/services/{svc}/check"), json!({})).await.ok();
    assert!(g.api("GET", "/revisions", Value::Null).await.ok().as_array().unwrap().is_empty());
}

#[tokio::test]
async fn quarantine_withholds_changed_tools() {
    let g = start().await;
    let (svc, key) = g.ready(json!({})).await;
    g.api("PATCH", &format!("/services/{svc}"), json!({ "settings": { "quarantine_on_drift": true } })).await.ok();
    g.demo.with(|d| d.spec_version = 2);
    g.api("POST", &format!("/services/{svc}/check"), json!({})).await.ok();
    assert_eq!(
        g.tools(&key).await,
        [
            "shop_cancelOrder",
            "shop_createOrder",
            "shop_getCustomer",
            "shop_notifyCustomer",
            "shop_refundOrder",
            "shop_reopenOrder",
            "shop_searchOrders"
        ]
    );
}

#[tokio::test]
async fn credentials_stay_with_the_host_they_were_stored_for() {
    let g = start().await;
    let (svc, key) = g.ready(json!({})).await;
    // Pointing the service at another host is a reviewed change, and even then the credential stays behind.
    let other = toolgantry::demo::Demo::default();
    let url = serve(toolgantry::demo::router(other.clone())).await;
    let r = g
        .api("POST", &format!("/services/{svc}/revisions"), json!({ "spec": toolgantry::demo::spec(1).to_string(), "base_url": url }))
        .await
        .ok();
    let id = r["revision"].as_str().unwrap();
    assert_eq!(g.call(&key, "shop_getOrder", json!({ "id": 1001 })).await["isError"], false);
    g.approve(id).await.ok();
    let r = g.call(&key, "shop_getOrder", json!({ "id": 1001 })).await;
    assert!(text(&r).contains("different host"), "{r}");
    assert!(other.with(|d| d.seen.is_empty()));
    g.api(
        "PUT",
        &format!("/services/{svc}/credential"),
        json!({ "auth": { "type": "header", "name": "X-Api-Key" }, "secret": "demo-key" }),
    )
    .await
    .ok();
    assert_eq!(g.call(&key, "shop_getOrder", json!({ "id": 1001 })).await["isError"], false);
}

#[tokio::test]
async fn secrets_never_come_back() {
    let g = start().await;
    let (svc, _) = g.ready(json!({})).await;
    let mut all = String::new();
    for p in ["/services", "/servers", "/consumers", "/operators", "/audit?limit=1000", "/overview"] {
        all += &g.api("GET", p, Value::Null).await.ok().to_string();
    }
    all += &g.api("GET", &format!("/services/{svc}"), Value::Null).await.ok().to_string();
    assert!(
        !all.contains("demo-key") && !all.contains(ADMIN) && !all.contains("tgk_")
            || all.matches("tgk_").count() == all.matches("…").count() - 1,
        "only shortened hints may appear"
    );
    let rows = g.app.db.secrets().await.unwrap();
    assert!(!rows[0].2.contains("demo-key"));
}

#[tokio::test]
async fn private_addresses_are_refused_by_default() {
    let g = start_with(&["--egress-allow", "10.99.0.0/16"]).await;
    let r = g.api("POST", "/services", json!({ "slug": "x", "name": "X", "source_url": format!("{}/openapi.json", g.demo_url) })).await;
    assert_eq!(r.status, 400);
    assert!(r.body["error"].as_str().unwrap().contains("private or reserved"), "{}", r.body);
    let r = g
        .api(
            "POST",
            "/services",
            json!({ "slug": "x", "name": "X", "spec": toolgantry::demo::spec(1).to_string(), "base_url": "http://169.254.169.254" }),
        )
        .await;
    assert_eq!(r.status, 400);
}

#[tokio::test]
async fn revoked_disabled_and_expired_keys_stop_working() {
    let g = start().await;
    let (_, key) = g.ready(json!({})).await;
    assert_eq!(g.rpc(&key, "tools/list", json!({})).await.status, 200);
    let c = g.api("GET", "/consumers", Value::Null).await.ok()[0].clone();
    let id = c["id"].as_str().unwrap();
    g.api("PUT", &format!("/consumers/{id}"), json!({ "slug": "bot", "name": "Bot", "disabled": true })).await.ok();
    let r = g.rpc(&key, "tools/list", json!({})).await;
    assert_eq!(r.status, 401);
    assert!(r.headers["www-authenticate"].to_str().unwrap().starts_with("Bearer"));
    g.api("PUT", &format!("/consumers/{id}"), json!({ "slug": "bot", "name": "Bot" })).await.ok();
    assert_eq!(g.rpc(&key, "tools/list", json!({})).await.status, 200);
    g.api("DELETE", &format!("/consumers/{id}"), Value::Null).await;
    assert_eq!(g.rpc(&key, "tools/list", json!({})).await.status, 401);
}

#[tokio::test]
async fn the_last_administrator_cannot_be_revoked() {
    let g = start().await;
    let ops = g.api("GET", "/operators", Value::Null).await.ok();
    let id = ops[0]["id"].as_str().unwrap();
    assert_eq!(g.api("DELETE", &format!("/credentials/{id}"), Value::Null).await.status, 409);
    operator(&g, "second", &["admin"]).await;
    assert_eq!(g.api("DELETE", &format!("/credentials/{id}"), Value::Null).await.status, 204);
    assert_eq!(g.api("GET", "/services", Value::Null).await.status, 401);
}

#[tokio::test]
async fn audit_tampering_is_detected() {
    let g = start().await;
    let (_, key) = g.ready(json!({})).await;
    for _ in 0..5 {
        g.call(&key, "shop_getOrder", json!({ "id": 1001 })).await;
    }
    let a = g.audit("kind=call").await;
    assert_eq!(a.len(), 5);
    assert_eq!((a[0]["actor"].as_str(), a[0]["target"].as_str()), (Some("consumer:bot"), Some("ops/shop")));
    assert_eq!(a[0]["detail"]["arguments"], json!(["id"]), "names are kept, values are not");
    let verify = async || g.api("GET", "/audit/verify", Value::Null).await.ok();
    assert_eq!(verify().await["ok"], true);

    let run = async |q: &'static str| sqlx::query(q).execute(&g.app.db.pool).await.unwrap();
    run("UPDATE audit SET actor = 'consumer:else' WHERE seq = 3").await;
    let v = verify().await;
    assert_eq!((v["ok"].as_bool(), v["chains"][0]["problem"].as_str()), (Some(false), Some("record 3 was altered")));
    run("DELETE FROM audit WHERE seq = 3").await;
    assert!(verify().await["chains"][0]["problem"].as_str().unwrap().contains("missing"));
}

#[tokio::test]
async fn a_later_chain_exposes_truncation_of_an_earlier_one() {
    let g = start().await;
    let (_, key) = g.ready(json!({})).await;
    g.call(&key, "shop_getOrder", json!({ "id": 1001 })).await;
    g.audit("").await;
    let second = replica(&g.url, &g.db, &[]).await;
    tokio::time::sleep(std::time::Duration::from_millis(150)).await;
    assert_eq!(g.api("GET", "/audit/verify", Value::Null).await.ok()["ok"], true);
    sqlx::query("DELETE FROM audit WHERE kind = 'call'").execute(&second.db.pool).await.unwrap();
    let v = g.api("GET", "/audit/verify", Value::Null).await.ok();
    assert_eq!(v["ok"], false, "{v}");
}

#[tokio::test]
async fn replicas_converge() {
    let g = start().await;
    let (_, key) = g.ready(json!({})).await;
    let second = replica(&g.url, &g.db, &[]).await;
    let url = serve(toolgantry::app::router(second)).await;
    let status = async || {
        g.http
            .post(format!("{url}/mcp/ops"))
            .bearer_auth(&key)
            .body(r#"{"jsonrpc":"2.0","id":1,"method":"ping"}"#)
            .send()
            .await
            .unwrap()
            .status()
            .as_u16()
    };
    assert_eq!(status().await, 200);
    let c = g.api("GET", "/consumers", Value::Null).await.ok();
    g.api("DELETE", &format!("/credentials/{}", c[0]["keys"][0]["id"].as_str().unwrap()), Value::Null).await;
    tokio::time::sleep(std::time::Duration::from_millis(2_500)).await;
    assert_eq!(status().await, 401, "a key revoked on one replica stops working on the other");
}

#[tokio::test]
async fn console_sessions_need_the_custom_header() {
    let g = start().await;
    let r = g.http.post(format!("{}/session", g.api)).json(&json!({ "token": ADMIN })).send().await.unwrap();
    let c = r.headers()["set-cookie"].to_str().unwrap().to_string();
    assert!(c.contains("HttpOnly") && c.contains("SameSite=Strict") && !c.contains(ADMIN));
    let c = c.split(';').next().unwrap().to_string();
    let get = g.http.get(format!("{}/me", g.api)).header("cookie", &c).send().await.unwrap();
    assert_eq!(get.status(), 200);
    let post = |h: bool| {
        let r = g.http.post(format!("{}/consumers", g.api)).header("cookie", &c).json(&json!({ "slug": "c", "name": "C" }));
        if h { r.header("x-toolgantry-console", "1") } else { r }.send()
    };
    assert_eq!(post(false).await.unwrap().status(), 403);
    assert_eq!(post(true).await.unwrap().status(), 201);
    let r = g.http.post(format!("{}/session", g.api)).json(&json!({ "token": "tgo_nope" })).send().await.unwrap();
    assert_eq!(r.status(), 401);
}
