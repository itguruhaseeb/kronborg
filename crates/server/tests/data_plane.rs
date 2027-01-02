mod common;
use common::*;
use serde_json::{Value, json};

#[tokio::test]
async fn register_review_publish_call() {
    let g = start().await;
    let (svc, rev) = g.register().await;

    // Nothing is served until a revision is approved.
    let (con, key) = g.consumer("bot").await;
    g.api(
        "POST",
        "/servers",
        json!({ "slug": "ops", "name": "Ops", "members": [{ "service_id": svc }],
        "access": [{ "subject": format!("consumer:{con}"), "max_risk": "write" }] }),
    )
    .await
    .ok();
    assert!(g.tools(&key).await.is_empty());
    g.approve(&rev).await.ok();

    // The grant stops at write, so destructive tools are invisible. Reopening an order is one of them here:
    // it is declared as undone by cancelling, and this caller cannot cancel, so for this caller it is final.
    assert_eq!(g.tools(&key).await, ["shop_createOrder", "shop_getCustomer", "shop_getOrder", "shop_listOrders", "shop_searchOrders"]);

    let r = g.call(&key, "shop_listOrders", json!({ "status": "pending", "limit": 1 })).await;
    assert_eq!(r["isError"], false);
    assert_eq!(r["resultType"], "complete");
    assert_eq!(r["structuredContent"]["orders"][0]["id"], 1002);
    assert_eq!(serde_json::from_str::<Value>(text(&r)).unwrap(), r["structuredContent"]);

    let r = g.call(&key, "shop_createOrder", json!({ "body": { "customer_id": 2, "items": [{ "sku": "X", "quantity": 2 }] } })).await;
    assert_eq!(r["structuredContent"]["id"], 1005);

    // The upstream got the stored credential and never the caller's key.
    g.demo.with(|d| {
        for (_, h) in &d.seen {
            assert_eq!(h["x-api-key"], "demo-key");
            assert!(!h.contains_key("authorization"));
            assert!(h.contains_key("traceparent"));
        }
        assert!(d.seen.last().unwrap().1.contains_key("idempotency-key"));
    });
}

#[tokio::test]
async fn sensitive_values_are_masked() {
    let g = start().await;
    let (_, key) = g.ready(json!({ "redact": ["credential", "financial", "personal"] })).await;
    let r = g.call(&key, "shop_getCustomer", json!({ "id": 1 })).await;
    let c = &r["structuredContent"];
    assert_eq!(c["card_number"], "[redacted:financial]");
    assert_eq!(c["api_key"], "[redacted:credential]");
    assert_eq!(c["email"], "[redacted:personal]");
    assert_eq!(c["tier"], "gold");
    assert!(!r.to_string().contains("4111"), "the text rendering is masked too");
    let a = g.audit("kind=call").await;
    assert_eq!(a[0]["detail"]["redacted"], json!({ "credential": 1, "financial": 1, "personal": 1 }));
}

#[tokio::test]
async fn bad_arguments_never_reach_the_upstream() {
    let g = start().await;
    let (_, key) = g.ready(json!({})).await;
    let before = g.demo.with(|d| d.seen.len());
    for args in [json!({ "status": "nope" }), json!({ "limit": 0 }), json!({ "surprise": 1 }), json!({ "limit": "ten" })] {
        let r = g.call(&key, "shop_listOrders", args).await;
        assert_eq!(r["isError"], true);
        assert!(text(&r).contains("do not match"), "{r}");
    }
    assert_eq!(g.demo.with(|d| d.seen.len()), before);
    let r = g.call(&key, "shop_getOrder", json!({ "id": 9 })).await;
    assert_eq!(r["isError"], true);
    assert_eq!(r["content"][0]["text"], "The service answered HTTP 404.");
}

#[tokio::test]
async fn unknown_and_forbidden_tools_look_the_same() {
    let g = start().await;
    let (svc, rev) = g.register().await;
    g.approve(&rev).await.ok();
    let (con, key) = g.consumer("bot").await;
    g.api(
        "POST",
        "/servers",
        json!({ "slug": "ops", "name": "Ops", "members": [{ "service_id": svc }],
        "access": [{ "subject": format!("consumer:{con}"), "tools": ["shop_get*"] }] }),
    )
    .await
    .ok();
    assert_eq!(g.tools(&key).await, ["shop_getCustomer", "shop_getOrder"]);
    let strip = |r: Reply, n: &str| r.body.to_string().replace(n, "X");
    let a = g.rpc(&key, "tools/call", json!({ "name": "shop_deleteOrder", "arguments": { "id": 1001 } })).await;
    let b = g.rpc(&key, "tools/call", json!({ "name": "shop_nothing", "arguments": {} })).await;
    assert_eq!(a.body["error"]["code"], -32602);
    assert_eq!(strip(a, "shop_deleteOrder"), strip(b, "shop_nothing"));
    let log = g.audit("kind=call").await;
    assert_eq!((log[1]["outcome"].as_str(), log[0]["outcome"].as_str()), (Some("denied"), Some("unknown_tool")));
}

fn elicits() -> Value {
    json!({ "io.modelcontextprotocol/clientCapabilities": { "elicitation": {} } })
}

#[tokio::test]
async fn destructive_calls_need_a_single_use_confirmation() {
    let g = start().await;
    // The person at the client is asked, as on every server from before 0.2.
    let (_, key) = g.ready(json!({ "confirm_by": "client" })).await;
    let exists = || g.demo.with(|d| d.orders.contains_key(&1001));
    let name = "shop_deleteOrder";

    // A client that cannot ask is refused outright.
    let r = g.rpc(&key, "tools/call", json!({ "name": name, "arguments": { "id": 1001 } })).await;
    assert_eq!((r.status, r.body["error"]["code"].as_i64()), (400, Some(-32021)));

    let r = g.rpc(&key, "tools/call", json!({ "name": name, "arguments": { "id": 1001 }, "_meta": elicits() })).await.ok();
    let r = &r["result"];
    assert_eq!(r["resultType"], "input_required");
    assert_eq!(r["inputRequests"]["confirm"]["method"], "elicitation/create");
    let state = r["requestState"].as_str().unwrap().to_string();
    let answer = |id: u64, ok: bool, state: &str| {
        json!({ "name": name, "arguments": { "id": id }, "_meta": elicits(), "requestState": state,
                "inputResponses": { "confirm": { "action": "accept", "content": { "confirm": ok } } } })
    };

    // The approval does not transfer to other arguments, cannot be altered, and a "no" is a no.
    let r = g.rpc(&key, "tools/call", answer(1002, true, &state)).await.ok();
    assert!(text(&r["result"]).contains("different call"));
    let mut forged = state.clone();
    // Change one character to one it certainly is not.
    let flip = if forged.as_bytes()[20] == b'A' { "B" } else { "A" };
    forged.replace_range(20..21, flip);
    let r = g.rpc(&key, "tools/call", answer(1001, true, &forged)).await.ok();
    assert!(text(&r["result"]).contains("not valid"));
    let r = g.rpc(&key, "tools/call", answer(1001, false, &state)).await.ok();
    assert!(text(&r["result"]).contains("declined"));
    assert!(exists());

    let r = g.rpc(&key, "tools/call", answer(1001, true, &state)).await.ok();
    assert_eq!(r["result"]["isError"], false, "{r}");
    assert!(!exists());
    let r = g.rpc(&key, "tools/call", answer(1001, true, &state)).await.ok();
    assert!(text(&r["result"]).contains("already used"));

    // Another caller cannot redeem a token it did not receive.
    let r = g.rpc(&key, "tools/call", json!({ "name": name, "arguments": { "id": 1002 }, "_meta": elicits() })).await.ok();
    let state = r["result"]["requestState"].as_str().unwrap().to_string();
    let (con2, key2) = g.consumer("other").await;
    let mut s = g.api("GET", "/servers/ops", Value::Null).await.ok();
    for k in ["url", "tools"] {
        s.as_object_mut().unwrap().remove(k);
    }
    s["access"].as_array_mut().unwrap().push(json!({ "subject": format!("consumer:{con2}"), "max_risk": "destructive" }));
    g.api("PUT", "/servers/ops", s).await.ok();
    let r = g.rpc(&key2, "tools/call", answer(1002, true, &state)).await.ok();
    assert!(text(&r["result"]).contains("different call"));
}

#[tokio::test]
async fn exempt_callers_skip_confirmation_and_legacy_clients_get_an_explanation() {
    let g = start().await;
    let (_, key) = g.ready(json!({ "confirm_by": "client" })).await;
    let legacy =
        json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": { "name": "shop_deleteOrder", "arguments": { "id": 1004 } } });
    let r = g.send("ops", &key, &[("mcp-protocol-version", "2025-11-25")], legacy.to_string()).await.ok();
    assert!(text(&r["result"]).contains("needs a person"));

    let g = start().await;
    let (svc, rev) = g.register().await;
    g.approve(&rev).await.ok();
    let (con, key) = g.consumer("nightly").await;
    g.api(
        "POST",
        "/servers",
        json!({ "slug": "ops", "name": "Ops", "members": [{ "service_id": svc }],
        "access": [{ "subject": format!("consumer:{con}"), "max_risk": "destructive", "skip_confirmation": true }] }),
    )
    .await
    .ok();
    let r = g.call(&key, "shop_deleteOrder", json!({ "id": 1004 })).await;
    assert_eq!(r["isError"], false);
}

#[tokio::test]
async fn limits_and_quotas() {
    let g = start().await;
    let (_, key) = g.ready(json!({ "rate_per_minute": 3 })).await;
    let mut limited = 0;
    for _ in 0..8 {
        let r = g.call(&key, "shop_getOrder", json!({ "id": 1001 })).await;
        limited += i32::from(r["isError"] == true && text(&r).contains("Rate limit"));
    }
    // The limit looks at the last 60 seconds, so the turn of a minute during the loop allows nothing more.
    assert_eq!(limited, 5);

    let c = g.api("GET", "/consumers", Value::Null).await.ok()[0].clone();
    let id = c["id"].as_str().unwrap();
    g.api("PUT", &format!("/consumers/{id}"), json!({ "slug": "bot", "name": "Bot", "daily_quota": 2 })).await.ok();
    let mut s = g.api("GET", "/servers/ops", Value::Null).await.ok();
    for k in ["url", "tools"] {
        s.as_object_mut().unwrap().remove(k);
    }
    s["rate_per_minute"] = 0.into();
    g.api("PUT", "/servers/ops", s).await.ok();
    let mut out = vec![];
    for _ in 0..4 {
        out.push(g.call(&key, "shop_getOrder", json!({ "id": 1001 })).await["isError"].as_bool().unwrap());
    }
    assert_eq!(out, [false, false, true, true]);
}

#[tokio::test]
async fn upstream_trouble_is_contained() {
    let g = start().await;
    let spec = json!({ "openapi": "3.1.0", "info": { "title": "t", "version": "1" }, "servers": [{ "url": g.demo_url }], "paths": {
        "/status/{code}": { "get": { "operationId": "status", "parameters": [{ "name": "code", "in": "path", "required": true, "schema": { "type": "integer" } }] } },
        "/slow": { "get": { "operationId": "slow", "parameters": [{ "name": "ms", "in": "query", "schema": { "type": "integer" } }] } },
        "/large": { "get": { "operationId": "large", "parameters": [{ "name": "bytes", "in": "query", "schema": { "type": "integer" } }] } },
        "/echo/{text}": { "get": { "operationId": "echo", "parameters": [{ "name": "text", "in": "path", "required": true, "schema": { "type": "string" } }] } } } });
    let v = g
        .api(
            "POST",
            "/services",
            json!({ "slug": "t", "name": "T", "spec": spec.to_string(), "auth": { "type": "header", "name": "X-Api-Key" },
        "secret": "demo-key", "settings": { "timeout_ms": 300, "max_response_bytes": 2048, "retries": 1 } }),
        )
        .await
        .ok();
    g.approve(v["revision"].as_str().unwrap()).await.ok();
    let (con, key) = g.consumer("bot").await;
    g.api("POST", "/servers", json!({ "slug": "ops", "name": "Ops", "members": [{ "service_id": v["id"] }], "access": [{ "subject": format!("consumer:{con}") }] })).await.ok();

    let r = g.call(&key, "t_large", json!({ "bytes": 100_000 })).await;
    assert!(text(&r).contains("larger than 2048"));
    let r = g.call(&key, "t_slow", json!({ "ms": 5_000 })).await;
    assert!(text(&r).contains("300 ms"));
    let r = g.call(&key, "t_status", json!({ "code": 302 })).await;
    assert!(text(&r).contains("redirect"), "redirects are not followed");
    let r = g.call(&key, "t_echo", json!({ "text": "a/../../orders?x=1#y" })).await;
    assert_eq!(r["structuredContent"]["text"], "a/../../orders?x=1#y", "arguments arrive intact and stay in their segment");

    // Retries happen for idempotent tools, and repeated failures open the breaker.
    let n = g.demo.with(|d| d.seen.len());
    g.call(&key, "t_status", json!({ "code": 503 })).await;
    assert_eq!(g.demo.with(|d| d.seen.len()), n + 2);
    for _ in 0..5 {
        g.call(&key, "t_status", json!({ "code": 500 })).await;
    }
    let n = g.demo.with(|d| d.seen.len());
    let r = g.call(&key, "t_echo", json!({ "text": "x" })).await;
    assert!(text(&r).contains("paused"));
    assert_eq!(g.demo.with(|d| d.seen.len()), n);
}

#[tokio::test]
async fn search_mode_shows_two_tools_and_applies_the_same_rules() {
    let g = start().await;
    let (_, key) = g.ready(json!({ "mode": "search", "confirm_by": "client" })).await;
    assert_eq!(g.tools(&key).await, ["search_tools", "call_tool"]);
    let r = g.call(&key, "search_tools", json!({ "query": "give the money back for an order", "limit": 2 })).await;
    let r2 = g.call(&key, "search_tools", json!({ "query": "refund" })).await;
    assert_eq!(r2["structuredContent"]["tools"][0]["name"], "shop_refundOrder", "{r}");
    let r = g.call(&key, "call_tool", json!({ "name": "shop_getOrder", "arguments": { "id": 1001 } })).await;
    assert_eq!(r["structuredContent"]["id"], 1001);
    let r = g
        .rpc(&key, "tools/call", json!({ "name": "call_tool", "arguments": { "name": "shop_deleteOrder", "arguments": { "id": 1001 } } }))
        .await;
    assert_eq!(r.body["error"]["code"], -32021, "confirmation still applies");
    let r = g.rpc(&key, "tools/call", json!({ "name": "call_tool", "arguments": { "name": "nope" } })).await;
    assert_eq!(r.body["error"]["code"], -32602);
}

/// Two replicas count a caller's calls together, and the last free place goes to one call only,
/// however many arrive at both at the same moment.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn replicas_share_one_rate_limit() {
    // With SQLite there is one process, which counts in memory.
    if std::env::var("TEST_POSTGRES_URL").is_err() {
        return;
    }
    let g = start().await;
    let (_, key) = g.ready(json!({ "rate_per_minute": 7 })).await;
    let (_two, other) = g.second(&[]).await;
    let ask = |n: usize| {
        let (g, key, base) = (&g, &key, if n.is_multiple_of(2) { g.url.clone() } else { other.clone() });
        async move {
            let args = json!({ "name": "shop_getOrder", "arguments": { "id": 1001 } });
            g.rpc_to(&base, key, "tools/call", args).await.ok()["result"].clone()
        }
    };
    let answers = futures_util::future::join_all((0..60).map(ask)).await;
    let passed = answers.iter().filter(|r| r["isError"] == false).count();
    let refused = answers.iter().filter(|r| text(r).contains("Rate limit")).count();
    assert_eq!((passed, refused), (7, 53));
    // Each replica says how long the wait is, from what both counted.
    for n in 0..2 {
        let r = ask(n).await;
        let seconds: i64 = text(&r).trim_start_matches("Rate limit reached. Try again in ").split(' ').next().unwrap().parse().unwrap();
        assert!((50..=60).contains(&seconds), "{}", text(&r));
    }
}

/// Replicas whose clocks differ still count together: the second a call is counted in is the
/// database's. Each replica here is told another time, two of them seconds apart, and all are
/// asked at the same moment, again and again, for a caller of its own in each round.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn replicas_with_different_clocks_share_one_rate_limit() {
    if std::env::var("TEST_POSTGRES_URL").is_err() {
        return;
    }
    let g = start().await;
    let (two, _) = g.second(&[]).await;
    let (three, _) = g.second(&[]).await;
    let now = chrono::Utc::now().timestamp();
    for round in 0..25 {
        let key = format!("ops|clocks-{round}");
        let asks = (0..60).map(|n| {
            let (app, at) = [(&g.app, now), (&two, now + 1), (&three, now - 2)][n % 3];
            let (app, key) = (app.clone(), key.clone());
            tokio::spawn(async move { app.limiter.per_minute(&key, 7, at).await })
        });
        let verdicts: Vec<_> = futures_util::future::join_all(asks).await.into_iter().map(Result::unwrap).collect();
        let passed = verdicts.iter().filter(|v| **v == kronborg::limits::Verdict::Allowed).count();
        assert_eq!(passed, 7, "round {round}: {verdicts:?}");
        // The wait is told from the database's time as well, whatever the replica's own says.
        for v in verdicts {
            assert!(matches!(v, kronborg::limits::Verdict::Allowed | kronborg::limits::Verdict::Limited(58..=60)), "{v:?}");
        }
    }
}

/// A chart that is installed starts its replicas at the same moment, on a database with nothing in
/// it. On PostgreSQL two of them both found a table missing and both created it, and one gave up
/// with "already exists" although the statement says IF NOT EXISTS.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn replicas_that_start_together_on_an_empty_database_all_start() {
    // SQLite is one file for one process. Only PostgreSQL has replicas that start together.
    if std::env::var("TEST_POSTGRES_URL").is_err() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let db = database(dir.path()).await;
    let starts = (0..6).map(|n| {
        let db = db.clone();
        tokio::spawn(async move { replica(&format!("http://127.0.0.1:{}", 19_000 + n), &db, &[]).await })
    });
    for (n, started) in futures_util::future::join_all(starts).await.into_iter().enumerate() {
        assert!(started.is_ok(), "replica {n} gave up at its start: {:?}", started.err());
    }
}
