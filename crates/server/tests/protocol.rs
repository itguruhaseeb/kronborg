mod common;
use common::*;
use futures_util::StreamExt;
use serde_json::{Value, json};
use std::time::Duration;

fn body(method: &str, params: Value) -> String {
    json!({ "jsonrpc": "2.0", "id": "a", "method": method, "params": params }).to_string()
}
fn meta() -> Value {
    json!({ "io.modelcontextprotocol/protocolVersion": MODERN, "io.modelcontextprotocol/clientCapabilities": {} })
}

/// Headers, body, expected status and JSON-RPC error code (0 for none).
type Case<'a> = (Vec<(&'a str, &'a str)>, String, u16, i64);

#[tokio::test]
async fn headers_and_body_must_agree() {
    let g = start().await;
    let (_, key) = g.ready(json!({})).await;
    let v = ("mcp-protocol-version", MODERN);
    let list = ("mcp-method", "tools/list");
    let call = json!({ "name": "shop_getOrder", "arguments": { "id": 1001 }, "_meta": meta() });
    let b64 = "=?base64?c2hvcF9nZXRPcmRlcg==?=";
    let cases: Vec<Case> = vec![
        (vec![v, list], body("tools/list", json!({ "_meta": meta() })), 200, 0),
        (vec![list], body("tools/list", json!({ "_meta": meta() })), 400, -32020),
        (vec![v], body("tools/list", json!({ "_meta": meta() })), 400, -32020),
        (vec![v, ("mcp-method", "tools/call")], body("tools/list", json!({ "_meta": meta() })), 400, -32020),
        (vec![("mcp-protocol-version", "2025-11-25"), list], body("tools/list", json!({ "_meta": meta() })), 400, -32020),
        (vec![v, list], body("tools/list", json!({})), 400, -32602),
        (vec![v, list], body("tools/list", json!({ "_meta": { "io.modelcontextprotocol/protocolVersion": MODERN } })), 400, -32602),
        (vec![("mcp-protocol-version", "1900-01-01"), list], body("tools/list", json!({})), 400, -32022),
        (vec![v, ("mcp-method", "nope")], body("nope", json!({ "_meta": meta() })), 404, -32601),
        (vec![v, ("mcp-method", "tools/call")], body("tools/call", call.clone()), 400, -32020),
        (vec![v, ("mcp-method", "tools/call"), ("mcp-name", "shop_deleteOrder")], body("tools/call", call.clone()), 400, -32020),
        (vec![v, ("mcp-method", "tools/call"), ("mcp-name", b64)], body("tools/call", call), 200, 0),
        (vec![], "{".into(), 400, -32700),
        (vec![], "[]".into(), 400, -32600),
        (vec![], json!({ "jsonrpc": "2.0", "id": null, "method": "ping" }).to_string(), 400, -32600),
    ];
    for (i, (h, b, status, code)) in cases.into_iter().enumerate() {
        let r = g.send("ops", &key, &h, b).await;
        assert_eq!((r.status, r.body["error"]["code"].as_i64().unwrap_or(0)), (status, code), "case {i}: {}", r.body);
    }
    let r = g.send("ops", &key, &[], json!({ "jsonrpc": "2.0", "method": "notifications/initialized" }).to_string()).await;
    assert_eq!(r.status, 202);
    for m in [reqwest::Method::GET, reqwest::Method::DELETE] {
        let r = g.http.request(m, format!("{}/mcp/ops", g.url)).bearer_auth(&key).send().await.unwrap();
        assert_eq!(r.status(), 405);
    }
}

#[tokio::test]
async fn discover_and_legacy_handshake() {
    let g = start().await;
    let (_, key) = g.ready(json!({ "instructions": "Be careful." })).await;
    let r = g.rpc(&key, "server/discover", json!({})).await.ok();
    let r = &r["result"];
    assert_eq!(r["supportedVersions"][0], MODERN);
    assert_eq!(r["instructions"], "Be careful.");
    assert!(r["ttlMs"].as_u64().is_some() && r["cacheScope"] == "private");
    assert!(r["_meta"]["io.modelcontextprotocol/serverInfo"]["name"].is_string());

    for (asked, got) in [("2025-06-18", "2025-06-18"), ("2024-11-05", "2025-11-25")] {
        let r =
            g.send("ops", &key, &[], body("initialize", json!({ "protocolVersion": asked, "capabilities": {}, "clientInfo": {} }))).await;
        assert!(!r.headers.contains_key("mcp-session-id"));
        assert_eq!(r.ok()["result"]["protocolVersion"], got);
    }
    let r = g.send("ops", &key, &[("mcp-protocol-version", "2025-06-18")], body("tools/list", json!({}))).await.ok();
    assert_eq!(r["result"]["tools"].as_array().unwrap().len(), 10);
    assert!(r["result"].get("resultType").is_none(), "legacy results keep the legacy shape");
}

#[tokio::test]
async fn foreign_origins_are_refused() {
    let g = start_with(&["--allowed-origins", "https://ok.test"]).await;
    let (_, key) = g.ready(json!({})).await;
    for (o, want) in [("https://evil.test", 403), ("null", 403), ("https://ok.test", 200), (g.url.as_str(), 200)] {
        let r = g.send("ops", &key, &[("origin", o)], body("ping", json!({}))).await;
        assert_eq!(r.status, want, "{o}");
    }
}

#[tokio::test]
async fn long_lists_are_paged() {
    let g = start().await;
    let paths: serde_json::Map<String, Value> = (0..620)
        .map(|i| (format!("/r{i}"), json!({ "get": { "operationId": format!("op{i:03}"), "summary": "Reads a thing" } })))
        .collect();
    let spec = json!({ "openapi": "3.1.0", "info": { "title": "t", "version": "1" }, "servers": [{ "url": g.demo_url }], "paths": paths });
    let v = g.api("POST", "/services", json!({ "slug": "big", "name": "Big", "spec": spec.to_string() })).await.ok();
    g.approve(v["revision"].as_str().unwrap()).await.ok();
    let (con, key) = g.consumer("bot").await;
    g.api("POST", "/servers", json!({ "slug": "ops", "name": "Ops", "members": [{ "service_id": v["id"] }], "access": [{ "subject": format!("consumer:{con}") }] })).await.ok();
    let (mut names, mut cursor, mut pages) = (vec![], Value::Null, 0);
    loop {
        let r = g.rpc(&key, "tools/list", json!({ "cursor": cursor })).await.ok();
        names.extend(r["result"]["tools"].as_array().unwrap().iter().map(|t| t["name"].as_str().unwrap().to_string()));
        cursor = r["result"]["nextCursor"].clone();
        pages += 1;
        if cursor.is_null() {
            break;
        }
    }
    assert_eq!((names.len(), pages), (620, 3));
    names.dedup();
    assert_eq!(names.len(), 620);
    let r = g.rpc(&key, "tools/list", json!({ "cursor": "%%%" })).await;
    assert_eq!(r.body["error"]["code"], -32602);
}

#[tokio::test]
async fn listeners_hear_about_changes_and_lose_the_stream_with_their_access() {
    let g = start().await;
    let (svc, key) = g.ready(json!({})).await;
    let mut p = json!({ "notifications": { "toolsListChanged": true, "promptsListChanged": true }, "_meta": meta() });
    p["_meta"]["io.modelcontextprotocol/protocolVersion"] = MODERN.into();
    let res = g
        .http
        .post(format!("{}/mcp/ops", g.url))
        .bearer_auth(&key)
        .header("mcp-protocol-version", MODERN)
        .header("mcp-method", "subscriptions/listen")
        .body(body("subscriptions/listen", p))
        .send()
        .await
        .unwrap();
    assert_eq!(res.headers()["content-type"], "text/event-stream");
    let mut stream = res.bytes_stream();
    let mut next = async || -> Option<Value> {
        let chunk = tokio::time::timeout(Duration::from_secs(5), stream.next()).await.expect("an event in time")?;
        let s = String::from_utf8(chunk.unwrap().to_vec()).unwrap();
        serde_json::from_str(s.trim().strip_prefix("data:").unwrap().trim()).ok()
    };
    let ack = next().await.unwrap();
    assert_eq!(ack["method"], "notifications/subscriptions/acknowledged");
    assert_eq!(ack["params"]["notifications"], json!({ "toolsListChanged": true }));
    assert_eq!(ack["params"]["_meta"]["io.modelcontextprotocol/subscriptionId"], "a");

    let r = g.api("POST", &format!("/services/{svc}/edit"), json!({})).await.ok();
    let rev = r["revision"].as_str().unwrap();
    g.api("PATCH", &format!("/revisions/{rev}"), json!({ "overrides": { "deleteOrder": { "enabled": false } } })).await.ok();
    g.approve(rev).await.ok();
    assert_eq!(next().await.unwrap()["method"], "notifications/tools/list_changed");
    assert!(!g.tools(&key).await.contains(&"shop_deleteOrder".to_string()));

    let c = g.api("GET", "/consumers", Value::Null).await.ok();
    let k = c[0]["keys"][0]["id"].as_str().unwrap().to_string();
    g.api("DELETE", &format!("/credentials/{k}"), Value::Null).await;
    assert!(next().await.is_none(), "the stream ends once the key is revoked");
}
