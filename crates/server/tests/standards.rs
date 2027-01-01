//! The two standards as the gateway serves them: Operation Effects and Tool Definition Digest.

mod common;
use common::*;
use kronborg_compiler::{digest, effect};
use serde_json::{Value, json};

/// The tools one endpoint lists for a caller, by name.
async fn listed(g: &Gateway, slug: &str, key: &str) -> serde_json::Map<String, Value> {
    let body = json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": { "_meta": {
        "io.modelcontextprotocol/protocolVersion": MODERN, "io.modelcontextprotocol/clientCapabilities": {},
        "io.modelcontextprotocol/clientInfo": { "name": "test", "version": "1" } } } });
    let r = g.send(slug, key, &[("mcp-protocol-version", MODERN), ("mcp-method", "tools/list")], body.to_string()).await.ok();
    r["result"]["tools"].as_array().unwrap().iter().map(|t| (t["name"].as_str().unwrap().to_string(), t.clone())).collect()
}

/// What a client sends to say it can put a question to its user.
fn elicits() -> Value {
    json!({ "io.modelcontextprotocol/clientCapabilities": { "elicitation": {} } })
}

/// Registers the demo API, lets the reviewer accept the declarations in `accept`, approves, and returns the service id.
async fn reviewed(g: &Gateway, accept: &[&str]) -> String {
    let (svc, rev) = g.register().await;
    // The refund is the one operation of the sample API that declares a preview, which is accepted by name.
    let decision = |n: &&str| json!({ "accept_effect": true, "accept_preview": *n == "refundOrder" });
    let overrides: serde_json::Map<String, Value> = accept.iter().map(|n| (n.to_string(), decision(n))).collect();
    if !overrides.is_empty() {
        g.api("PATCH", &format!("/revisions/{rev}"), json!({ "overrides": overrides })).await.ok();
    }
    g.approve(&rev).await.ok();
    svc
}

#[tokio::test]
async fn every_listed_tool_carries_a_digest_that_a_client_can_recompute() {
    let g = start().await;
    let (_, key) = g.ready(json!({})).await;
    let tools = listed(&g, "ops", &key).await;
    assert_eq!(tools.len(), 10);
    for (name, t) in &tools {
        let published = t["_meta"][digest::META_KEY].as_str().unwrap_or_else(|| panic!("{name} has no digest"));
        assert_eq!(published, digest::of(t), "{name}");
        assert_eq!(digest::verify(t), Some(true));
        // One changed character anywhere is another definition.
        let mut altered = t.clone();
        altered["description"] = format!("{} ", t["description"].as_str().unwrap()).into();
        assert_eq!(digest::verify(&altered), Some(false));
    }

    // The audit record of a call names the definition that was in force.
    g.call(&key, "shop_getOrder", json!({ "id": 1001 })).await;
    let a = g.audit("kind=call").await;
    assert_eq!(a[0]["detail"]["digest"], tools["shop_getOrder"]["_meta"][digest::META_KEY]);
    assert_eq!(a[0]["detail"]["effect"], "read");
}

#[tokio::test]
async fn a_declaration_reaches_clients_only_when_the_risk_agrees_with_it() {
    let g = start().await;
    let (_, key) = g.ready(json!({})).await;
    let t = listed(&g, "ops", &key).await;
    let meta = |name: &str| t[name]["_meta"][effect::META_KEY].clone();

    // In force from the start: the method already implied "write", and the declaration says how to take it back.
    assert_eq!(
        meta("shop_reopenOrder"),
        json!({ "class": "reversible", "state": "change", "idempotent": true, "external": [], "scope": "one",
                "undo": { "by": "restore", "tool": "shop_cancelOrder" } })
    );
    assert_eq!(
        t["shop_reopenOrder"]["annotations"],
        json!({ "title": "Reopen an order", "readOnlyHint": false, "destructiveHint": false, "idempotentHint": true, "openWorldHint": false })
    );

    // Raised by the declaration: nothing in "notify" reads as dangerous, an email that cannot be recalled is.
    assert_eq!(meta("shop_notifyCustomer")["class"], "irreversible");
    assert_eq!(meta("shop_notifyCustomer")["external"], json!(["message"]));
    assert_eq!(t["shop_notifyCustomer"]["annotations"]["destructiveHint"], true);
    assert_eq!(t["shop_notifyCustomer"]["annotations"]["openWorldHint"], true);
    let r = g
        .rpc(
            &key,
            "tools/call",
            json!({ "name": "shop_notifyCustomer", "arguments": { "id": 1, "body": { "subject": "s", "body": "b" } } }),
        )
        .await;
    assert_eq!(r.body["error"]["code"], -32021, "asks a person first");
    assert!(g.demo.with(|d| d.outbox.is_empty()));

    // Claims that ask for less caution wait for a reviewer, and until then say nothing to clients.
    for name in ["shop_searchOrders", "shop_cancelOrder"] {
        assert!(meta(name).is_null(), "{name}");
        assert_eq!(t[name]["annotations"]["readOnlyHint"], false);
    }
    assert_eq!(t["shop_cancelOrder"]["annotations"]["destructiveHint"], true);

    // A preview is a claim that one form of the call changes nothing. Nobody accepted it, so clients are not told.
    assert_eq!(meta("shop_refundOrder")["class"], "irreversible");
    assert!(meta("shop_refundOrder")["preview"].is_null());
}

#[tokio::test]
async fn a_reviewer_can_accept_a_declaration() {
    let g = start().await;
    let (svc, rev) = g.register().await;
    let view = g.api("GET", &format!("/revisions/{rev}"), Value::Null).await.ok();
    let declared = |v: &Value, name: &str| v["effective"].as_array().unwrap().iter().find(|t| t["name"] == name).unwrap().clone();
    let before = declared(&view, "cancelOrder");
    assert_eq!((before["risk"].as_str(), before["declared"]["class"].as_str()), (Some("destructive"), Some("reversible")));
    assert_eq!(before["declared"]["in_force"], false);

    let view = g
        .api(
            "PATCH",
            &format!("/revisions/{rev}"),
            json!({ "overrides": { "cancelOrder": { "accept_effect": true }, "searchOrders": { "accept_effect": true } } }),
        )
        .await
        .ok();
    let after = declared(&view, "cancelOrder");
    assert_eq!((after["risk"].as_str(), after["declared"]["in_force"].as_bool()), (Some("write"), Some(true)));
    assert_ne!(view["content_hash"], g.api("GET", &format!("/revisions/{rev}"), Value::Null).await.ok()["catalog_hash"]);
    g.approve(&rev).await.ok();

    let (con, key) = g.consumer("bot").await;
    g.api(
        "POST",
        "/servers",
        json!({ "slug": "ops", "name": "Ops", "members": [{ "service_id": svc }], "confirm_by": "client",
                "access": [{ "subject": format!("consumer:{con}"), "max_risk": "destructive" }] }),
    )
    .await
    .ok();
    let t = listed(&g, "ops", &key).await;
    assert_eq!(t["shop_searchOrders"]["annotations"]["readOnlyHint"], true);
    assert_eq!(t["shop_searchOrders"]["_meta"][effect::META_KEY]["class"], "read");
    assert_eq!(t["shop_cancelOrder"]["annotations"]["destructiveHint"], false);
    assert_eq!(
        t["shop_cancelOrder"]["_meta"][effect::META_KEY]["undo"],
        json!({ "by": "restore", "tool": "shop_reopenOrder", "within": "P7D" })
    );

    // Cancelling no longer needs a person, and the declared undo really takes it back.
    let r = g.call(&key, "shop_cancelOrder", json!({ "id": 1002 })).await;
    assert_eq!((r["isError"].as_bool(), r["structuredContent"]["status"].as_str()), (Some(false), Some("cancelled")));
    let r = g.call(&key, "shop_reopenOrder", json!({ "id": 1002 })).await;
    assert_eq!(r["structuredContent"]["status"], "pending");
    // Deleting still does.
    let r = g.rpc(&key, "tools/call", json!({ "name": "shop_deleteOrder", "arguments": { "id": 1002 } })).await;
    assert_eq!(r.body["error"]["code"], -32021);
}

#[tokio::test]
async fn accepting_needs_a_declaration_and_does_not_outlive_it() {
    let g = start().await;
    let spec = json!({ "openapi": "3.1.0", "info": { "title": "T", "version": "1" }, "paths": {
        "/a": { "post": { "operationId": "plain", "summary": "No declaration" } },
        "/b": { "post": { "operationId": "lookup", "summary": "Declared", "x-effect": "none" } } } });
    let v = g.api("POST", "/services", json!({ "slug": "t", "name": "T", "spec": spec.to_string(), "base_url": g.demo_url })).await.ok();
    let (svc, rev) = (v["id"].as_str().unwrap().to_string(), v["revision"].as_str().unwrap().to_string());
    let r = g.api("PATCH", &format!("/revisions/{rev}"), json!({ "overrides": { "plain": { "accept_effect": true } } })).await;
    assert_eq!(r.status, 400);
    g.api("PATCH", &format!("/revisions/{rev}"), json!({ "overrides": { "lookup": { "accept_effect": true } } })).await.ok();
    g.approve(&rev).await.ok();

    // A new version that leaves this operation alone: the reviewer's decision carries over.
    let mut next = spec.clone();
    next["paths"]["/a"]["post"]["summary"] = "Still no declaration".into();
    let r = g.api("POST", &format!("/services/{svc}/revisions"), json!({ "spec": next.to_string(), "base_url": g.demo_url })).await.ok();
    let view = g.api("GET", &format!("/revisions/{}", r["revision"].as_str().unwrap()), Value::Null).await.ok();
    assert_eq!(view["overrides"]["lookup"]["accept_effect"], true);
    g.api("POST", &format!("/revisions/{}/reject", view["id"].as_str().unwrap()), json!({ "note": "not now" })).await.ok();

    // A different declaration is a different claim. It has to be accepted again.
    let mut changed = spec.clone();
    changed["paths"]["/b"]["post"]["x-effect"] = json!({ "state": "none", "scope": "all" });
    let r = g.api("POST", &format!("/services/{svc}/revisions"), json!({ "spec": changed.to_string(), "base_url": g.demo_url })).await.ok();
    let view = g.api("GET", &format!("/revisions/{}", r["revision"].as_str().unwrap()), Value::Null).await.ok();
    assert!(view["overrides"]["lookup"].is_null(), "{}", view["overrides"]);
}

#[tokio::test]
async fn an_undo_that_the_agent_cannot_call_does_not_count() {
    let g = start().await;
    let svc = reviewed(&g, &["cancelOrder"]).await;
    let (con, key) = g.consumer("bot").await;
    let access = json!([{ "subject": format!("consumer:{con}"), "max_risk": "destructive" }]);
    let server = |slug: &str, members: Value, access: &Value| json!({ "slug": slug, "name": slug, "members": members, "access": access, "confirm_by": "client" });

    // Both halves on the server: cancelling is reversible.
    g.api("POST", "/servers", server("all", json!([{ "service_id": svc }]), &access)).await.ok();
    let t = listed(&g, "all", &key).await;
    assert_eq!(t["shop_cancelOrder"]["_meta"][effect::META_KEY]["class"], "reversible");

    // The undo left out: the same tool cannot be undone here, and is treated that way.
    g.api("POST", "/servers", server("half", json!([{ "service_id": svc, "exclude": ["reopenOrder"] }]), &access)).await.ok();
    let t = listed(&g, "half", &key).await;
    let e = &t["shop_cancelOrder"]["_meta"][effect::META_KEY];
    assert_eq!((e["class"].as_str(), e["undo"].is_null()), (Some("irreversible"), true), "{e}");
    assert_eq!(t["shop_cancelOrder"]["annotations"]["destructiveHint"], true);
    let body =
        json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": { "name": "shop_cancelOrder", "arguments": { "id": 1002 } } });
    let r = g.send("half", &key, &[("mcp-protocol-version", "2025-11-25")], body.to_string()).await.ok();
    assert!(text(&r["result"]).contains("needs a person"), "{r}");
    // The two servers list different definitions under one name, and the digests say so.
    assert_ne!(
        t["shop_cancelOrder"]["_meta"][digest::META_KEY],
        listed(&g, "all", &key).await["shop_cancelOrder"]["_meta"][digest::META_KEY]
    );

    // The undo on the server but beyond what the caller may use: also out of reach.
    // Creating is "write", its declared undo is cancelling, which was not accepted here and stays "destructive".
    let g = start().await;
    let svc = reviewed(&g, &[]).await;
    let (con, key) = g.consumer("bot").await;
    let narrow = json!([{ "subject": format!("consumer:{con}"), "max_risk": "write" }]);
    g.api("POST", "/servers", server("narrow", json!([{ "service_id": svc }]), &narrow)).await.ok();
    let t = listed(&g, "narrow", &key).await;
    assert!(!t.contains_key("shop_cancelOrder"));
    let e = &t["shop_createOrder"]["_meta"][effect::META_KEY];
    assert_eq!((e["class"].as_str(), e["undo"].is_null()), (Some("irreversible"), true), "{e}");
    let wide = json!([{ "subject": format!("consumer:{con}"), "max_risk": "destructive" }]);
    g.api("POST", "/servers", server("wide", json!([{ "service_id": svc }]), &wide)).await.ok();
    let e = listed(&g, "wide", &key).await["shop_createOrder"]["_meta"][effect::META_KEY].clone();
    assert_eq!((e["class"].as_str(), e["undo"]["tool"].as_str()), (Some("compensable"), Some("shop_cancelOrder")));
}

#[tokio::test]
async fn a_declared_preview_counts_once_a_reviewer_accepted_the_declaration() {
    let g = start().await;
    let (svc, key) = g.ready(json!({})).await;
    let status = || g.demo.with(|d| d.orders[&1001]["status"].clone());
    let before = status();
    let dry = json!({ "id": 1001, "dry_run": true, "body": { "reason": "damaged" } });

    // Section 6.4 of Operation Effects: without acceptance, a call in preview form is treated like the full call.
    let r = g.rpc(&key, "tools/call", json!({ "name": "shop_refundOrder", "arguments": dry })).await;
    assert_eq!(r.body["error"]["code"], -32021, "asks a person first: {}", r.body);
    assert!(g.audit("kind=call").await[0]["detail"]["preview"].is_null());

    // The review shows the claim, and a reviewer accepts the declaration.
    let rev = g.api("POST", &format!("/services/{svc}/edit"), json!({})).await.ok()["revision"].as_str().unwrap().to_string();
    let view = g.api("GET", &format!("/revisions/{rev}"), Value::Null).await.ok();
    let refund = |v: &Value| v["effective"].as_array().unwrap().iter().find(|t| t["name"] == "refundOrder").unwrap()["declared"].clone();
    assert_eq!(refund(&view)["preview"], json!({ "parameter": "dry_run", "value": true }));
    assert_eq!((refund(&view)["accepted"].as_bool(), refund(&view)["in_force"].as_bool()), (Some(false), Some(true)));
    let codes: Vec<&str> = view["catalog"]["tools"].as_array().unwrap().iter().find(|t| t["name"] == "refundOrder").unwrap()["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f["code"].as_str().unwrap())
        .collect();
    assert!(codes.contains(&"effect_preview_claim"), "{codes:?}");
    // Accepting the declared class alone leaves the preview waiting. It is accepted by name.
    let view =
        g.api("PATCH", &format!("/revisions/{rev}"), json!({ "overrides": { "refundOrder": { "accept_effect": true } } })).await.ok();
    assert_eq!((refund(&view)["accepted"].clone(), refund(&view)["preview_accepted"].clone()), (json!(true), json!(false)));
    let both = json!({ "overrides": { "refundOrder": { "accept_effect": true, "accept_preview": true } } });
    let view = g.api("PATCH", &format!("/revisions/{rev}"), both).await.ok();
    assert_eq!(refund(&view)["preview_accepted"], true);
    g.approve(&rev).await.ok();

    // Now clients are told, and the preview form runs without a question and changes nothing.
    let t = listed(&g, "ops", &key).await;
    assert_eq!(t["shop_refundOrder"]["_meta"][effect::META_KEY]["preview"], json!({ "argument": "dry_run", "value": true }));
    let r = g.call(&key, "shop_refundOrder", dry).await;
    assert_eq!(r["isError"], false, "{r}");
    assert_eq!(status(), before);
    let a = g.audit("kind=call").await;
    assert_eq!((a[0]["detail"]["preview"].as_bool(), a[0]["detail"]["effect"].as_str()), (Some(true), Some("irreversible")));

    // Anything but the declared value is the real call.
    for args in
        [json!({ "id": 1001, "dry_run": false, "body": { "reason": "damaged" } }), json!({ "id": 1001, "body": { "reason": "damaged" } })]
    {
        let r = g.rpc(&key, "tools/call", json!({ "name": "shop_refundOrder", "arguments": args })).await;
        assert_eq!(r.body["error"]["code"], -32021);
    }
    assert_eq!(status(), before);
}

#[tokio::test]
async fn a_confirmation_does_not_outlive_the_definition_it_was_given_for() {
    let g = start().await;
    // On this server a person is asked before writes as well.
    let (_, key) = g.ready(json!({ "confirm_at": "write" })).await;
    let orders = || g.demo.with(|d| d.orders.len());
    let before = orders();
    let args = json!({ "body": { "customer_id": 2, "items": [{ "sku": "X", "quantity": 2 }] } });
    let shown = listed(&g, "ops", &key).await["shop_createOrder"]["_meta"][digest::META_KEY].clone();

    let r = g.rpc(&key, "tools/call", json!({ "name": "shop_createOrder", "arguments": args, "_meta": elicits() })).await.ok();
    assert_eq!(r["result"]["resultType"], "input_required", "{r}");
    let state = r["result"]["requestState"].as_str().unwrap().to_string();

    // While the person reads the question, the server stops offering the tool that takes an order back.
    // The name, the upstream operation and the arguments stay the same. What the agent is told does not.
    let mut s = g.api("GET", "/servers/ops", Value::Null).await.ok();
    for k in ["url", "tools"] {
        s.as_object_mut().unwrap().remove(k);
    }
    s["members"][0]["exclude"] = json!(["cancelOrder"]);
    g.api("PUT", "/servers/ops", s).await.ok();
    let now = listed(&g, "ops", &key).await["shop_createOrder"].clone();
    assert_ne!(now["_meta"][digest::META_KEY], shown);
    assert_eq!(now["_meta"][effect::META_KEY]["class"], "irreversible");

    let answer = json!({ "name": "shop_createOrder", "arguments": args, "_meta": elicits(), "requestState": state,
                         "inputResponses": { "confirm": { "action": "accept", "content": { "confirm": true } } } });
    let r = g.rpc(&key, "tools/call", answer).await.ok();
    assert!(text(&r["result"]).contains("different call"), "{r}");
    assert_eq!(orders(), before);
}
