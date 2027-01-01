//! What an agent's page says it may use is what the gateway serves it.
mod common;
use common::*;
use kronborg::mock_models::{self, KEY, Mock};
use serde_json::{Value, json};

#[tokio::test]
async fn the_page_lists_the_tools_and_models_the_agent_is_served_and_its_runs_for_those_who_may_read_runs() {
    let g = start().await;
    let (svc, rev) = g.register().await;
    g.approve(&rev).await.ok();
    let (bot, key) = g.consumer("bot").await;
    let (other, other_key) = g.consumer("other").await;
    let access = json!([{ "subject": format!("consumer:{bot}"), "max_risk": "destructive", "tools": ["shop_get*", "shop_refund*"] }, { "subject": format!("agent:{other}"), "max_risk": "destructive" }]);
    g.api("POST", "/servers", json!({ "slug": "ops", "name": "Ops", "members": [{ "service_id": svc }], "access": access })).await.ok();
    let only_other = json!([{ "subject": format!("agent:{other}"), "max_risk": "read" }]);
    g.api(
        "POST",
        "/servers",
        json!({ "slug": "back-office", "name": "Back office", "members": [{ "service_id": svc }], "access": only_other }),
    )
    .await
    .ok();
    let everybody = json!([{ "subject": "authenticated", "max_risk": "read", "tools": ["shop_listOrders"] }]);
    g.api("POST", "/servers", json!({ "slug": "catalog", "name": "Catalog", "members": [{ "service_id": svc }], "access": everybody }))
        .await
        .ok();

    let mock_url = serve(mock_models::router(Mock::default())).await;
    let provider = json!({ "slug": "oa", "name": "Mock OpenAI", "format": "openai", "base_url": format!("{mock_url}/mock/openai/v1"), "models": ["mock-small", "mock-large"],
                           "secret": KEY, "prices": { "mock-small": { "input": 0.15, "output": 0.6 } } });
    g.api("POST", "/model-providers", provider).await.ok();
    let rules = json!([{ "subject": format!("agent:{bot}"), "models": ["mock-small"] }, { "subject": format!("agent:{other}"), "models": ["mock-*"] }]);
    g.api("POST", "/model-routes", json!({ "slug": "llm", "name": "Models", "providers": ["oa"], "access": rules })).await.ok();
    g.api("POST", "/model-routes", json!({ "slug": "lab", "name": "Lab", "providers": ["oa"], "access": [{ "subject": format!("agent:{other}"), "models": ["mock-large"] }] })).await.ok();

    // Turned off with a rule for the agent: served to nobody, and named on the page as turned off. Those
    // of another agent are not named.
    let named = json!([{ "subject": format!("agent:{bot}"), "max_risk": "read" }]);
    g.api(
        "POST",
        "/servers",
        json!({ "slug": "closed", "name": "Closed", "enabled": false, "members": [{ "service_id": svc }], "access": named }),
    )
    .await
    .ok();
    g.api(
        "POST",
        "/servers",
        json!({ "slug": "closed-too", "name": "Closed too", "enabled": false, "members": [{ "service_id": svc }], "access": only_other }),
    )
    .await
    .ok();
    let off = json!({ "slug": "old", "name": "Old", "enabled": false, "providers": ["oa"], "access": [{ "subject": format!("agent:{bot}"), "models": ["mock-small"] }] });
    g.api("POST", "/model-routes", off).await.ok();

    let page = g.api("GET", "/agents/bot/uses", Value::Null).await.ok();
    assert_eq!(page["caller"], "consumer:bot");
    assert_eq!(
        page["turned_off"],
        json!([{ "kind": "route", "slug": "old", "name": "Old" }, { "kind": "server", "slug": "closed", "name": "Closed" }]),
        "{page}"
    );
    let servers = page["servers"].as_array().unwrap();
    assert_eq!(servers.iter().map(|s| s["slug"].as_str().unwrap()).collect::<Vec<_>>(), ["catalog", "ops"], "{page}");
    let names = |s: &Value| s["tools"].as_array().unwrap().iter().map(|t| t["name"].as_str().unwrap().to_string()).collect::<Vec<_>>();
    // The same list the agent gets when it asks the server itself.
    assert_eq!(names(&servers[1]), g.tools(&key).await, "{page}");
    assert!(
        names(&servers[1]).contains(&"shop_refundOrder".to_string()) && !names(&servers[1]).contains(&"shop_deleteOrder".to_string()),
        "{page}"
    );
    assert_eq!(
        (names(&servers[0]), &servers[0]["through"], &servers[1]["through"]),
        (vec!["shop_listOrders".to_string()], &json!(["authenticated"]), &json!(["by name"]))
    );
    let refund = servers[1]["tools"].as_array().unwrap().iter().find(|t| t["name"] == "shop_refundOrder").unwrap();
    assert_eq!(
        (Some(refund["risk"] != "read"), refund["asks_first"].as_bool(), refund["effect"].is_string()),
        (Some(true), Some(true), true),
        "{refund}"
    );
    // The page also says who that person is, which is the server's setting. A new server asks the
    // person at the client if the client can show the question, and an approver if it cannot.
    assert_eq!(servers[1]["asks"], "client_or_inbox", "{page}");
    let get = servers[1]["tools"].as_array().unwrap().iter().find(|t| t["name"] == "shop_getOrder").unwrap();
    assert_eq!((get["risk"].as_str(), get["asks_first"].as_bool()), (Some("read"), Some(false)));
    assert_eq!(
        page["routes"],
        json!([{ "slug": "llm", "name": "Models", "enabled": true, "models": [{ "model": "mock-small", "provider": "oa", "format": "openai", "priced": true, "usable": true }] }])
    );
    assert_eq!(page["runs"], json!({ "runs": [], "more": 0, "outside": 0, "last_call": null }));

    // By identifier as well as by name, and the other agent's page is its own.
    assert_eq!(g.api("GET", &format!("/agents/{bot}/uses"), Value::Null).await.ok()["servers"], page["servers"]);
    let theirs = g.api("GET", "/agents/other/uses", Value::Null).await.ok();
    assert_eq!(
        theirs["servers"].as_array().unwrap().iter().map(|s| s["slug"].as_str().unwrap()).collect::<Vec<_>>(),
        ["back-office", "catalog", "ops"]
    );
    assert_eq!(names(&theirs["servers"][2]), g.tools(&other_key).await);
    assert_eq!(
        theirs["routes"]
            .as_array()
            .unwrap()
            .iter()
            .map(|r| (r["slug"].as_str().unwrap(), r["models"].as_array().unwrap().len()))
            .collect::<Vec<_>>(),
        [("lab", 1), ("llm", 2)]
    );

    // Seven runs and two calls outside any: the page has the newest five and says how many more.
    for i in 0..7 {
        let run = format!("job-{i}");
        let params = json!({ "name": "shop_getOrder", "arguments": { "id": 1001 }, "_meta": { "io.modelcontextprotocol/clientCapabilities": {},
            "io.modelcontextprotocol/protocolVersion": MODERN, "io.modelcontextprotocol/clientInfo": { "name": "test", "version": "1" } } });
        let h = [
            ("mcp-protocol-version", MODERN),
            ("mcp-method", "tools/call"),
            ("mcp-name", "shop_getOrder"),
            ("x-kronborg-run", run.as_str()),
        ];
        let r = g.send("ops", &key, &h, json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": params }).to_string()).await;
        assert_eq!(r.body["result"]["isError"], false, "{}", r.body);
    }
    g.call(&key, "shop_getOrder", json!({ "id": 1001 })).await;
    g.call(&key, "shop_getOrder", json!({ "id": 1002 })).await;
    g.call(&other_key, "shop_getOrder", json!({ "id": 1002 })).await;
    flush(&g.app).await;
    let runs = g.api("GET", "/agents/bot/uses", Value::Null).await.ok()["runs"].clone();
    let ids: Vec<&str> = runs["runs"].as_array().unwrap().iter().map(|r| r["id"].as_str().unwrap()).collect();
    assert_eq!(
        (ids, runs["more"].as_i64(), runs["outside"].as_i64(), runs["last_call"].is_string()),
        (vec!["job-6", "job-5", "job-4", "job-3", "job-2"], Some(2), Some(2), true),
        "{runs}"
    );

    // A request that was refused no longer waits; one that nobody decided still does.
    let caller = runs["runs"][0]["caller"].as_str().unwrap().to_string();
    let asked = |run: &str, id: &str| kronborg::audit::Event {
        kind: "call",
        actor: caller.clone(),
        action: "shop_deleteOrder".into(),
        target: "ops/shop".into(),
        outcome: "approval_requested".into(),
        detail: json!({ "run": run, "ms": 1.0, "approval": { "id": id } }),
    };
    g.app.audit.record(asked("job-5", "apr_5")).await.unwrap();
    g.app.audit.record(asked("job-6", "apr_6")).await.unwrap();
    let refused = kronborg::audit::Event {
        kind: "admin",
        actor: "operator:ann".into(),
        action: "approval.refuse".into(),
        target: "ops/shop_deleteOrder".into(),
        outcome: "ok".into(),
        detail: json!({ "approval": { "id": "apr_6" }, "caller": caller, "run": "job-6" }),
    };
    g.app.audit.record(refused).await.unwrap();
    flush(&g.app).await;
    let runs = g.api("GET", "/agents/bot/uses", Value::Null).await.ok()["runs"].clone();
    let waiting: Vec<(&str, i64)> = runs["runs"]
        .as_array()
        .unwrap()
        .iter()
        .take(2)
        .map(|r| (r["id"].as_str().unwrap(), r["totals"]["waiting_for_approval"].as_i64().unwrap()))
        .collect();
    assert_eq!(waiting, [("job-6", 0), ("job-5", 1)], "{runs}");

    // Every operator reads the page, as every operator reads the list of agents. Runs are for auditors and approvers.
    for (role, sees_runs) in [("auditor", true), ("approver", true), ("publisher", false), ("reviewer", false)] {
        let token = g.operator(role, &[role]).await;
        let r = g.api_as(&token, "GET", "/agents/bot/uses", Value::Null).await;
        assert_eq!(
            (r.status, r.body["runs"].is_object(), r.body["servers"].as_array().map(Vec::len)),
            (200, sees_runs, Some(2)),
            "{role}: {}",
            r.body
        );
    }
    assert_eq!(g.api("GET", "/agents/nobody/uses", Value::Null).await.status, 404);
    assert_eq!(g.api_as(&key, "GET", "/agents/bot/uses", Value::Null).await.status, 401);
    // The page shows no key, no argument and no credential.
    let all = g.api("GET", "/agents/bot/uses", Value::Null).await.body.to_string();
    for never in [key.as_str(), KEY, "1001", "kbk_"] {
        assert!(!all.contains(never), "{never}: {all}");
    }
}
