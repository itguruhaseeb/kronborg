//! Runs: the records of one piece of an agent's work on one page, and who may read them.
mod common;
use common::*;
use kronborg::audit::Event;
use kronborg::mock_models::{self, KEY, Mock};
use serde_json::{Value, json};

const TRACE: &str = "4bf92f3577b34da6a3ce929d0e0e4736";

/// A tool call with headers of the test's choosing, to the replica at `base`.
async fn call_with(g: &Gateway, base: &str, key: &str, headers: &[(&str, &str)], tool: &str, args: Value) -> Reply {
    let params = json!({ "name": tool, "arguments": args, "_meta": { "io.modelcontextprotocol/clientCapabilities": {},
        "io.modelcontextprotocol/protocolVersion": MODERN, "io.modelcontextprotocol/clientInfo": { "name": "test", "version": "1" } } });
    let mut h = vec![("mcp-protocol-version", MODERN), ("mcp-method", "tools/call"), ("mcp-name", tool)];
    h.extend_from_slice(headers);
    g.send_to(base, "ops", key, &h, json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": params }).to_string()).await
}

async fn in_run(g: &Gateway, key: &str, run: &str, tool: &str, args: Value) -> Reply {
    call_with(g, &g.url, key, &[("x-kronborg-run", run)], tool, args).await
}

/// A model route `llm` that `agent` may use, on the mock provider.
async fn models(g: &Gateway, agent: &str) {
    let agents = g.api("GET", "/agents", Value::Null).await.ok();
    let agent = agents.as_array().unwrap().iter().find(|a| a["slug"] == agent).expect("the agent")["id"].as_str().unwrap().to_string();
    let mock_url = serve(mock_models::router(Mock::default())).await;
    let provider = json!({ "slug": "oa", "name": "Mock OpenAI", "format": "openai", "base_url": format!("{mock_url}/mock/openai/v1"), "models": ["mock-small"], "secret": KEY });
    g.api("POST", "/model-providers", provider).await.ok();
    let route = json!({ "slug": "llm", "name": "Models", "providers": ["oa"], "access": [{ "subject": format!("agent:{agent}"), "models": ["mock-small"] }] });
    g.api("POST", "/model-routes", route).await.ok();
}

async fn ask(g: &Gateway, key: &str, headers: &[(&str, &str)]) -> u16 {
    let body = json!({ "model": "mock-small", "messages": [{ "role": "user", "content": "the launch code is tangerine-41" }] });
    let mut r = g.http.post(format!("{}/models/llm/v1/chat/completions", g.url)).bearer_auth(key).json(&body);
    for (k, v) in headers {
        r = r.header(*k, *v);
    }
    r.send().await.unwrap().status().as_u16()
}

async fn run(g: &Gateway, caller: &str, query: &str) -> Reply {
    flush(&g.app).await;
    g.api("GET", &format!("/runs/one?caller={caller}&{query}"), Value::Null).await
}

fn kinds(run: &Value) -> Vec<String> {
    run["steps"].as_array().unwrap().iter().map(|s| format!("{} {}", s["type"].as_str().unwrap(), s["outcome"].as_str().unwrap())).collect()
}

#[tokio::test]
async fn a_run_shows_model_calls_tool_calls_a_pause_and_a_decision_in_the_order_they_happened() {
    let g = start().await;
    let (_, key) = g.ready(json!({})).await;
    models(&g, "bot").await;

    assert_eq!(ask(&g, &key, &[("x-kronborg-run", "nightly-7")]).await, 200);
    assert_eq!(in_run(&g, &key, "nightly-7", "shop_getOrder", json!({ "id": 1001 })).await.body["result"]["isError"], false);
    // A request for approval as the approvals inbox records it: the waiting call, the decision by a
    // person, and the call that then ran. The decision carries the run of the call that asked.
    let held = |outcome: &str, approval: Value| Event {
        kind: "call",
        actor: "consumer:bot".into(),
        action: "shop_refundOrder".into(),
        target: "ops/shop".into(),
        outcome: outcome.into(),
        detail: json!({ "run": "nightly-7", "trace": "aa".repeat(16), "ms": 4.0, "risk": "write", "arguments": ["id", "body"], "approval": approval }),
    };
    g.app.audit.record(held("approval_requested", json!({ "id": "apr_1" }))).await.unwrap();
    let decision = Event {
        kind: "admin",
        actor: "operator:ann".into(),
        action: "approval.approve".into(),
        target: "ops/shop_refundOrder".into(),
        outcome: "ok".into(),
        detail: json!({ "approval": { "id": "apr_1" }, "caller": "consumer:bot", "arguments_digest": "sha256:1", "note": "checked with the customer", "digest": "sha256:2",
                        "by_key_issuer": false, "run": "nightly-7", "trace": "aa".repeat(16) }),
    };
    g.app.audit.record(decision.clone()).await.unwrap();
    g.app.audit.record(held("ok", json!({ "id": "apr_1", "by": "operator:ann", "by_key_issuer": false }))).await.unwrap();
    // The same decision about another agent's request of the same run name is not this run's.
    g.app
        .audit
        .record(Event { detail: json!({ "approval": { "id": "apr_9" }, "caller": "consumer:other", "run": "nightly-7" }), ..decision })
        .await
        .unwrap();

    g.api("POST", "/agents/bot/pause", json!({ "reason": "refund looks wrong, ticket 4411" })).await.ok();
    in_run(&g, &key, "nightly-7", "shop_getOrder", json!({ "id": 1001 })).await;
    assert_eq!(ask(&g, &key, &[("x-kronborg-run", "nightly-7")]).await, 403);
    // A call of another run, and one of no run, stay out.
    g.api("POST", "/agents/bot/resume", json!({ "reason": "looked at it" })).await.ok();
    in_run(&g, &key, "nightly-8", "shop_getCustomer", json!({ "id": 1 })).await;
    g.call(&key, "shop_getCustomer", json!({ "id": 1 })).await;

    let r = run(&g, "consumer:bot", "run=nightly-7").await.ok();
    let expected = ["model ok", "tool ok", "tool approval_requested", "approval ok", "tool ok", "stop ok", "tool paused", "model paused"];
    assert_eq!(kinds(&r), expected, "{r}");
    let steps = r["steps"].as_array().unwrap();
    assert!(steps.windows(2).all(|w| w[0]["at"].as_str() <= w[1]["at"].as_str()), "{r}");
    assert_eq!(
        (steps[0]["model"].as_str(), steps[0]["route"].as_str(), steps[0]["provider"].as_str()),
        (Some("mock-small"), Some("llm"), Some("oa"))
    );
    assert!(steps[0]["input_tokens"].as_i64().unwrap() > 0 && steps[0]["ms"].as_f64().unwrap() > 0.0, "{r}");
    assert_eq!(
        (steps[1]["tool"].as_str(), steps[1]["risk"].as_str(), &steps[1]["arguments"]),
        (Some("shop_getOrder"), Some("read"), &json!(["id"]))
    );
    assert!(steps[1]["effect"].is_string() || steps[1]["risk"].is_string());
    assert_eq!(
        (steps[3]["decision"].as_str(), steps[3]["by"].as_str(), steps[3]["note"].as_str()),
        (Some("approved"), Some("operator:ann"), Some("checked with the customer"))
    );
    assert_eq!(steps[4]["approval"], json!({ "id": "apr_1", "by": "operator:ann", "by_key_issuer": false }));
    assert_eq!((steps[5]["action"].as_str(), steps[5]["reason"].as_str()), (Some("agent.pause"), Some("refund looks wrong, ticket 4411")));
    let t = &r["totals"];
    assert_eq!(
        (t["tools"].as_i64(), t["models"].as_i64(), t["not_completed"].as_i64(), t["waiting_for_approval"].as_i64()),
        (Some(3), Some(2), Some(2), Some(0)),
        "{r}"
    );
    assert_eq!(t["input_tokens"], steps[0]["input_tokens"]);

    // A run holds names of arguments and never a value, nothing of what was said, and none of the
    // record's other fields.
    let all = r.to_string();
    for never in ["1001", "tangerine", "arguments_digest", "sha256:", "\"hash\"", KEY, key.as_str()] {
        assert!(!all.contains(never), "{never} is in the run: {all}");
    }

    // The list has both runs, newest first, and counts the call outside any run apart.
    let list = g.api("GET", "/runs", Value::Null).await.ok();
    let ids: Vec<&str> = list["runs"].as_array().unwrap().iter().map(|r| r["id"].as_str().unwrap()).collect();
    assert_eq!(ids, ["nightly-8", "nightly-7"], "{list}");
    assert_eq!(list["runs"][1]["totals"], r["totals"]);
    assert_eq!(list["outside"], json!([{ "caller": "consumer:bot", "calls": 1, "last": list["outside"][0]["last"] }]));
    let outside = g.api("GET", "/runs/outside?caller=consumer:bot", Value::Null).await.ok();
    assert_eq!(outside["steps"].as_array().map(Vec::len), Some(1), "{outside}");
}

#[tokio::test]
async fn two_agents_with_the_same_run_name_have_two_runs() {
    let g = start().await;
    let (svc, rev) = g.register().await;
    g.approve(&rev).await.ok();
    let (a, key_a) = g.consumer("first").await;
    let (b, key_b) = g.consumer("second").await;
    let access =
        json!([{ "subject": format!("consumer:{a}"), "max_risk": "read" }, { "subject": format!("consumer:{b}"), "max_risk": "read" }]);
    g.api("POST", "/servers", json!({ "slug": "ops", "name": "Ops", "members": [{ "service_id": svc }], "access": access })).await.ok();
    in_run(&g, &key_a, "job-1", "shop_getOrder", json!({ "id": 1001 })).await;
    in_run(&g, &key_a, "job-1", "shop_getCustomer", json!({ "id": 1 })).await;
    in_run(&g, &key_b, "job-1", "shop_listOrders", json!({})).await;

    let first = run(&g, "consumer:first", "run=job-1").await.ok();
    let second = run(&g, "consumer:second", "run=job-1").await.ok();
    let tools = |r: &Value| r["steps"].as_array().unwrap().iter().map(|s| s["tool"].as_str().unwrap().to_string()).collect::<Vec<_>>();
    assert_eq!(
        (tools(&first), tools(&second)),
        (vec!["shop_getOrder".to_string(), "shop_getCustomer".into()], vec!["shop_listOrders".to_string()])
    );
    let list = g.api("GET", "/runs", Value::Null).await.ok();
    assert_eq!(list["runs"].as_array().map(Vec::len), Some(2), "{list}");
    // An agent cannot put its calls into another's run by naming itself in a header or a run name.
    assert_eq!(run(&g, "consumer:nobody", "run=job-1").await.status, 404);
    for bad in ["run=", "run=a%20b", "trace=xyz", "run=job-1&trace=4bf92f3577b34da6a3ce929d0e0e4736", &format!("run={}", "x".repeat(65))] {
        assert_eq!(run(&g, "consumer:first", bad).await.status, 400, "{bad}");
    }
    // A name that is no name is not kept, so the call belongs to no run.
    in_run(&g, &key_a, "not a name!", "shop_getOrder", json!({ "id": 1001 })).await;
    let record = g.audit("kind=call").await.into_iter().next().unwrap();
    assert!(record["detail"].get("run").is_none(), "{record}");
}

#[tokio::test]
async fn a_trace_the_agent_started_is_a_run_across_replicas_and_a_trace_of_the_gateways_own_is_not() {
    let g = start().await;
    let (_, key) = g.ready(json!({})).await;
    models(&g, "bot").await;
    let (second, second_url) = g.second(&[]).await;
    // Both replicas know the server before the calls start.
    tokio::time::sleep(std::time::Duration::from_millis(700)).await;
    let parent = format!("00-{TRACE}-00f067aa0ba902b7-01");
    let trace = [("traceparent", parent.as_str())];
    for i in 0..6 {
        // Records carry their time in milliseconds, and which of two replicas wrote first within
        // one millisecond is not known. The calls are kept apart so that their order is.
        tokio::time::sleep(std::time::Duration::from_millis(3)).await;
        let base = if i % 2 == 0 { &g.url } else { &second_url };
        let r = call_with(&g, base, &key, &trace, "shop_getOrder", json!({ "id": 1001 + i % 2 })).await;
        assert_eq!(r.body["result"]["isError"], false, "{}", r.body);
    }
    assert_eq!(ask(&g, &key, &trace).await, 200);
    // One call with no trace: the gateway gives it a trace of its own.
    g.call(&key, "shop_getCustomer", json!({ "id": 1 })).await;
    flush(&second).await;

    let r = run(&g, "consumer:bot", &format!("trace={TRACE}")).await.ok();
    assert_eq!((r["by"].as_str(), r["replicas"].as_i64(), r["steps"].as_array().map(Vec::len)), (Some("trace"), Some(2), Some(7)), "{r}");
    let steps = r["steps"].as_array().unwrap();
    assert!(steps.windows(2).all(|w| w[0]["at"].as_str() <= w[1]["at"].as_str()), "{r}");
    let replicas: Vec<&str> = steps[..6].iter().map(|s| s["replica"].as_str().unwrap()).collect();
    assert!(replicas[0] != replicas[1] && replicas[0] == replicas[2] && replicas[1] == replicas[3], "{replicas:?}");
    assert_eq!(steps[6]["type"], "model");

    let lone = g.audit("kind=call").await.into_iter().find(|r| r["action"] == "shop_getCustomer").unwrap();
    let own = lone["detail"]["trace"].as_str().unwrap();
    assert_eq!(run(&g, "consumer:bot", &format!("trace={own}")).await.status, 404);
    let list = g.api("GET", "/runs", Value::Null).await.ok();
    assert_eq!((list["runs"].as_array().map(Vec::len), list["outside"][0]["calls"].as_i64()), (Some(1), Some(1)), "{list}");
}

#[tokio::test]
async fn a_call_with_a_name_and_a_trace_is_in_the_named_run_alone_and_a_long_run_is_counted_whole() {
    let g = start().await;
    let (_, key) = g.ready(json!({})).await;
    let parent = format!("00-{TRACE}-00f067aa0ba902b7-01");
    for _ in 0..2 {
        call_with(
            &g,
            &g.url,
            &key,
            &[("traceparent", parent.as_str()), ("x-kronborg-run", "job-1")],
            "shop_getOrder",
            json!({ "id": 1001 }),
        )
        .await;
    }
    call_with(&g, &g.url, &key, &[("traceparent", parent.as_str())], "shop_getCustomer", json!({ "id": 1 })).await;
    let by_trace = run(&g, "consumer:bot", &format!("trace={TRACE}")).await.ok();
    let by_name = run(&g, "consumer:bot", "run=job-1").await.ok();
    let tools = |r: &Value| r["steps"].as_array().unwrap().iter().map(|s| s["tool"].as_str().unwrap().to_string()).collect::<Vec<_>>();
    assert_eq!((tools(&by_trace), tools(&by_name)), (vec!["shop_getCustomer".to_string()], vec!["shop_getOrder".to_string(); 2]));
    // The page of each run says what the list says of it.
    let list = g.api("GET", "/runs", Value::Null).await.ok();
    for r in list["runs"].as_array().unwrap() {
        let page = if r["by"] == "trace" { &by_trace } else { &by_name };
        assert_eq!((&r["totals"], &r["first"], &r["last"]), (&page["totals"], &page["first"], &page["last"]), "{r}");
    }
    // A decision about a call of the named run is not on the trace's page.
    let decision = Event {
        kind: "admin",
        actor: "operator:ann".into(),
        action: "approval.refuse".into(),
        target: "ops/shop_getOrder".into(),
        outcome: "ok".into(),
        detail: json!({ "approval": { "id": "apr_1" }, "caller": "consumer:bot", "run": "job-1", "trace": TRACE }),
    };
    g.app.audit.record(decision).await.unwrap();
    let kinds_of = |r: Value| kinds(&r);
    assert_eq!(kinds_of(run(&g, "consumer:bot", &format!("trace={TRACE}")).await.ok()), ["tool ok"]);
    assert_eq!(kinds_of(run(&g, "consumer:bot", "run=job-1").await.ok()).last().map(String::as_str), Some("approval ok"));

    // A run of 2,100 calls: the page has the first 2,000 as steps, and its numbers are of all 2,100.
    for i in 0..2_100 {
        let outcome = if i % 100 == 99 { "denied" } else { "ok" };
        let detail = json!({ "run": "long", "trace": format!("{i:032x}"), "ms": 1.0, "risk": "read", "arguments": ["id"] });
        g.app
            .audit
            .record(Event {
                kind: "call",
                actor: "consumer:bot".into(),
                action: "shop_getOrder".into(),
                target: "ops/shop".into(),
                outcome: outcome.into(),
                detail,
            })
            .await
            .unwrap();
    }
    g.api("POST", "/agents/bot/pause", json!({ "reason": "after the long run's last step here" })).await.ok();
    g.app
        .audit
        .record(Event {
            kind: "call",
            actor: "consumer:bot".into(),
            action: "shop_getOrder".into(),
            target: "ops/shop".into(),
            outcome: "paused".into(),
            detail: json!({ "run": "long", "trace": "ff".repeat(16) }),
        })
        .await
        .unwrap();
    let long = run(&g, "consumer:bot", "run=long").await.ok();
    let t = &long["totals"];
    assert_eq!(
        (long["steps"].as_array().map(Vec::len), long["calls"].as_i64(), long["truncated"].as_bool(), long["uncounted"].as_bool()),
        (Some(2_000), Some(2_101), Some(true), Some(false))
    );
    assert_eq!((t["tools"].as_i64(), t["not_completed"].as_i64()), (Some(2_101), Some(22)), "{t}");
    // The run ends with its last call, also where the steps stop earlier, and no step is from after them.
    let last_step = long["steps"].as_array().unwrap().last().unwrap();
    assert!(last_step["at"].as_str() < long["last"].as_str() && last_step["type"] == "tool", "{last_step}");
    let listed =
        g.api("GET", "/runs", Value::Null).await.ok()["runs"].as_array().unwrap().iter().find(|r| r["id"] == "long").cloned().unwrap();
    assert_eq!((&listed["totals"], &listed["last"]), (t, &long["last"]));
}

#[tokio::test]
async fn a_request_stops_waiting_when_it_is_decided_or_runs_out_whatever_the_agent_does_next() {
    let g = start().await;
    g.ready(json!({})).await;
    let asked = |run: &str, id: &str| Event {
        kind: "call",
        actor: "consumer:bot".into(),
        action: "shop_deleteOrder".into(),
        target: "ops/shop".into(),
        outcome: "approval_requested".into(),
        detail: json!({ "run": run, "trace": "ab".repeat(16), "ms": 1.0, "approval": { "id": id } }),
    };
    let ended = |run: &str, id: &str, kind: &'static str, action: &str| Event {
        kind,
        actor: if kind == "system" { "gateway".into() } else { "operator:ann".into() },
        action: action.into(),
        target: "ops/shop_deleteOrder".into(),
        outcome: "ok".into(),
        detail: json!({ "approval": { "id": id }, "caller": "consumer:bot", "run": run, "trace": "ab".repeat(16) }),
    };
    // Four runs that each asked once and never called again: one ran out, one was refused, one was
    // approved, and one is still open. A fifth waited twice for one request that was then refused.
    for (run, id, end) in [
        ("ran-out", "apr_1", Some(("system", "approval.expire"))),
        ("refused", "apr_2", Some(("admin", "approval.refuse"))),
        ("approved", "apr_3", Some(("admin", "approval.approve"))),
        ("open", "apr_4", None),
    ] {
        g.app.audit.record(asked(run, id)).await.unwrap();
        if let Some((kind, action)) = end {
            g.app.audit.record(ended(run, id, kind, action)).await.unwrap();
        }
    }
    g.app.audit.record(asked("twice", "apr_5")).await.unwrap();
    g.app.audit.record(Event { outcome: "waiting_for_approval".into(), ..asked("twice", "apr_5") }).await.unwrap();
    g.app.audit.record(ended("twice", "apr_5", "admin", "approval.refuse")).await.unwrap();
    // A decision that names another agent's request of the same run closes nothing here.
    g.app
        .audit
        .record(Event {
            detail: json!({ "approval": { "id": "apr_4" }, "caller": "consumer:other", "run": "open" }),
            ..ended("open", "apr_4", "admin", "approval.refuse")
        })
        .await
        .unwrap();

    flush(&g.app).await;
    let list = g.api("GET", "/runs", Value::Null).await.ok();
    for (name, waiting) in [("ran-out", 0), ("refused", 0), ("approved", 0), ("open", 1), ("twice", 0)] {
        let page = run(&g, "consumer:bot", &format!("run={name}")).await.ok();
        let listed =
            list["runs"].as_array().unwrap().iter().find(|r| r["id"] == name).unwrap_or_else(|| panic!("{name} is not listed: {list}"));
        assert_eq!(
            (page["totals"]["waiting_for_approval"].as_i64(), listed["totals"]["waiting_for_approval"].as_i64()),
            (Some(waiting), Some(waiting)),
            "{name}: {page}"
        );
        assert_eq!(page["totals"], listed["totals"], "{name}");
    }
}

#[tokio::test]
async fn the_list_of_runs_goes_on_from_a_record_so_calls_of_one_millisecond_are_never_skipped() {
    let g = start().await;
    // 3,600 calls that ended in three milliseconds, 1,200 in each, written by two replicas.
    let rows: Vec<kronborg::db::AuditRow> = (0..3_600i64)
        .map(|i| kronborg::db::AuditRow {
            chain: if i % 2 == 0 { "one" } else { "two" }.into(),
            seq: i + 1,
            at: format!("2027-01-01T10:00:00.00{}Z", i / 1_200),
            kind: "call".into(),
            actor: "consumer:bot".into(),
            action: "shop_getOrder".into(),
            target: "ops/shop".into(),
            outcome: "ok".into(),
            detail: json!({ "run": format!("job-{}", i % 40), "trace": format!("{i:032x}"), "ms": 1.0 }),
            hash: "x".into(),
        })
        .collect();
    for chunk in rows.chunks(400) {
        g.app.db.insert_audit(chunk).await.unwrap();
    }
    let first = g.api("GET", "/runs", Value::Null).await.ok();
    let place = first["more_before"].as_str().expect("there is more").to_string();
    let second = g.api("GET", &format!("/runs?before={place}"), Value::Null).await.ok();
    assert_eq!(
        (first["from_calls"].as_i64(), second["from_calls"].as_i64(), second["more_before"].is_null()),
        (Some(3_000), Some(600), true),
        "{place}"
    );
    let calls = |page: &Value| page["runs"].as_array().unwrap().iter().map(|r| r["totals"]["tools"].as_i64().unwrap()).sum::<i64>();
    assert_eq!(calls(&first) + calls(&second), 3_600);
    // A time alone still works, and means before that time.
    let by_time = g.api("GET", "/runs?before=2027-01-01T10:00:00.001Z", Value::Null).await.ok();
    assert_eq!(by_time["from_calls"].as_i64(), Some(1_200));
}

#[tokio::test]
async fn auditors_and_approvers_read_runs_and_publishers_and_reviewers_do_not() {
    let g = start().await;
    let (_, key) = g.ready(json!({})).await;
    in_run(&g, &key, "job-1", "shop_getOrder", json!({ "id": 1001 })).await;
    flush(&g.app).await;
    for (role, may) in [("auditor", true), ("approver", true), ("admin", true), ("publisher", false), ("reviewer", false)] {
        let token = g.operator(role, &[role]).await;
        for path in ["/runs", "/runs/one?caller=consumer:bot&run=job-1", "/runs/outside?caller=consumer:bot"] {
            let r = g.api_as(&token, "GET", path, Value::Null).await;
            assert_eq!(r.status, if may { 200 } else { 403 }, "{role} {path}: {}", r.body);
        }
    }
    // An approver reads runs and still not the audit log. An agent's key opens neither.
    let approver = g.operator("second-approver", &["approver"]).await;
    assert_eq!(g.api_as(&approver, "GET", "/audit", Value::Null).await.status, 403);
    assert_eq!(g.api_as(&key, "GET", "/runs", Value::Null).await.status, 401);
    assert_eq!(g.api_as("", "GET", "/runs/one?caller=consumer:bot&run=job-1", Value::Null).await.status, 401);
}

/// Run by hand: `cargo test -p kronborg --release --test runs -- --ignored --nocapture`, with
/// TEST_POSTGRES_URL set for PostgreSQL. It fills the log with 100,000 records and times the pages.
#[tokio::test]
#[ignore]
async fn a_run_page_and_the_list_of_runs_answer_quickly_with_100_000_records() {
    let g = start().await;
    let row = |i: i64| {
        let agent = i % 20;
        let detail = if i % 3 == 0 {
            json!({ "trace": format!("{:032x}", i), "run": format!("job-{}", i / 60), "ms": 3.0, "risk": "read", "arguments": ["id"], "arguments_digest": "sha256:0123456789abcdef", "client": "bench 1" })
        } else {
            json!({ "trace": format!("{:032x}", i), "ms": 3.0, "risk": "read", "arguments": ["id"], "arguments_digest": "sha256:0123456789abcdef", "client": "bench 1" })
        };
        // The slowest case for a run page: one agent owns half of the log.
        let actor = if i % 2 == 0 { "consumer:busy".to_string() } else { format!("consumer:agent-{agent}") };
        let at = chrono::DateTime::from_timestamp_millis(1_800_000_000_000 + i * 50)
            .unwrap()
            .to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
        kronborg::db::AuditRow {
            chain: "bench".into(),
            seq: i + 1,
            at,
            kind: if i % 5 == 0 { "admin" } else { "call" }.into(),
            actor,
            action: "shop_getOrder".into(),
            target: "ops/shop".into(),
            outcome: "ok".into(),
            detail,
            hash: "x".into(),
        }
    };
    for chunk in (0..100_000i64).collect::<Vec<_>>().chunks(500) {
        g.app.db.insert_audit(&chunk.iter().map(|i| row(*i)).collect::<Vec<_>>()).await.unwrap();
    }
    let mut worst = std::collections::BTreeMap::new();
    for _ in 0..5 {
        for path in [
            "/runs",
            "/runs/one?caller=consumer:busy&run=job-3",
            "/runs/one?caller=consumer:busy&run=job-1600",
            "/runs/outside?caller=consumer:busy",
            "/overview",
        ] {
            let started = std::time::Instant::now();
            let r = g.api("GET", path, Value::Null).await;
            assert_eq!(r.status, 200, "{path}: {}", r.body);
            let ms = started.elapsed().as_millis();
            let w = worst.entry(path).or_insert(0);
            *w = (*w).max(ms);
        }
    }
    println!("slowest of five, in ms: {worst:?}");
    assert!(worst.values().all(|ms| *ms < 500), "{worst:?}");
}

#[tokio::test]
async fn what_one_replica_wrote_in_one_millisecond_keeps_its_order() {
    let g = start().await;
    // One replica, one millisecond: a call of one run, a call of another, and then the agent is
    // resumed. A fast machine does this; the page must not depend on how fast.
    let row = |seq: i64, kind: &str, action: &str, target: &str, detail: Value| kronborg::db::AuditRow {
        chain: "one".into(),
        seq,
        at: "2027-01-01T10:00:00.000Z".into(),
        kind: kind.into(),
        actor: if kind == "call" { "consumer:bot" } else { "operator:ann" }.into(),
        action: action.into(),
        target: target.into(),
        outcome: "ok".into(),
        detail,
        hash: "x".into(),
    };
    let rows = [
        row(1, "admin", "agent.pause", "bot", json!({ "reason": "a look" })),
        row(2, "call", "shop_getOrder", "ops/shop", json!({ "run": "a-first", "trace": "a".repeat(32), "ms": 1.0 })),
        row(3, "call", "shop_getOrder", "ops/shop", json!({ "run": "z-second", "trace": "b".repeat(32), "ms": 1.0 })),
        row(4, "admin", "agent.resume", "bot", json!({ "reason": "looked" })),
    ];
    g.app.db.insert_audit(&rows).await.unwrap();
    // The list is newest first by the record, not by the name.
    let list = g.api("GET", "/runs", Value::Null).await.ok();
    let ids: Vec<&str> = list["runs"].as_array().unwrap().iter().map(|r| r["id"].as_str().unwrap()).collect();
    assert_eq!(ids, ["z-second", "a-first"], "{list}");
    // What was written after a run's last call is not on its page.
    let first = run(&g, "consumer:bot", "run=a-first").await.ok();
    let second = run(&g, "consumer:bot", "run=z-second").await.ok();
    assert_eq!(kinds(&first), ["stop ok", "tool ok"], "{first}");
    assert_eq!(kinds(&second), ["stop ok", "tool ok"], "{second}");
}
