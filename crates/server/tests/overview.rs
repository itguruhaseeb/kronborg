//! The first page of the console, and the page that says where notices go.

mod common;
use common::*;
use kronborg::mock_models::{self, KEY, Mock};
use serde_json::{Value, json};
use std::time::Duration;

/// The calls that the gateway stopped for one reason, as the overview counts them.
fn stopped<'a>(o: &'a Value, reason: &str) -> &'a Value {
    o["stopped"].as_array().unwrap().iter().find(|s| s["reason"] == reason).unwrap_or(&Value::Null)
}

/// The overview answers four questions: what waits for a person, which agents are active, what the
/// gateway stopped and why, and what today cost.
#[tokio::test]
async fn the_overview_says_what_waits_who_is_active_what_was_stopped_and_what_today_cost() {
    let g = start().await;

    // Before anything happened, every answer is there and says nothing.
    let empty = g.api("GET", "/overview", Value::Null).await.ok();
    assert_eq!(empty["waiting"], json!({ "approvals": 0, "reviews": 0 }));
    assert_eq!(empty["active"], json!({ "callers": 0, "agents": 0, "busiest": [] }));
    assert_eq!((&empty["stopped"], &empty["today"]["tokens"], &empty["today"]["requests"]), (&json!([]), &json!(0), &json!(0)));
    assert_eq!((&empty["model_providers"], &empty["model_routes"]), (&json!(0), &json!(0)));

    // An agent with tools on a server that asks an approver, and a model with a price.
    let (_, key) = g.ready(json!({ "confirm_by": "inbox", "approval_wait_seconds": 0 })).await;
    let mock_url = serve(mock_models::router(Mock::default())).await;
    let provider = json!({ "slug": "oa", "name": "Mock", "format": "openai", "base_url": format!("{mock_url}/mock/openai/v1"),
                           "models": ["mock-small"], "secret": KEY, "prices": { "mock-small": { "input": 2.0, "output": 10.0 } } });
    g.api("POST", "/model-providers", provider).await.ok();
    let bot = g.api("GET", "/agents/bot", Value::Null).await.ok()["id"].as_str().unwrap().to_string();
    let route = json!({ "slug": "llm", "name": "Models", "providers": ["oa"], "access": [{ "subject": format!("agent:{bot}"), "models": ["mock-small"] }] });
    g.api("POST", "/model-routes", route).await.ok();
    // A second agent that never calls: it is not among the active ones.
    g.consumer("idle").await;

    // Two calls complete, one names a tool that is not there, and one waits for an approver, twice.
    for id in [1001, 1002] {
        assert_eq!(g.call(&key, "shop_getOrder", json!({ "id": id })).await["isError"], false);
    }
    assert!(g.rpc(&key, "tools/call", json!({ "name": "shop_noSuchTool", "arguments": {} })).await.body["error"].is_object());
    for _ in 0..2 {
        let waits = g.call(&key, "shop_deleteOrder", json!({ "id": 1003 })).await;
        assert_eq!(waits["structuredContent"]["status"], "waiting_for_approval", "{waits}");
    }
    // One request to a model.
    let asked = json!({ "model": "mock-small", "messages": [{ "role": "user", "content": "hello" }] });
    let answer = g.http.post(format!("{}/models/llm/v1/chat/completions", g.url)).bearer_auth(&key).json(&asked).send().await.unwrap();
    assert_eq!(answer.status(), 200);
    // The agent is paused, and calls once more.
    g.api("POST", "/agents/bot/pause", json!({ "reason": "a test" })).await.ok();
    assert_eq!(g.call(&key, "shop_getOrder", json!({ "id": 1001 })).await["isError"], true);
    flush(&g.app).await;

    let o = g.api("GET", "/overview", Value::Null).await.ok();
    // What waits for a person.
    assert_eq!(o["waiting"], json!({ "approvals": 1, "reviews": 0 }));
    // Who is active: the agent that called, with all it sent, and that it is paused now.
    assert_eq!((&o["active"]["callers"], &o["active"]["agents"], &o["agents"]), (&json!(1), &json!(1), &json!(2)));
    let busiest = &o["active"]["busiest"];
    assert_eq!(busiest.as_array().unwrap().len(), 1, "{busiest}");
    assert_eq!(
        (&busiest[0]["caller"], &busiest[0]["agent"], &busiest[0]["name"], &busiest[0]["calls"], &busiest[0]["paused"]),
        (&json!("consumer:bot"), &json!(bot), &json!("bot"), &json!(7), &json!(true))
    );
    assert!(busiest[0]["last"].as_str().is_some_and(|at| at.starts_with("20")), "{busiest}");
    // What was stopped and why, the most frequent reason first.
    let reasons: Vec<(&str, i64)> =
        o["stopped"].as_array().unwrap().iter().map(|s| (s["reason"].as_str().unwrap(), s["calls"].as_i64().unwrap())).collect();
    assert_eq!(reasons, [("asked", 2), ("paused", 1), ("rule", 1)]);
    assert_eq!(
        stopped(&o, "asked")["outcomes"],
        json!([{ "kind": "call", "outcome": "approval_requested", "calls": 1 }, { "kind": "call", "outcome": "waiting_for_approval", "calls": 1 }])
    );
    assert_eq!(stopped(&o, "rule")["outcomes"], json!([{ "kind": "call", "outcome": "unknown_tool", "calls": 1 }]));
    // What today cost: the one request, in tokens and in money, because the model has a price.
    let today = &o["today"];
    assert_eq!(today["requests"], 1);
    let (input, output) = (today["input_tokens"].as_i64().unwrap(), today["output_tokens"].as_i64().unwrap());
    assert!(input > 0 && output > 0 && today["tokens"] == input + output, "{today}");
    assert_eq!(today["cost_micro"].as_i64().unwrap(), input * 2 + output * 10, "{today}");
    assert!(today["resets_in_seconds"].as_i64().is_some_and(|s| (1..=86_400).contains(&s)));
    // What is set up, for the steps a new gateway shows.
    assert_eq!(
        (&o["model_providers"], &o["model_routes"], &o["servers"], &o["live_services"]),
        (&json!(1), &json!(1), &json!(1), &json!(1))
    );
    // The chart of tool calls counts tool calls: six of them, and not the request to the model.
    assert_eq!(o["hours"].as_array().unwrap().iter().map(|h| h["calls"].as_i64().unwrap()).sum::<i64>(), 6);

    // A model request that the gateway refuses is among what was stopped, and says that it was a model.
    g.api("POST", "/agents/bot/resume", json!({ "reason": "the test goes on" })).await.ok();
    let other = json!({ "model": "mock-large", "messages": [{ "role": "user", "content": "hello" }] });
    let refused = g.http.post(format!("{}/models/llm/v1/chat/completions", g.url)).bearer_auth(&key).json(&other).send().await.unwrap();
    assert_ne!(refused.status(), 200);
    flush(&g.app).await;
    let o = g.api("GET", "/overview", Value::Null).await.ok();
    let rule = stopped(&o, "rule");
    assert_eq!(rule["calls"], 2, "{}", o["stopped"]);
    assert!(rule["outcomes"].as_array().unwrap().iter().any(|x| x["kind"] == "model" && x["calls"] == 1), "{rule}");
    assert_eq!(o["active"]["busiest"][0]["paused"], false);

    // The audit log shows the calls behind a reason: it takes several outcomes at once, and each as a whole word.
    let behind: Vec<String> =
        stopped(&o, "asked")["outcomes"].as_array().unwrap().iter().map(|x| x["outcome"].as_str().unwrap().to_string()).collect();
    assert_eq!(g.audit(&format!("outcome={}", behind.join(","))).await.len(), 2);
    assert_eq!(g.audit("outcome=unknown_tool,paused").await.len(), 2);
    assert_eq!(g.audit("outcome=unknown_tool").await.len(), 1);
    assert_eq!(g.audit("outcome=unknown,tool,approval").await.len(), 0);
    // A filter that cannot be read is refused. It is never taken for no filter, which would answer with every record.
    for unreadable in ["approval%25", ",", "%20,%20", "denied,", "denied,or%201=1", "denied%27"] {
        let answer = g.api("GET", &format!("/audit?outcome={unreadable}"), Value::Null).await;
        assert_eq!(answer.status, 400, "{unreadable}: {}", answer.body);
    }
    assert!(g.audit("outcome=").await.len() > 4, "no filter is every record");
    assert_eq!(g.audit("outcome=%20unknown_tool%20,%20paused").await.len(), 2, "spaces around a name are fine");

    // Every operator may read the page, and it has no value of any call.
    for role in ["publisher", "reviewer", "auditor", "approver"] {
        let token = g.operator(role, &[role]).await;
        assert_eq!(g.api_as(&token, "GET", "/overview", Value::Null).await.ok()["waiting"]["approvals"], 1, "{role}");
    }
    assert!(!o.to_string().contains("1003"), "{o}");
}

/// Every outcome that the gateway itself gives a call has a reason, and what an upstream did has none.
#[test]
fn every_stop_of_the_gateway_has_a_reason() {
    use kronborg::admin::stopped_because;
    for (outcome, reason) in [
        ("paused", "paused"),
        ("denied", "rule"),
        ("unknown_tool", "rule"),
        ("unknown_model", "rule"),
        ("blocked", "rule"),
        ("approval_by_key_issuer", "rule"),
        ("key_revoked", "rule"),
        ("policy_refused", "rule"),
        ("declined", "person"),
        ("approval_refused", "person"),
        ("confirmation_requested", "asked"),
        ("confirmation_unavailable", "asked"),
        ("approval_requested", "asked"),
        ("waiting_for_approval", "asked"),
        ("rate_limited", "limit"),
        ("quota_exceeded", "limit"),
        ("too_many", "limit"),
        ("approval_inbox_full", "limit"),
        ("budget_exceeded", "budget"),
        ("invalid_arguments", "check"),
        ("bad_arguments", "check"),
        ("misconfigured", "check"),
        ("confirmation_rejected", "check"),
        ("approval_outdated", "check"),
        ("approval_too_large", "check"),
        ("no_person", "check"),
        ("identity_refused", "check"),
        ("identity_unavailable", "unavailable"),
        ("quota_unavailable", "unavailable"),
        ("budget_unavailable", "unavailable"),
        ("approval_unavailable", "unavailable"),
        ("not_current", "unavailable"),
    ] {
        assert_eq!(stopped_because(outcome), Some(reason), "{outcome}");
    }
    let past_the_gateway = [
        "ok",
        "upstream_error",
        "unreachable",
        "timeout",
        "too_large",
        "breaker_open",
        "cancelled",
        "interrupted",
        "provider_error",
        "provider_refused",
        "redirect",
    ];
    for outcome in past_the_gateway {
        assert_eq!(stopped_because(outcome), None, "{outcome}");
    }
    // A new outcome cannot be forgotten: whatever the call path and the model path write by name
    // is a stop with a reason, or is named above as something that got past the gateway.
    let written = regex::Regex::new(r#"(?:stop!|\.finish|\.done|\.end|\.end_then|\.event|\.wait)\(\s*"([a-z_]+)""#).unwrap();
    let mut found = 0;
    for source in [include_str!("../src/call.rs"), include_str!("../src/models/proxy.rs")] {
        for m in written.captures_iter(source) {
            let outcome = &m[1];
            found += 1;
            assert!(
                stopped_because(outcome).is_some() || past_the_gateway.contains(&outcome),
                "the outcome {outcome} has no reason on the Overview: add it to admin::stopped_because, or to the list above"
            );
        }
    }
    assert!(found > 25, "the search found {found} outcomes in the sources, which is too few to be right");
}

type Notices = std::sync::Arc<std::sync::Mutex<Vec<(axum::http::HeaderMap, String)>>>;

/// Somebody who is told of waiting calls, and keeps what it is sent.
async fn receiver() -> (String, Notices) {
    let got = Notices::default();
    let kept = got.clone();
    let hook = move |headers: axum::http::HeaderMap, body: String| async move {
        kept.lock().unwrap().push((headers, body));
        axum::http::StatusCode::NO_CONTENT
    };
    (format!("{}/hook/s3cret-path", serve(axum::Router::new().route("/hook/s3cret-path", axum::routing::post(hook))).await), got)
}

/// Without an address for notices the page says so, and there is nothing to test.
#[tokio::test]
async fn a_gateway_that_sends_no_notices_says_so() {
    let g = start().await;
    assert_eq!(g.api("GET", "/notifications", Value::Null).await.ok(), json!({ "approvals": { "configured": false } }));
    let r = g.api("POST", "/notifications/test", Value::Null).await;
    assert_eq!(r.status, 400);
    assert!(r.body["error"].as_str().unwrap().contains("KRONBORG_APPROVAL_WEBHOOK_URL"), "{}", r.body);
}

/// The page shows where notices go without the address, which can be a secret. An administrator can
/// send a test, which arrives signed like every notice and is on record.
#[tokio::test]
async fn an_administrator_can_test_where_notices_go() {
    let (hook, got) = receiver().await;
    let secret = "a-secret-of-some-length";
    let g = start_with(&["--approval-webhook-url", &hook, "--approval-webhook-secret", secret]).await;

    // Every operator sees that notices are sent, in which form and to which host. Nobody sees the address.
    let auditor = g.operator("ann", &["auditor"]).await;
    let page = g.api_as(&auditor, "GET", "/notifications", Value::Null).await.ok();
    assert_eq!(
        page,
        json!({ "approvals": { "configured": true, "format": "generic", "host": "127.0.0.1", "signed": true, "refused": null } })
    );

    // Only an administrator sends a test.
    for role in ["approver", "auditor", "publisher", "reviewer"] {
        let token = g.operator(role, &[role]).await;
        assert_eq!(g.api_as(&token, "POST", "/notifications/test", Value::Null).await.status, 403, "{role}");
    }
    assert!(got.lock().unwrap().is_empty());
    let sent = g.api("POST", "/notifications/test", Value::Null).await.ok();
    assert_eq!(sent, json!({ "delivered": true, "problem": null }));

    // It arrives once, says that it is a test, and is signed over the time and the body.
    let all = got.lock().unwrap().clone();
    assert_eq!(all.len(), 1);
    let (headers, body) = &all[0];
    let v: Value = serde_json::from_str(body).unwrap();
    assert_eq!((&v["event"], &v["url"]), (&json!("approval.test"), &json!(format!("{}/#/approvals", g.url))));
    let time = headers["x-kronborg-timestamp"].to_str().unwrap();
    let signing = aws_lc_rs::hmac::Key::new(aws_lc_rs::hmac::HMAC_SHA256, secret.as_bytes());
    let tag = aws_lc_rs::hmac::sign(&signing, format!("{time}.{body}").as_bytes());
    let hex: String = tag.as_ref().iter().map(|b| format!("{b:02x}")).collect();
    assert_eq!(headers["x-kronborg-signature"], format!("sha256={hex}"));

    // The test is on record, with who sent it and how it went, and without the address.
    let records = g.audit("q=notification.test").await;
    assert_eq!(records.len(), 1, "{records:?}");
    assert_eq!((&records[0]["actor"], &records[0]["detail"]["delivered"]), (&json!("operator:bootstrap"), &json!(true)));
    assert!(!json!(records).to_string().contains("s3cret"));
}

/// A receiver that is not there, or that the network rules refuse: the test says so, plainly, and
/// never repeats the address. With Slack the address is the secret.
#[tokio::test]
async fn a_test_notice_that_fails_says_why_without_the_address() {
    // Nothing listens on port 1.
    let g = start_with(&["--approval-webhook-url", "http://127.0.0.1:1/services/T0/B0/s3cret", "--approval-webhook-format", "slack"]).await;
    let page = g.api("GET", "/notifications", Value::Null).await.ok();
    assert_eq!(
        page,
        json!({ "approvals": { "configured": true, "format": "slack", "host": "127.0.0.1", "signed": false, "refused": null } })
    );
    let started = std::time::Instant::now();
    let sent = g.api("POST", "/notifications/test", Value::Null).await.ok();
    assert!(started.elapsed() < Duration::from_secs(8), "one try, no retries: {:?}", started.elapsed());
    assert_eq!(sent["delivered"], false);
    let problem = sent["problem"].as_str().unwrap();
    assert!(!problem.is_empty() && !problem.contains("s3cret") && !problem.contains("services"), "{problem}");
    assert_eq!(g.audit("q=notification.test").await[0]["detail"]["delivered"], false);

    // An address in a private network that the gateway may not call.
    let g = start_with(&[
        "--egress-allow",
        "127.0.0.0/8",
        "--approval-webhook-url",
        "http://10.1.2.3/services/T0/B0/s3cret",
        "--approval-webhook-format",
        "slack",
    ])
    .await;
    let page = g.api("GET", "/notifications", Value::Null).await.ok();
    let refused = page["approvals"]["refused"].as_str().unwrap();
    assert!(refused.contains("KRONBORG_EGRESS_ALLOW") && !refused.contains("s3cret"), "{refused}");
    let sent = g.api("POST", "/notifications/test", Value::Null).await.ok();
    assert_eq!(sent["delivered"], false);
    assert!(sent["problem"].as_str().unwrap().contains("KRONBORG_EGRESS_ALLOW") && !sent.to_string().contains("s3cret"), "{sent}");
}

/// Run by hand: `cargo test -p kronborg --release --test overview -- --ignored --nocapture`, with
/// TEST_POSTGRES_URL set for PostgreSQL. All 100,000 records are from the last 24 hours, which is
/// the most that the first page has to count: every one of them is in its figures.
#[tokio::test]
#[ignore]
async fn the_overview_answers_quickly_with_100_000_records_of_one_day() {
    let g = start().await;
    g.ready(json!({})).await;
    let outcomes = [
        "ok",
        "ok",
        "ok",
        "ok",
        "ok",
        "ok",
        "denied",
        "paused",
        "approval_requested",
        "invalid_arguments",
        "upstream_error",
        "rate_limited",
    ];
    let newest = chrono::Utc::now().timestamp_millis() - 60_000;
    let row = |i: i64| {
        let kind = match i % 10 {
            0 => "admin",
            1 | 2 => "model",
            _ => "call",
        };
        let at = chrono::DateTime::from_timestamp_millis(newest - (99_999 - i) * 800)
            .unwrap()
            .to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
        kronborg::db::AuditRow {
            chain: "bench".into(),
            seq: i + 1,
            at,
            kind: kind.into(),
            actor: if i % 4 == 0 { "consumer:bot".to_string() } else { format!("consumer:agent-{}", i % 40) },
            action: format!("shop_tool{}", i % 30),
            target: "ops/shop".into(),
            outcome: outcomes[(i % 12) as usize].into(),
            detail: json!({ "trace": format!("{:032x}", i), "ms": 3.0, "risk": "read", "arguments": ["id"], "client": "bench 1" }),
            hash: "x".into(),
        }
    };
    for chunk in (0..100_000i64).collect::<Vec<_>>().chunks(500) {
        g.app.db.insert_audit(&chunk.iter().map(|i| row(*i)).collect::<Vec<_>>()).await.unwrap();
    }
    let mut times = vec![];
    for _ in 0..5 {
        let started = std::time::Instant::now();
        let o = g.api("GET", "/overview", Value::Null).await.ok();
        times.push(started.elapsed().as_millis());
        // Every record is counted: the figures are of the whole day, not of a sample.
        let calls: i64 = o["hours"].as_array().unwrap().iter().map(|h| h["calls"].as_i64().unwrap()).sum();
        assert_eq!(calls, 70_000, "{}", o["hours"]);
        // The agent of the test and the 28 others that made a call or a model request: of the 30
        // names, two only ever appear in records of the administration.
        assert_eq!(o["active"]["agents"], 29, "{}", o["active"]);
        let stopped: i64 = o["stopped"].as_array().unwrap().iter().map(|s| s["calls"].as_i64().unwrap()).sum();
        assert!(stopped > 30_000, "{}", o["stopped"]);
    }
    println!("the overview with 100,000 records of one day, five times, in ms: {times:?}");
    assert!(times.iter().all(|ms| *ms < 500), "{times:?}");
}
