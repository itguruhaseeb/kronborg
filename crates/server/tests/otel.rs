//! The span export: what a collector receives for a tool call and for a request to a model, what
//! it never receives, and that a collector that is away costs a caller nothing.
mod common;
use common::*;
use kronborg::mock_models::{self, KEY, Mock};
use serde_json::{Value, json};
use std::sync::{Arc, Mutex};
use std::time::Duration;

const TRACE: &str = "4bf92f3577b34da6a3ce929d0e0e4736";
const PARENT: &str = "00f067aa0ba902b7";

/// A stand-in for a collector: it keeps every request to `/v1/traces`, headers and body.
#[derive(Clone, Default)]
struct Collector {
    got: Arc<Mutex<Vec<(axum::http::HeaderMap, String)>>>,
    /// The status to answer with. 0 means 200.
    status: Arc<std::sync::atomic::AtomicU16>,
}

impl Collector {
    async fn start() -> (Self, String) {
        let c = Self::default();
        let keep = c.clone();
        let router = axum::Router::new().route(
            "/v1/traces",
            axum::routing::post(move |headers: axum::http::HeaderMap, body: String| {
                let keep = keep.clone();
                async move {
                    let status = keep.status.load(std::sync::atomic::Ordering::SeqCst);
                    if status == 0 {
                        keep.got.lock().unwrap().push((headers, body));
                    }
                    axum::http::StatusCode::from_u16(if status == 0 { 200 } else { status }).unwrap()
                }
            }),
        );
        (c, serve(router).await)
    }

    /// Everything received so far, as one text, to look for what must not be in it.
    fn everything(&self) -> String {
        self.got.lock().unwrap().iter().map(|(h, b)| format!("{h:?}\n{b}\n")).collect()
    }

    fn spans(&self) -> Vec<Value> {
        let mut out = vec![];
        for (_, body) in self.got.lock().unwrap().iter() {
            let v: Value = serde_json::from_str(body).expect("the collector gets JSON");
            for rs in v["resourceSpans"].as_array().unwrap() {
                for ss in rs["scopeSpans"].as_array().unwrap() {
                    out.extend(ss["spans"].as_array().unwrap().iter().cloned());
                }
            }
        }
        out
    }

    /// Waits until `n` spans have arrived. Spans are sent after the answer, so a test has to wait for them.
    async fn wait(&self, n: usize) -> Vec<Value> {
        for _ in 0..100 {
            let spans = self.spans();
            if spans.len() >= n {
                return spans;
            }
            tokio::time::sleep(Duration::from_millis(30)).await;
        }
        panic!("{n} spans expected, the collector has {}: {}", self.spans().len(), self.everything());
    }
}

fn attribute<'a>(span: &'a Value, key: &str) -> &'a Value {
    span["attributes"].as_array().unwrap().iter().find(|a| a["key"] == key).map_or(&Value::Null, |a| &a["value"])
}

fn text(span: &Value, key: &str) -> String {
    attribute(span, key)["stringValue"].as_str().unwrap_or_default().to_string()
}

#[tokio::test]
async fn a_tool_call_is_exported_as_one_span_in_the_callers_trace_without_its_arguments() {
    let (collector, at) = Collector::start().await;
    let g = start_with(&[
        "--otlp-endpoint",
        &at,
        "--otlp-headers",
        "Authorization=Bearer collector-token-Qz7",
        "--otlp-service-name",
        "kronborg-test",
    ])
    .await;
    let (_, key) = g.ready(json!({})).await;
    let order = g.call(&key, "shop_listOrders", json!({ "status": "pending", "limit": 1 })).await;
    assert_eq!(order["isError"], false, "{order}");

    // The same call inside a trace that the agent started, given as MCP gives it.
    let params =
        json!({ "name": "shop_getCustomer", "arguments": { "id": 1 }, "_meta": { "traceparent": format!("00-{TRACE}-{PARENT}-01") } });
    let got = g.rpc(&key, "tools/call", params).await.ok();
    assert_eq!(got["result"]["isError"], false, "{got}");

    let spans = collector.wait(2).await;
    let named = |name: &str| spans.iter().find(|s| s["name"] == name).unwrap_or_else(|| panic!("no span {name} among {spans:?}"));
    let (first, second) = (named("tools/call shop_listOrders"), named("tools/call shop_getCustomer"));

    // The first started a trace of its own, so it has no parent. The second sits under the agent's span.
    assert!(first.get("parentSpanId").is_none() && first["traceId"].as_str().unwrap().len() == 32, "{first}");
    assert_eq!((second["traceId"].as_str(), second["parentSpanId"].as_str()), (Some(TRACE), Some(PARENT)));
    assert_eq!(second["kind"], 2);
    for (key, value) in [
        ("mcp.method.name", "tools/call"),
        ("gen_ai.operation.name", "execute_tool"),
        ("gen_ai.tool.name", "shop_getCustomer"),
        ("kronborg.server", "ops"),
        ("kronborg.service", "shop"),
        ("kronborg.tool.risk", "read"),
        ("kronborg.outcome", "ok"),
        ("kronborg.caller", "consumer:bot"),
    ] {
        assert_eq!(text(second, key), value, "{key} in {second}");
    }
    assert!(text(second, "kronborg.tool.digest").starts_with("sha256:"), "{second}");
    assert_eq!(attribute(second, "kronborg.upstream.status_code")["intValue"], "200");
    assert_eq!((attribute(second, "error.type"), &second["status"]), (&Value::Null, &json!({})));
    let (start, end): (u128, u128) =
        (second["startTimeUnixNano"].as_str().unwrap().parse().unwrap(), second["endTimeUnixNano"].as_str().unwrap().parse().unwrap());
    assert!(start < end && end - start < 5_000_000_000, "{start} {end}");

    // The API was called under the exported span: its request named that span as its parent.
    let seen = g.demo.with(|d| d.seen.clone());
    let upstream =
        seen.iter().filter_map(|(_, h)| h.get("traceparent")?.to_str().ok()).find(|t| t.contains(TRACE)).expect("the API got the trace");
    assert_eq!(upstream, format!("00-{TRACE}-{}-01", second["spanId"].as_str().unwrap()));

    // The audit record holds the same ids, so a span can be found from a record and back.
    let record = g.audit("kind=call").await.into_iter().find(|r| r["detail"]["trace"] == TRACE).expect("the record");
    assert_eq!((record["detail"]["span"].as_str(), record["detail"]["parent"].as_str()), (second["spanId"].as_str(), Some(PARENT)));

    // What the collector got: its own header, the service's name, and nothing of what was asked or answered.
    let all = collector.everything();
    assert!(all.contains("Bearer collector-token-Qz7") && all.contains("kronborg-test"), "{all}");
    for never in ["customer1@example.com", "Sample Customer", "gold", "pending", demo_key(), &key, ADMIN] {
        assert!(!all.contains(never), "{never} reached the collector: {all}");
    }
}

fn demo_key() -> &'static str {
    kronborg::demo::API_KEY
}

#[tokio::test]
async fn a_call_the_gateway_refuses_is_exported_as_an_error_with_the_reason() {
    let (collector, at) = Collector::start().await;
    let g = start_with(&["--otlp-endpoint", &at]).await;
    let (svc, rev) = g.register().await;
    g.approve(&rev).await.ok();
    let (con, key) = g.consumer("bot").await;
    let server = json!({ "slug": "ops", "name": "Ops", "members": [{ "service_id": svc }], "access": [{ "subject": format!("consumer:{con}"), "tools": ["shop_get*"] }] });
    g.api("POST", "/servers", server).await.ok();
    // A tool this agent may not use, a tool nobody has, and then a call while the agent is paused.
    g.rpc(&key, "tools/call", json!({ "name": "shop_deleteOrder", "arguments": { "id": 1001 } })).await;
    g.rpc(&key, "tools/call", json!({ "name": "shop_made-up-by-the-caller", "arguments": {} })).await;
    g.api("POST", "/agents/bot/pause", json!({ "reason": "under review, ticket 4411" })).await.ok();
    g.rpc(&key, "tools/call", json!({ "name": "shop_getOrder", "arguments": { "id": 1001 } })).await;

    let spans = collector.wait(3).await;
    let mut outcomes: Vec<String> = spans.iter().map(|s| text(s, "kronborg.outcome")).collect();
    outcomes.sort();
    assert_eq!(outcomes, ["denied", "paused", "unknown_tool"], "{spans:?}");
    for s in &spans {
        assert_eq!((text(s, "error.type"), s["status"]["code"].as_i64()), (text(s, "kronborg.outcome"), Some(2)), "{s}");
        // The API was never reached, so there is no status of its own to report.
        assert_eq!(attribute(s, "kronborg.upstream.status_code"), &Value::Null, "{s}");
    }
    // Why an operator paused the agent is for operators, and a name the caller made up is the
    // caller's text: neither is in a span.
    let all = collector.everything();
    assert!(!all.contains("ticket 4411") && !all.contains("made-up-by-the-caller"), "{all}");
}

#[tokio::test]
async fn a_request_to_a_model_is_exported_with_its_tokens_and_without_what_was_said() {
    let (collector, at) = Collector::start().await;
    let g = start_with(&["--otlp-endpoint", &at]).await;
    let mock_url = serve(mock_models::router(Mock::default())).await;
    let provider = json!({ "slug": "oa", "name": "Mock OpenAI", "format": "openai", "base_url": format!("{mock_url}/mock/openai/v1"),
                           "models": ["mock-small"], "secret": KEY });
    g.api("POST", "/model-providers", provider).await.ok();
    let (agent, key) = g.consumer("bot").await;
    let route = json!({ "slug": "llm", "name": "Models", "providers": ["oa"], "access": [{ "subject": format!("agent:{agent}"), "models": ["mock-small"] }] });
    g.api("POST", "/model-routes", route).await.ok();

    let ask = |model: &'static str| {
        let body = json!({ "model": model, "messages": [{ "role": "user", "content": "the launch code is tangerine-41" }] });
        g.http
            .post(format!("{}/models/llm/v1/chat/completions", g.url))
            .bearer_auth(&key)
            .header("traceparent", format!("00-{TRACE}-{PARENT}-01"))
            .header("x-kronborg-run", "nightly-7")
            .json(&body)
            .send()
    };
    let answer = ask("mock-small").await.unwrap();
    assert_eq!(answer.status(), 200);
    let said = answer.text().await.unwrap();
    // A model this agent may not use: refused by the gateway, and exported as that.
    assert_eq!(ask("mock-large").await.unwrap().status(), 404);

    let spans = collector.wait(2).await;
    let ok = spans.iter().find(|s| s["name"] == "chat mock-small").expect("the request that went through");
    assert_eq!((ok["kind"].as_i64(), ok["traceId"].as_str(), ok["parentSpanId"].as_str()), (Some(3), Some(TRACE), Some(PARENT)));
    for (key, value) in [
        ("gen_ai.operation.name", "chat"),
        ("gen_ai.provider.name", "openai"),
        ("gen_ai.request.model", "mock-small"),
        ("kronborg.route", "llm"),
        ("kronborg.provider", "oa"),
        ("kronborg.run", "nightly-7"),
        ("kronborg.outcome", "ok"),
    ] {
        assert_eq!(text(ok, key), value, "{key} in {ok}");
    }
    let tokens = |key: &str| attribute(ok, key)["intValue"].as_str().and_then(|n| n.parse::<i64>().ok()).unwrap_or(-1);
    assert!(tokens("gen_ai.usage.input_tokens") > 0 && tokens("gen_ai.usage.output_tokens") > 0, "{ok}");

    let refused = spans.iter().find(|s| text(s, "kronborg.outcome") != "ok").expect("the refused request");
    assert_eq!((refused["name"].as_str(), refused["status"]["code"].as_i64()), (Some("chat unknown"), Some(2)));
    assert_eq!(text(refused, "error.type"), text(refused, "kronborg.outcome"));

    // Neither what was asked, nor what was answered, nor a model name the caller made up, nor any key.
    let all = collector.everything();
    let answer_text = serde_json::from_str::<Value>(&said).unwrap()["choices"][0]["message"]["content"].as_str().unwrap().to_string();
    assert!(answer_text.len() > 8, "{said}");
    for never in ["tangerine-41", "launch code", answer_text.as_str(), "mock-large", KEY, key.as_str()] {
        assert!(!all.contains(never), "{never} reached the collector: {all}");
    }
}

#[tokio::test]
async fn a_collector_that_is_away_or_refuses_costs_a_caller_nothing() {
    // An address where nothing listens. This gateway goes on sending there while the other tests
    // run, so it must be one that no collector of theirs can be given.
    let gone = format!("http://{NOWHERE}");
    let g = start_with(&["--otlp-endpoint", &gone]).await;
    let (_, key) = g.ready(json!({})).await;
    let started = std::time::Instant::now();
    for _ in 0..20 {
        let r = g.call(&key, "shop_getOrder", json!({ "id": 1001 })).await;
        assert_eq!(r["isError"], false, "{r}");
    }
    assert!(started.elapsed() < Duration::from_secs(3), "calls waited for the collector: {:?}", started.elapsed());
    // Every call is in the audit log all the same.
    assert_eq!(g.audit("kind=call&limit=100").await.iter().filter(|r| r["action"] == "shop_getOrder").count(), 20);

    // A collector that answers with an error for a while gets the spans of later calls once it is well.
    let (collector, at) = Collector::start().await;
    collector.status.store(503, std::sync::atomic::Ordering::SeqCst);
    let g = start_with(&["--otlp-endpoint", &at]).await;
    let (_, key) = g.ready(json!({})).await;
    assert_eq!(g.call(&key, "shop_getOrder", json!({ "id": 1001 })).await["isError"], false);
    tokio::time::sleep(Duration::from_millis(1300)).await;
    collector.status.store(0, std::sync::atomic::Ordering::SeqCst);
    assert_eq!(g.call(&key, "shop_listOrders", json!({})).await["isError"], false);
    let spans = collector.wait(1).await;
    assert!(spans.iter().any(|s| s["name"] == "tools/call shop_listOrders"), "{spans:?}");
}

#[tokio::test]
async fn nothing_is_sent_anywhere_unless_an_endpoint_is_set_and_the_last_spans_go_out_at_the_end() {
    // Without the setting there is no exporter, and a call is recorded with its span all the same.
    let g = start().await;
    let (_, key) = g.ready(json!({})).await;
    g.call(&key, "shop_getOrder", json!({ "id": 1001 })).await;
    let record = g.audit("kind=call").await.into_iter().find(|r| r["action"] == "shop_getOrder").unwrap();
    assert_eq!(record["detail"]["span"].as_str().map(str::len), Some(16), "{record}");
    assert!(record["detail"].get("parent").is_none(), "{record}");

    // A gateway that shuts down hands its last spans over before its audit writer ends.
    let (collector, at) = Collector::start().await;
    let dir = tempfile::tempdir().unwrap();
    let db = database(dir.path()).await;
    let args = [
        "test",
        "--public-url",
        "http://127.0.0.1:1",
        "--database-url",
        &db,
        "--master-key",
        &"11".repeat(32),
        "--bootstrap-token",
        ADMIN,
        "--drift-interval",
        "0",
        "--otlp-endpoint",
        &at,
    ];
    #[derive(clap::Parser)]
    struct Cli {
        #[command(flatten)]
        config: kronborg::config::Config,
    }
    let (app, writer) = kronborg::app::build(<Cli as clap::Parser>::parse_from(args).config).await.unwrap();
    let event = kronborg::audit::Event {
        kind: "call",
        actor: "agent:last".into(),
        action: "shop_getOrder".into(),
        target: "ops/shop".into(),
        outcome: "ok".into(),
        detail: json!({ "trace": TRACE, "span": "b7ad6b7169203331", "ms": 2.0 }),
    };
    app.audit.record(event).await.unwrap();
    app.shutdown.cancel();
    drop(app);
    // The background task holds the application until it notices the shutdown.
    tokio::time::timeout(Duration::from_secs(8), writer).await.expect("the writer ends").unwrap();
    let spans = collector.spans();
    assert!(spans.iter().any(|s| s["spanId"] == "b7ad6b7169203331" && text(s, "kronborg.caller") == "agent:last"), "{spans:?}");
}
