//! The model gateway: `/models/<slug>`, its budgets, its records, and every way it refuses.
mod common;
use common::*;
use futures_util::StreamExt;
use kronborg::mock_models::{self, KEY, Mock};
use serde_json::{Value, json};
use std::time::{Duration, Instant};

/// A gateway with a mock provider of each kind behind the route `llm`.
struct Models {
    g: Gateway,
    mock: Mock,
    mock_url: String,
    /// The agent `bot` and its key. It may use `mock-small` and `mock-claude`, and not `mock-large`.
    agent: String,
    key: String,
}

/// An answer from a model route, as it came.
struct Answer {
    status: u16,
    headers: reqwest::header::HeaderMap,
    text: String,
}

impl Answer {
    fn json(&self) -> Value {
        serde_json::from_str(&self.text).unwrap_or_else(|_| panic!("not JSON: {}", self.text))
    }
    fn ok(self) -> Value {
        assert_eq!(self.status, 200, "{}", self.text);
        self.json()
    }
    fn header(&self, name: &str) -> Option<&str> {
        self.headers.get(name).and_then(|v| v.to_str().ok())
    }
}

async fn start_models(extra: &[&str]) -> Models {
    let g = start_with(extra).await;
    let mock = Mock::default();
    let mock_url = serve(mock_models::router(mock.clone())).await;
    let openai = json!({ "slug": "oa", "name": "Mock OpenAI", "format": "openai", "base_url": format!("{mock_url}/mock/openai/v1"),
                         "models": ["mock-small", "mock-large"], "secret": KEY });
    let anthropic = json!({ "slug": "an", "name": "Mock Anthropic", "format": "anthropic", "base_url": format!("{mock_url}/mock/anthropic"),
                            "models": ["mock-claude"], "secret": KEY });
    g.api("POST", "/model-providers", openai).await.ok();
    g.api("POST", "/model-providers", anthropic).await.ok();
    let (agent, key) = g.consumer("bot").await;
    let route = json!({ "slug": "llm", "name": "Models", "providers": ["oa", "an"],
                        "access": [{ "subject": format!("agent:{agent}"), "models": ["mock-small", "mock-cl*"] }] });
    g.api("POST", "/model-routes", route).await.ok();
    g.second_person_approves_route("llm").await;
    Models { g, mock, mock_url, agent, key }
}

fn chat(content: &str) -> Value {
    json!({ "model": "mock-small", "messages": [{ "role": "user", "content": content }] })
}
fn message(content: &str) -> Value {
    json!({ "model": "mock-claude", "max_tokens": 64, "messages": [{ "role": "user", "content": content }] })
}

impl Models {
    async fn post_to(&self, base: &str, path: &str, key: &str, body: &Value) -> reqwest::Response {
        let r = self.g.http.post(format!("{base}/models/llm{path}")).json(body);
        // The OpenAI SDK sends the key as a bearer token, the Anthropic SDK as x-api-key.
        let r = if path.ends_with("/messages") {
            r.header("x-api-key", key).header("anthropic-version", "2023-06-01")
        } else {
            r.bearer_auth(key)
        };
        r.send().await.unwrap()
    }
    async fn ask_at(&self, base: &str, path: &str, key: &str, body: &Value) -> Answer {
        let r = self.post_to(base, path, key, body).await;
        Answer { status: r.status().as_u16(), headers: r.headers().clone(), text: r.text().await.unwrap_or_default() }
    }
    async fn openai(&self, body: &Value) -> Answer {
        self.ask_at(&self.g.url, "/v1/chat/completions", &self.key, body).await
    }
    async fn anthropic(&self, body: &Value) -> Answer {
        self.ask_at(&self.g.url, "/v1/messages", &self.key, body).await
    }
    /// The newest records of requests to models, newest first.
    async fn records(&self) -> Vec<Value> {
        self.g.audit("kind=model").await
    }
    async fn last(&self) -> Value {
        // A request whose client left is recorded a moment after the client knows.
        for _ in 0..60 {
            if let Some(r) = self.records().await.first() {
                return r.clone();
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        panic!("no request to a model was recorded")
    }
    /// How many requests the mock provider has seen.
    fn seen(&self) -> usize {
        self.mock.with(|d| d.seen.len())
    }
    async fn budget(&self, body: Value) {
        self.g.api("PUT", &format!("/agents/{}/budget", self.agent), body).await.ok();
    }
    /// Sets the budget and waits until another replica has read it, which takes up to half a second.
    async fn budget_on(&self, other: &kronborg::state::App, tokens: u64) {
        self.budget(json!({ "daily_tokens": tokens })).await;
        let subject = format!("agent:{}", self.agent);
        assert!(
            within(Duration::from_secs(3), || other.models.snap().budgets.get(&subject).is_some_and(|b| b.daily_tokens == tokens)).await,
            "the other replica never read the budget"
        );
    }
    async fn used(&self) -> Value {
        self.g.api("GET", &format!("/agents/{}/budget", self.agent), Value::Null).await.ok()["used"].clone()
    }
}

/// The `data` of every event of a stream.
fn events(text: &str) -> Vec<String> {
    text.split("\n\n").filter(|e| !e.trim().is_empty()).map(|e| format!("{e}\n\n")).collect()
}

/// Waits until `check` holds, and says whether it did within `limit`.
async fn within(limit: Duration, mut check: impl FnMut() -> bool) -> bool {
    let start = Instant::now();
    while start.elapsed() < limit {
        if check() {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    check()
}

#[tokio::test]
async fn a_call_passes_through_and_is_recorded_with_what_the_provider_reported() {
    let m = start_models(&[]).await;
    m.mock.with(|d| (d.usage, d.cached) = (Some((120, 30)), 20));

    let out = m.openai(&chat("What is in order 1001?")).await.ok();
    assert_eq!(out["object"], "chat.completion");
    assert!(out["choices"][0]["message"]["content"].as_str().unwrap().contains("canned answer"), "{out}");
    assert_eq!(out["usage"]["prompt_tokens"], 120, "the answer is the provider's, usage included");
    let r = m.last().await;
    assert_eq!(
        (r["actor"].as_str(), r["action"].as_str(), r["target"].as_str(), r["outcome"].as_str()),
        (Some("consumer:bot"), Some("mock-small"), Some("llm/oa"), Some("ok")),
        "{r}"
    );
    let d = &r["detail"];
    assert_eq!(
        (d["input_tokens"].as_i64(), d["output_tokens"].as_i64(), d["cached_tokens"].as_i64(), d["estimated"].as_bool()),
        (Some(120), Some(30), Some(20), Some(false)),
        "{d}"
    );
    assert_eq!((d["status"].as_i64(), d["stream"].as_bool(), d["format"].as_str()), (Some(200), Some(false), Some("openai")), "{d}");
    assert!(d["ttfb_ms"].is_number() && d["ms"].is_number() && d["trace"].as_str().is_some_and(|t| t.len() == 32), "{d}");
    assert!(d.get("cost_micro").is_none(), "no price was entered, so there is no cost: {d}");

    // Anthropic counts what it read from its cache beside the input. The record counts every input token.
    let out = m.anthropic(&message("And in order 1002?")).await.ok();
    assert_eq!((out["type"].as_str(), out["content"][0]["type"].as_str()), (Some("message"), Some("text")));
    let r = m.last().await;
    assert_eq!((r["action"].as_str(), r["target"].as_str()), (Some("mock-claude"), Some("llm/an")));
    let d = &r["detail"];
    assert_eq!(
        (d["input_tokens"].as_i64(), d["output_tokens"].as_i64(), d["cached_tokens"].as_i64(), d["estimated"].as_bool()),
        (Some(140), Some(30), Some(20), Some(false)),
        "{d}"
    );

    // Both are counted for the agent, and a model call moves the time it was last seen.
    let used = m.used().await;
    assert_eq!(
        (used["input_tokens"].as_i64(), used["output_tokens"].as_i64(), used["tokens"].as_i64(), used["requests"].as_i64()),
        (Some(260), Some(60), Some(320), Some(2)),
        "{used}"
    );
    let agent = m.g.api("GET", "/agents/bot", Value::Null).await.ok();
    assert!(agent["last_seen"].is_string(), "{agent}");
}

#[tokio::test]
async fn neither_side_sees_the_others_key() {
    let m = start_models(&[]).await;
    let traced = "00-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331-01";
    let r =
        m.g.http
            .post(format!("{}/models/llm/v1/chat/completions?x=1", m.g.url))
            .bearer_auth(&m.key)
            .header("cookie", "session=abc")
            .header("x-stainless-lang", "python")
            .header("openai-organization", "org-of-the-caller")
            .header("traceparent", traced)
            .header("x-kronborg-run", "run-42")
            .json(&chat("hello"))
            .send()
            .await
            .unwrap();
    assert_eq!(r.status(), 200);
    m.anthropic(&message("hello")).await.ok();

    let seen = m.mock.with(|d| d.seen.clone());
    assert_eq!(seen.len(), 2);
    assert_eq!(seen[0].header("authorization"), Some(format!("Bearer {KEY}").as_str()));
    assert_eq!((seen[1].header("x-api-key"), seen[1].header("authorization")), (Some(KEY), None));
    assert_eq!(seen[1].header("anthropic-version"), Some("2023-06-01"));
    for s in &seen {
        for (k, v) in &s.headers {
            assert!(!v.contains(&m.key), "the provider saw the agent's key in {k}");
        }
        // Nothing of the caller's goes on but what a provider needs to read the request.
        assert!(
            ["cookie", "x-stainless-lang", "openai-organization", "x-kronborg-run"].iter().all(|h| s.header(h).is_none()),
            "{:?}",
            s.headers
        );
    }
    // The trace goes on with a span of the gateway's own, and the record names trace and run.
    let sent = seen[0].header("traceparent").unwrap();
    assert!(sent.starts_with("00-0af7651916cd43dd8448eb211c80319c-") && sent != traced, "{sent}");
    let records = m.records().await;
    let d = &records[1]["detail"];
    assert_eq!((d["trace"].as_str(), d["run"].as_str()), (Some("0af7651916cd43dd8448eb211c80319c"), Some("run-42")), "{d}");
    // A run id that is not letters, digits and dashes is not recorded.
    let r =
        m.g.http
            .post(format!("{}/models/llm/v1/chat/completions", m.g.url))
            .bearer_auth(&m.key)
            .header("x-kronborg-run", "a b")
            .json(&chat("x"));
    assert_eq!(r.send().await.unwrap().status(), 200);
    assert!(m.last().await["detail"].get("run").is_none());
}

#[tokio::test]
async fn a_provider_that_refuses_or_repeats_the_credential_does_not_show_it() {
    let m = start_models(&[]).await;
    // A provider that sends the credential back, in an answer and in a stream.
    m.mock.with(|d| d.echo_credential = true);
    let plain = m.openai(&chat("hello")).await;
    let mut streamed = chat("hello");
    streamed["stream"] = true.into();
    let stream = m.openai(&streamed).await;
    let mut a = message("hello");
    a["stream"] = true.into();
    let astream = m.anthropic(&a).await;
    for x in [&plain, &stream, &astream] {
        assert_eq!(x.status, 200);
        assert!(!x.text.contains(KEY), "the credential reached the client: {}", x.text);
    }
    assert!(plain.text.contains("[removed]"), "{}", plain.text);
    m.mock.with(|d| d.echo_credential = false);

    // A credential the provider refuses: its answer names part of the key, and stays with the gateway.
    m.g.api("PUT", "/model-providers/oa/credential", json!({ "secret": "sk-wrong-credential-1234" })).await.ok();
    let before = m.seen();
    let x = m.openai(&chat("hello")).await;
    assert_eq!((x.status, x.json()["error"]["code"].as_str().map(String::from)), (502, Some("provider_refused".into())), "{}", x.text);
    assert!(!x.text.contains("sk-wrong") && x.header("x-should-retry") == Some("false"), "{}", x.text);
    assert_eq!((m.seen(), m.last().await["outcome"].as_str().map(String::from)), (before + 1, Some("provider_refused".into())));

    // What the management API says about a provider holds no credential and nothing made from one.
    for p in m.g.api("GET", "/model-providers", Value::Null).await.ok().as_array().unwrap() {
        let text = p.to_string();
        assert!(!text.contains(KEY) && !text.contains("sk-wrong") && p.get("sealed").is_none(), "{text}");
        assert_eq!(
            (p["credential"]["stored"].as_bool(), p["credential"]["usable"].as_bool(), p["credential"]["by"].as_str()),
            (Some(true), Some(true), Some("operator:bootstrap")),
            "{p}"
        );
    }
    for r in m.g.audit("kind=admin").await {
        let text = r.to_string();
        assert!(!text.contains(KEY) && !text.contains("sk-wrong") && !text.contains("sealed"), "{text}");
    }
}

#[tokio::test]
async fn a_streamed_answer_arrives_event_by_event_and_is_the_providers() {
    let m = start_models(&[]).await;
    m.mock.with(|d| (d.delay_ms, d.usage) = (60, Some((77, 9))));

    // The client asks for no usage. The gateway asks the provider, and keeps the extra event to itself.
    let mut body = chat("Tell me something");
    body["stream"] = true.into();
    let start = Instant::now();
    let r = m.post_to(&m.g.url, "/v1/chat/completions", &m.key, &body).await;
    assert_eq!((r.status().as_u16(), r.headers()["content-type"].to_str().unwrap()), (200, "text/event-stream"));
    let mut stream = r.bytes_stream();
    let first = stream.next().await.unwrap().unwrap();
    let first_at = start.elapsed();
    let mut text = String::from_utf8(first.to_vec()).unwrap();
    // The first event is here while the provider is still sending.
    assert_eq!(m.mock.with(|d| d.streams_finished), 0, "the first event came only after the provider had finished");
    while let Some(chunk) = stream.next().await {
        text.push_str(std::str::from_utf8(&chunk.unwrap()).unwrap());
    }
    assert!(first_at * 3 < start.elapsed(), "first event after {first_at:?} of {:?}", start.elapsed());
    let sent = m.mock.with(|d| d.last_stream.clone());
    let is_usage = |e: &String| e.contains("\"choices\":[]");
    assert_eq!(sent.iter().filter(|e| is_usage(e)).count(), 1, "the provider was asked for usage and sent it");
    let expected: Vec<String> = sent.iter().filter(|e| !is_usage(e)).cloned().collect();
    assert_eq!(events(&text), expected, "the client's stream is the provider's without the usage event");
    assert!(text.ends_with("data: [DONE]\n\n"));
    assert_eq!(m.mock.with(|d| d.seen[0].body["stream_options"]["include_usage"].clone()), json!(true));
    let d = m.last().await["detail"].clone();
    assert_eq!(
        (d["input_tokens"].as_i64(), d["output_tokens"].as_i64(), d["estimated"].as_bool(), d["stream"].as_bool()),
        (Some(77), Some(9), Some(false), Some(true)),
        "{d}"
    );

    // The client asks for usage itself: the stream is the provider's, whole.
    m.mock.with(|d| d.delay_ms = 0);
    body["stream_options"] = json!({ "include_usage": true });
    let x = m.openai(&body).await;
    assert_eq!(events(&x.text), m.mock.with(|d| d.last_stream.clone()));
    assert_eq!(m.last().await["detail"]["input_tokens"], 77);

    // Anthropic reports usage in its stream by itself.
    let mut a = message("Tell me something");
    a["stream"] = true.into();
    let x = m.anthropic(&a).await;
    assert_eq!(events(&x.text), m.mock.with(|d| d.last_stream.clone()));
    let d = m.last().await["detail"].clone();
    assert_eq!(
        (d["input_tokens"].as_i64(), d["output_tokens"].as_i64(), d["estimated"].as_bool()),
        (Some(77), Some(9), Some(false)),
        "{d}"
    );

    // A tool definition goes through, and so does the tool call that answers it.
    let tools = json!([{ "type": "function", "function": { "name": "get_order", "description": "Reads an order", "parameters": { "type": "object" } } }]);
    let mut with_tool = chat("Read order 1001");
    with_tool["tools"] = tools.clone();
    let out = m.openai(&with_tool).await.ok();
    assert_eq!(out["choices"][0]["message"]["tool_calls"][0]["function"]["name"], "get_order");
    assert_eq!(m.mock.with(|d| d.seen.last().unwrap().body["tools"].clone()), tools);
}

#[tokio::test]
async fn usage_the_provider_does_not_report_is_estimated_and_marked() {
    let m = start_models(&[]).await;
    m.mock.with(|d| (d.no_usage, d.say) = (true, Some("12345678 12345678 ".into())));
    for stream in [false, true] {
        let mut body = chat("abcdefgh");
        body["stream"] = stream.into();
        assert_eq!(m.openai(&body).await.status, 200);
        let d = m.last().await["detail"].clone();
        // The input is what was reserved for it. Of a streamed answer the output is what was written, at four characters a token.
        assert_eq!((d["estimated"].as_bool(), d["input_tokens"].as_i64() > Some(0)), (Some(true), true), "{d}");
        if stream {
            assert_eq!(d["output_tokens"].as_i64(), Some(5), "{d}");
        } else {
            // Of an answer that is not streamed it is what the answer says, with the few words around it.
            assert!((5..=10).contains(&d["output_tokens"].as_i64().unwrap()), "{d}");
        }
    }
    assert_eq!(m.anthropic(&message("abcdefgh")).await.status, 200);
    let d = m.last().await["detail"].clone();
    assert!(d["estimated"] == true && (5..=10).contains(&d["output_tokens"].as_i64().unwrap()), "{d}");
    assert_eq!(m.used().await["estimated_requests"], 3);
    // A server that does not know `stream_options` is not asked for it.
    let mut p = m.g.api("GET", "/model-providers/oa", Value::Null).await.ok();
    for k in ["id", "credential", "routes", "breaker", "created_at"] {
        p.as_object_mut().unwrap().remove(k);
    }
    p["usage_in_stream"] = false.into();
    m.g.api("PUT", "/model-providers/oa", p).await.ok();
    let mut body = chat("abcdefgh");
    body["stream"] = true.into();
    assert_eq!(m.openai(&body).await.status, 200);
    assert!(m.mock.with(|d| d.seen.last().unwrap().body.get("stream_options").is_none()));
    // The credential stayed where it was through the change.
    assert_eq!(m.mock.with(|d| d.seen.last().unwrap().header("authorization").map(String::from)), Some(format!("Bearer {KEY}")));
}

#[tokio::test]
async fn a_model_that_is_not_allowed_reads_like_one_that_does_not_exist() {
    let m = start_models(&[]).await;
    let mut denied = chat("hello");
    denied["model"] = "mock-large".into();
    let mut unknown = chat("hello");
    unknown["model"] = "no-such-model".into();
    let (a, b) = (m.openai(&denied).await, m.openai(&unknown).await);
    assert_eq!((a.status, b.status), (404, 404));
    assert_eq!(a.text.replace("mock-large", "X"), b.text.replace("no-such-model", "X"), "the two answers differ");
    let e = a.json();
    assert_eq!((e["error"]["code"].as_str(), e["error"]["type"].as_str()), (Some("model_not_found"), Some("invalid_request_error")), "{e}");
    // In the other provider's own words.
    let mut other = message("hello");
    other["model"] = "mock-small".into();
    let e = m.anthropic(&other).await;
    assert_eq!(
        (e.status, e.json()["type"].as_str().map(String::from), e.json()["error"]["type"].as_str().map(String::from)),
        (404, Some("error".into()), Some("not_found_error".into()))
    );
    assert_eq!(m.seen(), 0, "a model that is not allowed never reaches the provider");
    let records = m.records().await;
    let outcomes: Vec<&str> = records.iter().map(|r| r["outcome"].as_str().unwrap()).collect();
    assert_eq!(outcomes, ["unknown_model", "unknown_model", "denied"], "the log knows which it was");
    assert_eq!(
        (records[2]["action"].as_str(), records[1]["action"].as_str()),
        (Some("mock-large"), Some("unknown")),
        "a made-up name is no model in the record"
    );

    // The list has only what this caller may use, in the shape each SDK expects.
    let list =
        m.g.http.get(format!("{}/models/llm/v1/models", m.g.url)).bearer_auth(&m.key).send().await.unwrap().json::<Value>().await.unwrap();
    assert_eq!(list["object"], "list");
    let ids: Vec<&str> = list["data"].as_array().unwrap().iter().map(|x| x["id"].as_str().unwrap()).collect();
    assert_eq!(ids, ["mock-small"]);
    let get = |path: &str| {
        m.g.http
            .get(format!("{}/models/llm/v1/models{path}", m.g.url))
            .header("x-api-key", &m.key)
            .header("anthropic-version", "2023-06-01")
    };
    let list = get("").send().await.unwrap().json::<Value>().await.unwrap();
    assert_eq!(
        (
            list["data"][0]["id"].as_str(),
            list["data"][0]["type"].as_str(),
            list["has_more"].as_bool(),
            list["data"].as_array().unwrap().len()
        ),
        (Some("mock-claude"), Some("model"), Some(false), 1),
        "{list}"
    );
    assert_eq!(get("/mock-claude").send().await.unwrap().status(), 200);
    let one = m.g.http.get(format!("{}/models/llm/v1/models/mock-large", m.g.url)).bearer_auth(&m.key).send().await.unwrap();
    assert_eq!(one.status(), 404);
}

#[tokio::test]
async fn nobody_calls_a_model_without_a_key_and_access() {
    let m = start_models(&[]).await;
    let none = m.g.http.post(format!("{}/models/llm/v1/chat/completions", m.g.url)).json(&chat("hello")).send().await.unwrap();
    assert_eq!(none.status(), 401);
    let e: Value = none.json().await.unwrap();
    assert_eq!(e["error"]["code"], "invalid_api_key");
    for key in ["kbk_not-a-key", ADMIN, "sk-something"] {
        assert_eq!(m.ask_at(&m.g.url, "/v1/chat/completions", key, &chat("hello")).await.status, 401, "{key}");
        assert_eq!(m.ask_at(&m.g.url, "/v1/messages", key, &message("hello")).await.status, 401, "{key}");
    }
    // Another agent has a good key and no rule: the route is not there for it, and neither is one that does not exist.
    let (_, other) = m.g.consumer("other").await;
    let a = m.ask_at(&m.g.url, "/v1/chat/completions", &other, &chat("hello")).await;
    let b =
        m.g.http
            .post(format!("{}/models/nowhere/v1/chat/completions", m.g.url))
            .bearer_auth(&other)
            .json(&chat("hello"))
            .send()
            .await
            .unwrap();
    assert_eq!((a.status, b.status().as_u16(), a.text.clone()), (404, 404, b.text().await.unwrap()));
    let listed = m.g.http.get(format!("{}/models/llm/v1/models", m.g.url)).bearer_auth(&other).send().await.unwrap();
    assert_eq!(listed.status(), 404);
    // A revoked key and a disabled route stop working at once.
    let keys = m.g.api("GET", "/agents/bot", Value::Null).await.ok()["keys"].clone();
    assert_eq!(m.openai(&chat("hello")).await.status, 200);
    let mut route = m.g.api("GET", "/model-routes/llm", Value::Null).await.ok();
    for k in ["id", "created_at", "provider_list", "endpoints", "attention"] {
        route.as_object_mut().unwrap().remove(k);
    }
    route["enabled"] = false.into();
    m.g.api("PUT", "/model-routes/llm", route.clone()).await.ok();
    assert_eq!(m.openai(&chat("hello")).await.status, 404);
    route["enabled"] = true.into();
    m.g.api("PUT", "/model-routes/llm", route).await.ok();
    assert_eq!(m.openai(&chat("hello")).await.status, 200);
    assert_eq!(m.g.api("DELETE", &format!("/credentials/{}", keys[0]["id"].as_str().unwrap()), Value::Null).await.status, 204);
    assert_eq!(m.openai(&chat("hello")).await.status, 401);
    assert_eq!(m.seen(), 2);

    // A body that is not a request, and one that is too large, are refused in the provider's words.
    let bad = m.g.http.post(format!("{}/models/llm/v1/messages", m.g.url)).header("x-api-key", &other).body("{").send().await.unwrap();
    assert_eq!(bad.status(), 404, "a caller without access learns nothing, not even that its body is wrong");
}

#[tokio::test]
async fn requests_that_are_no_requests_are_refused_in_the_providers_words() {
    let m = start_models(&["--model-max-request-bytes", "2000"]).await;
    let post = |body: String| m.g.http.post(format!("{}/models/llm/v1/messages", m.g.url)).header("x-api-key", &m.key).body(body).send();
    let r = post("{".into()).await.unwrap();
    assert_eq!(r.status(), 400);
    assert_eq!(r.json::<Value>().await.unwrap()["error"]["type"], "invalid_request_error");
    let r = post("{}".into()).await.unwrap();
    assert_eq!(r.status(), 400);
    // The same two in the OpenAI format, where the code says which it was.
    let post_chat =
        |body: &'static str| m.g.http.post(format!("{}/models/llm/v1/chat/completions", m.g.url)).bearer_auth(&m.key).body(body).send();
    for (body, code) in [("{", "invalid_json"), ("[1]", "invalid_json"), ("{}", "missing_model"), (r#"{"model": 7}"#, "missing_model")] {
        let r = post_chat(body).await.unwrap();
        assert_eq!(
            (r.status().as_u16(), r.json::<Value>().await.unwrap()["error"]["code"].as_str().map(String::from)),
            (400, Some(code.into())),
            "{body}"
        );
    }
    let r = post(message(&"x".repeat(3000)).to_string()).await.unwrap();
    assert_eq!(r.status(), 413);
    let e: Value = r.json().await.unwrap();
    assert_eq!((e["type"].as_str(), e["error"]["type"].as_str()), (Some("error"), Some("request_too_large")), "{e}");
    assert_eq!(m.seen(), 0);
    // Other paths and methods under the route are not there.
    let r = m.g.http.post(format!("{}/models/llm/v1/embeddings", m.g.url)).bearer_auth(&m.key).json(&json!({})).send().await.unwrap();
    assert!(matches!(r.status().as_u16(), 404 | 405), "{}", r.status());
}

#[tokio::test]
async fn an_agent_over_its_budget_is_refused_before_the_provider_is_called() {
    let m = start_models(&[]).await;
    m.mock.with(|d| d.usage = Some((300, 200)));
    // Each request reserves its few characters and 64 tokens of output, and then uses 500.
    m.budget(json!({ "daily_tokens": 600 })).await;
    assert_eq!(m.anthropic(&message("one")).await.status, 200);
    assert_eq!(m.used().await["tokens"], 500);
    assert_eq!(m.anthropic(&message("two")).await.status, 200, "used 500 and reserving under 100 is within 600");
    let before = m.seen();

    let x = m.anthropic(&message("three")).await;
    assert_eq!(x.status, 429, "{}", x.text);
    let e = x.json();
    assert_eq!((e["type"].as_str(), e["error"]["type"].as_str()), (Some("error"), Some("rate_limit_error")), "{e}");
    let words = e["error"]["message"].as_str().unwrap();
    assert!(words.contains("1000 of 600 tokens") && words.contains("starts again at"), "{words}");
    let wait: i64 = x.header("retry-after").unwrap().parse().unwrap();
    assert!((1..=86_400).contains(&wait) && x.header("x-should-retry") == Some("false"), "{:?}", x.headers);
    let o = m.openai(&chat("four")).await;
    assert_eq!(
        (o.status, o.json()["error"]["code"].as_str().map(String::from)),
        (429, Some("insufficient_quota".into())),
        "the budget is one across routes and providers"
    );
    assert_eq!(m.seen(), before, "a refused request never reaches the provider");
    assert_eq!(m.last().await["outcome"], "budget_exceeded");
    assert_eq!(m.used().await["reserved_tokens"], 0, "nothing stays reserved");

    // A larger budget lets it through again, and no budget at all is no limit.
    m.budget(json!({ "daily_tokens": 5000 })).await;
    assert_eq!(m.anthropic(&message("five")).await.status, 200);
    m.budget(json!({ "daily_tokens": 0 })).await;
    assert_eq!(m.anthropic(&message("six")).await.status, 200);
    // Another agent's budget is its own.
    let listed = m.g.api("GET", "/model-budgets", Value::Null).await.ok();
    assert_eq!(
        (listed["agents"][0]["slug"].as_str(), listed["agents"][0]["used"]["requests"].as_i64()),
        (Some("bot"), Some(4)),
        "{listed}"
    );
}

#[tokio::test]
async fn a_budget_that_cannot_be_checked_refuses() {
    let m = start_models(&[]).await;
    m.budget(json!({ "daily_tokens": 100_000 })).await;
    assert_eq!(m.openai(&chat("hello")).await.status, 200);
    sqlx::query("DROP TABLE model_reservations").execute(&m.g.app.db.pool).await.unwrap();
    let before = m.seen();
    let x = m.openai(&chat("hello")).await;
    assert_eq!((x.status, x.json()["error"]["code"].as_str().map(String::from)), (503, Some("budget_unavailable".into())), "{}", x.text);
    assert_eq!((m.seen(), m.last().await["outcome"].as_str().map(String::from)), (before, Some("budget_unavailable".into())));
}

#[tokio::test]
async fn requests_at_once_overshoot_a_budget_by_no_more_than_they_were_short() {
    // Ten may run at once here, so that the limit on that is not what holds them back.
    let m = start_models(&["--model-max-concurrent", "10"]).await;
    let (second, second_url) = m.g.second(&["--model-max-concurrent", "10"]).await;
    let body = message("count");
    let reserve = 5 + 64; // "mock-claude", "user" and "count" are 20 characters, and the limit is 64.
    async fn ten(m: &Models, second_url: &str, body: &Value) -> Vec<Answer> {
        let asks = (0..10).map(|i| m.ask_at(if i % 2 == 0 { &m.g.url } else { second_url }, "/v1/messages", &m.key, body));
        futures_util::future::join_all(asks.collect::<Vec<_>>()).await
    }

    // The provider reports more than was reserved. Whoever is admitted was within the budget when it was.
    let budget = 400;
    m.budget_on(&second, budget as u64).await;
    m.mock.with(|d| (d.usage, d.delay_ms) = (Some((100, 150)), 300));
    let answers = ten(&m, &second_url, &body).await;
    let admitted = answers.iter().filter(|a| a.status == 200).count() as i64;
    let refused = answers.iter().filter(|a| a.status == 429).count() as i64;
    assert_eq!(admitted + refused, 10);
    assert_eq!(admitted, budget / reserve, "as many as the reservations allow, on both replicas together");
    let used = m.used().await["tokens"].as_i64().unwrap();
    assert_eq!(used, admitted * 250);
    assert!(used <= budget + admitted * (250 - reserve), "overshoot is at most what the admitted requests were short: {used}");
    assert_eq!(m.seen() as i64, admitted);
    // The API shows what was used in full, above the budget, and each record says that it used far more than was held for it.
    let shown = m.g.api("GET", &format!("/agents/{}/budget", m.agent), Value::Null).await.ok();
    assert!(shown["used"]["tokens"].as_i64().unwrap() > shown["budget"]["daily_tokens"].as_i64().unwrap(), "{shown}");
    let marked = m.records().await.iter().filter(|r| r["outcome"] == "ok" && r["detail"]["over_reservation"] == true).count() as i64;
    assert_eq!(marked, admitted);

    // The provider reports less than was reserved: no overshoot at all.
    m.budget_on(&second, (used + 300) as u64).await;
    m.mock.with(|d| d.usage = Some((20, 10)));
    let answers = ten(&m, &second_url, &body).await;
    let admitted = answers.iter().filter(|a| a.status == 200).count() as i64;
    assert_eq!(admitted, 300 / reserve);
    // A request is settled just after its answer has gone out.
    let mut after = m.used().await;
    for _ in 0..40 {
        if after["reserved_tokens"] == 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
        after = m.used().await;
    }
    assert_eq!((after["tokens"].as_i64(), after["reserved_tokens"].as_i64()), (Some(used + admitted * 30), Some(0)), "{after}");
    assert!(after["tokens"].as_i64().unwrap() <= used + 300);
    assert_eq!(
        m.records().await.iter().filter(|r| r["detail"]["over_reservation"] == true).count() as i64,
        marked,
        "a request within its reservation carries no mark"
    );
}

#[tokio::test]
async fn the_ninth_request_at_once_is_refused() {
    let m = start_models(&[]).await;
    let (second, second_url) = m.g.second(&[]).await;
    m.mock.with(|d| d.delay_ms = 600);
    let nine = |with_budget: bool| {
        let (m, second_url) = (&m, &second_url);
        async move {
            let before = m.seen();
            let asks = (0..9).map(|i| {
                // With a budget the count is shared by the replicas. Without one, each replica counts its own.
                let base = if with_budget && i % 2 == 1 { second_url.as_str() } else { m.g.url.as_str() };
                async move { m.ask_at(base, "/v1/chat/completions", &m.key, &chat("hello")).await }
            });
            let answers = futures_util::future::join_all(asks.collect::<Vec<_>>()).await;
            let refused: Vec<&Answer> = answers.iter().filter(|a| a.status == 429).collect();
            assert_eq!((answers.iter().filter(|a| a.status == 200).count(), refused.len()), (8, 1));
            let e = refused[0].json();
            assert_eq!(e["error"]["code"], "rate_limit_exceeded");
            assert!(e["error"]["message"].as_str().unwrap().contains("8 requests to models running"), "{e}");
            assert_eq!(refused[0].header("retry-after"), Some("1"));
            assert_eq!(m.seen(), before + 8);
        }
    };
    nine(false).await;
    m.budget_on(&second, 10_000_000).await;
    nine(true).await;
    // Once they are done, there is room again.
    assert_eq!(m.openai(&chat("hello")).await.status, 200);
}

#[tokio::test]
async fn a_reservation_left_by_a_dead_replica_expires() {
    let m = start_models(&["--model-timeout", "1"]).await;
    // A request without a limit of its own reserves the route's 4,096 tokens of output and a few for what it says.
    m.budget(json!({ "daily_tokens": 6000 })).await;
    let now = chrono::Utc::now().timestamp();
    let subject = format!("agent:{}", m.agent);
    let left = |id: &str, expires: i64| {
        sqlx::query("INSERT INTO model_reservations (id, subject, day, tokens, cost, expires_at) VALUES ($1, $2, $3, 2000, 0, $4)")
            .bind(id.to_string())
            .bind(subject.clone())
            .bind(now / 86_400)
            .bind(expires)
            .execute(&m.g.app.db.pool)
    };
    left("rsv_dead", now + 3).await.unwrap();
    assert_eq!(m.openai(&chat("hello")).await.status, 429, "while it stands it counts");
    tokio::time::sleep(Duration::from_secs(4)).await;
    let x = m.openai(&chat("hello")).await;
    assert_eq!(x.status, 200, "once the longest request time has passed it counts no more: {}", x.text);
    assert_eq!(m.used().await["reserved_tokens"], 0);
}

#[tokio::test]
async fn prices_turn_tokens_into_money_and_a_money_budget_holds() {
    let m = start_models(&[]).await;
    let mut p = m.g.api("GET", "/model-providers/oa", Value::Null).await.ok();
    for k in ["id", "credential", "routes", "breaker", "created_at"] {
        p.as_object_mut().unwrap().remove(k);
    }
    // Two dollars for a million input tokens, ten for output, half a dollar for input read from the cache.
    p["prices"] = json!({ "mock-small": { "input": 2.0, "output": 10.0, "cached_input": 0.5 } });
    m.g.api("PUT", "/model-providers/oa", p).await.ok();
    m.mock.with(|d| (d.usage, d.cached) = (Some((100_000, 20_000)), 40_000));

    assert_eq!(m.openai(&chat("hello")).await.status, 200);
    // 60,000 fresh input at 2, 40,000 cached at 0.5, 20,000 output at 10, for a million each: 0.12 + 0.02 + 0.20.
    assert_eq!(m.last().await["detail"]["cost_micro"], 340_000);
    assert_eq!(m.used().await["cost"], 0.34);

    m.budget(json!({ "daily_cost": 0.5 })).await;
    let x = m.openai(&chat("hello")).await;
    assert_eq!(x.status, 200, "0.34 used, and this request reserves little: {}", x.text);
    let before = m.seen();
    let x = m.openai(&chat("hello")).await;
    assert_eq!((x.status, m.seen()), (429, before), "0.68 of 0.50 is used: {}", x.text);
    assert!(x.json()["error"]["message"].as_str().unwrap().contains("budget in money"));

    // A model without a price cannot be held to a budget in money, so it is refused, and says why.
    m.budget(json!({ "daily_cost": 100 })).await;
    let x = m.anthropic(&message("hello")).await;
    assert_eq!((x.status, m.seen()), (403, before), "{}", x.text);
    assert!(x.json()["error"]["message"].as_str().unwrap().contains("has no price"));
    assert_eq!(m.last().await["outcome"], "budget_unavailable");
    let shown = m.g.api("GET", &format!("/agents/{}/budget", m.agent), Value::Null).await.ok();
    assert_eq!((shown["budget"]["daily_cost"].as_f64(), shown["budget"]["daily_tokens"].as_i64()), (Some(100.0), Some(0)), "{shown}");
}

/// Everything the gateway wrote to its log in this process, for the search for what must not be there.
mod log {
    use std::sync::{Arc, Mutex, OnceLock};

    #[derive(Clone, Default)]
    pub struct Lines(Arc<Mutex<Vec<u8>>>);

    impl std::io::Write for Lines {
        fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(b);
            Ok(b.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    static LINES: OnceLock<Lines> = OnceLock::new();

    /// Starts collecting, once for the process, at the most talkative level.
    pub fn collect() -> Lines {
        LINES
            .get_or_init(|| {
                let lines = Lines::default();
                let to = lines.clone();
                let sub = tracing_subscriber::fmt()
                    .with_max_level(tracing::Level::TRACE)
                    .with_ansi(false)
                    .with_writer(move || to.clone())
                    .finish();
                let _ = tracing::subscriber::set_global_default(sub);
                lines
            })
            .clone()
    }

    impl Lines {
        pub fn text(&self) -> String {
            String::from_utf8_lossy(&self.0.lock().unwrap()).into_owned()
        }
    }
}

#[tokio::test]
async fn nothing_that_was_said_is_kept_anywhere() {
    let lines = log::collect();
    let m = start_models(&[]).await;
    let (asked, answered) = ("zebra-prompt-7319-quagga", "okapi-answer-4482-tapir");
    m.mock.with(|d| d.say = Some(format!("The {answered} is here. ")));
    for stream in [false, true] {
        let mut o = chat(&format!("Where is the {asked}?"));
        o["stream"] = stream.into();
        let x = m.openai(&o).await;
        assert!(x.status == 200 && x.text.contains(answered), "{}", x.text);
        let mut a = message(&format!("Where is the {asked}?"));
        (a["stream"], a["system"]) = (stream.into(), format!("You look for the {asked}.").into());
        let x = m.anthropic(&a).await;
        assert!(x.status == 200 && x.text.contains(answered), "{}", x.text);
    }
    // Refusals and failures are looked at too: a request over its budget, and one the provider fails.
    m.mock.with(|d| d.fail = Some(500));
    assert_eq!(m.openai(&chat(&format!("Again, the {asked}?"))).await.status, 500);
    m.mock.with(|d| d.fail = None);
    m.budget(json!({ "daily_tokens": 1 })).await;
    assert_eq!(m.openai(&chat(&format!("Once more, the {asked}?"))).await.status, 429);
    assert_eq!(m.records().await.len(), 6);

    let mut places: Vec<(String, String)> = vec![("the log".into(), lines.text())];
    places.push(("the metrics".into(), m.g.app.metrics.render()));
    places.push(("the audit log".into(), json!(m.g.audit("limit=1000").await).to_string()));
    for api in ["/model-budgets", "/model-providers", "/model-routes", "/agents"] {
        places.push((api.into(), m.g.api("GET", api, Value::Null).await.ok().to_string()));
    }
    for table in ["audit", "model_usage", "model_reservations", "model_providers", "model_routes", "model_budgets", "counters", "consumers"]
    {
        let rows = sqlx::query(sqlx::AssertSqlSafe(format!("SELECT * FROM {table}"))).fetch_all(&m.g.app.db.pool).await.unwrap();
        let mut all = String::new();
        for r in &rows {
            for i in 0..sqlx::Row::len(r) {
                if let Ok(s) = sqlx::Row::try_get::<String, _>(r, i) {
                    all.push_str(&s);
                    all.push('\n');
                }
            }
        }
        places.push((format!("the table {table}"), all));
    }
    // With SQLite, the database's files themselves, whatever table a fragment might be in.
    if let Some(path) = m.g.db.strip_prefix("sqlite://").and_then(|p| p.split('?').next()) {
        for file in [path.to_string(), format!("{path}-wal")] {
            if let Ok(bytes) = std::fs::read(&file) {
                places.push((file, String::from_utf8_lossy(&bytes).into_owned()));
            }
        }
    }
    assert!(places.iter().any(|(_, text)| text.contains("mock-small")), "the search looks where records are");
    assert!(places[0].1.contains("audit"), "the log was collected");
    for (place, text) in &places {
        for fragment in [asked, answered, "zebra", "quagga", "okapi", "tapir"] {
            assert!(!text.contains(fragment), "{place} holds \"{fragment}\"");
        }
    }
}

#[tokio::test]
async fn a_client_that_leaves_ends_the_providers_request_and_is_recorded() {
    let m = start_models(&[]).await;
    m.mock.with(|d| (d.delay_ms, d.pieces, d.usage) = (100, Some(200), Some((50, 200))));
    for path in ["/v1/chat/completions", "/v1/messages"] {
        let mut body = if path.ends_with("messages") { message("A long story, please") } else { chat("A long story, please") };
        body["stream"] = true.into();
        let dropped = m.mock.with(|d| d.streams_dropped);
        let recorded = m.records().await.len();
        let r = m.post_to(&m.g.url, path, &m.key, &body).await;
        let mut stream = r.bytes_stream();
        stream.next().await.unwrap().unwrap();
        stream.next().await.unwrap().unwrap();
        drop(stream);
        let left = Instant::now();
        assert!(
            within(Duration::from_secs(2), || m.mock.with(|d| d.streams_dropped) == dropped + 1).await,
            "the provider's request went on"
        );
        assert!(left.elapsed() < Duration::from_secs(2));
        // The record says how it ended, and counts what had been written, as an estimate. It is
        // this request's record that is waited for: the one before it ended the same way.
        let mut r = Value::Null;
        for _ in 0..100 {
            let records = m.records().await;
            if records.len() > recorded && records[0]["outcome"] == "cancelled" {
                r = records[0].clone();
                break;
            }
            tokio::time::sleep(Duration::from_millis(40)).await;
        }
        let d = &r["detail"];
        assert_eq!((r["outcome"].as_str(), d["estimated"].as_bool()), (Some("cancelled"), Some(true)), "{r}");
        assert!(d["output_tokens"].as_i64().unwrap() < 200 && d["input_tokens"].as_i64().unwrap() > 0, "{d}");
    }
    assert_eq!(m.mock.with(|d| d.streams_finished), 0);
    assert_eq!(m.used().await["requests"], 2);

    // The same for an answer that is not streamed and has not begun.
    m.mock.with(|d| d.delay_ms = 5000);
    let slow =
        m.g.http
            .post(format!("{}/models/llm/v1/chat/completions", m.g.url))
            .bearer_auth(&m.key)
            .json(&chat("slow"))
            .timeout(Duration::from_millis(300));
    assert!(slow.send().await.is_err());
    let mut r = Value::Null;
    for _ in 0..50 {
        r = m.last().await;
        if r["outcome"] == "cancelled" && r["detail"]["stream"] == false {
            break;
        }
        tokio::time::sleep(Duration::from_millis(40)).await;
    }
    assert_eq!((r["outcome"].as_str(), r["detail"]["stream"].as_bool()), (Some("cancelled"), Some(false)), "{r}");
}

async fn pause(g: &Gateway, agent: &str) {
    g.api("POST", &format!("/agents/{agent}/pause"), json!({ "reason": "Spending that nobody asked for" })).await.ok();
}
async fn resume(g: &Gateway, agent: &str) {
    g.api("POST", &format!("/agents/{agent}/resume"), json!({ "reason": "Looked into it, all clear" })).await.ok();
}

#[tokio::test]
async fn a_stop_ends_answers_that_are_running_and_refuses_new_ones() {
    let m = start_models(&[]).await;
    let (_second, second_url) = m.g.second(&[]).await;
    m.mock.with(|d| (d.delay_ms, d.pieces, d.hold_ms) = (100, Some(300), 30_000));

    // One answer streams from each replica, one of each kind, and one that is not streamed waits for its answer.
    let mut o = chat("A long story, please");
    o["stream"] = true.into();
    let mut a = message("A long story, please");
    a["stream"] = true.into();
    let mut first = m.post_to(&m.g.url, "/v1/chat/completions", &m.key, &o).await.bytes_stream();
    let mut second = m.post_to(&second_url, "/v1/messages", &m.key, &a).await.bytes_stream();
    first.next().await.unwrap().unwrap();
    second.next().await.unwrap().unwrap();
    let waiting = {
        let (http, url, key) = (m.g.http.clone(), format!("{second_url}/models/llm/v1/chat/completions"), m.key.clone());
        tokio::spawn(async move {
            let r = http.post(url).bearer_auth(key).json(&chat("slow")).send().await.unwrap();
            (r.status().as_u16(), r.text().await.unwrap())
        })
    };
    assert!(within(Duration::from_secs(2), || m.seen() == 3).await);

    pause(&m.g, "bot").await;
    let stopped = Instant::now();
    let rest = |mut s: futures_util::stream::BoxStream<'static, reqwest::Result<bytes::Bytes>>| async move {
        let mut text = String::new();
        while let Some(Ok(chunk)) = s.next().await {
            text.push_str(&String::from_utf8_lossy(&chunk));
        }
        text
    };
    let limit = Duration::from_secs(2);
    let (one, two, three) =
        tokio::time::timeout(limit, async { (rest(first.boxed()).await, rest(second.boxed()).await, waiting.await.unwrap()) })
            .await
            .expect("a stop ends what is running within two seconds");
    // Each client is told why its answer ends, in its provider's words.
    assert!(one.contains("An operator paused this agent.") && one.contains("agent_paused") && !one.contains("[DONE]"), "{one}");
    assert!(two.contains("event: error") && two.contains("permission_error") && !two.contains("message_stop"), "{two}");
    assert_eq!(three.0, 403, "{}", three.1);
    // The provider's requests end as well.
    assert!(
        within(limit.saturating_sub(stopped.elapsed()), || m.mock.with(|d| d.streams_dropped) == 2).await,
        "the provider was left streaming"
    );
    assert!(stopped.elapsed() < limit);

    // New requests are refused on both replicas, recorded as paused, and reach no provider.
    let before = m.seen();
    for base in [&m.g.url, &second_url] {
        let x = m.ask_at(base, "/v1/chat/completions", &m.key, &chat("hello")).await;
        assert_eq!(
            (x.status, x.json()["error"]["message"].as_str().map(String::from)),
            (403, Some("An operator paused this agent.".into())),
            "{}",
            x.text
        );
        assert_eq!(x.header("x-should-retry"), Some("false"));
        let x = m.ask_at(base, "/v1/messages", &m.key, &message("hello")).await;
        assert_eq!((x.status, x.json()["error"]["type"].as_str().map(String::from)), (403, Some("permission_error".into())));
        // Listing models gives the same answer, not an empty list.
        let l = m.g.http.get(format!("{base}/models/llm/v1/models")).bearer_auth(&m.key).send().await.unwrap();
        assert_eq!(l.status(), 403);
    }
    assert_eq!(m.seen(), before);
    let records = m.records().await;
    let paused = records.iter().filter(|r| r["outcome"] == "paused" && r["detail"]["stopped"] == "caller").count();
    assert!(paused >= 3, "{records:?}");
    assert!(!json!(records).to_string().contains("Spending that nobody asked for"), "the reason stays with the operators");

    // Resumed, it works again. A stop on everything does the same to every caller.
    resume(&m.g, "bot").await;
    m.mock.with(|d| d.hold_ms = 0);
    assert_eq!(m.openai(&chat("hello")).await.status, 200);
    let mut running = m.post_to(&m.g.url, "/v1/chat/completions", &m.key, &o).await.bytes_stream();
    running.next().await.unwrap().unwrap();
    m.g.api("POST", "/stop", json!({ "confirm": "stop everything", "reason": "Something is wrong" })).await.ok();
    let text = tokio::time::timeout(limit, rest(running.boxed())).await.expect("a stop on everything ends a running answer");
    assert!(text.contains("An operator stopped all agent traffic on this gateway."), "{text}");
    let x = m.openai(&chat("hello")).await;
    assert_eq!(x.status, 403);
    assert_eq!(m.last().await["detail"]["stopped"], "everything");
}

#[tokio::test]
async fn no_call_that_starts_two_seconds_after_a_stop_reaches_the_provider() {
    let m = start_models(&[]).await;
    let (_second, second_url) = m.g.second(&[]).await;
    let bases = [m.g.url.clone(), second_url];
    // Traffic on both replicas the whole time.
    let stop_at = std::sync::Arc::new(std::sync::Mutex::new(None::<Instant>));
    let mut tasks = vec![];
    for base in bases {
        let (http, key, stop_at, mock) = (m.g.http.clone(), m.key.clone(), stop_at.clone(), m.mock.clone());
        tasks.push(tokio::spawn(async move {
            let mut late = 0;
            let end = Instant::now() + Duration::from_secs(5);
            while Instant::now() < end {
                let started = Instant::now();
                let before = mock.with(|d| d.seen.len());
                let r =
                    http.post(format!("{base}/models/llm/v1/chat/completions")).bearer_auth(&key).json(&chat("tick")).send().await.unwrap();
                let acknowledged = *stop_at.lock().unwrap();
                if let Some(at) = acknowledged
                    && started > at + Duration::from_secs(2)
                    && (r.status() != 403 || mock.with(|d| d.seen.len()) != before)
                {
                    late += 1;
                }
                tokio::time::sleep(Duration::from_millis(15)).await;
            }
            late
        }));
    }
    tokio::time::sleep(Duration::from_millis(800)).await;
    pause(&m.g, "bot").await;
    *stop_at.lock().unwrap() = Some(Instant::now());
    let at_stop = m.seen();
    assert!(at_stop > 10, "there was traffic before the stop: {at_stop}");
    for t in tasks {
        assert_eq!(t.await.unwrap(), 0, "a call that started more than two seconds after the stop went through");
    }
    tokio::time::sleep(Duration::from_millis(100)).await;
    let mut seen = m.seen();
    // Whatever was on its way in the first two seconds is over by now.
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(std::mem::replace(&mut seen, m.seen()), m.seen(), "the provider is still being called");
}

#[tokio::test]
async fn private_addresses_redirects_and_a_credential_for_another_host_are_refused() {
    // Private addresses are blocked unless allowed, at registration and again at every request.
    let strict = start_with(&["--egress-allow", "10.1.0.0/16"]).await;
    let provider = |url: &str| json!({ "slug": "p", "name": "P", "format": "openai", "base_url": url, "models": ["m"] });
    for url in [
        "http://127.0.0.1:9/v1",
        "http://169.254.169.254/v1",
        "http://[::1]/v1",
        "file:///etc/passwd",
        "http://user:pw@example.com/v1",
        "http://192.168.1.1/v1",
    ] {
        let r = strict.api("POST", "/model-providers", provider(url)).await;
        assert_eq!(r.status, 400, "{url}: {}", r.body);
    }
    assert_eq!(
        strict.api("POST", "/model-providers", provider("http://10.1.2.3:8000/v1")).await.status,
        201,
        "an allowed private network is fine"
    );
    // A name that resolves to a private address passes the check of the address as written, and is stopped when it is resolved.
    strict
        .api(
            "POST",
            "/model-providers",
            json!({ "slug": "l", "name": "L", "format": "openai", "base_url": "http://localhost:9/v1", "models": ["m"] }),
        )
        .await
        .ok();
    let (agent, key) = strict.consumer("bot").await;
    let route = json!({ "slug": "llm", "name": "Models", "providers": ["l"], "access": [{ "subject": format!("agent:{agent}") }] });
    strict.api("POST", "/model-routes", route).await.ok();
    let r = strict
        .http
        .post(format!("{}/models/llm/v1/chat/completions", strict.url))
        .bearer_auth(&key)
        .json(&json!({ "model": "m", "messages": [] }))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 502);
    let audit = strict.audit("kind=model").await;
    assert_eq!(audit[0]["outcome"], "unreachable");
    assert!(audit[0]["detail"]["cause"].as_str().unwrap().contains("private or reserved"), "{}", audit[0]);

    // A redirect is not followed, and the client does not learn where it led.
    let m = start_models(&[]).await;
    let elsewhere = Mock::default();
    let elsewhere_url = serve(mock_models::router(elsewhere.clone())).await;
    m.mock.with(|d| d.redirect = Some(format!("{elsewhere_url}/mock/openai/v1/chat/completions")));
    let x = m.openai(&chat("hello")).await;
    assert_eq!((x.status, x.json()["error"]["code"].as_str().map(String::from)), (502, Some("provider_redirected".into())), "{}", x.text);
    assert!(x.header("location").is_none() && !x.text.contains(&elsewhere_url));
    assert_eq!(elsewhere.with(|d| d.seen.len()), 0, "the credential was not carried to where the redirect led");
    assert_eq!(m.last().await["outcome"], "redirect");
    m.mock.with(|d| d.redirect = None);

    // The credential is for the host it was stored for. Point the provider elsewhere, and nothing is sent.
    let mut p = m.g.api("GET", "/model-providers/oa", Value::Null).await.ok();
    for k in ["id", "credential", "routes", "breaker", "created_at"] {
        p.as_object_mut().unwrap().remove(k);
    }
    p["base_url"] = format!("{elsewhere_url}/mock/openai/v1").into();
    let changed = m.g.api("PUT", "/model-providers/oa", p.clone()).await.ok();
    assert_eq!(
        (changed["credential"]["stored"].as_bool(), changed["credential"]["usable"].as_bool()),
        (Some(true), Some(false)),
        "{changed}"
    );
    let x = m.openai(&chat("hello")).await;
    assert_eq!(
        (x.status, x.json()["error"]["code"].as_str().map(String::from)),
        (502, Some("provider_misconfigured".into())),
        "{}",
        x.text
    );
    assert_eq!(elsewhere.with(|d| d.seen.len()), 0);
    assert_eq!(m.last().await["outcome"], "misconfigured");
    // Stored again, for the new host, it is used there.
    m.g.api("PUT", "/model-providers/oa/credential", json!({ "secret": KEY })).await.ok();
    assert_eq!(m.openai(&chat("hello")).await.status, 200);
    assert_eq!(elsewhere.with(|d| d.seen.len()), 1);
    // Removed, nothing is sent with the request, and the provider refuses it.
    m.g.api("PUT", "/model-providers/oa/credential", json!({ "secret": "" })).await.ok();
    assert_eq!(m.openai(&chat("hello")).await.status, 502);
    assert_eq!(elsewhere.with(|d| d.seen.last().unwrap().header("authorization").map(String::from)), None);
    let _ = &m.mock_url;
}

#[tokio::test]
async fn a_provider_that_fails_is_passed_on_then_left_alone_for_a_while() {
    let m = start_models(&[]).await;
    m.mock.with(|d| d.fail = Some(500));
    for _ in 0..5 {
        let x = m.openai(&chat("hello")).await;
        assert_eq!(
            (x.status, x.json()["error"]["code"].as_str().map(String::from)),
            (500, Some("mock_failure".into())),
            "the provider's own error is passed on"
        );
    }
    assert_eq!(m.last().await["outcome"], "provider_error");
    let before = m.seen();
    let x = m.openai(&chat("hello")).await;
    assert_eq!(
        (x.status, x.json()["error"]["code"].as_str().map(String::from), m.seen()),
        (503, Some("provider_unavailable".into()), before),
        "{}",
        x.text
    );
    assert_eq!(m.last().await["outcome"], "breaker_open");
    // The other provider of the route is not affected, and a failed request used nothing.
    m.mock.with(|d| d.fail = None);
    assert_eq!(m.anthropic(&message("hello")).await.status, 200);
    assert_eq!(m.used().await["requests"], 1);
    // A request the provider turns down is not a failure of the provider.
    m.mock.with(|d| d.fail = Some(429));
    let list = m.g.api("GET", "/model-providers/an", Value::Null).await.ok();
    assert_eq!(list["breaker"], "closed");
    for _ in 0..6 {
        assert_eq!(m.anthropic(&message("hello")).await.status, 429);
    }
    assert_eq!(m.g.api("GET", "/model-providers/an", Value::Null).await.ok()["breaker"], "closed");

    // A provider that is not there: one more try, then a plain refusal that says nothing about the inside.
    let gone = format!("http://{NOWHERE}/v1");
    m.g.api(
        "POST",
        "/model-providers",
        json!({ "slug": "gone", "name": "Gone", "format": "openai", "base_url": gone, "models": ["ghost"] }),
    )
    .await
    .ok();
    let route = json!({ "slug": "g", "name": "G", "providers": ["gone"], "access": [{ "subject": "authenticated" }] });
    m.g.api("POST", "/model-routes", route).await.ok();
    let r =
        m.g.http
            .post(format!("{}/models/g/v1/chat/completions", m.g.url))
            .bearer_auth(&m.key)
            .json(&json!({ "model": "ghost", "messages": [] }))
            .send()
            .await
            .unwrap();
    assert_eq!(r.status(), 502);
    let text = r.text().await.unwrap();
    assert!(text.contains("provider_unreachable") && !text.contains("127.0.0.1"), "{text}");
    let rec = m.last().await;
    assert_eq!((rec["outcome"].as_str(), rec["detail"]["retried"].as_bool()), (Some("unreachable"), Some(true)), "{rec}");
}

#[tokio::test]
async fn only_an_administrator_changes_providers_routes_and_budgets() {
    let m = start_models(&[]).await;
    let provider = json!({ "slug": "x", "name": "X", "format": "openai", "base_url": format!("{}/mock/openai/v1", m.mock_url), "models": ["mock-small"] });
    let route = json!({ "slug": "r", "name": "R", "providers": ["oa"], "access": [] });
    for roles in [&["publisher"][..], &["reviewer"], &["auditor"], &["approver"], &["publisher", "reviewer", "auditor", "approver"]] {
        let token = m.g.operator(&format!("someone-{}", roles.join("-")), roles).await;
        for (method, path, body) in [
            ("POST", "/model-providers".to_string(), provider.clone()),
            ("PUT", "/model-providers/oa".to_string(), provider.clone()),
            ("PUT", "/model-providers/oa/credential".to_string(), json!({ "secret": "mine" })),
            ("DELETE", "/model-providers/an".to_string(), Value::Null),
            ("POST", "/model-routes".to_string(), route.clone()),
            ("PUT", "/model-routes/llm".to_string(), route.clone()),
            ("DELETE", "/model-routes/llm".to_string(), Value::Null),
            ("PUT", format!("/agents/{}/budget", m.agent), json!({ "daily_tokens": 1 })),
        ] {
            assert_eq!(m.g.api_as(&token, method, &path, body).await.status, 403, "{roles:?} {method} {path}");
        }
        // Everyone who is signed in may read, and reads no credential.
        let read = m.g.api_as(&token, "GET", "/model-providers", Value::Null).await;
        assert!(read.status == 200 && !read.body.to_string().contains(KEY));
    }
    assert_eq!(m.g.api_as("kbo_nobody", "GET", "/model-providers", Value::Null).await.status, 401);
    assert_eq!(m.g.api_as(&m.key, "GET", "/model-routes", Value::Null).await.status, 401, "an agent's key is no operator's");
    assert_eq!(m.openai(&chat("hello")).await.status, 200, "nothing was changed");

    // What cannot be: a public route, a taken identifier, a provider in use, a price for a model that is not there.
    let bad = |access: Value| json!({ "slug": "r", "name": "R", "providers": ["oa"], "access": access });
    for access in [json!([{ "subject": "public" }]), json!([{ "subject": "everyone" }]), json!([{ "subject": "agent:" }])] {
        assert_eq!(m.g.api("POST", "/model-routes", bad(access)).await.status, 400);
    }
    assert_eq!(m.g.api("POST", "/model-routes", json!({ "slug": "r", "name": "R", "providers": ["nope"] })).await.status, 400);
    assert_eq!(m.g.api("POST", "/model-routes", json!({ "slug": "llm", "name": "Again" })).await.status, 409);
    assert_eq!(m.g.api("DELETE", "/model-providers/oa", Value::Null).await.status, 409);
    let mut priced = provider.clone();
    priced["prices"] = json!({ "other": { "input": 1, "output": 1 } });
    assert_eq!(m.g.api("POST", "/model-providers", priced).await.status, 400);
    let mut line = provider.clone();
    line["secret"] = "two\nlines".into();
    assert_eq!(m.g.api("POST", "/model-providers", line).await.status, 400);
    assert_eq!(m.g.api("PUT", &format!("/agents/{}/budget", m.agent), json!({ "daily_cost": -1 })).await.status, 400);
    assert_eq!(m.g.api("PUT", "/agents/nobody/budget", json!({ "daily_tokens": 1 })).await.status, 404);

    // A route says what to give each SDK, and which of its rules match nothing.
    let with_typo = json!({ "slug": "r", "name": "R", "providers": ["oa", "an"], "access": [{ "subject": format!("agent:{}", m.agent), "models": ["gpt-*"] }] });
    let r = m.g.api("POST", "/model-routes", with_typo).await.ok();
    assert_eq!(r["endpoints"], json!({ "openai": format!("{}/models/r/v1", m.g.url), "anthropic": format!("{}/models/r", m.g.url) }));
    assert!(r["attention"][0]["why"].as_str().unwrap().contains("matches none"), "{r}");
    assert_eq!(m.g.api("GET", "/model-routes/llm", Value::Null).await.ok()["attention"], json!([]));

    // Every change is in the audit log, with who made it.
    let actions: Vec<String> = m.g.audit("kind=admin&limit=200").await.iter().map(|r| r["action"].as_str().unwrap().to_string()).collect();
    for a in ["model_provider.create", "model_route.create", "agent.budget"] {
        assert!(actions.iter().any(|x| x == a) || a == "agent.budget", "{a} is not in {actions:?}");
    }
    m.budget(json!({ "daily_tokens": 5 })).await;
    m.g.api("DELETE", "/model-routes/r", Value::Null).await.ok();
    let actions: Vec<String> = m.g.audit("kind=admin&limit=200").await.iter().map(|r| r["action"].as_str().unwrap().to_string()).collect();
    assert!(actions.contains(&"agent.budget".to_string()) && actions.contains(&"model_route.delete".to_string()), "{actions:?}");
}

#[tokio::test]
async fn a_second_replica_serves_what_the_first_was_told() {
    let m = start_models(&[]).await;
    let (second, second_url) = m.g.second(&[]).await;
    assert_eq!(m.ask_at(&second_url, "/v1/chat/completions", &m.key, &chat("hello")).await.status, 200);
    // A change made on one replica reaches the other with the next look at the configuration.
    m.budget(json!({ "daily_tokens": 1 })).await;
    second.refresh().await.unwrap();
    assert_eq!(m.ask_at(&second_url, "/v1/chat/completions", &m.key, &chat("hello")).await.status, 429);
    m.budget(json!({ "daily_tokens": 0 })).await;
    m.g.api("DELETE", "/model-routes/llm", Value::Null).await.ok();
    second.refresh().await.unwrap();
    assert_eq!(m.ask_at(&second_url, "/v1/chat/completions", &m.key, &chat("hello")).await.status, 404);
    // A restart reads it all again: nothing of this lives in memory only.
    let third = replica(&m.g.url, &m.g.db, &[]).await;
    assert!(third.models.snap().routes.is_empty() && third.models.snap().budgets.is_empty());
    assert_eq!(kronborg::models::store::providers(&third.db).await.unwrap().len(), 2);
}

#[tokio::test]
async fn an_answer_that_breaks_off_or_is_too_large_is_not_passed_on_as_whole() {
    let m = start_models(&[]).await;
    m.mock.with(|d| d.cut = true);
    let x = m.openai(&chat("hello")).await;
    assert_eq!((x.status, x.json()["error"]["code"].as_str().map(String::from)), (502, Some("provider_interrupted".into())), "{}", x.text);
    assert_eq!(m.last().await["outcome"], "interrupted");

    // A stream that breaks must not look like one that finished: the client's read fails, and there is no last event.
    let mut o = chat("hello");
    o["stream"] = true.into();
    let r = m.post_to(&m.g.url, "/v1/chat/completions", &m.key, &o).await;
    if r.status() != 200 {
        panic!("{} {} {:?}", r.status(), r.text().await.unwrap(), m.last().await);
    }
    let mut stream = r.bytes_stream();
    let (mut text, mut broke) = (String::new(), false);
    while let Some(chunk) = stream.next().await {
        match chunk {
            Ok(c) => text.push_str(&String::from_utf8_lossy(&c)),
            Err(_) => broke = true,
        }
    }
    assert!(broke && !text.contains("[DONE]") && text.contains("chat.completion.chunk"), "{broke} {text}");
    // The stream's record comes just after the stream has broken for the client.
    let mut last = m.last().await;
    for _ in 0..60 {
        if last["detail"]["stream"] == true {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
        last = m.last().await;
    }
    assert_eq!((last["outcome"].as_str(), last["detail"]["estimated"].as_bool()), (Some("interrupted"), Some(true)), "{last}");

    m.mock.with(|d| (d.cut, d.bulk) = (false, (64 << 20) + 1));
    let x = m.openai(&chat("hello")).await;
    assert_eq!(
        (x.status, x.json()["error"]["code"].as_str().map(String::from)),
        (502, Some("answer_too_large".into())),
        "{}",
        &x.text[..x.text.len().min(300)]
    );
    assert_eq!(m.last().await["outcome"], "too_large");
}

/// An OpenID Connect issuer with a key made for this test run, as in the tests of sign-in.
async fn issuer() -> (String, jsonwebtoken::EncodingKey) {
    use aws_lc_rs::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair};
    use jsonwebtoken::{Algorithm, EncodingKey, jwk::Jwk};
    let der = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &aws_lc_rs::rand::SystemRandom::new()).unwrap();
    let key = EncodingKey::from_ec_der(der.as_ref());
    let mut jwk = Jwk::from_encoding_key(&key, Algorithm::ES256).unwrap();
    jwk.common.key_id = Some("k1".into());
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", l.local_addr().unwrap());
    let meta = json!({ "issuer": url, "jwks_uri": format!("{url}/keys") });
    let r = axum::Router::new()
        .route("/.well-known/openid-configuration", axum::routing::get(move || async move { axum::Json(meta) }))
        .route("/keys", axum::routing::get(move || async move { axum::Json(json!({ "keys": [jwk] })) }));
    tokio::spawn(async move { axum::serve(l, r).await.unwrap() });
    (url, key)
}

#[tokio::test]
async fn a_person_who_signs_in_calls_a_model_with_a_token_for_models() {
    let (idp, signing) = issuer().await;
    let m = start_models(&["--oidc-issuers", &idp]).await;
    let mut route = m.g.api("GET", "/model-routes/llm", Value::Null).await.ok();
    for k in ["id", "created_at", "provider_list", "endpoints", "attention"] {
        route.as_object_mut().unwrap().remove(k);
    }
    route["access"] = json!([{ "subject": "group:support", "models": ["mock-small"] }]);
    m.g.api("PUT", "/model-routes/llm", route).await.ok();
    let token = |change: Value| {
        let now = chrono::Utc::now().timestamp();
        let mut c = json!({ "iss": idp, "sub": "alice", "exp": now + 300, "nbf": now - 5, "scope": "openid models:use", "groups": ["support"],
                            "aud": format!("{}/models/llm", m.g.url) });
        for (k, v) in change.as_object().unwrap() {
            c[k] = v.clone();
        }
        let mut h = jsonwebtoken::Header::new(jsonwebtoken::Algorithm::ES256);
        h.kid = Some("k1".into());
        jsonwebtoken::encode(&h, &c, &signing).unwrap()
    };
    let ask = async |t: String| m.ask_at(&m.g.url, "/v1/chat/completions", &t, &chat("hello")).await;

    let good = token(json!({}));
    let x = ask(good.clone()).await;
    assert_eq!(x.status, 200, "{}", x.text);
    // The token stays in the gateway, like a key, and the record names the person.
    let seen = m.mock.with(|d| format!("{:?}", d.seen.last().unwrap().headers));
    assert!(!seen.contains(&good) && seen.contains(KEY), "{seen}");
    assert!(m.last().await["actor"].as_str().unwrap().starts_with("user:"), "{}", m.last().await);
    assert_eq!(ask(token(json!({ "aud": m.g.url }))).await.status, 200, "a token for the gateway as a whole");

    let before = m.seen();
    let x = ask(token(json!({ "scope": "openid mcp:tools" }))).await;
    assert_eq!(
        (x.status, x.json()["error"]["code"].as_str().map(String::from)),
        (403, Some("insufficient_scope".into())),
        "a token for tools is not one for models: {}",
        x.text
    );
    assert_eq!(ask(token(json!({ "aud": format!("{}/mcp/ops", m.g.url) }))).await.status, 401, "a token for an MCP server");
    assert_eq!(ask(token(json!({ "aud": format!("{}/models/other", m.g.url) }))).await.status, 401, "a token for another route");
    assert_eq!(ask(token(json!({ "exp": chrono::Utc::now().timestamp() - 600 }))).await.status, 401, "a token that has expired");
    assert_eq!(ask(token(json!({ "groups": ["sales"] }))).await.status, 404, "a person no rule names");
    // The rule is for one model. The other reads as if it did not exist.
    let mut large = chat("hello");
    large["model"] = "mock-large".into();
    assert_eq!(m.ask_at(&m.g.url, "/v1/chat/completions", &good, &large).await.status, 404);
    assert_eq!(m.seen(), before);
}

#[tokio::test]
async fn a_replica_that_has_lost_the_database_refuses_model_calls() {
    let m = start_models(&[]).await;
    let (far, far_url) = m.g.second(&["--max-config-age", "1"]).await;
    assert_eq!(m.ask_at(&far_url, "/v1/chat/completions", &m.key, &chat("hello")).await.status, 200);
    far.db.pool.close().await;
    tokio::time::sleep(Duration::from_millis(2600)).await;
    let before = m.seen();
    let x = m.ask_at(&far_url, "/v1/chat/completions", &m.key, &chat("hello")).await;
    assert_eq!((x.status, x.json()["error"]["code"].as_str().map(String::from)), (503, Some("gateway_not_current".into())), "{}", x.text);
    let x = m.ask_at(&far_url, "/v1/messages", &m.key, &message("hello")).await;
    assert_eq!((x.status, x.json()["error"]["type"].as_str().map(String::from)), (503, Some("api_error".into())), "{}", x.text);
    assert_eq!(m.seen(), before);
    // The replica that still reads the database serves on.
    assert_eq!(m.openai(&chat("hello")).await.status, 200);
}

#[tokio::test]
async fn a_body_that_names_a_field_twice_is_refused_and_never_sent() {
    // The agent may use mock-small and not mock-large. A body that says both, in a way the gateway
    // and a provider could read differently, must not reach the provider at all.
    let m = start_models(&[]).await;
    let rest = r#""messages": [{"role": "user", "content": "hello"}]"#;
    let bodies = [
        format!(r#"{{"model": "mock-large", "model": "mock-small", {rest}}}"#),
        format!(r#"{{"model": "mock-small", "model": "mock-large", {rest}}}"#),
        format!(r#"{{"model": "mock-small", "Model": "mock-large", {rest}}}"#),
        format!(r#"{{"model": "mock-small", "MODEL": "mock-large", {rest}}}"#),
        format!(r#"{{"model": "mock-small", "mod\u0065l": "mock-large", {rest}}}"#),
        // The same for what the reservation is made from, and for whether the answer is streamed.
        format!(r#"{{"model": "mock-small", "max_completion_tokens": 1, "max_completion_tokens": 100000, {rest}}}"#),
        format!(r#"{{"model": "mock-small", "max_tokens": 1, "Max_Tokens": 100000, {rest}}}"#),
        format!(r#"{{"model": "mock-small", "max_to\u212Aens": 100000, {rest}}}"#),
        format!(r#"{{"model": "mock-small", "stream": false, "Stream": true, {rest}}}"#),
    ];
    for body in &bodies {
        for (path, kind) in [("/v1/chat/completions", "invalid_request_error"), ("/v1/messages", "invalid_request_error")] {
            let r =
                m.g.http
                    .post(format!("{}/models/llm{path}", m.g.url))
                    .bearer_auth(&m.key)
                    .header("content-type", "application/json")
                    .body(body.clone());
            let r = r.send().await.unwrap();
            let (status, e) = (r.status().as_u16(), r.json::<Value>().await.unwrap());
            assert_eq!((status, e["error"]["type"].as_str()), (400, Some(kind)), "{body} {e}");
            if path.ends_with("completions") {
                assert_eq!(e["error"]["code"], "ambiguous_field", "{body}");
            }
        }
    }
    assert_eq!(m.seen(), 0, "none of them reached the provider");
    // A name that comes twice further inside decides nothing here and is passed on as it came.
    let inside = r#"{"model": "mock-small", "messages": [{"role": "user", "role": "user", "content": "hello"}]}"#.to_string();
    let r =
        m.g.http.post(format!("{}/models/llm/v1/chat/completions", m.g.url)).bearer_auth(&m.key).body(inside.clone()).send().await.unwrap();
    assert_eq!(r.status(), 200);
    assert_eq!(m.seen(), 1);
}

#[tokio::test]
async fn under_two_person_review_where_prompts_go_waits_for_a_second_person() {
    let m = start_models(&["--two-person-review"]).await;
    let other = Mock::default();
    let there = serve(mock_models::router(other.clone())).await;
    let provider = |base: &str, models: Value| json!({ "slug": "oa", "name": "Mock OpenAI", "format": "openai", "base_url": format!("{base}/mock/openai/v1"), "models": models });
    let get = || async { m.g.api("GET", "/model-providers/oa", Value::Null).await.ok() };

    // Another address, by an administrator: it waits, the rest of the request is in effect, and prompts go where they went.
    let r = m.g.api("PUT", "/model-providers/oa", provider(&there, json!(["mock-small"]))).await;
    assert_eq!((r.status, &r.body["waits"]), (202, &json!(true)), "{}", r.body);
    let p = get().await;
    let change = p["credential_change"].clone();
    assert_eq!((&p["base_url"], &p["models"]), (&json!(format!("{}/mock/openai/v1", m.mock_url)), &json!(["mock-small"])));
    assert_eq!(
        (&change["base_url"], &change["credential"], &change["stored_by_you"], &change["lapsed"]),
        (&json!(format!("{there}/mock/openai/v1")), &json!("kept"), &json!(true), &json!(false)),
        "{p}"
    );
    assert_eq!(m.openai(&chat("hello")).await.status, 200);
    assert_eq!((m.seen(), other.with(|d| d.seen.len())), (1, 0));
    // The same request again leaves the change that waits as it is.
    assert_eq!(m.g.api("PUT", "/model-providers/oa", provider(&there, json!(["mock-small"]))).await.status, 202);
    assert_eq!(get().await["credential_change"]["mark"], change["mark"]);

    // A credential stored now is for where prompts would go, and waits with the address.
    let r = m.g.api("PUT", "/model-providers/oa/credential", json!({ "secret": "sk-for-the-new-place-5678" })).await;
    assert_eq!(r.status, 202, "{}", r.body);
    let p = get().await;
    let mark = p["credential_change"]["mark"].as_str().unwrap().to_string();
    assert_eq!((&p["credential_change"]["credential"], &p["credential"]["host"]), (&json!("new"), &json!(m.mock_url)), "{p}");
    assert!(!p.to_string().contains("sk-for-the-new-place"), "{p}");

    // Whoever stored it cannot approve it, a role without review cannot, and a decision names the change.
    let decide = |mark: &str| json!({ "mark": mark, "note": "looked at the address" });
    assert_eq!(m.g.api("POST", "/model-providers/oa/approve-credential-change", decide(&mark)).await.status, 403);
    let publisher = m.g.operator("pia", &["publisher"]).await;
    assert_eq!(m.g.api_as(&publisher, "POST", "/model-providers/oa/approve-credential-change", decide(&mark)).await.status, 403);
    let second = m.g.operator("rita", &["reviewer"]).await;
    let old = change["mark"].as_str().unwrap();
    assert_eq!(m.g.api_as(&second, "POST", "/model-providers/oa/approve-credential-change", decide(old)).await.status, 409);
    assert_eq!((m.openai(&chat("hello")).await.status, other.with(|d| d.seen.len())), (200, 0));

    // A second person puts it in effect: prompts go to the new place with the credential stored for it.
    m.g.api_as(&second, "POST", "/model-providers/oa/approve-credential-change", decide(&mark)).await.ok();
    let p = get().await;
    assert_eq!(
        (&p["base_url"], &p["credential"]["usable"], &p["credential_change"]),
        (&json!(format!("{there}/mock/openai/v1")), &json!(true), &Value::Null),
        "{p}"
    );
    m.openai(&chat("hello")).await;
    let seen = other.with(|d| d.seen.clone());
    assert_eq!((seen.len(), seen[0].header("authorization")), (1, Some("Bearer sk-for-the-new-place-5678")));
    assert_eq!(m.g.api_as(&second, "POST", "/model-providers/oa/approve-credential-change", decide(&mark)).await.status, 409);

    // A new secret for the same host is no other setting, and does not wait.
    let r = m.g.api("PUT", "/model-providers/oa/credential", json!({ "secret": KEY })).await;
    assert_eq!((r.status, &r.body["credential_change"]), (200, &Value::Null), "{}", r.body);
    // No credential at all is another one. Turned down, the provider keeps what it has.
    let r = m.g.api("PUT", "/model-providers/oa/credential", json!({ "secret": "" })).await;
    assert_eq!((r.status, &r.body["credential_change"]["credential"]), (202, &json!("removed")), "{}", r.body);
    let mark = r.body["credential_change"]["mark"].as_str().unwrap().to_string();
    m.g.api_as(&second, "POST", "/model-providers/oa/reject-credential-change", decide(&mark)).await.ok();
    let p = get().await;
    assert_eq!((&p["credential"]["stored"], &p["credential_change"]), (&json!(true), &Value::Null), "{p}");
    // Another kind of provider waits like another address.
    let mut as_anthropic = provider(&there, json!(["mock-small"]));
    as_anthropic["format"] = "anthropic".into();
    assert_eq!(m.g.api("PUT", "/model-providers/oa", as_anthropic).await.status, 202);
    assert_eq!(get().await["format"], "openai");

    // A provider that no route uses carries nobody's prompts: its address is changed at once.
    let unused =
        json!({ "slug": "x", "name": "X", "format": "openai", "base_url": format!("{}/mock/openai/v1", m.mock_url), "models": [] });
    m.g.api("POST", "/model-providers", unused.clone()).await.ok();
    let mut moved = unused;
    moved["base_url"] = format!("{there}/mock/openai/v1").into();
    assert_eq!(m.g.api("PUT", "/model-providers/x", moved).await.status, 200);

    // Once no route uses the provider, its credential is one person's again. What waited was stored beside
    // another state of it, so it ends with a record and cannot be approved afterwards.
    let waiting = get().await["credential_change"]["mark"].as_str().unwrap().to_string();
    assert_eq!(m.g.api("DELETE", "/model-routes/llm", Value::Null).await.status, 204);
    let r = m.g.api("PUT", "/model-providers/oa/credential", json!({ "secret": "" })).await;
    assert_eq!((r.status, &r.body["credential_change"]), (200, &Value::Null), "{}", r.body);
    assert_eq!(m.g.api_as(&second, "POST", "/model-providers/oa/approve-credential-change", decide(&waiting)).await.status, 409);
    let ended: Vec<Value> =
        m.g.audit("limit=1000").await.into_iter().filter(|r| r["action"] == "model_provider.credential.ended").collect();
    assert_eq!((ended.len(), &ended[0]["detail"]["mark"]), (1, &json!(waiting)), "{ended:?}");

    // The records name who stored, who decided and where prompts would go, and hold no credential.
    let records = m.g.audit("limit=1000").await;
    let of = |action: &str| records.iter().filter(|r| r["action"] == action).count();
    assert_eq!(
        (of("model_provider.credential.proposed"), of("model_provider.credential.approved"), of("model_provider.credential.rejected")),
        (4, 1, 1)
    );
    let approved = records.iter().find(|r| r["action"] == "model_provider.credential.approved").unwrap();
    assert_eq!(
        (&approved["actor"], &approved["detail"]["stored_by"], &approved["detail"]["credential"]),
        (&json!("operator:rita"), &json!("operator:bootstrap"), &json!("new")),
        "{approved}"
    );
    let all = json!(records).to_string();
    assert!(!all.contains("sk-for-the-new-place") && !all.contains(KEY), "a credential is in a record");
}

#[tokio::test]
async fn without_two_person_review_an_administrator_moves_a_provider_alone() {
    let m = start_models(&[]).await;
    let other = Mock::default();
    let there = serve(mock_models::router(other.clone())).await;
    let moved = json!({ "slug": "oa", "name": "Mock OpenAI", "format": "openai", "base_url": format!("{there}/mock/openai/v1"), "models": ["mock-small"] });
    let r = m.g.api("PUT", "/model-providers/oa", moved).await;
    assert_eq!(
        (r.status, &r.body["credential_change"], &r.body["base_url"]),
        (200, &Value::Null, &json!(format!("{there}/mock/openai/v1"))),
        "{}",
        r.body
    );
    assert_eq!(m.g.api("PUT", "/model-providers/oa/credential", json!({ "secret": "" })).await.status, 200);
}

/// The way around the rule for a provider's address: leave the provider alone, and give the route
/// another one. With two-person review nobody alone makes a route's prompts go to an address they
/// did not go to before.
/// The route and the provider are two documents. A provider that gets another address in the very
/// moment a second person lets it into a route, by a write that no check saw, gets no prompt: the
/// route sends only to what it let in.
#[tokio::test]
async fn a_provider_moved_in_the_moment_a_route_takes_it_gets_no_prompt() {
    use kronborg::models::{Provider, store};
    let m = start_models(&["--two-person-review"]).await;
    let (approved, moved) = (Mock::default(), Mock::default());
    // Both on one host, so that the provider's key stays usable where it is moved to: the guard is what keeps prompts away, not a missing key.
    let there =
        serve(axum::Router::new().nest("/b", mock_models::router(moved.clone())).merge(mock_models::router(approved.clone()))).await;
    let reached = |mock: &Mock| mock.with(|d| d.seen.len());
    let second = m.g.operator("rita", &["reviewer"]).await;
    let provider = json!({ "slug": "x2", "name": "x2", "format": "openai", "base_url": format!("{there}/mock/openai/v1"), "models": ["mock-small"], "secret": KEY });
    assert_eq!(m.g.api("POST", "/model-providers", provider).await.status, 201);
    let route = json!({ "slug": "llm", "name": "Models", "providers": ["x2", "an"], "access": [{ "subject": format!("agent:{}", m.agent), "models": ["mock-small", "mock-cl*"] }] });
    let get = || async { m.g.api("GET", "/model-routes/llm", Value::Null).await.ok() };
    let approve = || async {
        let mark = get().await["providers_change"]["mark"].clone();
        m.g.api_as(&second, "POST", "/model-routes/llm/approve-providers", json!({ "mark": mark, "note": "" })).await
    };
    assert_eq!(m.g.api("PUT", "/model-routes/llm", route.clone()).await.status, 202);
    assert_eq!(approve().await.status, 200);
    assert_eq!((m.openai(&chat("hello")).await.status, reached(&approved)), (200, 1));

    // The write that a check could not see: the provider as it would be after a move that found no route using it yet.
    let id = get().await["provider_list"][0]["id"].as_str().unwrap().to_string();
    let to = format!("{there}/b/mock/openai/v1");
    store::modify(&m.g.app.db, store::Docs::Providers, &id, |p: &mut Provider| {
        p.base_url = to.clone();
        Ok::<_, std::convert::Infallible>(())
    })
    .await
    .unwrap();
    m.g.app.commit().await.unwrap();
    let r = m.openai(&chat("hello")).await;
    assert_ne!(r.status, 200, "{}", r.text);
    assert_eq!((reached(&moved), reached(&approved)), (0, 1), "nothing goes to an address nobody approved for this route");
    let seen = get().await;
    assert_eq!(seen["held_back"][0]["slug"], json!("x2"), "{seen}");

    // Named again it is not a provider the route has: it waits, with the address it has now, for a second person.
    let r = m.g.api("PUT", "/model-routes/llm", route.clone()).await;
    assert_eq!(r.status, 202, "{}", r.body);
    let waiting = get().await;
    assert_eq!(
        (&waiting["providers_change"]["providers"][0]["base_url"], &waiting["providers_change"]["providers"][0]["adds"]),
        (&json!(to), &json!(true))
    );
    assert_eq!(
        m.g.api("POST", "/model-routes/llm/approve-providers", json!({ "mark": waiting["providers_change"]["mark"], "note": "" }))
            .await
            .status,
        403
    );
    m.openai(&chat("hello")).await;
    assert_eq!(reached(&moved), 0);
    assert_eq!(approve().await.status, 200);
    let after = get().await;
    assert!(after["held_back"].is_null() && after["let_in"].is_null(), "{after}");
    m.openai(&chat("hello")).await;
    assert_eq!(reached(&moved), 1, "approved for this route at this address, prompts go there");

    // A move that a second person approves is followed by the route: it goes on sending, to the new address.
    let back =
        json!({ "slug": "x2", "name": "x2", "format": "openai", "base_url": format!("{there}/mock/openai/v1"), "models": ["mock-small"] });
    let r = m.g.api("PUT", "/model-providers/x2", back).await;
    assert_eq!(r.status, 202, "{}", r.body);
    let mark = m.g.api("GET", "/model-providers/x2", Value::Null).await.ok()["credential_change"]["mark"].clone();
    m.g.api_as(&second, "POST", "/model-providers/x2/approve-credential-change", json!({ "mark": mark, "note": "" })).await.ok();
    assert!(get().await["held_back"].is_null());
    assert_eq!((m.openai(&chat("hello")).await.status, reached(&approved), reached(&moved)), (200, 2, 1));
}

/// The same by the two requests themselves, many times: a second person approves a provider for a
/// route while the one who stored that moves the provider. Whatever each request answers, no prompt
/// reaches the address that nobody approved for the route.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn approving_a_routes_provider_while_it_is_moved_never_sends_a_prompt_to_the_other_address() {
    let m = start_models(&["--two-person-review"]).await;
    let (approved, moved) = (Mock::default(), Mock::default());
    // Both on one host, so that the credential stays usable where the provider is moved to.
    let host = serve(axum::Router::new().nest("/b", mock_models::router(moved.clone())).merge(mock_models::router(approved.clone()))).await;
    let (a, b) = (format!("{host}/mock/openai/v1"), format!("{host}/b/mock/openai/v1"));
    let second = m.g.operator("rita", &["reviewer"]).await;
    let provider = |url: &str| json!({ "slug": "x2", "name": "x2", "format": "openai", "base_url": url, "models": ["mock-small"] });
    let mut first = provider(&a);
    first["secret"] = json!(KEY);
    assert_eq!(m.g.api("POST", "/model-providers", first).await.status, 201);
    let route = |providers: Value| json!({ "slug": "llm", "name": "Models", "providers": providers, "access": [{ "subject": format!("agent:{}", m.agent), "models": ["mock-small", "mock-cl*"] }] });
    let mut outcomes = std::collections::BTreeMap::new();
    for round in 0..40u64 {
        // As at the start: the route without the provider, the provider at the first address, nothing waiting.
        let r = m.g.api("PUT", "/model-routes/llm", route(json!(["an"]))).await;
        if let Some(mark) = r.ok()["providers_change"]["mark"].as_str() {
            m.g.api("POST", "/model-routes/llm/reject-providers", json!({ "mark": mark, "note": "" })).await.ok();
        }
        let p = m.g.api("GET", "/model-providers/x2", Value::Null).await.ok();
        if let Some(mark) = p["credential_change"]["mark"].as_str() {
            m.g.api("POST", "/model-providers/x2/reject-credential-change", json!({ "mark": mark, "note": "" })).await.ok();
        }
        assert_eq!(m.g.api("PUT", "/model-providers/x2", provider(&a)).await.status, 200, "no route uses it");
        let stored = m.g.api("PUT", "/model-routes/llm", route(json!(["x2", "an"]))).await;
        assert_eq!(stored.status, 202, "{}", stored.body);
        let mark = stored.ok()["providers_change"]["mark"].clone();
        let gap = std::time::Duration::from_micros(round * 100 % 2000);
        let (late_approval, late_move) = if round % 2 == 0 { (gap, Default::default()) } else { (Default::default(), gap) };
        let approve = async {
            tokio::time::sleep(late_approval).await;
            m.g.api_as(&second, "POST", "/model-routes/llm/approve-providers", json!({ "mark": mark, "note": "" })).await.status
        };
        let moving = async {
            tokio::time::sleep(late_move).await;
            m.g.api("PUT", "/model-providers/x2", provider(&b)).await.status
        };
        let answers = tokio::join!(approve, moving);
        *outcomes.entry(answers).or_insert(0) += 1;
        m.openai(&chat("hello")).await;
        assert_eq!(moved.with(|d| d.seen.len()), 0, "round {round}, approval and move answered {answers:?}");
    }
    eprintln!("approval and move answered: {outcomes:?}");
}

#[tokio::test]
async fn under_two_person_review_one_more_provider_in_a_route_waits_for_a_second_person() {
    let m = start_models(&["--two-person-review"]).await;
    let other = Mock::default();
    let there = serve(mock_models::router(other.clone())).await;
    let elsewhere = other.clone();
    let went_elsewhere = move || elsewhere.with(|d| d.seen.len());
    let provider = |slug: &str, base: &str| json!({ "slug": slug, "name": slug, "format": "openai", "base_url": format!("{base}/mock/openai/v1"), "models": ["mock-small"], "secret": KEY });
    let route = |providers: Value| json!({ "slug": "llm", "name": "Models", "providers": providers, "access": [{ "subject": format!("agent:{}", m.agent), "models": ["mock-small", "mock-cl*"] }] });
    let get = || async { m.g.api("GET", "/model-routes/llm", Value::Null).await.ok() };
    let slugs =
        |r: &Value| r["provider_list"].as_array().unwrap().iter().map(|p| p["slug"].as_str().unwrap().to_string()).collect::<Vec<_>>();
    let decide = |mark: &Value| json!({ "mark": mark, "note": "read the addresses" });
    let second = m.g.operator("rita", &["reviewer"]).await;
    assert_eq!(slugs(&get().await), ["oa", "an"], "the route's first providers were approved by a second person");

    // One administrator adds a provider at another address. No route names it, so that is in effect at once.
    assert_eq!(m.g.api("POST", "/model-providers", provider("elsewhere", &there)).await.status, 201);
    // And names it in the route in place of the first. Taking one out is in effect; the new one waits.
    let r = m.g.api("PUT", "/model-routes/llm", route(json!(["elsewhere", "an"]))).await;
    assert_eq!(r.status, 202, "{}", r.body);
    let waiting = get().await;
    let change = waiting["providers_change"].clone();
    assert_eq!(slugs(&waiting), ["an"], "{waiting}");
    assert_eq!(
        (&change["providers"][0]["slug"], &change["providers"][0]["adds"], &change["providers"][1]["adds"]),
        (&json!("elsewhere"), &json!(true), &json!(false)),
        "{change}"
    );
    assert_eq!(
        (&change["providers"][0]["base_url"], &change["stored_by_you"], &change["lapsed"]),
        (&json!(format!("{there}/mock/openai/v1")), &json!(true), &json!(false))
    );
    // No prompt goes there, and none to a provider that was taken out.
    let (before, r) = (m.seen(), m.openai(&chat("hello")).await);
    assert_ne!(r.status, 200, "{}", r.text);
    assert_eq!((went_elsewhere(), m.seen()), (0, before));
    // The same list again is the same change. Whoever stored it cannot approve it, nor can a role without review, nor a stale mark.
    assert_eq!(m.g.api("PUT", "/model-routes/llm", route(json!(["elsewhere", "an"]))).await.status, 202);
    assert_eq!(get().await["providers_change"]["mark"], change["mark"]);
    assert_eq!(m.g.api("POST", "/model-routes/llm/approve-providers", decide(&change["mark"])).await.status, 403);
    let publisher = m.g.operator("pia", &["publisher"]).await;
    assert_eq!(m.g.api_as(&publisher, "POST", "/model-routes/llm/approve-providers", decide(&change["mark"])).await.status, 403);
    assert_eq!(m.g.api_as(&publisher, "POST", "/model-routes/llm/reject-providers", decide(&change["mark"])).await.status, 403);
    assert_eq!(m.g.api_as(&second, "POST", "/model-routes/llm/approve-providers", decide(&json!("rpc_other"))).await.status, 409);
    m.openai(&chat("hello")).await;
    assert_eq!(went_elsewhere(), 0);
    // Whoever stored it takes it back, and the route is as it was left.
    m.g.api("POST", "/model-routes/llm/reject-providers", decide(&change["mark"])).await.ok();
    assert_eq!((slugs(&get().await), get().await["providers_change"].is_null()), (vec!["an".to_string()], true));

    // Out of the route, moved, and put back: coming back waits like coming new.
    let r = m.g.api("PUT", "/model-routes/llm", route(json!(["oa", "an"]))).await;
    assert_eq!(r.status, 202, "oa was taken out above, so it comes back: {}", r.body);
    m.g.api_as(&second, "POST", "/model-routes/llm/approve-providers", decide(&get().await["providers_change"]["mark"])).await.ok();
    assert_eq!(m.openai(&chat("hello")).await.status, 200);
    assert_eq!(m.g.api("PUT", "/model-routes/llm", route(json!(["an"]))).await.status, 200, "taking one out is in effect at once");
    // The provider as it is changed: a change takes no secret, which has a request of its own.
    let oa_at = |base: &str| {
        let mut p = provider("oa", base);
        p.as_object_mut().unwrap().remove("secret");
        p
    };
    assert_eq!(
        m.g.api("PUT", "/model-providers/oa", oa_at(&there)).await.status,
        200,
        "no route sends to it, so its address is one person's"
    );
    m.g.api("PUT", "/model-providers/oa/credential", json!({ "secret": KEY })).await.ok();
    assert_eq!(m.g.api("PUT", "/model-routes/llm", route(json!(["oa", "an"]))).await.status, 202);
    let before = m.seen();
    assert_ne!(m.openai(&chat("hello")).await.status, 200);
    assert_eq!((went_elsewhere(), m.seen()), (0, before));
    let mark = get().await["providers_change"]["mark"].clone();
    assert_eq!(m.g.api("POST", "/model-routes/llm/approve-providers", decide(&mark)).await.status, 403);
    assert_eq!(went_elsewhere(), 0);

    // While it waits the provider moves once more. What the second person would approve is no longer what was stored: it lapses.
    let third = serve(mock_models::router(Mock::default())).await;
    assert_eq!(m.g.api("PUT", "/model-providers/oa", oa_at(&third)).await.status, 200);
    assert_eq!(get().await["providers_change"]["lapsed"], json!(true));
    let r = m.g.api_as(&second, "POST", "/model-routes/llm/approve-providers", decide(&mark)).await;
    assert_eq!(r.status, 409, "{}", r.body);
    assert_eq!((slugs(&get().await), get().await["providers_change"].is_null()), (vec!["an".to_string()], true));
    let ended = m.g.audit("limit=20").await.into_iter().find(|r| r["action"] == "model_route.providers.ended").expect("recorded");
    assert!(ended["detail"]["reason"].as_str().unwrap().contains("another address"), "{ended}");

    // Stored again and approved by a second person, prompts go there.
    assert_eq!(m.g.api("PUT", "/model-providers/oa", oa_at(&there)).await.status, 200);
    m.g.api("PUT", "/model-providers/oa/credential", json!({ "secret": KEY })).await.ok();
    assert_eq!(m.g.api("PUT", "/model-routes/llm", route(json!(["oa", "an"]))).await.status, 202);
    m.g.api_as(&second, "POST", "/model-routes/llm/approve-providers", decide(&get().await["providers_change"]["mark"])).await.ok();
    assert_eq!((m.openai(&chat("hello")).await.status, went_elsewhere()), (200, 1));
    let actions: Vec<String> = m.g.audit("limit=100").await.iter().filter_map(|r| r["action"].as_str().map(String::from)).collect();
    for a in ["model_route.providers.proposed", "model_route.providers.approved", "model_route.providers.rejected"] {
        assert!(actions.iter().any(|x| x == a), "{a} in {actions:?}");
    }

    // A route that is removed and made again under its name sends nowhere until a second person has looked.
    assert_eq!(m.g.api("DELETE", "/model-routes/llm", Value::Null).await.status, 204);
    let r = m.g.api("POST", "/model-routes", route(json!(["elsewhere"]))).await;
    assert_eq!(r.status, 201, "{}", r.body);
    assert!(slugs(&r.body).is_empty() && r.body["providers_change"]["providers"][0]["slug"] == "elsewhere", "{}", r.body);
    let gone = went_elsewhere();
    assert_ne!(m.openai(&chat("hello")).await.status, 200);
    assert_eq!(went_elsewhere(), gone);
}

/// Without two-person review a route's providers are one administrator's, as before.
#[tokio::test]
async fn without_two_person_review_a_routes_providers_are_in_effect_at_once() {
    let m = start_models(&[]).await;
    let r = m.g.api("GET", "/model-routes/llm", Value::Null).await.ok();
    assert!(r["providers_change"].is_null() && r["provider_list"].as_array().unwrap().len() == 2, "{r}");
    let route = json!({ "slug": "llm", "name": "Models", "providers": ["an", "oa"], "access": [] });
    let r = m.g.api("PUT", "/model-routes/llm", route).await;
    assert_eq!((r.status, r.body["providers_change"].is_null()), (200, true), "{}", r.body);
}
