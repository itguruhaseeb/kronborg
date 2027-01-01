//! A mock model provider, for the demo and the tests. It speaks the OpenAI chat completions API
//! under `/mock/openai` and the Anthropic messages API under `/mock/anthropic`, needs no network
//! and answers with canned words. It is not a model, and says so in what it answers.

use axum::body::{Body, Bytes};
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde_json::{Value, json};
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// The credential the mock asks for: as a bearer token under `/mock/openai`, as `x-api-key` under `/mock/anthropic`.
pub const KEY: &str = "mock-provider-key";
/// The models it has.
pub const OPENAI_MODELS: &[&str] = &["mock-small", "mock-large"];
pub const ANTHROPIC_MODELS: &[&str] = &["mock-claude"];
const WORDS: &str = "This is a canned answer from the mock model provider, not from a model.";

/// One request as the mock saw it.
#[derive(Debug, Clone)]
pub struct Seen {
    pub path: String,
    pub headers: Vec<(String, String)>,
    pub body: Value,
}

impl Seen {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers.iter().find(|(k, _)| k == name).map(|(_, v)| v.as_str())
    }
}

#[derive(Debug, Default)]
pub struct Data {
    pub seen: Vec<Seen>,
    /// Input and output tokens to report, in place of what the mock counts.
    pub usage: Option<(i64, i64)>,
    /// Tokens to report as read from the cache. Part of the input for OpenAI, beside it for Anthropic.
    pub cached: i64,
    /// Milliseconds between the events of a streamed answer, and before an answer that is not streamed.
    pub delay_ms: u64,
    /// How long an answer that is not streamed takes beyond that, in milliseconds.
    pub hold_ms: u64,
    /// How many pieces the text of a streamed answer comes in, in place of one for each word.
    pub pieces: Option<usize>,
    /// Answer every request with this status and an error.
    pub fail: Option<u16>,
    /// Answer every request with a redirect to this address.
    pub redirect: Option<String>,
    /// Repeat the credential that came with the request in the answer, as no provider should.
    pub echo_credential: bool,
    /// What to answer with, in place of the canned words.
    pub say: Option<String>,
    /// Report no usage at all, like a server that does not know how.
    pub no_usage: bool,
    /// Break the connection in the middle of an answer.
    pub cut: bool,
    /// Answer a request that is not streamed with this many bytes, which are no answer at all.
    pub bulk: usize,
    /// The events of the last streamed answer, as they were sent.
    pub last_stream: Vec<String>,
    pub streams_started: u64,
    pub streams_finished: u64,
    /// Streams that the other side left before they were finished.
    pub streams_dropped: u64,
}

#[derive(Clone, Default)]
pub struct Mock(Arc<Mutex<Data>>);

impl Mock {
    pub fn with<T>(&self, f: impl FnOnce(&mut Data) -> T) -> T {
        f(&mut self.0.lock().expect("no code panics while holding this lock"))
    }
}

pub fn router(m: Mock) -> Router {
    Router::new()
        .route("/mock/openai/v1/chat/completions", post(chat))
        .route("/mock/openai/v1/models", get(openai_models))
        .route("/mock/anthropic/v1/messages", post(messages))
        .route("/mock/anthropic/v1/models", get(anthropic_models))
        .route("/mock/state", get(state))
        .layer(axum::extract::DefaultBodyLimit::max(64 << 20))
        .with_state(m)
}

/// What the mock has been asked so far, for scripts that check what reached it. It shows which headers
/// came and whether the credential was the mock's own, and nothing of what was said.
async fn state(State(m): State<Mock>) -> Json<Value> {
    m.with(|d| {
        let requests: Vec<Value> = d
            .seen
            .iter()
            .map(|s| {
                let credential = s.headers.iter().find(|(k, _)| k == "authorization" || k == "x-api-key").map(|(_, v)| v.trim_start_matches("Bearer "));
                let mut names: Vec<&str> = s.headers.iter().map(|(k, _)| k.as_str()).collect();
                names.sort_unstable();
                json!({ "path": s.path, "model": s.body["model"], "stream": s.body["stream"].as_bool().unwrap_or(false),
                        "credential": match credential { Some(KEY) => "the mock's", Some(_) => "another", None => "none" }, "headers": names })
            })
            .collect();
        Json(json!({ "requests": requests, "streams_started": d.streams_started, "streams_finished": d.streams_finished, "streams_dropped": d.streams_dropped }))
    })
}

fn openai_error(status: u16, kind: &str, code: &str, message: &str) -> Response {
    let status = StatusCode::from_u16(status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
    (status, Json(json!({ "error": { "message": message, "type": kind, "param": null, "code": code } }))).into_response()
}

fn anthropic_error(status: u16, kind: &str, message: &str) -> Response {
    let status = StatusCode::from_u16(status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
    (status, Json(json!({ "type": "error", "error": { "type": kind, "message": message }, "request_id": "req_mock" }))).into_response()
}

/// Notes the request and says what to answer before looking at it, if anything.
fn note(m: &Mock, path: &str, headers: &HeaderMap, body: &Value) -> Option<Response> {
    let headers: Vec<(String, String)> =
        headers.iter().map(|(k, v)| (k.as_str().to_string(), v.to_str().unwrap_or_default().to_string())).collect();
    m.with(|d| {
        d.seen.push(Seen { path: path.into(), headers, body: body.clone() });
        // The mock may run for days beside the sample API.
        if d.seen.len() > 1000 {
            d.seen.remove(0);
        }
        if let Some(to) = &d.redirect {
            return Some((StatusCode::TEMPORARY_REDIRECT, [(header::LOCATION, to.clone())]).into_response());
        }
        if body["stream"].as_bool() != Some(true) && (d.cut || d.bulk > 0) {
            let json = [(header::CONTENT_TYPE, "application/json")];
            if d.cut {
                let parts = async_stream::stream! {
                    yield Ok(Bytes::from_static(b"{\"id\": \"chatcmpl-mo"));
                    // The start is on its way before the connection breaks.
                    tokio::time::sleep(Duration::from_millis(50)).await;
                    yield Err(std::io::Error::other("the mock was told to break off"));
                };
                return Some((json, Body::from_stream(parts)).into_response());
            }
            return Some((json, Body::from(vec![b' '; d.bulk])).into_response());
        }
        None
    })
}

fn characters(v: &Value) -> i64 {
    match v {
        Value::String(s) => s.chars().count() as i64,
        Value::Array(a) => a.iter().map(characters).sum(),
        Value::Object(o) => o.values().map(characters).sum(),
        _ => 0,
    }
}

/// What the answer says, in pieces, and the tokens to report for it.
struct Plan {
    pieces: Vec<String>,
    input: i64,
    output: i64,
    cached: i64,
    delay: Duration,
    hold: Duration,
    no_usage: bool,
    /// The first tool the request defines, which the mock then asks to call.
    tool: Option<String>,
}

fn plan(m: &Mock, body: &Value, credential: &str, tool: Option<String>) -> Plan {
    m.with(|d| {
        let text = d.say.clone().unwrap_or_else(|| WORDS.to_string());
        let text = if d.echo_credential { format!("{text} The credential was {credential}.") } else { text };
        let words: Vec<&str> = text.split_inclusive(' ').collect();
        let pieces: Vec<String> = match d.pieces {
            Some(n) if n > 0 => (0..n).map(|i| words[i % words.len()].to_string()).collect(),
            _ => words.iter().map(|w| w.to_string()).collect(),
        };
        let (input, output) = d.usage.unwrap_or(((characters(body) + 3) / 4, pieces.len() as i64));
        Plan {
            pieces,
            input,
            output,
            cached: d.cached,
            delay: Duration::from_millis(d.delay_ms),
            hold: Duration::from_millis(d.hold_ms),
            no_usage: d.no_usage,
            tool,
        }
    })
}

/// Counts a streamed answer as left if it is dropped before its end.
struct Watch {
    mock: Mock,
    finished: bool,
}

impl Drop for Watch {
    fn drop(&mut self) {
        self.mock.with(|d| if self.finished { d.streams_finished += 1 } else { d.streams_dropped += 1 });
    }
}

fn stream(m: Mock, events: Vec<String>, delay: Duration) -> Response {
    let cut = m.with(|d| {
        d.streams_started += 1;
        d.last_stream.clear();
        d.cut
    });
    let body = async_stream::stream! {
        let mut watch = Watch { mock: m.clone(), finished: false };
        for (i, e) in events.into_iter().enumerate() {
            if i > 0 && !delay.is_zero() {
                tokio::time::sleep(delay).await;
            }
            if cut && i == 2 {
                // What was sent is on its way before the connection breaks.
                tokio::time::sleep(Duration::from_millis(50)).await;
                yield Err(std::io::Error::other("the mock was told to break off"));
                return;
            }
            m.with(|d| d.last_stream.push(e.clone()));
            yield Ok::<_, std::io::Error>(Bytes::from(e));
        }
        watch.finished = true;
    };
    ([(header::CONTENT_TYPE, "text/event-stream"), (header::CACHE_CONTROL, "no-cache")], Body::from_stream(body)).into_response()
}

async fn chat(State(m): State<Mock>, headers: HeaderMap, Json(body): Json<Value>) -> Response {
    if let Some(r) = note(&m, "/mock/openai/v1/chat/completions", &headers, &body) {
        return r;
    }
    let credential =
        headers.get(header::AUTHORIZATION).and_then(|v| v.to_str().ok()).and_then(|v| v.strip_prefix("Bearer ")).unwrap_or_default();
    if credential != KEY {
        // A real provider repeats part of the key it refuses. Nobody behind the gateway should see that.
        return openai_error(401, "invalid_request_error", "invalid_api_key", &format!("Incorrect API key provided: {credential}."));
    }
    if let Some(status) = m.with(|d| d.fail) {
        return openai_error(status, "server_error", "mock_failure", "The mock provider was told to fail.");
    }
    let model = body["model"].as_str().unwrap_or_default().to_string();
    if !OPENAI_MODELS.contains(&model.as_str()) {
        return openai_error(
            404,
            "invalid_request_error",
            "model_not_found",
            &format!("The model `{model}` does not exist or you do not have access to it."),
        );
    }
    let tool = body["tools"][0]["function"]["name"].as_str().map(String::from);
    let p = plan(&m, &body, credential, tool);
    let usage = json!({ "prompt_tokens": p.input, "completion_tokens": p.output, "total_tokens": p.input + p.output,
                        "prompt_tokens_details": { "cached_tokens": p.cached, "audio_tokens": 0 },
                        "completion_tokens_details": { "reasoning_tokens": 0, "audio_tokens": 0 } });
    let tool_calls =
        p.tool.as_ref().map(|name| json!([{ "id": "call_mock_1", "type": "function", "function": { "name": name, "arguments": "{}" } }]));
    let finish = if tool_calls.is_some() { "tool_calls" } else { "stop" };
    if body["stream"].as_bool() != Some(true) {
        tokio::time::sleep(p.delay + p.hold).await;
        let mut message = json!({ "role": "assistant", "content": p.pieces.concat(), "refusal": null });
        if let Some(t) = tool_calls {
            (message["content"], message["tool_calls"]) = (Value::Null, t);
        }
        let mut out = json!({ "id": "chatcmpl-mock", "object": "chat.completion", "created": 0, "model": model,
                              "choices": [{ "index": 0, "message": message, "logprobs": null, "finish_reason": finish }] });
        if !p.no_usage {
            out["usage"] = usage;
        }
        return Json(out).into_response();
    }
    let with_usage = body["stream_options"]["include_usage"].as_bool() == Some(true) && !p.no_usage;
    let chunk = |choices: Value, usage: Option<&Value>| {
        let mut c = json!({ "id": "chatcmpl-mock", "object": "chat.completion.chunk", "created": 0, "model": model, "choices": choices });
        if with_usage {
            c["usage"] = usage.cloned().unwrap_or(Value::Null);
        }
        format!("data: {c}\n\n")
    };
    let delta = |d: Value, finish: Value| json!([{ "index": 0, "delta": d, "logprobs": null, "finish_reason": finish }]);
    let mut events = vec![chunk(delta(json!({ "role": "assistant", "content": "" }), Value::Null), None)];
    match tool_calls {
        Some(t) => {
            let mut call = t[0].clone();
            call["index"] = 0.into();
            events.push(chunk(delta(json!({ "tool_calls": [call] }), Value::Null), None));
        }
        None => events.extend(p.pieces.iter().map(|w| chunk(delta(json!({ "content": w }), Value::Null), None))),
    }
    events.push(chunk(delta(json!({}), finish.into()), None));
    if with_usage {
        events.push(chunk(json!([]), Some(&usage)));
    }
    events.push("data: [DONE]\n\n".into());
    stream(m, events, p.delay)
}

async fn messages(State(m): State<Mock>, headers: HeaderMap, Json(body): Json<Value>) -> Response {
    if let Some(r) = note(&m, "/mock/anthropic/v1/messages", &headers, &body) {
        return r;
    }
    let credential = headers.get("x-api-key").and_then(|v| v.to_str().ok()).unwrap_or_default();
    if credential != KEY {
        return anthropic_error(401, "authentication_error", &format!("invalid x-api-key: {credential}"));
    }
    if headers.get("anthropic-version").is_none() {
        return anthropic_error(400, "invalid_request_error", "anthropic-version: header is required");
    }
    if let Some(status) = m.with(|d| d.fail) {
        return anthropic_error(status, "api_error", "The mock provider was told to fail.");
    }
    let model = body["model"].as_str().unwrap_or_default().to_string();
    if !ANTHROPIC_MODELS.contains(&model.as_str()) {
        return anthropic_error(404, "not_found_error", &format!("model: {model}"));
    }
    if !body["max_tokens"].is_u64() {
        return anthropic_error(400, "invalid_request_error", "max_tokens: Field required");
    }
    let tool = body["tools"][0]["name"].as_str().map(String::from);
    let p = plan(&m, &body, credential, tool);
    // Anthropic counts what was read from the cache beside the input, not as part of it.
    let usage = |output: i64| json!({ "input_tokens": p.input, "cache_creation_input_tokens": 0, "cache_read_input_tokens": p.cached, "output_tokens": output });
    let stop = if p.tool.is_some() { "tool_use" } else { "end_turn" };
    let block = match &p.tool {
        Some(name) => json!({ "type": "tool_use", "id": "toolu_mock_1", "name": name, "input": {} }),
        None => json!({ "type": "text", "text": p.pieces.concat() }),
    };
    let message = |content: Value, stop: Value, usage: Value| {
        let mut v = json!({ "id": "msg_mock", "type": "message", "role": "assistant", "model": model, "content": content,
                            "stop_reason": stop, "stop_sequence": null });
        if !p.no_usage {
            v["usage"] = usage;
        }
        v
    };
    if body["stream"].as_bool() != Some(true) {
        tokio::time::sleep(p.delay + p.hold).await;
        return Json(message(json!([block]), stop.into(), usage(p.output))).into_response();
    }
    let event = |name: &str, data: Value| format!("event: {name}\ndata: {data}\n\n");
    let mut events = vec![event("message_start", json!({ "type": "message_start", "message": message(json!([]), Value::Null, usage(1)) }))];
    let start = match &p.tool {
        Some(_) => block.clone(),
        None => json!({ "type": "text", "text": "" }),
    };
    events.push(event("content_block_start", json!({ "type": "content_block_start", "index": 0, "content_block": start })));
    events.push(event("ping", json!({ "type": "ping" })));
    match &p.tool {
        Some(_) => {
            let d = json!({ "type": "input_json_delta", "partial_json": "{}" });
            events.push(event("content_block_delta", json!({ "type": "content_block_delta", "index": 0, "delta": d })));
        }
        None => events.extend(p.pieces.iter().map(|w| {
            event("content_block_delta", json!({ "type": "content_block_delta", "index": 0, "delta": { "type": "text_delta", "text": w } }))
        })),
    }
    events.push(event("content_block_stop", json!({ "type": "content_block_stop", "index": 0 })));
    let mut last = json!({ "type": "message_delta", "delta": { "stop_reason": stop, "stop_sequence": null } });
    if !p.no_usage {
        last["usage"] = json!({ "output_tokens": p.output });
    }
    events.push(event("message_delta", last));
    events.push(event("message_stop", json!({ "type": "message_stop" })));
    stream(m, events, p.delay)
}

async fn openai_models(State(m): State<Mock>, headers: HeaderMap) -> Response {
    note(&m, "/mock/openai/v1/models", &headers, &Value::Null);
    let data: Vec<Value> =
        OPENAI_MODELS.iter().map(|id| json!({ "id": id, "object": "model", "created": 0, "owned_by": "mock" })).collect();
    Json(json!({ "object": "list", "data": data })).into_response()
}

async fn anthropic_models(State(m): State<Mock>, headers: HeaderMap) -> Response {
    note(&m, "/mock/anthropic/v1/models", &headers, &Value::Null);
    let data: Vec<Value> = ANTHROPIC_MODELS
        .iter()
        .map(|id| json!({ "type": "model", "id": id, "display_name": id, "created_at": "1970-01-01T00:00:00Z", "lifecycle": "active" }))
        .collect();
    Json(json!({ "data": data, "has_more": false, "first_id": ANTHROPIC_MODELS.first(), "last_id": ANTHROPIC_MODELS.last() }))
        .into_response()
}
