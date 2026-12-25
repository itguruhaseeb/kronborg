//! The path of one tool call: grant, limits, validation, confirmation, upstream, redaction, audit.

use crate::audit::{Event, Slot};
use crate::limits::Verdict;
use crate::redact::{Redactor, class_name};
use crate::state::{App, Caller, Exposed, LiveServer};
use crate::upstream;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Instant;
use toolgantry_compiler::{DataClass, analyze, canonical};

pub struct Request<'a> {
    pub server: &'a Arc<LiveServer>,
    pub caller: &'a Caller,
    pub name: &'a str,
    pub args: Map<String, Value>,
    /// Whether the client can show a confirmation form.
    pub can_elicit: bool,
    /// Whether the protocol version has multi round-trip requests at all.
    pub modern: bool,
    pub input_responses: Option<&'a Value>,
    pub request_state: Option<&'a str>,
    pub client: String,
    pub traceparent: Option<&'a str>,
}

pub enum Outcome {
    /// A `CallToolResult` body.
    Result(Value),
    UnknownTool,
    /// The client must declare elicitation to run this tool.
    NeedsElicitation,
    Unavailable(&'static str),
}

const CONFIRM_KEY: &str = "confirm";
const CONFIRM_SECONDS: i64 = 300;

/// Sealed into `requestState`, so the client carries it but cannot read or change it.
#[derive(Serialize, Deserialize)]
struct Confirmation {
    server: String,
    caller: String,
    tool: String,
    /// Covers the tool definition too, so an approval cannot carry over to a changed tool.
    digest: String,
    expires: i64,
    nonce: String,
}

fn error(text: impl Into<String>) -> Value {
    json!({ "content": [{ "type": "text", "text": text.into() }], "isError": true })
}

/// Fills the audit slot even if the client disconnects and the request future is dropped.
struct Recorder<'a> {
    app: &'a App,
    slot: Option<Slot>,
    start: Instant,
    actor: String,
    server: String,
    service: String,
    tool: String,
    detail: Value,
}

impl Recorder<'_> {
    fn event(&mut self, outcome: &str) -> Event {
        let ms = self.start.elapsed().as_secs_f64();
        self.app.metrics.calls.with_label_values(&[&self.server, &self.service, &self.tool, outcome]).inc();
        self.app.metrics.call_seconds.with_label_values(&[&self.server]).observe(ms);
        self.detail["ms"] = ((ms * 100_000.0).round() / 100.0).into();
        Event {
            kind: "call",
            actor: self.actor.clone(),
            action: self.tool.clone(),
            target: format!("{}/{}", self.server, self.service),
            outcome: outcome.into(),
            detail: self.detail.take(),
        }
    }

    async fn finish(mut self, outcome: &str) -> Result<(), &'static str> {
        let e = self.event(outcome);
        let Some(slot) = self.slot.take() else { return Ok(()) };
        if self.app.config.audit_sync {
            let done = slot.fill_sync(e);
            tokio::time::timeout(std::time::Duration::from_secs(5), done)
                .await
                .ok()
                .and_then(Result::ok)
                .ok_or("The call ran, but its audit record could not be confirmed.")
        } else {
            slot.fill(e);
            Ok(())
        }
    }
}

impl Drop for Recorder<'_> {
    fn drop(&mut self) {
        if self.slot.is_some() {
            let e = self.event("cancelled");
            if let Some(slot) = self.slot.take() {
                slot.fill(e);
            }
        }
    }
}

/// Continues the client's trace, or starts one. Returns the header for the upstream and the trace id.
fn trace(incoming: Option<&str>) -> (String, String) {
    let hex = toolgantry_compiler::hex;
    let span = hex(&crate::crypto::random_bytes::<8>());
    let parts: Vec<&str> = incoming.unwrap_or_default().split('-').collect();
    let valid =
        parts.len() == 4 && [2, 32, 16, 2].iter().zip(&parts).all(|(n, p)| p.len() == *n && p.bytes().all(|b| b.is_ascii_hexdigit()));
    let (id, flags) =
        if valid { (parts[1].to_string(), parts[3].to_string()) } else { (hex(&crate::crypto::random_bytes::<16>()), "01".into()) };
    (format!("00-{id}-{span}-{flags}"), id)
}

pub async fn run(app: &App, rq: Request<'_>) -> Outcome {
    let start = Instant::now();
    let Ok(slot) = app.audit.reserve().await else {
        return Outcome::Unavailable("The audit log is unavailable, so calls are paused.");
    };
    let (traceparent, trace_id) = trace(rq.traceparent);
    let found = rq.server.tools.get(rq.name);
    let mut rec = Recorder {
        app,
        slot: Some(slot),
        start,
        actor: rq.caller.label.clone(),
        server: rq.server.server.slug.clone(),
        service: found.map(|t| t.service.service.slug.clone()).unwrap_or_default(),
        // A made-up name must not become a metric label.
        tool: found.map_or("unknown".into(), |t| t.name.clone()),
        detail: json!({ "trace": trace_id, "client": rq.client }),
    };
    let grant = found.and_then(|t| rq.server.grant(rq.caller, &t.name, t.tool.risk));
    let (Some(tool), Some(grant)) = (found, grant) else {
        // The reply is the same whether the tool is missing or forbidden. The log knows which.
        rec.detail["requested"] = rq.name.chars().take(128).collect::<String>().into();
        let outcome = if found.is_some() { "denied" } else { "unknown_tool" };
        let _ = rec.finish(outcome).await;
        return Outcome::UnknownTool;
    };
    let args = Value::Object(rq.args);
    rec.detail["risk"] = tool.tool.risk.as_str().into();
    rec.detail["definition"] = tool.tool.hash[..16].into();
    rec.detail["arguments"] = json!(args.as_object().map(|m| m.keys().collect::<Vec<_>>()));
    rec.detail["arguments_digest"] = app.keys.digest(&canonical(&args)).into();

    macro_rules! stop {
        ($outcome:expr, $text:expr) => {{
            let text = $text;
            return match rec.finish($outcome).await {
                Ok(()) => Outcome::Result(error(text)),
                Err(m) => Outcome::Unavailable(m),
            };
        }};
    }

    let now = chrono::Utc::now().timestamp();
    let key = format!("{}|{}", rq.server.server.slug, rq.caller.label);
    if let Verdict::Limited(s) = app.limiter.per_minute(&key, rq.server.server.rate_per_minute, now).await {
        stop!("rate_limited", format!("Rate limit reached. Try again in {s} seconds."));
    }

    let validator = match tool.validator() {
        Ok(v) => v,
        Err(e) => {
            tracing::error!(tool = %tool.name, error = %e, "the input schema does not compile");
            stop!("misconfigured", "This tool's input schema is invalid, so the gateway cannot check the arguments.");
        }
    };
    let problems: Vec<String> = validator
        .iter_errors(&args)
        .take(5)
        .map(|e| {
            let at = e.instance_path().to_string();
            let m: String = e.to_string().chars().take(300).collect();
            if at.is_empty() { m } else { format!("{at}: {m}") }
        })
        .collect();
    if !problems.is_empty() {
        stop!("invalid_arguments", format!("The arguments do not match the tool's schema:\n- {}", problems.join("\n- ")));
    }

    if rq.server.server.confirm_at.is_some_and(|c| tool.tool.risk >= c) && !grant.skip_confirmation {
        match confirm(app, &rq.server.server.slug, rq.caller, tool, &args, rq.input_responses, rq.request_state, now).await {
            Confirmed::Yes => rec.detail["confirmed"] = true.into(),
            Confirmed::Declined => stop!("declined", "The person declined this call. Do not retry it without asking them."),
            Confirmed::Rejected(why) => stop!("confirmation_rejected", why),
            Confirmed::Ask(state) if rq.modern && rq.can_elicit => {
                let _ = rec.finish("confirmation_requested").await;
                return Outcome::Result(ask(tool, &args, &state));
            }
            Confirmed::Ask(_) if rq.modern => {
                let _ = rec.finish("confirmation_unavailable").await;
                return Outcome::NeedsElicitation;
            }
            Confirmed::Ask(_) => stop!(
                "confirmation_unavailable",
                "This tool needs a person to confirm each call, and this client's protocol version cannot ask. \
                 Use a client that supports MCP 2026-07-28 elicitation, or ask an administrator to exempt this caller."
            ),
        }
    }

    // Counted last, so a refused call does not use up quota.
    if let Verdict::Limited(s) = app.limiter.per_day(&rq.caller.label, rq.caller.daily_quota, now).await {
        stop!("quota_exceeded", format!("Daily quota reached. It resets in {} minutes.", s / 60 + 1));
    }

    let args = args.as_object().cloned().unwrap_or_default();
    let reply = match upstream::call(app, &tool.service, &tool.tool, &args, &traceparent).await {
        Ok(r) => r,
        Err(e) => {
            if let upstream::UpstreamError::Unreachable(why) = &e {
                rec.detail["cause"] = why.as_str().into();
            }
            stop!(e.code(), e.to_string())
        }
    };
    if let Some(s) = reply.status {
        rec.detail["status"] = s.into();
    }
    rec.detail["bytes"] = reply.bytes.into();
    let is_error = reply.is_error;
    let (body, hits, flagged) = shape(reply, &rq.server.server.redact);
    if !hits.is_empty() {
        let mut by: BTreeMap<&str, u64> = BTreeMap::new();
        for h in hits {
            *by.entry(class_name(h)).or_default() += 1;
        }
        for (c, n) in &by {
            app.metrics.redactions.with_label_values(&[c]).inc_by(*n);
        }
        rec.detail["redacted"] = json!(by);
    }
    if !flagged.is_empty() {
        rec.detail["suspicious_output"] = json!(flagged);
    }
    match rec.finish(if is_error { "upstream_error" } else { "ok" }).await {
        Ok(()) => Outcome::Result(body),
        Err(m) => Outcome::Unavailable(m),
    }
}

/// Redacts, then renders structured data as text too, for clients that only read text.
fn shape(mut r: upstream::Reply, classes: &[DataClass]) -> (Value, Vec<DataClass>, Vec<String>) {
    let mut red = Redactor::new(classes);
    let from_http = r.structured.is_some() && !r.content.iter().any(|c| c["type"] == "text" && r.status.is_none());
    if let Some(v) = &mut r.structured {
        red.value(v);
    }
    for c in &mut r.content {
        if let Some(s) = c["text"].as_str() {
            // Text that is itself JSON gets field-level redaction.
            let new = match serde_json::from_str::<Value>(s) {
                Ok(mut v) if v.is_object() || v.is_array() => {
                    let before = red.hits.len();
                    red.value(&mut v);
                    if red.hits.len() > before { v.to_string() } else { s.to_string() }
                }
                _ => red.text(s),
            };
            c["text"] = new.into();
        }
        if let Some(res) = c.get_mut("resource") {
            red.value(res);
        }
    }
    if from_http {
        let text = r.structured.as_ref().map(Value::to_string).unwrap_or_default();
        r.content.push(json!({ "type": "text", "text": text }));
    }
    let hits = red.hits;
    // Results are untrusted text. Flag what looks like instructions; do not try to rewrite it.
    let sample = Value::Array(r.content.iter().filter(|c| c["type"] == "text").map(|c| c["text"].clone()).collect());
    let flagged =
        analyze::injection(&[("result", &sample)]).into_iter().filter(|f| !f.message.contains("encoded blob")).map(|f| f.message).collect();
    let mut out = json!({ "content": r.content, "isError": r.is_error });
    if let Some(v) = r.structured {
        out["structuredContent"] = v;
    }
    (out, hits, flagged)
}

enum Confirmed {
    Yes,
    Declined,
    Rejected(&'static str),
    Ask(String),
}

#[allow(clippy::too_many_arguments)]
async fn confirm(
    app: &App,
    server: &str,
    caller: &Caller,
    tool: &Exposed,
    args: &Value,
    responses: Option<&Value>,
    state: Option<&str>,
    now: i64,
) -> Confirmed {
    let digest = app.keys.digest(&format!("{}\n{}", tool.tool.hash, canonical(args)));
    let fresh = || {
        let c = Confirmation {
            server: server.into(),
            caller: caller.label.clone(),
            tool: tool.name.clone(),
            digest: digest.clone(),
            expires: now + CONFIRM_SECONDS,
            nonce: toolgantry_compiler::hex(&crate::crypto::random_bytes::<16>()),
        };
        Confirmed::Ask(app.keys.seal("confirmation", &serde_json::to_vec(&c).expect("plain struct")))
    };
    let Some(state) = state else { return fresh() };
    let Some(c) = app.keys.open("confirmation", state).ok().and_then(|b| serde_json::from_slice::<Confirmation>(&b).ok()) else {
        return Confirmed::Rejected("The confirmation token is not valid.");
    };
    if c.server != server || c.caller != caller.label || c.tool != tool.name || c.digest != digest {
        return Confirmed::Rejected("The confirmation was given for a different call.");
    }
    if c.expires < now {
        return fresh();
    }
    let Some(answer) = responses.and_then(|r| r.get(CONFIRM_KEY)) else { return fresh() };
    if answer["action"] != "accept" || answer["content"][CONFIRM_KEY] != true {
        return Confirmed::Declined;
    }
    match app.db.redeem(&c.nonce, c.expires).await {
        Ok(true) => Confirmed::Yes,
        Ok(false) => Confirmed::Rejected("That confirmation was already used. Each one covers a single call."),
        Err(e) => {
            tracing::error!(error = %e, "cannot record a confirmation");
            Confirmed::Rejected("The confirmation could not be recorded, so the call was not made.")
        }
    }
}

fn ask(tool: &Exposed, args: &Value, state: &str) -> Value {
    let shown = serde_json::to_string_pretty(args).unwrap_or_default();
    let shown: String = shown.chars().take(1_500).collect();
    json!({
        "resultType": "input_required",
        "inputRequests": { CONFIRM_KEY: { "method": "elicitation/create", "params": {
            "mode": "form",
            "message": format!("Allow \"{}\" ({}, {})?\n\n{shown}", tool.tool.title, tool.service.service.name, tool.tool.risk.as_str()),
            "requestedSchema": {
                "type": "object",
                "properties": { CONFIRM_KEY: { "type": "boolean", "title": "Run this call", "default": false } },
                "required": [CONFIRM_KEY],
            },
        } } },
        "requestState": state,
    })
}

pub const SEARCH: &str = "search_tools";
pub const CALL: &str = "call_tool";

pub fn search_listing() -> Vec<Value> {
    vec![
        json!({
            "name": SEARCH, "title": "Search tools",
            "description": "Find tools on this server by what they do. Returns the best matches with their input \
                            schemas. Then run one with call_tool.",
            "inputSchema": { "type": "object", "additionalProperties": false, "required": ["query"], "properties": {
                "query": { "type": "string", "description": "What you want to do, in a few words." },
                "limit": { "type": "integer", "minimum": 1, "maximum": 20, "default": 5, "description": "How many matches to return." } } },
            "annotations": { "title": "Search tools", "readOnlyHint": true, "destructiveHint": false, "idempotentHint": true, "openWorldHint": false },
        }),
        json!({
            "name": CALL, "title": "Call a tool",
            "description": "Run a tool found with search_tools.",
            "inputSchema": { "type": "object", "additionalProperties": false, "required": ["name"], "properties": {
                "name": { "type": "string", "description": "The tool's name, exactly as search_tools returned it." },
                "arguments": { "type": "object", "description": "Arguments that match the tool's input schema." } } },
            "annotations": { "title": "Call a tool", "readOnlyHint": false, "destructiveHint": true, "idempotentHint": false, "openWorldHint": true },
        }),
    ]
}

/// Ranks tools with BM25 over names, titles, tags and descriptions.
pub fn search<'a>(tools: &[&'a Arc<Exposed>], query: &str, limit: usize) -> Vec<&'a Arc<Exposed>> {
    fn stem(w: &str) -> &str {
        w.strip_suffix("ies").or_else(|| w.strip_suffix("es")).or_else(|| w.strip_suffix('s')).filter(|s| s.len() > 2).unwrap_or(w)
    }
    let mut terms: Vec<String> = analyze::words(query).iter().map(|w| stem(w).to_string()).filter(|w| w.len() > 1).collect();
    terms.sort();
    terms.dedup();
    let n = tools.len() as f64;
    let average = tools.iter().map(|t| t.index.len()).sum::<usize>() as f64 / n.max(1.0);
    let count = |t: &Exposed, term: &str| t.index.iter().filter(|w| stem(w) == term).count() as f64;
    let mut scores = vec![0.0; tools.len()];
    for term in &terms {
        let tf: Vec<f64> = tools.iter().map(|t| count(t, term)).collect();
        let df = tf.iter().filter(|c| **c > 0.0).count() as f64;
        let idf = (1.0 + (n - df + 0.5) / (df + 0.5)).ln();
        for (i, f) in tf.iter().enumerate() {
            let length = 1.2 * (0.25 + 0.75 * tools[i].index.len() as f64 / average);
            scores[i] += idf * f * 2.2 / (f + length);
        }
    }
    let mut order: Vec<usize> = (0..tools.len()).filter(|i| scores[*i] > 0.0).collect();
    order.sort_by(|a, b| scores[*b].total_cmp(&scores[*a]).then_with(|| tools[*a].name.cmp(&tools[*b].name)));
    order.into_iter().take(limit).map(|i| tools[i]).collect()
}
