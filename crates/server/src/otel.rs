//! Exports one OpenTelemetry span for every tool call and every request to a model.
//!
//! A span is made from the call's audit record, after the record is signed, so a span can say
//! nothing that the audit log does not say: no argument values, no answers, no prompts and no
//! credentials ever reach this module. Spans go out over OTLP/HTTP as JSON, in batches, from a
//! task of its own. Exporting never holds up a call: when the collector is slow or away, spans
//! are dropped and counted, and the audit log stays complete.
//!
//! The attribute names are those of the OpenTelemetry conventions for MCP and for generative AI,
//! which are marked "Development" and may change, and `kronborg.*` for what only this gateway knows.

use crate::config::Config;
use crate::db::AuditRow;
use anyhow::{Context, bail};
use serde_json::{Value, json};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;
use tokio::sync::mpsc;

/// Spans waiting to be sent. Beyond this they are dropped, newest first.
const QUEUE: usize = 8_192;
/// The most spans in one request to the collector.
const BATCH: usize = 512;

#[derive(Debug, Clone, PartialEq)]
pub struct Settings {
    /// Where traces are posted: the configured address followed by `/v1/traces`, unless it ends with that already.
    pub url: String,
    pub headers: Vec<(String, String)>,
    pub service: String,
}

impl Settings {
    /// `None` when no endpoint is configured, which is the default and means that nothing is exported.
    pub fn from(cfg: &Config) -> anyhow::Result<Option<Self>> {
        let Some(endpoint) = cfg.otlp_endpoint.as_deref().map(str::trim).filter(|e| !e.is_empty()) else { return Ok(None) };
        let u = url::Url::parse(endpoint).ok().filter(|u| matches!(u.scheme(), "http" | "https") && u.has_host());
        let Some(u) = u else { bail!("KRONBORG_OTLP_ENDPOINT is not an http or https URL") };
        if !u.username().is_empty() || u.password().is_some() {
            bail!("KRONBORG_OTLP_ENDPOINT carries a user name or a password; put credentials in KRONBORG_OTLP_HEADERS");
        }
        let base = endpoint.trim_end_matches('/');
        let url = if base.ends_with("/v1/traces") { base.to_string() } else { format!("{base}/v1/traces") };
        let mut headers = vec![];
        for pair in cfg.otlp_headers.as_deref().unwrap_or_default().split(',').map(str::trim).filter(|p| !p.is_empty()) {
            // The name is not echoed either: a pair that is written wrongly may have the secret in front.
            let (name, value) = pair.split_once('=').context("KRONBORG_OTLP_HEADERS must be name=value pairs, separated by commas")?;
            let name = name.trim();
            reqwest::header::HeaderName::from_bytes(name.as_bytes())
                .ok()
                .context("KRONBORG_OTLP_HEADERS has a name that is no header name")?;
            reqwest::header::HeaderValue::from_str(value.trim())
                .ok()
                .context("KRONBORG_OTLP_HEADERS has a value that cannot be a header")?;
            headers.push((name.to_string(), value.trim().to_string()));
        }
        let service = Some(cfg.otlp_service_name.trim()).filter(|s| !s.is_empty()).unwrap_or("kronborg").to_string();
        Ok(Some(Self { url, headers, service }))
    }
}

/// The hand a signed audit record is given to. Cloning it is cheap.
#[derive(Clone)]
pub struct Exporter {
    tx: mpsc::Sender<Value>,
    dropped: Arc<AtomicU64>,
}

/// An exporter and the task that sends for it. The task ends once every `Exporter` is gone and the queue is empty.
pub type Export = (Exporter, tokio::task::JoinHandle<()>);

impl Exporter {
    /// Queues the span of this record, if it is the record of a call. Never waits.
    pub fn observe(&self, row: &AuditRow) {
        if let Some(s) = span(row)
            && self.tx.try_send(s).is_err()
        {
            self.dropped.fetch_add(1, Ordering::Relaxed);
        }
    }
}

pub fn start(cfg: &Config) -> anyhow::Result<Option<Export>> {
    let Some(settings) = Settings::from(cfg)? else { return Ok(None) };
    // The collector is named by whoever runs the gateway, as the database is, so the rules for
    // addresses that callers and definitions name do not apply. Redirects are still not followed.
    let client = reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(Duration::from_secs(3))
        .timeout(Duration::from_secs(10))
        .user_agent(concat!("kronborg/", env!("CARGO_PKG_VERSION")))
        .build()?;
    let (tx, rx) = mpsc::channel(QUEUE);
    let dropped = Arc::new(AtomicU64::new(0));
    let task = tokio::spawn(send_loop(client, settings, rx, dropped.clone()));
    Ok(Some((Exporter { tx, dropped }, task)))
}

async fn send_loop(client: reqwest::Client, settings: Settings, mut rx: mpsc::Receiver<Value>, dropped: Arc<AtomicU64>) {
    let resource = json!({ "attributes": [text("service.name", &settings.service), text("service.version", env!("CARGO_PKG_VERSION"))] });
    let scope = json!({ "name": "kronborg", "version": env!("CARGO_PKG_VERSION") });
    let mut batch = Vec::with_capacity(BATCH);
    // Said at most once a minute, so that a collector that is away does not fill the log.
    let mut said = tokio::time::Instant::now() - Duration::from_secs(60);
    let mut lost = 0u64;
    while rx.recv_many(&mut batch, BATCH).await > 0 {
        let n = batch.len() as u64;
        let body =
            json!({ "resourceSpans": [{ "resource": resource, "scopeSpans": [{ "scope": scope, "spans": std::mem::take(&mut batch) }] }] });
        let failure = match post(&client, &settings, &body).await {
            Ok(()) => None,
            Err(first) if first.again => {
                tokio::time::sleep(Duration::from_secs(1)).await;
                post(&client, &settings, &body).await.err()
            }
            Err(e) => Some(e),
        };
        lost += failure.as_ref().map_or(0, |_| n) + dropped.swap(0, Ordering::Relaxed);
        if lost > 0 && said.elapsed() >= Duration::from_secs(60) {
            let why = failure.map_or_else(|| "the queue was full".to_string(), |f| f.why);
            tracing::warn!(spans = lost, reason = %why, "spans were not exported; the audit log has every call");
            (said, lost) = (tokio::time::Instant::now(), 0);
        }
    }
}

struct Failed {
    why: String,
    /// Whether the same request may succeed a moment later.
    again: bool,
}

async fn post(client: &reqwest::Client, settings: &Settings, body: &Value) -> Result<(), Failed> {
    let mut rq = client.post(&settings.url).json(body);
    for (name, value) in &settings.headers {
        rq = rq.header(name, value);
    }
    match rq.send().await {
        Ok(r) if r.status().is_success() => Ok(()),
        Ok(r) => Err(Failed {
            why: format!("the collector answered HTTP {}", r.status().as_u16()),
            again: matches!(r.status().as_u16(), 429 | 502 | 503 | 504),
        }),
        // Without the address, which may carry a token in its path.
        Err(e) => Err(Failed { why: crate::egress::explain(&e.without_url()), again: true }),
    }
}

fn hex_of(s: Option<&str>, len: usize) -> Option<&str> {
    s.filter(|s| s.len() == len && s.bytes().all(|b| b.is_ascii_hexdigit()) && s.bytes().any(|b| b != b'0'))
}

/// Writes the gateway's own span and the caller's span into a call's record, from the
/// `traceparent` that came in and the one the gateway sends on. With these a span can be placed
/// in its trace: under the caller's span, and above the span of the API or the provider.
pub fn mark(detail: &mut Value, incoming: Option<&str>, outgoing: &str) {
    let part = |header: &str, i: usize| header.split('-').nth(i).map(str::to_ascii_lowercase);
    if let Some(span) = part(outgoing, 2).filter(|s| hex_of(Some(s), 16).is_some()) {
        detail["span"] = span.into();
    }
    // Only the parent of a trace that was continued: the gateway continues a trace exactly when
    // the header that came in has the trace id of the one that goes out.
    let continued = incoming.filter(|i| i.split('-').count() == 4 && part(i, 1) == part(outgoing, 1));
    if let Some(parent) = continued.and_then(|i| part(i, 2)).filter(|s| hex_of(Some(s), 16).is_some()) {
        detail["parent"] = parent.into();
    }
}

fn text(key: &str, v: &str) -> Value {
    json!({ "key": key, "value": { "stringValue": v } })
}

fn int(key: &str, v: i64) -> Value {
    // OTLP writes 64-bit integers as strings in JSON.
    json!({ "key": key, "value": { "intValue": v.to_string() } })
}

fn flag(key: &str, v: bool) -> Value {
    json!({ "key": key, "value": { "boolValue": v } })
}

/// The span of a call's audit record, as OTLP writes it in JSON. `None` for other records, and
/// for a call that was recorded without a trace.
pub fn span(row: &AuditRow) -> Option<Value> {
    let d = &row.detail;
    let trace = hex_of(d["trace"].as_str(), 32)?;
    let id = hex_of(d["span"].as_str(), 16)?;
    let end = chrono::DateTime::parse_from_rfc3339(&row.at).ok()?.timestamp_nanos_opt()?;
    let took = (d["ms"].as_f64().unwrap_or(0.0).max(0.0) * 1_000_000.0) as i64;
    let (server_or_route, service_or_provider) = row.target.split_once('/').unwrap_or((row.target.as_str(), ""));
    let mut a = vec![text("kronborg.outcome", &row.outcome), text("kronborg.caller", &row.actor)];
    let mut copy = |key: &str, from: &str| match &d[from] {
        Value::String(s) => a.push(text(key, s)),
        Value::Bool(b) => a.push(flag(key, *b)),
        Value::Number(n) if n.is_i64() || n.is_u64() => a.push(int(key, n.as_i64().unwrap_or(i64::MAX))),
        Value::Number(n) => a.push(json!({ "key": key, "value": { "doubleValue": n.as_f64() } })),
        _ => {}
    };
    let (name, kind) = match row.kind.as_str() {
        "call" => {
            copy("kronborg.tool.digest", "digest");
            copy("kronborg.tool.risk", "risk");
            copy("kronborg.tool.effect", "effect");
            copy("kronborg.confirmed", "confirmed");
            copy("kronborg.preview", "preview");
            copy("kronborg.stopped", "stopped");
            copy("kronborg.upstream.status_code", "status");
            a.extend([
                text("mcp.method.name", "tools/call"),
                text("gen_ai.operation.name", "execute_tool"),
                text("network.transport", "tcp"),
                text("kronborg.server", server_or_route),
                text("kronborg.service", service_or_provider),
            ]);
            // A name that matches no tool is the caller's own text, so it stays in the audit log.
            // 2 is SERVER: the gateway serves the agent's request.
            if row.outcome == "unknown_tool" {
                ("tools/call".to_string(), 2)
            } else {
                a.push(text("gen_ai.tool.name", &row.action));
                (format!("tools/call {}", row.action), 2)
            }
        }
        "model" => {
            copy("gen_ai.provider.name", "format");
            copy("gen_ai.usage.input_tokens", "input_tokens");
            copy("gen_ai.usage.output_tokens", "output_tokens");
            copy("gen_ai.usage.cache_read.input_tokens", "cached_tokens");
            copy("kronborg.usage.estimated", "estimated");
            copy("kronborg.cost_micro_usd", "cost_micro");
            copy("kronborg.first_byte_ms", "ttfb_ms");
            copy("kronborg.stream", "stream");
            copy("kronborg.stopped", "stopped");
            copy("kronborg.run", "run");
            copy("kronborg.provider.status_code", "status");
            a.extend([
                text("gen_ai.operation.name", "chat"),
                text("gen_ai.request.model", &row.action),
                text("kronborg.route", server_or_route),
                text("kronborg.provider", service_or_provider),
            ]);
            // 3 is CLIENT: the conventions describe a request to a model from the side that sends it.
            (format!("chat {}", row.action), 3)
        }
        _ => return None,
    };
    // A call that waits for a person's yes is not a failure. Everything else that is not `ok` is.
    let failed = !matches!(row.outcome.as_str(), "ok" | "confirmation_requested");
    if failed {
        a.push(text("error.type", &row.outcome));
    }
    let mut out = json!({
        "traceId": trace.to_ascii_lowercase(),
        "spanId": id.to_ascii_lowercase(),
        "name": name,
        "kind": kind,
        "startTimeUnixNano": (end - took).to_string(),
        "endTimeUnixNano": end.to_string(),
        "attributes": a,
        "status": if failed { json!({ "code": 2, "message": row.outcome }) } else { json!({}) },
    });
    if let Some(parent) = hex_of(d["parent"].as_str(), 16) {
        out["parentSpanId"] = parent.to_ascii_lowercase().into();
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::Parser;

    #[derive(Parser)]
    struct Cli {
        #[command(flatten)]
        config: Config,
    }

    fn settings(args: &[&str]) -> anyhow::Result<Option<Settings>> {
        Settings::from(&Cli::parse_from([&["x"], args].concat()).config)
    }

    fn row(kind: &str, outcome: &str, detail: Value) -> AuditRow {
        AuditRow {
            chain: "c".into(),
            seq: 1,
            at: "2027-01-01T10:00:00.250Z".into(),
            kind: kind.into(),
            actor: "agent:helper".into(),
            action: if kind == "model" { "mock-small".into() } else { "orders_getOrder".into() },
            target: "support/orders".into(),
            outcome: outcome.into(),
            detail,
            hash: "h".into(),
        }
    }

    fn attribute<'a>(span: &'a Value, key: &str) -> Option<&'a Value> {
        span["attributes"].as_array()?.iter().find(|a| a["key"] == key).map(|a| &a["value"])
    }

    #[test]
    fn nothing_is_exported_unless_an_endpoint_is_set() {
        assert_eq!(settings(&[]).unwrap(), None);
        assert_eq!(settings(&["--otlp-endpoint", " "]).unwrap(), None);
        let s = settings(&["--otlp-endpoint", "http://collector:4318/"]).unwrap().unwrap();
        assert_eq!((s.url.as_str(), s.service.as_str(), s.headers.len()), ("http://collector:4318/v1/traces", "kronborg", 0));
        let s = settings(&["--otlp-endpoint", "https://otlp.example.com/otlp/v1/traces", "--otlp-service-name", "kronborg-eu"])
            .unwrap()
            .unwrap();
        assert_eq!((s.url.as_str(), s.service.as_str()), ("https://otlp.example.com/otlp/v1/traces", "kronborg-eu"));
        assert!(settings(&["--otlp-endpoint", "collector:4317"]).is_err());
        assert!(settings(&["--otlp-endpoint", "https://user:pw@otlp.example.com"]).is_err());
    }

    #[test]
    fn headers_are_pairs_and_a_wrong_one_is_not_echoed() {
        let s = settings(&["--otlp-endpoint", "http://c:4318", "--otlp-headers", "Authorization=Bearer abc=def, x-scope = team-1 ,"])
            .unwrap()
            .unwrap();
        assert_eq!(
            s.headers,
            vec![("Authorization".to_string(), "Bearer abc=def".to_string()), ("x-scope".to_string(), "team-1".to_string())]
        );
        for bad in ["s3cr3t-without-a-name", "bad name=s3cr3t", "x=s3cr3t\u{7f}"] {
            let e = settings(&["--otlp-endpoint", "http://c:4318", "--otlp-headers", bad]).unwrap_err();
            assert!(!format!("{e:#}").contains("s3cr3t"), "{e:#}");
        }
    }

    #[test]
    fn the_spans_of_a_trace_are_marked_in_the_record() {
        let (trace, parent, own) = ("4bf92f3577b34da6a3ce929d0e0e4736", "00f067aa0ba902b7", "b7ad6b7169203331");
        let mut d = json!({});
        mark(&mut d, Some(&format!("00-{trace}-{parent}-01")), &format!("00-{trace}-{own}-01"));
        assert_eq!(d, json!({ "span": own, "parent": parent }));
        // A header that was not taken up gives no parent: the gateway started a trace of its own.
        for incoming in [
            None,
            Some("nonsense"),
            Some("00-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-00f067aa0ba902b7-01"),
            Some("00-4bf92f3577b34da6a3ce929d0e0e4736-0000000000000000-01"),
        ] {
            let mut d = json!({});
            mark(&mut d, incoming, &format!("00-{trace}-{own}-01"));
            assert_eq!(d, json!({ "span": own }), "{incoming:?}");
        }
    }

    #[test]
    fn a_tool_call_becomes_a_server_span() {
        let d = json!({ "trace": "4bf92f3577b34da6a3ce929d0e0e4736", "span": "b7ad6b7169203331", "parent": "00f067aa0ba902b7", "ms": 250.0,
            "risk": "write", "effect": "reversible", "digest": "sha256:abc", "confirmed": true, "status": 200,
            "arguments": ["id"], "arguments_digest": "zz", "client": "claude-code 2.1" });
        let s = span(&row("call", "ok", d)).unwrap();
        assert_eq!((s["name"].as_str(), s["kind"].as_i64()), (Some("tools/call orders_getOrder"), Some(2)));
        assert_eq!(
            (s["traceId"].as_str(), s["spanId"].as_str(), s["parentSpanId"].as_str()),
            (Some("4bf92f3577b34da6a3ce929d0e0e4736"), Some("b7ad6b7169203331"), Some("00f067aa0ba902b7"))
        );
        assert_eq!(
            (s["startTimeUnixNano"].as_str(), s["endTimeUnixNano"].as_str()),
            (Some("1798797600000000000"), Some("1798797600250000000"))
        );
        for (key, value) in [
            ("mcp.method.name", json!({ "stringValue": "tools/call" })),
            ("gen_ai.tool.name", json!({ "stringValue": "orders_getOrder" })),
            ("gen_ai.operation.name", json!({ "stringValue": "execute_tool" })),
            ("kronborg.server", json!({ "stringValue": "support" })),
            ("kronborg.service", json!({ "stringValue": "orders" })),
            ("kronborg.tool.risk", json!({ "stringValue": "write" })),
            ("kronborg.tool.effect", json!({ "stringValue": "reversible" })),
            ("kronborg.tool.digest", json!({ "stringValue": "sha256:abc" })),
            ("kronborg.confirmed", json!({ "boolValue": true })),
            ("kronborg.outcome", json!({ "stringValue": "ok" })),
            ("kronborg.upstream.status_code", json!({ "intValue": "200" })),
        ] {
            assert_eq!(attribute(&s, key), Some(&value), "{key}");
        }
        assert_eq!((attribute(&s, "error.type"), &s["status"]), (None, &json!({})));
        // What the record says about the arguments and the client stays in the audit log.
        let whole = s.to_string();
        assert!(!whole.contains("arguments") && !whole.contains("claude-code") && !whole.contains("zz"), "{whole}");
    }

    #[test]
    fn a_refused_call_is_an_error_and_one_that_waits_for_a_person_is_not() {
        let d = || json!({ "trace": "4bf92f3577b34da6a3ce929d0e0e4736", "span": "b7ad6b7169203331", "ms": 1.5, "stopped": "agent" });
        let s = span(&row("call", "paused", d())).unwrap();
        assert_eq!(attribute(&s, "error.type"), Some(&json!({ "stringValue": "paused" })));
        assert_eq!((s["status"]["code"].as_i64(), s.get("parentSpanId")), (Some(2), None));
        assert_eq!(attribute(&s, "kronborg.stopped"), Some(&json!({ "stringValue": "agent" })));
        let s = span(&row("call", "confirmation_requested", d())).unwrap();
        assert_eq!((attribute(&s, "error.type"), &s["status"]), (None, &json!({})));
    }

    #[test]
    fn a_request_to_a_model_becomes_a_client_span() {
        let d = json!({ "trace": "4bf92f3577b34da6a3ce929d0e0e4736", "span": "b7ad6b7169203331", "ms": 40.0, "format": "anthropic", "stream": true,
            "input_tokens": 12, "output_tokens": 30, "cached_tokens": 0, "estimated": false, "cost_micro": 420, "ttfb_ms": 8.25, "run": "nightly-7" });
        let s = span(&row("model", "ok", d)).unwrap();
        assert_eq!((s["name"].as_str(), s["kind"].as_i64()), (Some("chat mock-small"), Some(3)));
        for (key, value) in [
            ("gen_ai.operation.name", json!({ "stringValue": "chat" })),
            ("gen_ai.provider.name", json!({ "stringValue": "anthropic" })),
            ("gen_ai.request.model", json!({ "stringValue": "mock-small" })),
            ("gen_ai.usage.input_tokens", json!({ "intValue": "12" })),
            ("gen_ai.usage.output_tokens", json!({ "intValue": "30" })),
            ("kronborg.route", json!({ "stringValue": "support" })),
            ("kronborg.provider", json!({ "stringValue": "orders" })),
            ("kronborg.cost_micro_usd", json!({ "intValue": "420" })),
            ("kronborg.first_byte_ms", json!({ "doubleValue": 8.25 })),
            ("kronborg.run", json!({ "stringValue": "nightly-7" })),
        ] {
            assert_eq!(attribute(&s, key), Some(&value), "{key}");
        }
    }

    #[test]
    fn records_that_are_no_calls_and_calls_without_a_trace_give_no_span() {
        let d = json!({ "trace": "4bf92f3577b34da6a3ce929d0e0e4736", "span": "b7ad6b7169203331", "ms": 1.0 });
        assert!(span(&row("admin", "ok", d.clone())).is_none());
        assert!(span(&row("system", "ok", d)).is_none());
        assert!(span(&row("call", "ok", json!({ "ms": 1.0 }))).is_none());
        assert!(span(&row("call", "ok", json!({ "trace": "4bf92f3577b34da6a3ce929d0e0e4736", "ms": 1.0 }))).is_none());
        assert!(span(&row("call", "ok", json!({ "trace": "00000000000000000000000000000000", "span": "b7ad6b7169203331" }))).is_none());
    }
}
