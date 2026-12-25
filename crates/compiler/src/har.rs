//! Infers an OpenAPI document from a HAR recording, for applications without one.
//!
//! Only structure is kept: names, types and shapes. Header values, cookies and
//! observed payload values never reach the output.

use crate::CompileError;
use serde_json::{Map, Value, json};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Default)]
struct Operation {
    seen: usize,
    query: BTreeMap<String, (usize, Value)>,
    path_types: Vec<(String, &'static str)>,
    request: Option<Value>,
    response: Option<Value>,
    statuses: BTreeSet<u64>,
}

pub fn to_openapi(har: &Value) -> Result<Value, CompileError> {
    let entries = har.pointer("/log/entries").and_then(Value::as_array).ok_or(CompileError::Empty)?;
    let mut hosts: BTreeMap<String, usize> = BTreeMap::new();
    for e in entries {
        if let Some((origin, _)) = split_url(e)
            && api_like(e)
        {
            *hosts.entry(origin).or_default() += 1;
        }
    }
    let origin = hosts.iter().max_by_key(|(_, n)| **n).map(|(o, _)| o.clone()).ok_or(CompileError::Empty)?;
    let mut ops: BTreeMap<(String, String), Operation> = BTreeMap::new();
    for e in entries.iter().filter(|e| api_like(e)) {
        let Some((o, path)) = split_url(e) else { continue };
        if o != origin {
            continue;
        }
        let method = e.pointer("/request/method").and_then(Value::as_str).unwrap_or("GET").to_lowercase();
        if method == "options" {
            continue;
        }
        let (template, path_types) = template(&path);
        let op = ops.entry((template, method)).or_default();
        op.seen += 1;
        op.path_types = path_types;
        let status = e.pointer("/response/status").and_then(Value::as_u64).unwrap_or(0);
        op.statuses.insert(status);
        for q in e.pointer("/request/queryString").and_then(Value::as_array).into_iter().flatten() {
            let (Some(n), Some(v)) = (q.get("name").and_then(Value::as_str), q.get("value").and_then(Value::as_str)) else {
                continue;
            };
            let s = scalar_type(v);
            op.query
                .entry(n.into())
                .and_modify(|(c, old)| {
                    *c += 1;
                    *old = merge(old, &s);
                })
                .or_insert((1, s));
        }
        let absorb = |slot: &mut Option<Value>, text: Option<&str>| {
            if let Some(v) = text.and_then(|t| serde_json::from_str::<Value>(t).ok()) {
                let s = infer(&v, 0);
                *slot = Some(match slot.take() {
                    Some(old) => merge(&old, &s),
                    None => s,
                });
            }
        };
        absorb(&mut op.request, e.pointer("/request/postData/text").and_then(Value::as_str));
        if (200..300).contains(&status) {
            absorb(&mut op.response, e.pointer("/response/content/text").and_then(Value::as_str));
        }
    }
    let mut paths = Map::new();
    for ((path, method), op) in ops {
        let mut params: Vec<Value> =
            op.path_types.iter().map(|(n, t)| json!({ "name": n, "in": "path", "required": true, "schema": { "type": t } })).collect();
        for (n, (count, schema)) in &op.query {
            params.push(json!({ "name": n, "in": "query", "required": *count == op.seen && op.seen > 1, "schema": schema }));
        }
        let ok = op.statuses.iter().find(|s| (200..300).contains(*s)).copied().unwrap_or(200);
        let mut o = json!({
            "summary": format!("{} {path}", method.to_uppercase()),
            "description": format!("Inferred from {} recorded request(s). Review before publishing.", op.seen),
            "parameters": params,
            "responses": { ok.to_string(): { "description": "Observed response" } },
        });
        if let Some(r) = op.request {
            o["requestBody"] = json!({ "required": true, "content": { "application/json": { "schema": r } } });
        }
        if let Some(r) = op.response {
            o["responses"][ok.to_string()]["content"] = json!({ "application/json": { "schema": r } });
        }
        paths.entry(path).or_insert_with(|| json!({}))[method] = o;
    }
    let host = origin.split("://").nth(1).unwrap_or(&origin);
    Ok(json!({
        "openapi": "3.1.0",
        "info": { "title": format!("{host} (recorded)"), "version": "inferred",
                  "description": "Inferred from a HAR recording." },
        "servers": [{ "url": origin }],
        "paths": paths,
    }))
}

fn split_url(e: &Value) -> Option<(String, String)> {
    let url = e.pointer("/request/url")?.as_str()?;
    let (scheme, rest) = url.split_once("://")?;
    let rest = rest.split(['?', '#']).next()?;
    let (host, path) = rest.split_once('/').unwrap_or((rest, ""));
    // Drop any user:password@ part.
    let host = host.rsplit('@').next()?;
    Some((format!("{scheme}://{host}"), format!("/{path}")))
}

fn api_like(e: &Value) -> bool {
    let mime = e.pointer("/response/content/mimeType").and_then(Value::as_str).unwrap_or_default();
    let method = e.pointer("/request/method").and_then(Value::as_str).unwrap_or("GET");
    mime.contains("json") || !matches!(method, "GET" | "HEAD" | "OPTIONS")
}

fn template(path: &str) -> (String, Vec<(String, &'static str)>) {
    let mut out = vec![];
    let mut params: Vec<(String, &'static str)> = vec![];
    let mut previous = "";
    for seg in path.split('/') {
        let kind = if seg.is_empty() {
            None
        } else if seg.bytes().all(|b| b.is_ascii_digit()) {
            Some("integer")
        } else if opaque(seg) {
            Some("string")
        } else {
            None
        };
        match kind {
            Some(t) => {
                let parent = previous.trim_end_matches('s').replace(|c: char| !c.is_ascii_alphanumeric(), "_");
                let base = if parent.is_empty() { "id".into() } else { format!("{parent}_id") };
                let mut name = base.clone();
                let mut n = 2;
                while params.iter().any(|(p, _)| *p == name) {
                    name = format!("{base}_{n}");
                    n += 1;
                }
                out.push(format!("{{{name}}}"));
                params.push((name, t));
            }
            None => out.push(seg.to_string()),
        }
        previous = seg;
    }
    (out.join("/"), params)
}

/// UUIDs, long hex strings, and mixed letter-digit identifiers such as `ord_8Kd02mXq`.
fn opaque(seg: &str) -> bool {
    let digits = seg.bytes().filter(u8::is_ascii_digit).count();
    let hexish = seg.len() >= 16 && seg.bytes().all(|b| b.is_ascii_hexdigit() || b == b'-');
    let version = seg.len() <= 4 && seg.starts_with('v');
    hexish || seg.contains('@') || (!version && seg.len() >= 6 && digits >= 2 && seg.bytes().any(|b| b.is_ascii_alphabetic()))
}

fn scalar_type(v: &str) -> Value {
    let t = if v.parse::<i64>().is_ok() {
        "integer"
    } else if v.parse::<f64>().is_ok() {
        "number"
    } else if v == "true" || v == "false" {
        "boolean"
    } else {
        "string"
    };
    json!({ "type": t })
}

fn infer(v: &Value, depth: usize) -> Value {
    if depth > 20 {
        return json!({});
    }
    match v {
        Value::Null => json!({ "type": "null" }),
        Value::Bool(_) => json!({ "type": "boolean" }),
        Value::Number(n) if n.is_f64() => json!({ "type": "number" }),
        Value::Number(_) => json!({ "type": "integer" }),
        Value::String(_) => json!({ "type": "string" }),
        Value::Array(a) => {
            let items = a.iter().take(50).map(|x| infer(x, depth + 1)).reduce(|a, b| merge(&a, &b));
            json!({ "type": "array", "items": items.unwrap_or(json!({})) })
        }
        Value::Object(m) => {
            let props: Map<String, Value> = m.iter().map(|(k, x)| (k.clone(), infer(x, depth + 1))).collect();
            let required: Vec<&String> = m.keys().collect();
            json!({ "type": "object", "properties": props, "required": required })
        }
    }
}

fn types(s: &Value) -> Vec<String> {
    match s.get("type") {
        Some(Value::String(t)) => vec![t.clone()],
        Some(Value::Array(a)) => a.iter().filter_map(|x| x.as_str().map(String::from)).collect(),
        _ => vec![],
    }
}

fn merge(a: &Value, b: &Value) -> Value {
    let (ta, tb) = (types(a), types(b));
    if ta.is_empty() || tb.is_empty() {
        return json!({});
    }
    let mut t = ta.clone();
    for x in &tb {
        if !t.contains(x) {
            t.push(x.clone());
        }
    }
    if t.iter().any(|x| x == "number") {
        t.retain(|x| x != "integer");
    }
    let mut out = Map::new();
    out.insert("type".into(), if t.len() == 1 { t[0].clone().into() } else { json!(t) });
    match (a.get("properties").and_then(Value::as_object), b.get("properties").and_then(Value::as_object)) {
        (Some(pa), Some(pb)) => {
            let mut props = pa.clone();
            for (k, v) in pb {
                let m = props.get(k).map_or(v.clone(), |old| merge(old, v));
                props.insert(k.clone(), m);
            }
            let req = |s: &Value| s.get("required").and_then(Value::as_array).cloned().unwrap_or_default();
            let rb = req(b);
            let both: Vec<Value> = req(a).into_iter().filter(|x| rb.contains(x)).collect();
            out.insert("properties".into(), Value::Object(props));
            out.insert("required".into(), Value::Array(both));
        }
        (Some(_), None) | (None, Some(_)) => {
            let s = if a.get("properties").is_some() { a } else { b };
            out.insert("properties".into(), s["properties"].clone());
            out.insert("required".into(), s["required"].clone());
        }
        _ => {}
    }
    match (a.get("items"), b.get("items")) {
        (Some(x), Some(y)) => {
            let empty = json!({});
            let m = if *x == empty {
                y.clone()
            } else if *y == empty {
                x.clone()
            } else {
                merge(x, y)
            };
            out.insert("items".into(), m);
        }
        (Some(x), None) | (None, Some(x)) => {
            out.insert("items".into(), x.clone());
        }
        _ => {}
    }
    Value::Object(out)
}
