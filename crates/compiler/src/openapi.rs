use crate::model::*;
use crate::schema::{self, Direction, deref};
use crate::{CompileError, MAX_OPERATIONS};
use crate::{analyze, effect};
use serde_json::{Map, Value, json};
use std::collections::{HashMap, HashSet};

const METHODS: [&str; 7] = ["get", "head", "post", "put", "patch", "delete", "query"];
/// Several model providers reject tool names longer than this.
pub const MAX_NAME: usize = 64;
const MAX_DESCRIPTION: usize = 2_000;

pub fn compile(doc: &Value) -> Result<Catalog, CompileError> {
    let info = |k: &str| analyze::clean(doc.pointer(&format!("/info/{k}")).and_then(Value::as_str).unwrap_or_default());
    let mut catalog = Catalog {
        title: info("title"),
        version: info("version"),
        description: info("description"),
        servers: servers(doc),
        auth: auth(doc),
        tools: vec![],
        findings: vec![],
    };
    let empty = Map::new();
    let paths = doc.get("paths").and_then(Value::as_object).unwrap_or(&empty);
    let found = paths.values().map(|p| METHODS.iter().filter(|m| p.get(**m).is_some()).count()).sum::<usize>();
    if found > MAX_OPERATIONS {
        return Err(CompileError::TooLarge { found, limit: MAX_OPERATIONS });
    }
    let auth_params: HashSet<String> = catalog.auth.iter().filter_map(|a| a.param.as_ref()).map(|s| s.to_lowercase()).collect();
    let mut names = HashSet::new();
    // operationId to tool name, so a declared undo can be resolved.
    let mut by_operation: HashMap<String, String> = HashMap::new();
    for (path, item) in paths {
        let Some(item) = deref(doc, item) else {
            catalog.findings.push(skip(path, "its path item is an external reference"));
            continue;
        };
        for method in METHODS {
            let Some(op) = item.get(method) else { continue };
            match operation(doc, path, method, item, op, &auth_params) {
                Ok(mut tool) => {
                    tool.name = unique(&tool.name, &mut names);
                    if let Some(id) = op.get("operationId").and_then(Value::as_str) {
                        by_operation.entry(id.to_string()).or_insert_with(|| tool.name.clone());
                    }
                    catalog.tools.push(tool);
                }
                Err(why) => catalog.findings.push(skip(&format!("{} {path}", method.to_uppercase()), &why)),
            }
        }
    }
    if catalog.tools.is_empty() {
        return Err(CompileError::Empty);
    }
    for tool in &mut catalog.tools {
        settle(tool, &by_operation);
        tool.seal();
    }
    Ok(catalog)
}

/// Resolves a declared effect against the rest of the document, then sets the tool's risk.
///
/// The declaration is a claim. It can raise the risk on its own. Where it would lower the
/// risk, the tool keeps the risk its method implies and the reviewer is told.
fn settle(tool: &mut Tool, by_operation: &HashMap<String, String>) {
    let Some(mut effect) = tool.effect.take() else { return };
    if let Some(undo) = &mut effect.undo {
        match by_operation.get(&undo.operation_id) {
            Some(name) if *name != tool.name => undo.tool = Some(name.clone()),
            found => {
                let why = if found.is_some() { "is this operation itself" } else { "is not defined in this document" };
                tool.findings.push(Finding::new(
                    Severity::Warning,
                    "effect_undo_missing",
                    format!(
                        "The declared undo names operation \"{}\", which {why}. The effect counts as one that cannot be undone.",
                        undo.operation_id
                    ),
                ));
                effect = effect.without_undo();
            }
        }
    }
    if let Some(p) = &effect.preview
        && tool.input_schema.pointer("/properties").and_then(|props| props.get(&p.parameter)).is_none()
    {
        tool.findings.push(Finding::new(
            Severity::Warning,
            "effect_preview_missing",
            format!(
                "The declared preview names parameter \"{}\", which this operation does not take. The preview is ignored.",
                p.parameter
            ),
        ));
        effect.preview = None;
    }
    if let Some(p) = &effect.preview {
        tool.findings.push(Finding::new(
            Severity::Info,
            "effect_preview_claim",
            format!(
                "The definition declares that a call with \"{}\" set to {} is only a preview and changes nothing. That is a claim: \
                 such a call is treated like the real one, and confirmed like it, until a reviewer accepts the declaration.",
                p.parameter, p.value
            ),
        ));
    }
    // A declaration can stop retries. It cannot start them.
    tool.idempotent &= effect.idempotent;
    let (inferred, declared) = (tool.risk, effect.risk());
    if declared > inferred {
        tool.findings.push(Finding::new(
            Severity::Info,
            "effect_raises_risk",
            format!(
                "The definition declares that this operation {}. Risk raised from {} to {}.",
                effect.summary(),
                inferred.as_str(),
                declared.as_str()
            ),
        ));
        tool.risk = declared;
    } else if declared < inferred {
        tool.findings.push(Finding::new(
            Severity::Info,
            "effect_claims_lower",
            format!(
                "The definition declares that this operation {}, which would make it {}. It stays {} until a reviewer accepts that.",
                effect.summary(),
                declared.as_str(),
                inferred.as_str()
            ),
        ));
    }
    tool.effect = Some(effect);
}

fn skip(what: &str, why: &str) -> Finding {
    Finding::new(Severity::Warning, "skipped", format!("Skipped {what}: {why}."))
}

fn operation(doc: &Value, path: &str, method: &str, item: &Value, op: &Value, auth_params: &HashSet<String>) -> Result<Tool, String> {
    let method = method.to_uppercase();
    let text = |k: &str| op.get(k).and_then(Value::as_str).unwrap_or_default();
    let mut findings = vec![];
    let mut props = Map::new();
    let mut required: Vec<Value> = vec![];
    let mut bindings = vec![];
    let mut unresolved = vec![];

    if !path.starts_with('/') || path.split('/').any(|s| s == "." || s == "..") {
        return Err("its path is not a plain absolute path".into());
    }

    // Operation parameters override path-level ones with the same name and location.
    let mut params: Vec<&Value> = vec![];
    for source in [op, item] {
        for p in source.get("parameters").and_then(Value::as_array).into_iter().flatten() {
            let p = deref(doc, p).ok_or("a parameter reference cannot be resolved")?;
            let key = |x: &Value| (x.get("name").cloned(), x.get("in").cloned());
            if !params.iter().any(|x| key(x) == key(p)) {
                params.push(p);
            }
        }
    }
    for p in params {
        let wire = p.get("name").and_then(Value::as_str).ok_or("a parameter has no name")?;
        let is_required = p.get("required").and_then(Value::as_bool).unwrap_or(false);
        let location = match p.get("in").and_then(Value::as_str) {
            Some("path") => Location::Path,
            Some("query") => Location::Query,
            Some("header") => Location::Header,
            Some(other) => {
                if is_required && !auth_params.contains(&wire.to_lowercase()) {
                    return Err(format!("it needs a {other} parameter, which is not supported"));
                }
                continue;
            }
            None => return Err("a parameter has no location".into()),
        };
        let lower = wire.to_lowercase();
        if location != Location::Path && auth_params.contains(&lower) {
            continue; // The gateway supplies credentials; the model never sees them.
        }
        if location == Location::Header
            && (matches!(
                lower.as_str(),
                "authorization"
                    | "accept"
                    | "content-type"
                    | "cookie"
                    | "host"
                    | "content-length"
                    | "connection"
                    | "transfer-encoding"
                    | "forwarded"
            ) || lower.starts_with("x-forwarded-")
                || lower.starts_with("proxy-"))
        {
            continue;
        }
        let json_content = p.pointer("/content/application~1json/schema");
        let raw = p.get("schema").or(json_content).cloned().unwrap_or(json!({}));
        let (mut s, u) = schema::convert(doc, &raw, Direction::Request);
        unresolved.extend(u);
        if let (Some(d), Value::Object(o)) = (p.get("description").and_then(Value::as_str), &mut s) {
            o.insert("description".into(), analyze::clean(d).into());
        }
        lift_defs(&mut s, &mut props);
        let arg = arg_name(wire, location, &props);
        if is_required || location == Location::Path {
            required.push(arg.clone().into());
        }
        let style = if json_content.is_some() {
            "json"
        } else {
            p.get("style").and_then(Value::as_str).unwrap_or(if location == Location::Query { "form" } else { "simple" })
        };
        let explode = p.get("explode").and_then(Value::as_bool).unwrap_or(style == "form");
        props.insert(arg.clone(), s);
        bindings.push(ParamBinding { arg, wire: wire.into(), location, style: style.into(), explode });
    }
    for seg in placeholders(path) {
        if !bindings.iter().any(|b| b.location == Location::Path && b.wire == seg) {
            return Err(format!("the path uses {{{seg}}} but no parameter defines it"));
        }
    }

    let mut body = None;
    if let Some(rb) = op.get("requestBody") {
        let rb = deref(doc, rb).ok_or("its request body reference cannot be resolved")?;
        let is_required = rb.get("required").and_then(Value::as_bool).unwrap_or(false);
        let content = rb.get("content").and_then(Value::as_object);
        match content.and_then(pick_body) {
            Some((ct, media)) => {
                let raw = media.get("schema").cloned().unwrap_or(json!({}));
                let (mut s, u) = schema::convert(doc, &raw, Direction::Request);
                unresolved.extend(u);
                if let (Some(d), Value::Object(o)) = (rb.get("description").and_then(Value::as_str), &mut s) {
                    o.entry("description").or_insert(analyze::clean(d).into());
                }
                lift_defs(&mut s, &mut props);
                // A parameter called "body" would collide with the request body.
                let arg = if props.contains_key("body") {
                    return Err("a parameter named body collides with the request body".into());
                } else {
                    "body".to_string()
                };
                props.insert(arg.clone(), s);
                if is_required {
                    required.push(arg.into());
                }
                body = Some(ct);
            }
            None if is_required => {
                let types: Vec<_> = content.map(|c| c.keys().cloned().collect()).unwrap_or_default();
                return Err(format!("its request body type is not supported ({})", types.join(", ")));
            }
            None => {}
        }
    }

    let output = response_schema(doc, op).map(|raw| {
        let (s, u) = schema::convert(doc, raw, Direction::Response);
        unresolved.extend(u);
        s
    });

    let mut input = Map::new();
    input.insert("type".into(), "object".into());
    let defs = props.remove("$defs");
    input.insert("properties".into(), Value::Object(props));
    if !required.is_empty() {
        input.insert("required".into(), Value::Array(required));
    }
    input.insert("additionalProperties".into(), false.into());
    if let Some(d) = defs {
        input.insert("$defs".into(), d);
    }
    let mut input = Value::Object(input);

    unresolved.sort();
    unresolved.dedup();
    if !unresolved.is_empty() {
        findings.push(Finding::new(Severity::Warning, "unresolved_ref", format!("References not followed: {}.", unresolved.join(", "))));
    }

    let op_id = text("operationId");
    if op_id.is_empty() {
        findings.push(Finding::new(Severity::Info, "no_operation_id", "The name was derived from the path."));
    }
    let (summary, long) = (text("summary"), text("description"));
    let raw_description = match (summary.is_empty(), long.is_empty()) {
        (false, false) if !long.starts_with(summary) => format!("{}. {long}", summary.trim_end_matches('.')),
        (false, true) => summary.to_string(),
        _ => long.to_string(),
    };
    let out_ref = output.clone().unwrap_or(Value::Null);
    findings.extend(analyze::injection(&[
        ("description", &Value::String(raw_description.clone())),
        ("input schema", &input),
        // The output schema is for reviewers. Models never see it.
    ]));
    // Hidden characters are reported above, then removed so they never reach a model.
    clean_strings(&mut input);
    let output = output.map(|mut o| {
        clean_strings(&mut o);
        o
    });
    let risk = analyze::risk(&method, path, op_id, &mut findings);
    let effect = match op.get(effect::EXTENSION).map(|decl| effect::parse(decl, &method)) {
        Some(Ok(e)) => {
            findings.extend(e.check(&method));
            Some(e)
        }
        Some(Err(why)) => {
            findings.push(Finding::new(Severity::Warning, "effect_invalid", format!("The x-effect declaration was ignored: {why}.")));
            None
        }
        None => None,
    };
    let mut sensitive = analyze::sensitive(&input, "input");
    sensitive.extend(analyze::sensitive(&out_ref, "output"));

    let mut tool = Tool {
        name: name_for(op_id, &method, path),
        title: analyze::clean(if summary.is_empty() { op_id } else { summary }),
        description: truncate(&analyze::clean(&raw_description), MAX_DESCRIPTION),
        input_schema: input,
        output_schema: output,
        risk,
        idempotent: matches!(method.as_str(), "GET" | "HEAD" | "PUT" | "DELETE" | "QUERY") && risk != Risk::Write || method == "PUT",
        deprecated: op.get("deprecated").and_then(Value::as_bool).unwrap_or(false),
        tags: op.get("tags").and_then(Value::as_array).into_iter().flatten().filter_map(Value::as_str).map(analyze::clean).collect(),
        binding: Binding::Http { method, path: path.into(), params: bindings, body },
        sensitive,
        findings,
        effect,
        declared: None,
        quality: 0,
        est_tokens: 0,
        hash: String::new(),
    };
    if tool.title.is_empty() {
        tool.title = tool.name.clone();
    }
    analyze::quality(&mut tool);
    Ok(tool)
}

pub fn clean_strings(v: &mut Value) {
    match v {
        Value::String(s) if analyze::has_hidden(s) => *s = analyze::clean(s),
        Value::Array(a) => a.iter_mut().for_each(clean_strings),
        Value::Object(m) => m.values_mut().for_each(clean_strings),
        _ => {}
    }
}

/// `$defs` must sit at the root of the input schema for `#/$defs/...` to resolve.
fn lift_defs(s: &mut Value, props: &mut Map<String, Value>) {
    if let Some(Value::Object(d)) = s.as_object_mut().and_then(|o| o.remove("$defs")) {
        let all = props.entry("$defs").or_insert_with(|| json!({}));
        if let Value::Object(all) = all {
            all.extend(d);
        }
    }
}

pub fn placeholders(path: &str) -> Vec<&str> {
    path.split('{').skip(1).filter_map(|s| s.split_once('}').map(|x| x.0)).collect()
}

fn arg_name(wire: &str, location: Location, props: &Map<String, Value>) -> String {
    let base: String = wire.chars().map(|c| if c.is_ascii_alphanumeric() || matches!(c, '_' | '-') { c } else { '_' }).collect();
    let base = base.trim_matches('_').to_string();
    let base = if base.is_empty() { "param".into() } else { base };
    if !props.contains_key(&base) && base != "$defs" {
        return base;
    }
    let suffix = match location {
        Location::Path => "path",
        Location::Query => "query",
        Location::Header => "header",
    };
    let mut name = format!("{base}_{suffix}");
    while props.contains_key(&name) {
        name.push('_');
    }
    name
}

fn pick_body(content: &Map<String, Value>) -> Option<(String, &Value)> {
    let base = |k: &str| k.split(';').next().unwrap_or_default().trim().to_lowercase();
    let find = |f: &dyn Fn(&str) -> bool| content.iter().find(|(k, _)| f(&base(k))).map(|(k, v)| (base(k), v));
    find(&|k| k == "application/json")
        .or_else(|| find(&|k| k.ends_with("+json")))
        .or_else(|| find(&|k| k == "*/*").map(|(_, v)| ("application/json".to_string(), v)))
        .or_else(|| find(&|k| k == "application/x-www-form-urlencoded"))
        .or_else(|| find(&|k| k == "text/plain"))
}

fn response_schema<'a>(doc: &'a Value, op: &'a Value) -> Option<&'a Value> {
    let responses = op.get("responses")?.as_object()?;
    let pick = responses.iter().find(|(k, _)| k.starts_with('2')).or_else(|| responses.iter().find(|(k, _)| *k == "default"))?.1;
    let content = deref(doc, pick)?.get("content")?.as_object()?;
    content.iter().find(|(k, _)| k.contains("json"))?.1.get("schema")
}

fn name_for(op_id: &str, method: &str, path: &str) -> String {
    let slug = |s: &str| {
        let mut out = String::new();
        for c in s.chars() {
            if c.is_ascii_alphanumeric() || c == '-' {
                out.push(c);
            } else if !out.ends_with('_') {
                out.push('_');
            }
        }
        out.trim_matches('_').to_string()
    };
    let mut name = slug(op_id);
    // FastAPI appends the path and method: get_user_api_v1_users__user_id__get.
    let tail = slug(&format!("{path}_{}", method.to_lowercase()));
    if let Some(short) = name.strip_suffix(&tail).map(|s| s.trim_end_matches('_'))
        && !short.is_empty()
    {
        name = short.to_string();
    }
    if name.is_empty() {
        let by: String = path
            .split('/')
            .filter(|s| !s.is_empty())
            .map(|s| s.strip_prefix('{').map_or(s.to_string(), |p| format!("by_{p}")))
            .collect::<Vec<_>>()
            .join("_");
        name = slug(&format!("{}_{by}", method.to_lowercase()));
    }
    shorten(&name, MAX_NAME)
}

/// Shortens a name but keeps it distinct by ending it with a hash of the original.
pub fn shorten(name: &str, max: usize) -> String {
    if name.len() <= max {
        return name.to_string();
    }
    use sha2::{Digest, Sha256};
    let h = hex(&Sha256::digest(name.as_bytes()));
    format!("{}_{}", name[..max - 7].trim_end_matches('_'), &h[..6])
}

fn unique(name: &str, seen: &mut HashSet<String>) -> String {
    let mut candidate = name.to_string();
    let mut n = 2;
    while !seen.insert(candidate.clone()) {
        let suffix = format!("_{n}");
        candidate = format!("{}{suffix}", &name[..name.len().min(MAX_NAME - suffix.len())]);
        n += 1;
    }
    candidate
}

fn truncate(s: &str, max: usize) -> String {
    match s.char_indices().nth(max) {
        Some((i, _)) => format!("{}…", &s[..i]),
        None => s.to_string(),
    }
}

fn servers(doc: &Value) -> Vec<String> {
    doc.get("servers")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|s| {
            let mut url = s.get("url")?.as_str()?.to_string();
            for (k, v) in s.get("variables").and_then(Value::as_object).into_iter().flatten() {
                url = url.replace(&format!("{{{k}}}"), v.get("default").and_then(Value::as_str).unwrap_or_default());
            }
            Some(url.trim_end_matches('/').to_string())
        })
        .collect()
}

fn auth(doc: &Value) -> Vec<AuthHint> {
    let schemes = doc.pointer("/components/securitySchemes").and_then(Value::as_object);
    schemes
        .into_iter()
        .flatten()
        .filter_map(|(name, s)| {
            let s = deref(doc, s)?;
            let get = |k: &str| s.get(k).and_then(Value::as_str).unwrap_or_default();
            let (kind, param) = match (get("type"), get("scheme").to_lowercase().as_str(), get("in")) {
                ("http", "basic", _) => ("basic", None),
                ("http", _, _) => ("bearer", None),
                ("oauth2" | "openIdConnect", _, _) => ("oauth2", None),
                ("apiKey", _, "header") => ("api_key_header", Some(get("name").to_string())),
                ("apiKey", _, "query") => ("api_key_query", Some(get("name").to_string())),
                _ => return None,
            };
            Some(AuthHint { name: name.clone(), kind: kind.into(), param })
        })
        .collect()
}
