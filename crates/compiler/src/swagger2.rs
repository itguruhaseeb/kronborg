//! Upgrades Swagger 2.0 to the OpenAPI 3 shape the compiler reads.

use serde_json::{Map, Value, json};

pub fn upgrade(doc: &Value) -> Value {
    let str_at = |k: &str| doc.get(k).and_then(Value::as_str);
    let list = |v: &Value, k: &str| -> Option<Vec<String>> {
        Some(v.get(k)?.as_array()?.iter().filter_map(|x| x.as_str().map(String::from)).collect())
    };
    let mut out = json!({
        "openapi": "3.0.3",
        "info": doc.get("info").cloned().unwrap_or(json!({})),
        "components": {
            "schemas": doc.get("definitions").cloned().unwrap_or(json!({})),
            "parameters": doc.get("parameters").cloned().unwrap_or(json!({})),
            "responses": doc.get("responses").cloned().unwrap_or(json!({})),
            "securitySchemes": security(doc),
        },
        "paths": {},
    });
    if let Some(host) = str_at("host") {
        let schemes = list(doc, "schemes").unwrap_or_default();
        let scheme = if schemes.is_empty() || schemes.iter().any(|s| s == "https") { "https" } else { &schemes[0] };
        out["servers"] = json!([{ "url": format!("{scheme}://{host}{}", str_at("basePath").unwrap_or("")) }]);
    }
    let global = list(doc, "consumes").unwrap_or_default();
    let mut paths = Map::new();
    for (path, item) in doc.get("paths").and_then(Value::as_object).into_iter().flatten() {
        let mut new_item = Map::new();
        let shared = item.get("parameters").and_then(Value::as_array).cloned().unwrap_or_default();
        for (method, op) in item.as_object().into_iter().flatten() {
            if method == "parameters" || !op.is_object() {
                continue;
            }
            let consumes = list(op, "consumes").unwrap_or_else(|| global.clone());
            new_item.insert(method.clone(), operation(doc, op, &shared, &consumes));
        }
        paths.insert(path.clone(), Value::Object(new_item));
    }
    out["paths"] = Value::Object(paths);
    rewrite_refs(&mut out);
    out
}

fn operation(doc: &Value, op: &Value, shared: &[Value], consumes: &[String]) -> Value {
    let mut new = op.as_object().cloned().unwrap_or_default();
    let own = op.get("parameters").and_then(Value::as_array).cloned().unwrap_or_default();
    let (mut params, mut form, mut required) = (vec![], Map::new(), vec![]);
    let mut has_file = false;
    for raw in own.iter().chain(shared) {
        let p = crate::schema::deref(doc, raw).unwrap_or(raw);
        let name = p.get("name").and_then(Value::as_str).unwrap_or_default();
        match p.get("in").and_then(Value::as_str) {
            Some("body") => {
                new.insert(
                    "requestBody".into(),
                    json!({
                        "required": p.get("required").cloned().unwrap_or(false.into()),
                        "description": p.get("description").cloned().unwrap_or("".into()),
                        "content": { "application/json": { "schema": p.get("schema").cloned().unwrap_or(json!({})) } },
                    }),
                );
            }
            Some("formData") => {
                has_file |= p.get("type").and_then(Value::as_str) == Some("file");
                if p.get("required").and_then(Value::as_bool) == Some(true) {
                    required.push(Value::from(name));
                }
                form.insert(name.into(), p.clone());
            }
            _ => {
                let mut np = json!({ "name": name, "in": p.get("in"), "schema": p });
                for k in ["required", "description"] {
                    if let Some(v) = p.get(k) {
                        np[k] = v.clone();
                    }
                }
                // `required` on a parameter is a boolean; inside a schema it would be a list.
                if let Some(s) = np["schema"].as_object_mut() {
                    s.remove("required");
                }
                if p.get("type").and_then(Value::as_str) == Some("array") {
                    let (style, explode) = match p.get("collectionFormat").and_then(Value::as_str) {
                        Some("multi") => ("form", true),
                        Some("pipes") => ("pipeDelimited", false),
                        Some("ssv") => ("spaceDelimited", false),
                        _ if np["in"] == "query" => ("form", false),
                        _ => ("simple", false),
                    };
                    np["style"] = style.into();
                    np["explode"] = explode.into();
                }
                params.push(np);
            }
        }
    }
    if !form.is_empty() {
        for v in form.values_mut() {
            if let Some(o) = v.as_object_mut() {
                o.remove("required");
            }
        }
        let ct = if has_file || consumes.iter().any(|c| c == "multipart/form-data") && consumes.len() == 1 {
            "multipart/form-data"
        } else {
            "application/x-www-form-urlencoded"
        };
        new.insert(
            "requestBody".into(),
            json!({ "required": !required.is_empty(), "content": { ct: { "schema":
                { "type": "object", "properties": form, "required": required } } } }),
        );
    }
    new.insert("parameters".into(), Value::Array(params));
    if let Some(Value::Object(rs)) = new.get_mut("responses") {
        for r in rs.values_mut() {
            if let Some(s) = r.as_object_mut().and_then(|r| r.remove("schema")) {
                r["content"] = json!({ "application/json": { "schema": s } });
            }
        }
    }
    Value::Object(new)
}

fn security(doc: &Value) -> Value {
    let mut out = doc.get("securityDefinitions").cloned().unwrap_or(json!({}));
    for (_, s) in out.as_object_mut().into_iter().flatten() {
        if s.get("type").and_then(Value::as_str) == Some("basic") {
            *s = json!({ "type": "http", "scheme": "basic" });
        }
    }
    out
}

fn rewrite_refs(v: &mut Value) {
    match v {
        Value::Object(m) => {
            if let Some(Value::String(r)) = m.get_mut("$ref") {
                for (from, to) in [
                    ("#/definitions/", "#/components/schemas/"),
                    ("#/parameters/", "#/components/parameters/"),
                    ("#/responses/", "#/components/responses/"),
                ] {
                    if let Some(rest) = r.strip_prefix(from) {
                        *r = format!("{to}{rest}");
                        break;
                    }
                }
            }
            m.values_mut().for_each(rewrite_refs);
        }
        Value::Array(a) => a.iter_mut().for_each(rewrite_refs),
        _ => {}
    }
}
