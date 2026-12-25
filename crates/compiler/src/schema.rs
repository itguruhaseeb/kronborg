//! Turns OpenAPI schemas into self-contained JSON Schema 2020-12.
//!
//! Non-recursive references are inlined because models read inline schemas more
//! reliably. If inlining grows past a budget, or a reference is recursive, the
//! target moves to `$defs` instead.

use serde_json::{Map, Value, json};
use std::collections::BTreeMap;

const INLINE_NODE_BUDGET: usize = 1_500;
const MAX_DEPTH: usize = 64;

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Direction {
    Request,
    Response,
}

pub struct Resolver<'a> {
    doc: &'a Value,
    direction: Direction,
    inline: bool,
    nodes: usize,
    stack: Vec<String>,
    defs: BTreeMap<String, Value>,
    pub unresolved: Vec<String>,
}

/// Follows local `$ref` chains. External references are never fetched.
pub fn deref<'a>(doc: &'a Value, mut v: &'a Value) -> Option<&'a Value> {
    for _ in 0..16 {
        match v.get("$ref").and_then(Value::as_str) {
            Some(r) => v = doc.pointer(r.strip_prefix('#')?)?,
            None => return Some(v),
        }
    }
    None
}

/// Converts `schema`, returning a standalone schema and any references that could not be resolved.
pub fn convert(doc: &Value, schema: &Value, direction: Direction) -> (Value, Vec<String>) {
    let run = |inline| {
        let mut r = Resolver { doc, direction, inline, nodes: 0, stack: vec![], defs: BTreeMap::new(), unresolved: vec![] };
        let mut out = r.walk(schema, 0);
        let over = inline && r.nodes > INLINE_NODE_BUDGET;
        if !r.defs.is_empty() {
            let defs: Map<String, Value> = std::mem::take(&mut r.defs).into_iter().collect();
            if let Value::Object(m) = &mut out {
                m.insert("$defs".into(), Value::Object(defs));
            }
        }
        (out, r.unresolved, over)
    };
    let (out, unresolved, over) = run(true);
    if over {
        let (out, unresolved, _) = run(false);
        return (out, unresolved);
    }
    (out, unresolved)
}

impl Resolver<'_> {
    fn walk(&mut self, schema: &Value, depth: usize) -> Value {
        self.nodes += 1;
        // Over budget: this pass is thrown away, so stop doing work.
        if depth > MAX_DEPTH || (self.inline && self.nodes > INLINE_NODE_BUDGET) {
            return json!({});
        }
        let Value::Object(m) = schema else {
            return match schema {
                Value::Bool(b) => Value::Bool(*b),
                _ => json!({}),
            };
        };
        if let Some(r) = m.get("$ref").and_then(Value::as_str) {
            return self.reference(r, m, depth);
        }
        let mut out = Map::new();
        for (k, v) in m {
            match k.as_str() {
                "properties" | "patternProperties" | "dependentSchemas" => {
                    if let Value::Object(props) = v {
                        let mut kept = Map::new();
                        for (name, p) in props {
                            if !self.hidden(p) {
                                let w = self.walk(p, depth + 1);
                                kept.insert(name.clone(), w);
                            }
                        }
                        out.insert(k.clone(), Value::Object(kept));
                    }
                }
                "items"
                | "additionalProperties"
                | "not"
                | "if"
                | "then"
                | "else"
                | "contains"
                | "propertyNames"
                | "unevaluatedProperties"
                | "unevaluatedItems" => {
                    let w = self.walk(v, depth + 1);
                    out.insert(k.clone(), w);
                }
                "allOf" | "anyOf" | "oneOf" | "prefixItems" => {
                    if let Value::Array(a) = v {
                        let w = a.iter().map(|x| self.walk(x, depth + 1)).collect();
                        out.insert(k.clone(), Value::Array(w));
                    }
                }
                "type" | "enum" | "const" | "format" | "description" | "title" | "default" | "required" | "minimum" | "maximum"
                | "multipleOf" | "minLength" | "maxLength" | "pattern" | "minItems" | "maxItems" | "uniqueItems" | "minProperties"
                | "maxProperties" | "dependentRequired" | "examples" | "exclusiveMinimum" | "exclusiveMaximum" => {
                    out.insert(k.clone(), v.clone());
                }
                // nullable is handled below. Everything else (xml, discriminator, example,
                // externalDocs, x-*, nested $defs and $id) carries no meaning for a caller.
                _ => {}
            }
        }
        self.fix_required(m, &mut out);
        fix_3_0(m, &mut out);
        Value::Object(out)
    }

    fn reference(&mut self, r: &str, m: &Map<String, Value>, depth: usize) -> Value {
        let doc = self.doc;
        let Some(target) = r.strip_prefix('#').and_then(|p| doc.pointer(p)) else {
            self.unresolved.push(r.to_string());
            return json!({});
        };
        let recursive = self.stack.iter().any(|s| s == r);
        if !recursive && self.inline {
            self.stack.push(r.to_string());
            let mut out = self.walk(target, depth + 1);
            self.stack.pop();
            // OpenAPI 3.1 allows a description next to $ref.
            if let (Some(d), Value::Object(o)) = (m.get("description"), &mut out) {
                o.insert("description".into(), d.clone());
            }
            return out;
        }
        let name = def_name(r);
        if !self.defs.contains_key(&name) {
            self.defs.insert(name.clone(), json!({}));
            let was_inline = std::mem::replace(&mut self.inline, false);
            let body = self.walk(target, 0);
            self.inline = was_inline;
            self.defs.insert(name.clone(), body);
        }
        json!({ "$ref": format!("#/$defs/{name}") })
    }

    fn hidden(&self, prop: &Value) -> bool {
        let p = deref(self.doc, prop).unwrap_or(prop);
        let flag = |k| p.get(k).and_then(Value::as_bool).unwrap_or(false);
        match self.direction {
            Direction::Request => flag("readOnly"),
            Direction::Response => flag("writeOnly"),
        }
    }

    /// A property dropped as readOnly or writeOnly cannot stay required.
    fn fix_required(&self, src: &Map<String, Value>, out: &mut Map<String, Value>) {
        let Some(Value::Array(req)) = src.get("required") else {
            out.remove("required");
            return;
        };
        let props = src.get("properties").and_then(Value::as_object);
        let kept: Vec<Value> = req
            .iter()
            .filter(|r| r.as_str().is_some_and(|n| props.and_then(|p| p.get(n)).is_none_or(|p| !self.hidden(p))))
            .cloned()
            .collect();
        if kept.is_empty() {
            out.remove("required");
        } else {
            out.insert("required".into(), Value::Array(kept));
        }
    }
}

fn def_name(r: &str) -> String {
    let last = r.rsplit('/').next().unwrap_or("schema");
    last.chars().map(|c| if c.is_ascii_alphanumeric() || c == '_' || c == '-' { c } else { '_' }).collect()
}

/// OpenAPI 3.0 dialect differences: `nullable`, and boolean exclusive bounds.
fn fix_3_0(src: &Map<String, Value>, out: &mut Map<String, Value>) {
    if src.get("nullable").and_then(Value::as_bool) == Some(true) {
        match out.get("type").cloned() {
            Some(Value::String(t)) => {
                out.insert("type".into(), json!([t, "null"]));
                if let Some(Value::Array(e)) = out.get_mut("enum")
                    && !e.contains(&Value::Null)
                {
                    e.push(Value::Null);
                }
            }
            None => {
                let inner = Value::Object(std::mem::take(out));
                out.insert("anyOf".into(), json!([inner, { "type": "null" }]));
            }
            _ => {}
        }
    }
    for (flag, bound) in [("exclusiveMinimum", "minimum"), ("exclusiveMaximum", "maximum")] {
        match out.get(flag) {
            Some(Value::Bool(true)) => match out.remove(bound) {
                Some(b) => {
                    out.insert(flag.into(), b);
                }
                None => {
                    out.remove(flag);
                }
            },
            Some(Value::Bool(false)) => {
                out.remove(flag);
            }
            _ => {}
        }
    }
}
