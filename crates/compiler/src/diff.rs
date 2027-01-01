//! Compares two catalogs so a reviewer sees what changed instead of a new document.

use crate::model::*;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ToolChange {
    pub name: String,
    /// Which parts differ: `description`, `input`, `output`, `risk`, `effect`, `binding`, `other`.
    pub fields: Vec<String>,
    /// Reasons an existing caller could fail.
    pub breaking: Vec<String>,
    /// Changes that alter what a call does or what a model is told.
    pub security: Vec<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct CatalogDiff {
    pub added: Vec<String>,
    pub removed: Vec<String>,
    pub changed: Vec<ToolChange>,
    pub unchanged: usize,
}

impl CatalogDiff {
    pub fn is_empty(&self) -> bool {
        self.added.is_empty() && self.removed.is_empty() && self.changed.is_empty()
    }
}

pub fn diff(old: &Catalog, new: &Catalog) -> CatalogDiff {
    let index = |c: &Catalog| c.tools.iter().map(|t| (t.name.clone(), t.clone())).collect::<BTreeMap<_, _>>();
    let (a, b) = (index(old), index(new));
    let mut d = CatalogDiff {
        added: b.keys().filter(|k| !a.contains_key(*k)).cloned().collect(),
        removed: a.keys().filter(|k| !b.contains_key(*k)).cloned().collect(),
        ..Default::default()
    };
    for (name, x) in &a {
        let Some(y) = b.get(name) else { continue };
        if x.hash == y.hash {
            d.unchanged += 1;
        } else {
            d.changed.push(change(x, y));
        }
    }
    d
}

fn change(x: &Tool, y: &Tool) -> ToolChange {
    let mut c = ToolChange { name: x.name.clone(), fields: vec![], breaking: vec![], security: vec![] };
    if x.description != y.description || x.title != y.title {
        c.fields.push("description".into());
        c.security.push("The text a model reads has changed.".into());
    }
    if x.input_schema != y.input_schema {
        c.fields.push("input".into());
        input_changes(&x.input_schema, &y.input_schema, "", &mut c.breaking, 0);
    }
    if x.output_schema != y.output_schema {
        c.fields.push("output".into());
    }
    if x.risk != y.risk {
        c.fields.push("risk".into());
        c.security.push(format!("Risk went from {} to {}.", x.risk.as_str(), y.risk.as_str()));
    }
    if x.effect != y.effect {
        c.fields.push("effect".into());
        let class = |t: &Tool| t.effect.as_ref().map(|e| e.class());
        match (class(x), class(y)) {
            (Some(a), Some(b)) if b < a => {
                c.security.push(format!("The declared effect went from {} to {}, which asks for less caution.", a.as_str(), b.as_str()))
            }
            (Some(a), None) => c.security.push(format!("The definition no longer declares an effect. It was {}.", a.as_str())),
            _ => {}
        }
        let preview = |t: &Tool| t.effect.as_ref().and_then(|e| e.preview.clone());
        if let Some(p) = preview(y).filter(|p| preview(x).as_ref() != Some(p)) {
            c.security.push(format!(
                "The definition now declares a preview: a call with \"{}\" set to {} is said to change nothing. \
                 Once a reviewer accepts that, such a call runs without confirmation.",
                p.parameter, p.value
            ));
        }
    }
    if x.binding != y.binding {
        c.fields.push("binding".into());
        c.security.push("The same tool name now calls a different operation.".into());
    }
    if c.fields.is_empty() {
        c.fields.push("other".into());
    }
    c
}

fn input_changes(a: &Value, b: &Value, path: &str, out: &mut Vec<String>, depth: usize) {
    if depth > 16 {
        return;
    }
    let props = |v: &Value| v.get("properties").and_then(Value::as_object).cloned().unwrap_or_default();
    let required = |v: &Value| -> Vec<String> {
        let r = v.get("required").and_then(Value::as_array).cloned().unwrap_or_default();
        r.iter().filter_map(|x| x.as_str().map(String::from)).collect()
    };
    let at = |n: &str| if path.is_empty() { n.to_string() } else { format!("{path}.{n}") };
    let (pa, pb) = (props(a), props(b));
    for name in required(b) {
        if !required(a).contains(&name) {
            out.push(format!("{} is now required", at(&name)));
        }
    }
    for (name, x) in &pa {
        match pb.get(name) {
            None => out.push(format!("{} was removed", at(name))),
            Some(y) => {
                if x.get("type") != y.get("type") {
                    out.push(format!("{} changed type", at(name)));
                }
                if let (Some(Value::Array(old)), Some(Value::Array(new))) = (x.get("enum"), y.get("enum"))
                    && old.iter().any(|v| !new.contains(v))
                {
                    out.push(format!("{} accepts fewer values", at(name)));
                }
                input_changes(x, y, &at(name), out, depth + 1);
            }
        }
    }
}
