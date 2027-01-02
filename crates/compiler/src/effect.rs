//! Operation Effects: what an operation does, as its API description declares it.
//!
//! This is the reference implementation of the `x-effect` OpenAPI extension,
//! version 0.1. The specification is in `standards/operation-effects.md` and the
//! test vectors in `standards/vectors/effects.json` run against this module.
//!
//! A declaration is a claim by whoever wrote the document. Everything here is
//! pure: it reads a declaration, checks it and projects it. Deciding how far to
//! believe it is the caller's job.

use crate::model::{Finding, Risk, Severity};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};

/// The key on an OpenAPI Operation Object.
pub const EXTENSION: &str = "x-effect";
/// The key under a tool's `_meta` that carries the declaration to MCP clients.
pub const META_KEY: &str = "io.github.itguruhaseeb/effect";
/// Registered values of `external`. Anything else must start with `x-`.
pub const EXTERNAL: &[&str] = &["access", "execution", "message", "payment", "physical", "publication"];

/// What a successful call does to the state the API owns.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum State {
    /// Nothing observable changes.
    None,
    /// New state is created. Nothing that existed is altered.
    Add,
    /// Existing state is altered.
    Change,
    /// Existing state is deleted or made unavailable.
    Remove,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum UndoKind {
    /// Afterwards the state is what it was. Nothing is lost.
    Restore,
    /// A further operation reaches an acceptable state, but a trace remains.
    Compensate,
}

/// The operation of the same API that takes the effect back.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Undo {
    pub by: UndoKind,
    #[serde(rename = "operationId")]
    pub operation_id: String,
    /// ISO 8601 duration for which the undo stays possible.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub within: Option<String>,
    /// The tool compiled from that operation. Filled in by the compiler, not part of a declaration.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tool: Option<String>,
}

/// How much one call can touch.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Scope {
    One,
    Many,
    All,
}

/// A form of the call that shows what would happen without doing it.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Preview {
    pub parameter: String,
    pub value: Value,
}

/// A declaration in normal form: defaults filled in, `external` sorted.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Effect {
    pub state: State,
    pub idempotent: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub undo: Option<Undo>,
    #[serde(default)]
    pub external: Vec<String>,
    pub scope: Scope,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub preview: Option<Preview>,
}

/// How far the effect can be taken back. Ordered from least to most final.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Class {
    Read,
    Reversible,
    Compensable,
    Irreversible,
}

impl Class {
    pub fn as_str(self) -> &'static str {
        match self {
            Class::Read => "read",
            Class::Reversible => "reversible",
            Class::Compensable => "compensable",
            Class::Irreversible => "irreversible",
        }
    }
}

/// The four MCP tool annotation hints.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Hints {
    pub read_only: bool,
    pub destructive: bool,
    pub idempotent: bool,
    pub open_world: bool,
}

/// RFC 9110 section 9.2.1, plus QUERY.
pub fn safe_method(method: &str) -> bool {
    matches!(method, "GET" | "HEAD" | "OPTIONS" | "TRACE" | "QUERY")
}

/// RFC 9110 section 9.2.2.
pub fn idempotent_method(method: &str) -> bool {
    safe_method(method) || matches!(method, "PUT" | "DELETE")
}

/// Reads a declaration. An error means the declaration counts as absent.
pub fn parse(decl: &Value, method: &str) -> Result<Effect, String> {
    let method = method.to_ascii_uppercase();
    let empty = Map::new();
    let (state, obj) = match decl {
        Value::String(s) => (state(s)?, &empty),
        Value::Object(m) => {
            let s = m.get("state").ok_or("\"state\" is required")?;
            (state(s.as_str().ok_or("\"state\" must be a string")?)?, m)
        }
        _ => return Err("the value must be a string or an object".into()),
    };
    if let Some(k) = obj.keys().find(|k| {
        !matches!(k.as_str(), "state" | "idempotent" | "undo" | "external" | "scope" | "preview" | "description") && !k.starts_with("x-")
    }) {
        return Err(format!("unknown member \"{k}\""));
    }
    if obj.get("description").is_some_and(|d| !d.is_string()) {
        return Err("\"description\" must be a string".into());
    }
    let mut external = vec![];
    match obj.get("external") {
        None => {}
        Some(Value::Array(a)) => {
            for v in a {
                let s = v.as_str().ok_or("\"external\" must be a list of strings")?;
                if !EXTERNAL.contains(&s) && !(s.starts_with("x-") && s.len() > 2) {
                    return Err(format!("\"{s}\" is not a registered external effect and does not start with \"x-\""));
                }
                external.push(s.to_string());
            }
        }
        Some(_) => return Err("\"external\" must be a list of strings".into()),
    }
    external.sort_unstable();
    external.dedup();
    let scope = match obj.get("scope").map(Value::as_str) {
        None | Some(Some("one")) => Scope::One,
        Some(Some("many")) => Scope::Many,
        Some(Some("all")) => Scope::All,
        Some(_) => return Err("\"scope\" must be one, many or all".into()),
    };
    let none = state == State::None && external.is_empty();
    let idempotent = match obj.get("idempotent") {
        // Repeating a call that changes nothing changes nothing.
        None => none || idempotent_method(&method),
        Some(Value::Bool(false)) if none => return Err("\"idempotent\" is false, but the operation is declared to change nothing".into()),
        Some(Value::Bool(b)) => *b,
        Some(_) => return Err("\"idempotent\" must be true or false".into()),
    };
    let undo = match obj.get("undo") {
        None => None,
        Some(Value::Object(u)) => {
            if none {
                return Err("\"undo\" is given, but the operation is declared to change nothing".into());
            }
            if let Some(k) = u.keys().find(|k| !matches!(k.as_str(), "by" | "operationId" | "within") && !k.starts_with("x-")) {
                return Err(format!("unknown member \"{k}\" in \"undo\""));
            }
            let by = match u.get("by").and_then(Value::as_str) {
                Some("restore") => UndoKind::Restore,
                Some("compensate") => UndoKind::Compensate,
                _ => return Err("\"undo.by\" must be restore or compensate".into()),
            };
            let operation_id = match u.get("operationId").and_then(Value::as_str) {
                Some(s) if !s.is_empty() => s.to_string(),
                _ => return Err("\"undo.operationId\" must name an operation".into()),
            };
            let within = match u.get("within") {
                None => None,
                Some(Value::String(d)) if duration(d) => Some(d.clone()),
                Some(_) => return Err("\"undo.within\" must be an ISO 8601 duration such as P30D or PT1H".into()),
            };
            Some(Undo { by, operation_id, within, tool: None })
        }
        Some(_) => return Err("\"undo\" must be an object".into()),
    };
    let preview = match obj.get("preview") {
        None => None,
        Some(Value::Object(p)) => {
            if none {
                return Err("\"preview\" is given, but the operation is declared to change nothing".into());
            }
            if let Some(k) = p.keys().find(|k| !matches!(k.as_str(), "parameter" | "value") && !k.starts_with("x-")) {
                return Err(format!("unknown member \"{k}\" in \"preview\""));
            }
            let parameter = match p.get("parameter").and_then(Value::as_str) {
                Some(s) if !s.is_empty() => s.to_string(),
                _ => return Err("\"preview.parameter\" must name a parameter".into()),
            };
            Some(Preview { parameter, value: p.get("value").cloned().unwrap_or(Value::Bool(true)) })
        }
        Some(_) => return Err("\"preview\" must be an object".into()),
    };
    Ok(Effect { state, idempotent, undo, external, scope, preview })
}

fn state(s: &str) -> Result<State, String> {
    Ok(match s {
        "none" => State::None,
        "add" => State::Add,
        "change" => State::Change,
        "remove" => State::Remove,
        other => return Err(format!("\"{other}\" is not a state; use none, add, change or remove")),
    })
}

/// `PnYnMnWnDTnHnMnS` with at least one component, each a whole number.
pub fn duration(s: &str) -> bool {
    let Some(rest) = s.strip_prefix('P') else { return false };
    let (date, time) = match rest.split_once('T') {
        Some((d, t)) if !t.is_empty() => (d, t),
        Some(_) => return false,
        None => (rest, ""),
    };
    fn part(s: &str, units: &str) -> Option<usize> {
        let (mut at, mut digits, mut found) = (0, 0, 0);
        for c in s.chars() {
            if c.is_ascii_digit() {
                digits += 1;
            } else {
                let i = units[at..].find(c)? + at;
                if digits == 0 {
                    return None;
                }
                (at, digits, found) = (i + 1, 0, found + 1);
            }
        }
        (digits == 0).then_some(found)
    }
    matches!((part(date, "YMWD"), part(time, "HMS")), (Some(a), Some(b)) if a + b > 0)
}

/// A valid duration in words, for people: `P7D` is "7 days", `P1DT12H` is "1 day and 12 hours".
pub fn spoken(s: &str) -> String {
    let (date, time) = s[1..].split_once('T').unwrap_or((&s[1..], ""));
    let mut parts = Vec::new();
    for (text, units) in [
        (date, [('Y', "year"), ('M', "month"), ('W', "week"), ('D', "day")].as_slice()),
        (time, &[('H', "hour"), ('M', "minute"), ('S', "second")]),
    ] {
        let mut digits = String::new();
        for c in text.chars() {
            if c.is_ascii_digit() {
                digits.push(c);
            } else if let Some((_, unit)) = units.iter().find(|(u, _)| *u == c) {
                let n = digits.trim_start_matches('0');
                let n = if n.is_empty() { "0" } else { n };
                parts.push(format!("{n} {unit}{}", if n == "1" { "" } else { "s" }));
                digits.clear();
            }
        }
    }
    match parts.split_last() {
        Some((last, rest)) if !rest.is_empty() => format!("{} and {last}", rest.join(", ")),
        _ => parts.concat(),
    }
}

impl Effect {
    pub fn class(&self) -> Class {
        if self.state == State::None && self.external.is_empty() {
            return Class::Read;
        }
        match &self.undo {
            // An effect that has left the API cannot be restored, only compensated.
            Some(u) if u.by == UndoKind::Restore && self.external.is_empty() => Class::Reversible,
            Some(_) => Class::Compensable,
            None => Class::Irreversible,
        }
    }

    /// Only adds state inside the API: nothing that existed is touched and nothing leaves.
    fn additive(&self) -> bool {
        self.state == State::Add && self.external.is_empty()
    }

    /// The projection onto MCP tool annotations. It never understates the declaration.
    pub fn hints(&self) -> Hints {
        let class = self.class();
        Hints {
            read_only: class == Class::Read,
            destructive: class >= Class::Compensable && !self.additive(),
            idempotent: self.idempotent,
            open_world: !self.external.is_empty(),
        }
    }

    /// Whether a client that follows `x-openai-isConsequential` should ask first.
    pub fn consequential(&self) -> bool {
        self.class() != Class::Read
    }

    /// This gateway's policy level for the declared effect. Not part of the standard.
    pub fn risk(&self) -> Risk {
        match self.class() {
            Class::Read => Risk::Read,
            Class::Irreversible if !self.additive() => Risk::Destructive,
            _ => Risk::Write,
        }
    }

    /// The same declaration when the undo operation is out of the actor's reach.
    pub fn without_undo(&self) -> Effect {
        Effect { undo: None, ..self.clone() }
    }

    /// Whether these arguments ask for the preview form.
    pub fn is_preview(&self, args: &Map<String, Value>) -> bool {
        self.preview.as_ref().is_some_and(|p| args.get(&p.parameter) == Some(&p.value))
    }

    /// Contradictions between the declaration and the HTTP method.
    pub fn check(&self, method: &str) -> Vec<Finding> {
        let mut out = vec![];
        let class = self.class();
        if safe_method(method) && class != Class::Read {
            out.push(Finding::new(
                Severity::Warning,
                "effect_unsafe_method",
                format!(
                    "This {method} is declared to have an effect ({}). Caches, crawlers and agents treat {method} as safe to repeat.",
                    class.as_str()
                ),
            ));
        }
        if method == "DELETE" && class == Class::Read {
            out.push(Finding::new(Severity::Warning, "effect_contradicts_method", "This DELETE is declared to change nothing."));
        }
        if matches!(method, "PUT" | "DELETE") && !self.idempotent {
            out.push(Finding::new(
                Severity::Info,
                "effect_not_idempotent",
                format!("This {method} is declared not idempotent. HTTP expects {method} to be safe to retry."),
            ));
        }
        out
    }

    /// The declaration as MCP clients receive it. `undo_tool` is the tool that undoes it on this server.
    pub fn meta(&self, undo_tool: Option<&str>) -> Value {
        let mut v = json!({
            "class": self.class().as_str(), "state": self.state, "idempotent": self.idempotent,
            "external": self.external, "scope": self.scope,
        });
        if let (Some(u), Some(tool)) = (&self.undo, undo_tool) {
            v["undo"] = json!({ "by": u.by, "tool": tool });
            if let Some(w) = &u.within {
                v["undo"]["within"] = w.as_str().into();
            }
        }
        if let Some(p) = &self.preview {
            v["preview"] = json!({ "argument": p.parameter, "value": p.value });
        }
        v
    }

    /// One line for a reviewer.
    pub fn summary(&self) -> String {
        let mut s = match self.state {
            State::None => "changes nothing",
            State::Add => "adds data",
            State::Change => "changes existing data",
            State::Remove => "removes data",
        }
        .to_string();
        if !self.external.is_empty() {
            s.push_str(&format!(", with effects outside the API ({})", self.external.join(", ")));
        }
        if self.scope != Scope::One {
            s.push_str(if self.scope == Scope::All { ", on everything at once" } else { ", on many items at once" });
        }
        match &self.undo {
            Some(u) => {
                let how = if u.by == UndoKind::Restore { "can be restored" } else { "can be compensated" };
                s.push_str(&format!("; {how} with {}", u.operation_id));
                if let Some(w) = &u.within {
                    s.push_str(&format!(" within {}", spoken(w)));
                }
            }
            None if self.class() != Class::Read => s.push_str("; cannot be undone"),
            None => {}
        }
        s
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn durations() {
        for ok in ["P30D", "PT1H", "P1Y2M3W4DT5H6M7S", "PT15M", "P1W"] {
            assert!(duration(ok), "{ok}");
        }
        for bad in ["", "P", "PT", "30D", "P1.5D", "PD", "P1DT", "P1H", "PT1D", "P1D2Y", "p1d"] {
            assert!(!duration(bad), "{bad}");
        }
        for (d, words) in [
            ("P7D", "7 days"),
            ("PT1H", "1 hour"),
            ("P1Y2M3W4DT5H6M7S", "1 year, 2 months, 3 weeks, 4 days, 5 hours, 6 minutes and 7 seconds"),
            ("P1DT12H", "1 day and 12 hours"),
            ("P01W", "1 week"),
        ] {
            assert_eq!(spoken(d), words);
        }
    }

    #[test]
    fn an_external_effect_cannot_be_restored() {
        let e = parse(&json!({"state":"add","external":["payment"],"undo":{"by":"restore","operationId":"refund"}}), "POST").unwrap();
        assert_eq!(e.class(), Class::Compensable);
    }

    #[test]
    fn the_gateway_asks_before_what_cannot_be_undone() {
        let risk = |v: Value, m: &str| parse(&v, m).unwrap().risk();
        assert_eq!(risk(json!("none"), "POST"), Risk::Read);
        assert_eq!(risk(json!("add"), "POST"), Risk::Write);
        assert_eq!(risk(json!("change"), "PATCH"), Risk::Destructive);
        assert_eq!(risk(json!({"state":"none","external":["message"]}), "POST"), Risk::Destructive);
        assert_eq!(risk(json!({"state":"remove","undo":{"by":"restore","operationId":"restore"}}), "DELETE"), Risk::Write);
    }
}
