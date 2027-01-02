//! Runs: what one agent did in one piece of work, in the order it happened.
//!
//! A run is nothing stored. It is the audit records of one caller that share a run name, which
//! the agent sent in `X-Kronborg-Run`, or a trace that the agent started. So two agents that use
//! the same name have two runs, and a run holds records of every replica.
//!
//! An approver may read runs and may not read the audit log. So a run is not the records
//! themselves: each step holds the named fields below and nothing else of a record.
use crate::auth::Operator;
use crate::db::AuditRow;
use crate::domain::Role;
use crate::state::App;
use axum::extract::{Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::{Map, Value, json};
use std::collections::BTreeMap;

/// The most calls of a run that one answer shows as steps. A run with more says so.
const STEPS: usize = 2_000;
/// The most calls of one run that are read to count it. A run with more says that its numbers are of these.
const COUNTED: i64 = 50_000;
/// How many of the newest calls the list of runs is made from.
const WINDOW: i64 = 3_000;
/// Calls outside any run that one answer lists for a caller.
const LOOSE: usize = 200;

pub struct Fail(StatusCode, String);

impl Fail {
    pub fn new(status: StatusCode, message: &str) -> Self {
        Self(status, message.into())
    }
}

type Api = Result<Json<Value>, Fail>;

impl IntoResponse for Fail {
    fn into_response(self) -> Response {
        (self.0, Json(json!({ "error": self.1 }))).into_response()
    }
}

impl From<anyhow::Error> for Fail {
    fn from(e: anyhow::Error) -> Self {
        tracing::error!(error = %format!("{e:#}"), "reading runs failed");
        Self(StatusCode::INTERNAL_SERVER_ERROR, "Something went wrong. The gateway log has the details.".into())
    }
}

pub fn router() -> Router<App> {
    Router::new().route("/runs", get(list)).route("/runs/one", get(one)).route("/runs/outside", get(outside))
}

/// The run name an agent gave with a request: at most 64 letters, digits and dashes. Anything
/// else is not a name, and the request then belongs to no named run.
pub fn named(headers: &HeaderMap) -> Option<&str> {
    let v = headers.get("x-kronborg-run")?.to_str().ok()?;
    name_ok(v).then_some(v)
}

fn name_ok(v: &str) -> bool {
    (1..=64).contains(&v.len()) && v.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
}

fn trace_ok(v: &str) -> bool {
    v.len() == 32 && v.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Runs are for the people who look into what an agent did and who decide on what it asks.
fn may_read(op: &Operator) -> Result<(), Fail> {
    if op.has(Role::Auditor) || op.has(Role::Approver) {
        return Ok(());
    }
    Err(Fail(StatusCode::FORBIDDEN, "This needs the auditor or the approver role.".into()))
}

/// Which run a call's record belongs to: the name the agent gave, or else the trace the agent
/// started. A trace that the gateway started for a single call is no run.
pub(crate) fn run_of(detail: &Value) -> Option<(&'static str, &str)> {
    if let Some(name) = detail["run"].as_str().filter(|n| name_ok(n)) {
        return Some(("run", name));
    }
    let trace = detail["trace"].as_str().filter(|t| trace_ok(t))?;
    detail["parent"].is_string().then_some(("trace", trace))
}

/// How the log writes the field that holds a run's id. Ids are letters, digits and dashes, so
/// nothing in one means anything to `LIKE`.
fn pattern(by: &str, id: &str) -> String {
    format!("%\"{by}\":\"{id}\"%")
}

fn copy(into: &mut Map<String, Value>, from: &Value, names: &[&str]) {
    for n in names {
        if !from[*n].is_null() {
            into.insert((*n).into(), from[*n].clone());
        }
    }
}

/// One record as a step of a run. `None` for a record that is no part of what an agent did.
fn step(r: &AuditRow) -> Option<Value> {
    let d = &r.detail;
    let mut s = Map::new();
    s.insert("at".into(), r.at.clone().into());
    s.insert("replica".into(), r.chain.clone().into());
    s.insert("outcome".into(), r.outcome.clone().into());
    let (first, second) = r.target.split_once('/').unwrap_or((r.target.as_str(), ""));
    match (r.kind.as_str(), r.action.as_str()) {
        ("call", _) => {
            s.insert("type".into(), "tool".into());
            s.insert("tool".into(), r.action.clone().into());
            s.insert("server".into(), first.into());
            s.insert("service".into(), second.into());
            copy(
                &mut s,
                d,
                &[
                    "ms",
                    "risk",
                    "effect",
                    "effect_declared_by",
                    "arguments",
                    "confirmed",
                    "preview",
                    "stopped",
                    "status",
                    "trace",
                    "span",
                    "client",
                ],
            );
            // Which request for approval this call made, waited for or ran under, and who decided.
            if d["approval"].is_object() {
                let mut a = Map::new();
                copy(&mut a, &d["approval"], &["id", "by", "by_key_issuer"]);
                s.insert("approval".into(), a.into());
            }
            // The call's arguments are kept for an undo. What became of that is added for the page.
            if let Some(id) = d["undo"]["id"].as_str() {
                s.insert("undo".into(), json!({ "id": id }));
            }
        }
        ("model", _) => {
            s.insert("type".into(), "model".into());
            s.insert("model".into(), r.action.clone().into());
            s.insert("route".into(), first.into());
            s.insert("provider".into(), second.into());
            let names = [
                "ms",
                "ttfb_ms",
                "input_tokens",
                "output_tokens",
                "cached_tokens",
                "estimated",
                "cost_micro",
                "stream",
                "stopped",
                "status",
                "trace",
                "span",
            ];
            copy(&mut s, d, &names);
        }
        ("admin", "approval.approve" | "approval.refuse") | ("system", "approval.expire") => {
            s.insert("type".into(), "approval".into());
            let decision = match r.action.as_str() {
                "approval.approve" => "approved",
                "approval.refuse" => "refused",
                _ => "expired",
            };
            s.insert("decision".into(), decision.into());
            s.insert("tool".into(), second.into());
            s.insert("server".into(), first.into());
            if r.kind == "admin" {
                s.insert("by".into(), r.actor.clone().into());
            }
            copy(&mut s, d, &["note", "by_key_issuer", "was", "requested_at"]);
            if let Some(id) = d["approval"]["id"].as_str() {
                s.insert("approval".into(), json!({ "id": id }));
            }
        }
        ("admin", "agent.pause" | "agent.resume" | "user.pause" | "user.resume" | "gateway.stop" | "gateway.resume") => {
            s.insert("type".into(), "stop".into());
            s.insert("action".into(), r.action.clone().into());
            s.insert("by".into(), r.actor.clone().into());
            copy(&mut s, d, &["reason", "at_upstream"]);
        }
        _ => return None,
    }
    Some(s.into())
}

/// Whether a pause, a resume or a stop was about this caller.
fn concerns(r: &AuditRow, caller: &str) -> bool {
    match r.action.split_once('.').map_or("", |(what, _)| what) {
        "gateway" => true,
        "agent" => caller.strip_prefix("consumer:").or_else(|| caller.strip_prefix("agent:")) == Some(r.target.as_str()),
        // A person's calls carry the short name while one issuer is trusted, and the long one otherwise.
        "user" => r.target == caller || r.target.split_once('#').is_some_and(|(_, name)| caller.strip_prefix("user:") == Some(name)),
        _ => false,
    }
}

#[derive(Default)]
struct Sums {
    tools: i64,
    models: i64,
    refused: i64,
    input_tokens: i64,
    output_tokens: i64,
    cost_micro: i64,
    waiting: BTreeMap<String, bool>,
    /// Requests that a person decided or that ran out. None of them waits, whatever the agent did next.
    decided: std::collections::BTreeSet<String>,
}

impl Sums {
    fn add(&mut self, r: &AuditRow) {
        let d = &r.detail;
        match r.kind.as_str() {
            "call" => {
                // A call that was held has two records, the waiting one and the one that went on.
                let held = matches!(r.outcome.as_str(), "approval_requested" | "waiting_for_approval");
                if let Some(id) = d["approval"]["id"].as_str() {
                    let open = self.waiting.entry(id.to_string()).or_insert(true);
                    *open = *open && held;
                }
                if !held {
                    self.tools += 1;
                }
                if !held && !matches!(r.outcome.as_str(), "ok" | "confirmation_requested") {
                    self.refused += 1;
                }
            }
            "model" => {
                self.models += 1;
                self.input_tokens += d["input_tokens"].as_i64().unwrap_or(0);
                self.output_tokens += d["output_tokens"].as_i64().unwrap_or(0);
                self.cost_micro += d["cost_micro"].as_i64().unwrap_or(0);
                if r.outcome != "ok" {
                    self.refused += 1;
                }
            }
            // A decision or an expiry ends the waiting, also when the agent never called again.
            "admin" | "system" if r.action.starts_with("approval.") => {
                if let Some(id) = r.detail["approval"]["id"].as_str() {
                    self.decided.insert(id.to_string());
                }
            }
            _ => {}
        }
    }

    fn json(&self) -> Value {
        json!({ "tools": self.tools, "models": self.models, "not_completed": self.refused, "input_tokens": self.input_tokens,
                "output_tokens": self.output_tokens, "cost_micro": self.cost_micro, "waiting_for_approval": self.waiting.iter().filter(|(id, open)| **open && !self.decided.contains(*id)).count() })
    }
}

/// A run as the list sees it: its first and last call among those read, its numbers, and the place
/// of its newest call there.
struct Seen {
    first: String,
    last: String,
    sums: Sums,
    place: usize,
}

#[derive(Deserialize)]
struct ListQuery {
    #[serde(default)]
    before: String,
}

/// The runs among the newest calls, newest first, and for each caller how many of its calls
/// there belong to no run.
async fn list(State(app): State<App>, op: Operator, Query(q): Query<ListQuery>) -> Api {
    may_read(&op)?;
    // The place to go on from is a record, not a time: several calls can end in one millisecond.
    let mut place = q.before.splitn(3, ',');
    let (at, chain, seq) =
        (place.next().unwrap_or_default(), place.next().unwrap_or_default(), place.next().and_then(|s| s.parse().ok()).unwrap_or(0));
    let rows = app.db.recent_calls(at, chain, seq, WINDOW).await?;
    // Keyed by caller and run, so the same name from two agents is two runs.
    // With each run the place of its newest call among those read: two runs can end in one millisecond.
    let mut runs: BTreeMap<(String, &'static str, String), Seen> = BTreeMap::new();
    let mut outside: BTreeMap<String, (i64, String)> = BTreeMap::new();
    for (place, r) in rows.iter().enumerate() {
        match run_of(&r.detail) {
            Some((by, id)) => {
                let e = runs.entry((r.actor.clone(), by, id.to_string())).or_insert_with(|| Seen {
                    first: r.at.clone(),
                    last: r.at.clone(),
                    sums: Sums::default(),
                    place,
                });
                // Newest first, so every later record is an earlier one.
                e.first = r.at.clone();
                e.sums.add(r);
            }
            None => {
                let e = outside.entry(r.actor.clone()).or_insert_with(|| (0, r.at.clone()));
                e.0 += 1;
            }
        }
    }
    // What was decided about the requests of these runs, so that none is counted as waiting after its decision.
    if let Some(oldest) = rows.last() {
        for d in app.db.decisions_since(&oldest.at).await? {
            let by = if d.detail["run"].as_str().is_some_and(name_ok) { "run" } else { "trace" };
            let key =
                (d.detail["caller"].as_str().unwrap_or_default().to_string(), by, d.detail[by].as_str().unwrap_or_default().to_string());
            if let Some(e) = runs.get_mut(&key) {
                e.sums.add(&d);
            }
        }
    }
    let mut runs: Vec<_> = runs.into_iter().collect();
    runs.sort_by_key(|(_, seen)| seen.place);
    let out: Vec<Value> = runs
        .into_iter()
        .map(|((caller, by, id), seen)| json!({ "caller": caller, "by": by, "id": id, "first": seen.first, "last": seen.last, "totals": seen.sums.json() }))
        .collect();
    let outside: Vec<Value> =
        outside.into_iter().map(|(caller, (calls, last))| json!({ "caller": caller, "calls": calls, "last": last })).collect();
    // The window was full, so older calls exist. The next page starts before the oldest one read.
    let more = if rows.len() as i64 == WINDOW { rows.last().map(|r| format!("{},{},{}", r.at, r.chain, r.seq)) } else { None };
    Ok(Json(json!({ "runs": out, "outside": outside, "from_calls": rows.len(), "more_before": more })))
}

/// The newest runs of one caller and how many of its newest calls belong to no run, for the
/// agent's own page. Read through the index by caller.
pub async fn recent_of(app: &App, caller: &str, most: usize) -> anyhow::Result<Value> {
    let rows = app.db.calls_of(caller, WINDOW).await?;
    // A run's kind and id, and with them its first call, its last call and its numbers.
    type Found = ((&'static str, String), (String, String, Sums));
    let mut runs: Vec<Found> = vec![];
    let mut outside = 0;
    for r in &rows {
        let Some((by, id)) = run_of(&r.detail) else {
            outside += 1;
            continue;
        };
        // Newest first, so a run's place is that of its newest call.
        match runs.iter_mut().find(|(k, _)| k.0 == by && k.1 == id) {
            Some((_, e)) => {
                e.0 = r.at.clone();
                e.2.add(r);
            }
            None => {
                let mut sums = Sums::default();
                sums.add(r);
                runs.push(((by, id.to_string()), (r.at.clone(), r.at.clone(), sums)));
            }
        }
    }
    // What was decided about this caller's requests, so that none counts as waiting after its decision.
    if let Some(oldest) = rows.last() {
        for d in app.db.decisions_since(&oldest.at).await?.iter().filter(|d| d.detail["caller"].as_str() == Some(caller)) {
            let by = if d.detail["run"].as_str().is_some_and(name_ok) { "run" } else { "trace" };
            if let Some((_, e)) = runs.iter_mut().find(|(k, _)| k.0 == by && Some(k.1.as_str()) == d.detail[by].as_str()) {
                e.2.add(d);
            }
        }
    }
    let total = runs.len();
    let list: Vec<Value> =
        runs.into_iter().take(most).map(|((by, id), (first, last, sums))| json!({ "caller": caller, "by": by, "id": id, "first": first, "last": last, "totals": sums.json() })).collect();
    Ok(json!({ "runs": list, "more": total.saturating_sub(most), "outside": outside, "last_call": rows.first().map(|r| r.at.clone()) }))
}

#[derive(Deserialize)]
struct OneQuery {
    caller: String,
    #[serde(default)]
    run: String,
    #[serde(default)]
    trace: String,
}

/// One run: its model calls, tool calls, decisions on what it asked for, and the pauses and stops
/// that fell into it, oldest first.
async fn one(State(app): State<App>, op: Operator, Query(q): Query<OneQuery>) -> Api {
    may_read(&op)?;
    let (by, id) = match (q.run.as_str(), q.trace.as_str()) {
        (name, "") if name_ok(name) => ("run", name),
        ("", trace) if trace_ok(trace) => ("trace", trace),
        _ => return Err(Fail(StatusCode::BAD_REQUEST, "Give the caller and either `run`, a run name, or `trace`, 32 hex digits.".into())),
    };
    let like = pattern(by, id);
    let mut rows = app.db.run_calls(&q.caller, &like, COUNTED + 1).await?;
    // The pattern finds the field anywhere in a record. Only its own place counts. And a call that
    // names a run belongs to that run alone, whatever trace it carries.
    let belongs = |d: &Value| d[by].as_str() == Some(id) && (by == "run" || !d["run"].as_str().is_some_and(name_ok));
    rows.retain(|r| belongs(&r.detail));
    let uncounted = rows.len() as i64 > COUNTED;
    rows.truncate(COUNTED as usize);
    // A trace that no record says the agent started is one call that the gateway gave a trace to.
    let is_run = by == "run" || rows.iter().any(|r| r.detail["parent"].is_string());
    let (Some(first), Some(last), true) = (rows.first().map(|r| r.at.clone()), rows.last().map(|r| r.at.clone()), is_run) else {
        return Err(Fail(StatusCode::NOT_FOUND, "No such run.".into()));
    };
    // The numbers are of the whole run. The steps are its first ones.
    let mut sums = Sums::default();
    rows.iter().for_each(|r| sums.add(r));
    let calls = rows.len();
    // The run's last call, by the replica that wrote it and its number there.
    let end = rows.last().map(|r| (r.at.clone(), r.chain.clone(), r.seq));
    let truncated = calls > STEPS;
    rows.truncate(STEPS);
    let shown_to = if truncated { rows.last().map_or(last.clone(), |r| r.at.clone()) } else { String::new() };
    // A decision can come after the run's last call, when the agent gave up or was refused.
    let decisions = app.db.run_decisions(&first, &like).await?;
    let decisions: Vec<AuditRow> =
        decisions.into_iter().filter(|r| belongs(&r.detail) && r.detail["caller"].as_str() == Some(q.caller.as_str())).collect();
    decisions.iter().for_each(|r| sums.add(r));
    rows.extend(decisions);
    let stops = app.db.run_stops(&first, &last).await?;
    // A stop or a resume of the same millisecond as the last call, written by the same replica after
    // it, came after the run. Between two replicas the order within a millisecond is not known.
    let after = |r: &AuditRow| end.as_ref().is_some_and(|(at, chain, seq)| r.at == *at && r.chain == *chain && r.seq > *seq);
    rows.extend(stops.into_iter().filter(|r| concerns(r, &q.caller) && !after(r)));
    // Of a run that is cut short, nothing is shown that happened after its last step here.
    rows.retain(|r| shown_to.is_empty() || r.at <= shown_to);
    rows.sort_by(|a, b| (&a.at, &a.chain, a.seq).cmp(&(&b.at, &b.chain, b.seq)));
    let mut steps: Vec<Value> = rows.iter().filter_map(step).collect();
    crate::undo::mark(&app, &op, &mut steps).await;
    name_reviewers(&app, &mut steps);
    let replicas: std::collections::BTreeSet<&str> = rows.iter().map(|r| r.chain.as_str()).collect();
    let totals = sums.json();
    Ok(Json(json!({ "caller": q.caller, "by": by, "id": id, "first": first, "last": last, "totals": totals, "calls": calls,
                    "replicas": replicas.len(), "truncated": truncated, "uncounted": uncounted, "steps": steps })))
}

/// A call's record keeps the reviewer who declared its effect as the gateway knows them. The page
/// shows the name they signed in with beside it, as every other page does, where a declaration in
/// force still carries it. The record is not changed.
fn name_reviewers(app: &App, steps: &mut [Value]) {
    if !steps.iter().any(|s| s["effect_declared_by"].is_string()) {
        return;
    }
    let snap = app.snap();
    let names: BTreeMap<&str, Option<&str>> = snap
        .servers
        .values()
        .flat_map(|s| s.tools.values())
        .filter_map(|t| t.tool.declared.as_ref())
        .map(|d| (d.by.as_str(), d.name.as_deref()))
        .filter(|(_, name)| name.is_some())
        .collect();
    for s in steps.iter_mut() {
        if let Some(by) = s["effect_declared_by"].as_str() {
            s["effect_declared_by"] = crate::approvals::reviewer(by, names.get(by).copied().flatten()).into();
        }
    }
}

#[derive(Deserialize)]
struct OutsideQuery {
    caller: String,
}

/// A caller's newest calls that belong to no run, newest first. They are a list, not a run.
async fn outside(State(app): State<App>, op: Operator, Query(q): Query<OutsideQuery>) -> Api {
    may_read(&op)?;
    let rows = app.db.calls_of(&q.caller, WINDOW).await?;
    let mut steps: Vec<Value> = rows.iter().filter(|r| run_of(&r.detail).is_none()).filter_map(step).take(LOOSE).collect();
    crate::undo::mark(&app, &op, &mut steps).await;
    name_reviewers(&app, &mut steps);
    Ok(Json(json!({ "caller": q.caller, "steps": steps })))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn row(kind: &str, action: &str, target: &str, detail: Value) -> AuditRow {
        let at = "2027-01-01T10:00:00.000Z".to_string();
        AuditRow {
            chain: "a".into(),
            seq: 1,
            at,
            kind: kind.into(),
            actor: "consumer:bot".into(),
            action: action.into(),
            target: target.into(),
            outcome: "ok".into(),
            detail,
            hash: "h".into(),
        }
    }

    #[test]
    fn a_name_wins_over_a_trace_and_a_trace_of_the_gateways_own_is_no_run() {
        let t = "4bf92f3577b34da6a3ce929d0e0e4736";
        assert_eq!(run_of(&json!({ "run": "nightly-7", "trace": t, "parent": "00f067aa0ba902b7" })), Some(("run", "nightly-7")));
        assert_eq!(run_of(&json!({ "trace": t, "parent": "00f067aa0ba902b7" })), Some(("trace", t)));
        assert_eq!(run_of(&json!({ "trace": t })), None);
        assert_eq!(run_of(&json!({ "run": "not a name", "trace": t })), None);
        assert_eq!(run_of(&json!({ "run": "x".repeat(65) })), None);
    }

    #[test]
    fn a_step_holds_named_fields_only() {
        let d = json!({ "trace": "t", "ms": 3.5, "arguments": ["id"], "arguments_digest": "sha256:abc", "digest": "sha256:def", "something_new": "secret",
                        "approval": { "id": "apr_1", "by": "operator:ann", "extra": "x" } });
        let s = step(&row("call", "shop_getOrder", "ops/shop", d)).unwrap();
        let text = s.to_string();
        assert!(text.contains("\"arguments\":[\"id\"]") && text.contains("operator:ann"), "{text}");
        assert!(
            !text.contains("something_new") && !text.contains("arguments_digest") && !text.contains("extra") && !text.contains("\"hash\""),
            "{text}"
        );
        // A record of what an operator changed is no step, whatever it carries.
        assert!(step(&row("admin", "service.credential", "shop", json!({ "run": "nightly-7" }))).is_none());
    }

    #[test]
    fn a_pause_concerns_its_agent_and_a_stop_concerns_everybody() {
        let pause = |action: &str, target: &str| row("admin", action, target, json!({}));
        assert!(concerns(&pause("agent.pause", "bot"), "consumer:bot"));
        assert!(!concerns(&pause("agent.pause", "bot2"), "consumer:bot"));
        assert!(concerns(&pause("gateway.stop", "everything"), "consumer:bot"));
        assert!(concerns(&pause("user.pause", "user:https://id.example#ada"), "user:ada"));
        assert!(concerns(&pause("user.resume", "user:https://id.example#ada"), "user:https://id.example#ada"));
        assert!(!concerns(&pause("user.pause", "user:https://id.example#ada"), "user:bob"));
    }
}
