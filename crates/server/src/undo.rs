//! Taking a call back: an approver runs the undo that a tool declares, with the call's own arguments.
//!
//! A server can keep the arguments of calls that can be undone. They are sealed with the master
//! key and kept for as long as the tool says the call can be undone, at most 30 days, and erased
//! then, when the call is undone or when the server stops keeping them. They are never written to
//! the log, the audit log or a notice.
//!
//! The undo is the approver's own call and not the agent's: the agent's rule, quota, budget and
//! pause do not apply to it, and a stop of all agent traffic does not hold it up. What does apply
//! is what protects the API: the undo tool has to be served on the same server today, its schema
//! is checked, the answer is masked and the call is recorded.
//!
//! One call is undone once. Whoever starts takes the call in the same transaction as the record
//! that says so, on whatever replica, and only then is anything sent. An undo whose end is not
//! known is never sent again by itself: a person has to say that they looked.

use crate::admin::{Api, ApiError, bad, conflict, missing, need};
use crate::audit::{Event, Stored, Together};
use crate::auth::Operator;
use crate::connections;
use crate::db::UndoRow;
use crate::domain::*;
use crate::show;
use crate::state::{App, Caller, Exposed, LiveServer};
use crate::upstream::{self, UpstreamError};
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::routing::{get, post};
use axum::{Json, Router};
use kronborg_compiler::effect::{self, UndoKind};
use kronborg_compiler::{canonical, hex};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

/// How long the gateway waits for a vendor's tools before a declared undo.
const READ_BEFORE_UNDO: Duration = Duration::from_secs(10);

/// How long an undo that was started counts as running, in seconds. It is longer than any
/// upstream is given to answer, so that one with no end after it has none that will still come.
pub const CLAIM_SECONDS: i64 = 660;
/// The longest that arguments are kept, whatever the tool declares.
pub const MAX_SECONDS: i64 = 30 * 86_400;
/// How long they are kept where the tool states no time.
pub const DEFAULT_SECONDS: i64 = 7 * 86_400;
/// The largest arguments that are kept, as canonical JSON.
pub const MAX_ARGUMENT_BYTES: usize = 256 * 1024;
/// How long a row without arguments stays, so that the run page can say what became of the call.
const KEPT_SECONDS: i64 = 30 * 86_400;

/// What is stored about a call besides its arguments. No value of an argument is in here.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct Kept {
    server: String,
    service: String,
    tool: String,
    title: String,
    /// The compiled tool and the published definition at the call. The undo is offered while both hold.
    definition: String,
    digest: String,
    /// The undo tool by its name on the server, and how it undoes: `restore` or `compensate`.
    undo_tool: String,
    by: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    within: Option<String>,
    /// The reviewer who declared this undo, where the tool is a vendor's and says nothing itself.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    declared_by: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    run: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    trace: Option<String>,
    argument_names: Vec<String>,
    arguments_digest: String,
    /// Whose connected account the undo is made with, where the undo tool's service is called with
    /// each caller's own account: the caller of the call, as `connections::owner_of` names them.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    owner: Option<String>,
    /// Which account that was when the call ran. The undo goes out with that account and no other.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    account: Option<connections::Account>,
    /// The last undo that was started: who, when, and how it ended.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    last: Option<Last>,
    #[serde(default)]
    tries: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct Last {
    by: String,
    at: String,
    /// `ok`, `refused`, `not_sent` or `unknown`. Absent while it runs.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    outcome: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    status: Option<u16>,
}

fn seal_context(id: &str) -> String {
    format!("undo|{id}")
}

fn at(seconds: i64) -> String {
    chrono::DateTime::from_timestamp(seconds, 0).map(|t| t.to_rfc3339_opts(chrono::SecondsFormat::Secs, true)).unwrap_or_default()
}

/// A valid ISO 8601 duration in seconds. A month counts 30 days and a year 365.
fn seconds(duration: &str) -> i64 {
    let rest = duration.strip_prefix('P').unwrap_or(duration);
    let (date, time) = rest.split_once('T').unwrap_or((rest, ""));
    let mut total: i64 = 0;
    for (text, units) in [
        (date, [('Y', 365 * 86_400), ('M', 30 * 86_400), ('W', 7 * 86_400), ('D', 86_400)].as_slice()),
        (time, &[('H', 3600), ('M', 60), ('S', 1)]),
    ] {
        let mut n: i64 = 0;
        for c in text.chars() {
            match c.to_digit(10) {
                Some(d) => n = n.saturating_mul(10).saturating_add(d as i64),
                None => {
                    let unit = units.iter().find(|(u, _)| *u == c).map_or(0, |(_, s)| *s);
                    total = total.saturating_add(n.saturating_mul(unit));
                    n = 0;
                }
            }
        }
    }
    total
}

/// The name on this server of the tool that undoes `tool`, and how, if its declaration is in force.
fn declared(tool: &Exposed) -> Option<(String, UndoKind, Option<String>)> {
    let undo = tool.tool.effect_in_force()?.undo.as_ref()?;
    let name = tool.listing.pointer(&format!("/_meta/{}/undo/tool", effect::META_KEY.replace('/', "~1")))?.as_str()?;
    Some((name.to_string(), undo.by, undo.within.clone()))
}

fn kind(by: UndoKind) -> &'static str {
    if by == UndoKind::Restore { "restore" } else { "compensate" }
}

/// Keeps the arguments of a call that just ran, if its server keeps them and the call can be
/// undone. Returns the id that the call's record carries. A call is never held up or failed by this.
pub async fn keep(
    app: &App,
    server: &LiveServer,
    caller: &Caller,
    tool: &Exposed,
    args: &Map<String, Value>,
    run: Option<(&str, &str)>,
) -> Option<String> {
    if !server.server.keep_for_undo {
        return None;
    }
    let (undo_tool, by, within) = declared(tool)?;
    // With token exchange nothing is kept: the undo could only be made as the caller, and the caller's sign-in ends with the call.
    // Where callers connect an account, the undo is made with the account of this call's caller, so who that is is kept.
    let undo_service = &server.tools.get(&undo_tool)?.service.service;
    let connects = |s: &crate::domain::Service| connections::settings(s.identity.as_ref()).is_some();
    if [&tool.service.service, undo_service].iter().any(|s| s.identity.is_some() && !connects(s)) {
        return None;
    }
    let owner = if connects(undo_service) { Some(connections::owner_of(caller)?) } else { None };
    // The account the caller is connected as, at the service of the undo tool, at this moment: the call has just
    // run with it where the two tools are of one service. Without one there is nothing to undo with later.
    let account = match &owner {
        Some(owner) => Some(connections::account_at(app, &undo_service.id, owner).await.ok()??),
        None => None,
    };
    let plain = canonical(&Value::Object(args.clone()));
    if plain.len() > MAX_ARGUMENT_BYTES {
        return None;
    }
    let window = within.as_deref().map_or(DEFAULT_SECONDS, seconds).min(MAX_SECONDS);
    if window <= 0 {
        return None;
    }
    let now = chrono::Utc::now().timestamp();
    let id = format!("und_{}", hex(&crate::crypto::random_bytes::<12>()));
    let sealed = app.keys.seal(&seal_context(&id), plain.as_bytes());
    // A server keeps up to its limit. Past it the call has run like any other and cannot be undone
    // from here. Replicas count for themselves, so calls at the same moment can pass it by their own size.
    let limit = i64::from(server.server.undo_keep_mib) * 1024 * 1024;
    match app.db.undo_kept(&server.server.id).await {
        Ok((bytes, _, _)) if bytes + sealed.len() as i64 <= limit => {}
        Ok(_) => return None,
        Err(e) => {
            tracing::warn!(error = %e, "cannot read how much is kept for undo, so this call's arguments are not kept");
            return None;
        }
    }
    let doc = Kept {
        server: server.server.slug.clone(),
        service: tool.service.service.slug.clone(),
        tool: tool.name.clone(),
        title: tool.tool.title.clone(),
        definition: tool.tool.hash.clone(),
        digest: tool.digest.clone(),
        undo_tool,
        by: kind(by).into(),
        within,
        declared_by: tool.tool.declared.as_ref().map(|d| d.by.clone()),
        run: run.filter(|(by, _)| *by == "run").map(|(_, id)| id.to_string()),
        trace: run.filter(|(by, _)| *by == "trace").map(|(_, id)| id.to_string()),
        argument_names: args.keys().cloned().collect(),
        arguments_digest: app.keys.digest(&plain),
        owner,
        account,
        last: None,
        tries: 0,
    };
    let row = UndoRow {
        id: id.clone(),
        caller: caller.label.clone(),
        server: server.server.id.clone(),
        status: "open".into(),
        created_at: now,
        expires_at: now + window,
        claimed_at: 0,
        doc: serde_json::to_string(&doc).expect("a plain struct"),
        sealed,
    };
    match app.db.keep_undo(&row).await {
        Ok(()) => Some(id),
        Err(e) => {
            tracing::warn!(error = %e, "the arguments of a call could not be kept for its undo");
            None
        }
    }
}

/// Erases kept arguments whose time is over, and those of servers that no longer keep them or
/// are gone. Every replica does this when it starts and every few seconds after.
pub async fn sweep(app: &App, forget: bool) {
    let now = chrono::Utc::now().timestamp();
    if let Err(e) = app.db.erase_undo_overdue(now).await {
        tracing::warn!(error = %e, "cannot erase the kept arguments of calls whose time to undo is over");
    }
    let (Ok(with), Ok(servers)) = (app.db.undo_servers().await, app.db.list::<Server>(crate::db::Table::Servers).await) else { return };
    for id in with {
        if !servers.iter().any(|s| s.id == id && s.keep_for_undo) {
            let _ = app.db.erase_undo_of(&id).await;
        }
    }
    if forget {
        let _ = app.db.forget_undo(now - KEPT_SECONDS).await;
    }
}

/// Where a call stands: `open`, `running`, `done`, `unknown`, `expired` or `erased`.
fn state(row: &UndoRow, now: i64) -> &'static str {
    match row.status.as_str() {
        "done" => "done",
        _ if row.sealed.is_empty() && row.expires_at < now => "expired",
        _ if row.sealed.is_empty() => "erased",
        "claimed" if row.claimed_at >= now - CLAIM_SECONDS => "running",
        "claimed" | "unknown" => "unknown",
        _ if row.expires_at < now => "expired",
        _ => "open",
    }
}

fn read(row: &UndoRow) -> Result<Kept, ApiError> {
    serde_json::from_str(&row.doc).map_err(|_| ApiError(StatusCode::INTERNAL_SERVER_ERROR, "This record cannot be read.".into()))
}

/// What the run page says about the calls it shows that can be, or were, taken back. Values never.
pub async fn mark(app: &App, op: &Operator, steps: &mut [Value]) {
    let ids: Vec<String> = steps.iter().filter_map(|s| s["undo"]["id"].as_str().map(String::from)).collect();
    if ids.is_empty() {
        return;
    }
    let now = chrono::Utc::now().timestamp();
    let rows: BTreeMap<String, UndoRow> = app.db.undoables(&ids).await.unwrap_or_default().into_iter().map(|r| (r.id.clone(), r)).collect();
    for s in steps.iter_mut() {
        let Some(id) = s["undo"]["id"].as_str().map(String::from) else { continue };
        let Some(row) = rows.get(&id) else {
            s["undo"]["state"] = "forgotten".into();
            continue;
        };
        let st = state(row, now);
        s["undo"]["state"] = st.into();
        s["undo"]["until"] = at(row.expires_at).into();
        if let Ok(Kept { last: Some(last), .. }) = read(row) {
            s["undo"]["last"] = json!(last);
        }
        s["undo"]["may"] = (op.has(Role::Approver) && matches!(st, "open" | "unknown")).into();
    }
}

/// Why a call on a service with token exchange cannot be undone from here. The undo would have to
/// be made as the caller, and nothing of the caller's sign-in is kept past the call. It is never
/// made as the operator who asks for it.
const ONLY_AS_CALLER: &str = "The API of this service sees each caller as themselves, by token exchange. \
     The gateway keeps nothing of a caller's sign-in, so it cannot undo this call as the caller, and it does not undo it as anybody else.";

/// Whether the call can be undone as things are now: the server, the tool as it was at the call
/// and the undo it declares. The answer is the server and the undo tool, or why not.
fn standing(app: &App, row: &UndoRow, doc: &Kept) -> Result<(Arc<LiveServer>, Arc<Exposed>), String> {
    let snap = app.snap();
    let Some(server) = snap.servers.get(&doc.server).filter(|s| s.server.id == row.server) else {
        return Err("The MCP server this call was made on is turned off or gone.".into());
    };
    if !server.server.keep_for_undo {
        return Err("The server no longer keeps arguments for undo.".into());
    }
    let Some(tool) = server.tools.get(&doc.tool).filter(|t| t.tool.hash == doc.definition && t.digest == doc.digest) else {
        return Err(
            "The tool changed after this call, was withheld or is not served any more, so what it declared then does not hold now.".into(),
        );
    };
    match declared(tool) {
        Some((name, by, _)) if name == doc.undo_tool && kind(by) == doc.by => {}
        _ => return Err("The tool does not declare this undo any more, or its declaration is no longer accepted.".into()),
    }
    let Some(undo) = server.tools.get(&doc.undo_tool) else {
        return Err("The tool that undoes this call is not served on this server any more.".into());
    };
    // An undo is a call to the API like any other. An operator stops a service because its API or
    // its credential is in doubt, and then nothing goes there, whoever asks. A paused agent is
    // another matter: there the agent is in doubt, and what it did can still be undone.
    if app.service_stopped(&undo.service.service.id) {
        return Err(stopped(&undo.service.service.name));
    }
    match &undo.service.service.identity {
        None => {}
        Some(i) if connections::settings(Some(i)).is_some() => {
            if doc.owner.is_none() {
                return Err(
                    "The service of the tool that undoes this call has since been set so that each caller uses their own account. \
                            This call was made before that, so the gateway does not know whose account to undo it with."
                        .into(),
                );
            }
        }
        Some(_) => return Err(ONLY_AS_CALLER.into()),
    }
    Ok((server.clone(), undo.clone()))
}

/// Why nothing is undone at a stopped service.
fn stopped(service: &str) -> String {
    format!(
        "{service} is stopped, so nothing is sent to its API, and an undo is a call to it. \
         An administrator starts the service again on its page, and then this call can be undone."
    )
}

/// `standing`, and where the undo is made with the caller's connected account, whether that
/// account is still connected. It is the caller's and nobody else's: not the approver's who undoes.
async fn standing_now(app: &App, row: &UndoRow, doc: &Kept) -> Result<(Arc<LiveServer>, Arc<Exposed>), String> {
    let (server, undo) = standing(app, row, doc)?;
    if let (Some(owner), Some(_)) = (&doc.owner, connections::settings(undo.service.service.identity.as_ref())) {
        match connections::account_at(app, &undo.service.service.id, owner).await {
            Ok(Some(now)) if doc.account.as_ref().is_some_and(|then| then.same(&now)) => {}
            Ok(Some(_)) => return Err(another(&row.caller, &undo.service.service.name)),
            Ok(None) => return Err(gone(&row.caller, &undo.service.service.name)),
            Err(_) => {
                return Err("The gateway cannot read its connections right now, so it cannot say whether this call can be undone.".into());
            }
        }
    }
    Ok((server, undo))
}

/// Why a call cannot be undone whose caller has since connected another account. Said too where
/// the gateway cannot tell that it is the same one: the API's token does not name the account.
fn another(caller: &str, service: &str) -> String {
    format!(
        "This call was made with the account that {caller} had connected at {} then. {caller} is now connected as another account there, \
         or as one that the gateway cannot tell to be the same. The undo would have to be made with the account of the call, \
         and the gateway does not make it with any other.",
        show::label(service)
    )
}

/// Why a call cannot be undone whose caller's account is no longer connected.
fn gone(caller: &str, service: &str) -> String {
    format!(
        "This call was made with the account that {caller} connected at {}, and that account is not connected any more. \
         The undo would have to be made with it, and the gateway does not make it with anybody else's.",
        show::label(service)
    )
}

/// A parameter of the undo tool that the call's arguments do not supply.
#[derive(Serialize)]
struct Missing {
    name: String,
    #[serde(rename = "type")]
    kind: String,
    description: String,
}

/// The arguments of the undo. A parameter that the undo tool requires gets the call's value where
/// the call had one under the same name that fits the parameter's schema. A parameter that the
/// undo tool merely allows is not sent by itself: the call's value for it is `available`, and goes
/// along only if the approver adds it. `body` is never carried over, because the body of one
/// operation is not the body of another. What is required beyond that is typed by the approver.
fn fill(original: &Map<String, Value>, schema: &Value) -> (Map<String, Value>, Vec<Missing>, Map<String, Value>) {
    let none = Map::new();
    let props = schema["properties"].as_object().unwrap_or(&none);
    let required: Vec<&str> = schema["required"].as_array().into_iter().flatten().filter_map(Value::as_str).collect();
    let (mut filled, mut available) = (Map::new(), Map::new());
    for (name, prop) in props.iter().filter(|(n, _)| n.as_str() != "body") {
        let Some(v) = original.get(name) else { continue };
        if !jsonschema::validator_for(prop).is_ok_and(|s| s.is_valid(v)) {
            continue;
        }
        let into = if required.contains(&name.as_str()) { &mut filled } else { &mut available };
        into.insert(name.clone(), v.clone());
    }
    let missing = required
        .iter()
        .filter(|n| !filled.contains_key(**n))
        .map(|n| Missing {
            name: n.to_string(),
            kind: props.get(*n).and_then(|p| p["type"].as_str()).unwrap_or("").to_string(),
            description: show::label(props.get(*n).and_then(|p| p["description"].as_str()).unwrap_or("")),
        })
        .collect();
    (filled, missing, available)
}

/// Adds the optional values of the call that the approver chose. Nothing else can be added.
fn add_chosen(filled: &mut Map<String, Value>, available: &Map<String, Value>, add: &[String]) -> Result<(), ApiError> {
    for name in add {
        let Some(v) = available.get(name) else {
            return Err(bad(format!("\"{}\" cannot be added: the call has no value for it that the undo tool takes.", show::label(name))));
        };
        filled.insert(name.clone(), v.clone());
    }
    Ok(())
}

/// Adds what the approver typed. Only the parameters in `missing` can be typed: a value that the
/// call supplied is never replaced, and no other parameter is added.
fn add_typed(filled: &mut Map<String, Value>, missing: &[Missing], typed: &BTreeMap<String, String>) -> Result<(), ApiError> {
    if let Some(other) = typed.keys().find(|k| !missing.iter().any(|m| &m.name == *k)) {
        return Err(bad(format!(
            "\"{}\" cannot be typed: only what the undo needs and the call does not supply can be.",
            show::label(other)
        )));
    }
    for m in missing {
        let Some(text) = typed.get(&m.name).map(|t| t.trim()).filter(|t| !t.is_empty()) else {
            return Err(bad(format!("The undo needs \"{}\", which the call's arguments do not have. Type it.", m.name)));
        };
        let value = if m.kind == "string" {
            Value::String(text.to_string())
        } else {
            serde_json::from_str(text).unwrap_or_else(|_| Value::String(text.to_string()))
        };
        filled.insert(m.name.clone(), value);
    }
    Ok(())
}

fn problems(undo: &Exposed, args: &Map<String, Value>) -> Vec<String> {
    let Ok(v) = undo.validator() else { return vec!["The undo tool's input schema is invalid.".into()] };
    let args = Value::Object(args.clone());
    v.iter_errors(&args)
        .take(5)
        .map(|e| {
            let at = e.instance_path().to_string();
            let m: String = e.to_string().chars().take(300).collect();
            if at.is_empty() { m } else { format!("{at}: {m}") }
        })
        .collect()
}

/// What a press is bound to: the call, the undo tool as it is served, and the arguments it was shown with.
fn binding(app: &App, id: &str, undo: &Exposed, filled: &Map<String, Value>) -> String {
    app.keys.digest(&format!("{id}\n{}\n{}\n{}", undo.tool.hash, undo.digest, canonical(&Value::Object(filled.clone()))))
}

/// What undoing does, for the person who decides. A compensation is never called a restoring.
fn wording(doc: &Kept, undo: &Exposed) -> String {
    let (title, name) = (show::label(&undo.tool.title), &undo.name);
    if doc.by == "restore" {
        format!("Restores: runs \"{title}\" ({name}) with the arguments of the call. Afterwards the state is as it was before the call.")
    } else {
        format!(
            "Makes good, a trace remains: runs \"{title}\" ({name}) with the arguments of the call. \
             This compensates for the call. It does not bring back the state from before it, and the API keeps what happened."
        )
    }
}

async fn find(app: &App, id: &str) -> Result<UndoRow, ApiError> {
    app.db.undoable(id).await?.ok_or_else(|| missing("call to undo"))
}

fn open(app: &App, row: &UndoRow) -> Option<Map<String, Value>> {
    let plain = app.keys.open(&seal_context(&row.id), &row.sealed).ok()?;
    serde_json::from_slice::<Value>(&plain).ok()?.as_object().cloned()
}

async fn view(app: &App, row: &UndoRow, whole: bool) -> Result<Value, ApiError> {
    let doc = read(row)?;
    let now = chrono::Utc::now().timestamp();
    let st = state(row, now);
    let snap = app.snap();
    let agent = snap.consumers.values().find(|c| format!("consumer:{}", c.slug) == row.caller);
    let mut v = json!({
        "id": row.id, "state": st, "at": at(row.created_at), "until": at(row.expires_at), "caller": row.caller,
        "agent": agent.map(|c| json!({ "id": c.id, "slug": c.slug, "name": c.name })),
        "server": doc.server, "service": doc.service, "tool": doc.tool, "title": show::label(&doc.title),
        "run": doc.run, "trace": doc.trace, "argument_names": doc.argument_names,
        "undo": { "tool": doc.undo_tool, "by": doc.by, "within": doc.within.as_deref().map(effect::spoken),
                  "declared_by": doc.declared_by.as_deref().map(crate::approvals::declared_by), "declared_label": doc.declared_by },
        "last": doc.last, "tries": doc.tries, "offered": false,
    });
    let why_not = match st {
        "done" => Some("This call was undone.".to_string()),
        "running" => Some(format!(
            "An undo of this call was sent at {} and has no end yet. If none comes by {}, it counts as an undo whose end is not known.",
            at(row.claimed_at),
            at(row.claimed_at + CLAIM_SECONDS)
        )),
        "expired" => Some("The time in which this call could be undone is over, and its arguments were erased.".into()),
        "erased" => Some("The arguments of this call were erased, because its server stopped keeping them.".into()),
        _ => None,
    };
    if why_not.is_some() {
        v["why_not"] = json!(why_not);
        return Ok(v);
    }
    let (server, undo) = match standing_now(app, row, &doc).await {
        Ok(found) => found,
        Err(why) => {
            v["why_not"] = why.into();
            return Ok(v);
        }
    };
    // Said on the page: the undo goes out with the caller's own account, and the record names both.
    v["undo"]["as_caller"] = doc.owner.is_some().into();
    v["undo"]["title"] = show::label(&undo.tool.title).into();
    v["undo"]["text"] = wording(&doc, &undo).into();
    let Some(original) = open(app, row) else {
        // The master key changed, or the row was altered. Nobody can undo with what cannot be read.
        v["why_not"] = "The kept arguments of this call cannot be read.".into();
        return Ok(v);
    };
    let redact = &server.server.redact;
    let tool = server.tools.get(&doc.tool);
    v["arguments"] = json!(show::page(&Value::Object(original.clone()), tool.map_or(&json!({}), |t| &t.tool.input_schema), redact, whole));
    let (filled, missing, available) = fill(&original, &undo.tool.input_schema);
    v["sends"] = json!(show::page(&Value::Object(filled.clone()), &undo.tool.input_schema, redact, whole));
    // What the call also had and the undo tool allows. None of it is sent unless the approver adds it.
    v["available"] = json!(show::page(&Value::Object(available), &undo.tool.input_schema, redact, whole));
    v["digest"] = binding(app, &row.id, &undo, &filled).into();
    if missing.is_empty() {
        let wrong = problems(&undo, &filled);
        if !wrong.is_empty() {
            v["why_not"] = format!("The arguments of the call do not fit the tool that undoes it: {}", wrong.join("; ")).into();
            return Ok(v);
        }
    }
    v["missing"] = json!(missing);
    v["offered"] = true.into();
    // The last undo may have reached the API. The approver is asked to look there first.
    v["check_first"] = (st == "unknown").into();
    Ok(v)
}

#[derive(Deserialize, Default)]
struct Whole {
    #[serde(default)]
    whole: bool,
}

async fn get_one(State(app): State<App>, op: Operator, Path(id): Path<String>, Query(q): Query<Whole>) -> Api {
    // The page holds the values of the call's arguments. Nobody but an approver reads them.
    need(&op, Role::Approver)?;
    Ok(Json(view(&app, &find(&app, &id).await?, q.whole).await?))
}

#[derive(Deserialize, Default)]
struct Run {
    /// What the page showed, so that what is run is what was seen.
    #[serde(default)]
    digest: String,
    #[serde(default)]
    typed: BTreeMap<String, String>,
    /// Optional parameters of the undo tool to send with the call's own value.
    #[serde(default)]
    add: Vec<String>,
    /// Said by a person who looked at the API after an undo with no known end.
    #[serde(default)]
    again: bool,
}

/// Puts the start or the end of an undo into the log together with the change it records.
async fn store(app: &App, record: Event, change: Together) -> Result<Stored, ApiError> {
    let slot = app.audit.reserve().await?;
    match tokio::time::timeout(Duration::from_secs(10), slot.fill_with(record, change)).await {
        Ok(Ok(stored)) => Ok(stored),
        _ => Ok(Stored::Failed),
    }
}

async fn run(State(app): State<App>, op: Operator, Path(id): Path<String>, body: Option<Json<Run>>) -> Api {
    need(&op, Role::Approver)?;
    let b = body.map(|b| b.0).unwrap_or_default();
    let row = find(&app, &id).await?;
    let mut doc = read(&row)?;
    let now = chrono::Utc::now().timestamp();
    match state(&row, now) {
        "open" => {}
        "unknown" if b.again => {}
        "unknown" => {
            return Err(conflict(
                "The last undo of this call has no known end: it may have reached the API. Look at the API first, and say that you did to try again.",
            ));
        }
        "done" => return Err(conflict("This call was undone already.")),
        "running" => return Err(conflict("An undo of this call is at the API now. Wait for its end.")),
        _ => return Err(conflict("The arguments of this call were erased, so it cannot be undone from here any more.")),
    }
    let (server, undo) = standing_now(&app, &row, &doc).await.map_err(|why| conflict(&why))?;
    // A reviewer's declaration was made for one text of the undo tool. A vendor can change that text
    // at any moment, so it is read again now, as the gateway reads the tools for a check, before
    // anything is sent. Where it cannot be read, nothing is sent either.
    if let Some(seen) = server.tools.get(&doc.tool).and_then(|t| t.tool.declared.as_ref()).and_then(|d| d.undo_hash.clone()) {
        let service = &undo.service;
        // A person pressed a button and waits for this.
        let read = tokio::time::timeout(READ_BEFORE_UNDO, crate::registry::fetch(&app, &service.service, &service.base_url)).await;
        let (reason, why) = match read {
            Ok(Ok(read)) if read.catalog.tools.iter().any(|t| t.name == undo.tool.name && t.hash == seen) => (None, ""),
            Ok(Ok(_)) => (
                Some("the undoing tool's text is not the one the reviewer declared"),
                "The vendor's server now says something else about the tool that undoes this call than it did when the reviewer declared it. \
                 Nothing was sent. A reviewer has to look at the new text and declare the undo again.",
            ),
            Ok(Err(e)) => {
                tracing::warn!(service = %service.service.slug, error = %e, "cannot read an MCP server's tools before a declared undo");
                (
                    Some("the vendor's tools could not be read"),
                    "The gateway could not read the vendor's tools just now, so it cannot tell whether the tool that undoes this call is still \
                     the one the reviewer declared. Nothing was sent. Try again in a moment.",
                )
            }
            Err(_) => (
                Some("the vendor's server did not answer in time"),
                "The vendor's server did not answer within 10 seconds when the gateway asked for its tools, so it cannot tell whether the tool \
                 that undoes this call is still the one the reviewer declared. Nothing was sent. Try again in a moment.",
            ),
        };
        if let Some(reason) = reason {
            // On record, with names and the reason. The call stays as it was and can be undone later.
            let refused = Event {
                kind: "admin",
                actor: op.label.clone(),
                action: "undo.refused".into(),
                target: format!("{}/{}", doc.server, doc.tool),
                outcome: "refused".into(),
                detail: json!({ "undo": { "id": row.id, "caller": row.caller, "tool": doc.tool, "run": doc.run, "trace": doc.trace },
                                "with": undo.name, "service": service.service.slug, "reason": reason }),
            };
            if let Err(e) = app.audit.record(refused).await {
                tracing::warn!(error = %e, "a refused undo could not be recorded");
            }
            return Err(conflict(why));
        }
    }
    let Some(original) = open(&app, &row) else { return Err(conflict("The kept arguments of this call cannot be read.")) };
    let (mut filled, missing, available) = fill(&original, &undo.tool.input_schema);
    if binding(&app, &row.id, &undo, &filled) != b.digest {
        return Err(conflict("The undo tool or the call changed after this page was loaded. Reload it and look again."));
    }
    add_typed(&mut filled, &missing, &b.typed)?;
    add_chosen(&mut filled, &available, &b.add)?;
    let wrong = problems(&undo, &filled);
    if !wrong.is_empty() {
        return Err(bad(format!("The arguments do not match the undo tool's schema:\n- {}", wrong.join("\n- "))));
    }

    // Names and a keyed digest, as for every call. No value.
    let of = json!({ "id": row.id, "caller": row.caller, "tool": doc.tool, "run": doc.run, "trace": doc.trace, "arguments_digest": doc.arguments_digest });
    let mut base = json!({ "undo": of, "with": undo.name, "by": doc.by, "service": undo.service.service.slug,
                       "arguments": filled.keys().collect::<Vec<_>>(), "typed": missing.iter().map(|m| &m.name).collect::<Vec<_>>(), "added": b.add,
                       "arguments_digest": app.keys.digest(&canonical(&Value::Object(filled.clone()))),
                       "definition": undo.tool.hash[..16], "digest": undo.digest });
    if doc.owner.is_some() {
        // The operator undoes, with the caller's account: the record names both.
        base["acting_as"] = row.caller.as_str().into();
        base["identity"] = json!({ "mode": "user_connection" });
    }
    let detail = |more: Value| {
        let mut d = base.clone();
        more.as_object().into_iter().flatten().for_each(|(k, v)| d[k.as_str()] = v.clone());
        d
    };
    let target = format!("{}/{}", doc.server, doc.tool);
    doc.tries += 1;
    doc.last = Some(Last { by: op.label.clone(), at: at(now), outcome: None, status: None });
    let start = Event {
        kind: "admin",
        actor: op.label.clone(),
        action: "undo.start".into(),
        target: target.clone(),
        outcome: "ok".into(),
        detail: detail(json!({ "again": b.again })),
    };
    // Taking the call and the record that says so are stored together or not at all, and nothing
    // is sent before. Of many who press at once, on any replica, one gets past this.
    let claim = Together::UndoStart { id: row.id.clone(), doc: serde_json::to_string(&doc).expect("a plain struct"), now, again: b.again };
    match store(&app, start, claim).await? {
        Stored::Yes => {}
        Stored::NoLonger => return Err(conflict("Somebody else is undoing this call, or has. Reload to see how it ended.")),
        Stored::Failed => {
            let why = "The start of the undo could not be written with its audit record, so nothing was sent. Try again shortly.";
            return Err(ApiError(StatusCode::SERVICE_UNAVAILABLE, why.into()));
        }
    }

    // From here the work goes on to its end even if the approver's connection goes away: what was
    // sent must get its record.
    let (app2, id2, start_detail, caller) = (app.clone(), row.id.clone(), base, row.caller.clone());
    let work = tokio::spawn(async move {
        let (app, mut base) = (app2, start_detail);
        let began = Instant::now();
        let span = hex(&crate::crypto::random_bytes::<8>());
        let traceparent = format!("00-{}-{span}-01", hex(&crate::crypto::random_bytes::<16>()));
        // No person: an undo is never made with the sign-in of the operator who asks for it, and
        // never with an account of theirs. Where callers connect an account, it is the caller's.
        // And it is the account the call ran with: asked again of the connection whose token is about to be sent.
        let whom = upstream::Whom { person: None, owner: doc.owner.as_deref(), account: doc.account.as_ref() };
        // Asked once more at the last moment: writing the start took time, and a stop on the
        // service may have arrived meanwhile. Then nothing leaves, and the call stays open.
        let sent = match app.service_stopped(&undo.service.service.id) {
            true => None,
            false => {
                let _there = app.at_upstream(None, &undo.service.service.id);
                Some(upstream::call(&app, &undo.service, &undo.tool, &filled, &traceparent, whom).await)
            }
        };
        let ms = (began.elapsed().as_secs_f64() * 100_000.0).round() / 100.0;
        if let Some(Ok(Some(who))) = sent.as_ref().map(|r| r.as_ref().map(|r| r.acted_as.as_deref())) {
            base["identity"]["upstream_subject"] = who.into();
        }
        let detail = |more: Value| {
            let mut d = base.clone();
            more.as_object().into_iter().flatten().for_each(|(k, v)| d[k.as_str()] = v.clone());
            d
        };
        // What the API said, masked like any result. An undo that did not surely fail or surely
        // work is one with no known end.
        let (outcome, status, http, answer) = match sent {
            None => ("not_sent", "open", None, stopped(&undo.service.service.name)),
            Some(Ok(reply)) => {
                let (http, failed) = (reply.status, reply.is_error);
                let (body, _, _) = crate::call::shape(reply, &server.server.redact);
                let text: Vec<&str> = body["content"].as_array().into_iter().flatten().filter_map(|c| c["text"].as_str()).collect();
                let text: String = text.join("\n").chars().take(4000).collect();
                let outcome = match (failed, http) {
                    (false, _) => "ok",
                    (true, Some(s)) if s >= 500 => "unknown",
                    (true, _) => "refused",
                };
                (
                    outcome,
                    if outcome == "ok" {
                        "done"
                    } else if outcome == "refused" {
                        "open"
                    } else {
                        "unknown"
                    },
                    http,
                    text,
                )
            }
            Some(Err(e)) => {
                let mut red = crate::redact::Redactor::new(&server.server.redact);
                let text = red.text(&e.to_string());
                match e {
                    UpstreamError::Arguments(_) | UpstreamError::Config(_) | UpstreamError::BreakerOpen => ("not_sent", "open", None, text),
                    // Decided before anything left for the API.
                    UpstreamError::NoPerson | UpstreamError::Identity(_) | UpstreamError::IdentityUnavailable(_) => {
                        ("not_sent", "open", None, text)
                    }
                    UpstreamError::ConnectionNeeded => ("not_sent", "open", None, gone(&caller, &undo.service.service.name)),
                    UpstreamError::AnotherAccount => ("not_sent", "open", None, another(&caller, &undo.service.service.name)),
                    _ => ("unknown", "unknown", None, text),
                }
            }
        };
        if let Some(last) = doc.last.as_mut() {
            (last.outcome, last.status) = (Some(outcome.to_string()), http);
        }
        let end = Event {
            kind: "admin",
            actor: op.label.clone(),
            action: "undo.end".into(),
            target,
            outcome: outcome.into(),
            detail: detail(json!({ "ms": ms, "status": http })),
        };
        let change = Together::UndoEnd { id: id2, doc: serde_json::to_string(&doc).expect("a plain struct"), status };
        let recorded = matches!(store(&app, end, change).await, Ok(Stored::Yes));
        json!({ "outcome": outcome, "status": http, "answer": answer, "recorded": recorded })
    });
    let mut out =
        work.await.map_err(|_| ApiError(StatusCode::INTERNAL_SERVER_ERROR, "The undo was started, and its end is not known.".into()))?;
    out["call"] = view(&app, &find(&app, &id).await?, false).await?;
    Ok(Json(out))
}

/// How much a server keeps for undo, for its page: sizes and a date, no value.
async fn kept(State(app): State<App>, _op: Operator, Path(id): Path<String>) -> Api {
    let servers = app.db.list::<Server>(crate::db::Table::Servers).await?;
    let Some(s) = servers.iter().find(|s| s.id == id || s.slug == id) else { return Err(missing("server")) };
    let (bytes, calls, oldest) = app.db.undo_kept(&s.id).await?;
    let limit = i64::from(s.undo_keep_mib) * 1024 * 1024;
    // Full means that a call of the largest size that is kept would not fit any more.
    Ok(Json(json!({ "keeping": s.keep_for_undo, "bytes": bytes, "calls": calls, "oldest": oldest.map(at), "limit_bytes": limit,
                    "full": s.keep_for_undo && bytes + MAX_ARGUMENT_BYTES as i64 > limit })))
}

pub fn router() -> Router<App> {
    Router::new().route("/undo/{id}", get(get_one)).route("/undo/{id}/run", post(run)).route("/servers/{id}/kept-for-undo", get(kept))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_duration_is_counted_in_seconds() {
        assert_eq!(seconds("P7D"), 7 * 86_400);
        assert_eq!(seconds("PT1H30M"), 5400);
        assert_eq!(seconds("P1W"), 7 * 86_400);
        assert_eq!(seconds("P1DT12H"), 36 * 3600);
        assert_eq!(seconds("P1M"), 30 * 86_400);
        assert_eq!(seconds("PT0S"), 0);
    }

    #[test]
    fn the_undo_gets_the_calls_values_by_name_and_never_its_body() {
        let schema = json!({ "type": "object", "required": ["id", "reason"], "properties": {
            "id": { "type": "integer" }, "reason": { "type": "string", "description": "Why" }, "body": { "type": "object" }, "note": { "type": "string" }, "flag": { "type": "boolean" } } });
        let original = json!({ "id": 7, "body": { "a": 1 }, "extra": true, "note": "said once", "flag": "not a flag" });
        let (filled, missing, available) = fill(original.as_object().unwrap(), &schema);
        assert_eq!(Value::Object(filled.clone()), json!({ "id": 7 }));
        // Optional values wait to be chosen, and one that does not fit the parameter is not offered.
        assert_eq!(Value::Object(available.clone()), json!({ "note": "said once" }));
        let mut chosen = filled.clone();
        assert!(add_chosen(&mut chosen, &available, &["flag".to_string()]).is_err());
        assert!(add_chosen(&mut chosen, &available, &["id".to_string()]).is_err());
        assert!(add_chosen(&mut chosen, &available, &["note".to_string()]).is_ok());
        assert_eq!(Value::Object(chosen), json!({ "id": 7, "note": "said once" }));
        assert_eq!(missing.iter().map(|m| m.name.as_str()).collect::<Vec<_>>(), ["reason"]);
        // A value the call supplied cannot be typed over, and nothing optional can be added.
        let mut f = filled.clone();
        assert!(
            add_typed(&mut f, &missing, &BTreeMap::from([("id".to_string(), "8".to_string()), ("reason".to_string(), "x".to_string())]))
                .is_err()
        );
        assert!(
            add_typed(&mut f, &missing, &BTreeMap::from([("note".to_string(), "x".to_string()), ("reason".to_string(), "x".to_string())]))
                .is_err()
        );
        assert!(add_typed(&mut f, &missing, &BTreeMap::new()).is_err());
        assert!(add_typed(&mut f, &missing, &BTreeMap::from([("reason".to_string(), "12".to_string())])).is_ok());
        assert_eq!(Value::Object(f), json!({ "id": 7, "reason": "12" }));
    }

    #[test]
    fn where_a_call_stands_follows_its_row_and_the_time() {
        let row = |status: &str, sealed: &str, claimed: i64, expires: i64| UndoRow {
            id: "und_1".into(),
            caller: "c".into(),
            server: "s".into(),
            status: status.into(),
            created_at: 0,
            expires_at: expires,
            claimed_at: claimed,
            doc: String::new(),
            sealed: sealed.into(),
        };
        assert_eq!(state(&row("open", "x", 0, 100), 50), "open");
        assert_eq!(state(&row("open", "x", 0, 100), 150), "expired");
        assert_eq!(state(&row("open", "", 0, 100), 50), "erased");
        assert_eq!(state(&row("claimed", "x", 50, 10_000), 60), "running");
        assert_eq!(state(&row("claimed", "x", 50, 10_000), 60 + CLAIM_SECONDS), "unknown");
        assert_eq!(state(&row("done", "", 50, 100), 500), "done");
    }
}
