//! The approvals inbox: calls that wait for an approver in the console.
//!
//! A call that needs a person's yes, on a server that asks an approver for it, is stored as a
//! request and held open for a short while. An approver decides. The decision is for exactly that
//! call: the same caller, server, tool definition and arguments. The call that comes back with
//! those uses it up, once, on whatever replica it arrives.
//!
//! The arguments are kept sealed with the master key for as long as the request is open, because
//! the approver has to read them, and emptied the moment it is used, refused or expired. They are
//! never written to the log, the audit log or a notice.

use crate::admin::{Api, ApiError, bad, conflict, log, missing, need};
use crate::audit::{Event, Stored, Together};
use crate::auth::{self, Operator};
use crate::db::{ApprovalRow, Requested};
use crate::domain::*;
use crate::show;
use crate::state::{App, Caller, Exposed, LiveServer, Stopped};
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::routing::{get, post};
use axum::{Json, Router};
use kronborg_compiler::effect::{self, Class, Scope, UndoKind};
use kronborg_compiler::{DataClass, Risk, canonical};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::HashSet;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::watch;

/// How long a decision holds, in seconds: an approval has to be used within them, and a refusal
/// answers the same call for as long without asking a person again.
pub const DECISION_SECONDS: i64 = 900;
/// How far back a replica looks for decisions when it hears that there was one.
pub const DECIDED_LATELY: i64 = 120;
/// Open requests one caller may have. Past that, a call is refused until one is decided or expires.
pub const OPEN_PER_CALLER: i64 = 20;
/// Calls of one caller that one replica holds open at a time. Others are answered at once.
pub const HELD_PER_CALLER: usize = 20;
/// The largest arguments that are put before an approver, as canonical JSON.
pub const MAX_ARGUMENT_BYTES: usize = 256 * 1024;
/// How long ended requests stay listed. The audit log keeps what happened to them.
const KEPT_SECONDS: i64 = 2 * 86_400;

/// What is stored about a request besides its arguments.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Request {
    /// The caller as the audit log names it.
    pub caller: String,
    /// The agent's id, where the caller is one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent_id: Option<String>,
    #[serde(default)]
    pub client: String,
    /// The trace and the run that the asking call belonged to, so that the decision is found with them.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trace: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub run: Option<String>,
    /// The server's identifier and name.
    pub server: String,
    pub server_name: String,
    pub service: String,
    /// The tool's name on that server, and its title.
    pub tool: String,
    pub title: String,
    pub risk: Risk,
    /// The declared class of effect, where the tool's risk agrees with its declaration.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub effect: Option<String>,
    /// What the call does and whether it can be undone, in a sentence.
    pub effect_text: String,
    /// The reviewer whose word the effect is, for a vendor's tool: as the gateway knows them.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub declared_by: Option<String>,
    /// The tool's compiled definition and published definition, which the request is bound to.
    pub definition: String,
    pub digest: String,
    /// The names of the arguments, and the keyed digest that the audit log has of their values.
    pub argument_names: Vec<String>,
    pub arguments_digest: String,
    /// The classes of data that the server masks, for marking sensitive values.
    #[serde(default)]
    pub redact: Vec<DataClass>,
    /// The server's rules on arguments that made the call wait, each in the sentence its author
    /// gave it. Empty where the call waits for its risk alone.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub held_because: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub decided_by: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub decided_at: Option<String>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub note: String,
    /// The approver had issued a key of the calling agent: the one that asked, or one that was
    /// active when they decided. Possible only without two-person review.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub by_key_issuer: bool,
    /// The agent's key that the asking call came with, and the operator who issued that key. The
    /// request keeps both, whatever happens to the key afterwards: whoever held the key that asked
    /// does not become somebody else by revoking it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_issuer: Option<String>,
}

fn read(row: &ApprovalRow) -> anyhow::Result<Request> {
    Ok(serde_json::from_str(&row.doc)?)
}

fn at(seconds: i64) -> String {
    chrono::DateTime::from_timestamp(seconds, 0).map(|t| t.to_rfc3339_opts(chrono::SecondsFormat::Secs, true)).unwrap_or_default()
}

fn seal_context(id: &str) -> String {
    format!("approval|{id}")
}

/// The name a caller keeps whatever it is renamed to: the agent's id, or the person.
fn who(caller: &Caller) -> &str {
    caller.subjects.first().map_or(caller.label.as_str(), String::as_str)
}

/// Whether a caller can ask an approver. One without an identity cannot: every such caller is the
/// same to the gateway, so an approval given to one would be an approval given to all of them.
pub fn can_ask(caller: &Caller) -> bool {
    caller.label != "anonymous"
}

/// The operator who issued a key, as the key says or, for a key from before 0.2, as the audit log
/// does. `None` where nobody is on record, as for the key that a gateway is set up with.
async fn issuer_of(app: &App, key: &str) -> anyhow::Result<Option<String>> {
    let snap = app.snap();
    if let Some(by) = snap.credentials.values().find(|c| c.id == key).and_then(|c| c.issued_by.clone()) {
        return Ok(Some(by));
    }
    let records = app.db.audit_of("key.create").await?;
    Ok(records.iter().find(|r| r.detail["key"].as_str() == Some(key)).map(|r| r.actor.clone()))
}

/// What a request is bound to. A change to any of it makes an approval worthless.
fn binding(app: &App, server: &LiveServer, caller: &Caller, tool: &Exposed, args: &str) -> String {
    let parts = [server.server.slug.as_str(), who(caller), &tool.name, &tool.tool.hash, &tool.digest, args];
    app.keys.digest(&format!("approval\n{}", parts.join("\n")))
}

/// What the call does and whether it can be undone, for a person who has to decide about it.
pub fn effect_text(tool: &Exposed) -> (Option<&'static str>, String) {
    if let Some(d) = &tool.tool.declared {
        return declared_text(tool, d);
    }
    let Some(e) = tool.tool.effect_in_force() else {
        // What an API says about itself counts once a reviewer has accepted it.
        let text = match tool.tool.effect {
            Some(_) => {
                "What the API says about undoing this has not been accepted in review, so treat it as something that cannot be undone."
            }
            None => "The API does not say whether this can be undone.",
        };
        return (None, text.into());
    };
    let mut text = match (e.class(), &e.undo) {
        (Class::Read, _) => "Changes nothing.".to_string(),
        (_, Some(u)) => {
            // The name of the undo on this server, which is where the approver or the agent would call it.
            let on_server =
                tool.listing.pointer(&format!("/_meta/{}/undo/tool", effect::META_KEY.replace('/', "~1"))).and_then(Value::as_str);
            let with = on_server.unwrap_or(&u.operation_id);
            let within = u.within.as_deref().map(|w| format!(" for {}", effect::spoken(w))).unwrap_or_default();
            match u.by {
                UndoKind::Restore => format!("Can be undone with {with}{within}."),
                UndoKind::Compensate => format!("Can be made good with {with}{within}, but a trace remains."),
            }
        }
        (_, None) => "Cannot be undone.".to_string(),
    };
    if !e.external.is_empty() {
        text.push_str(&format!(" It acts outside the API ({}), and nothing takes that back.", e.external.join(", ")));
    }
    match e.scope {
        Scope::One => {}
        Scope::All => text.push_str(" It acts on everything at once."),
        _ => text.push_str(" It can act on many items at once."),
    }
    (Some(e.class().as_str()), text)
}

/// Whose word a reviewer's declaration is. Wherever one is shown, this goes with it.
pub fn declared_by(by: &str) -> String {
    format!("Declared by the reviewer, not by the vendor: {}.", reviewer(by))
}

/// The reviewer as the gateway knows them, without the word that says how they signed in. The
/// gateway's own words never hold a person's name: the console puts the name beside this where one
/// is kept for display, so that forgetting a name reaches every page at once and nothing that
/// leaves the gateway, such as the message to an approvals channel, carries one.
pub fn reviewer(by: &str) -> String {
    crate::show::label(by.strip_prefix("operator:").or(by.strip_prefix("user:")).unwrap_or(by))
}

/// The same for a tool of an upstream MCP server, where a reviewer at the gateway declared it.
/// The reviewer named a class and nothing else, so nothing else is said.
fn declared_text(tool: &Exposed, d: &kronborg_compiler::Declared) -> (Option<&'static str>, String) {
    let on_server = tool.listing.pointer(&format!("/_meta/{}/undo/tool", effect::META_KEY.replace('/', "~1"))).and_then(Value::as_str);
    let undo = tool.tool.effect.as_ref().and_then(|e| e.undo.as_ref());
    let within = undo.and_then(|u| u.within.as_deref()).map(|w| format!(" for {}", effect::spoken(w))).unwrap_or_default();
    let (class, text) = match (d.class, on_server, tool.tool.effect.as_ref()) {
        (Class::Read, ..) => (Class::Read, "Changes nothing.".to_string()),
        (Class::Irreversible, ..) => (Class::Irreversible, "Cannot be undone.".to_string()),
        (Class::Reversible, Some(with), _) => (Class::Reversible, format!("Can be undone with {with}{within}.")),
        (Class::Compensable, Some(with), _) => (Class::Compensable, format!("Can be made good with {with}{within}, but a trace remains.")),
        // No tool was named: it can be undone, but at the vendor and not from here.
        (Class::Reversible, None, None) => (Class::Reversible, "Can be undone, but not through the gateway.".to_string()),
        (Class::Compensable, None, None) => {
            (Class::Compensable, "Can be made good, but not through the gateway, and a trace remains.".to_string())
        }
        // A tool was named and is not within reach on this server.
        (_, None, Some(_)) => (
            Class::Irreversible,
            "The tool named as its undo is not within reach on this server, so treat it as something that cannot be undone.".to_string(),
        ),
    };
    (Some(class.as_str()), format!("{text} {}", declared_by(&d.by)))
}

/// A call that may run: an approver said yes to exactly this call, and that yes is now used up.
pub struct Granted {
    pub id: String,
    pub by: String,
    pub by_key_issuer: bool,
}

/// Where a call stands with the approvers.
pub enum Look {
    Run(Granted),
    /// A request waits. `created` says that this call made it.
    Waiting {
        id: String,
        expires_at: i64,
        created: bool,
    },
    Refused {
        id: String,
        note: String,
    },
    /// The call is approved, by the operator who issued the key it now comes with. With
    /// two-person review that is one person asking and approving, so it does not run through
    /// this key. The approval stays for a call through a key of somebody else.
    OwnKey {
        id: String,
    },
    /// The caller has as many open requests as it may have.
    Full,
    /// The arguments are larger than a person is asked to read. The number is their size.
    TooLarge(usize),
    Unavailable,
}

/// Finds out where a call stands: uses an approval up if there is one, and asks for one if nothing
/// was asked yet.
///
/// `origin` is the detail of the call's own record: its trace and its run go with the request.
///
/// `because` are the rules of the server that made the call wait, in the words an approver reads.
pub async fn look(
    app: &App,
    server: &LiveServer,
    caller: &Caller,
    tool: &Exposed,
    args: &Value,
    origin: &Value,
    because: &[String],
) -> Look {
    let arguments = canonical(args);
    let binding = binding(app, server, caller, tool, &arguments);
    let mut created = false;
    // Each round ends a state that another call or replica can change under this one. A few are enough.
    for _ in 0..6 {
        let now = chrono::Utc::now().timestamp();
        let found = match app.db.approval_open(&binding, now).await {
            Ok(f) => f,
            Err(e) => {
                tracing::error!(error = %format!("{e:#}"), "cannot read the approval requests");
                return Look::Unavailable;
            }
        };
        let Some(row) = found else {
            if arguments.len() > MAX_ARGUMENT_BYTES {
                return Look::TooLarge(arguments.len());
            }
            let id = new_id("apr");
            let (effect, effect_text) = effect_text(tool);
            let key_issuer = match &caller.key {
                Some(key) => match issuer_of(app, key).await {
                    Ok(by) => by,
                    Err(e) => {
                        tracing::error!(error = %format!("{e:#}"), "cannot read who issued the key of a call that needs an approval");
                        return Look::Unavailable;
                    }
                },
                None => None,
            };
            let doc = Request {
                caller: caller.label.clone(),
                agent_id: who(caller).strip_prefix("agent:").map(String::from),
                client: origin["client"].as_str().unwrap_or_default().to_string(),
                trace: origin["trace"].as_str().map(String::from),
                run: origin["run"].as_str().map(String::from),
                server: server.server.slug.clone(),
                server_name: server.server.name.clone(),
                service: tool.service.service.name.clone(),
                tool: tool.name.clone(),
                title: tool.tool.title.clone(),
                risk: tool.tool.risk,
                effect: effect.map(String::from),
                effect_text,
                declared_by: tool.tool.declared.as_ref().map(|d| d.by.clone()),
                definition: tool.tool.hash.clone(),
                digest: tool.digest.clone(),
                argument_names: show::page(args, &tool.tool.input_schema, &[], true).lines.into_iter().map(|l| l.name).take(500).collect(),
                arguments_digest: app.keys.digest(&arguments),
                redact: server.server.redact.clone(),
                held_because: because.to_vec(),
                decided_by: None,
                decided_at: None,
                note: String::new(),
                by_key_issuer: false,
                key: caller.key.clone(),
                key_issuer,
            };
            let row = ApprovalRow {
                // Kept in the order the call gave them, which is the order an approver reads them in.
                // What the request is bound to is their canonical form.
                sealed: app.keys.seal(&seal_context(&id), args.to_string().as_bytes()),
                id,
                binding: binding.clone(),
                caller: who(caller).to_string(),
                status: "waiting".into(),
                created_at: now,
                expires_at: now + app.config.approval_expiry as i64,
                decided_at: 0,
                doc: serde_json::to_string(&doc).expect("a plain struct"),
            };
            match app.db.request_approval(&row, OPEN_PER_CALLER, now).await {
                Ok(Requested::Created) => {
                    created = true;
                    app.metrics.approvals.with_label_values(&["requested"]).inc();
                    notify(app, &row, &doc);
                }
                Ok(Requested::Exists) => {}
                Ok(Requested::Full) => return Look::Full,
                Err(e) => {
                    tracing::error!(error = %format!("{e:#}"), "cannot store an approval request");
                    return Look::Unavailable;
                }
            }
            continue;
        };
        if row.status == "refused" {
            return Look::Refused { note: read(&row).map(|d| d.note).unwrap_or_default(), id: row.id };
        }
        if row.expires_at < now {
            expire(app, &row, now).await;
            continue;
        }
        if row.status == "waiting" {
            return Look::Waiting { id: row.id, expires_at: row.expires_at, created };
        }
        // Approved. Whoever approved it may since have issued this agent a key, which they hold or
        // may hold. A call through that key is theirs as far as the gateway can tell.
        let doc = read(&row).ok();
        let by = doc.as_ref().and_then(|d| d.decided_by.clone()).unwrap_or_default();
        let mut by_key_issuer = doc.is_some_and(|d| d.by_key_issuer);
        if let Some(key) = &caller.key {
            let issuer = match issuer_of(app, key).await {
                Ok(issuer) => issuer,
                Err(e) => {
                    tracing::error!(error = %format!("{e:#}"), "cannot read who issued the key that an approval is used with");
                    return Look::Unavailable;
                }
            };
            if issuer.is_some_and(|i| auth::same_person(&i, &by)) {
                if app.config.two_person_review {
                    return Look::OwnKey { id: row.id };
                }
                by_key_issuer = true;
            }
        }
        // Of all the calls that come for it, on all replicas, one gets it.
        match app.db.use_approval(&row.id, now).await {
            Ok(true) => {
                app.metrics.approvals.with_label_values(&["used"]).inc();
                return Look::Run(Granted { id: row.id, by, by_key_issuer });
            }
            Ok(false) => continue,
            Err(e) => {
                tracing::error!(error = %format!("{e:#}"), "cannot use an approval");
                return Look::Unavailable;
            }
        }
    }
    Look::Unavailable
}

/// How a wait for a decision ended.
pub enum Waited {
    Decided,
    /// Nobody decided in time, or this replica holds enough calls of this caller open already.
    NotYet,
    Stopped(Stopped),
    /// The key that the call came with was revoked meanwhile, or its agent was removed or turned off.
    Gone,
}

/// Holds a call open until its request is decided, `until` has come, an operator stops the
/// caller, or the caller's key is no longer good. It uses no database connection: it waits on
/// what this replica hears of decisions.
///
/// `heard` must have been subscribed before the request was read, so that a decision between the
/// reading and this wait is not missed.
pub async fn wait(
    app: &App,
    caller: &Caller,
    id: &str,
    until: tokio::time::Instant,
    heard: &mut watch::Receiver<Arc<HashSet<String>>>,
) -> Waited {
    let Some(_held) = app.hold(who(caller), HELD_PER_CALLER) else { return Waited::NotYet };
    loop {
        if heard.borrow_and_update().contains(id) {
            return Waited::Decided;
        }
        tokio::select! {
            changed = heard.changed() => if changed.is_err() { return Waited::NotYet },
            _ = tokio::time::sleep_until(until) => return Waited::NotYet,
            stop = app.until_stopped(caller) => return Waited::Stopped(stop),
            _ = app.until_gone(caller) => return Waited::Gone,
            _ = app.shutdown.cancelled() => return Waited::NotYet,
        }
    }
}

/// What an agent is told while its call waits. A normal result, so that every client passes it on.
pub fn waiting(id: &str, expires_at: i64) -> Value {
    let text = format!(
        "This call is waiting for a person to approve it (approval {id}). Nothing has run. \
         Call the same tool again with the same arguments to get the result. The approval is for exactly this call, \
         so changed arguments would need a new one. The request expires at {}.",
        at(expires_at)
    );
    json!({ "content": [{ "type": "text", "text": text }], "isError": false,
            "structuredContent": { "status": "waiting_for_approval", "approval_id": id, "expires_at": at(expires_at) } })
}

/// What an agent is told when an approver said no.
pub fn refused(id: &str, note: &str) -> Value {
    let note = if note.is_empty() { String::new() } else { format!(" Their note: {}", show::label(note)) };
    let text = format!("An approver refused this call.{note} Do not retry it without asking a person.");
    json!({ "content": [{ "type": "text", "text": text }], "isError": true,
            "structuredContent": { "status": "refused", "approval_id": id } })
}

/// Says in a record about a request which trace and run the asking call belonged to.
fn belongs(detail: &mut Value, doc: &Request) {
    for (name, value) in [("trace", &doc.trace), ("run", &doc.run)] {
        if let Some(value) = value {
            detail[name] = value.as_str().into();
        }
    }
}

/// Ends a request whose time is over, and records that, once: the end and its record are one
/// write, made by whichever replica gets to the request first.
async fn expire(app: &App, row: &ApprovalRow, now: i64) {
    // Without a place in the log the request stays as it is until there is one.
    let Ok(slot) = app.audit.reserve().await else { return };
    let doc = read(row).ok();
    let target = doc.as_ref().map(|d| format!("{}/{}", d.server, d.tool)).unwrap_or_default();
    let mut detail = json!({ "approval": { "id": row.id }, "caller": doc.as_ref().map(|d| d.caller.as_str()), "was": row.status,
                             "requested_at": at(row.created_at), "decided_by": doc.as_ref().and_then(|d| d.decided_by.as_deref()) });
    if let Some(doc) = &doc {
        belongs(&mut detail, doc);
    }
    let record = Event { kind: "system", actor: "gateway".into(), action: "approval.expire".into(), target, outcome: "ok".into(), detail };
    // A call may be what found the request overdue, and it does not wait long for the database.
    let ended = tokio::time::timeout(Duration::from_secs(2), slot.fill_with(record, Together::Expiry { id: row.id.clone(), now })).await;
    if let Ok(Ok(Stored::Yes)) = ended {
        app.metrics.approvals.with_label_values(&["expired"]).inc();
    }
}

/// Ends the requests whose time is over and forgets the ones that ended long ago. Every replica
/// does this now and then, and each request is ended by one of them.
pub async fn sweep(app: &App, forget: bool) {
    let now = chrono::Utc::now().timestamp();
    for row in app.db.approvals_overdue(now).await.unwrap_or_default() {
        expire(app, &row, now).await;
    }
    if let Ok(n) = app.db.approvals_waiting_count(now).await {
        app.metrics.approvals_waiting.set(n);
    }
    if forget && let Err(e) = app.db.forget_approvals(now - KEPT_SECONDS).await {
        tracing::warn!(error = %e, "cannot clear old approval requests");
    }
}

// ---------- Notices ----------

/// Tells the configured receiver that a call waits. It never holds the call up and never decides it.
fn notify(app: &App, row: &ApprovalRow, doc: &Request) {
    let Some(url) = app.config.approval_webhook().map(String::from) else { return };
    let link = format!("{}/#/approvals/{}", app.config.public_url(), row.id);
    let body = if app.config.approval_webhook_format.trim() == "slack" {
        // Slack reads these three characters as markup. Nothing else in the text is the caller's to shape.
        let plain = |s: &str| show::label(s).replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;");
        json!({ "text": format!("Approval needed: *{}* (`{}`) on {}, asked by {}. Risk: {}. {} <{link}|Open the request>",
            plain(&doc.title), plain(&doc.tool), plain(&doc.server), plain(&doc.caller), doc.risk.as_str(), plain(&doc.effect_text)) })
    } else {
        json!({ "event": "approval.requested", "id": row.id, "url": link, "agent": doc.caller, "server": doc.server, "service": doc.service,
                "tool": doc.tool, "title": doc.title, "risk": doc.risk, "effect": doc.effect, "effect_text": doc.effect_text,
                "requested_at": at(row.created_at), "expires_at": at(row.expires_at) })
    }
    .to_string();
    // An address that the egress rules refuse stays refused, so it is not tried again.
    if let Err(e) = app.egress.check(&url) {
        tracing::warn!(error = %unaddressed(&e), "the notice about a waiting approval was not sent: KRONBORG_APPROVAL_WEBHOOK_URL is not an address the gateway may call");
        return app.metrics.approval_notices.with_label_values(&["refused"]).inc();
    }
    let app = app.clone();
    tokio::spawn(async move {
        // One try and three more, a little further apart each time.
        for pause in [0, 1, 3, 9] {
            tokio::select! {
                _ = tokio::time::sleep(Duration::from_secs(pause)) => {}
                _ = app.shutdown.cancelled() => return,
            }
            match send(&app, &url, &body).await {
                Ok(()) => return app.metrics.approval_notices.with_label_values(&["sent"]).inc(),
                Err(e) => tracing::warn!(error = %e, "the notice about a waiting approval was not delivered"),
            }
        }
        app.metrics.approval_notices.with_label_values(&["failed"]).inc();
    });
}

/// Why the egress rules refuse the address of the receiver, without the address. A Slack address is
/// itself the secret, so it goes into no log line and no answer.
fn unaddressed(e: &crate::egress::EgressError) -> String {
    match e {
        crate::egress::EgressError::BadUrl(_) => "it is not an absolute http or https URL".into(),
        blocked => blocked.to_string(),
    }
}

/// Why a notice was not delivered, without the address it went to.
fn undelivered(e: reqwest::Error) -> anyhow::Error {
    anyhow::anyhow!(crate::egress::explain(&e.without_url()))
}

async fn send(app: &App, url: &str, body: &str) -> anyhow::Result<()> {
    let to = app.egress.check(url).map_err(|e| anyhow::anyhow!(unaddressed(&e)))?;
    let mut rq = app.egress.client.post(to).timeout(Duration::from_secs(5)).header("content-type", "application/json");
    if let Some(secret) = app.config.approval_webhook_secret.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        // The time is signed with the body, so that a copy of an old notice cannot be sent again later.
        let time = chrono::Utc::now().timestamp().to_string();
        let signature = crate::crypto::sign(secret, format!("{time}.{body}").as_bytes());
        rq = rq.header("x-kronborg-timestamp", time).header("x-kronborg-signature", format!("sha256={signature}"));
    }
    let status = rq.body(body.to_string()).send().await.map_err(undelivered)?.status();
    anyhow::ensure!(status.is_success(), "the receiver answered {status}");
    Ok(())
}

// ---------- The management API ----------

pub fn router() -> Router<App> {
    Router::new()
        .route("/approvals", get(list))
        .route("/approvals/{id}", get(one))
        .route("/approvals/{id}/approve", post(approve))
        .route("/approvals/{id}/refuse", post(refuse))
        .route("/notifications", get(notices))
        .route("/notifications/test", post(test_notice))
}

/// Where notices go, for the console's Notifications page. The address can carry a secret, as a
/// Slack address does, so only its host is shown.
async fn notices(State(app): State<App>, _op: Operator) -> Api {
    let Some(url) = app.config.approval_webhook() else {
        return Ok(Json(json!({ "approvals": { "configured": false } })));
    };
    let host = reqwest::Url::parse(url).ok().and_then(|u| u.host_str().map(String::from));
    let format = if app.config.approval_webhook_format.trim() == "slack" { "slack" } else { "generic" };
    Ok(Json(json!({ "approvals": {
        "configured": true, "format": format, "host": host, "signed": format == "generic",
        // An address that the network rules refuse never gets a notice. Better to read that here than in a log.
        "refused": app.egress.check(url).err().map(|e| unaddressed(&e)),
    } })))
}

/// Sends one notice that says it is a test, and answers with what the receiver said. Nothing is
/// retried: whoever asks is waiting for the answer.
async fn test_notice(State(app): State<App>, op: Operator) -> Api {
    need(&op, Role::Admin)?;
    let Some(url) = app.config.approval_webhook().map(String::from) else {
        return Err(bad("No address for notices is set. Set KRONBORG_APPROVAL_WEBHOOK_URL and start the gateway again."));
    };
    let link = format!("{}/#/approvals", app.config.public_url());
    let body = if app.config.approval_webhook_format.trim() == "slack" {
        json!({ "text": format!("This is a test from Kronborg. Notices about calls that wait for approval arrive here. <{link}|Open the approvals>") })
    } else {
        json!({ "event": "approval.test", "url": link, "sent_at": at(chrono::Utc::now().timestamp()) })
    }
    .to_string();
    let problem = send(&app, &url, &body).await.err().map(|e| e.to_string());
    log(&app, &op, "notification.test", "approvals", json!({ "delivered": problem.is_none() })).await?;
    Ok(Json(json!({ "delivered": problem.is_none(), "problem": problem })))
}

/// Why this operator may not approve a request, if that is so, and whether they issued a key of the agent.
///
/// Nobody approves their own call: a person who is the caller never does. An operator who issued
/// the key that the call came with, or a key of the calling agent that is active now, holds that
/// key, or may, so with two-person review they do not approve its calls either. Revoking the key
/// afterwards changes nothing about who asked. Without two-person review there may be nobody
/// else, so they do approve, and it is marked.
async fn standing(app: &App, op: &Operator, doc: &Request, thorough: bool) -> Result<(Option<String>, bool), ApiError> {
    if auth::same_person(&doc.caller, &op.label) {
        return Ok((Some("This is your own call. Nobody approves their own call, so another approver has to decide.".into()), false));
    }
    let Some(agent) = &doc.agent_id else { return Ok((None, false)) };
    let snap = app.snap();
    let keys: Vec<&Credential> = snap
        .credentials
        .values()
        .filter(|k| k.active() && matches!(&k.holder, Holder::Consumer { consumer_id } if consumer_id == agent))
        .collect();
    let asked = doc.key_issuer.as_deref().is_some_and(|by| auth::same_person(by, &op.label));
    let mut issued = asked || keys.iter().filter_map(|k| k.issued_by.as_deref()).any(|by| auth::same_person(by, &op.label));
    if !issued && thorough && keys.iter().any(|k| k.issued_by.is_none()) {
        // A key from before 0.2 does not say who issued it. The audit log does.
        let unnamed: HashSet<&str> = keys.iter().filter(|k| k.issued_by.is_none()).map(|k| k.id.as_str()).collect();
        let records = app.db.audit_of("key.create").await?;
        issued =
            records.iter().any(|r| r.detail["key"].as_str().is_some_and(|k| unnamed.contains(k)) && auth::same_person(&r.actor, &op.label));
    }
    if issued && app.config.two_person_review {
        let why = if asked {
            "You issued the key that this call came with, and two-person review is on, so another approver has to decide."
        } else {
            "You issued a key of this agent, and two-person review is on, so another approver has to decide."
        };
        return Ok((Some(why.into()), true));
    }
    Ok((None, issued))
}

/// What an approver is told about a request whose agent is gone.
const AGENT_GONE: &str = "The agent that made this call was removed or turned off, so an approval could not run it. \
                          Refuse the request, or let it expire.";

/// Whether the agent that asked is no longer there, or is turned off. None of its keys is good then.
fn agent_gone(app: &App, doc: &Request) -> bool {
    let snap = app.snap();
    doc.agent_id.as_ref().is_some_and(|id| snap.consumers.get(id).is_none_or(|a| a.disabled))
}

/// A request as the API shows it. The values of the arguments are for approvers only.
async fn view(app: &App, op: &Operator, row: &ApprovalRow, whole: bool) -> Result<Value, ApiError> {
    let doc = read(row)?;
    let now = chrono::Utc::now().timestamp();
    let status =
        if matches!(row.status.as_str(), "waiting" | "approved") && row.expires_at < now { "expired" } else { row.status.as_str() };
    let snap = app.snap();
    let agent = doc.agent_id.as_ref().and_then(|id| snap.consumers.get(id));
    // The tool as it is served now. A request is bound to the definition it was made for.
    let tool = snap
        .servers
        .get(&doc.server)
        .and_then(|s| s.tools.get(&doc.tool))
        .filter(|t| t.tool.hash == doc.definition && t.digest == doc.digest);
    let mut v = json!({
        "id": row.id, "status": status, "requested_at": at(row.created_at), "expires_at": at(row.expires_at),
        "caller": doc.caller, "client": doc.client,
        "agent": agent.map(|c| json!({ "id": c.id, "slug": c.slug, "name": c.name, "owner": c.owner, "purpose": c.purpose })),
        "server": { "slug": doc.server, "name": doc.server_name }, "service": doc.service,
        "tool": doc.tool, "title": show::label(&doc.title), "risk": doc.risk,
        "effect": { "class": doc.effect, "text": doc.effect_text, "declared_by": doc.declared_by },
        "argument_names": doc.argument_names, "arguments_digest": doc.arguments_digest,
        "held_because": doc.held_because.iter().map(|b| show::label(b)).collect::<Vec<_>>(),
        "decided_by": doc.decided_by, "decided_at": doc.decided_at, "note": doc.note, "by_key_issuer": doc.by_key_issuer,
        "tool_changed": status == "waiting" && tool.is_none(),
    });
    if status == "waiting" {
        // The page of one request asks as thoroughly as the decision will. The list does not read the log for each line.
        let (why_not, issued) = if !op.has(Role::Approver) {
            (Some("Deciding needs the approver role.".to_string()), false)
        } else if agent_gone(app, &doc) {
            (Some(AGENT_GONE.to_string()), false)
        } else {
            standing(app, op, &doc, whole).await?
        };
        (v["may_approve"], v["why_not"], v["issued_key"]) = (why_not.is_none().into(), json!(why_not), issued.into());
        v["may_refuse"] = op.has(Role::Approver).into();
        // An approval given to a stopped caller runs nothing while the stop holds. The approver is told.
        v["stopped"] = json!(app.stopped_by_name(&row.caller).map(|s| s.scope()));
    }
    if op.has(Role::Approver) && !row.sealed.is_empty() {
        let opened = app.keys.open(&seal_context(&row.id), &row.sealed).ok().and_then(|b| serde_json::from_slice::<Value>(&b).ok());
        v["arguments"] = match opened {
            Some(args) => json!(show::page(&args, tool.map_or(&json!({}), |t| &t.tool.input_schema), &doc.redact, whole)),
            // The master key changed, or the row was altered. Nobody can decide on what cannot be read.
            None => json!({ "unreadable": true }),
        };
    }
    Ok(v)
}

async fn list(State(app): State<App>, op: Operator) -> Api {
    let now = chrono::Utc::now().timestamp();
    let (mut waiting, mut closed) = (vec![], vec![]);
    for row in app.db.approvals_waiting(now).await? {
        waiting.push(view(&app, &op, &row, false).await?);
    }
    for row in app.db.approvals_closed(now, 30).await? {
        closed.push(view(&app, &op, &row, false).await?);
    }
    Ok(Json(json!({ "waiting": waiting, "closed": closed, "approver": op.has(Role::Approver),
                    "decision_minutes": DECISION_SECONDS / 60, "two_person_review": app.config.two_person_review })))
}

async fn find(app: &App, id: &str) -> Result<ApprovalRow, ApiError> {
    app.db.approval(id).await?.ok_or_else(|| missing("approval request"))
}

async fn one(State(app): State<App>, op: Operator, Path(id): Path<String>) -> Api {
    Ok(Json(view(&app, &op, &find(&app, &id).await?, true).await?))
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct Decision {
    #[serde(default)]
    note: String,
}

/// What somebody who comes second is told: the first decision stands.
fn decided_already(row: &ApprovalRow, now: i64) -> ApiError {
    let doc = read(row).ok();
    let by = doc.and_then(|d| d.decided_by).unwrap_or_else(|| "Somebody".into());
    conflict(match row.status.as_str() {
        "approved" => format!("{by} approved this request first. That decision stands."),
        "refused" => format!("{by} refused this request first. That decision stands."),
        "used" => format!("{by} approved this request, and the call has run."),
        "waiting" if row.expires_at >= now => "The request changed while you decided. Reload and look again.".into(),
        _ => format!("This request expired at {} and can no longer be decided.", at(row.expires_at)),
    })
}

async fn decide(app: &App, op: &Operator, id: &str, approve: bool, b: Decision) -> Api {
    need(op, Role::Approver)?;
    let row = find(app, id).await?;
    let mut doc = read(&row)?;
    let now = chrono::Utc::now().timestamp();
    if row.status != "waiting" || row.expires_at < now {
        return Err(decided_already(&row, now));
    }
    let note = b.note.trim();
    if note.chars().count() > 500 {
        return Err(bad("The note can have up to 500 characters."));
    }
    if approve {
        if agent_gone(app, &doc) {
            return Err(conflict(AGENT_GONE));
        }
        let (why_not, issued) = standing(app, op, &doc, true).await?;
        if let Some(why) = why_not {
            return Err(ApiError(StatusCode::FORBIDDEN, why));
        }
        let snap = app.snap();
        let served = snap.servers.get(&doc.server).and_then(|s| s.tools.get(&doc.tool));
        if !served.is_some_and(|t| t.tool.hash == doc.definition && t.digest == doc.digest) {
            return Err(conflict(
                "The tool or the server changed after this call was made, so an approval could not run it any more. \
                 Refuse the request, or let it expire: the agent's next call makes a new one.",
            ));
        }
        if app.keys.open(&seal_context(&row.id), &row.sealed).is_err() {
            return Err(conflict("The arguments of this call cannot be read, so it cannot be approved. It can be refused."));
        }
        doc.by_key_issuer = issued;
    }
    (doc.decided_by, doc.decided_at, doc.note) = (Some(op.label.clone()), Some(at(now)), note.to_string());
    let slot = app.audit.reserve().await?;
    let mut detail = json!({ "approval": { "id": row.id }, "caller": doc.caller, "arguments_digest": doc.arguments_digest,
                             "note": doc.note, "digest": doc.digest, "by_key_issuer": doc.by_key_issuer });
    belongs(&mut detail, &doc);
    let record = Event {
        kind: "admin",
        actor: op.label.clone(),
        action: if approve { "approval.approve" } else { "approval.refuse" }.into(),
        target: format!("{}/{}", doc.server, doc.tool),
        outcome: "ok".into(),
        detail,
    };
    // The decision and its record are stored together or not at all. A call on another replica
    // can use an approval the moment it is stored, and then its record is there too: nobody's
    // call runs on an approval that the log does not know of.
    let decision = Together::Decision {
        id: row.id.clone(),
        approve,
        doc: serde_json::to_string(&doc).expect("a plain struct"),
        now,
        until: now + DECISION_SECONDS,
    };
    // The writer finds out what became of a write that the database did not confirm, however
    // long that takes. The approver is not kept waiting for it.
    match tokio::time::timeout(Duration::from_secs(10), slot.fill_with(record, decision)).await {
        Ok(Ok(Stored::Yes)) => {}
        Ok(Ok(Stored::NoLonger)) => return Err(decided_already(&find(app, id).await?, now)),
        Ok(Ok(Stored::Failed) | Err(_)) => {
            let why = "The decision could not be written together with its audit record, so it was not stored. Try again shortly.";
            return Err(ApiError(StatusCode::SERVICE_UNAVAILABLE, why.into()));
        }
        Err(_) => {
            let why = "The database did not confirm the decision within 10 seconds. Reload this request to see whether it was stored.";
            return Err(ApiError(StatusCode::SERVICE_UNAVAILABLE, why.into()));
        }
    }
    app.metrics.approvals.with_label_values(&[if approve { "approved" } else { "refused" }]).inc();
    // A call held open on this replica goes on now. The others hear of it from the database.
    app.note_decided(&row.id);
    Ok(Json(view(app, op, &find(app, id).await?, false).await?))
}

async fn approve(State(app): State<App>, op: Operator, Path(id): Path<String>, body: Option<Json<Decision>>) -> Api {
    decide(&app, &op, &id, true, body.map(|b| b.0).unwrap_or_default()).await
}

async fn refuse(State(app): State<App>, op: Operator, Path(id): Path<String>, body: Option<Json<Decision>>) -> Api {
    decide(&app, &op, &id, false, body.map(|b| b.0).unwrap_or_default()).await
}

#[cfg(test)]
mod tests {
    use super::*;

    /// With Slack the address of the receiver is the secret. Whatever goes wrong, it is not repeated.
    #[tokio::test]
    async fn what_is_said_about_a_failed_notice_never_names_its_address() {
        // Nothing listens on port 1 of this machine.
        let client = reqwest::Client::builder().no_proxy().build().unwrap();
        let failed = client.post("http://127.0.0.1:1/services/T0/B0/s3cret").send().await.expect_err("nothing listens there");
        assert!(failed.to_string().contains("s3cret"), "the test needs an error that names the address: {failed}");
        let said = undelivered(failed).to_string();
        assert!(!said.contains("s3cret") && !said.contains("127.0.0.1"), "{said}");

        let mistyped = crate::egress::EgressError::BadUrl("hooks.example/services/T0/B0/s3cret".into());
        assert!(!unaddressed(&mistyped).contains("s3cret"));
        let private = crate::egress::EgressError::Blocked("10.0.0.8".into());
        assert!(unaddressed(&private).contains("10.0.0.8") && unaddressed(&private).contains("KRONBORG_EGRESS_ALLOW"));
    }
}
