//! The path of one tool call: grant, limits, validation, confirmation, upstream, redaction, audit.

use crate::approvals::{self, Look, Waited};
use crate::audit::{Event, Slot};
use crate::connections;
use crate::domain::ConfirmBy;
use crate::limits::Verdict;
use crate::redact::{Redactor, class_name};
use crate::show::{self, Shown};
use crate::state::{App, Caller, Exposed, LiveServer};
use crate::upstream;
use kronborg_compiler::{DataClass, analyze, canonical};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Instant;

pub struct Request<'a> {
    pub server: &'a Arc<LiveServer>,
    pub caller: &'a Caller,
    pub name: &'a str,
    pub args: Map<String, Value>,
    /// Whether the client can show a confirmation form.
    pub can_elicit: bool,
    /// Whether the client can ask the person to open an address in their browser (elicitation in URL mode).
    pub can_open: bool,
    /// Whether the protocol version has multi round-trip requests at all.
    pub modern: bool,
    pub input_responses: Option<&'a Value>,
    pub request_state: Option<&'a str>,
    pub client: String,
    pub traceparent: Option<&'a str>,
    /// The run the agent says this call belongs to.
    pub run: Option<&'a str>,
}

pub enum Outcome {
    /// A `CallToolResult` body.
    Result(Value),
    UnknownTool,
    /// The client must declare elicitation to run this tool.
    NeedsElicitation,
    Unavailable(&'static str),
}

/// What a held call is told when its key stopped being good while it waited.
const KEY_GONE: &str = "The key that this call came with was revoked while the call waited for its approval, or its agent was removed \
                        or turned off. The call was not run.";
const CONFIRM_KEY: &str = "confirm";
const CONFIRM_SECONDS: i64 = 300;

/// Sealed into `requestState`, so the client carries it but cannot read or change it.
#[derive(Serialize, Deserialize)]
struct Confirmation {
    server: String,
    caller: String,
    tool: String,
    /// Covers the tool definition too, so an approval cannot carry over to a changed tool.
    digest: String,
    expires: i64,
    nonce: String,
}

fn error(text: impl Into<String>) -> Value {
    json!({ "content": [{ "type": "text", "text": text.into() }], "isError": true })
}

/// Fills the audit slot even if the client disconnects and the request future is dropped.
struct Recorder<'a> {
    app: &'a App,
    slot: Option<Slot>,
    start: Instant,
    actor: String,
    server: String,
    service: String,
    tool: String,
    detail: Value,
}

impl Recorder<'_> {
    fn event(&mut self, outcome: &str) -> Event {
        let ms = self.start.elapsed().as_secs_f64();
        self.app.metrics.calls.with_label_values(&[&self.server, &self.service, &self.tool, outcome]).inc();
        self.app.metrics.call_seconds.with_label_values(&[&self.server]).observe(ms);
        self.detail["ms"] = ((ms * 100_000.0).round() / 100.0).into();
        Event {
            kind: "call",
            actor: self.actor.clone(),
            action: self.tool.clone(),
            target: format!("{}/{}", self.server, self.service),
            outcome: outcome.into(),
            detail: self.detail.take(),
        }
    }

    /// Records the outcome and answers with `body`, unless the record could not be written.
    async fn done(self, outcome: &str, body: Value) -> Outcome {
        match self.finish(outcome).await {
            Ok(()) => Outcome::Result(body),
            Err(m) => Outcome::Unavailable(m),
        }
    }

    /// Refuses the call of a stopped caller, before anything else was decided about it.
    ///
    /// The first refusals of a minute get a record each. The rest are counted in the metrics now,
    /// and in the log as one sum with the others of that minute: see `App::record_refusal`.
    async fn stopped(mut self, stop: crate::state::Stopped) -> Outcome {
        self.detail["stopped"] = stop.scope().into();
        let body = error(stop.message());
        if self.app.record_refusal(&self.actor, &self.server, stop.scope(), chrono::Utc::now().timestamp()) {
            return self.done("paused", body).await;
        }
        let _ = self.event("paused");
        self.slot = None;
        Outcome::Result(body)
    }

    /// Records that the call starts to wait for an approver, and gives its place in the log back.
    ///
    /// A call can wait for a minute, and there can be many of them. A place in the log that was
    /// kept for all that time would be missing for the calls that do run. So a call that waits
    /// has this record now, and a second one if it goes on, from a place it asks for then.
    fn wait(&mut self, outcome: &str) {
        let Some(slot) = self.slot.take() else { return };
        let kept = self.detail.clone();
        slot.fill(self.event(outcome));
        self.detail = kept;
        self.start = Instant::now();
    }

    /// Takes a place in the log again, for a call that goes on after waiting.
    async fn go_on(&mut self) -> bool {
        if self.slot.is_none() {
            self.slot = self.app.audit.reserve().await.ok();
        }
        self.slot.is_some()
    }

    async fn finish(mut self, outcome: &str) -> Result<(), &'static str> {
        let e = self.event(outcome);
        let Some(slot) = self.slot.take() else { return Ok(()) };
        if self.app.config.audit_sync {
            let done = slot.fill_sync(e);
            tokio::time::timeout(std::time::Duration::from_secs(5), done)
                .await
                .ok()
                .and_then(Result::ok)
                .ok_or("The call ran, but its audit record could not be confirmed.")
        } else {
            slot.fill(e);
            Ok(())
        }
    }
}

impl Drop for Recorder<'_> {
    fn drop(&mut self) {
        if self.slot.is_some() {
            let e = self.event("cancelled");
            if let Some(slot) = self.slot.take() {
                slot.fill(e);
            }
        }
    }
}

/// `search_tools`, which finds tools on a server in search mode.
///
/// It reaches no upstream, and it is still a call: it is limited like one, so that searching cannot
/// be used to load the gateway, and it is recorded like one, with the names of its arguments.
pub async fn search(app: &App, server: &Arc<LiveServer>, caller: &Caller, args: &Map<String, Value>, client: String) -> Outcome {
    let Ok(slot) = app.audit.reserve().await else {
        return Outcome::Unavailable("The audit log is unavailable, so calls are paused.");
    };
    let mut rec = Recorder {
        app,
        slot: Some(slot),
        start: Instant::now(),
        actor: caller.label.clone(),
        server: server.server.slug.clone(),
        service: String::new(),
        tool: SEARCH.into(),
        detail: json!({ "client": client, "arguments": args.keys().collect::<Vec<_>>() }),
    };
    rec.detail["arguments_digest"] = app.keys.digest(&canonical(&Value::Object(args.clone()))).into();
    if let Some(stop) = app.stopped(caller) {
        return rec.stopped(stop).await;
    }
    let now = chrono::Utc::now().timestamp();
    let key = format!("{}|{}", server.server.slug, caller.label);
    if let Verdict::Limited(s) = app.limiter.per_minute(&key, server.server.rate_per_minute, now).await {
        return rec.done("rate_limited", error(format!("Rate limit reached. Try again in {s} seconds."))).await;
    }
    let query = args.get("query").and_then(Value::as_str).unwrap_or_default();
    let limit = args.get("limit").and_then(Value::as_u64).unwrap_or(5).clamp(1, 20) as usize;
    let visible: Vec<_> = server.visible(caller).collect();
    let hits: Vec<&Value> = crate::search::rank(&visible, query, limit).into_iter().map(|t| &t.listing).collect();
    (rec.detail["searched"], rec.detail["found"]) = (visible.len().into(), hits.len().into());
    let body = json!({ "tools": hits, "searched": visible.len() });
    let text = if hits.is_empty() { format!("No match among {} tools. Try other words.", visible.len()) } else { body.to_string() };
    rec.done("ok", json!({ "content": [{ "type": "text", "text": text }], "structuredContent": body, "isError": false })).await
}

/// Continues the client's trace, or starts one. Returns the header for the upstream and the trace id.
fn trace(incoming: Option<&str>) -> (String, String) {
    let hex = kronborg_compiler::hex;
    let span = hex(&crate::crypto::random_bytes::<8>());
    let parts: Vec<&str> = incoming.unwrap_or_default().split('-').collect();
    let valid =
        parts.len() == 4 && [2, 32, 16, 2].iter().zip(&parts).all(|(n, p)| p.len() == *n && p.bytes().all(|b| b.is_ascii_hexdigit()));
    let (id, flags) =
        if valid { (parts[1].to_string(), parts[3].to_string()) } else { (hex(&crate::crypto::random_bytes::<16>()), "01".into()) };
    (format!("00-{id}-{span}-{flags}"), id)
}

pub async fn run(app: &App, rq: Request<'_>) -> Outcome {
    let start = Instant::now();
    let Ok(slot) = app.audit.reserve().await else {
        return Outcome::Unavailable("The audit log is unavailable, so calls are paused.");
    };
    let (traceparent, trace_id) = trace(rq.traceparent);
    let found = rq.server.tools.get(rq.name);
    let mut rec = Recorder {
        app,
        slot: Some(slot),
        start,
        actor: rq.caller.label.clone(),
        server: rq.server.server.slug.clone(),
        service: found.map(|t| t.service.service.slug.clone()).unwrap_or_default(),
        // A made-up name must not become a metric label.
        tool: found.map_or("unknown".into(), |t| t.name.clone()),
        detail: json!({ "trace": trace_id, "client": rq.client }),
    };
    crate::otel::mark(&mut rec.detail, rq.traceparent, &traceparent);
    rq.run.into_iter().for_each(|run| rec.detail["run"] = run.into());
    // A stop comes before everything else: before access, so that a stopped caller learns nothing
    // new, and before a confirmation, so that one given earlier cannot be used now. It is read from
    // the configuration as it is at this moment, not as it was when the request came in.
    if let Some(stop) = app.stopped(rq.caller) {
        return rec.stopped(stop).await;
    }
    let grant = found.and_then(|t| rq.server.grant(rq.caller, &t.name, t.tool.risk));
    let (Some(tool), Some(grant)) = (found, grant) else {
        // The reply is the same whether the tool is missing or forbidden. The log knows which.
        rec.detail["requested"] = rq.name.chars().take(128).collect::<String>().into();
        let outcome = if found.is_some() { "denied" } else { "unknown_tool" };
        let _ = rec.finish(outcome).await;
        return Outcome::UnknownTool;
    };
    let args = Value::Object(rq.args);
    rec.detail["risk"] = tool.tool.risk.as_str().into();
    rec.detail["definition"] = tool.tool.hash[..16].into();
    rec.detail["digest"] = tool.digest.as_str().into();
    if let Some(e) = tool.tool.effect_in_force() {
        rec.detail["effect"] = e.class().as_str().into();
    }
    // A reviewer's declaration is named as that, with the class the reviewer gave.
    if let Some(d) = &tool.tool.declared {
        if tool.tool.effect.is_none() {
            rec.detail["effect"] = d.class.as_str().into();
        }
        rec.detail["effect_declared_by"] = d.by.as_str().into();
    }
    rec.detail["arguments"] = json!(args.as_object().map(|m| m.keys().collect::<Vec<_>>()));
    rec.detail["arguments_digest"] = app.keys.digest(&canonical(&args)).into();

    macro_rules! stop {
        ($outcome:expr, $text:expr) => {{
            let text = $text;
            return match rec.finish($outcome).await {
                Ok(()) => Outcome::Result(error(text)),
                Err(m) => Outcome::Unavailable(m),
            };
        }};
    }

    let now = chrono::Utc::now().timestamp();
    let key = format!("{}|{}", rq.server.server.slug, rq.caller.label);
    if let Verdict::Limited(s) = app.limiter.per_minute(&key, rq.server.server.rate_per_minute, now).await {
        stop!("rate_limited", format!("Rate limit reached. Try again in {s} seconds."));
    }

    let validator = match tool.validator() {
        Ok(v) => v,
        Err(e) => {
            tracing::error!(tool = %tool.name, error = %e, "the input schema does not compile");
            stop!("misconfigured", "This tool's input schema is invalid, so the gateway cannot check the arguments.");
        }
    };
    let problems: Vec<String> = validator
        .iter_errors(&args)
        .take(5)
        .map(|e| {
            let at = e.instance_path().to_string();
            let m: String = e.to_string().chars().take(300).collect();
            if at.is_empty() { m } else { format!("{at}: {m}") }
        })
        .collect();
    if !problems.is_empty() {
        stop!("invalid_arguments", format!("The arguments do not match the tool's schema:\n- {}", problems.join("\n- ")));
    }

    // What a caller is told who has no account connected at the tool's service. A person is told
    // where to connect one, as a question where the client can open an address for them and as a
    // normal result otherwise. An agent's key cannot connect anything: an administrator does that.
    macro_rules! unconnected {
        ($service:expr, $owner:expr) => {{
            let (svc, owner): (&crate::domain::Service, &str) = ($service, $owner);
            if rq.caller.person.is_none() {
                stop!("no_person", connections::agent_unconnected(svc));
            }
            let answered = rq.input_responses.and_then(|r| r.get(connections::CONNECT_KEY)).and_then(|a| a["action"].as_str());
            match answered {
                Some("decline" | "cancel") => {
                    rec.detail["identity"]["asked"] = "declined".into();
                    stop!("connection_needed", connections::declined(svc));
                }
                // Asked once. A client that comes back and still has no account gets the plain words.
                None if rq.modern && rq.can_open => {
                    rec.detail["identity"]["asked"] = "url".into();
                    return rec.done("connection_needed", connections::ask(app, svc, owner)).await;
                }
                _ => return rec.done("connection_needed", connections::needed(app, svc, owner)).await,
            }
        }};
    }

    // A service where the API sees each caller as themselves is called for a person who signed in
    // at the issuer it names, or with the account that this caller connected. Asked here, before
    // anybody is asked to approve: a call that cannot be sent needs no approval.
    let owner = connections::owner_of(rq.caller);
    let whom = upstream::Whom { person: rq.caller.person.as_ref(), owner: owner.as_deref(), account: None };
    if let Some(identity) = &tool.service.service.identity {
        rec.detail["identity"] = json!({ "mode": identity.mode() });
        if let Err(e) = upstream::callable_as(identity, whom) {
            stop!(e.code(), e.to_string())
        }
        match &rq.caller.person {
            Some(p) => {
                rec.detail["identity"]["issuer"] = p.issuer.as_str().into();
                rec.detail["identity"]["subject"] = p.subject.as_str().into();
            }
            // An account that was connected for the agent itself.
            None => rec.detail["identity"]["agent"] = true.into(),
        }
        if connections::settings(Some(identity)).is_some() {
            let owner = owner.as_deref().expect("a caller that is somebody was found");
            match connections::exists(app, &tool.service.service.id, owner).await {
                Ok(true) => {}
                Ok(false) => unconnected!(&tool.service.service, owner),
                Err(e) => stop!(e.code(), e.to_string()),
            }
        }
    }

    // The declared preview form changes nothing, so it needs no confirmation. The tool carries a
    // preview only if a reviewer accepted the declaration; otherwise this is the full call.
    let preview = tool.tool.effect_in_force().is_some_and(|e| args.as_object().is_some_and(|a| e.is_preview(a)));
    if preview {
        rec.detail["preview"] = true.into();
    }
    // The server's rules on arguments. A set that waits for its review decides nothing: what it
    // would have done is counted and recorded, by rule and outcome. The set in effect can refuse
    // the call or make it wait for a person, and never lets anything through: what risk, access
    // and confirmation hold is held below as before. Neither record has a value of an argument.
    if let Some(waiting) = &rq.server.rules.shadow {
        let would = waiting.judge(rq.name, &args);
        app.shadow.count(&rq.server.server.id, &would);
        if would.holds() {
            rec.detail["policy_shadow"] = would.record();
        }
    }
    let ruled = rq.server.rules.live.as_ref().map(|set| set.judge(rq.name, &args)).filter(|v| v.holds());
    if let Some(v) = &ruled {
        rec.detail["policy"] = v.record();
        for h in &v.hits {
            app.metrics.policy_outcomes.with_label_values(&[h.outcome.as_str()]).inc();
        }
        if let Some(h) = v.refuses() {
            stop!("policy_refused", format!("A rule of this server refuses this call: {}", show::label(&h.sentence)));
        }
    }
    // What a person reads who is asked because of a rule. A rule holds the declared preview form
    // of a call like any other: that a preview changes nothing is the API's claim, and a rule whose
    // author trusts it says so in its condition.
    let because: Vec<String> = ruled.iter().flat_map(|v| &v.hits).map(|h| h.words()).collect();
    // The tool that runs. After a wait for an approver it is the one served then, which has to be
    // the one the approval was given for.
    let mut tool = tool.clone();
    if (rq.server.server.confirm_at.is_some_and(|c| tool.tool.risk >= c) && !grant.skip_confirmation && !preview) || !because.is_empty() {
        // Who is asked: the person at the client, or an approver. A caller without an identity
        // cannot ask an approver, so where the server would let the client ask, it does.
        let by = rq.server.server.confirm_by;
        let client_can = rq.modern && rq.can_elicit;
        let inbox = match by {
            ConfirmBy::Client => false,
            ConfirmBy::Inbox => true,
            ConfirmBy::ClientOrInbox => !client_can && approvals::can_ask(rq.caller),
        };
        if inbox && !approvals::can_ask(rq.caller) {
            stop!("confirmation_unavailable", "This tool needs an approver's yes, and a caller without an identity cannot ask for one.");
        }
        if inbox {
            let wait = std::time::Duration::from_secs(u64::from(rq.server.server.approval_wait_seconds.min(60)));
            let until = tokio::time::Instant::now() + wait;
            // Subscribed before the first look, so that no decision falls between a look and a wait.
            let mut heard = app.decided.subscribe();
            let mut rounds = 0;
            let granted = loop {
                rounds += 1;
                match approvals::look(app, rq.server, rq.caller, &tool, &args, &rec.detail, &because).await {
                    Look::Run(g) => break g,
                    Look::Refused { id, note } => {
                        rec.detail["approval"] = json!({ "id": id });
                        return rec.done("approval_refused", approvals::refused(&id, &note)).await;
                    }
                    Look::OwnKey { id } => {
                        rec.detail["approval"] = json!({ "id": id });
                        stop!(
                            "approval_by_key_issuer",
                            "This call is approved, but by the person who issued the key it came with, and two-person review is on. \
                             Nobody approves their own call, so it was not run through this key."
                        )
                    }
                    Look::Full => stop!(
                        "approval_inbox_full",
                        format!(
                            "{} of your calls are waiting for an approver already, which is the most that may. \
                             Wait until one of them is decided or expires.",
                            approvals::OPEN_PER_CALLER
                        )
                    ),
                    Look::TooLarge(n) => stop!(
                        "approval_too_large",
                        format!(
                            "This call needs an approver, and its arguments are too large to put before a person: \
                             {n} bytes, where {} is the most.",
                            approvals::MAX_ARGUMENT_BYTES
                        )
                    ),
                    Look::Unavailable => stop!("approval_unavailable", "The gateway cannot ask an approver right now. Try again shortly."),
                    Look::Waiting { id, expires_at, created } => {
                        rec.detail["approval"] = json!({ "id": id });
                        rec.wait(if created { "approval_requested" } else { "waiting_for_approval" });
                        let waited =
                            if rounds > 4 { Waited::NotYet } else { approvals::wait(app, rq.caller, &id, until, &mut heard).await };
                        // A decision and a stop can arrive together, and then the stop holds: the
                        // approval is not used up. A replica that no longer knows whether it is
                        // current does not go on either, as it would take no new call.
                        // The same holds for the key that the call came with: revoked while the
                        // call waited, it runs nothing, whatever an approver says afterwards.
                        let waited = match waited {
                            Waited::Decided => match app.stopped(rq.caller) {
                                Some(stop) => Waited::Stopped(stop),
                                None if app.stale() => Waited::NotYet,
                                None if !app.admits_still(rq.caller) => Waited::Gone,
                                None => Waited::Decided,
                            },
                            other => other,
                        };
                        match waited {
                            Waited::NotYet => return Outcome::Result(approvals::waiting(&id, expires_at)),
                            Waited::Decided | Waited::Stopped(_) | Waited::Gone if !rec.go_on().await => {
                                return Outcome::Unavailable("The audit log is unavailable, so calls are paused.");
                            }
                            Waited::Decided => {}
                            Waited::Stopped(stop) => {
                                rec.detail["stopped"] = stop.scope().into();
                                stop!("paused", stop.message())
                            }
                            Waited::Gone => stop!("key_revoked", KEY_GONE),
                        }
                    }
                }
            };
            rec.detail["confirmed"] = true.into();
            rec.detail["approval"] = json!({ "id": granted.id, "by": granted.by, "by_key_issuer": granted.by_key_issuer });
            // The call may have waited. Its key has to be good still, and what it was approved for
            // has to be what is served now: the same definition, on a server that still lets this
            // caller use it.
            if !app.admits_still(rq.caller) {
                stop!("key_revoked", KEY_GONE)
            }
            let snap = app.snap();
            let now_served = snap.servers.get(&rq.server.server.slug);
            let same = now_served
                .and_then(|s| s.tools.get(rq.name).filter(|t| s.grant(rq.caller, &t.name, t.tool.risk).is_some()))
                .filter(|t| t.tool.hash == tool.tool.hash && t.digest == tool.digest);
            // The rules may be other ones by now too. A person's yes does not outweigh a rule that refuses.
            let refused = now_served.and_then(|s| s.rules.live.as_ref()).map(|set| set.judge(rq.name, &args));
            if let Some(h) = refused.as_ref().and_then(|v| v.refuses()) {
                rec.detail["policy"] = refused.as_ref().expect("it refuses").record();
                stop!("policy_refused", format!("A rule of this server refuses this call: {}", show::label(&h.sentence)));
            }
            match same {
                Some(t) => tool = t.clone(),
                None => stop!(
                    "approval_outdated",
                    "The tool or your access to it changed while this call waited for its approval, so it was not run. \
                     Call again if it is still needed."
                ),
            }
        } else {
            match confirm(app, &rq.server.server.slug, rq.caller, &tool, &args, rq.input_responses, rq.request_state, now).await {
                Confirmed::Yes => rec.detail["confirmed"] = true.into(),
                Confirmed::Declined => stop!("declined", "The person declined this call. Do not retry it without asking them."),
                Confirmed::Rejected(why) => stop!("confirmation_rejected", why),
                Confirmed::Ask(state) if client_can => {
                    let shown = show::arguments(&args, &tool.tool.input_schema);
                    if !shown.complete() {
                        // The record says when a person decided on less than the whole call.
                        rec.detail["shown"] = json!({ "values": shown.values, "shortened": shown.shortened, "left_out": shown.left_out });
                    }
                    let _ = rec.finish("confirmation_requested").await;
                    return Outcome::Result(ask(&tool, &shown, &state, &because));
                }
                Confirmed::Ask(_) if rq.modern => {
                    let _ = rec.finish("confirmation_unavailable").await;
                    return Outcome::NeedsElicitation;
                }
                Confirmed::Ask(_) => stop!(
                    "confirmation_unavailable",
                    "This tool needs a person to confirm each call, and this client's protocol version cannot ask. \
                     Use a client that supports MCP 2026-07-28 elicitation, or ask an administrator to exempt this caller."
                ),
            }
        }
    }

    // Counted last, so a refused call does not use up quota.
    match app.limiter.per_day(&rq.caller.label, rq.caller.daily_quota, now).await {
        Verdict::Allowed => {}
        Verdict::Limited(s) => stop!("quota_exceeded", format!("Daily quota reached. It resets in {} minutes.", s / 60 + 1)),
        Verdict::Unavailable => stop!("quota_unavailable", "The gateway cannot check the daily quota right now. Try again shortly."),
    }

    // Asked once more at the last moment before the call leaves: checking the arguments, a person's
    // confirmation and the limits all took time, and a stop may have arrived meanwhile. From here on
    // the call is at the upstream, and no stop can take it back.
    if let Some(stop) = app.stopped(rq.caller) {
        rec.detail["stopped"] = stop.scope().into();
        stop!("paused", stop.message())
    }
    let at_upstream = app.at_upstream(&rq.caller.label);
    let args = args.as_object().cloned().unwrap_or_default();
    let sent = tokio::select! {
        r = upstream::call(app, &tool.service, &tool.tool, &args, &traceparent, whom) => r,
        stop = app.until_stopped(rq.caller) => {
            // The call is at the upstream, which may have acted on it or may yet. What it answers
            // is not passed on, and the record says that the call had left.
            drop(at_upstream);
            rec.detail["stopped"] = stop.scope().into();
            rec.detail["sent"] = true.into();
            stop!("paused", stop.message())
        }
    };
    drop(at_upstream);
    let reply = match sent {
        Ok(r) => r,
        // The account was there when the call was checked and is gone now: it ended while the call
        // waited, or its token could not be renewed.
        Err(upstream::UpstreamError::ConnectionNeeded) => {
            unconnected!(&tool.service.service, owner.as_deref().unwrap_or_default())
        }
        Err(e) => {
            if let upstream::UpstreamError::Unreachable(why) = &e {
                rec.detail["cause"] = why.as_str().into();
            }
            // An error can quote what the upstream said, so it is masked like a result.
            let mut red = Redactor::new(&rq.server.server.redact);
            let text = red.text(&e.to_string());
            note_masked(app, &mut rec, red.hits);
            stop!(e.code(), text)
        }
    };
    if let Some(s) = reply.status {
        rec.detail["status"] = s.into();
    }
    if let Some(who) = &reply.acted_as {
        // The subject that the exchanged token names: who the API saw. Never the token.
        rec.detail["identity"]["upstream_subject"] = who.as_str().into();
    }
    rec.detail["bytes"] = reply.bytes.into();
    let is_error = reply.is_error;
    let (body, hits, flagged) = shape(reply, &rq.server.server.redact);
    note_masked(app, &mut rec, hits);
    if !flagged.is_empty() {
        rec.detail["suspicious_output"] = json!(flagged);
    }
    // A call that ran and can be undone leaves its arguments, sealed, where its server keeps them.
    if !is_error
        && !preview
        && let Some(id) = crate::undo::keep(app, rq.server, rq.caller, &tool, &args, crate::runs::run_of(&rec.detail)).await
    {
        rec.detail["undo"] = json!({ "id": id });
    }
    match rec.finish(if is_error { "upstream_error" } else { "ok" }).await {
        Ok(()) => Outcome::Result(body),
        Err(m) => Outcome::Unavailable(m),
    }
}

/// Counts what was masked, in the metrics and in the call's record.
fn note_masked(app: &App, rec: &mut Recorder<'_>, hits: Vec<DataClass>) {
    if hits.is_empty() {
        return;
    }
    let mut by: BTreeMap<&str, u64> = BTreeMap::new();
    for h in hits {
        *by.entry(class_name(h)).or_default() += 1;
    }
    for (c, n) in &by {
        app.metrics.redactions.with_label_values(&[c]).inc_by(*n);
    }
    rec.detail["redacted"] = json!(by);
}

/// Redacts, then renders structured data as text too, for clients that only read text.
pub(crate) fn shape(mut r: upstream::Reply, classes: &[DataClass]) -> (Value, Vec<DataClass>, Vec<String>) {
    let mut red = Redactor::new(classes);
    let from_http = r.structured.is_some() && !r.content.iter().any(|c| c["type"] == "text" && r.status.is_none());
    if let Some(v) = &mut r.structured {
        red.value(v);
    }
    // Everything in a block reaches the model: its text, a link's address and name, an embedded
    // resource, annotations. Text that is itself JSON is masked field by field.
    r.content.iter_mut().for_each(|c| red.block(c));
    if from_http {
        let text = r.structured.as_ref().map(Value::to_string).unwrap_or_default();
        r.content.push(json!({ "type": "text", "text": text }));
    }
    let hits = red.hits;
    // Results are untrusted text. Flag what looks like instructions; do not try to rewrite it.
    let sample = Value::Array(r.content.iter().filter(|c| c["type"] == "text").map(|c| c["text"].clone()).collect());
    let flagged =
        analyze::injection(&[("result", &sample)]).into_iter().filter(|f| !f.message.contains("encoded blob")).map(|f| f.message).collect();
    let mut out = json!({ "content": r.content, "isError": r.is_error });
    if let Some(v) = r.structured {
        out["structuredContent"] = v;
    }
    (out, hits, flagged)
}

enum Confirmed {
    Yes,
    Declined,
    Rejected(&'static str),
    Ask(String),
}

#[allow(clippy::too_many_arguments)]
async fn confirm(
    app: &App,
    server: &str,
    caller: &Caller,
    tool: &Exposed,
    args: &Value,
    responses: Option<&Value>,
    state: Option<&str>,
    now: i64,
) -> Confirmed {
    // Bound to where the call goes (the compiled tool), to what the agent was shown (the published
    // definition) and to the arguments. A change to any of them makes the person's answer worthless.
    let digest = app.keys.digest(&format!("{}\n{}\n{}", tool.tool.hash, tool.digest, canonical(args)));
    let fresh = || {
        let c = Confirmation {
            server: server.into(),
            caller: caller.label.clone(),
            tool: tool.name.clone(),
            digest: digest.clone(),
            expires: now + CONFIRM_SECONDS,
            nonce: kronborg_compiler::hex(&crate::crypto::random_bytes::<16>()),
        };
        Confirmed::Ask(app.keys.seal("confirmation", &serde_json::to_vec(&c).expect("plain struct")))
    };
    let Some(state) = state else { return fresh() };
    let Some(c) = app.keys.open("confirmation", state).ok().and_then(|b| serde_json::from_slice::<Confirmation>(&b).ok()) else {
        return Confirmed::Rejected("The confirmation token is not valid.");
    };
    if c.server != server || c.caller != caller.label || c.tool != tool.name || c.digest != digest {
        return Confirmed::Rejected("The confirmation was given for a different call.");
    }
    if c.expires < now {
        return fresh();
    }
    let Some(answer) = responses.and_then(|r| r.get(CONFIRM_KEY)) else { return fresh() };
    if answer["action"] != "accept" || answer["content"][CONFIRM_KEY] != true {
        return Confirmed::Declined;
    }
    match app.db.redeem(&c.nonce, c.expires).await {
        Ok(true) => Confirmed::Yes,
        Ok(false) => Confirmed::Rejected("That confirmation was already used. Each one covers a single call."),
        Err(e) => {
            tracing::error!(error = %e, "cannot record a confirmation");
            Confirmed::Rejected("The confirmation could not be recorded, so the call was not made.")
        }
    }
}

fn ask(tool: &Exposed, shown: &Shown, state: &str, because: &[String]) -> Value {
    let (title, service) = (show::label(&tool.tool.title), show::label(&tool.service.service.name));
    // The rules that made the call wait, in the words their authors gave them.
    let held: String = because.iter().map(|b| format!("\nHeld because: {}", show::label(b))).collect();
    json!({
        "resultType": "input_required",
        "inputRequests": { CONFIRM_KEY: { "method": "elicitation/create", "params": {
            "mode": "form",
            "message": format!("Allow \"{title}\" ({service}, {})?{held}\n\n{}", tool.tool.risk.as_str(), shown.text),
            "requestedSchema": {
                "type": "object",
                "properties": { CONFIRM_KEY: { "type": "boolean", "title": "Run this call", "default": false } },
                "required": [CONFIRM_KEY],
            },
        } } },
        "requestState": state,
    })
}

pub const SEARCH: &str = "search_tools";
pub const CALL: &str = "call_tool";

pub fn search_listing() -> Vec<Value> {
    vec![
        json!({
            "name": SEARCH, "title": "Search tools",
            "description": "Find tools on this server by what they do. Returns the best matches with their input \
                            schemas. Then run one with call_tool.",
            "inputSchema": { "type": "object", "additionalProperties": false, "required": ["query"], "properties": {
                "query": { "type": "string", "description": "What you want to do, in a few words." },
                "limit": { "type": "integer", "minimum": 1, "maximum": 20, "default": 5, "description": "How many matches to return." } } },
            "annotations": { "title": "Search tools", "readOnlyHint": true, "destructiveHint": false, "idempotentHint": true, "openWorldHint": false },
        }),
        json!({
            "name": CALL, "title": "Call a tool",
            "description": "Run a tool found with search_tools.",
            "inputSchema": { "type": "object", "additionalProperties": false, "required": ["name"], "properties": {
                "name": { "type": "string", "description": "The tool's name, exactly as search_tools returned it." },
                "arguments": { "type": "object", "description": "Arguments that match the tool's input schema." } } },
            "annotations": { "title": "Call a tool", "readOnlyHint": false, "destructiveHint": true, "idempotentHint": false, "openWorldHint": true },
        }),
    ]
}
