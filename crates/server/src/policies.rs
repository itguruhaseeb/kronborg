//! Rules on a call's arguments, per server.
//!
//! A rule is a condition on the arguments of a call, a sentence for the people who meet it, the
//! tools it is about and what happens when it holds: the call waits for a person, or it is refused.
//! Rules only narrow. Nothing here can let a call through that risk, access or confirmation hold.
//!
//! The condition is written in CEL. Whatever goes wrong while one is evaluated (an error, a value
//! of another type, an answer that is not yes or no, a limit) makes the call wait for a person: a
//! rule that cannot be evaluated never lets a call through and is never dropped silently.
//!
//! A set of rules is reviewed like a revision. What is approved is named by a hash of the rules, a
//! set that waits decides nothing and only counts what it would have done, and no record, log line
//! or metric holds a value of an argument: they hold the rule's identifier, the set's hash and the outcome.

use crate::admin::ApiError;
use crate::audit::Event;
use crate::auth::{self, Operator};
use crate::db::{Db, Table};
use crate::domain::{Role, Server, now};
use crate::state::{App, Exposed};
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::routing::{get, post};
use axum::{Json, Router};
use cel::common::ast::{EntryExpr, Expr, IdedExpr};
use cel::{Context, Deadline, Env, ExecutionError, Program, RuntimeOptions, Value as Cel};
use dashmap::DashMap;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sqlx::Row;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

/// The most rules a set may have.
pub const MAX_RULES: usize = 100;
/// The longest condition, in bytes.
pub const MAX_CONDITION: usize = 2000;
/// The longest sentence, in characters.
pub const MAX_SENTENCE: usize = 200;
/// How many times the loops of one condition may go round for one call.
pub const MAX_ITERATIONS: u64 = 10_000;
/// How long all the rules of a set together may take for one call.
pub const MAX_TIME: Duration = Duration::from_millis(25);

/// The name that stands for every tool of the server.
pub const EVERY_TOOL: &str = "*";
/// What a person reads when a rule made a call wait because it could not be evaluated.
pub const UNEVALUATED: &str = "the rule could not be evaluated";
const NOT_APPROVED: &str = "the rules stored for this server are not the ones that were approved";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Effect {
    /// The call waits for a person.
    Ask,
    /// The call is not run.
    Refuse,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Rule {
    pub id: String,
    /// For the people who meet the rule: the approver of a held call, and the caller of a refused one.
    pub sentence: String,
    /// The tools it is about, by their names on the server, or `*` for all of them.
    pub tools: Vec<String>,
    /// The condition, in CEL. `args` are the call's arguments and `tool` is the tool's name.
    pub when: String,
    pub effect: Effect,
}

/// The file a set is written in.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct File {
    #[serde(default)]
    pub rules: Vec<Rule>,
}

/// A set of rules as it was proposed, and who decided on it.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Set {
    /// Names exactly these rules, in this order.
    pub hash: String,
    pub rules: Vec<Rule>,
    pub by: String,
    pub at: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub decided_by: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub decided_at: Option<String>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub note: String,
}

/// What is stored for a server: the set in effect, and the one that waits for a decision.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Stored {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub live: Option<Set>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub waiting: Option<Set>,
}

/// The hash of a set: of its rules as they are written down, in their order.
pub fn hash(rules: &[Rule]) -> String {
    use sha2::Digest;
    let text = serde_json::to_string(rules).expect("rules always serialize");
    sha2::Sha256::digest(text.as_bytes()).iter().map(|b| format!("{b:02x}")).collect()
}

fn env() -> Arc<Env> {
    static ENV: OnceLock<Arc<Env>> = OnceLock::new();
    ENV.get_or_init(|| {
        let mut env = Env::stdlib();
        env.set_options(RuntimeOptions::default().with_max_iterations(MAX_ITERATIONS));
        Arc::new(env)
    })
    .clone()
}

/// The path from `args` that an expression spells, as in `args.body.amount` and `args["body"].amount`.
fn path(e: &IdedExpr) -> Option<Vec<String>> {
    match &e.expr {
        Expr::Ident(n) if n == "args" => Some(vec![]),
        Expr::Select(s) => path(&s.operand).map(|mut p| {
            p.push(s.field.clone());
            p
        }),
        Expr::Call(c) if c.func_name == "_[_]" => match c.args.get(1).map(|a| &a.expr) {
            Some(Expr::Literal(cel::common::ast::LiteralValue::String(name))) => path(c.args.first()?).map(|mut p| {
                p.push(name.inner().to_string());
                p
            }),
            _ => None,
        },
        _ => None,
    }
}

/// The arguments a condition names, each as its path from `args`.
fn named(e: &IdedExpr, out: &mut BTreeSet<Vec<String>>) {
    if let Some(p) = path(e).filter(|p| !p.is_empty()) {
        out.insert(p);
    }
    match &e.expr {
        Expr::Select(s) => named(&s.operand, out),
        Expr::Call(c) => {
            c.target.iter().for_each(|t| named(t, out));
            c.args.iter().for_each(|a| named(a, out));
        }
        Expr::Comprehension(c) => {
            [&c.iter_range, &c.accu_init, &c.loop_cond, &c.loop_step, &c.result].into_iter().for_each(|x| named(x, out))
        }
        Expr::List(l) => l.elements.iter().for_each(|x| named(x, out)),
        Expr::Map(m) => m.entries.iter().for_each(|x| {
            if let EntryExpr::MapEntry(e) = &x.expr {
                named(&e.key, out);
                named(&e.value, out);
            }
        }),
        Expr::Struct(s) => s.entries.iter().for_each(|x| {
            if let EntryExpr::StructField(f) = &x.expr {
                named(&f.value, out);
            }
        }),
        Expr::Ident(_) | Expr::Literal(_) | Expr::Unspecified => {}
    }
}

/// The arguments among `names` that a tool's input schema does not have, as `body.amount`. Where
/// the schema lists no properties at some depth, anything may be there, so nothing below is missing.
fn gone(names: &BTreeSet<Vec<String>>, schema: &Value) -> Vec<String> {
    let mut missing = BTreeSet::new();
    for name in names {
        let mut at = schema;
        for (i, part) in name.iter().enumerate() {
            let Some(has) = at.get("properties").and_then(Value::as_object) else { break };
            match has.get(part) {
                Some(next) => at = next,
                None => {
                    missing.insert(name[..=i].join("."));
                    break;
                }
            }
        }
    }
    missing.into_iter().collect()
}

struct Ready {
    rule: Rule,
    /// Absent where the stored condition does not compile: then every call in its scope waits.
    program: Option<Program>,
    names: BTreeSet<Vec<String>>,
    /// By tool: the arguments the condition names that the tool no longer has.
    gone: BTreeMap<String, Vec<String>>,
}

impl Ready {
    fn about(&self, tool: &str) -> bool {
        self.rule.tools.iter().any(|t| t == EVERY_TOOL || t == tool)
    }
}

/// A set made ready for calls.
pub struct Compiled {
    pub hash: String,
    rules: Vec<Ready>,
    /// The stored rules are not the ones the stored hash names.
    broken: bool,
}

/// Why a rule could not be evaluated. Never the engine's own words, which can hold a value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Why {
    Error,
    NotYesOrNo,
    Limit,
    ArgumentGone,
    NotApproved,
}

impl Why {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Error => "error",
            Self::NotYesOrNo => "not_yes_or_no",
            Self::Limit => "limit",
            Self::ArgumentGone => "argument_gone",
            Self::NotApproved => "not_approved",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    Ask,
    Refuse,
    Unevaluated(Why),
}

impl Outcome {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Ask => "ask",
            Self::Refuse => "refuse",
            Self::Unevaluated(_) => "unevaluated",
        }
    }
}

/// A rule that did something to a call.
#[derive(Debug, Clone, PartialEq)]
pub struct Hit {
    pub rule: String,
    pub sentence: String,
    pub outcome: Outcome,
}

impl Hit {
    /// What a person reads.
    pub fn words(&self) -> String {
        match self.outcome {
            Outcome::Unevaluated(Why::NotApproved) => self.sentence.clone(),
            Outcome::Unevaluated(_) => format!("{UNEVALUATED} ({}: {})", self.rule, self.sentence),
            _ => self.sentence.clone(),
        }
    }
}

/// What a set says about one call.
#[derive(Debug, Clone, PartialEq)]
pub struct Verdict {
    pub set: String,
    pub hits: Vec<Hit>,
}

impl Verdict {
    /// The rule that refuses the call. A rule that refuses wins over rules that ask.
    pub fn refuses(&self) -> Option<&Hit> {
        self.hits.iter().find(|h| h.outcome == Outcome::Refuse)
    }
    /// The call has to wait for a person.
    pub fn holds(&self) -> bool {
        !self.hits.is_empty()
    }
    /// For a record: identifiers and outcomes, and nothing of the call.
    pub fn record(&self) -> Value {
        let rules: Vec<Value> = self
            .hits
            .iter()
            .map(|h| match h.outcome {
                Outcome::Unevaluated(why) => json!({ "rule": h.rule, "outcome": h.outcome.as_str(), "why": why.as_str() }),
                _ => json!({ "rule": h.rule, "outcome": h.outcome.as_str() }),
            })
            .collect();
        json!({ "set": self.set, "rules": rules })
    }
}

impl Compiled {
    /// Makes a stored set ready for the tools a server has now.
    pub fn new(set: &Set, tools: &BTreeMap<String, Arc<Exposed>>) -> Self {
        let rules = set
            .rules
            .iter()
            .map(|rule| {
                let program = env().compile(&rule.when).ok();
                let mut names = BTreeSet::new();
                if let Some(p) = &program {
                    named(p.expression(), &mut names);
                }
                let mut r = Ready { rule: rule.clone(), program, names, gone: BTreeMap::new() };
                r.gone = tools
                    .iter()
                    .filter(|(name, _)| r.about(name))
                    .map(|(name, t)| (name.clone(), gone(&r.names, &t.tool.input_schema)))
                    .filter(|(_, missing)| !missing.is_empty())
                    .collect();
                r
            })
            .collect();
        Self { hash: set.hash.clone(), rules, broken: hash(&set.rules) != set.hash }
    }

    /// What the set says about a call of `tool` with `args`.
    pub fn judge(&self, tool: &str, args: &Value) -> Verdict {
        let mut hits = vec![];
        if self.broken {
            hits.push(Hit { rule: String::new(), sentence: NOT_APPROVED.into(), outcome: Outcome::Unevaluated(Why::NotApproved) });
            return Verdict { set: self.hash.clone(), hits };
        }
        let about: Vec<&Ready> = self.rules.iter().filter(|r| r.about(tool)).collect();
        if about.is_empty() {
            return Verdict { set: self.hash.clone(), hits };
        }
        let deadline = Deadline::after(MAX_TIME);
        // The arguments are turned into the engine's values once, for all rules.
        let mut ctx = Context::with_env(env());
        let ready = ctx.add_variable("tool", tool).is_ok() && ctx.add_variable("args", args).is_ok();
        ctx.set_interrupt(&deadline);
        for r in about {
            let outcome = match &r.program {
                _ if !ready => Some(Outcome::Unevaluated(Why::Error)),
                _ if r.gone.contains_key(tool) => Some(Outcome::Unevaluated(Why::ArgumentGone)),
                None => Some(Outcome::Unevaluated(Why::Error)),
                // The time is up for the whole set: what was not asked is not known.
                Some(_) if std::time::Instant::now() >= deadline.instant() => Some(Outcome::Unevaluated(Why::Limit)),
                Some(p) => match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| p.execute(&ctx))) {
                    Ok(Ok(Cel::Bool(true))) => Some(match r.rule.effect {
                        Effect::Ask => Outcome::Ask,
                        Effect::Refuse => Outcome::Refuse,
                    }),
                    Ok(Ok(Cel::Bool(false))) => None,
                    Ok(Ok(_)) => Some(Outcome::Unevaluated(Why::NotYesOrNo)),
                    Ok(Err(ExecutionError::Interrupted | ExecutionError::IterationBudgetExceeded { .. })) => {
                        Some(Outcome::Unevaluated(Why::Limit))
                    }
                    Ok(Err(_)) | Err(_) => Some(Outcome::Unevaluated(Why::Error)),
                },
            };
            if let Some(outcome) = outcome {
                hits.push(Hit { rule: r.rule.id.clone(), sentence: r.rule.sentence.clone(), outcome });
            }
        }
        Verdict { set: self.hash.clone(), hits }
    }

    /// What a person should know about each rule on this server now, by rule.
    fn notes(&self, tools: &BTreeMap<String, Arc<Exposed>>) -> BTreeMap<String, Vec<String>> {
        let mut notes: BTreeMap<String, Vec<String>> = BTreeMap::new();
        for r in &self.rules {
            let mut n = vec![];
            if r.program.is_none() {
                n.push("The condition cannot be read, so every call of these tools waits for a person.".to_string());
            }
            for t in r.rule.tools.iter().filter(|t| *t != EVERY_TOOL && !tools.contains_key(*t)) {
                n.push(format!("This server has no tool named {t} now, so the rule holds nothing there."));
            }
            for (tool, missing) in &r.gone {
                n.push(format!(
                    "{tool} no longer has the argument{} {}, so every call of it waits for a person until the rules are changed.",
                    if missing.len() == 1 { "" } else { "s" },
                    missing.join(", ")
                ));
            }
            if !n.is_empty() {
                notes.insert(r.rule.id.clone(), n);
            }
        }
        notes
    }
}

/// The rules of one server as its calls meet them.
#[derive(Default, Clone)]
pub struct Rules {
    pub live: Option<Arc<Compiled>>,
    /// Waits for a decision: decides nothing, and is counted.
    pub shadow: Option<Arc<Compiled>>,
}

impl Rules {
    pub fn new(stored: Option<&Stored>, tools: &BTreeMap<String, Arc<Exposed>>) -> Self {
        let ready = |s: &Option<Set>| s.as_ref().map(|s| Arc::new(Compiled::new(s, tools)));
        // A set without rules holds nothing, and costs a call nothing.
        let live = stored.and_then(|s| ready(&s.live)).filter(|c| c.broken || !c.rules.is_empty());
        Self { live, shadow: stored.and_then(|s| ready(&s.waiting)) }
    }
}

/// Checks a set before it is stored. The answer is for the person who wrote it.
pub fn check(rules: &[Rule], tools: &BTreeMap<String, Arc<Exposed>>) -> Result<(), String> {
    if rules.len() > MAX_RULES {
        return Err(format!("A set has at most {MAX_RULES} rules, and this one has {}.", rules.len()));
    }
    let mut ids = BTreeSet::new();
    for r in rules {
        let id = &r.id;
        if !crate::domain::valid_slug(id) {
            return Err(format!("A rule's id is 1 to 40 lowercase letters, digits and hyphens, and \"{id}\" is not."));
        }
        if !ids.insert(id) {
            return Err(format!("Two rules are called {id}."));
        }
        let sentence = r.sentence.trim();
        if sentence.is_empty() || sentence.chars().count() > MAX_SENTENCE || sentence.chars().any(char::is_control) {
            return Err(format!(
                "The rule {id} needs a sentence of one line and at most {MAX_SENTENCE} characters: it is what an approver reads."
            ));
        }
        if r.tools.is_empty() {
            return Err(format!("The rule {id} names no tool. Name the tools it is about, or * for all of this server."));
        }
        if let Some(t) = r.tools.iter().find(|t| *t != EVERY_TOOL && !tools.contains_key(*t)) {
            return Err(format!("The rule {id} names the tool {t}, which this server does not have."));
        }
        if r.when.trim().is_empty() || r.when.len() > MAX_CONDITION {
            return Err(format!("The rule {id} needs a condition of at most {MAX_CONDITION} bytes."));
        }
        let program = env().compile(&r.when).map_err(|e| {
            let first = e.to_string().lines().next().unwrap_or_default().chars().take(200).collect::<String>();
            format!("The condition of the rule {id} cannot be read: {first}")
        })?;
        if let Some(other) = program.references().variables().into_iter().find(|v| !matches!(*v, "args" | "tool")) {
            return Err(format!(
                "The condition of the rule {id} names {other}. A condition knows args, the call's arguments, and tool, the tool's name."
            ));
        }
        let mut names = BTreeSet::new();
        named(program.expression(), &mut names);
        for (name, t) in tools.iter().filter(|(name, _)| r.tools.iter().any(|x| x == EVERY_TOOL || x == *name)) {
            if let Some(missing) = gone(&names, &t.tool.input_schema).first() {
                return Err(format!(
                    "The rule {id} names the argument {missing}, which the tool {name} does not have. Every call of that tool would wait \
                     for a person. Name the tools that have it."
                ));
            }
        }
    }
    Ok(())
}

// ---- What is stored ----

const TABLES: &[&str] = &[
    "CREATE TABLE IF NOT EXISTS policies (server_id TEXT PRIMARY KEY, doc TEXT NOT NULL)",
    "CREATE TABLE IF NOT EXISTS policy_shadow (server_id TEXT NOT NULL, set_hash TEXT NOT NULL, rule TEXT NOT NULL, outcome TEXT NOT NULL, \
     n BIGINT NOT NULL, PRIMARY KEY (server_id, set_hash, rule, outcome))",
];

/// Creates the tables. Not a migration: earlier versions never touch them, and still start on this database.
pub async fn prepare(db: &Db) -> anyhow::Result<()> {
    db.prepare(TABLES).await
}

pub async fn all(db: &Db) -> anyhow::Result<HashMap<String, Stored>> {
    let rows = sqlx::query("SELECT server_id, doc FROM policies").fetch_all(&db.pool).await?;
    rows.iter().map(|r| Ok((r.try_get::<String, _>("server_id")?, serde_json::from_str(r.try_get::<&str, _>("doc")?)?))).collect()
}

async fn one(db: &Db, server_id: &str) -> anyhow::Result<Stored> {
    let row = sqlx::query("SELECT doc FROM policies WHERE server_id = $1").bind(server_id).fetch_optional(&db.pool).await?;
    Ok(match row {
        Some(r) => serde_json::from_str(r.try_get::<&str, _>("doc")?)?,
        None => Stored::default(),
    })
}

/// Changes what is stored for a server without losing what another request or replica wrote in
/// between: the write happens only if the document is still the one that was read.
async fn modify<E>(db: &Db, server_id: &str, mut change: impl FnMut(&mut Stored) -> Result<(), E>) -> anyhow::Result<Result<Stored, E>> {
    loop {
        let row = sqlx::query("SELECT doc FROM policies WHERE server_id = $1").bind(server_id).fetch_optional(&db.pool).await?;
        let before: Option<String> = row.map(|r| r.try_get("doc")).transpose()?;
        let mut v: Stored = before.as_deref().map(serde_json::from_str).transpose()?.unwrap_or_default();
        if let Err(e) = change(&mut v) {
            return Ok(Err(e));
        }
        let after = serde_json::to_string(&v)?;
        let written = match &before {
            Some(b) if *b == after => 1,
            Some(b) => {
                let q = sqlx::query("UPDATE policies SET doc = $1 WHERE server_id = $2 AND doc = $3").bind(&after).bind(server_id).bind(b);
                q.execute(&db.pool).await?.rows_affected()
            }
            None => {
                let q = sqlx::query("INSERT INTO policies (server_id, doc) VALUES ($1, $2) ON CONFLICT (server_id) DO NOTHING");
                q.bind(server_id).bind(&after).execute(&db.pool).await?.rows_affected()
            }
        };
        if written == 1 {
            return Ok(Ok(v));
        }
    }
}

/// Forgets what is stored for a server that is removed.
/// The rules of a server that name a tool by a name the change of the server would take from it,
/// while the tool stays under another name. Such a rule would hold nothing from then on, and no
/// reviewer would have seen that. As `rule (tool)`, for the set in effect and the one that waits.
pub async fn renamed(db: &Db, before: &Server, after: &Server) -> anyhow::Result<Vec<String>> {
    let stored = one(db, &before.id).await?;
    let sets: Vec<&Set> = stored.live.iter().chain(stored.waiting.iter()).collect();
    if sets.iter().all(|s| s.rules.is_empty()) {
        return Ok(vec![]);
    }
    let services = crate::state::tool_names(db, None).await?;
    let (was, will) = (crate::state::names_on(before, &services), crate::state::names_on(after, &services));
    // A name that another tool takes over is still a name the reviewer did not read the rule for.
    let lost: BTreeSet<&String> =
        was.iter().filter(|(tool, name)| will.get(*tool).is_some_and(|new| new != *name)).map(|(_, name)| name).collect();
    let mut out = BTreeSet::new();
    for set in sets {
        for r in &set.rules {
            for t in r.tools.iter().filter(|t| lost.contains(t)) {
                out.insert(format!("{} ({t})", r.id));
            }
        }
    }
    Ok(out.into_iter().collect())
}

pub async fn forget(db: &Db, server_id: &str) -> anyhow::Result<()> {
    sqlx::query("DELETE FROM policies WHERE server_id = $1").bind(server_id).execute(&db.pool).await?;
    sqlx::query("DELETE FROM policy_shadow WHERE server_id = $1").bind(server_id).execute(&db.pool).await?;
    Ok(())
}

// ---- What a waiting set would have done ----

/// The outcome under which the calls a waiting set looked at are counted.
const SEEN: &str = "seen";

/// Counts on this replica that are not yet stored: by server, set, rule and outcome.
#[derive(Default)]
pub struct Shadow(DashMap<(String, String, String, &'static str), u64>);

impl Shadow {
    /// Counts what a waiting set said about one call.
    pub fn count(&self, server_id: &str, v: &Verdict) {
        let add = |rule: &str, outcome: &'static str| {
            *self.0.entry((server_id.to_string(), v.set.clone(), rule.to_string(), outcome)).or_default() += 1;
        };
        add("", SEEN);
        for h in &v.hits {
            add(&h.rule, h.outcome.as_str());
        }
    }
}

/// Stores the counts of this replica. What cannot be stored is kept and tried again.
pub async fn flush(app: &App) {
    let keys: Vec<_> = app.shadow.0.iter().map(|e| e.key().clone()).collect();
    for key in keys {
        let Some((key, n)) = app.shadow.0.remove(&key) else { continue };
        let q = "INSERT INTO policy_shadow (server_id, set_hash, rule, outcome, n) VALUES ($1, $2, $3, $4, $5) \
                 ON CONFLICT (server_id, set_hash, rule, outcome) DO UPDATE SET n = policy_shadow.n + excluded.n";
        let stored = sqlx::query(q).bind(&key.0).bind(&key.1).bind(&key.2).bind(key.3).bind(n as i64).execute(&app.db.pool).await;
        if let Err(e) = stored {
            tracing::warn!(error = %e, "cannot store what a waiting set of rules would have done");
            *app.shadow.0.entry(key).or_default() += n;
            return;
        }
    }
}

/// What a waiting set would have done so far, on all replicas: the calls it looked at, and by rule
/// how many it would have held, refused, or could not evaluate.
async fn counted(db: &Db, server_id: &str, set: &Set) -> anyhow::Result<Value> {
    let rows = sqlx::query("SELECT rule, outcome, n FROM policy_shadow WHERE server_id = $1 AND set_hash = $2")
        .bind(server_id)
        .bind(&set.hash)
        .fetch_all(&db.pool)
        .await?;
    let mut seen = 0;
    let mut by_rule: BTreeMap<String, BTreeMap<String, i64>> = BTreeMap::new();
    for r in &rows {
        let (rule, outcome, n): (String, String, i64) = (r.try_get("rule")?, r.try_get("outcome")?, r.try_get("n")?);
        if outcome == SEEN {
            seen = n;
        } else {
            by_rule.entry(rule).or_default().insert(outcome, n);
        }
    }
    let rules: Vec<Value> = set
        .rules
        .iter()
        .map(|r| {
            let of = |o: &str| by_rule.get(&r.id).and_then(|m| m.get(o)).copied().unwrap_or(0);
            json!({ "rule": r.id, "ask": of("ask"), "refuse": of("refuse"), "unevaluated": of("unevaluated") })
        })
        .collect();
    Ok(json!({ "seen": seen, "rules": rules }))
}

// ---- The management API ----

type Api = Result<Json<Value>, ApiError>;

pub fn router() -> Router<App> {
    Router::new()
        .route("/servers/{id}/policies", get(read).put(propose))
        .route("/servers/{id}/policies/approve", post(approve))
        .route("/servers/{id}/policies/reject", post(reject))
}

fn fail(code: StatusCode, text: impl Into<String>) -> ApiError {
    ApiError(code, text.into())
}

async fn server(app: &App, id: &str) -> Result<Server, ApiError> {
    let all: Vec<Server> = app.db.list(Table::Servers).await?;
    all.into_iter().find(|s| s.id == id || s.slug == id).ok_or_else(|| fail(StatusCode::NOT_FOUND, "No such server."))
}

/// The tools the server has now. A server that is switched off serves none, so none are known.
fn tools_of(app: &App, s: &Server) -> BTreeMap<String, Arc<Exposed>> {
    app.snap().servers.get(&s.slug).map(|l| l.tools.clone()).unwrap_or_default()
}

const SWITCHED_OFF: &str = "This server is switched off, so the tools its rules would be about are not known. Switch it on first.";

async fn log(app: &App, op: &Operator, action: &str, target: &str, detail: Value) -> Result<(), ApiError> {
    let e = Event { kind: "admin", actor: op.label.clone(), action: action.into(), target: target.into(), outcome: "ok".into(), detail };
    Ok(app.audit.record(e).await?)
}

/// The file a set is written in, with its keys in a fixed order.
pub fn file(rules: &[Rule]) -> String {
    serde_saphyr::to_string(&File { rules: rules.to_vec() }).unwrap_or_default()
}

fn view(set: &Set, notes: BTreeMap<String, Vec<String>>) -> Value {
    let rules: Vec<Value> = set
        .rules
        .iter()
        .map(|r| {
            let mut v = json!(r);
            v["notes"] = json!(notes.get(&r.id).cloned().unwrap_or_default());
            v
        })
        .collect();
    json!({ "hash": set.hash, "rules": rules, "file": file(&set.rules), "by": set.by, "at": set.at,
            "decided_by": set.decided_by, "decided_at": set.decided_at, "note": set.note })
}

async fn shown(app: &App, s: &Server, op: &Operator) -> Result<Value, ApiError> {
    flush(app).await;
    let stored = one(&app.db, &s.id).await?;
    let tools = tools_of(app, s);
    let notes = |set: &Set| Compiled::new(set, &tools).notes(&tools);
    let live = stored.live.as_ref().map(|set| view(set, notes(set)));
    let mut waiting = Value::Null;
    if let Some(set) = &stored.waiting {
        waiting = view(set, notes(set));
        waiting["yours"] = auth::same_person(&set.by, &op.label).into();
        waiting["would"] = counted(&app.db, &s.id, set).await?;
    }
    Ok(json!({
        "server": s.slug, "two_person_review": app.config.two_person_review, "tools": tools.keys().collect::<Vec<_>>(),
        "live": live, "waiting": waiting,
        "limits": { "rules": MAX_RULES, "condition_bytes": MAX_CONDITION, "iterations": MAX_ITERATIONS, "milliseconds": MAX_TIME.as_millis() as u64 },
    }))
}

async fn read(State(app): State<App>, op: Operator, Path(id): Path<String>) -> Api {
    let s = server(&app, &id).await?;
    Ok(Json(shown(&app, &s, &op).await?))
}

#[derive(Deserialize)]
struct Proposal {
    /// The rules, or the file that holds them. One of the two.
    #[serde(default)]
    rules: Option<Vec<Rule>>,
    #[serde(default)]
    file: Option<String>,
}

const IN_EFFECT: &str = "These are the rules in effect on this server, so there is nothing to decide.";

/// A set is proposed, and waits for a decision. Nothing of it is in effect before that: until then
/// it only counts what it would have done.
async fn propose(State(app): State<App>, op: Operator, Path(id): Path<String>, Json(b): Json<Proposal>) -> Api {
    if !op.has(Role::Admin) {
        return Err(fail(StatusCode::FORBIDDEN, "This needs the admin role."));
    }
    let s = server(&app, &id).await?;
    let rules = match (b.rules, b.file) {
        (Some(rules), None) => rules,
        (None, Some(text)) => {
            let read: Result<File, _> = serde_saphyr::from_str(&text);
            // The parser's words can quote the file, which holds no value of any call.
            read.map_err(|e| {
                fail(StatusCode::BAD_REQUEST, format!("The file cannot be read: {}", e.to_string().chars().take(300).collect::<String>()))
            })?
            .rules
        }
        _ => return Err(fail(StatusCode::BAD_REQUEST, "Send either rules or file.")),
    };
    if !s.enabled {
        return Err(fail(StatusCode::CONFLICT, SWITCHED_OFF));
    }
    check(&rules, &tools_of(&app, &s)).map_err(|e| fail(StatusCode::BAD_REQUEST, e))?;
    let set = Set { hash: hash(&rules), rules, by: op.label.clone(), at: now(), decided_by: None, decided_at: None, note: String::new() };
    let mut replaced = None;
    let stored = modify(&app.db, &s.id, |st| {
        let live = st.live.as_ref().map(|l| l.hash.as_str());
        if live == Some(set.hash.as_str()) || (live.is_none() && set.rules.is_empty()) {
            return Err(fail(StatusCode::CONFLICT, IN_EFFECT));
        }
        replaced = st.waiting.as_ref().map(|w| w.hash.clone()).filter(|h| *h != set.hash);
        // The same rules again stay the proposal of whoever proposed them first.
        if st.waiting.as_ref().is_none_or(|w| w.hash != set.hash) {
            st.waiting = Some(set.clone());
        }
        Ok(())
    })
    .await??;
    // What the set before would have done says nothing about this one.
    if replaced.is_some() {
        sqlx::query("DELETE FROM policy_shadow WHERE server_id = $1 AND set_hash <> $2")
            .bind(&s.id)
            .bind(&set.hash)
            .execute(&app.db.pool)
            .await
            .ok();
    }
    app.commit().await?;
    let detail = json!({ "set": set.hash, "rules": set.rules.iter().map(|r| &r.id).collect::<Vec<_>>(),
                         "in_effect": stored.live.as_ref().map(|l| &l.hash), "replaces_waiting": replaced });
    log(&app, &op, "policy.proposed", &s.slug, detail).await?;
    Ok(Json(shown(&app, &s, &op).await?))
}

#[derive(Deserialize)]
struct Decide {
    /// The hash of the set that was read. A set that was changed since is another one.
    hash: String,
    #[serde(default)]
    note: String,
}

const NO_SUCH_SET: &str = "No set of rules with this hash waits for a decision on this server. It was changed or decided: read it again.";

async fn approve(State(app): State<App>, op: Operator, Path(id): Path<String>, Json(b): Json<Decide>) -> Api {
    if !op.has(Role::Reviewer) && !op.has(Role::Admin) {
        return Err(fail(StatusCode::FORBIDDEN, "This needs the reviewer or the admin role."));
    }
    let s = server(&app, &id).await?;
    let waiting = one(&app.db, &s.id).await?.waiting.filter(|w| w.hash == b.hash).ok_or_else(|| fail(StatusCode::CONFLICT, NO_SUCH_SET))?;
    if app.config.two_person_review && auth::same_person(&waiting.by, &op.label) {
        return Err(fail(
            StatusCode::FORBIDDEN,
            "Two-person review is on, so someone other than the person who proposed these rules has to approve them.",
        ));
    }
    // Asked once more before the decision: the tools of the server may have changed since the proposal.
    if !s.enabled {
        return Err(fail(StatusCode::CONFLICT, SWITCHED_OFF));
    }
    check(&waiting.rules, &tools_of(&app, &s)).map_err(|e| fail(StatusCode::CONFLICT, format!("{e} Nothing was approved.")))?;
    flush(&app).await;
    let would = counted(&app.db, &s.id, &waiting).await?;
    let mut before = None;
    modify(&app.db, &s.id, |st| {
        let Some(mut w) = st.waiting.take().filter(|w| w.hash == b.hash) else { return Err(fail(StatusCode::CONFLICT, NO_SUCH_SET)) };
        (w.decided_by, w.decided_at, w.note) = (Some(op.label.clone()), Some(now()), b.note.clone());
        before = st.live.as_ref().map(|l| l.hash.clone());
        // A set without rules puts nothing in effect.
        st.live = Some(w).filter(|w| !w.rules.is_empty());
        Ok(())
    })
    .await??;
    sqlx::query("DELETE FROM policy_shadow WHERE server_id = $1").bind(&s.id).execute(&app.db.pool).await.ok();
    app.commit().await?;
    let detail = json!({ "set": waiting.hash, "rules": waiting.rules.iter().map(|r| &r.id).collect::<Vec<_>>(), "proposed_by": waiting.by,
                         "replaces": before, "would": would, "note": b.note });
    log(&app, &op, "policy.approved", &s.slug, detail).await?;
    Ok(Json(shown(&app, &s, &op).await?))
}

/// A reviewer turns a waiting set down, or an administrator takes it away.
async fn reject(State(app): State<App>, op: Operator, Path(id): Path<String>, Json(b): Json<Decide>) -> Api {
    if !op.has(Role::Reviewer) && !op.has(Role::Admin) {
        return Err(fail(StatusCode::FORBIDDEN, "This needs the reviewer or the admin role."));
    }
    let s = server(&app, &id).await?;
    let mut gone = None;
    modify(&app.db, &s.id, |st| {
        gone = st.waiting.take().filter(|w| w.hash == b.hash);
        if gone.is_none() { Err(fail(StatusCode::CONFLICT, NO_SUCH_SET)) } else { Ok(()) }
    })
    .await??;
    let gone = gone.expect("checked above");
    flush(&app).await;
    sqlx::query("DELETE FROM policy_shadow WHERE server_id = $1").bind(&s.id).execute(&app.db.pool).await.ok();
    app.commit().await?;
    let detail =
        json!({ "set": gone.hash, "rules": gone.rules.iter().map(|r| &r.id).collect::<Vec<_>>(), "proposed_by": gone.by, "note": b.note });
    log(&app, &op, "policy.rejected", &s.slug, detail).await?;
    Ok(Json(shown(&app, &s, &op).await?))
}

/// For the review page of a revision: the rules in effect or waiting that are about a tool whose
/// input this revision changes or takes away, and the arguments they name that it no longer has.
pub fn touched(stored: &HashMap<String, Stored>, server: &Server, changed: &BTreeMap<String, Option<Value>>) -> Vec<Value> {
    let Some(st) = stored.get(&server.id) else { return vec![] };
    let mut out = vec![];
    for (state, set) in [("in effect", &st.live), ("waiting", &st.waiting)] {
        for r in set.iter().flat_map(|s| &s.rules) {
            let Ok(program) = env().compile(&r.when) else { continue };
            let mut names = BTreeSet::new();
            named(program.expression(), &mut names);
            for (tool, schema) in changed.iter().filter(|(t, _)| r.tools.iter().any(|x| x == EVERY_TOOL || x == *t)) {
                let missing = schema.as_ref().map(|s| gone(&names, s));
                // A rule for every tool that names no argument is not about this tool's input.
                if names.is_empty() && r.tools.iter().all(|x| x == EVERY_TOOL) {
                    continue;
                }
                out.push(json!({ "server": server.slug, "state": state, "rule": r.id, "sentence": r.sentence, "effect": r.effect,
                                 "tool": tool, "removed": schema.is_none(), "gone": missing.unwrap_or_default() }));
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn set(rules: Vec<Rule>) -> Compiled {
        let set =
            Set { hash: hash(&rules), rules, by: "operator:a".into(), at: now(), decided_by: None, decided_at: None, note: String::new() };
        Compiled::new(&set, &BTreeMap::new())
    }
    fn rule(id: &str, when: &str, effect: Effect) -> Rule {
        Rule { id: id.into(), sentence: "A sentence".into(), tools: vec![EVERY_TOOL.into()], when: when.into(), effect }
    }
    fn outcomes(v: &Verdict) -> Vec<(&str, Outcome)> {
        v.hits.iter().map(|h| (h.rule.as_str(), h.outcome)).collect()
    }

    #[test]
    fn a_rule_holds_what_it_says_and_nothing_else() {
        let s = set(vec![rule("over", "args.amount > 100", Effect::Ask), rule("never", "args.amount > 1000", Effect::Refuse)]);
        assert_eq!(outcomes(&s.judge("t", &json!({ "amount": 99 }))), vec![]);
        assert_eq!(outcomes(&s.judge("t", &json!({ "amount": 100 }))), vec![]);
        assert_eq!(outcomes(&s.judge("t", &json!({ "amount": 100.5 }))), vec![("over", Outcome::Ask)]);
        let v = s.judge("t", &json!({ "amount": 5000 }));
        assert_eq!(outcomes(&v), vec![("over", Outcome::Ask), ("never", Outcome::Refuse)]);
        assert_eq!(v.refuses().map(|h| h.rule.as_str()), Some("never"));
    }

    /// Nothing that goes wrong is a "no": each of these makes the call wait.
    #[test]
    fn what_cannot_be_evaluated_is_never_a_no() {
        let error = Outcome::Unevaluated(Why::Error);
        for (when, args, expected) in [
            ("args.amount > 100", json!({ "amount": "250" }), error),
            ("args.amount > 100", json!({}), error),
            ("args.amount > 100", json!({ "amount": null }), error),
            ("args.amount > 100", json!({ "amount": [250] }), error),
            ("args.amount > 100", json!({ "amount": { "value": 250 } }), error),
            ("args.amount > 100", json!({ "amount": true }), error),
            ("args.amount / args.parts > 100", json!({ "amount": 1, "parts": 0 }), error),
            ("args.lines[3] > 100", json!({ "lines": [1] }), error),
            ("args.note.matches('(')", json!({ "note": "x" }), error),
            ("args.amount", json!({ "amount": 250 }), Outcome::Unevaluated(Why::NotYesOrNo)),
            ("args.note", json!({ "note": "true" }), Outcome::Unevaluated(Why::NotYesOrNo)),
            (
                "args.lines.all(a, args.lines.all(b, a + b >= 0))",
                json!({ "lines": (0..200).collect::<Vec<u32>>() }),
                Outcome::Unevaluated(Why::Limit),
            ),
            // A little over the most rounds a condition may make, and far from the limit of time.
            (
                "args.lines.all(a, args.lines.all(b, a + b >= 0))",
                json!({ "lines": (0..101).collect::<Vec<u32>>() }),
                Outcome::Unevaluated(Why::Limit),
            ),
        ] {
            let s = set(vec![rule("r", when, Effect::Refuse)]);
            assert_eq!(outcomes(&s.judge("t", &args)), vec![("r", expected)], "{when} with {args}");
            assert!(s.judge("t", &args).holds());
            assert!(s.judge("t", &args).refuses().is_none(), "a rule that could not be evaluated asks a person, and refuses nothing");
        }
        // A very large whole number is still a number.
        let s = set(vec![rule("r", "args.amount > 100", Effect::Ask)]);
        assert_eq!(outcomes(&s.judge("t", &json!({ "amount": u64::MAX }))), vec![("r", Outcome::Ask)]);
        assert_eq!(outcomes(&s.judge("t", &json!({ "amount": 1e300 }))), vec![("r", Outcome::Ask)]);
        assert_eq!(outcomes(&s.judge("t", &json!({ "amount": -5 }))), vec![]);
    }

    /// A hundred rules that each stay inside their own limit still end together, and what was not
    /// reached in time counts as not evaluated.
    #[test]
    fn a_set_ends_in_time_whatever_its_rules_do() {
        let slow = "args.lines.all(a, args.lines.all(b, args.note.matches('^(x+x+)+y$') || a + b >= 0))";
        let rules: Vec<Rule> = (0..MAX_RULES).map(|i| rule(&format!("r{i}"), slow, Effect::Ask)).collect();
        let s = set(rules);
        let args = json!({ "lines": (0..90).collect::<Vec<u32>>(), "note": "x".repeat(4000) });
        let started = std::time::Instant::now();
        let v = s.judge("t", &args);
        let took = started.elapsed();
        assert!(took < Duration::from_millis(500), "took {took:?}");
        assert!(v.hits.iter().any(|h| h.outcome == Outcome::Unevaluated(Why::Limit)), "{:?}", outcomes(&v));
        assert_eq!(v.hits.len(), MAX_RULES, "every rule either held the call or could not be evaluated");
    }

    #[test]
    fn the_limits_are_set_on_the_engine() {
        assert_eq!(env().options().max_iterations(), MAX_ITERATIONS);
    }

    #[test]
    fn rules_that_are_not_the_approved_ones_hold_every_call() {
        let rules = vec![rule("over", "args.amount > 100", Effect::Ask)];
        let mut stored =
            Set { hash: hash(&rules), rules, by: "operator:a".into(), at: now(), decided_by: None, decided_at: None, note: String::new() };
        stored.rules[0].when = "args.amount > 100000".into();
        let s = Compiled::new(&stored, &BTreeMap::new());
        let v = s.judge("anything", &json!({}));
        assert_eq!(outcomes(&v), vec![("", Outcome::Unevaluated(Why::NotApproved))]);
        assert_eq!(v.record(), json!({ "set": stored.hash, "rules": [{ "rule": "", "outcome": "unevaluated", "why": "not_approved" }] }));
    }

    #[test]
    fn the_hash_names_the_rules_and_their_order() {
        let (a, b) = (rule("a", "true", Effect::Ask), rule("b", "true", Effect::Ask));
        assert_eq!(hash(&[a.clone(), b.clone()]), hash(&[a.clone(), b.clone()]));
        assert_ne!(hash(&[a.clone(), b.clone()]), hash(&[b.clone(), a.clone()]));
        let mut other = a.clone();
        other.sentence.push('.');
        assert_ne!(hash(&[a]), hash(&[other]));
    }

    #[test]
    fn the_arguments_a_condition_names_are_found_by_their_path() {
        let names = |when: &str| {
            let mut out = BTreeSet::new();
            named(env().compile(when).unwrap().expression(), &mut out);
            out.into_iter().map(|p| p.join(".")).collect::<Vec<_>>()
        };
        assert_eq!(names("args.body.amount > 100 && has(args.body.note)"), ["body", "body.amount", "body.note"]);
        assert_eq!(names("args['body'].amount > args[\"cap\"]"), ["body", "body.amount", "cap"]);
        assert_eq!(names("args.lines.exists(l, l.price > args.cap)"), ["cap", "lines"]);
        assert_eq!(names("tool == 'x' || size(args) > 3"), Vec::<String>::new());
        let schema = json!({ "properties": { "id": {}, "body": { "properties": { "amount": {}, "meta": { "type": "object" } } } } });
        let gone_of = |when: &str| {
            let mut out = BTreeSet::new();
            named(env().compile(when).unwrap().expression(), &mut out);
            gone(&out, &schema)
        };
        assert_eq!(gone_of("args.body.amount > 1 && args.id > 1"), Vec::<String>::new());
        assert_eq!(gone_of("args.body.total > 1"), ["body.total"]);
        assert_eq!(gone_of("args.payload.total > 1"), ["payload"]);
        assert_eq!(gone_of("args.body.meta.anything == 1"), Vec::<String>::new(), "an object without listed properties takes anything");
    }

    /// The cost of the rules for one call: fifty rules, arguments of an ordinary size. Printed, and
    /// held to the promise where the program is built as it is shipped.
    #[test]
    fn fifty_rules_cost_a_call_less_than_two_milliseconds() {
        let rules: Vec<Rule> = (0..50)
            .map(|i| {
                let when = format!(
                    "tool == 'refund' && has(args.body.amount) && args.body.amount > {} && !args.body.reason.startsWith('x{i}')",
                    100 + i
                );
                rule(&format!("r{i}"), &when, Effect::Ask)
            })
            .collect();
        let s = set(rules);
        let mut times: Vec<Duration> = (0..5000)
            .map(|i| {
                let args = json!({ "id": 1000 + i, "body": { "amount": 90 + i % 300, "reason": "a reason of some length, as people write them",
                                   "customer": { "id": "c-1", "tags": ["a", "b", "c"] }, "lines": [{ "sku": "LAMP-02", "n": 1 }, { "sku": "MUG-11", "n": 4 }] } });
                let started = std::time::Instant::now();
                std::hint::black_box(s.judge("refund", &args));
                started.elapsed()
            })
            .collect();
        times.sort();
        let (p50, p99) = (times[times.len() / 2], times[times.len() * 99 / 100]);
        println!("50 rules for one call: median {p50:?}, 99th of 100 {p99:?}, slowest {:?}", times[times.len() - 1]);
        if !cfg!(debug_assertions) {
            assert!(p99 < Duration::from_millis(2), "{p99:?}");
        }
    }
}
