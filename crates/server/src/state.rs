//! Shared state and the in-memory snapshot that requests are served from.
//!
//! No request reads configuration from the database. Each replica holds an
//! immutable snapshot and swaps it when the epoch counter moves, so the data
//! plane keeps working through a database outage.

use crate::audit::Audit;
use crate::auth::Oidc;
use crate::config::Config;
use crate::crypto::Keys;
use crate::db::{Db, Table};
use crate::domain::*;
use crate::egress::{Egress, origin};
use crate::limits::Limiter;
use crate::metrics::Metrics;
use crate::upstream::ServiceRuntime;
use arc_swap::ArcSwap;
use dashmap::DashMap;
use kronborg_compiler::{Risk, Tool, diff, openapi::shorten};
use serde_json::{Value, json};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::{Arc, OnceLock};
use std::time::Instant;
use tokio::sync::watch;

pub struct Inner {
    pub config: Config,
    pub db: Db,
    pub keys: Keys,
    pub audit: Audit,
    pub egress: Egress,
    pub oidc: Oidc,
    pub limiter: Limiter,
    pub metrics: Metrics,
    pub snapshot: ArcSwap<Snapshot>,
    /// Upstream tokens, sessions and breakers. Survives snapshot swaps.
    pub runtimes: DashMap<String, Arc<ServiceRuntime>>,
    pub changed: watch::Sender<i64>,
    pub shutdown: tokio_util::sync::CancellationToken,
    reload: tokio::sync::Mutex<Instant>,
    /// Every stop in force, by its subject. It is kept apart from the snapshot, because it is read
    /// from the database on its own and far more often, and must not wait for a reload.
    pub pauses: watch::Sender<Arc<HashMap<String, Pause>>>,
    started: Instant,
    /// When this replica last knew that its configuration was the stored one, in milliseconds
    /// since it started.
    confirmed: std::sync::atomic::AtomicU64,
    /// Calls that are at an upstream right now, by caller. Nothing can take those back.
    pub in_flight: DashMap<String, Arc<std::sync::atomic::AtomicI64>>,
    /// The same calls by the service whose API they are at, with the undos that are there.
    pub at_services: DashMap<String, Arc<std::sync::atomic::AtomicI64>>,
    /// Refused calls of stopped callers and of stopped services.
    /// By caller, place (`server/` for a stopped caller, `server/service` for a stopped service),
    /// kind of stop and minute.
    refused: DashMap<(String, String, Stopped, i64), Refused>,
    /// Names this process among the replicas, for as long as it runs.
    pub replica: String,
    /// Model providers, routes and budgets. Reloaded with the rest of the configuration.
    pub models: crate::models::Models,
    /// The approval requests decided lately, on whatever replica. A call that is held open for
    /// one waits on this, and uses no database connection while it does.
    pub decided: watch::Sender<Arc<HashSet<String>>>,
    /// The count of decisions that `decided` was last read at.
    decisions: std::sync::atomic::AtomicI64,
    /// Calls held open for an approver right now, by caller.
    held: DashMap<String, usize>,
}

#[derive(Clone)]
pub struct App(Arc<Inner>);

impl std::ops::Deref for App {
    type Target = Inner;
    fn deref(&self) -> &Inner {
        &self.0
    }
}

pub struct LiveService {
    pub service: Service,
    pub base_url: String,
    /// Present only if it was stored for the origin of `base_url`.
    pub secret: Option<String>,
    /// A credential exists but belongs to another origin.
    pub secret_mismatch: bool,
    pub tools: Vec<Arc<Tool>>,
}

pub struct Exposed {
    pub name: String,
    pub tool: Arc<Tool>,
    pub service: Arc<LiveService>,
    /// The entry for `tools/list`, built once.
    pub listing: Value,
    /// The Tool Definition Digest of `listing`.
    pub digest: String,
    /// Lowercase words for `search_tools`.
    pub index: crate::search::Index,
    validator: OnceLock<Result<jsonschema::Validator, String>>,
}

impl Exposed {
    pub fn validator(&self) -> Result<&jsonschema::Validator, &str> {
        self.validator
            .get_or_init(|| jsonschema::validator_for(&self.tool.input_schema).map_err(|e| e.to_string()))
            .as_ref()
            .map_err(String::as_str)
    }
}

pub struct LiveServer {
    pub server: Server,
    pub tools: BTreeMap<String, Arc<Exposed>>,
    /// Names that more than one tool claimed. None of the claimants is among `tools`.
    pub clashes: Vec<Clash>,
}

/// A name that more than one tool would answer to on one server.
///
/// The service prefix keeps two services apart only until one prefix is the start of another:
/// `admin_users` of `crm` and `users` of `crm-admin` are both `crm_admin_users`. An agent that asks
/// for that name must never get whichever tool happened to be loaded last.
#[derive(Debug, Clone, PartialEq, serde::Serialize)]
pub struct Clash {
    pub name: String,
    pub tools: Vec<Claim>,
}

/// One tool that claims a name. Without a service, it is a tool of the gateway itself.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, serde::Serialize)]
pub struct Claim {
    pub service: Option<String>,
    pub tool: String,
}

impl Clash {
    pub fn involves(&self, service: &str) -> bool {
        self.tools.iter().any(|c| c.service.as_deref() == Some(service))
    }

    /// One sentence for an operator.
    pub fn sentence(&self, server: &str) -> String {
        let who: Vec<String> = self
            .tools
            .iter()
            .map(|c| match &c.service {
                Some(s) => format!("\"{}\" of the service \"{s}\"", c.tool),
                None => "a tool of the gateway itself".to_string(),
            })
            .collect();
        format!("On the server \"{server}\", the name \"{}\" would belong to {} tools: {}.", self.name, who.len(), who.join(" and "))
    }
}

/// For each service by id: its identifier, and the names of its tools that are in service.
pub type ToolNames = HashMap<String, (String, Vec<String>)>;

/// The tools in service now, from the live revisions. `instead` stands in for its service's live revision.
pub async fn tool_names(db: &Db, instead: Option<&Revision>) -> anyhow::Result<ToolNames> {
    let services: Vec<Service> = db.list(Table::Services).await?;
    let mut live: HashMap<String, Revision> =
        db.revisions_with(Status::Live).await?.into_iter().map(|r| (r.service_id.clone(), r)).collect();
    if let Some(r) = instead {
        live.insert(r.service_id.clone(), r.clone());
    }
    let names = |r: &Revision| r.catalog.tools.iter().filter(|t| r.enabled(t)).map(|t| t.name.clone()).collect();
    Ok(services.into_iter().filter_map(|s| live.get(&s.id).map(|r| (s.id, (s.slug, names(r))))).collect())
}

/// Whether a member of a server takes this tool of its service.
fn takes(m: &crate::domain::Member, tool: &str) -> bool {
    matches_any(&m.include, tool) && !m.exclude.iter().any(|p| glob(p, tool))
}

/// The names on `server` that more than one tool claims.
///
/// A tool that two members of the server both take is one tool. On a server in search mode, the
/// gateway's own two tools have their names first.
pub fn clashes(server: &Server, services: &ToolNames) -> Vec<Clash> {
    let mut claims: BTreeMap<String, std::collections::BTreeSet<Claim>> = BTreeMap::new();
    if server.mode == Mode::Search {
        for own in [crate::call::SEARCH, crate::call::CALL] {
            claims.entry(own.into()).or_default().insert(Claim { service: None, tool: own.into() });
        }
    }
    for m in &server.members {
        let Some((slug, tools)) = services.get(&m.service_id) else { continue };
        for t in tools.iter().filter(|t| takes(m, t)) {
            let name = if server.prefix_names { exposed_name(slug, t) } else { t.clone() };
            claims.entry(name).or_default().insert(Claim { service: Some(slug.clone()), tool: t.clone() });
        }
    }
    claims.into_iter().filter(|(_, c)| c.len() > 1).map(|(name, c)| Clash { name, tools: c.into_iter().collect() }).collect()
}

#[derive(Default)]
pub struct Snapshot {
    pub epoch: i64,
    pub servers: HashMap<String, Arc<LiveServer>>,
    pub consumers: HashMap<String, Consumer>,
    pub credentials: HashMap<String, Credential>,
}

/// The stop that applies to a call: the caller's own, the one on everything, or the one on the
/// service whose tool is called.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Stopped {
    Caller,
    Everything,
    Service,
}

impl Stopped {
    /// What the caller is told. The operator's reason stays with the operators.
    pub fn message(self) -> &'static str {
        match self {
            Self::Caller => "An operator paused this agent.",
            Self::Everything => "An operator stopped all agent traffic on this gateway.",
            Self::Service => "An operator stopped this service.",
        }
    }
    pub fn scope(self) -> &'static str {
        match self {
            Self::Caller => "caller",
            Self::Everything => "everything",
            Self::Service => "service",
        }
    }
    /// How the record of a refused call ends. A stopped service is not a paused caller, and the
    /// log keeps the two apart.
    pub fn outcome(self) -> &'static str {
        match self {
            Self::Caller | Self::Everything => "paused",
            Self::Service => "service_stopped",
        }
    }
}

/// The name agents see. The service prefix keeps two services' `search` tools apart.
pub fn exposed_name(service: &str, tool: &str) -> String {
    shorten(&format!("{}_{tool}", service.replace('-', "_")), kronborg_compiler::openapi::MAX_NAME)
}

impl Snapshot {
    pub async fn load(db: &Db, keys: &Keys) -> anyhow::Result<Self> {
        // Read the epoch first. A change during loading then triggers another load.
        let epoch = db.epoch().await?;
        let services: Vec<Service> = db.list(Table::Services).await?;
        let servers: Vec<Server> = db.list(Table::Servers).await?;
        let consumers: Vec<Consumer> = db.list(Table::Consumers).await?;
        let mut live: HashMap<String, Revision> =
            db.revisions_with(Status::Live).await?.into_iter().map(|r| (r.service_id.clone(), r)).collect();
        let pending = db.revisions_with(Status::Pending).await?;
        let watches = db.watches().await?;
        let mut secrets: HashMap<String, (String, String)> = db.secrets().await?.into_iter().map(|(id, o, s)| (id, (o, s))).collect();

        let mut by_id: HashMap<String, Arc<LiveService>> = HashMap::new();
        for s in services {
            let Some(rev) = live.remove(&s.id) else { continue };
            // The tools that a check found different at the source, while no reviewer has decided.
            // The record holds until a reviewer decides, whatever happens to revisions.
            let mut differing: HashSet<String> =
                watches.get(&s.id).and_then(|w| w.drift.as_ref()).into_iter().flat_map(|d| d.tools.iter().cloned()).collect();
            // A revision from a check that waits stands for a difference too. A replica that
            // still runs 0.1.0 raises one without a record.
            for p in pending.iter().filter(|p| p.service_id == s.id && p.origin == "drift") {
                let d = diff(&rev.catalog, &p.catalog);
                differing.extend(d.changed.into_iter().map(|c| c.name));
                differing.extend(d.removed);
            }
            let withheld: HashSet<String> = if s.settings.quarantine_on_drift { differing.clone() } else { HashSet::new() };
            let tools = rev
                .catalog
                .tools
                .iter()
                .filter(|t| rev.enabled(t) && !withheld.contains(&t.name))
                .map(|t| Arc::new(rev.effective_while(t, &differing)))
                .collect();
            let mut mismatch = false;
            let secret = secrets.remove(&s.id).and_then(|(bound, sealed)| {
                if origin(&rev.base_url).as_deref() != Some(&bound) {
                    mismatch = true;
                    return None;
                }
                keys.open(&secret_context(&s.id, &bound), &sealed)
                    .inspect_err(|e| tracing::error!(service = %s.slug, error = %e, "cannot open the upstream credential"))
                    .ok()
                    .and_then(|b| String::from_utf8(b).ok())
            });
            by_id.insert(
                s.id.clone(),
                Arc::new(LiveService { base_url: rev.base_url.clone(), secret, secret_mismatch: mismatch, tools, service: s }),
            );
        }

        let in_service: ToolNames =
            by_id.iter().map(|(id, s)| (id.clone(), (s.service.slug.clone(), s.tools.iter().map(|t| t.name.clone()).collect()))).collect();
        let servers = servers
            .into_iter()
            .filter(|s| s.enabled)
            .map(|server| {
                // The registry refuses a change that makes two tools claim one name. Should a database
                // hold such a state anyway, no claimant is offered, and the server says so.
                let clashes = clashes(&server, &in_service);
                for c in &clashes {
                    tracing::warn!(server = %server.slug, name = %c.name, "more than one tool claims this name, so none of them is offered");
                }
                let mut taken: HashSet<String> = clashes.iter().map(|c| c.name.clone()).collect();
                let mut members = vec![];
                for m in &server.members {
                    let Some(svc) = by_id.get(&m.service_id) else { continue };
                    for t in svc.tools.iter().filter(|t| takes(m, &t.name)) {
                        let name = if server.prefix_names { exposed_name(&svc.service.slug, &t.name) } else { t.name.clone() };
                        if taken.insert(name.clone()) {
                            members.push((name, t.clone(), svc.clone()));
                        }
                    }
                }
                // Where each service's tools ended up, so a declared undo can be checked against this server.
                let placed: HashMap<(String, String), String> =
                    members.iter().map(|(name, t, svc)| ((svc.service.id.clone(), t.name.clone()), name.clone())).collect();
                let mut members: Vec<Member> = members
                    .into_iter()
                    .map(|(name, t, svc)| {
                        let undo = t.effect.as_ref().and_then(|e| e.undo.as_ref()).and_then(|u| u.tool.as_ref());
                        let undo = undo.and_then(|u| placed.get(&(svc.service.id.clone(), u.clone()))).cloned();
                        (name, t, svc, undo)
                    })
                    .collect();
                settle_reach(&server.access, &mut members);
                let tools = members.into_iter().map(|(name, t, svc, undo)| (name.clone(), Arc::new(expose(name, t, svc, undo)))).collect();
                (server.slug.clone(), Arc::new(LiveServer { server, tools, clashes }))
            })
            .collect();
        Ok(Self {
            epoch,
            servers,
            consumers: consumers.into_iter().map(|c| (c.id.clone(), c)).collect(),
            credentials: db.credentials().await?.into_iter().collect(),
        })
    }
}

/// A tool on its way into a server: exposed name, definition, service, and the exposed name of its undo.
type Member = (String, Arc<Tool>, Arc<LiveService>, Option<String>);

/// Decides which declared undos count on one server.
///
/// An undo that an agent cannot call is no undo for that agent. So an undo counts only if the
/// server offers the undo tool to everyone it offers the tool to: every access rule that admits
/// the tool has to admit the undo tool too. A tool that loses its undo counts as one that cannot
/// be undone, and its risk rises with that where the declaration was in force. A higher risk can
/// in turn put the tool out of reach as another tool's undo, so this repeats until nothing
/// changes. Risks only rise and undos only go away, so it ends.
fn settle_reach(access: &[crate::domain::AccessRule], members: &mut [Member]) {
    let admits = |r: &crate::domain::AccessRule, name: &str, risk: Risk| risk <= r.max_risk && matches_any(&r.tools, name);
    loop {
        let risk: HashMap<&str, Risk> = members.iter().map(|(name, t, ..)| (name.as_str(), t.risk)).collect();
        let lost: Vec<usize> = members
            .iter()
            .enumerate()
            .filter(|(_, (name, t, _, undo))| {
                t.effect.as_ref().is_some_and(|e| e.undo.is_some())
                    && undo.as_ref().is_none_or(|u| access.iter().any(|r| admits(r, name, t.risk) && !admits(r, u, risk[u.as_str()])))
            })
            .map(|(i, _)| i)
            .collect();
        if lost.is_empty() {
            return;
        }
        for i in lost {
            let (_, tool, _, undo) = &mut members[i];
            let mut t = (**tool).clone();
            let weaker = t.effect.as_ref().expect("filtered on it").without_undo();
            if t.effect_in_force().is_some() {
                t.risk = t.risk.max(weaker.risk());
            }
            t.effect = Some(weaker);
            *tool = Arc::new(t);
            *undo = None;
        }
    }
}

fn expose(name: String, tool: Arc<Tool>, service: Arc<LiveService>, undo: Option<String>) -> Exposed {
    let mut description = tool.description.clone();
    if tool.deprecated {
        description = format!("(Deprecated) {description}");
    }
    let mut schema = tool.input_schema.clone();
    strip_header_hints(&mut schema);
    let mut listing = json!({
        "name": name, "title": tool.title, "description": description,
        "inputSchema": schema, "annotations": tool.annotations(),
    });
    // A declaration reaches clients only once the tool's risk agrees with it.
    if let Some(e) = tool.effect_in_force() {
        let mut meta = e.meta(undo.as_deref());
        // A reviewer at the gateway named a class and perhaps an undo. A client is told that much and
        // whose word it is, and nothing that only a definition could say.
        if tool.declared.is_some() {
            meta = json!({ "class": meta["class"], "declaredBy": "reviewer" });
            if let Some(u) = e.meta(undo.as_deref()).get("undo") {
                meta["undo"] = u.clone();
            }
        }
        listing["_meta"][kronborg_compiler::effect::META_KEY] = meta;
    }
    let digest = kronborg_compiler::digest::stamp(&mut listing);
    let index = crate::search::Index::new(&tool);
    Exposed { name, tool, service, listing, digest, index, validator: OnceLock::new() }
}

/// `x-mcp-header` asks a client to mirror arguments into headers. The gateway does that
/// towards the upstream itself, so its own clients should not.
fn strip_header_hints(v: &mut Value) {
    if let Value::Object(m) = v {
        m.shift_remove("x-mcp-header");
        m.values_mut().for_each(strip_header_hints);
    }
}

pub fn secret_context(service_id: &str, origin: &str) -> String {
    format!("secret|{service_id}|{origin}")
}

/// Who is calling an MCP endpoint.
#[derive(Debug, Clone, Default)]
pub struct Caller {
    /// `consumer:crm-bot`, `user:alice` or `anonymous`. Used in the audit log and as the rate limit key.
    pub label: String,
    /// Subjects an access rule can name.
    pub subjects: Vec<String>,
    pub daily_quota: u64,
    /// The id of the agent's key that the request came with. A person who signed in has none.
    pub key: Option<String>,
    /// The person who signed in, with the token they came with. An agent's key has none.
    pub person: Option<Person>,
    /// The id of the agent whose key the request came with. A person who signed in is no agent.
    pub agent: Option<String>,
}

/// A person who signed in at an issuer, and the token of this request.
///
/// The token is here for one purpose: a service where the API sees each caller as themselves
/// exchanges it at the identity provider. It lives as long as the request, it is never stored, and
/// printing a `Person` does not show it.
#[derive(Clone)]
pub struct Person {
    pub issuer: String,
    pub subject: String,
    /// When the token ends, in seconds since 1970.
    pub expires: i64,
    token: Arc<str>,
}

impl Person {
    pub fn new(issuer: &str, subject: &str, expires: i64, token: &str) -> Self {
        Self { issuer: issuer.into(), subject: subject.into(), expires, token: token.into() }
    }

    /// The token itself. Only the exchange at the identity provider may ask for it.
    pub fn token(&self) -> &str {
        &self.token
    }
}

impl std::fmt::Debug for Person {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Person").field("issuer", &self.issuer).field("subject", &self.subject).finish_non_exhaustive()
    }
}

impl LiveServer {
    /// The rules that let `caller` use a tool, merged. `None` means no access.
    pub fn grant(&self, caller: &Caller, name: &str, risk: Risk) -> Option<Grant> {
        let mut grant = None;
        for r in &self.server.access {
            if caller.subjects.contains(&r.subject) && risk <= r.max_risk && matches_any(&r.tools, name) {
                let g = grant.get_or_insert(Grant { skip_confirmation: false });
                g.skip_confirmation |= r.skip_confirmation;
            }
        }
        grant
    }

    pub fn admits(&self, caller: &Caller) -> bool {
        self.server.access.iter().any(|r| caller.subjects.contains(&r.subject))
    }

    pub fn is_public(&self) -> bool {
        self.server.access.iter().any(|r| r.subject == "public")
    }

    pub fn visible<'a>(&'a self, caller: &'a Caller) -> impl Iterator<Item = &'a Arc<Exposed>> {
        self.tools.values().filter(|t| self.grant(caller, &t.name, t.tool.risk).is_some())
    }
}

/// How many refused calls of one stopped caller on one server get a record of their own in a minute.
pub const REFUSALS_RECORDED: u32 = 10;

/// The refused calls of a stopped caller on one server in one minute.
#[derive(Default)]
struct Refused {
    /// Those with a record of their own.
    recorded: u32,
    /// The others, which one record sums up once the minute is over.
    more: u64,
}

/// A call that is held open for an approver. Dropping it says that it no longer is.
pub struct Held<'a>(&'a App, String);

impl Drop for Held<'_> {
    fn drop(&mut self) {
        self.0.metrics.approvals_held.dec();
        if let dashmap::mapref::entry::Entry::Occupied(mut e) = self.0.held.entry(std::mem::take(&mut self.1)) {
            *e.get_mut() -= 1;
            if *e.get() == 0 {
                e.remove();
            }
        }
    }
}

/// The counts that are above zero.
fn out_now(of: &DashMap<String, Arc<std::sync::atomic::AtomicI64>>) -> HashMap<String, i64> {
    of.iter().map(|e| (e.key().clone(), e.value().load(std::sync::atomic::Ordering::Relaxed))).filter(|(_, n)| *n > 0).collect()
}

/// A call that is at an upstream. Dropping it says that it is back. It is counted for its caller
/// and for the service, and an undo, which has no caller, for the service alone.
pub struct AtUpstream(Option<Arc<std::sync::atomic::AtomicI64>>, Arc<std::sync::atomic::AtomicI64>);

impl Drop for AtUpstream {
    fn drop(&mut self) {
        self.0.iter().chain([&self.1]).for_each(|n| {
            n.fetch_sub(1, std::sync::atomic::Ordering::Relaxed);
        });
    }
}

#[derive(Debug, Clone, Copy)]
pub struct Grant {
    pub skip_confirmation: bool,
}

impl App {
    #[allow(clippy::too_many_arguments)]
    pub async fn new(config: Config, db: Db, keys: Keys, audit: Audit, egress: Egress) -> anyhow::Result<Self> {
        let snapshot = Snapshot::load(&db, &keys).await?;
        // Read before the first request is served, so that a stop holds across a restart.
        let pauses: HashMap<String, Pause> = db.pauses().await?.into_iter().map(|p| (p.subject.clone(), p)).collect();
        let metrics = Metrics::new();
        metrics.config_epoch.set(snapshot.epoch);
        let app = Self(Arc::new(Inner {
            oidc: Oidc::new(&config, egress.clone()),
            limiter: Limiter::new(db.clone(), config.is_postgres()),
            changed: watch::Sender::new(snapshot.epoch),
            snapshot: ArcSwap::from_pointee(snapshot),
            runtimes: DashMap::new(),
            shutdown: Default::default(),
            reload: tokio::sync::Mutex::new(Instant::now()),
            pauses: watch::Sender::new(Arc::new(pauses)),
            started: Instant::now(),
            confirmed: std::sync::atomic::AtomicU64::new(0),
            in_flight: DashMap::new(),
            at_services: DashMap::new(),
            refused: DashMap::new(),
            replica: new_id("rep"),
            models: crate::models::Models::start(&db, &keys).await?,
            decided: watch::Sender::new(Arc::default()),
            // Not a count that the database can have, so the first pass reads what was decided lately.
            decisions: std::sync::atomic::AtomicI64::new(-1),
            held: DashMap::new(),
            config,
            db,
            keys,
            audit,
            egress,
            metrics,
        }));
        Ok(app)
    }

    pub fn snap(&self) -> Arc<Snapshot> {
        self.snapshot.load_full()
    }

    /// Whether an operator has stopped this caller, or everything.
    ///
    /// A stop on an agent is stored as `agent:<id>`, and one on a person under the name with the
    /// issuer, which every caller from that issuer carries however many issuers there are.
    pub fn stopped(&self, caller: &Caller) -> Option<Stopped> {
        let pauses = self.pauses.borrow();
        if pauses.is_empty() {
            return None;
        }
        if pauses.contains_key(Pause::EVERYTHING) {
            return Some(Stopped::Everything);
        }
        let named = |s: &&String| s.starts_with("agent:") || s.starts_with("user:");
        caller.subjects.iter().filter(named).any(|s| pauses.contains_key(s)).then_some(Stopped::Caller)
    }

    /// Whether an operator has stopped this service: no call of it leaves, whoever asks.
    pub fn service_stopped(&self, service: &str) -> bool {
        let pauses = self.pauses.borrow();
        !pauses.is_empty() && pauses.contains_key(&Pause::service(service))
    }

    /// The stop that holds for a call by this caller to a tool of this service. The caller's own
    /// and the one on everything come first, as they do before the caller's access is looked at.
    pub fn stopped_at(&self, caller: &Caller, service: &str) -> Option<Stopped> {
        self.stopped(caller).or_else(|| self.service_stopped(service).then_some(Stopped::Service))
    }

    /// The stop on a caller that is known by name only, as a stored request names it.
    pub fn stopped_by_name(&self, subject: &str) -> Option<Stopped> {
        let pauses = self.pauses.borrow();
        if pauses.contains_key(Pause::EVERYTHING) {
            return Some(Stopped::Everything);
        }
        pauses.keys().any(|k| crate::auth::same_person(k, subject)).then_some(Stopped::Caller)
    }

    /// Takes the stops as they are stored. Whoever waits on them hears of a change.
    fn take_stops(&self, stored: Vec<Pause>) {
        let next: HashMap<String, Pause> = stored.into_iter().map(|p| (p.subject.clone(), p)).collect();
        self.pauses.send_if_modified(|now| {
            let changed = **now != next;
            if changed {
                *now = Arc::new(next);
            }
            changed
        });
        self.metrics.pauses.set(self.pauses.borrow().len() as i64);
    }

    /// Brings this replica up to date with what is stored: the stops, always, and the rest of the
    /// configuration if its epoch differs from the one being served.
    ///
    /// The stops come first and do not wait for the reload, which can take a while. One pass runs
    /// at a time, so a pass that read earlier never overwrites what a later one found.
    pub async fn refresh(&self) -> anyhow::Result<()> {
        let mut confirmed = self.reload.lock().await;
        // A question this small is answered at once or not at all. Without a limit, a connection
        // that has gone silent would hold every later pass up behind this one.
        let ask = || async {
            let asked = tokio::time::timeout(std::time::Duration::from_secs(5), self.db.epoch_and_pauses());
            asked.await.map_err(|_| anyhow::anyhow!("the database did not answer within 5 seconds"))?
        };
        let (mut epoch, mut stops, decisions) = ask().await?;
        // An approver decided somewhere. Whoever holds a call open for that request hears of it
        // at the end of this pass, and the stops and the configuration are read once more after
        // the decisions were: a call goes on under the rules that held when it was approved, or
        // newer ones, never older ones. A stop that an operator set before the approval holds.
        let mut heard = None;
        if self.decisions.load(std::sync::atomic::Ordering::Relaxed) != decisions {
            let lately = chrono::Utc::now().timestamp() - crate::approvals::DECIDED_LATELY;
            // If this fails, the count stays as it was, and the next pass asks again.
            if let Ok(ids) = self.db.approvals_decided_since(lately).await {
                heard = Some(ids);
                (epoch, stops, _) = ask().await?;
            }
        }
        self.take_stops(stops);
        if epoch != self.snap().epoch {
            // A replica that runs an earlier version may be what changed the configuration.
            crate::registry::reconcile(&self.db).await?;
            let next = Snapshot::load(&self.db, &self.keys).await?;
            self.models.reload(&self.db, &self.keys).await?;
            let epoch = next.epoch;
            self.metrics.config_epoch.set(epoch);
            self.snapshot.store(Arc::new(next));
            self.changed.send_replace(epoch);
        }
        if let Some(ids) = heard {
            self.decisions.store(decisions, std::sync::atomic::Ordering::Relaxed);
            self.decided.send_replace(Arc::new(ids.into_iter().collect()));
        }
        *confirmed = Instant::now();
        let was_stale = self.stale();
        self.confirmed.store(self.started.elapsed().as_millis() as u64, std::sync::atomic::Ordering::Relaxed);
        if was_stale {
            tracing::info!("the configuration is known to be current again; serving agents");
            self.pauses.send_modify(|_| {});
        }
        Ok(())
    }

    /// Whether this replica has gone too long without knowing that its configuration is the stored
    /// one. A stop may then not have reached it, so it refuses agent traffic until it knows again.
    pub fn stale(&self) -> bool {
        let limit = self.config.max_config_age * 1000;
        let age = (self.started.elapsed().as_millis() as u64).saturating_sub(self.confirmed.load(std::sync::atomic::Ordering::Relaxed));
        limit > 0 && age > limit
    }

    /// Tells whoever holds work open that this replica no longer knows whether it is current.
    pub fn note_stale(&self) {
        self.pauses.send_modify(|_| {});
    }

    /// Whether this refused call gets a record of its own.
    ///
    /// An agent that is paused because it runs wild keeps calling, and a record for each refusal
    /// would fill the log without end. So the first ten of a caller on a server in a minute are
    /// recorded one by one, and the rest of that minute are counted here and recorded as one sum
    /// when the minute is over. The metrics count every one of them. The calls that a stopped
    /// service refuses are counted for that service, apart from those of a stopped caller.
    pub fn record_refusal(&self, actor: &str, server: &str, service: &str, stop: Stopped, now: i64) -> bool {
        let place = if stop == Stopped::Service { format!("{server}/{service}") } else { format!("{server}/") };
        let mut minute = self.refused.entry((actor.to_string(), place, stop, now.div_euclid(60))).or_default();
        if minute.recorded < REFUSALS_RECORDED {
            minute.recorded += 1;
            return true;
        }
        minute.more += 1;
        false
    }

    /// Records the sums of the minutes that are over at `now`: one record for each caller, place
    /// and kind of stop that had more refused calls than got a record of their own.
    pub async fn record_refused(&self, now: i64) {
        let over: Vec<_> = self.refused.iter().filter(|e| e.key().3 < now.div_euclid(60)).map(|e| e.key().clone()).collect();
        for key in over {
            // The place in the log comes first. If there is none now, the sum waits for the next round.
            let Ok(slot) = self.audit.reserve().await else { return };
            let Some(((actor, place, stop, minute), refused)) = self.refused.remove(&key) else { continue };
            if refused.more == 0 {
                continue;
            }
            let at =
                |seconds: i64| chrono::DateTime::from_timestamp(seconds, 0).map(|t| t.to_rfc3339_opts(chrono::SecondsFormat::Secs, true));
            let detail = serde_json::json!({ "stopped": stop.scope(), "sum": true, "calls": refused.more,
                                             "from": at(minute * 60), "to": at(minute * 60 + 60) });
            slot.fill(crate::audit::Event {
                kind: "call",
                actor,
                action: "(refused calls)".into(),
                target: place,
                outcome: stop.outcome().into(),
                detail,
            });
        }
    }

    /// Says on this replica that an approver decided a request, so that a call held open for it
    /// goes on at once. The other replicas learn of it from the database within half a second.
    pub fn note_decided(&self, id: &str) {
        self.decided.send_modify(|now| {
            let mut next = (**now).clone();
            next.insert(id.to_string());
            *now = Arc::new(next);
        });
    }

    /// Holds a call open for an approver, unless this caller has `most` held open here already.
    /// A call that is not held is answered at once, and asks again later.
    pub fn hold(&self, caller: &str, most: usize) -> Option<Held<'_>> {
        let mut n = self.held.entry(caller.to_string()).or_insert(0);
        if *n >= most {
            return None;
        }
        *n += 1;
        self.metrics.approvals_held.inc();
        Some(Held(self, caller.to_string()))
    }

    /// How many calls this replica holds open for approvers.
    pub fn held_open(&self) -> usize {
        self.held.iter().map(|e| *e.value()).sum()
    }

    /// Counts a call as being at the API of a service until the returned guard is dropped: for
    /// its caller, if it has one, and for the service.
    pub fn at_upstream(&self, caller: Option<&str>, service: &str) -> AtUpstream {
        let one_more = |of: &DashMap<String, Arc<std::sync::atomic::AtomicI64>>, key: &str| {
            let n = of.entry(key.to_string()).or_default().clone();
            n.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            n
        };
        AtUpstream(caller.map(|c| one_more(&self.in_flight, c)), one_more(&self.at_services, service))
    }

    /// The calls this replica has at upstreams right now, by caller.
    pub fn at_upstreams(&self) -> HashMap<String, i64> {
        out_now(&self.in_flight)
    }

    /// What this replica has at upstreams right now, by the id of the service.
    pub fn at_services(&self) -> HashMap<String, i64> {
        out_now(&self.at_services)
    }

    /// Whether the key that a caller came with is still good: not revoked, not past its time, and
    /// of an agent that is still there and not turned off. A request is let in on its key once,
    /// when it arrives. Work that is held open asks again before it goes on, because revoking a
    /// key is how an operator takes an agent's access away. A person who signed in has no key here.
    pub fn admits_still(&self, caller: &Caller) -> bool {
        let Some(key) = &caller.key else { return true };
        let snap = self.snap();
        snap.credentials.values().find(|c| c.id == *key).is_some_and(|c| {
            c.active()
                && matches!(&c.holder, Holder::Consumer { consumer_id } if snap.consumers.get(consumer_id).is_some_and(|a| !a.disabled))
        })
    }

    /// Resolves once the key that a caller came with is no longer good. For work that is held open.
    pub async fn until_gone(&self, caller: &Caller) {
        let mut changed = self.changed.subscribe();
        while self.admits_still(caller) {
            if changed.changed().await.is_err() {
                return std::future::pending().await;
            }
        }
    }

    /// Resolves once an operator has stopped this caller, or everything. For work that is held
    /// open: a stop ends it, and does not wait for it.
    pub async fn until_stopped(&self, caller: &Caller) -> Stopped {
        let mut changed = self.pauses.subscribe();
        loop {
            if let Some(s) = self.stopped(caller) {
                return s;
            }
            if changed.changed().await.is_err() {
                return std::future::pending().await;
            }
        }
    }

    /// Resolves once an operator has stopped this caller, everything, or this service. For a call
    /// that is held open or at the upstream.
    pub async fn until_stopped_at(&self, caller: &Caller, service: &str) -> Stopped {
        let mut changed = self.pauses.subscribe();
        loop {
            if let Some(s) = self.stopped_at(caller, service) {
                return s;
            }
            if changed.changed().await.is_err() {
                return std::future::pending().await;
            }
        }
    }

    pub async fn note_config_age(&self) {
        let age = self.reload.lock().await.elapsed().as_secs();
        self.metrics.config_age.set(age as i64);
    }

    /// Call after every configuration write.
    pub async fn commit(&self) -> anyhow::Result<()> {
        self.db.bump().await?;
        self.refresh().await
    }

    pub fn runtime(&self, service_id: &str) -> Arc<ServiceRuntime> {
        self.runtimes.entry(service_id.to_string()).or_default().clone()
    }
}
