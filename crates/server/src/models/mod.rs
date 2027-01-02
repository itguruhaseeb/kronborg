//! The model gateway: `/models/<slug>`, parallel to `/mcp/<slug>`.
//!
//! An agent calls a model with the key it calls tools with. The gateway checks which models the
//! agent may use, holds it to a daily budget, adds the provider's credential, passes the request
//! and the answer through as they are, and records who used what. It never records what was said.
//!
//! What is stored is in tables of this module's own, created at start and not by a migration, so a
//! replica of an earlier version runs beside this one untouched.

pub mod admin;
pub mod proxy;
pub mod store;
pub mod usage;

use crate::crypto::Keys;
use crate::db::Db;
use crate::domain::{glob, matches_any};
use crate::egress::origin;
use crate::state::Caller;
use arc_swap::ArcSwap;
use dashmap::DashMap;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;
use std::sync::atomic::{AtomicI64, AtomicU32, Ordering};

pub use admin::router as admin_router;

/// Which provider's API a provider speaks, and so which path of a route leads to it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Format {
    /// `POST /v1/chat/completions`. Any server that speaks it, such as vLLM or Ollama.
    Openai,
    /// `POST /v1/messages`.
    Anthropic,
}

impl Format {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Openai => "openai",
            Self::Anthropic => "anthropic",
        }
    }
}

/// What a model costs, in US dollars for a million tokens. Entered by an administrator: the
/// gateway ships no price list, because one would be out of date.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Price {
    pub input: f64,
    pub output: f64,
    /// For input tokens that the provider read from its cache. Without it they cost what input costs.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cached_input: Option<f64>,
}

fn yes() -> bool {
    true
}

/// A model provider: where it is, how it is spoken to, and which of its models may be used at all.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Provider {
    #[serde(default)]
    pub id: String,
    pub slug: String,
    pub name: String,
    pub format: Format,
    /// The address one would give that provider's own SDK: `https://api.openai.com/v1`,
    /// `https://api.anthropic.com`, `http://ollama.internal:11434/v1`.
    pub base_url: String,
    /// The models that may be used through the gateway, by their exact names.
    #[serde(default)]
    pub models: Vec<String>,
    #[serde(default)]
    pub prices: BTreeMap<String, Price>,
    /// Ask an `openai` provider to report usage at the end of a streamed answer when the client did
    /// not. Off for a server that does not know `stream_options`; its streamed usage is then an estimate.
    #[serde(default = "yes")]
    pub usage_in_stream: bool,
    /// The credential, sealed, and the host it was stored for. Never part of an answer.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sealed: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub credential_origin: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub credential_by: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub credential_at: Option<String>,
    /// Another address, another kind of provider or another state of its credential that waits
    /// for a second person. Until then the provider keeps what it has.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub credential_change: Option<ProviderWaits>,
    #[serde(default)]
    pub created_at: String,
}

/// Where a provider's prompts would go and with which credential, stored by one person and waiting
/// for another. Prompts are the most sensitive thing the gateway carries, so with two-person review
/// nobody alone sends those of a route that is in use to another place.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ProviderWaits {
    pub base_url: String,
    pub format: Format,
    /// The credential that comes with it, sealed for the host of `base_url`. Never shown.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sealed: Option<String>,
    /// The provider would hold no credential.
    #[serde(default)]
    pub removes: bool,
    pub by: String,
    pub at: String,
    /// Names exactly this change, so that a decision is about it and no other.
    pub mark: String,
    /// What the provider had when this was stored, as `Provider::setting` names it. A decision is
    /// about the change beside that, so over anything else it fits nothing.
    pub against: String,
}

impl ProviderWaits {
    /// What the API shows of it: everything but the credential.
    pub fn shown(&self, p: &Provider) -> serde_json::Value {
        let credential = match (&self.sealed, self.removes) {
            (Some(_), _) => "new",
            (None, true) => "removed",
            (None, false) => "kept",
        };
        serde_json::json!({ "base_url": self.base_url, "format": self.format, "credential": credential, "by": self.by, "at": self.at,
            "mark": self.mark, "lapsed": self.against != p.setting() })
    }
}

impl Provider {
    /// Whether the stored credential is for the host the provider has now. One for another host is sent nowhere.
    pub fn credential_usable(&self) -> bool {
        self.sealed.is_some() && self.credential_origin == crate::egress::origin(&self.base_url)
    }

    /// Where prompts go, how they are spoken, and whether a credential goes with them. A new
    /// secret for the same host is no other setting.
    pub fn setting(&self) -> String {
        format!("{}|{}|{}", self.format.as_str(), self.base_url, if self.credential_usable() { "credential" } else { "none" })
    }
}

/// Who may use which models of a route.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModelRule {
    /// `agent:<id>`, `user:<subject>`, `group:<name>` or `authenticated`. Never `public`.
    pub subject: String,
    /// Patterns over model names, where `*` stands for any run of characters. Empty means all.
    #[serde(default)]
    pub models: Vec<String>,
}

fn default_output() -> u64 {
    4096
}

/// A published endpoint at `/models/<slug>`. With no access rules, nobody can use it.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Route {
    #[serde(default)]
    pub id: String,
    pub slug: String,
    pub name: String,
    #[serde(default = "yes")]
    pub enabled: bool,
    /// Provider ids. A model is served by the first provider here that has it.
    #[serde(default)]
    pub providers: Vec<String>,
    #[serde(default)]
    pub access: Vec<ModelRule>,
    /// The output that is reserved from the budget for a request that states no limit of its own.
    #[serde(default = "default_output")]
    pub default_max_output: u64,
    #[serde(default)]
    pub created_at: String,
    /// The providers the route would have, where some of them are not in `providers`: with
    /// two-person review a second person looks at that first, and until then the route sends
    /// where it did.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub providers_change: Option<RouteWaits>,
    /// For a provider of this route: what it had when it was let into the route, as
    /// `Provider::setting` names it. Under two-person review the route sends only to a provider
    /// that still has exactly that. The route and the provider are two documents, and nothing ties
    /// a write of the one to a write of the other: this does. A provider that was moved in the very
    /// moment the route took it is in the route's list and gets no prompt. A provider with no entry
    /// was in the route before entries were kept.
    #[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub let_in: std::collections::BTreeMap<String, String>,
}

impl Route {
    /// Whether the route keeps a provider of its list from getting prompts: it was let in with
    /// another address, kind or credential than it has now. Counts only under two-person review.
    pub fn holds_back(&self, p: &Provider) -> bool {
        self.let_in.get(&p.id).is_some_and(|was| *was != p.setting())
    }
}

/// More providers for a route, stored and not yet in effect. With two-person review nobody alone
/// makes the prompts of a route go to an address they did not go to before: not by another address
/// for a provider the route has, and not by one more provider, or one that comes back.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RouteWaits {
    /// The whole list the route would have, in its order.
    pub providers: Vec<String>,
    /// For each provider that would be added: what it had when this was stored, as `Provider::setting`
    /// names it. A decision is about these addresses, so over another one it fits nothing.
    pub settings: std::collections::BTreeMap<String, String>,
    pub by: String,
    pub at: String,
    /// Names exactly this change, so that a decision is about it and no other.
    pub mark: String,
}

impl RouteWaits {
    /// Whether this can no longer be put in effect: a provider it adds is gone or has another setting.
    pub fn lapsed(&self, providers: &[Provider]) -> bool {
        self.settings.iter().any(|(id, was)| providers.iter().find(|p| p.id == *id).is_none_or(|p| p.setting() != *was))
    }
}

/// What one agent may use in a UTC day, across all routes. Zero means no limit of that kind.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Budget {
    #[serde(default)]
    pub daily_tokens: u64,
    /// In millionths of a US dollar.
    #[serde(default)]
    pub daily_cost_micro: u64,
}

impl Budget {
    pub fn is_none(&self) -> bool {
        self.daily_tokens == 0 && self.daily_cost_micro == 0
    }
}

pub fn secret_context(provider_id: &str, origin: &str) -> String {
    format!("model|{provider_id}|{origin}")
}

/// A provider as requests are served from it.
pub struct LiveProvider {
    pub provider: Provider,
    /// Present only if it was stored for the host of `base_url` and could be opened.
    pub secret: Option<String>,
    /// A credential is stored, and it is for another host or cannot be read. Nothing is sent then.
    pub unusable: bool,
    pub breaker: Arc<Breaker>,
}

pub struct LiveRoute {
    pub route: Route,
    pub providers: Vec<Arc<LiveProvider>>,
}

impl LiveRoute {
    pub fn admits(&self, caller: &Caller) -> bool {
        self.route.access.iter().any(|r| caller.subjects.contains(&r.subject))
    }

    /// Whether a rule lets this caller use a model of that name.
    pub fn allows(&self, caller: &Caller, model: &str) -> bool {
        self.route.access.iter().any(|r| caller.subjects.contains(&r.subject) && matches_any(&r.models, model))
    }

    /// The provider that serves `model` in this format, if the route has one.
    pub fn provider(&self, format: Format, model: &str) -> Option<&Arc<LiveProvider>> {
        self.providers.iter().find(|p| p.provider.format == format && p.provider.models.iter().any(|m| m == model))
    }

    /// Every model this caller may use in one format, each with its provider, in the route's order.
    pub fn visible<'a>(&'a self, caller: &'a Caller, format: Format) -> impl Iterator<Item = (&'a str, &'a Arc<LiveProvider>)> {
        let mut seen = std::collections::HashSet::new();
        self.providers
            .iter()
            .filter(move |p| p.provider.format == format)
            .flat_map(|p| p.provider.models.iter().map(move |m| (m.as_str(), p)))
            .filter(move |(m, _)| self.allows(caller, m) && seen.insert(*m))
    }
}

/// Whether a pattern of a rule can match a model name at all. For the console, which marks a rule that names nothing.
pub fn pattern_matches(pattern: &str, model: &str) -> bool {
    glob(pattern, model)
}

#[derive(Default)]
pub struct ModelSnapshot {
    pub routes: HashMap<String, Arc<LiveRoute>>,
    /// By the subject a budget is kept under: `agent:<id>`.
    pub budgets: HashMap<String, Budget>,
}

const BREAKER_THRESHOLD: u32 = 5;
const BREAKER_SECONDS: i64 = 10;

/// Stops calls to a provider that keeps failing, for a short while, as for services.
#[derive(Default)]
pub struct Breaker {
    failures: AtomicU32,
    open_until: AtomicI64,
}

impl Breaker {
    /// `closed`, `open` or `half_open`.
    pub fn state(&self) -> &'static str {
        if self.failures.load(Ordering::Relaxed) < BREAKER_THRESHOLD {
            "closed"
        } else if chrono::Utc::now().timestamp() < self.open_until.load(Ordering::Relaxed) {
            "open"
        } else {
            "half_open"
        }
    }

    pub fn note(&self, healthy: bool) {
        if healthy {
            self.failures.store(0, Ordering::Relaxed);
        } else if self.failures.fetch_add(1, Ordering::Relaxed) + 1 >= BREAKER_THRESHOLD {
            self.open_until.store(chrono::Utc::now().timestamp() + BREAKER_SECONDS, Ordering::Relaxed);
        }
    }
}

/// Everything the model gateway keeps in memory. Part of the application's shared state.
pub struct Models {
    snapshot: ArcSwap<ModelSnapshot>,
    /// Survive a reload, like the state of services' upstreams.
    breakers: DashMap<String, Arc<Breaker>>,
    /// Requests that run right now for callers without a budget, by caller. Callers with a budget
    /// are counted in the database, where every replica sees them.
    pub running: DashMap<String, Arc<AtomicI64>>,
    /// The day that old usage was last cleared away on.
    pub swept: AtomicI64,
    /// Whether two-person review is on: then a route sends only to providers as they were let in.
    review: bool,
}

impl Models {
    /// Prepares the tables and reads what is stored.
    pub async fn start(db: &Db, keys: &Keys, review: bool) -> anyhow::Result<Self> {
        store::prepare(db).await?;
        let m = Self {
            snapshot: ArcSwap::from_pointee(ModelSnapshot::default()),
            breakers: DashMap::new(),
            running: DashMap::new(),
            swept: AtomicI64::new(0),
            review,
        };
        m.reload(db, keys).await?;
        Ok(m)
    }

    pub fn snap(&self) -> Arc<ModelSnapshot> {
        self.snapshot.load_full()
    }

    /// Reads providers, routes and budgets as they are stored. Called whenever the configuration changed.
    pub async fn reload(&self, db: &Db, keys: &Keys) -> anyhow::Result<()> {
        let providers = store::providers(db).await?;
        let routes = store::routes(db).await?;
        let mut live: HashMap<String, Arc<LiveProvider>> = HashMap::new();
        for p in providers {
            let bound = origin(&p.base_url);
            let mut unusable = false;
            let secret = p.sealed.as_deref().and_then(|sealed| {
                let stored_for = p.credential_origin.as_deref().unwrap_or_default();
                if bound.as_deref() != Some(stored_for) {
                    unusable = true;
                    return None;
                }
                let opened = keys.open(&secret_context(&p.id, stored_for), sealed).ok().and_then(|b| String::from_utf8(b).ok());
                if opened.is_none() {
                    unusable = true;
                    tracing::error!(provider = %p.slug, "cannot open the model provider's credential");
                }
                opened
            });
            let breaker = self.breakers.entry(p.id.clone()).or_default().clone();
            live.insert(p.id.clone(), Arc::new(LiveProvider { provider: p, secret, unusable, breaker }));
        }
        self.breakers.retain(|id, _| live.contains_key(id));
        let routes = routes
            .into_iter()
            .filter(|r| r.enabled)
            .map(|r| {
                let providers = r
                    .providers
                    .iter()
                    .filter_map(|id| live.get(id))
                    .filter(|p| !(self.review && r.holds_back(&p.provider)))
                    .cloned()
                    .collect();
                (r.slug.clone(), Arc::new(LiveRoute { route: r, providers }))
            })
            .collect();
        let budgets = store::budgets(db).await?;
        self.snapshot.store(Arc::new(ModelSnapshot { routes, budgets }));
        Ok(())
    }
}

/// The name an agent's budget and usage are kept under. Its identifier never changes, so both
/// stay with it when it is renamed. A person who signs in is counted under their own name.
pub fn budget_subject(caller: &Caller) -> String {
    caller.subjects.iter().find(|s| s.starts_with("agent:")).cloned().unwrap_or_else(|| caller.label.clone())
}

/// What an agent used today: tokens, and money where its models have prices.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
pub struct Used {
    pub input_tokens: i64,
    pub output_tokens: i64,
    pub cached_tokens: i64,
    /// Input and output together, which is what a token budget counts.
    pub tokens: i64,
    /// In millionths of a US dollar. Zero where no model used has a price.
    pub cost_micro: i64,
    pub requests: i64,
    /// Held back for requests that are running now.
    pub reserved_tokens: i64,
    pub estimated_requests: i64,
}

/// What the agent with this identifier used today (UTC), and its budget.
pub async fn used_today(app: &crate::state::App, agent_id: &str) -> anyhow::Result<(Used, Budget)> {
    let subject = format!("agent:{agent_id}");
    let now = chrono::Utc::now().timestamp();
    let used = store::used(&app.db, &subject, now / 86_400, now).await?;
    Ok((used, app.models.snap().budgets.get(&subject).copied().unwrap_or_default()))
}

/// Seconds until the UTC day ends and budgets start again.
pub fn resets_in(now: i64) -> i64 {
    86_400 - now.rem_euclid(86_400)
}
