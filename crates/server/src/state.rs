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
use serde_json::{Value, json};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::{Arc, OnceLock};
use std::time::Instant;
use tokio::sync::watch;
use toolgantry_compiler::{Risk, Tool, diff, openapi::shorten};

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
    /// Lowercase words for `search_tools`.
    pub index: Vec<String>,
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
}

#[derive(Default)]
pub struct Snapshot {
    pub epoch: i64,
    pub servers: HashMap<String, Arc<LiveServer>>,
    pub consumers: HashMap<String, Consumer>,
    pub credentials: HashMap<String, Credential>,
}

/// The name agents see. The service prefix keeps two services' `search` tools apart.
pub fn exposed_name(service: &str, tool: &str) -> String {
    shorten(&format!("{}_{tool}", service.replace('-', "_")), toolgantry_compiler::openapi::MAX_NAME)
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
        let mut secrets: HashMap<String, (String, String)> = db.secrets().await?.into_iter().map(|(id, o, s)| (id, (o, s))).collect();

        let mut by_id: HashMap<String, Arc<LiveService>> = HashMap::new();
        for s in services {
            let Some(rev) = live.remove(&s.id) else { continue };
            let mut withheld: HashSet<String> = HashSet::new();
            if s.settings.quarantine_on_drift {
                for p in pending.iter().filter(|p| p.service_id == s.id && p.origin == "drift") {
                    let d = diff(&rev.catalog, &p.catalog);
                    withheld.extend(d.changed.into_iter().map(|c| c.name));
                    withheld.extend(d.removed);
                }
            }
            let tools = rev
                .catalog
                .tools
                .iter()
                .filter(|t| rev.enabled(t) && !withheld.contains(&t.name))
                .map(|t| Arc::new(rev.effective(t)))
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

        let servers = servers
            .into_iter()
            .filter(|s| s.enabled)
            .map(|server| {
                let mut tools = BTreeMap::new();
                for m in &server.members {
                    let Some(svc) = by_id.get(&m.service_id) else { continue };
                    for t in &svc.tools {
                        if !matches_any(&m.include, &t.name) || m.exclude.iter().any(|p| glob(p, &t.name)) {
                            continue;
                        }
                        let name = exposed_name(&svc.service.slug, &t.name);
                        tools.insert(name.clone(), Arc::new(expose(name, t.clone(), svc.clone())));
                    }
                }
                (server.slug.clone(), Arc::new(LiveServer { server, tools }))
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

fn expose(name: String, tool: Arc<Tool>, service: Arc<LiveService>) -> Exposed {
    let mut description = tool.description.clone();
    if tool.deprecated {
        description = format!("(Deprecated) {description}");
    }
    let mut schema = tool.input_schema.clone();
    strip_header_hints(&mut schema);
    let listing = json!({
        "name": name, "title": tool.title, "description": description,
        "inputSchema": schema, "annotations": tool.annotations(),
    });
    let mut index = toolgantry_compiler::analyze::words(&format!("{name} {} {}", tool.title, tool.tags.join(" ")));
    // Name words count double, because they are chosen more carefully than prose.
    index.extend(index.clone());
    index.extend(toolgantry_compiler::analyze::words(&tool.description));
    Exposed { name, tool, service, listing, index, validator: OnceLock::new() }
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

#[derive(Debug, Clone, Copy)]
pub struct Grant {
    pub skip_confirmation: bool,
}

impl App {
    #[allow(clippy::too_many_arguments)]
    pub async fn new(config: Config, db: Db, keys: Keys, audit: Audit, egress: Egress) -> anyhow::Result<Self> {
        let snapshot = Snapshot::load(&db, &keys).await?;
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

    /// Reloads if the stored epoch differs from the one being served.
    pub async fn refresh(&self) -> anyhow::Result<()> {
        let mut confirmed = self.reload.lock().await;
        if self.db.epoch().await? != self.snap().epoch {
            let next = Snapshot::load(&self.db, &self.keys).await?;
            let epoch = next.epoch;
            self.metrics.config_epoch.set(epoch);
            self.snapshot.store(Arc::new(next));
            self.changed.send_replace(epoch);
        }
        *confirmed = Instant::now();
        Ok(())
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
