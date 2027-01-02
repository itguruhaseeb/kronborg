//! The gateway's setup as files: `kronborg export` writes it, `kronborg plan` says what the files
//! would change. Both are clients of the gateway's own API with an operator token, and neither
//! changes anything.
//!
//! What is in a file is what a person configures: services, servers, agents, model providers and
//! model routes, named by slug.
//! What is never in a file: a secret's value, an agent's key, an operator's token, an approval, a
//! reviewer's decisions about a revision, a stop, a person's connection, a session, a name, a record.

use crate::domain::{ConfirmBy, Mode, ServiceKind, ServiceSettings, UpstreamAuth};
use crate::models::{Format, Price};
use anyhow::{Context, bail};
use kronborg_compiler::Risk;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

/// A service as a file holds it.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServiceFile {
    pub slug: String,
    pub name: String,
    pub kind: ServiceKind,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub owner: String,
    pub definition: Definition,
    /// Where calls go. Empty while no revision is live: the definition says it then.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub base_url: String,
    #[serde(default, skip_serializing_if = "is_default")]
    pub auth: UpstreamAuth,
    /// Where the secret for `auth` is read from when the files are applied, such as `env:DESK_API_KEY`.
    /// Never the secret.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub secret: String,
    /// How each caller is seen by the API as themselves, where they are. As the API takes it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub identity: Option<Value>,
    #[serde(default, skip_serializing_if = "is_default")]
    pub settings: ServiceSettings,
}

/// Where a service's definition comes from.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Definition {
    /// An address the gateway reads it from, and checks again.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub url: String,
    /// A file beside this one, for a definition that was uploaded. The gateway does not keep the
    /// document, so an export cannot write it.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub file: String,
    /// The hash of the tools in effect, as the gateway computed it. Written by export; says which
    /// reviewed content the files were taken from.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub reviewed: String,
}

/// An MCP server as a file holds it. Its services and its agents are named by slug.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServerFile {
    pub slug: String,
    pub name: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub instructions: String,
    #[serde(default)]
    pub mode: Mode,
    pub enabled: bool,
    pub services: Vec<MemberFile>,
    pub prefix_names: bool,
    pub access: Vec<RuleFile>,
    pub confirm_at: Option<Risk>,
    pub confirm_by: ConfirmBy,
    pub approval_wait_seconds: u32,
    pub keep_for_undo: bool,
    pub undo_keep_mib: u32,
    pub redact: Vec<String>,
    pub rate_per_minute: u32,
}

/// Who may call a server, and up to which risk.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuleFile {
    /// `agent:<slug>`, `user:<subject>`, `group:<name>`, `authenticated` or `public`.
    pub subject: String,
    pub max_risk: Risk,
    /// Globs over the names agents see. Empty means all.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tools: Vec<String>,
    /// Lets unattended automation run tools that would otherwise ask a person.
    #[serde(default, skip_serializing_if = "is_default")]
    pub skip_confirmation: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MemberFile {
    pub service: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub include: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub exclude: Vec<String>,
}

/// An agent as a file holds it. Its keys are never in a file.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentFile {
    pub slug: String,
    pub name: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub owner: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub purpose: String,
    #[serde(default, skip_serializing_if = "is_default")]
    pub disabled: bool,
    /// Calls per UTC day across all servers. 0 is unlimited.
    #[serde(default)]
    pub daily_quota: u64,
    /// What the agent may use of models in a UTC day, across all routes.
    #[serde(default, skip_serializing_if = "is_default")]
    pub model_budget: BudgetFile,
}

/// A day's budget for models. 0 is no limit of that kind.
#[derive(Debug, Clone, Copy, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BudgetFile {
    /// Input and output tokens.
    #[serde(default)]
    pub daily_tokens: u64,
    /// US dollars, by the prices the providers' files give.
    #[serde(default)]
    pub daily_cost: f64,
}

fn yes() -> bool {
    true
}

/// A model provider as a file holds it. Its credential is a reference, never a value.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProviderFile {
    pub slug: String,
    pub name: String,
    pub format: Format,
    pub base_url: String,
    /// The models that may be used through the gateway, by their exact names.
    #[serde(default)]
    pub models: Vec<String>,
    /// US dollars for a million tokens, by model.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub prices: BTreeMap<String, Price>,
    #[serde(default = "yes")]
    pub usage_in_stream: bool,
    /// Where the credential is read from where the command runs, such as `env:OPENAI_API_KEY`.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub secret: String,
}

/// Who may use which models of a route. An agent is named `agent:<slug>`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModelRuleFile {
    pub subject: String,
    /// Patterns over model names. Empty means all.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub models: Vec<String>,
}

/// A model route as a file holds it. Its providers are named by slug, in the order they are tried.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RouteFile {
    pub slug: String,
    pub name: String,
    #[serde(default = "yes")]
    pub enabled: bool,
    #[serde(default)]
    pub providers: Vec<String>,
    #[serde(default)]
    pub access: Vec<ModelRuleFile>,
    #[serde(default = "default_output")]
    pub default_max_output: u64,
}

fn default_output() -> u64 {
    4096
}

fn is_default<T: Default + PartialEq>(v: &T) -> bool {
    *v == T::default()
}

/// A setup: what a directory of files holds, or what a gateway has, in the same form.
#[derive(Debug, Clone, Default, PartialEq, Serialize)]
pub struct Setup {
    pub services: BTreeMap<String, ServiceFile>,
    pub servers: BTreeMap<String, ServerFile>,
    pub agents: BTreeMap<String, AgentFile>,
    pub providers: BTreeMap<String, ProviderFile>,
    pub routes: BTreeMap<String, RouteFile>,
    /// The rules on arguments, by server. For a gateway: the set in effect.
    pub rules: BTreeMap<String, RulesFile>,
    /// For a gateway: the hash of the set of rules that waits for a person's decision, by server. Never in a file.
    pub rule_waits: BTreeMap<String, String>,
    /// For a gateway: the providers whose stored credential is for another host than the provider
    /// has now, so that nothing is sent with it. Never in a file.
    pub unusable: BTreeSet<String>,
    /// For a gateway: the providers at which a change of where prompts go waits for a second person. Never in a file.
    pub provider_waits: BTreeSet<String>,
    /// For a gateway: the providers a route would have where more of them wait for a second person, by route. Never in a file.
    pub route_waits: BTreeMap<String, Vec<String>>,
    /// What already waits for a person at a gateway, by service. Never in a file.
    pub waits: BTreeMap<String, Waits>,
    /// For a directory: the hash of the tools in each definition that lies beside the files, by
    /// service, computed as the gateway computes it.
    pub definitions: BTreeMap<String, String>,
}

/// The rules on the arguments of one server's calls. In effect only once a person approved them at the gateway.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RulesFile {
    /// The server's slug, which is also the file's name.
    pub server: String,
    #[serde(default)]
    pub rules: Vec<crate::policies::Rule>,
}

/// What of a service waits for a person's decision.
#[derive(Debug, Clone, Default, PartialEq, Serialize)]
pub struct Waits {
    /// The number of a revision that waits for a reviewer.
    pub revision: Option<u64>,
    /// The hash of the tools in that revision.
    pub catalog: Option<String>,
    /// A change of how calls sign in waits for a second person.
    pub sign_in: bool,
}

/// A gateway, as these commands reach it.
pub struct Gateway {
    pub url: String,
    pub token: String,
    pub http: reqwest::Client,
    /// The run of `kronborg apply` that requests belong to: the digest of its files.
    pub run: Option<String>,
}

impl Gateway {
    pub fn new(url: &str, token: &str) -> Self {
        Self { url: url.trim_end_matches('/').to_string(), token: token.to_string(), http: reqwest::Client::new(), run: None }
    }

    async fn get(&self, path: &str) -> anyhow::Result<Value> {
        Ok(self.send(reqwest::Method::GET, path, None).await?.1)
    }

    /// One request of the API. Anything but a success is an error with the gateway's own words.
    async fn send(&self, method: reqwest::Method, path: &str, body: Option<Value>) -> anyhow::Result<(u16, Value)> {
        let mut req = self.http.request(method.clone(), format!("{}/api{path}", self.url)).bearer_auth(&self.token);
        if let Some(run) = &self.run {
            req = req.header(crate::audit::APPLY_HEADER, run);
        }
        if let Some(body) = body {
            req = req.json(&body);
        }
        let res = req.send().await.with_context(|| format!("cannot reach {}", self.url))?;
        let status = res.status();
        let body: Value = res.json().await.unwrap_or_default();
        if !status.is_success() {
            bail!("the gateway answered HTTP {status} for {method} {path}: {}", body["error"].as_str().unwrap_or("no details"));
        }
        Ok((status.as_u16(), body))
    }

    /// What the gateway has, in the form of the files.
    pub async fn setup(&self) -> anyhow::Result<Setup> {
        let (services, servers, agents) = (self.get("/services").await?, self.get("/servers").await?, self.get("/agents").await?);
        let list = |v: &Value| v.as_array().cloned().unwrap_or_default();
        let text = |v: &Value| v.as_str().unwrap_or_default().to_string();
        let mut out = Setup::default();
        let mut service_slug = BTreeMap::new();
        for s in list(&services) {
            let slug = text(&s["slug"]);
            service_slug.insert(text(&s["id"]), slug.clone());
            let (url, live, pending) = (text(&s["source_url"]), &s["live"], &s["pending"]);
            // A service that no reviewer has looked at yet: where its first revision would send calls.
            let base_url = match (live["base_url"].as_str(), pending["id"].as_str()) {
                (Some(live), _) => live.to_string(),
                (None, Some(id)) => text(&self.get(&format!("/revisions/{id}")).await?["base_url"]),
                (None, None) => String::new(),
            };
            if !pending.is_null() || !s["credential_change"].is_null() {
                let catalog = pending["catalog"].as_str().map(String::from);
                out.waits.insert(
                    slug.clone(),
                    Waits { revision: pending["number"].as_u64(), catalog, sign_in: !s["credential_change"].is_null() },
                );
            }
            // The hash of the reviewed tools is on the revision, not in the list.
            let reviewed = match live["id"].as_str() {
                Some(id) => text(&self.get(&format!("/revisions/{id}")).await?["catalog_hash"]),
                None => String::new(),
            };
            let file = ServiceFile {
                name: text(&s["name"]),
                kind: serde_json::from_value(s["kind"].clone()).context("a service of a kind this version does not know")?,
                owner: text(&s["owner"]),
                definition: Definition { file: if url.is_empty() { format!("{slug}.definition") } else { String::new() }, url, reviewed },
                base_url,
                auth: serde_json::from_value(s["auth"].clone()).unwrap_or_default(),
                // The gateway holds a secret and says nothing of it. The reference is a proposal.
                secret: if s["credential_origin"].is_null() { String::new() } else { format!("env:{}", env_name(&slug)) },
                identity: Some(s["identity"].clone()).filter(|i| !i.is_null()),
                settings: serde_json::from_value(s["settings"].clone()).unwrap_or_default(),
                slug: slug.clone(),
            };
            out.services.insert(slug, file);
        }
        let mut agent_slug = BTreeMap::new();
        for a in list(&agents) {
            let slug = text(&a["slug"]);
            agent_slug.insert(text(&a["id"]), slug.clone());
            let file = AgentFile {
                name: text(&a["name"]),
                owner: text(&a["owner"]),
                purpose: text(&a["purpose"]),
                disabled: a["disabled"].as_bool().unwrap_or(false),
                daily_quota: a["daily_quota"].as_u64().unwrap_or(0),
                model_budget: BudgetFile::default(),
                slug: slug.clone(),
            };
            out.agents.insert(slug, file);
        }
        let (providers, routes, budgets) =
            (self.get("/model-providers").await?, self.get("/model-routes").await?, self.get("/model-budgets").await?);
        for a in list(&budgets["agents"]) {
            if let Some(file) = out.agents.get_mut(a["slug"].as_str().unwrap_or_default()) {
                let b = &a["budget"];
                file.model_budget = BudgetFile {
                    daily_tokens: b["daily_tokens"].as_u64().unwrap_or(0),
                    daily_cost: b["daily_cost"].as_f64().unwrap_or(0.0),
                };
            }
        }
        let mut provider_slug = BTreeMap::new();
        for p in list(&providers) {
            let slug = text(&p["slug"]);
            provider_slug.insert(text(&p["id"]), slug.clone());
            if p["credential"]["stored"] == true && p["credential"]["usable"] == false {
                out.unusable.insert(slug.clone());
            }
            if p["credential_change"].is_object() {
                out.provider_waits.insert(slug.clone());
            }
            let file = ProviderFile {
                name: text(&p["name"]),
                format: serde_json::from_value(p["format"].clone()).context("a model provider this version cannot read")?,
                base_url: text(&p["base_url"]),
                models: serde_json::from_value(p["models"].clone()).unwrap_or_default(),
                prices: serde_json::from_value(p["prices"].clone()).unwrap_or_default(),
                usage_in_stream: p["usage_in_stream"].as_bool().unwrap_or(true),
                // A proposal: the gateway does not know where its credential came from.
                secret: if p["credential"]["stored"] == true { format!("env:{}", env_name(&slug)) } else { String::new() },
                slug: slug.clone(),
            };
            out.providers.insert(slug, file);
        }
        for r in list(&routes) {
            let slug = text(&r["slug"]);
            let access = list(&r["access"])
                .iter()
                .map(|rule| {
                    let subject = text(&rule["subject"]);
                    let subject = match subject.strip_prefix("agent:").and_then(|id| agent_slug.get(id)) {
                        Some(slug) => format!("agent:{slug}"),
                        None => subject,
                    };
                    ModelRuleFile { subject, models: serde_json::from_value(rule["models"].clone()).unwrap_or_default() }
                })
                .collect();
            let file = RouteFile {
                name: text(&r["name"]),
                enabled: r["enabled"].as_bool().unwrap_or(true),
                providers: list(&r["providers"])
                    .iter()
                    .map(|id| provider_slug.get(&text(id)).cloned().unwrap_or_else(|| text(id)))
                    .collect(),
                access,
                default_max_output: r["default_max_output"].as_u64().unwrap_or_else(default_output),
                slug: slug.clone(),
            };
            if let Some(waiting) = r["providers_change"]["providers"].as_array() {
                let wanted = waiting.iter().map(|p| p["slug"].as_str().map(String::from).unwrap_or_else(|| text(&p["id"]))).collect();
                out.route_waits.insert(slug.clone(), wanted);
            }
            out.routes.insert(slug, file);
        }
        for s in list(&servers) {
            let server: crate::domain::Server = serde_json::from_value(s).context("a server this version cannot read")?;
            let access = server
                .access
                .into_iter()
                .map(|a| {
                    // A file names an agent by its slug: an id means nothing on another gateway.
                    let id = a.subject.strip_prefix("agent:").or_else(|| a.subject.strip_prefix("consumer:"));
                    let subject = id.and_then(|id| agent_slug.get(id)).map_or(a.subject.clone(), |slug| format!("agent:{slug}"));
                    RuleFile { subject, max_risk: a.max_risk, tools: a.tools, skip_confirmation: a.skip_confirmation }
                })
                .collect();
            let services = server
                .members
                .into_iter()
                .map(|m| MemberFile {
                    service: service_slug.get(&m.service_id).cloned().unwrap_or(m.service_id),
                    include: m.include,
                    exclude: m.exclude,
                })
                .collect();
            let redact = server
                .redact
                .iter()
                .map(|d| serde_json::to_value(d).ok().and_then(|v| v.as_str().map(String::from)).unwrap_or_default())
                .collect();
            let file = ServerFile {
                slug: server.slug.clone(),
                name: server.name,
                instructions: server.instructions,
                mode: server.mode,
                enabled: server.enabled,
                services,
                prefix_names: server.prefix_names,
                access,
                confirm_at: server.confirm_at,
                confirm_by: server.confirm_by,
                approval_wait_seconds: server.approval_wait_seconds,
                keep_for_undo: server.keep_for_undo,
                undo_keep_mib: server.undo_keep_mib,
                redact,
                rate_per_minute: server.rate_per_minute,
            };
            // The set in effect is what the files hold. A set that waits is a person's to decide, and only its hash is kept.
            let rules = self.get(&format!("/servers/{}/policies", server.slug)).await?;
            let live: Vec<crate::policies::Rule> = list(&rules["live"]["rules"])
                .into_iter()
                .map(|mut r| {
                    if let Some(o) = r.as_object_mut() {
                        o.remove("notes");
                    }
                    serde_json::from_value(r).context("a rule on arguments this version cannot read")
                })
                .collect::<anyhow::Result<_>>()?;
            if !live.is_empty() {
                out.rules.insert(server.slug.clone(), RulesFile { server: server.slug.clone(), rules: live });
            }
            if let Some(hash) = rules["waiting"]["hash"].as_str() {
                out.rule_waits.insert(server.slug.clone(), hash.to_string());
            }
            out.servers.insert(server.slug, file);
        }
        Ok(out)
    }
}

/// The name proposed for the environment variable that holds a service's secret.
fn env_name(slug: &str) -> String {
    let name: String = slug.chars().map(|c| if c.is_ascii_alphanumeric() { c.to_ascii_uppercase() } else { '_' }).collect();
    format!("{name}_SECRET")
}

const HEAD: &str = "# Written by `kronborg export`. Secrets, keys, approvals and records are never in these files.\n";

fn yaml<T: Serialize>(v: &T) -> anyhow::Result<String> {
    Ok(format!("{HEAD}{}", serde_saphyr::to_string(v).context("cannot write YAML")?))
}

impl Setup {
    /// Every file of the setup, by its path under the directory. The same setup gives the same bytes.
    pub fn files(&self) -> anyhow::Result<BTreeMap<String, String>> {
        let mut out = BTreeMap::new();
        for (slug, s) in &self.services {
            out.insert(format!("services/{slug}.yaml"), yaml(s)?);
        }
        for (slug, s) in &self.servers {
            out.insert(format!("servers/{slug}.yaml"), yaml(s)?);
        }
        for (slug, a) in &self.agents {
            out.insert(format!("agents/{slug}.yaml"), yaml(a)?);
        }
        for (slug, p) in &self.providers {
            out.insert(format!("model-providers/{slug}.yaml"), yaml(p)?);
        }
        for (slug, r) in &self.routes {
            out.insert(format!("model-routes/{slug}.yaml"), yaml(r)?);
        }
        for (slug, r) in &self.rules {
            out.insert(format!("rules/{slug}.yaml"), yaml(r)?);
        }
        Ok(out)
    }

    /// Writes the setup into a directory, and removes the files there that it no longer has.
    /// Only `.yaml` files under `services`, `servers`, `agents`, `model-providers`, `model-routes` and
    /// `rules` are ever removed.
    pub fn write(&self, dir: &Path) -> anyhow::Result<Vec<String>> {
        let files = self.files()?;
        for kind in ["services", "servers", "agents", "model-providers", "model-routes", "rules"] {
            let at = dir.join(kind);
            std::fs::create_dir_all(&at).with_context(|| format!("cannot create {}", at.display()))?;
            for entry in std::fs::read_dir(&at)? {
                let path = entry?.path();
                let name = format!("{kind}/{}", path.file_name().unwrap_or_default().to_string_lossy());
                if name.ends_with(".yaml") && !files.contains_key(&name) {
                    std::fs::remove_file(&path).with_context(|| format!("cannot remove {}", path.display()))?;
                }
            }
        }
        for (name, text) in &files {
            let path = dir.join(name);
            std::fs::write(&path, text).with_context(|| format!("cannot write {}", path.display()))?;
        }
        Ok(files.into_keys().collect())
    }

    /// Reads a directory of files. A file that cannot be read whole is an error: nothing is guessed.
    pub fn read(dir: &Path) -> anyhow::Result<Self> {
        fn each<T: for<'de> Deserialize<'de>>(dir: &Path, kind: &str, slug: impl Fn(&T) -> &str) -> anyhow::Result<BTreeMap<String, T>> {
            let mut out = BTreeMap::new();
            let at = dir.join(kind);
            if !at.is_dir() {
                return Ok(out);
            }
            let mut paths: Vec<_> = std::fs::read_dir(&at)?.filter_map(|e| e.ok().map(|e| e.path())).collect();
            paths.sort();
            for path in paths.into_iter().filter(|p| p.extension().is_some_and(|e| e == "yaml" || e == "yml")) {
                let text = std::fs::read_to_string(&path).with_context(|| format!("cannot read {}", path.display()))?;
                let v: T = serde_saphyr::from_str(&text).map_err(|e| anyhow::anyhow!("{}: {e}", path.display()))?;
                let name = slug(&v).to_string();
                if path.file_stem().is_none_or(|s| s.to_string_lossy() != name) {
                    bail!("{}: the file is named for another slug than the one it holds, `{name}`", path.display());
                }
                out.insert(name, v);
            }
            Ok(out)
        }
        let services = each(dir, "services", |s: &ServiceFile| &s.slug)?;
        // A definition that was uploaded lies beside the files: the gateway keeps what was reviewed
        // of it and not the document. What it holds is compared by the hash of its tools.
        let mut definitions = BTreeMap::new();
        for (slug, s) in services.iter().filter(|(_, s)| !s.definition.file.is_empty()) {
            let path = definition_path(dir, slug, &s.definition.file)?;
            if !path.is_file() {
                continue;
            }
            let text = std::fs::read_to_string(&path).with_context(|| format!("cannot read {}", path.display()))?;
            let catalog =
                kronborg_compiler::compile(&text).map_err(|e| anyhow::anyhow!("{}: the definition cannot be used: {e}", path.display()))?;
            definitions.insert(slug.clone(), catalog.hash());
        }
        Ok(Self {
            services,
            servers: each(dir, "servers", |s: &ServerFile| &s.slug)?,
            agents: each(dir, "agents", |a: &AgentFile| &a.slug)?,
            providers: each(dir, "model-providers", |p: &ProviderFile| &p.slug)?,
            routes: each(dir, "model-routes", |r: &RouteFile| &r.slug)?,
            rules: each(dir, "rules", |r: &RulesFile| &r.server)?,
            rule_waits: BTreeMap::new(),
            unusable: BTreeSet::new(),
            provider_waits: BTreeSet::new(),
            route_waits: BTreeMap::new(),
            waits: BTreeMap::new(),
            definitions,
        })
    }
}

/// Where the definition of a service lies: beside its file, under the name the file gives. A name
/// that leads anywhere else is refused, so that a file cannot have another document sent in its place.
fn definition_path(dir: &Path, slug: &str, name: &str) -> anyhow::Result<std::path::PathBuf> {
    if name.contains(['/', '\\']) || name.starts_with('.') {
        bail!("services/{slug}: `definition.file` is the name of a file beside this one, not a path: {name:?}");
    }
    Ok(dir.join("services").join(name))
}

/// When a change would be in effect.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum When {
    AtOnce,
    /// A definition, or a change of how a live service's calls sign in: a person decides.
    Waits,
    /// Nothing is changed by it: said for the reader.
    Note,
}

/// One line of a plan.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Line {
    /// `services/desk`, `servers/ops`, `agents/bot`.
    pub object: String,
    /// `add`, `change` or `remove`.
    pub action: &'static str,
    /// What of the object, for a change. Empty for the object as a whole.
    pub field: String,
    pub when: When,
    /// Lets more through than before: a wider rule, less asking, a higher limit.
    pub widening: bool,
    /// Proposes rules on arguments that would or may hold less than the set in effect. Nothing of
    /// it is in effect before a person approves, so it is no widening, and it is counted apart.
    pub holds_less: bool,
    /// A note that what the files say already waits for a person at the gateway: nothing is sent,
    /// and the files and what is in effect differ until that person decides.
    pub waiting: bool,
    pub text: String,
}

/// What the files would change at a gateway.
#[derive(Debug, Clone, Default, PartialEq, Serialize)]
pub struct Plan {
    pub lines: Vec<Line>,
    /// The SHA-256 of the files the plan was made from, as the gateway would read them.
    pub files: String,
    /// The SHA-256 of what the gateway had when the plan was made.
    pub gateway: String,
    /// Whether what the files do not have is removed.
    pub prune: bool,
}

impl Plan {
    /// 0 nothing to do, 2 changes, 3 changes of which some widen, 4 nothing to send while what the
    /// files say waits for a person at the gateway. 1 is an error, and never comes from here.
    pub fn exit_code(&self) -> i32 {
        let changes: Vec<&Line> = self.lines.iter().filter(|l| l.when != When::Note).collect();
        match (changes.is_empty(), changes.iter().any(|l| l.widening)) {
            (true, _) if self.lines.iter().any(|l| l.waiting) => 4,
            (true, _) => 0,
            (false, false) => 2,
            (false, true) => 3,
        }
    }

    pub fn text(&self) -> String {
        let nothing = self.lines.iter().all(|l| l.when == When::Note);
        let already = self.lines.iter().filter(|l| l.waiting).count();
        let mut out = String::new();
        if nothing && already > 0 {
            out.push_str("Nothing to send, and the gateway does not have what the files say yet: a person there has to decide.\n");
        } else if nothing {
            out.push_str("Nothing to do: the gateway has what the files say.\n");
        }
        if self.lines.is_empty() {
            return out;
        }
        if nothing {
            out.push('\n');
        }
        for l in &self.lines {
            let sign = match l.action {
                "add" => "+",
                "remove" => "-",
                _ => "~",
            };
            let when = match l.when {
                When::AtOnce => "at once",
                When::Waits => "waits for a person",
                When::Note => "note",
            };
            let field = if l.field.is_empty() { String::new() } else { format!(" {}", l.field) };
            let wide = if l.widening { "  WIDENS" } else { "" };
            out.push_str(&format!("{sign} {}{field}: {} [{when}]{wide}\n", l.object, l.text));
        }
        let (changes, wide) =
            (self.lines.iter().filter(|l| l.when != When::Note).count(), self.lines.iter().filter(|l| l.widening).count());
        let waits = self.lines.iter().filter(|l| l.when == When::Waits).count();
        let less = self.lines.iter().filter(|l| l.holds_less).count();
        let s = |n: usize| if n == 1 { "" } else { "s" };
        if !nothing && waits + already == 0 {
            out.push_str(&format!("\n{changes} change{}, {wide} of them let more through.\n", s(changes)));
        } else if !nothing {
            // A reader stops at this line, so it tells what is in effect after apply from what a person still
            // decides, and names rules that would hold less among those.
            let at_once = self.lines.iter().filter(|l| l.widening && l.when == When::AtOnce).count();
            let rules = match less {
                0 => String::new(),
                n => format!(", {n} of them with rules on arguments that would or may hold less"),
            };
            out.push_str(&format!(
                "\n{changes} change{}: {at_once} let more through at once, {waits} wait{} for a person after apply{rules}.\n",
                s(changes),
                if waits == 1 { "s" } else { "" }
            ));
        }
        if already > 0 {
            out.push_str(&format!("{already} already wait{} for a person at the gateway.\n", if already == 1 { "s" } else { "" }));
        }
        out
    }
}

fn count(rules: usize) -> String {
    match rules {
        0 => "no rule".into(),
        1 => "1 rule".into(),
        n => format!("{n} rules"),
    }
}

/// A set of rules against the one in effect, in words, with what would hold less said first.
fn against(wanted: &[crate::policies::Rule], live: &[crate::policies::Rule]) -> String {
    use crate::policies::Effect;
    let lead = match (wanted.len(), live.len()) {
        (0, n) => format!("no rules in place of {}", count(n)),
        (w, n) if w < n => format!("fewer rules, {} in place of {}", count(w), count(n)),
        (w, n) => format!("{} in place of {}", count(w), count(n)),
    };
    let (mut less, mut other) = (vec![], vec![]);
    for was in live {
        let Some(now) = wanted.iter().find(|r| r.id == was.id) else {
            less.push(format!("{} is taken away", was.id));
            continue;
        };
        if was.effect == Effect::Refuse && now.effect == Effect::Ask {
            less.push(format!("{} would ask where it refuses now", was.id));
        }
        let every = |r: &crate::policies::Rule| r.tools.iter().any(|t| t == "*");
        if !every(now) && (every(was) || was.tools.iter().any(|t| !now.tools.contains(t))) {
            less.push(format!("{} is about fewer tools", was.id));
        }
        if was.when != now.when {
            less.push(format!("{} has another condition", was.id));
        }
        if less.last().is_none_or(|l| !l.starts_with(&format!("{} ", was.id))) && was != now {
            other.push(format!("{} is changed", was.id));
        }
    }
    other.extend(wanted.iter().filter(|r| !live.iter().any(|l| l.id == r.id)).map(|r| format!("{} is new", r.id)));
    less.extend(other);
    if less.is_empty() { lead } else { format!("{lead}: {}", less.join("; ")) }
}

/// Whether a set would or may hold less than the one in effect: a rule taken away, one that would
/// ask where it refuses, one about fewer tools, one with another condition.
fn holds_less(wanted: &[crate::policies::Rule], live: &[crate::policies::Rule]) -> bool {
    use crate::policies::Effect;
    let every = |r: &crate::policies::Rule| r.tools.iter().any(|t| t == "*");
    live.iter().any(|was| {
        wanted.iter().find(|r| r.id == was.id).is_none_or(|now| {
            (was.effect == Effect::Refuse && now.effect == Effect::Ask)
                || (!every(now) && (every(was) || was.tools.iter().any(|t| !now.tools.contains(t))))
                || was.when != now.when
        })
    })
}

fn risk_rank(r: Option<Risk>) -> u8 {
    match r {
        Some(Risk::Read) => 0,
        Some(Risk::Write) => 1,
        Some(Risk::Destructive) => 2,
        // Never asks, or never reached.
        None => 3,
    }
}

/// Whether a list of globs lets through something the other did not. An empty list means all.
fn more_globs(before: &[String], after: &[String]) -> bool {
    match (before.is_empty(), after.is_empty()) {
        (true, _) => false,
        (false, true) => true,
        (false, false) => after.iter().any(|g| !before.contains(g)),
    }
}

/// The host part of an address, as far as a comparison of two needs it.
fn host(url: &str) -> String {
    reqwest::Url::parse(url).map(|u| u.origin().ascii_serialization()).unwrap_or_else(|_| url.to_string())
}

/// A day's budget for models, in the two kinds it has.
fn budget(l: &mut Lines, g: &BudgetFile, f: &BudgetFile) {
    let micro = |d: f64| (d * 1_000_000.0).round() as u64;
    l.plain("model_budget.daily_tokens", &g.daily_tokens, &f.daily_tokens, higher(g.daily_tokens, f.daily_tokens));
    if micro(g.daily_cost) != micro(f.daily_cost) {
        l.plain("model_budget.daily_cost", &g.daily_cost, &f.daily_cost, higher(micro(g.daily_cost), micro(f.daily_cost)));
    }
}

/// A limit where 0 is none: whether it got higher.
fn higher(before: u64, after: u64) -> bool {
    before != 0 && (after == 0 || after > before)
}

struct Lines<'a> {
    object: String,
    out: &'a mut Vec<Line>,
}

impl Lines<'_> {
    fn change(&mut self, field: &str, when: When, widening: bool, text: String) {
        self.out.push(Line {
            object: self.object.clone(),
            action: "change",
            field: field.into(),
            when,
            widening,
            holds_less: false,
            waiting: false,
            text,
        });
    }

    /// A plain field: at once, and said as from and to.
    fn plain<T: PartialEq + Serialize>(&mut self, field: &str, before: &T, after: &T, widening: bool) {
        if before != after {
            let show = |v: &T| serde_json::to_string(v).unwrap_or_default();
            self.change(field, When::AtOnce, widening, format!("{} becomes {}", show(before), show(after)));
        }
    }
}

/// What the files would change at the gateway. `review` says whether the gateway asks a second
/// person before a change of a live service's sign-in is in effect.
pub fn plan(files: &Setup, gateway: &Setup, review: Review, allow: Allow) -> Plan {
    let prune = allow.prune;
    let mut out = vec![];
    let whole = |object: String, action: &'static str, when: When, widening: bool, text: &str| Line {
        object,
        action,
        field: String::new(),
        when,
        widening,
        holds_less: false,
        waiting: false,
        text: text.into(),
    };

    for (slug, f) in &files.services {
        let object = format!("services/{slug}");
        let Some(g) = gateway.services.get(slug) else {
            let secret = match f.secret.as_str() {
                "" => String::new(),
                from => format!(". Its secret is read from {from} and stored"),
            };
            let mut text = format!("a new service. Its definition becomes a revision that a reviewer has to approve{secret}");
            if !f.definition.file.is_empty() && !files.definitions.contains_key(slug) {
                text.push_str(&format!(
                    ". The definition {} is not beside the files, and apply stops at that before it changes anything",
                    f.definition.file
                ));
            }
            out.push(whole(object, "add", When::Waits, false, &text));
            continue;
        };
        let mut l = Lines { object, out: &mut out };
        l.plain("name", &g.name, &f.name, false);
        l.plain("owner", &g.owner, &f.owner, false);
        if f.kind != g.kind {
            l.change("kind", When::Note, false, "a service cannot change its kind. Remove it and add it again under another slug".into());
        }
        if f.definition.url != g.definition.url {
            let text =
                format!("read from {:?} in place of {:?}. What is found there becomes a revision", f.definition.url, g.definition.url);
            l.change("definition.url", When::Waits, false, text);
        }
        // A definition beside the files is the source: what it holds is compared with what the gateway has.
        let waiting = gateway.waits.get(slug).and_then(|w| w.catalog.as_ref());
        if let Some(hash) = files.definitions.get(slug) {
            let has = Some(&g.definition.reviewed).filter(|h| !h.is_empty()).or(waiting);
            if has != Some(hash) && waiting != Some(hash) {
                let text = format!("{} holds other tools than the gateway has. It becomes a revision for a reviewer", f.definition.file);
                l.change("definition.file", When::Waits, false, text);
            }
        } else if !f.definition.file.is_empty() {
            let text = format!(
                "{} is not beside the files, so the definition is not compared. The gateway keeps what was reviewed and not the document",
                f.definition.file
            );
            l.change("definition.file", When::Note, false, text);
        } else if !f.definition.reviewed.is_empty() && f.definition.reviewed != g.definition.reviewed {
            let text =
                "the files were taken from other reviewed content than the gateway has now. Nothing is changed by this line".to_string();
            l.change("definition.reviewed", When::Note, false, text);
        }
        if f.base_url != g.base_url && !f.base_url.is_empty() {
            l.change(
                "base_url",
                When::Waits,
                false,
                format!("calls go to {:?} in place of {:?}. A new revision, for a reviewer", f.base_url, g.base_url),
            );
        }
        // How calls sign in. All of it is one change at the gateway: the setting, the secret, who stored it.
        // On a live service with two-person review it needs the admin role, and another setting waits
        // for a second person even then: how a shared credential is sent, how each caller is seen, a
        // first credential or none at all. A new secret alone is no other setting, and does not wait.
        let held = review.on && !g.definition.reviewed.is_empty();
        let other = f.auth != g.auth || f.identity != g.identity || f.secret.is_empty() != g.secret.is_empty();
        let sign_in = if held && other { When::Waits } else { When::AtOnce };
        let role = if held && !review.admin {
            ". Two-person review is on and the service is live, so this needs the admin role, which this token does not have: the gateway will refuse it"
        } else {
            ""
        };
        if f.auth != g.auth {
            let show = |a: &UpstreamAuth| serde_json::to_string(a).unwrap_or_default();
            l.change("auth", sign_in, false, format!("{} becomes {}{role}", show(&g.auth), show(&f.auth)));
        }
        if f.identity != g.identity {
            l.change("identity", sign_in, false, format!("how each caller is seen by the API changes{role}"));
        }
        // For each secret the files name, whether this run sends it. Two references cannot be
        // compared: the gateway does not know where its secret came from.
        match (g.secret.is_empty(), f.secret.is_empty()) {
            (true, false) => {
                l.change("secret", sign_in, false, format!("a secret is stored, read from {}. Its value is never shown{role}", f.secret))
            }
            (false, true) => l.change("secret", sign_in, false, format!("the stored secret is removed{role}")),
            (true, true) => {}
            (false, false) if f.auth != g.auth || f.identity != g.identity => {
                l.change("secret", sign_in, false, format!("sent with the change of how calls sign in, read from {}{role}", f.secret))
            }
            (false, false) if allow.set_secrets => {
                l.change("secret", sign_in, false, format!("stored again, read from {}, because of --set-secrets{role}", f.secret))
            }
            (false, false) => {
                let text = format!(
                    "{} is not read and nothing is sent: a secret is sent when a service is added, when how its calls sign in changes, or with --set-secrets",
                    f.secret
                );
                l.change("secret", When::Note, false, text);
            }
        }
        let (a, b) = (&g.settings, &f.settings);
        l.plain("settings.timeout_ms", &a.timeout_ms, &b.timeout_ms, false);
        l.plain("settings.max_response_bytes", &a.max_response_bytes, &b.max_response_bytes, false);
        l.plain("settings.retries", &a.retries, &b.retries, false);
        // Without it, tools that changed at the source are served before anyone looked.
        l.plain(
            "settings.quarantine_on_drift",
            &a.quarantine_on_drift,
            &b.quarantine_on_drift,
            a.quarantine_on_drift && !b.quarantine_on_drift,
        );
    }

    for (slug, f) in &files.agents {
        let object = format!("agents/{slug}");
        let Some(g) = gateway.agents.get(slug) else {
            out.push(whole(object, "add", When::AtOnce, false, "a new agent. It has no key until somebody issues one"));
            continue;
        };
        let mut l = Lines { object, out: &mut out };
        l.plain("name", &g.name, &f.name, false);
        l.plain("owner", &g.owner, &f.owner, false);
        l.plain("purpose", &g.purpose, &f.purpose, false);
        l.plain("disabled", &g.disabled, &f.disabled, g.disabled && !f.disabled);
        l.plain("daily_quota", &g.daily_quota, &f.daily_quota, higher(g.daily_quota, f.daily_quota));
        budget(&mut l, &g.model_budget, &f.model_budget);
    }

    // Models. All of it is for the admin role, as by hand.
    let role = if review.admin { "" } else { ". This needs the admin role, which this token does not have: the gateway will refuse it" };
    for (slug, f) in &files.providers {
        let object = format!("model-providers/{slug}");
        let Some(g) = gateway.providers.get(slug) else {
            let secret = match f.secret.as_str() {
                "" => String::new(),
                from => format!(". Its credential is read from {from} and stored"),
            };
            let text = format!("a new model provider. Nobody reaches it until a route names it{secret}{role}");
            out.push(whole(object, "add", When::AtOnce, false, &text));
            continue;
        };
        let mut l = Lines { object, out: &mut out };
        l.plain("name", &g.name, &f.name, false);
        // Where the prompts of a route that exists go is not one person's to change under two-person
        // review: another address, another kind of provider, a first credential or none at all wait.
        let held = review.on && gateway.routes.values().any(|r| r.providers.contains(slug));
        let place = if held { When::Waits } else { When::AtOnce };
        if f.format != g.format {
            let text = format!("{:?} becomes {:?}{role}", g.format.as_str(), f.format.as_str());
            l.change("format", place, false, text);
        }
        let moved = host(&f.base_url) != host(&g.base_url);
        if f.base_url != g.base_url {
            let kept = if moved && !g.secret.is_empty() {
                ". The stored credential is for the old host and is not sent to the new one"
            } else {
                ""
            };
            // Prompts are the most sensitive thing the gateway carries: another place for them is marked.
            l.change("base_url", place, true, format!("prompts go to {:?} in place of {:?}{kept}{role}", f.base_url, g.base_url));
        }
        let (had, has): (BTreeSet<&String>, BTreeSet<&String>) = (g.models.iter().collect(), f.models.iter().collect());
        if had != has {
            let new: Vec<&str> = has.difference(&had).map(|m| m.as_str()).collect();
            let text = match new.is_empty() {
                true => "fewer models may be used".to_string(),
                false => format!("these models may be used from now on: {}", new.join(", ")),
            };
            l.change("models", When::AtOnce, !new.is_empty(), format!("{text}{role}"));
        } else if g.models != f.models {
            l.change("models", When::AtOnce, false, format!("the same models in another order{role}"));
        }
        // A budget in money lets more tokens through at a lower price, and all of them at none.
        let cheaper = g.prices.iter().any(|(model, was)| {
            f.prices.get(model).is_none_or(|now| {
                now.input < was.input
                    || now.output < was.output
                    || now.cached_input.unwrap_or(now.input) < was.cached_input.unwrap_or(was.input)
            })
        });
        l.plain("prices", &g.prices, &f.prices, cheaper);
        l.plain("usage_in_stream", &g.usage_in_stream, &f.usage_in_stream, false);
        // For each credential the files name, whether this run sends it.
        let stale = gateway.unusable.contains(slug);
        match (g.secret.is_empty(), f.secret.is_empty()) {
            (true, false) => {
                l.change("secret", place, false, format!("a credential is stored, read from {}. Its value is never shown{role}", f.secret))
            }
            // One that is sent nowhere is taken away without a second person.
            (false, true) => {
                l.change("secret", if stale { When::AtOnce } else { place }, false, format!("the stored credential is removed{role}"))
            }
            (true, true) => {}
            (false, false) if moved || stale => {
                let text = format!("stored again for the host the provider has now, read from {}{role}", f.secret);
                l.change("secret", place, false, text)
            }
            (false, false) if allow.set_secrets => {
                l.change("secret", When::AtOnce, false, format!("stored again, read from {}, because of --set-secrets{role}", f.secret))
            }
            (false, false) => {
                let text = format!(
                    "{} is not read and nothing is sent: a credential is sent when a provider is added, when its host changes, or with --set-secrets",
                    f.secret
                );
                l.change("secret", When::Note, false, text);
            }
        }
    }
    for (slug, f) in &files.routes {
        let object = format!("model-routes/{slug}");
        let Some(g) = gateway.routes.get(slug) else {
            // A new way to models. Whether anybody gets through is in its rules.
            let open = f.enabled && !f.access.is_empty() && !f.providers.is_empty();
            let held = match review.on && !f.providers.is_empty() {
                true => ". Two-person review is on, so the route is added without providers, and they wait for a second person",
                false => "",
            };
            out.push(whole(
                object,
                "add",
                if held.is_empty() { When::AtOnce } else { When::Waits },
                open,
                &format!("a new model route, with the providers and rules the file names{role}{held}"),
            ));
            continue;
        };
        let mut l = Lines { object, out: &mut out };
        l.plain("name", &g.name, &f.name, false);
        l.plain("enabled", &g.enabled, &f.enabled, f.enabled && !g.enabled);
        if f.providers != g.providers {
            let new: Vec<&str> = f.providers.iter().filter(|p| !g.providers.contains(p)).map(|p| p.as_str()).collect();
            let text = match new.is_empty() {
                true => format!("{:?} in place of {:?}", f.providers, g.providers),
                false => format!("{:?} in place of {:?}: the models of {} can be reached", f.providers, g.providers, new.join(", ")),
            };
            if gateway.route_waits.get(slug) == Some(&f.providers) {
                let text =
                    format!("{text}. These providers already wait for a second person, so nothing more is sent until that is decided");
                l.change("providers", When::Note, false, text);
                if let Some(line) = l.out.last_mut() {
                    line.waiting = true;
                }
            } else if review.on && !new.is_empty() {
                // Taking a provider out is in effect at once, so what the route has until the decision is what stays.
                let stay: Vec<&str> = g.providers.iter().filter(|p| f.providers.contains(p)).map(|p| p.as_str()).collect();
                let until = match (stay.is_empty(), stay.len() == g.providers.len()) {
                    (true, _) => "until then the route has no provider and answers no prompt".to_string(),
                    (false, true) => "until then the route sends where it does now".to_string(),
                    (false, false) => format!("until then the route sends only to {}", stay.join(", ")),
                };
                let text = format!(
                    "{text}. Two-person review is on, so {} for a second person, and {until}",
                    if new.len() == 1 { format!("{} waits", new[0]) } else { format!("{} wait", new.join(", ")) }
                );
                l.change("providers", When::Waits, true, text);
            } else {
                l.change("providers", When::AtOnce, !new.is_empty(), text);
            }
        }
        let by = |rules: &[ModelRuleFile]| -> BTreeMap<String, Vec<String>> {
            rules.iter().map(|r| (r.subject.clone(), r.models.clone())).collect()
        };
        let (was, now) = (by(&g.access), by(&f.access));
        for (subject, models) in &now {
            match was.get(subject) {
                None => l.change("access", When::AtOnce, true, format!("{subject} may use models of this route")),
                Some(before) if before != models => {
                    l.change("access", When::AtOnce, more_globs(before, models), format!("{subject}: other models"))
                }
                Some(_) => {}
            }
        }
        for subject in was.keys().filter(|s| !now.contains_key(*s)) {
            l.change("access", When::AtOnce, false, format!("{subject} may no longer use this route"));
        }
        l.plain("default_max_output", &g.default_max_output, &f.default_max_output, f.default_max_output > g.default_max_output);
    }

    for (slug, f) in &files.servers {
        let object = format!("servers/{slug}");
        let Some(g) = gateway.servers.get(slug) else {
            // A new way in. Whether anybody gets through is in its rules.
            let open = f.enabled && !f.access.is_empty();
            out.push(whole(object, "add", When::AtOnce, open, "a new MCP server, with the services and rules the file names"));
            continue;
        };
        let mut l = Lines { object, out: &mut out };
        l.plain("name", &g.name, &f.name, false);
        l.plain("instructions", &g.instructions, &f.instructions, false);
        l.plain("mode", &g.mode, &f.mode, false);
        l.plain("enabled", &g.enabled, &f.enabled, !g.enabled && f.enabled);
        // Other names for every tool: an access rule or a list of tools that goes by name fits other tools, or none.
        l.plain("prefix_names", &g.prefix_names, &f.prefix_names, true);
        for m in &f.services {
            match g.services.iter().find(|x| x.service == m.service) {
                None => l.change("services", When::AtOnce, true, format!("service {} is added", m.service)),
                Some(was) if was != m => {
                    // Fewer tools left out, or more let in.
                    let wider = more_globs(&was.include, &m.include) || was.exclude.iter().any(|e| !m.exclude.contains(e));
                    l.change("services", When::AtOnce, wider, format!("which tools of {} are offered changes", m.service));
                }
                Some(_) => {}
            }
        }
        for m in g.services.iter().filter(|m| !f.services.iter().any(|x| x.service == m.service)) {
            l.change("services", When::AtOnce, false, format!("service {} is taken out", m.service));
        }
        let rules = |rules: &[RuleFile]| rules.iter().map(|r| (r.subject.clone(), r.clone())).collect::<BTreeMap<_, _>>();
        let (was, now) = (rules(&g.access), rules(&f.access));
        for (subject, r) in &now {
            match was.get(subject) {
                None => l.change("access", When::AtOnce, true, format!("{subject} may call, up to {}", r.max_risk.as_str())),
                Some(b) => {
                    if r.max_risk != b.max_risk {
                        let text = format!("{subject}: up to {} in place of {}", r.max_risk.as_str(), b.max_risk.as_str());
                        l.change("access", When::AtOnce, r.max_risk > b.max_risk, text);
                    }
                    if r.tools != b.tools {
                        l.change("access", When::AtOnce, more_globs(&b.tools, &r.tools), format!("{subject}: other tools"));
                    }
                    if r.skip_confirmation != b.skip_confirmation {
                        let text = format!(
                            "{subject}: {}",
                            if r.skip_confirmation { "is no longer asked before a tool runs" } else { "is asked before a tool runs" }
                        );
                        l.change("access", When::AtOnce, r.skip_confirmation, text);
                    }
                }
            }
        }
        for subject in was.keys().filter(|s| !now.contains_key(*s)) {
            l.change("access", When::AtOnce, false, format!("{subject} may no longer call"));
        }
        // Asking later, or never, lets more run without a person.
        l.plain("confirm_at", &g.confirm_at, &f.confirm_at, risk_rank(f.confirm_at) > risk_rank(g.confirm_at));
        // The approver's inbox is the one place where somebody other than the caller decides.
        l.plain("confirm_by", &g.confirm_by, &f.confirm_by, g.confirm_by == ConfirmBy::Inbox && f.confirm_by != ConfirmBy::Inbox);
        l.plain("approval_wait_seconds", &g.approval_wait_seconds, &f.approval_wait_seconds, false);
        if g.keep_for_undo && !f.keep_for_undo {
            let text = "true becomes false. This takes a safeguard away: no call of this server can be undone from then on, and what was kept is erased";
            l.change("keep_for_undo", When::AtOnce, true, text.into());
        } else {
            l.plain("keep_for_undo", &g.keep_for_undo, &f.keep_for_undo, false);
        }
        l.plain("undo_keep_mib", &g.undo_keep_mib, &f.undo_keep_mib, false);
        let (had, has): (BTreeSet<&String>, BTreeSet<&String>) = (g.redact.iter().collect(), f.redact.iter().collect());
        // Fewer kinds of data masked in what agents are given back.
        l.plain("redact", &had, &has, had.iter().any(|d| !has.contains(d)));
        l.plain("rate_per_minute", &g.rate_per_minute, &f.rate_per_minute, higher(g.rate_per_minute.into(), f.rate_per_minute.into()));
    }

    // What already waits for a person is not sent a second time: the line says so and does nothing.
    for l in out.iter_mut().filter(|l| l.action == "change" && l.when != When::Note) {
        let Some(w) = l.object.strip_prefix("services/").and_then(|slug| gateway.waits.get(slug)) else { continue };
        let already = match (l.field.as_str(), w.revision, w.sign_in) {
            ("definition.url" | "definition.file" | "base_url", Some(n), _) => format!("Revision {n} already waits for a reviewer"),
            ("auth" | "identity" | "secret", _, true) => "A change of how calls sign in already waits for a second person".to_string(),
            _ => continue,
        };
        (l.when, l.widening, l.waiting, l.text) =
            (When::Note, false, true, format!("{}. {already}, so nothing more is sent until that is decided", l.text));
    }
    for l in out.iter_mut().filter(|l| l.action == "change" && l.when == When::Waits) {
        let waits = l.object.strip_prefix("model-providers/").is_some_and(|slug| gateway.provider_waits.contains(slug));
        if waits && ["base_url", "format", "secret"].contains(&l.field.as_str()) {
            let text = format!(
                "{}. A change of where its prompts go already waits for a second person, so nothing more is sent until that is decided",
                l.text
            );
            (l.when, l.widening, l.waiting, l.text) = (When::Note, false, true, text);
        }
    }

    // Rules on arguments. Whatever the files say becomes a set that waits: only a person at the gateway puts one in effect.
    let none = vec![];
    for slug in files.rules.keys().chain(gateway.rules.keys().filter(|s| !files.rules.contains_key(*s))) {
        let object = format!("rules/{slug}");
        let (wanted, live) = (files.rules.get(slug).map(|f| &f.rules), gateway.rules.get(slug).map_or(&none, |g| &g.rules));
        let waits = gateway.rule_waits.get(slug);
        let (in_files, at_gateway) = (files.servers.get(slug), gateway.servers.get(slug));
        let line = |when, text: String| Line {
            object: object.clone(),
            action: "change",
            field: String::new(),
            when,
            widening: false,
            holds_less: false,
            waiting: false,
            text,
        };
        let Some(wanted) = wanted else {
            // The gateway has rules in effect and the files have none for this server.
            if in_files.is_none() && at_gateway.is_some() && prune {
                continue; // The server goes, and its rules with it.
            }
            if !prune {
                out.push(line(
                    When::Note,
                    format!("the gateway has {} in effect and the files have no rules for this server. They stay", count(live.len())),
                ));
            } else if waits.is_some_and(|w| *w == crate::policies::hash(&[])) {
                let mut l =
                    line(When::Note, "a set without rules already waits for a person at the gateway, so nothing more is sent".into());
                l.waiting = true;
                out.push(l);
            } else {
                let text = format!(
                    "the gateway has {} in effect and the files have none. A set without rules is proposed; the rules stay in effect until a person approves it",
                    count(live.len())
                );
                let mut l = line(When::Waits, text);
                l.holds_less = true;
                out.push(l);
            }
            continue;
        };
        if in_files.is_none() && at_gateway.is_none() {
            out.push(line(When::Note, "neither the files nor the gateway have a server with this slug. Apply stops at this".into()));
            continue;
        }
        if wanted == live {
            if waits.is_some() {
                out.push(line(
                    When::Note,
                    "the files have the rules in effect. Another set waits for a person at the gateway, and the files say nothing about it"
                        .into(),
                ));
            }
            continue;
        }
        if waits.is_some_and(|w| *w == crate::policies::hash(wanted)) {
            let mut l = line(When::Note, "these rules already wait for a person at the gateway, so nothing more is sent".into());
            l.waiting = true;
            out.push(l);
            continue;
        }
        let mut text = format!(
            "{}. They are proposed as a set that waits, and are counted against calls without holding any; {} until a person approves the set at the gateway",
            against(wanted, live),
            if live.is_empty() { "no rule is in effect".to_string() } else { "the rules there now stay in effect".to_string() }
        );
        if waits.is_some() {
            text.push_str(". The set that waits there now is replaced");
        }
        let mut l = line(When::Waits, text);
        l.holds_less = holds_less(wanted, live);
        out.push(l);
    }

    // What the gateway has and the files do not. Listed, and removed only where that was asked for.
    // Servers go first: a service that a server still offers cannot be removed.
    let (when, what) = if prune { (When::AtOnce, "It is removed") } else { (When::Note, "It stays") };
    let gone = |kind: &str, noun: &str, slug: &String| {
        whole(format!("{kind}/{slug}"), "remove", when, false, &format!("the gateway has this {noun} and the files do not. {what}"))
    };
    for slug in gateway.servers.keys().filter(|s| !files.servers.contains_key(*s)) {
        out.push(gone("servers", "server", slug));
    }
    for slug in gateway.services.keys().filter(|s| !files.services.contains_key(*s)) {
        out.push(gone("services", "service", slug));
    }
    // Routes before the providers they use.
    for slug in gateway.routes.keys().filter(|s| !files.routes.contains_key(*s)) {
        out.push(gone("model-routes", "model route", slug));
    }
    for slug in gateway.providers.keys().filter(|s| !files.providers.contains_key(*s)) {
        out.push(gone("model-providers", "model provider", slug));
    }
    for slug in gateway.agents.keys().filter(|s| !files.agents.contains_key(*s)) {
        out.push(gone("agents", "agent", slug));
    }
    Plan { lines: out, ..Plan::default() }
}

/// Whether the gateway asks a second person before changes of a live service.
pub async fn two_person_review(g: &Gateway) -> anyhow::Result<Review> {
    let me = g.get("/me").await?;
    let admin = me["roles"].as_array().is_some_and(|r| r.iter().any(|r| r == "admin"));
    Ok(Review { on: me["two_person_review"].as_bool().unwrap_or(false), admin })
}

/// What decides whether a change of a live service is for one person.
#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct Review {
    /// The gateway asks a second person before changes of a live service.
    pub on: bool,
    /// The token these commands run with has the admin role.
    pub admin: bool,
}

/// `kronborg export`: writes the gateway's setup into a directory.
pub async fn export(g: &Gateway, dir: &Path) -> anyhow::Result<Vec<String>> {
    g.setup().await?.write(dir)
}

fn sha256(text: &str) -> String {
    use sha2::Digest;
    sha2::Sha256::digest(text.as_bytes()).iter().map(|b| format!("{b:02x}")).collect()
}

impl Setup {
    /// A digest of the setup: of the files as they are read, whatever their comments and spacing,
    /// or of what a gateway has. No content can be read from it.
    pub fn digest(&self) -> String {
        sha256(&serde_json::to_string(self).unwrap_or_default())
    }
}

/// `kronborg plan`: what the files in a directory would change at the gateway.
pub async fn plan_for(g: &Gateway, dir: &Path, allow: Allow) -> anyhow::Result<Plan> {
    Ok(drawn(g, dir, allow).await?.2)
}

async fn drawn(g: &Gateway, dir: &Path, allow: Allow) -> anyhow::Result<(Setup, Setup, Plan)> {
    let (files, has, review) = (Setup::read(dir)?, g.setup().await?, two_person_review(g).await?);
    let mut plan = plan(&files, &has, review, allow);
    (plan.files, plan.gateway, plan.prune) = (files.digest(), sha256(&format!("{}{}", has.digest(), review.on)), allow.prune);
    Ok((files, has, plan))
}

/// What `kronborg apply` may do beyond changes that let nothing more through.
#[derive(Debug, Clone, Copy, Default)]
pub struct Allow {
    /// Changes that let more through.
    pub widening: bool,
    /// Removing what the files do not have.
    pub prune: bool,
    /// With `prune`: removing a server, an agent, or a service with a live revision.
    pub remove: bool,
    /// Storing every secret the files name again, also where nothing else changed.
    pub set_secrets: bool,
}

/// What a run of `kronborg apply` did.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Applied {
    /// The run, as the audit log names it: the digest of the files.
    pub run: String,
    /// What was done, one line each, in order.
    pub done: Vec<String>,
    /// Why nothing was done, where the run was refused before its first change.
    pub refused: Option<String>,
}

/// A secret, read where the command runs from what a file names. The value goes to the gateway and nowhere else.
fn secret(reference: &str, at: &str) -> anyhow::Result<String> {
    let name = reference.strip_prefix("env:").with_context(|| format!("{at}: a secret is named as env:NAME, never written out"))?;
    match std::env::var(name) {
        Ok(v) if !v.is_empty() => Ok(v),
        _ => bail!("{at}: the environment has no {name}, which the file names as the secret"),
    }
}

/// `kronborg apply`: makes the changes of the plan, and only those. It never approves anything:
/// a definition becomes a revision that waits for a reviewer, with the token's holder as its author.
///
/// Nothing is changed where the plan lets more through and that was not allowed, where it removes
/// and that was not allowed, where a secret it needs cannot be read, or where `saved` is a plan
/// made from other files or from another state of the gateway.
pub async fn apply(g: &mut Gateway, dir: &Path, allow: Allow, saved: Option<&Value>) -> anyhow::Result<Applied> {
    let (files, has, plan) = drawn(g, dir, allow).await?;
    let run = plan.files.clone();
    let refused = |why: String| Ok(Applied { run: run.clone(), done: vec![], refused: Some(why) });
    if let Some(saved) = saved {
        if saved["files"] != plan.files.as_str() {
            return refused("The files are not the ones the saved plan was made from. Make the plan again.".into());
        }
        if saved["gateway"] != plan.gateway.as_str() {
            return refused("The gateway has changed since the saved plan was made. Make the plan again and read it.".into());
        }
        if saved["prune"] != plan.prune {
            return refused("The saved plan was made with another answer to --prune.".into());
        }
    }
    let todo: Vec<&Line> = plan.lines.iter().filter(|l| l.when != When::Note).collect();
    let wide: Vec<String> = todo.iter().filter(|l| l.widening).map(|l| format!("{} {}: {}", l.object, l.field, l.text)).collect();
    if !wide.is_empty() && !allow.widening {
        return refused(format!("These changes let more through, and that needs --allow-widening:\n  {}", wide.join("\n  ")));
    }
    // A server or an agent is in use the moment it exists, and a service once a revision is live.
    let heavy: Vec<&str> = todo
        .iter()
        .filter(|l| l.action == "remove")
        .filter(|l| {
            l.object.strip_prefix("services/").is_none_or(|slug| has.services.get(slug).is_some_and(|s| !s.definition.reviewed.is_empty()))
        })
        .map(|l| l.object.as_str())
        .collect();
    if !heavy.is_empty() && !allow.remove {
        return refused(format!("Removing these needs --allow-remove beside --prune: {}", heavy.join(", ")));
    }
    let fields = |object: &str| -> BTreeSet<&str> {
        todo.iter().filter(|l| l.object == object && l.action == "change").map(|l| l.field.as_str()).collect()
    };
    let adds = |object: &str| todo.iter().any(|l| l.object == object && l.action == "add");

    // Every secret that will be sent is read before the first change, so that a missing one stops the run whole.
    let mut secrets = BTreeMap::new();
    for (slug, f) in &files.services {
        let object = format!("services/{slug}");
        let touched = adds(&object) || ["auth", "identity", "secret"].iter().any(|x| fields(&object).contains(x)) || allow.set_secrets;
        if touched && !f.secret.is_empty() {
            secrets.insert(slug.clone(), secret(&f.secret, &object)?);
        }
        if (adds(&object) || fields(&object).contains("definition.file")) && !f.definition.file.is_empty() {
            let path = definition_path(dir, slug, &f.definition.file)?;
            let spec =
                std::fs::read_to_string(&path).with_context(|| format!("{object}: cannot read the definition {}", path.display()))?;
            secrets.insert(format!("{slug} definition"), spec);
        }
    }
    for (slug, f) in &files.providers {
        let object = format!("model-providers/{slug}");
        if (adds(&object) || fields(&object).contains("secret")) && !f.secret.is_empty() {
            secrets.insert(format!("{slug} provider"), secret(&f.secret, &object)?);
        }
    }
    for (slug, f) in &files.routes {
        if let Some(p) = f.providers.iter().find(|p| !files.providers.contains_key(*p) && !has.providers.contains_key(*p)) {
            bail!("model-routes/{slug}: neither the files nor the gateway have a model provider `{p}`");
        }
    }
    for (slug, f) in &files.servers {
        if let Some(m) = f.services.iter().find(|m| !files.services.contains_key(&m.service) && !has.services.contains_key(&m.service)) {
            bail!("servers/{slug}: neither the files nor the gateway have a service `{}`", m.service);
        }
    }

    // Rules are proposed last, and only at a server that takes a proposal: one that exists then and is switched on.
    let proposals: Vec<&str> = todo.iter().filter_map(|l| l.object.strip_prefix("rules/")).collect();
    for slug in files.rules.keys() {
        let enabled = match (files.servers.get(slug), has.servers.get(slug)) {
            (Some(f), _) => f.enabled,
            (None, Some(g)) => g.enabled,
            (None, None) => bail!("rules/{slug}: neither the files nor the gateway have a server `{slug}`"),
        };
        if !enabled && proposals.contains(&slug.as_str()) {
            bail!("rules/{slug}: the server `{slug}` is switched off, and a switched-off server takes no proposal of rules");
        }
    }

    g.run = Some(run.clone());
    let mut done = vec![];
    use reqwest::Method;
    for (slug, f) in &files.agents {
        let object = format!("agents/{slug}");
        let body = json!({ "slug": f.slug, "name": f.name, "owner": f.owner, "purpose": f.purpose, "disabled": f.disabled, "daily_quota": f.daily_quota });
        if adds(&object) {
            g.send(Method::POST, "/consumers", Some(body)).await.with_context(|| format!("{object}, after: {done:?}"))?;
            done.push(format!("{object}: added, without a key"));
        } else if fields(&object).iter().any(|x| !x.starts_with("model_budget.")) {
            g.send(Method::PUT, &format!("/consumers/{slug}"), Some(body)).await.with_context(|| format!("{object}, after: {done:?}"))?;
            done.push(format!("{object}: changed"));
        }
        if (adds(&object) && f.model_budget != BudgetFile::default()) || fields(&object).iter().any(|x| x.starts_with("model_budget.")) {
            let body = json!({ "daily_tokens": f.model_budget.daily_tokens, "daily_cost": f.model_budget.daily_cost });
            g.send(Method::PUT, &format!("/agents/{slug}/budget"), Some(body))
                .await
                .with_context(|| format!("{object}, after: {done:?}"))?;
            done.push(format!("{object}: its budget for models was set"));
        }
    }
    for (slug, f) in &files.providers {
        let object = format!("model-providers/{slug}");
        let after = |done: &Vec<String>| format!("{object}, after: {done:?}");
        let mut body = json!({ "slug": f.slug, "name": f.name, "format": f.format, "base_url": f.base_url, "models": f.models,
            "prices": f.prices, "usage_in_stream": f.usage_in_stream });
        let credential = secrets.get(&format!("{slug} provider"));
        let changed = fields(&object);
        if adds(&object) {
            if let Some(secret) = credential {
                body["secret"] = secret.clone().into();
            }
            g.send(Method::POST, "/model-providers", Some(body)).await.with_context(|| after(&done))?;
            done.push(format!("{object}: added"));
            continue;
        }
        if changed.iter().any(|x| *x != "secret") {
            let (status, _) = g.send(Method::PUT, &format!("/model-providers/{slug}"), Some(body)).await.with_context(|| after(&done))?;
            done.push(match status {
                202 => format!("{object}: changed. Where its prompts go waits for a second person"),
                _ => format!("{object}: changed"),
            });
        }
        if changed.contains("secret") {
            let body = json!({ "secret": credential.cloned().unwrap_or_default() });
            let (status, _) =
                g.send(Method::PUT, &format!("/model-providers/{slug}/credential"), Some(body)).await.with_context(|| after(&done))?;
            let what = if credential.is_some() { "stored" } else { "removed" };
            done.push(match status {
                202 => format!("{object}: its credential waits for a second person, to be {what}"),
                _ => format!("{object}: its credential was {what}"),
            });
        }
    }
    for (slug, f) in &files.services {
        let object = format!("services/{slug}");
        let after = |done: &Vec<String>| format!("{object}, after: {done:?}");
        let changed = fields(&object);
        let credential = json!({ "auth": f.auth, "identity": f.identity, "secret": secrets.get(slug).cloned().unwrap_or_default() });
        if adds(&object) {
            let mut body = json!({ "slug": f.slug, "name": f.name, "kind": f.kind, "owner": f.owner, "base_url": f.base_url,
                "source_url": f.definition.url, "spec": secrets.get(&format!("{slug} definition")).cloned().unwrap_or_default(),
                "auth": f.auth, "secret": secrets.get(slug).cloned().unwrap_or_default(), "settings": f.settings });
            if let Some(identity) = &f.identity {
                body["identity"] = identity.clone();
            }
            g.send(Method::POST, "/services", Some(body)).await.with_context(|| after(&done))?;
            done.push(format!("{object}: added. Its first revision waits for a reviewer"));
            continue;
        }
        if changed.iter().any(|x| ["name", "owner", "definition.url"].contains(x) || x.starts_with("settings.")) {
            let mut body = json!({ "name": f.name, "owner": f.owner, "settings": f.settings });
            if changed.contains("definition.url") {
                body["source_url"] = f.definition.url.clone().into();
            }
            g.send(Method::PATCH, &format!("/services/{slug}"), Some(body)).await.with_context(|| after(&done))?;
            done.push(format!("{object}: changed"));
            if changed.contains("definition.url") {
                // Read now, so that what is found there waits for a reviewer and is not found by chance later.
                let (_, found) = g.send(Method::POST, &format!("/services/{slug}/check"), None).await.with_context(|| after(&done))?;
                done.push(match found["result"].as_str() {
                    Some("unchanged") => format!("{object}: the definition was read from its new address and holds what was reviewed"),
                    _ => format!("{object}: the definition was read from its new address. What differs waits for a reviewer"),
                });
            }
        }
        if changed.contains("base_url") || changed.contains("definition.file") {
            let mut body = json!({ "base_url": f.base_url, "note": "kronborg apply" });
            let what = match secrets.get(&format!("{slug} definition")).filter(|_| changed.contains("definition.file")) {
                Some(spec) => {
                    body["spec"] = spec.clone().into();
                    "the definition beside the files"
                }
                None => "the new address",
            };
            g.send(Method::POST, &format!("/services/{slug}/revisions"), Some(body)).await.with_context(|| after(&done))?;
            done.push(format!("{object}: a revision with {what} waits for a reviewer"));
        }
        let again = allow.set_secrets && secrets.contains_key(slug);
        if again || ["auth", "identity", "secret"].iter().any(|x| changed.contains(x)) {
            let (status, _) =
                g.send(Method::PUT, &format!("/services/{slug}/credential"), Some(credential)).await.with_context(|| after(&done))?;
            done.push(match status {
                202 => format!("{object}: how calls sign in was stored and waits for a second person"),
                _ => format!("{object}: how calls sign in was stored"),
            });
        }
    }
    // Servers name services and agents by slug. The gateway knows them by ids, which are read now that all exist.
    let ids = |list: Value| -> BTreeMap<String, String> {
        let text = |v: &Value| v.as_str().unwrap_or_default().to_string();
        list.as_array().map(|l| l.iter().map(|x| (text(&x["slug"]), text(&x["id"]))).collect()).unwrap_or_default()
    };
    let (service_id, agent_id) = (ids(g.get("/services").await?), ids(g.get("/agents").await?));
    for (slug, f) in &files.routes {
        let object = format!("model-routes/{slug}");
        if !adds(&object) && fields(&object).is_empty() {
            continue;
        }
        let access: Vec<Value> = f
            .access
            .iter()
            .map(|r| {
                let subject = match r.subject.strip_prefix("agent:").and_then(|slug| agent_id.get(slug)) {
                    Some(id) => format!("agent:{id}"),
                    None => r.subject.clone(),
                };
                json!({ "subject": subject, "models": r.models })
            })
            .collect();
        let body = json!({ "slug": f.slug, "name": f.name, "enabled": f.enabled, "providers": f.providers, "access": access,
            "default_max_output": f.default_max_output });
        let (method, path, word) = if adds(&object) {
            (Method::POST, "/model-routes".to_string(), "added")
        } else {
            (Method::PUT, format!("/model-routes/{slug}"), "changed")
        };
        let (_, answer) = g.send(method, &path, Some(body)).await.with_context(|| format!("{object}, after: {done:?}"))?;
        done.push(match answer["providers_change"]["mark"].is_string() {
            true => match answer["provider_list"].as_array().map(|l| l.iter().filter_map(|p| p["slug"].as_str()).collect::<Vec<_>>()) {
                Some(stay) if !stay.is_empty() => format!(
                    "{object}: {word}. More providers for it wait for a second person, and until then it sends only to {}",
                    stay.join(", ")
                ),
                _ => format!("{object}: {word}. Its providers wait for a second person, and until then it has none and answers no prompt"),
            },
            false => format!("{object}: {word}"),
        });
    }
    for (slug, f) in &files.servers {
        let object = format!("servers/{slug}");
        if !adds(&object) && fields(&object).is_empty() {
            continue;
        }
        let members: Vec<Value> = f
            .services
            .iter()
            .map(|m| json!({ "service_id": service_id.get(&m.service).unwrap_or(&m.service), "include": m.include, "exclude": m.exclude }))
            .collect();
        let access: Vec<Value> = f
            .access
            .iter()
            .map(|r| {
                let subject = match r.subject.strip_prefix("agent:").and_then(|slug| agent_id.get(slug)) {
                    Some(id) => format!("agent:{id}"),
                    None => r.subject.clone(),
                };
                json!({ "subject": subject, "max_risk": r.max_risk, "tools": r.tools, "skip_confirmation": r.skip_confirmation })
            })
            .collect();
        let body = json!({ "slug": f.slug, "name": f.name, "instructions": f.instructions, "mode": f.mode, "enabled": f.enabled,
            "members": members, "prefix_names": f.prefix_names, "access": access, "confirm_at": f.confirm_at, "confirm_by": f.confirm_by,
            "approval_wait_seconds": f.approval_wait_seconds, "keep_for_undo": f.keep_for_undo, "undo_keep_mib": f.undo_keep_mib,
            "redact": f.redact, "rate_per_minute": f.rate_per_minute });
        let (method, path, word) = if adds(&object) {
            (Method::POST, "/servers".to_string(), "added")
        } else {
            (Method::PUT, format!("/servers/{slug}"), "changed")
        };
        g.send(method, &path, Some(body)).await.with_context(|| format!("{object}, after: {done:?}"))?;
        done.push(format!("{object}: {word}"));
    }
    // Never an approval: the set waits at the gateway for a person who may decide on it.
    for slug in proposals {
        let object = format!("rules/{slug}");
        let rules = files.rules.get(slug).map(|f| f.rules.clone()).unwrap_or_default();
        g.send(Method::PUT, &format!("/servers/{slug}/policies"), Some(json!({ "rules": rules })))
            .await
            .with_context(|| format!("{object}, after: {done:?}"))?;
        done.push(format!("{object}: proposed, waits for a person"));
    }
    for l in todo.iter().filter(|l| l.action == "remove") {
        let path = match l.object.split_once('/') {
            Some(("agents", slug)) => format!("/consumers/{slug}"),
            _ => format!("/{}", l.object),
        };
        g.send(Method::DELETE, &path, None).await.with_context(|| format!("{}, after: {done:?}", l.object))?;
        done.push(format!("{}: removed", l.object));
    }
    Ok(Applied { run, done, refused: None })
}

/// The plan for a pipeline: the lines, and the numbers a script decides by.
pub fn machine(p: &Plan) -> Value {
    let changes = p.lines.iter().filter(|l| l.when != When::Note).count();
    json!({ "changes": changes, "widening": p.lines.iter().filter(|l| l.widening).count(),
            "holds_less": p.lines.iter().filter(|l| l.holds_less).count(),
            "waits": p.lines.iter().filter(|l| l.when == When::Waits).count(),
            "already_waiting": p.lines.iter().filter(|l| l.waiting).count(), "exit_code": p.exit_code(), "lines": p.lines,
            "files": p.files, "gateway": p.gateway, "prune": p.prune })
}

#[cfg(test)]
mod tests {
    use super::against;
    use crate::policies::{Effect, Rule};

    fn rule(id: &str, tools: &[&str], when: &str, effect: Effect) -> Rule {
        Rule { id: id.into(), sentence: "s".into(), tools: tools.iter().map(|t| t.to_string()).collect(), when: when.into(), effect }
    }

    /// A person decides on a set that apply proposed, and the plan is where the author reads what it would hold less.
    #[test]
    fn a_plan_says_in_words_what_a_set_of_rules_would_hold_less() {
        let live = [
            rule("a", &["*"], "true", Effect::Refuse),
            rule("b", &["x", "y"], "args.n > 1", Effect::Ask),
            rule("c", &["x"], "true", Effect::Ask),
        ];
        assert_eq!(against(&[], &live), "no rules in place of 3 rules: a is taken away; b is taken away; c is taken away");
        let fewer = [rule("a", &["x"], "true", Effect::Ask), rule("b", &["x"], "args.n > 2", Effect::Ask)];
        assert_eq!(
            against(&fewer, &live),
            "fewer rules, 2 rules in place of 3 rules: a would ask where it refuses now; a is about fewer tools; b is about fewer tools; b has another condition; c is taken away"
        );
        let more = [live[0].clone(), live[1].clone(), rule("c", &["x"], "true", Effect::Refuse), rule("d", &["x"], "true", Effect::Ask)];
        assert_eq!(against(&more, &live), "4 rules in place of 3 rules: c is changed; d is new");
        assert_eq!(against(&live, &[]), "3 rules in place of no rule: a is new; b is new; c is new");
        use super::holds_less;
        assert!(holds_less(&[], &live) && holds_less(&fewer, &live) && !holds_less(&more, &live) && !holds_less(&live, &[]));
        for (i, change) in [("a", "ask"), ("a", "tools"), ("b", "when"), ("b", "tools")].iter().enumerate() {
            let mut set = live.to_vec();
            let r = set.iter_mut().find(|r| r.id == change.0).unwrap();
            match change.1 {
                "ask" => r.effect = Effect::Ask,
                "when" => r.when = "args.n > 5".into(),
                _ => r.tools = vec!["x".into()],
            }
            assert!(holds_less(&set, &live), "case {i}");
        }
    }
}
