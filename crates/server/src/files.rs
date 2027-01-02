//! The gateway's setup as files: `kronborg export` writes it, `kronborg plan` says what the files
//! would change. Both are clients of the gateway's own API with an operator token, and neither
//! changes anything.
//!
//! What is in a file is what a person configures: services, servers and agents, named by slug.
//! What is never in a file: a secret's value, an agent's key, an operator's token, an approval, a
//! reviewer's decisions about a revision, a stop, a person's connection, a session, a name, a record.

use crate::domain::{ConfirmBy, Mode, ServiceKind, ServiceSettings, UpstreamAuth};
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
}

fn is_default<T: Default + PartialEq>(v: &T) -> bool {
    *v == T::default()
}

/// A setup: what a directory of files holds, or what a gateway has, in the same form.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Setup {
    pub services: BTreeMap<String, ServiceFile>,
    pub servers: BTreeMap<String, ServerFile>,
    pub agents: BTreeMap<String, AgentFile>,
}

/// A gateway, as these commands reach it.
pub struct Gateway {
    pub url: String,
    pub token: String,
    pub http: reqwest::Client,
}

impl Gateway {
    pub fn new(url: &str, token: &str) -> Self {
        Self { url: url.trim_end_matches('/').to_string(), token: token.to_string(), http: reqwest::Client::new() }
    }

    async fn get(&self, path: &str) -> anyhow::Result<Value> {
        let res = self
            .http
            .get(format!("{}/api{path}", self.url))
            .bearer_auth(&self.token)
            .send()
            .await
            .with_context(|| format!("cannot reach {}", self.url))?;
        let status = res.status();
        let body: Value = res.json().await.unwrap_or_default();
        if !status.is_success() {
            bail!("the gateway answered HTTP {status} for {path}: {}", body["error"].as_str().unwrap_or("no details"));
        }
        Ok(body)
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
            let (url, live) = (text(&s["source_url"]), &s["live"]);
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
                base_url: text(&live["base_url"]),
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
                slug: slug.clone(),
            };
            out.agents.insert(slug, file);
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
        Ok(out)
    }

    /// Writes the setup into a directory, and removes the files there that it no longer has.
    /// Only `.yaml` files under `services`, `servers` and `agents` are ever removed.
    pub fn write(&self, dir: &Path) -> anyhow::Result<Vec<String>> {
        let files = self.files()?;
        for kind in ["services", "servers", "agents"] {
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
        Ok(Self {
            services: each(dir, "services", |s: &ServiceFile| &s.slug)?,
            servers: each(dir, "servers", |s: &ServerFile| &s.slug)?,
            agents: each(dir, "agents", |a: &AgentFile| &a.slug)?,
        })
    }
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
    pub text: String,
}

/// What the files would change at a gateway.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Plan {
    pub lines: Vec<Line>,
}

impl Plan {
    /// 0 nothing to do, 2 changes, 3 changes of which some widen. 1 is an error, and never comes from here.
    pub fn exit_code(&self) -> i32 {
        let changes: Vec<&Line> = self.lines.iter().filter(|l| l.when != When::Note).collect();
        match (changes.is_empty(), changes.iter().any(|l| l.widening)) {
            (true, _) => 0,
            (false, false) => 2,
            (false, true) => 3,
        }
    }

    pub fn text(&self) -> String {
        if self.lines.is_empty() {
            return "Nothing to do: the gateway has what the files say.\n".into();
        }
        let mut out = String::new();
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
        out.push_str(&format!("\n{changes} change{}, {wide} of them let more through.\n", if changes == 1 { "" } else { "s" }));
        out
    }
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
        self.out.push(Line { object: self.object.clone(), action: "change", field: field.into(), when, widening, text });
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
pub fn plan(files: &Setup, gateway: &Setup, review: bool) -> Plan {
    let mut out = vec![];
    let whole = |object: String, action: &'static str, when: When, widening: bool, text: &str| Line {
        object,
        action,
        field: String::new(),
        when,
        widening,
        text: text.into(),
    };

    for (slug, f) in &files.services {
        let object = format!("services/{slug}");
        let Some(g) = gateway.services.get(slug) else {
            out.push(whole(
                object,
                "add",
                When::Waits,
                false,
                "a new service. Its definition becomes a revision that a reviewer has to approve",
            ));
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
        if !f.definition.reviewed.is_empty() && f.definition.reviewed != g.definition.reviewed {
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
        // How calls sign in. On a live service with two-person review, a second person decides.
        let sign_in = if review && !g.base_url.is_empty() { When::Waits } else { When::AtOnce };
        if f.auth != g.auth {
            let show = |a: &UpstreamAuth| serde_json::to_string(a).unwrap_or_default();
            l.change("auth", sign_in, false, format!("{} becomes {}", show(&g.auth), show(&f.auth)));
        }
        if f.identity != g.identity {
            l.change("identity", sign_in, false, "how each caller is seen by the API changes".into());
        }
        match (g.secret.is_empty(), f.secret.is_empty()) {
            (true, false) => {
                l.change("secret", sign_in, false, format!("a secret is stored, read from {}. Its value is never shown", f.secret))
            }
            (false, true) => l.change("secret", sign_in, false, "the stored secret is removed".into()),
            // Two references cannot be compared: the gateway does not know where its secret came from.
            _ => {}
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
        l.plain("prefix_names", &g.prefix_names, &f.prefix_names, false);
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
        l.plain("confirm_by", &g.confirm_by, &f.confirm_by, g.confirm_by != f.confirm_by && f.confirm_by == ConfirmBy::default());
        l.plain("approval_wait_seconds", &g.approval_wait_seconds, &f.approval_wait_seconds, false);
        l.plain("keep_for_undo", &g.keep_for_undo, &f.keep_for_undo, false);
        l.plain("undo_keep_mib", &g.undo_keep_mib, &f.undo_keep_mib, false);
        let (had, has): (BTreeSet<&String>, BTreeSet<&String>) = (g.redact.iter().collect(), f.redact.iter().collect());
        // Fewer kinds of data masked in what agents are given back.
        l.plain("redact", &had, &has, had.iter().any(|d| !has.contains(d)));
        l.plain("rate_per_minute", &g.rate_per_minute, &f.rate_per_minute, higher(g.rate_per_minute.into(), f.rate_per_minute.into()));
    }

    // What the gateway has and the files do not. Listed, and never removed by a plan.
    let gone = |kind: &str, slug: &String, text: &str| whole(format!("{kind}/{slug}"), "remove", When::Note, false, text);
    for slug in gateway.services.keys().filter(|s| !files.services.contains_key(*s)) {
        out.push(gone("services", slug, "the gateway has this service and the files do not. It stays"));
    }
    for slug in gateway.servers.keys().filter(|s| !files.servers.contains_key(*s)) {
        out.push(gone("servers", slug, "the gateway has this server and the files do not. It stays"));
    }
    for slug in gateway.agents.keys().filter(|s| !files.agents.contains_key(*s)) {
        out.push(gone("agents", slug, "the gateway has this agent and the files do not. It stays"));
    }
    Plan { lines: out }
}

/// Whether the gateway asks a second person before changes of a live service.
pub async fn two_person_review(g: &Gateway) -> anyhow::Result<bool> {
    Ok(g.get("/me").await?["two_person_review"].as_bool().unwrap_or(false))
}

/// `kronborg export`: writes the gateway's setup into a directory.
pub async fn export(g: &Gateway, dir: &Path) -> anyhow::Result<Vec<String>> {
    g.setup().await?.write(dir)
}

/// `kronborg plan`: what the files in a directory would change at the gateway.
pub async fn plan_for(g: &Gateway, dir: &Path) -> anyhow::Result<Plan> {
    let files = Setup::read(dir)?;
    Ok(plan(&files, &g.setup().await?, two_person_review(g).await?))
}

/// The plan for a pipeline: the lines, and the numbers a script decides by.
pub fn machine(p: &Plan) -> Value {
    let changes = p.lines.iter().filter(|l| l.when != When::Note).count();
    json!({ "changes": changes, "widening": p.lines.iter().filter(|l| l.widening).count(), "exit_code": p.exit_code(), "lines": p.lines })
}
