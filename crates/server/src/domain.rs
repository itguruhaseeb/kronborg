//! What the gateway stores. Every type here is a JSON document in the database.

use kronborg_compiler::{Catalog, CatalogDiff, DataClass, Risk, Severity, Tool};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

pub fn now() -> String {
    chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true)
}

pub fn new_id(prefix: &str) -> String {
    format!("{prefix}_{}", uuid::Uuid::now_v7().simple())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ServiceKind {
    Http,
    Mcp,
}

/// How the gateway authenticates to an upstream. The secret itself is stored sealed.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum UpstreamAuth {
    #[default]
    None,
    Bearer,
    /// The secret is `user:password`.
    Basic,
    Header {
        name: String,
    },
    Query {
        name: String,
    },
    /// OAuth 2.0 client credentials. The secret is the client secret.
    ClientCredentials {
        token_url: String,
        client_id: String,
        #[serde(default)]
        scope: String,
    },
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ServiceSettings {
    pub timeout_ms: u64,
    pub max_response_bytes: usize,
    /// Extra attempts for idempotent tools.
    pub retries: u32,
    /// Withhold tools that changed upstream until the change is reviewed.
    pub quarantine_on_drift: bool,
}

impl Default for ServiceSettings {
    fn default() -> Self {
        Self { timeout_ms: 30_000, max_response_bytes: 1_048_576, retries: 2, quarantine_on_drift: false }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Service {
    pub id: String,
    pub slug: String,
    pub name: String,
    pub kind: ServiceKind,
    #[serde(default)]
    pub owner: String,
    /// Where the definition can be fetched again. Empty for uploads.
    #[serde(default)]
    pub source_url: String,
    #[serde(default)]
    pub auth: UpstreamAuth,
    #[serde(default)]
    pub settings: ServiceSettings,
    #[serde(default)]
    pub live_revision: Option<String>,
    #[serde(default)]
    pub last_check: Option<DriftCheck>,
    /// Who chose `source_url`. Whoever chooses where a definition is read from is an author of what is read.
    ///
    /// Absent only in a database that 0.1.0 wrote, until the first start of a later version works it
    /// out from the audit log. That can leave two names, where the log does not say which of them it
    /// was, and none, where it says nothing.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_set_by: Option<Vec<String>>,
    /// Present while the source differs from the live revision and no reviewer has decided about that.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub drift: Option<Drift>,
    /// A reviewer's last decision to keep the live revision, whatever the source said then.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kept_over: Option<Kept>,
    pub created_at: String,
}

/// A difference between a service's source and its live revision that nobody has reviewed yet.
///
/// It is kept on the service and not read off the pending revision, because a revision can be
/// replaced by another before anyone looks at it. Only a reviewer's decision ends it.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Drift {
    /// Hash of the catalog found at the source.
    pub catalog: String,
    /// Tools of the live revision that are different at the source, or gone from it.
    pub tools: Vec<String>,
    pub since: String,
}

/// A reviewer decided that the live revision stays in service, and that what the source said is not taken.
///
/// This is how a recorded difference ends when no revision holds it any more. The same content is
/// not raised again.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Kept {
    /// Hash of the catalog that the source had, and that was not taken.
    pub catalog: String,
    pub by: String,
    pub at: String,
    #[serde(default)]
    pub note: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DriftCheck {
    pub at: String,
    /// `unchanged`, `changed` or `error`.
    pub result: String,
    #[serde(default)]
    pub message: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Status {
    Pending,
    Live,
    Rejected,
    Superseded,
}

impl Status {
    pub fn as_str(self) -> &'static str {
        match self {
            Status::Pending => "pending",
            Status::Live => "live",
            Status::Rejected => "rejected",
            Status::Superseded => "superseded",
        }
    }
}

/// A reviewer's decision about one tool, layered over the compiled definition.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Override {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub enabled: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub risk: Option<Risk>,
    /// Accepts what the API definition declares about the operation (`x-effect`), also where that
    /// asks for less caution than the gateway inferred. An explicit `risk` still wins.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub accept_effect: bool,
    /// Accepts the declared preview too: that one form of the call changes nothing, so that form
    /// needs no confirmation. It is a decision of its own because 0.1.0 had `accept_effect` and did
    /// not show a reviewer the preview, so an acceptance from then cannot cover it.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub accept_preview: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
}

/// An immutable candidate for what agents see. Going live takes an explicit approval.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Revision {
    pub id: String,
    pub service_id: String,
    pub number: i64,
    pub status: Status,
    /// Part of the reviewed content, so nobody can point approved tools somewhere else.
    pub base_url: String,
    pub catalog: Catalog,
    pub catalog_hash: String,
    #[serde(default)]
    pub overrides: BTreeMap<String, Override>,
    #[serde(default)]
    pub diff: Option<CatalogDiff>,
    /// `upload`, `edit` or `drift`.
    pub origin: String,
    pub created_by: String,
    /// Operators who changed the overrides. They count as authors for two-person review.
    #[serde(default)]
    pub edited_by: Vec<String>,
    /// Operators who brought this content in without creating the revision: whoever chose the address
    /// it was read from, and whoever asked for the check that found it. They count as authors too.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub contributors: Vec<String>,
    pub created_at: String,
    #[serde(default)]
    pub decided_by: Option<String>,
    #[serde(default)]
    pub decided_at: Option<String>,
    #[serde(default)]
    pub note: String,
}

impl Revision {
    /// Covers everything a reviewer approves. Approving needs the hash that was reviewed.
    pub fn content_hash(&self) -> String {
        let v = serde_json::json!([self.base_url, self.catalog_hash, self.overrides]);
        crate::crypto::token_hash(&kronborg_compiler::canonical(&v))
    }

    /// Tools with a high-severity finding stay off until a reviewer turns them on.
    pub fn enabled(&self, t: &Tool) -> bool {
        self.overrides.get(&t.name).and_then(|o| o.enabled).unwrap_or_else(|| !t.findings.iter().any(|f| f.severity == Severity::High))
    }

    /// Whether `operator` had a hand in this revision. With two-person review, such a person cannot approve it.
    pub fn is_author(&self, operator: &str) -> bool {
        self.created_by == operator || self.edited_by.iter().chain(&self.contributors).any(|x| x == operator)
    }

    /// The tool as agents see it, with overrides applied.
    pub fn effective(&self, t: &Tool) -> Tool {
        let mut t = t.clone();
        let o = self.overrides.get(&t.name);
        let mut changed = o.is_some();
        // A preview is the claim that one form of the call changes nothing, which lets that form skip
        // the confirmation. Like every claim that asks for less caution, it counts only once a
        // reviewer has accepted it, by name. Until then the tool has no preview.
        if !o.is_some_and(|o| o.accept_effect && o.accept_preview)
            && let Some(e) = &mut t.effect
            && e.preview.take().is_some()
        {
            changed = true;
        }
        if let Some(o) = o {
            if let (true, Some(e)) = (o.accept_effect, &t.effect) {
                t.risk = e.risk();
            }
            if let Some(r) = o.risk {
                t.risk = r;
            }
            if let Some(d) = &o.description {
                t.description = d.clone();
            }
        }
        if changed {
            t.seal();
        }
        t
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Mode {
    /// Every tool appears in `tools/list`.
    #[default]
    Direct,
    /// Two tools appear, `search_tools` and `call_tool`, whatever the catalog size.
    Search,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Member {
    pub service_id: String,
    /// Tool name globs. Empty means all.
    #[serde(default)]
    pub include: Vec<String>,
    #[serde(default)]
    pub exclude: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AccessRule {
    /// `consumer:<id>`, `user:<subject>`, `group:<name>`, `authenticated` or `public`.
    pub subject: String,
    #[serde(default = "read")]
    pub max_risk: Risk,
    /// Globs over the names agents see. Empty means all.
    #[serde(default)]
    pub tools: Vec<String>,
    /// Lets unattended automation run tools that would otherwise ask a person.
    #[serde(default)]
    pub skip_confirmation: bool,
}

fn read() -> Risk {
    Risk::Read
}
fn yes() -> bool {
    true
}
fn default_confirm() -> Option<Risk> {
    Some(Risk::Destructive)
}
fn default_redact() -> Vec<DataClass> {
    vec![DataClass::Credential, DataClass::Financial]
}

/// A published MCP endpoint at `/mcp/<slug>`. With no access rules, nobody can use it.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Server {
    #[serde(default)]
    pub id: String,
    pub slug: String,
    pub name: String,
    #[serde(default)]
    pub instructions: String,
    #[serde(default)]
    pub mode: Mode,
    #[serde(default = "yes")]
    pub enabled: bool,
    #[serde(default)]
    pub members: Vec<Member>,
    /// Starts every tool name with its service. Off only makes sense for a server with one service.
    #[serde(default = "yes")]
    pub prefix_names: bool,
    #[serde(default)]
    pub access: Vec<AccessRule>,
    /// Ask a person before running tools at or above this risk. Null never asks.
    #[serde(default = "default_confirm")]
    pub confirm_at: Option<Risk>,
    /// Data classes masked in responses.
    #[serde(default = "default_redact")]
    pub redact: Vec<DataClass>,
    /// Per caller, per minute. 0 is unlimited.
    #[serde(default)]
    pub rate_per_minute: u32,
    #[serde(default)]
    pub created_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Consumer {
    #[serde(default)]
    pub id: String,
    pub slug: String,
    pub name: String,
    #[serde(default)]
    pub owner: String,
    #[serde(default)]
    pub disabled: bool,
    /// Calls per UTC day across all servers. 0 is unlimited.
    #[serde(default)]
    pub daily_quota: u64,
    #[serde(default)]
    pub created_at: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Role {
    /// Everything.
    Admin,
    /// Registers services and submits revisions.
    Publisher,
    /// Approves and rejects revisions.
    Reviewer,
    /// Reads the audit log.
    Auditor,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "lowercase")]
pub enum Holder {
    Consumer { consumer_id: String },
    Operator { roles: Vec<Role> },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Credential {
    pub id: String,
    pub name: String,
    /// First characters of the token, to recognize it by.
    pub hint: String,
    pub holder: Holder,
    #[serde(default)]
    pub expires_at: Option<String>,
    #[serde(default)]
    pub revoked_at: Option<String>,
    pub created_at: String,
}

impl Credential {
    pub fn active(&self) -> bool {
        self.revoked_at.is_none()
            && self.expires_at.as_ref().is_none_or(|e| chrono::DateTime::parse_from_rfc3339(e).is_ok_and(|t| t > chrono::Utc::now()))
    }
}

pub fn valid_slug(s: &str) -> bool {
    (1..=40).contains(&s.len())
        && s.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        && !s.starts_with('-')
        && !s.ends_with('-')
}

/// `*` matches any run of characters. Nothing else is special.
pub fn glob(pattern: &str, s: &str) -> bool {
    let mut parts = pattern.split('*');
    let first = parts.next().unwrap_or_default();
    let Some(mut rest) = s.strip_prefix(first) else { return false };
    let parts: Vec<&str> = parts.collect();
    let Some((last, middle)) = parts.split_last() else { return rest.is_empty() };
    for p in middle {
        match rest.find(p) {
            Some(i) => rest = &rest[i + p.len()..],
            None => return false,
        }
    }
    rest.ends_with(last)
}

pub fn matches_any(patterns: &[String], s: &str) -> bool {
    patterns.is_empty() || patterns.iter().any(|p| glob(p, s))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn globs() {
        assert!(glob("*", "x") && glob("a*c", "abc") && glob("a*b*c", "aXbYc") && glob("abc", "abc"));
        assert!(!glob("abc", "abcd") && !glob("a*c", "ab") && !glob("ab*ba", "aba"));
    }

    #[test]
    fn slugs() {
        assert!(valid_slug("crm-2") && !valid_slug("CRM") && !valid_slug("-a") && !valid_slug("a/b") && !valid_slug(""));
    }
}
