//! What the gateway stores. Every type here is a JSON document in the database.

use kronborg_compiler::effect::{Class, Effect, Scope, State, Undo, UndoKind};
use kronborg_compiler::{Binding, Catalog, CatalogDiff, DataClass, Declared, Risk, Severity, Tool};
use serde::{Deserialize, Serialize};
use serde_json::Value;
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

/// Whose identity the upstream sees. A service without one calls with the stored credential for
/// every caller.
///
/// It is a field of its own beside `auth`, and not one more way of `auth`, because a service is
/// stored as one document: a replica of an older version could not read a way it does not know and
/// would stop serving at all, while a field it does not know it only leaves out. Such a replica
/// then calls without a credential, because `auth` is `none` wherever this is set, and the API
/// refuses it. It never falls back to an identity that every caller shares.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum UpstreamIdentity {
    Known(PerCaller),
    /// A mode, or a setting of a mode, that this version does not know. It is kept as it is
    /// written, and a service that has it is not called by this version.
    Later(Value),
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "mode", rename_all = "snake_case", deny_unknown_fields)]
pub enum PerCaller {
    /// OAuth 2.0 Token Exchange, RFC 8693. The caller's own token is exchanged at the identity
    /// provider for one that the API takes. The stored secret is the client secret.
    TokenExchange {
        /// Where the caller's token is exchanged. Empty takes the address that the issuer publishes.
        #[serde(default)]
        token_url: String,
        client_id: String,
        /// The issuer whose tokens are exchanged. A token of any other issuer is not sent anywhere.
        /// It may be left out when it is set: the gateway fills in the one issuer it trusts.
        #[serde(default)]
        issuer: String,
        #[serde(default)]
        audience: String,
        #[serde(default)]
        scope: String,
    },
    /// Each person connects their own account at the API once, by the OAuth authorization code
    /// flow with PKCE, and the gateway calls with that person's token and renews it. The stored
    /// secret is the client secret of the gateway's client at the API's authorization server.
    UserConnection {
        /// Where the person's browser is sent to give the gateway access. For an upstream MCP
        /// server it and the other addresses may be left out when the setting is stored: the
        /// gateway then reads them from the server. What is stored always names them.
        #[serde(default)]
        authorization_url: String,
        #[serde(default)]
        token_url: String,
        client_id: String,
        #[serde(default)]
        scope: String,
        /// Where a token is handed back when a connection ends (RFC 7009). Empty where there is none.
        #[serde(default)]
        revocation_url: String,
        /// The identifier by which the API's authorization server names itself in its answer
        /// (`iss`, RFC 9207). Empty for a server that does not: an answer that names one is then refused.
        #[serde(default)]
        issuer: String,
        /// How the gateway's client says who it is at the token endpoint.
        #[serde(default = "basic")]
        client_auth: crate::codeflow::ClientAuth,
        /// For an upstream MCP server: its address. It is the one address that a token of a
        /// connection is sent to, and tokens are sealed for it. Empty for an HTTP API.
        #[serde(default, skip_serializing_if = "String::is_empty")]
        resource: String,
        /// What the MCP server's own metadata calls it: its address, or an address above it. Every
        /// token is asked for with it (`resource`, RFC 8707), so that the authorization server
        /// issues one for this server and no other. Empty means the address itself.
        #[serde(default, skip_serializing_if = "String::is_empty")]
        resource_as: String,
        /// Where the addresses above were read: the protected resource metadata that the MCP
        /// server names (RFC 9728). Empty where an operator wrote them. While it is set, the
        /// gateway reads it again at every check and says when it names other addresses.
        #[serde(default, skip_serializing_if = "String::is_empty")]
        found_at: String,
        /// The authorization server says that it names itself in every answer (RFC 9207), so an
        /// answer without `iss` is refused.
        #[serde(default, skip_serializing_if = "is_false")]
        iss_required: bool,
    },
}

fn basic() -> crate::codeflow::ClientAuth {
    crate::codeflow::ClientAuth::Basic
}

impl UpstreamIdentity {
    /// The name of the mode, for pages and records.
    pub fn mode(&self) -> &str {
        match self {
            Self::Known(PerCaller::TokenExchange { .. }) => "token_exchange",
            Self::Known(PerCaller::UserConnection { .. }) => "user_connection",
            Self::Later(v) => v["mode"].as_str().unwrap_or("unknown"),
        }
    }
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
    /// Set where each caller is seen by the API as themselves. `auth` is `none` then.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub identity: Option<UpstreamIdentity>,
    #[serde(default)]
    pub settings: ServiceSettings,
    #[serde(default)]
    pub live_revision: Option<String>,
    #[serde(default)]
    pub last_check: Option<DriftCheck>,
    pub created_at: String,
}

/// What the gateway keeps about a service's source: who chose it, what a check found there, and what
/// a reviewer decided about that.
///
/// It is stored apart from the service. A replica that still runs 0.1.0 during an upgrade writes a
/// service back whole, without the fields it does not know, and it never touches this.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Watch {
    /// Who chose the address that the service's definition is read from.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<Chosen>,
    /// Present while the source differs from the live revision and no reviewer has decided about that.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub drift: Option<Drift>,
    /// A reviewer's decision to keep the live revision, whatever the source said then.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kept_over: Option<Kept>,
    /// The live revision that `drift` and `kept_over` are about.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub live: Option<String>,
    /// Revisions up to this number are accounted for. A higher one was stored by a replica that
    /// keeps no watch, and may be a difference that it found and let go of.
    #[serde(default)]
    pub seen: i64,
    /// For an MCP server, whose tools are read from its address: everyone who submitted a revision
    /// with each address it has had, which is how an address is chosen and chosen again. A list of
    /// revisions holds the latest ones only, and this must not be forgotten however many there are.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub addresses: BTreeMap<String, Vec<String>>,
    /// Revisions up to this number are counted in `addresses`. 0.1.1 counted the first revision
    /// with an address only and kept no such number, so after it everything is counted once more.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub addresses_through: i64,
    /// Who last stored or removed the credential that calls to the service carry.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub credential: Option<CredentialChange>,
    /// For an upstream MCP server where people sign in: set while the server's metadata names
    /// other sign-in addresses than the ones the service is set to.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sign_in: Option<SignInMoved>,
    /// Another way for the service's calls to reach its API that one person stored on a service
    /// with a live revision, while it waits for another person. Nothing of it is in effect.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub credential_change: Option<CredentialWaits>,
    /// For an upstream MCP server where people sign in: an account that somebody signed in to as
    /// the reading account and has not confirmed yet. Nothing is read with it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reader_waits: Option<ReaderWaits>,
    /// What a later version keeps here. A replica of this version beside one of a later version
    /// writes it back as it found it.
    #[serde(flatten)]
    pub later: BTreeMap<String, serde_json::Value>,
}

fn is_zero(n: &i64) -> bool {
    *n == 0
}

fn is_false(b: &bool) -> bool {
    !*b
}

/// The sign-in addresses that an MCP server's metadata names, where they differ from the ones a
/// service is set to. Nobody new is sent to either set of addresses until a reviewer has decided.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SignInMoved {
    pub issuer: String,
    pub authorization_url: String,
    pub token_url: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub revocation_url: String,
    /// Names exactly these addresses, so that a decision is about them and no others.
    pub mark: String,
    pub since: String,
    /// A reviewer decided that the addresses the service is set to stay. New sign-ins go on there.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kept_by: Option<String>,
}

/// Another way for a live service's calls to reach its API, stored by one person and not in
/// effect: another shared credential or none, another host that the secret is bound to, or
/// another setting for each caller's own identity. What calls carry decides what the approved
/// tools can do at the API; people type their password at the address a sign-in setting names,
/// and every caller's sign-in token goes to the address a token exchange setting names. So with
/// two-person review a second person looks at it first. Until then the service keeps the setting
/// and the secret it has.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CredentialWaits {
    /// How one shared credential would be sent. `none` beside a setting for each caller's own
    /// identity, and where calls would go out without a credential.
    #[serde(default)]
    pub auth: UpstreamAuth,
    /// The setting for each caller's own identity as it would be. `None` for one shared credential, and for none.
    #[serde(default)]
    pub identity: Option<UpstreamIdentity>,
    /// The host that its secret is bound to. `None` where it keeps no secret.
    #[serde(default)]
    pub origin: Option<String>,
    /// The secret that comes with it, sealed as a service's stored secret is. Never shown.
    #[serde(default)]
    pub sealed: Option<String>,
    pub by: String,
    pub at: String,
    /// Names exactly this change, so that a decision is about it and no other.
    pub mark: String,
    /// The setting the service had when this was stored, as `setting_mark` names it. Whoever
    /// decides sees what the service holds beside what it would hold, and that is only true
    /// over this setting. Empty where a change was stored before this was kept: it fits nothing.
    #[serde(default)]
    pub against: String,
}

impl CredentialWaits {
    /// What the API shows of it: everything but the secret.
    pub fn shown(&self) -> serde_json::Value {
        let mut v = serde_json::json!({ "auth": self.auth, "origin": self.origin, "by": self.by, "at": self.at, "mark": self.mark });
        if let Some(i) = &self.identity {
            v["identity"] = serde_json::json!(i);
        }
        v
    }

    /// The secret that comes with it, as it is stored: the host it is bound to, and the sealed secret.
    pub fn secret(&self) -> Option<(&str, &str)> {
        self.origin.as_deref().zip(self.sealed.as_deref())
    }

    /// Whether the service still has the setting that this was stored against: `bound` is the
    /// host its stored secret is bound to. If somebody replaced it since, or an older version
    /// wrote the service during a way back and dropped it, this change would go in effect over a
    /// setting that nobody saw beside it. So it cannot be put in effect any more.
    pub fn fits(&self, s: &Service, bound: Option<&str>) -> bool {
        self.against == setting_mark(&s.auth, s.identity.as_ref(), bound)
    }
}

/// Names how a service's calls reach its API: how a shared credential is sent, the setting for
/// each caller's own identity, and the host that the stored secret is bound to. Not the secret:
/// a new secret alone is no other setting.
///
/// It is compared only with a mark that a gateway took before. A version that writes a setting
/// in another way names it otherwise, and a change that waited is then one that fits no more,
/// which is the careful side.
pub fn setting_mark(auth: &UpstreamAuth, identity: Option<&UpstreamIdentity>, bound: Option<&str>) -> String {
    crate::crypto::token_hash(&kronborg_compiler::canonical(&serde_json::json!([auth, identity, bound])))
}

/// A sign-in for the reading account of an upstream MCP server, from the moment the browser came
/// back until the one who signed in has looked at the account's name and said that this is the
/// reading account. A browser that is signed in at the server already can come back with another
/// account than the one that was meant, so nothing is read with it before that. It is no
/// connection yet: what reads the tools does not find it.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ReaderWaits {
    /// The id of the connection that it becomes. It names exactly this sign-in, so that a decision is about it and no other.
    pub id: String,
    /// The tokens, sealed as a connection's are. Never shown.
    pub access: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub refresh: String,
    pub expires_at: i64,
    pub scope: String,
    /// Who the server's sign-in service says this is, and what it calls the account, both cleaned as every text from outside.
    pub account: String,
    pub account_name: String,
    /// A connection's `account_key`.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub account_key: String,
    /// Who signed in, and when, in seconds since 1970.
    pub by: String,
    pub at: i64,
}

/// The last change of a service's credential.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CredentialChange {
    pub by: String,
    /// For a stored credential, the time in its own row. A row with another time was written by a
    /// replica that keeps no such record, and then nobody is named.
    pub at: String,
    /// False where the credential was removed.
    pub stored: bool,
}

/// Who chose a source address. Whoever chooses where a definition is read from is an author of what is read.
///
/// `by` can hold two names, where the audit log of 0.1.0 does not say which of them it was, and
/// none, where it says nothing.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Chosen {
    /// The address this is about. Once the service has another one, this says nothing any more.
    pub url: String,
    pub by: Vec<String>,
    /// Set where the audit log did not show the change that set the address, so that `by` is
    /// everyone it could have been so far. The time says since when: for a while after it, the log
    /// is asked again, because a replica that runs 0.1.0 may not have written its record yet.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub guessed_at: Option<String>,
}

impl Chosen {
    /// How long the audit log is asked again for a change that it did not show.
    pub const ASK_AGAIN_FOR_SECS: i64 = 60;

    /// Whether the log may still come to show who it was.
    pub fn may_still_show(&self) -> bool {
        let Some(at) = self.guessed_at.as_deref().and_then(|t| chrono::DateTime::parse_from_rfc3339(t).ok()) else { return false };
        (chrono::Utc::now() - at.with_timezone(&chrono::Utc)).num_seconds() < Self::ASK_AGAIN_FOR_SECS
    }
}

impl Watch {
    /// Who chose the address the service has now, if that is on record.
    pub fn chosen(&self, svc: &Service) -> Option<&Vec<String>> {
        self.source.as_ref().filter(|c| c.url == svc.source_url).map(|c| &c.by)
    }
}

/// A difference between a service's source and its live revision that nobody has reviewed yet.
///
/// It is kept in the service's watch and not read off the pending revision, because a revision can
/// be replaced by another before anyone looks at it. Only a reviewer's decision ends it.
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
/// not raised again while that revision is live.
///
/// The decision goes over to the next live revision only when that one is the same in everything a
/// call depends on, see `carries_to`. It is then still this person's decision of that time, and
/// `carried_to` says which revision it was taken over for.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Kept {
    /// Hash of the catalog that the source had, and that was not taken.
    pub catalog: String,
    /// The revision that was live, and stayed. The decision was made against this one.
    #[serde(default)]
    pub live: String,
    pub by: String,
    pub at: String,
    #[serde(default)]
    pub note: String,
    /// `rejected` where the reviewer rejected the revision that held the change. Empty where the
    /// reviewer kept the live revision with no revision to reject.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub how: String,
    /// What the live revision was then: its address, tools and reviewer's settings in one hash.
    /// Empty in a decision that 0.1 stored, or after a replica of 0.1 wrote it: such a decision
    /// holds for the revision it names and no other.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub content: String,
    /// How the credential was sent then, without the secret.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth: Option<serde_json::Value>,
    /// The live revision that the decision was taken over for, where it is not the one it was made against.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub carried_to: Option<String>,
}

impl Kept {
    /// A decision as it is stored when it is made, against the revision that is live.
    pub fn against(live: &Revision, svc: &Service, catalog: String, by: String, at: String, note: String, how: &str) -> Kept {
        let auth = serde_json::to_value(&svc.auth).ok();
        Kept { catalog, live: live.id.clone(), by, at, note, how: how.into(), content: live.content_hash(), auth, carried_to: None }
    }

    /// Whether the decision is in force while this revision is live.
    pub fn holds_for(&self, live: &Revision) -> bool {
        self.live == live.id || self.carried_to.as_deref() == Some(live.id.as_str())
    }

    /// Whether the decision goes over to a revision that has just gone live in place of the one it holds for.
    ///
    /// Only when nothing that decides what a call does is different: the same address written the
    /// same way, the same tools, the same settings of a reviewer on them, and the credential sent in
    /// the same way. And not when the one who decided wrote or brought in the new revision, because
    /// that would be one person deciding about their own work.
    pub fn carries_to(&self, next: &Revision, svc: &Service) -> bool {
        let authors = || std::iter::once(&next.created_by).chain(&next.edited_by).chain(&next.contributors);
        !self.content.is_empty()
            && self.content == next.content_hash()
            && self.auth.is_some()
            && self.auth == serde_json::to_value(&svc.auth).ok()
            && !authors().any(|a| crate::auth::same_person(a, &self.by))
    }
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

/// What a reviewer declares about a tool of an upstream MCP server: whether what it does can be
/// undone, and with which tool of the same server. MCP has no field in which a vendor could say
/// it, so this is the reviewer's word and is shown as that.
///
/// It holds for the text it was made for. `tool_hash` and `undo_hash` are the definitions of the
/// tool and of its undo as the reviewer saw them; for any other text there is no declaration.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Declaration {
    pub class: Class,
    /// The tool of the same service that undoes it, by its name in the catalog.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub undo: Option<String>,
    /// ISO 8601 duration for which the undo stays possible.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub within: Option<String>,
    pub by: String,
    pub at: String,
    pub tool_hash: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub undo_hash: Option<String>,
}

impl Declaration {
    /// The risk that the declared class stands for, as an accepted `x-effect` of that class would.
    pub fn risk(&self) -> Risk {
        match self.class {
            Class::Read => Risk::Read,
            Class::Irreversible => Risk::Destructive,
            _ => Risk::Write,
        }
    }

    /// Whether it was made for these texts: the tool's, and its undo's where it names one.
    pub fn fits(&self, catalog: &Catalog, name: &str) -> bool {
        let has = |n: &str, hash: &str| {
            catalog.tools.iter().any(|t| t.name == n && t.hash == hash && t.effect.is_none() && matches!(t.binding, Binding::Mcp { .. }))
        };
        has(name, &self.tool_hash)
            && match (&self.undo, &self.undo_hash) {
                (Some(u), Some(h)) => has(u, h),
                (None, None) => true,
                _ => false,
            }
    }

    /// The part of it that the gateway's handling of effects can work with. "Can be undone" with no
    /// tool named has none: nothing at the gateway undoes it, and the class alone is shown.
    fn effect(&self, idempotent: bool) -> Option<Effect> {
        let (state, undo) = match (self.class, &self.undo) {
            (Class::Read, _) => (State::None, None),
            (Class::Irreversible, _) => (State::Change, None),
            (class, Some(u)) => {
                let by = if class == Class::Reversible { UndoKind::Restore } else { UndoKind::Compensate };
                (State::Change, Some(Undo { by, operation_id: u.clone(), within: self.within.clone(), tool: Some(u.clone()) }))
            }
            (_, None) => return None,
        };
        Some(Effect { state, idempotent, undo, external: vec![], scope: Scope::One, preview: None })
    }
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
    /// A reviewer's declarations for tools of an upstream MCP server, by tool name. They are no
    /// part of `overrides`, which a gateway of 0.2 refuses to read with a field it does not know:
    /// that gateway reads past this and shows the tools as it always did.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub declared: BTreeMap<String, Declaration>,
    /// Declarations of the revision before this one that no longer hold, because the vendor changed
    /// the text they were made for. Shown to the reviewer beside the tool, and nothing else.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub declared_before: BTreeMap<String, Declaration>,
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

/// A service's credential as a reviewer is shown it, and as an approval names it. Never the secret,
/// and nothing made from it.
///
/// What the approved tools can do at the API depends on the credential as much as on their
/// definition, so an approval holds only for the credential that the reviewer saw.
#[derive(Debug, Clone, PartialEq)]
pub struct CredentialSeen {
    /// Raised by every store, replace and remove.
    pub version: i64,
    /// How the secret is sent, with the settings that are no secret.
    pub auth: UpstreamAuth,
    /// Whose identity the API sees, where that is each caller's own.
    pub identity: Option<UpstreamIdentity>,
    /// The host the stored secret is bound to and the time in its row, where one is stored. A
    /// replica of version 0.1 changes the credential without raising the number, and the time
    /// shows that.
    pub stored: Option<(String, String)>,
    /// The note of who made the last change. It is written with the change, so it is as old as the
    /// number. It is no part of the hash: who changed the credential follows from which change it was.
    pub noted: Option<CredentialChange>,
}

impl CredentialSeen {
    /// A service where every caller shares the credential has the hash it had before there was a
    /// choice, so an approval given by an older version still names it.
    pub fn hash(&self) -> String {
        let v = match &self.identity {
            None => serde_json::json!([self.version, self.auth, self.stored]),
            Some(i) => serde_json::json!([self.version, self.auth, self.stored, i]),
        };
        crate::crypto::token_hash(&kronborg_compiler::canonical(&v))
    }

    /// The last change of the credential as it is now, where a person is on record for it: who
    /// stored what is stored, or who removed what was there.
    ///
    /// 0.1 kept the time only. A replica that still runs it stores a credential without saying who,
    /// and the time in the row shows that, so that nobody is named for a change they did not make.
    pub fn changed(&self) -> Option<&CredentialChange> {
        match (&self.stored, &self.noted) {
            (Some((_, at)), Some(c)) if c.stored && c.at == *at => Some(c),
            (None, Some(c)) if !c.stored => Some(c),
            _ => None,
        }
    }
}

impl Revision {
    /// Covers everything of the revision that a reviewer approves.
    pub fn content_hash(&self) -> String {
        // A revision without a declaration has the hash it had before there were any.
        let v = match self.declared.is_empty() {
            true => serde_json::json!([self.base_url, self.catalog_hash, self.overrides]),
            false => serde_json::json!([self.base_url, self.catalog_hash, self.overrides, self.declared]),
        };
        crate::crypto::token_hash(&kronborg_compiler::canonical(&v))
    }

    /// The reviewer's declaration for a tool, where there is one and it was made for the texts in
    /// this revision.
    pub fn declaration(&self, name: &str) -> Option<&Declaration> {
        self.declared.get(name).filter(|d| d.fits(&self.catalog, name))
    }

    /// What an approval names: the revision, and the credential its calls would carry. Approving
    /// needs the hash that was reviewed. The two halves are told apart so that a reviewer can be
    /// told which of them changed.
    pub fn approval_hash(&self, credential: &CredentialSeen) -> String {
        format!("{}.{}", self.content_hash(), credential.hash())
    }

    /// Tools with a high-severity finding stay off until a reviewer turns them on.
    pub fn enabled(&self, t: &Tool) -> bool {
        self.overrides.get(&t.name).and_then(|o| o.enabled).unwrap_or_else(|| !t.findings.iter().any(|f| f.severity == Severity::High))
    }

    /// Whether `operator` had a hand in this revision. With two-person review, such a person cannot approve it.
    pub fn is_author(&self, operator: &str) -> bool {
        let authors = std::iter::once(&self.created_by).chain(&self.edited_by).chain(&self.contributors);
        authors.into_iter().any(|x| crate::auth::same_person(x, operator))
    }

    /// The tool as agents see it, with overrides applied.
    pub fn effective(&self, t: &Tool) -> Tool {
        self.effective_while(t, &std::collections::HashSet::new())
    }

    /// The same while the source is known to say something else about the tools in `differing`: a
    /// check found their text changed, or found them gone, and no reviewer has decided yet. A
    /// reviewer's declaration for such a tool, or one that names such a tool as the undo, was made
    /// for a text that the vendor no longer serves, so it does not hold in the meantime.
    pub fn effective_while(&self, t: &Tool, differing: &std::collections::HashSet<String>) -> Tool {
        let mut t = t.clone();
        let o = self.overrides.get(&t.name);
        let mut changed = o.is_some();
        // Only the revision says what a reviewer declared, never the stored definition.
        t.declared = None;
        let holds = |d: &&Declaration| !differing.contains(&t.name) && d.undo.as_ref().is_none_or(|u| !differing.contains(u));
        if let Some(d) = self.declaration(&t.name).filter(holds) {
            t.effect = d.effect(t.idempotent);
            t.declared = Some(Declared { class: d.class, by: d.by.clone(), undo_hash: d.undo_hash.clone() });
            // The declaration sets the risk as an accepted declaration of the API would, with one
            // exception: a tool rated destructive stays that, so that "changes nothing" from a
            // reviewer never takes the person's yes away from a tool the vendor marks destructive.
            if t.risk != Risk::Destructive {
                t.risk = d.risk();
            }
            changed = true;
        }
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
    /// `agent:<id>` (or `consumer:<id>`, its name in 0.1), `user:<subject>`, `group:<name>`, `authenticated` or `public`.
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
fn default_undo_keep() -> u32 {
    256
}
fn default_wait() -> u32 {
    20
}

/// Who is asked before a call that needs a person's yes.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConfirmBy {
    /// The person at the agent's own client, through the protocol's form. What 0.1 did, and what a
    /// server stored by 0.1 keeps doing.
    #[default]
    Client,
    /// An approver in the console. The caller never decides about its own call.
    Inbox,
    /// The client if it can show the form, and the inbox if it cannot.
    ClientOrInbox,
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
    /// Who that person is: the one at the client, or an approver in the console.
    #[serde(default)]
    pub confirm_by: ConfirmBy,
    /// How long a call is held open for an approver's decision before the agent is told to ask
    /// again, in seconds. 0 answers at once.
    #[serde(default = "default_wait")]
    pub approval_wait_seconds: u32,
    /// Keeps the arguments of a call that can be undone, sealed, until the time to undo it is
    /// over, so that an approver can take the call back. Off keeps no argument value anywhere.
    #[serde(default)]
    pub keep_for_undo: bool,
    /// The most that is kept for undo on this server, in MiB of sealed arguments. At the limit
    /// calls run as before and keep nothing.
    #[serde(default = "default_undo_keep")]
    pub undo_keep_mib: u32,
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
    /// What the agent is for, in a sentence. For the people who have to decide about it later.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub purpose: String,
    #[serde(default)]
    pub disabled: bool,
    /// Calls per UTC day across all servers. 0 is unlimited.
    #[serde(default)]
    pub daily_quota: u64,
    #[serde(default)]
    pub created_at: String,
}

/// A stop that an operator put on one caller, on one service, or on all agent traffic.
///
/// It is kept in a table of its own and not in the agent's document. A replica that runs an earlier
/// version writes an agent back whole, without the fields it does not know, and a stop must not be
/// lost that way.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Pause {
    /// `agent:<id>`, `user:<name>`, `service:<id>`, or `everything`.
    pub subject: String,
    pub by: String,
    pub at: String,
    /// For operators. A caller is never told it.
    #[serde(default)]
    pub reason: String,
}

impl Pause {
    /// The subject of the stop on all agent traffic.
    pub const EVERYTHING: &'static str = "everything";

    /// The subject of the stop on one service. No caller carries a subject of this form, so a
    /// stop on a service is never taken for one on a caller.
    pub fn service(id: &str) -> String {
        format!("service:{id}")
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Role {
    /// Everything.
    Admin,
    /// Pauses agents and stops all agent traffic. Resuming is an administrator's.
    Approver,
    /// Registers services and submits revisions.
    Publisher,
    /// Approves and rejects revisions.
    Reviewer,
    /// Reads the audit log.
    Auditor,
}

impl Role {
    /// Whether version 0.1 knows this role. It cannot read a credential that names one it does not.
    fn in_first_version(self) -> bool {
        !matches!(self, Role::Approver)
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(from = "StoredHolder", into = "StoredHolder")]
pub enum Holder {
    Consumer { consumer_id: String },
    Operator { roles: Vec<Role> },
}

/// A holder as it is stored.
///
/// A replica that runs an earlier version reads every credential when it loads the configuration,
/// and one role it does not know would stop it from loading any of it. So `roles` holds only the
/// roles of the first version, and later ones are stored beside them, where an earlier version
/// does not look. To such a replica an operator with only later roles is one who may read.
#[derive(Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "lowercase")]
enum StoredHolder {
    Consumer {
        consumer_id: String,
    },
    Operator {
        roles: Vec<Role>,
        /// Names, not roles: a role that a later version adds is passed over here, not an error.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        later_roles: Vec<String>,
    },
}

impl From<StoredHolder> for Holder {
    fn from(s: StoredHolder) -> Self {
        match s {
            StoredHolder::Consumer { consumer_id } => Holder::Consumer { consumer_id },
            StoredHolder::Operator { mut roles, later_roles } => {
                roles.extend(later_roles.into_iter().filter_map(|r| serde_json::from_value::<Role>(r.into()).ok()));
                Holder::Operator { roles }
            }
        }
    }
}

impl From<Holder> for StoredHolder {
    fn from(h: Holder) -> Self {
        match h {
            Holder::Consumer { consumer_id } => StoredHolder::Consumer { consumer_id },
            Holder::Operator { roles } => {
                let (roles, later): (Vec<Role>, Vec<Role>) = roles.into_iter().partition(|r| r.in_first_version());
                let name = |r: &Role| serde_json::to_value(r).ok().and_then(|v| v.as_str().map(String::from));
                StoredHolder::Operator { roles, later_roles: later.iter().filter_map(name).collect() }
            }
        }
    }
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
    /// The operator who issued it. Nobody approves the calls of an agent whose key they issued
    /// while two-person review is on. Keys from before 0.2 do not say.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub issued_by: Option<String>,
    /// True for an operator token that is still taken while operator tokens are switched off.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub emergency: bool,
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

    /// An earlier version must be able to read every stored credential, whatever roles it names.
    #[test]
    fn a_later_role_is_stored_where_an_earlier_version_does_not_look() {
        /// What versions 0.1.0 and 0.1.1 read a holder as.
        #[derive(Deserialize)]
        #[serde(tag = "kind", rename_all = "lowercase")]
        #[allow(dead_code)]
        enum First {
            Consumer { consumer_id: String },
            Operator { roles: Vec<FirstRole> },
        }
        #[derive(Debug, PartialEq, Deserialize)]
        #[serde(rename_all = "lowercase")]
        enum FirstRole {
            Admin,
            Publisher,
            Reviewer,
            Auditor,
        }
        let holder = Holder::Operator { roles: vec![Role::Reviewer, Role::Approver] };
        let stored = serde_json::to_value(&holder).unwrap();
        assert_eq!(stored, serde_json::json!({ "kind": "operator", "roles": ["reviewer"], "later_roles": ["approver"] }));
        let First::Operator { roles } = serde_json::from_value(stored.clone()).unwrap() else { panic!("an operator") };
        assert_eq!(roles, [FirstRole::Reviewer]);
        assert_eq!(serde_json::from_value::<Holder>(stored).unwrap(), holder);
        // What the first version stored reads as before, and is written back as it was.
        let old = serde_json::json!({ "kind": "operator", "roles": ["admin", "auditor"] });
        let read: Holder = serde_json::from_value(old.clone()).unwrap();
        assert_eq!(read, Holder::Operator { roles: vec![Role::Admin, Role::Auditor] });
        assert_eq!(serde_json::to_value(&read).unwrap(), old);
        // A role that a later version adds is passed over, and the credential is still read.
        let later = serde_json::json!({ "kind": "operator", "roles": [], "later_roles": ["approver", "something-new"] });
        assert_eq!(serde_json::from_value::<Holder>(later).unwrap(), Holder::Operator { roles: vec![Role::Approver] });
        let key = serde_json::json!({ "kind": "consumer", "consumer_id": "con_1" });
        assert_eq!(serde_json::to_value(serde_json::from_value::<Holder>(key.clone()).unwrap()).unwrap(), key);
    }

    #[test]
    fn slugs() {
        assert!(valid_slug("crm-2") && !valid_slug("CRM") && !valid_slug("-a") && !valid_slug("a/b") && !valid_slug(""));
    }
}
