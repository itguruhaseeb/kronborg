//! Who is calling. Two planes, two audiences: a token for one is refused by the other.

use crate::config::Config;
use crate::crypto::token_hash;
use crate::domain::*;
use crate::egress::{Egress, read_capped};
use crate::state::{Caller, Person, Snapshot};
use jsonwebtoken::jwk::{Jwk, JwkSet};
use jsonwebtoken::{Algorithm, DecodingKey, Validation, decode, decode_header};
use serde_json::Value;
use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

#[derive(Debug, thiserror::Error)]
pub enum AuthError {
    #[error("no credential was sent")]
    Missing,
    #[error("{0}")]
    Invalid(String),
    #[error("the token lacks the {0} scope")]
    Scope(String),
}

/// Signature algorithms accepted from issuers. HMAC and `none` are absent on purpose.
const ALGORITHMS: &[Algorithm] = &[
    Algorithm::RS256,
    Algorithm::RS384,
    Algorithm::RS512,
    Algorithm::PS256,
    Algorithm::PS384,
    Algorithm::PS512,
    Algorithm::ES256,
    Algorithm::ES384,
    Algorithm::EdDSA,
];

#[derive(Default)]
struct IssuerKeys {
    keys: Option<JwkSet>,
    /// When the keys were last read, and when that was last tried, with or without success.
    fetched: Option<Instant>,
    tried: Option<Instant>,
}

pub struct Oidc {
    issuers: Vec<String>,
    egress: Egress,
    /// Held only to look something up or to store it, never while waiting for an issuer.
    cache: Mutex<HashMap<String, IssuerKeys>>,
    /// One reading of an issuer's keys at a time. Whoever else needs one waits for its result.
    reading: HashMap<String, tokio::sync::Mutex<()>>,
    /// Discovery documents, each with the time it was read.
    documents: Mutex<HashMap<String, (Instant, Value)>>,
}

impl Oidc {
    pub fn new(config: &Config, egress: Egress) -> Self {
        let issuers: Vec<String> = config.issuers().map(String::from).collect();
        let reading = issuers.iter().map(|i| (i.clone(), tokio::sync::Mutex::new(()))).collect();
        Self { issuers, egress, cache: Mutex::new(HashMap::new()), reading, documents: Mutex::new(HashMap::new()) }
    }

    /// A trusted issuer's discovery document. One that was read in the last ten minutes is used again.
    /// When the issuer does not answer, the last one read is used however old it is, and `None` says
    /// that there is none.
    pub async fn metadata(&self, issuer: &str) -> Option<Value> {
        if !self.issuers.iter().any(|i| i == issuer) {
            return None;
        }
        let kept = |fresh: bool| {
            let d = self.documents.lock().expect("no code panics while holding this lock");
            d.get(issuer).filter(|(at, _)| !fresh || at.elapsed() < Duration::from_secs(600)).map(|(_, v)| v.clone())
        };
        if let Some(v) = kept(true) {
            return Some(v);
        }
        let url = format!("{}/.well-known/openid-configuration", issuer.trim_end_matches('/'));
        match tokio::time::timeout(Duration::from_secs(10), self.get_json(&url)).await {
            Ok(Ok(v)) if v["issuer"].as_str() == Some(issuer) => {
                self.documents.lock().expect("no code panics while holding this lock").insert(issuer.into(), (Instant::now(), v.clone()));
                Some(v)
            }
            _ => kept(false),
        }
    }

    async fn get_json(&self, url: &str) -> anyhow::Result<Value> {
        self.egress.check(url)?;
        let res = self.egress.client.get(url).timeout(Duration::from_secs(5)).send().await?.error_for_status()?;
        let (body, cut) = read_capped(res, 1 << 20).await?;
        anyhow::ensure!(!cut, "the document is over 1 MiB");
        Ok(serde_json::from_slice(&body)?)
    }

    /// The issuer's signing keys, read from it now. `kronborg doctor` calls this to say what is wrong with an issuer.
    pub async fn fetch(&self, issuer: &str) -> anyhow::Result<JwkSet> {
        let base = issuer.trim_end_matches('/');
        let meta = match self.get_json(&format!("{base}/.well-known/openid-configuration")).await {
            Ok(m) => m,
            Err(_) => self.get_json(&format!("{base}/.well-known/oauth-authorization-server")).await?,
        };
        anyhow::ensure!(meta["issuer"].as_str() == Some(issuer), "the discovery document names a different issuer");
        let uri = meta["jwks_uri"].as_str().ok_or_else(|| anyhow::anyhow!("the discovery document has no jwks_uri"))?;
        Ok(serde_json::from_value(self.get_json(uri).await?)?)
    }

    /// What the keys read earlier say about `kid`, where they are good enough to go by: the key, or
    /// that there is none. `None` means the issuer has to be asked.
    ///
    /// Keys are read again after an hour, and when a token names a key that is not among them. An
    /// issuer is asked at most every 30 seconds, whether it answered or not. Between two askings,
    /// the keys it gave last stay valid, so an issuer that is down or slow costs nobody whose key
    /// is known, and a stranger with made-up key ids cannot keep the gateway asking.
    fn known(&self, issuer: &str, kid: &str) -> Option<Option<Jwk>> {
        let cache = self.cache.lock().expect("no code panics while holding this lock");
        let c = cache.get(issuer)?;
        let within = |t: Option<Instant>, secs: u64| t.is_some_and(|t| t.elapsed() < Duration::from_secs(secs));
        let hit = c.keys.as_ref().and_then(|k| k.find(kid)).cloned();
        let asked_lately = within(c.tried, 30);
        match hit {
            Some(k) if asked_lately || within(c.fetched, 3600) => Some(Some(k)),
            None if asked_lately => Some(None),
            _ => None,
        }
    }

    /// The key as it was last read, however long ago.
    fn last_read(&self, issuer: &str, kid: &str) -> Option<Jwk> {
        let cache = self.cache.lock().expect("no code panics while holding this lock");
        cache.get(issuer)?.keys.as_ref()?.find(kid).cloned()
    }

    async fn key(&self, issuer: &str, kid: &str) -> Result<Jwk, AuthError> {
        let unknown = || AuthError::Invalid("the token was signed with an unknown key".into());
        if let Some(answer) = self.known(issuer, kid) {
            return answer.ok_or_else(unknown);
        }
        let Some(reading) = self.reading.get(issuer) else { return Err(unknown()) };
        let _one_at_a_time = match reading.try_lock() {
            Ok(guard) => guard,
            Err(_) => {
                // Another request is asking the issuer right now. A key that is known is good
                // enough meanwhile. Only a request whose key is not known waits for the answer.
                if let Some(k) = self.last_read(issuer, kid) {
                    return Ok(k);
                }
                let guard = reading.lock().await;
                if let Some(answer) = self.known(issuer, kid) {
                    return answer.ok_or_else(unknown);
                }
                guard
            }
        };
        let read = tokio::time::timeout(Duration::from_secs(10), self.fetch(issuer)).await;
        let mut cache = self.cache.lock().expect("no code panics while holding this lock");
        let c = cache.entry(issuer.into()).or_default();
        c.tried = Some(Instant::now());
        match read {
            Ok(Ok(keys)) => (c.keys, c.fetched) = (Some(keys), c.tried),
            // Known keys stay valid while the issuer is unreachable.
            Ok(Err(e)) => tracing::error!(issuer, error = %e, "cannot fetch signing keys"),
            Err(_) => tracing::error!(issuer, "cannot fetch signing keys: the issuer did not answer in 10 seconds"),
        }
        c.keys.as_ref().and_then(|k| k.find(kid)).cloned().ok_or_else(unknown)
    }

    /// Verifies signature, issuer, audience, expiry and not-before.
    pub async fn verify(&self, token: &str, audiences: &[String]) -> Result<Value, AuthError> {
        let bad = |m: &str| AuthError::Invalid(m.into());
        let header = decode_header(token).map_err(|_| bad("the credential is not recognized"))?;
        if !ALGORITHMS.contains(&header.alg) {
            return Err(bad("the token's signature algorithm is not accepted"));
        }
        let claimed: Value = jsonwebtoken::dangerous::insecure_decode_claims(token).map_err(|_| bad("the token is malformed"))?;
        let issuer = claimed["iss"].as_str().unwrap_or_default();
        if !self.issuers.iter().any(|i| i == issuer) {
            return Err(bad("the token's issuer is not trusted"));
        }
        let kid = header.kid.as_deref().ok_or_else(|| bad("the token has no key id"))?;
        let jwk = self.key(issuer, kid).await?;
        let key = DecodingKey::from_jwk(&jwk).map_err(|_| bad("the issuer's key is unusable"))?;
        let mut v = Validation::new(header.alg);
        v.set_audience(audiences);
        v.set_issuer(&[issuer]);
        v.set_required_spec_claims(&["exp", "iss", "aud", "sub"]);
        v.validate_nbf = true;
        v.leeway = 30;
        decode::<Value>(token, &key, &v).map(|d| d.claims).map_err(|e| {
            use jsonwebtoken::errors::ErrorKind as K;
            bad(match e.kind() {
                K::ExpiredSignature => "the token has expired",
                K::InvalidAudience => "the token was issued for a different audience",
                K::MissingRequiredClaim(_) => "the token lacks a required claim",
                _ => "the token could not be verified",
            })
        })
    }
}

fn strings(v: &Value) -> Vec<String> {
    match v {
        Value::String(s) => s.split_whitespace().map(String::from).collect(),
        Value::Array(a) => a.iter().filter_map(|x| x.as_str().map(String::from)).collect(),
        _ => vec![],
    }
}

pub fn bearer(headers: &axum::http::HeaderMap) -> Option<&str> {
    let v = headers.get("authorization")?.to_str().ok()?;
    let (scheme, token) = v.split_once(' ')?;
    scheme.eq_ignore_ascii_case("bearer").then(|| token.trim())
}

/// Whether a name reads like the long form of another: an issuer's address, a `#`, and a name.
fn reads_as_long(name: &str) -> bool {
    (name.starts_with("https://") || name.starts_with("http://")) && name.contains('#')
}

/// The names a person or a group from an issuer goes by: the first one in records and limits, all of
/// them in access rules.
///
/// With one issuer, the subject is the whole name, as it always was: `user:alice`. With several,
/// the same subject from two issuers is two people, so the issuer is part of the name:
/// `user:https://login.example#alice`. That long form works with one issuer too, so rules can be
/// rewritten before a second issuer is added. No issuer contains a `#`, so the long form reads one
/// way. The short form is not used for a name that itself reads like a long form, so that nobody
/// can be taken for a person of another issuer by having such a name.
fn names(cfg: &Config, kind: &str, issuer: &str, name: &str) -> Vec<String> {
    let long = format!("{kind}:{issuer}#{name}");
    if cfg.several_issuers() || reads_as_long(name) { vec![long] } else { vec![format!("{kind}:{name}"), long] }
}

/// Whether two recorded names may be one person, for rules that keep one person from doing two things.
///
/// A name is recorded as it was at the time. Once a second issuer is configured, or the only other
/// one removed, the same person goes by the long or the short form of the name that is on record.
/// So a short name and a long one that ends in it count as one person. That can take two people
/// for one, where a subject contains a `#` or two issuers were trusted one after the other, and
/// never one person for two.
pub fn same_person(a: &str, b: &str) -> bool {
    let (Some(x), Some(y)) = (a.strip_prefix("user:"), b.strip_prefix("user:")) else { return a == b };
    let ends = |long: &str, short: &str| long.strip_suffix(short).is_some_and(|rest| rest.ends_with('#'));
    x == y || ends(x, y) || ends(y, x)
}

/// The name under which a stop on a person is kept: the one with the issuer, which a caller from
/// that issuer carries however many issuers are trusted. So a stop keeps holding when a second
/// issuer is added later. The error says why the name given is nobody's.
pub fn person(cfg: &Config, subject: &str) -> Result<String, String> {
    let name = subject
        .strip_prefix("user:")
        .filter(|n| !n.trim().is_empty())
        .ok_or("Name a person as user:<subject>, with the subject that the audit log shows.")?;
    let issuers: Vec<&str> = cfg.issuers().collect();
    let Some(first) = issuers.first() else {
        return Err(
            "No issuer is trusted, so nobody signs in and there is nobody to pause. Agents with a key are paused by their name.".into()
        );
    };
    if issuers.iter().any(|i| name.strip_prefix(i).is_some_and(|rest| rest.len() > 1 && rest.starts_with('#'))) {
        return Ok(subject.to_string());
    }
    if reads_as_long(name) {
        let written = name.split('#').next().unwrap_or_default();
        return Err(format!("This names the issuer {written}, which is not among the trusted ones, so it is nobody."));
    }
    if issuers.len() > 1 {
        return Err(format!("More than one issuer is trusted. Say which one this person signs in through, as user:{first}#{name}."));
    }
    Ok(format!("user:{first}#{name}"))
}

/// Why an access rule for this subject matches nobody although people can sign in, if that is so:
/// it names an issuer that is not trusted, or names none where several are.
///
/// Without any issuer, a rule for a user or a group matches nobody yet, and nothing about it is
/// wrong: it waits for sign-in to be set up, as one in the sample data does. That is no fault to
/// mark, so it is not reported here. The console says it beside the rule.
pub fn unmatched(cfg: &Config, subject: &str) -> Option<String> {
    let (kind, name) = subject.split_once(':').filter(|(k, _)| matches!(*k, "user" | "group"))?;
    let issuers: Vec<&str> = cfg.issuers().collect();
    let first = issuers.first()?;
    if issuers.iter().any(|i| name.strip_prefix(i).is_some_and(|rest| rest.starts_with('#'))) {
        return None;
    }
    if reads_as_long(name) {
        let written = name.split('#').next().unwrap_or_default();
        return Some(format!("This rule names the issuer {written}, which is not among the trusted ones, so it matches nobody."));
    }
    issuers.get(1).map(|_| {
        format!(
            "More than one issuer is trusted, and this rule does not say which one it means, so it matches nobody. Write it as {kind}:{first}#{name}, with the issuer that is meant."
        )
    })
}

/// Authenticates a caller of `/mcp/<slug>`.
pub async fn caller(cfg: &Config, oidc: &Oidc, snap: &Snapshot, slug: &str, token: Option<&str>) -> Result<Caller, AuthError> {
    caller_at(cfg, oidc, snap, &format!("/mcp/{slug}"), &cfg.oidc_scope, token).await
}

/// Authenticates a caller of the endpoint at `path`, such as `/mcp/<slug>` or `/models/<slug>`.
///
/// An agent key is good for every endpoint. A token from an issuer has to be for this endpoint or
/// for the gateway as a whole, and has to carry `scope`.
pub async fn caller_at(
    cfg: &Config,
    oidc: &Oidc,
    snap: &Snapshot,
    path: &str,
    scope: &str,
    token: Option<&str>,
) -> Result<Caller, AuthError> {
    let Some(token) = token else { return Err(AuthError::Missing) };
    if token.starts_with("kbk_") {
        let c = snap.credentials.get(&token_hash(token)).filter(|c| c.active());
        let Some(Credential { id: key, holder: Holder::Consumer { consumer_id }, .. }) = c else {
            return Err(AuthError::Invalid("the API key is unknown, expired or revoked".into()));
        };
        let consumer =
            snap.consumers.get(consumer_id).filter(|c| !c.disabled).ok_or_else(|| AuthError::Invalid("the consumer is disabled".into()))?;
        return Ok(Caller {
            label: format!("consumer:{}", consumer.slug),
            subjects: vec![format!("agent:{}", consumer.id), format!("consumer:{}", consumer.id), "authenticated".into(), "public".into()],
            daily_quota: consumer.daily_quota,
            key: Some(key.clone()),
            person: None,
            agent: Some(consumer.id.clone()),
        });
    }
    let base = cfg.public_url();
    let mut audiences = vec![format!("{base}{path}"), base.to_string()];
    audiences.extend(cfg.oidc_audiences.iter().filter(|a| !a.is_empty()).cloned());
    let claims = oidc.verify(token, &audiences).await?;
    let mut scopes = strings(&claims["scope"]);
    scopes.extend(strings(&claims["scp"]));
    if !scope.is_empty() && !scopes.iter().any(|s| s == scope) {
        return Err(AuthError::Scope(scope.to_string()));
    }
    let (issuer, sub) = (claims["iss"].as_str().unwrap_or_default(), claims["sub"].as_str().unwrap_or_default());
    let mut subjects = names(cfg, "user", issuer, sub);
    let label = subjects[0].clone();
    subjects.extend(["authenticated".into(), "public".into()]);
    subjects.extend(groups(&claims[&cfg.oidc_groups_claim]).iter().flat_map(|g| names(cfg, "group", issuer, g)));
    let person = Person::new(issuer, sub, claims["exp"].as_i64().unwrap_or_default(), token);
    Ok(Caller { label, subjects, daily_quota: 0, key: None, person: Some(person), agent: None })
}

/// Group names may contain spaces, so a lone string is one group.
fn groups(v: &Value) -> Vec<String> {
    match v {
        Value::String(s) => vec![s.clone()],
        other => strings(other),
    }
}

#[derive(Debug, Clone)]
pub struct Operator {
    pub label: String,
    pub roles: Vec<Role>,
    /// True where this request came with a console session that the person got by signing in through the provider.
    pub through_provider: bool,
}

impl Operator {
    pub fn has(&self, role: Role) -> bool {
        self.roles.contains(&Role::Admin) || self.roles.contains(&role)
    }
}

/// Authenticates a caller of the management API.
pub async fn operator(cfg: &Config, oidc: &Oidc, snap: &Snapshot, token: &str) -> Result<Operator, AuthError> {
    if token.starts_with("kbo_") {
        return match snap.credentials.get(&token_hash(token)).filter(|c| c.active()) {
            Some(Credential { name, holder: Holder::Operator { roles }, .. }) => {
                Ok(Operator { label: format!("operator:{name}"), roles: roles.clone(), through_provider: false })
            }
            _ => Err(AuthError::Invalid("the operator token is unknown, expired or revoked".into())),
        };
    }
    let claims = oidc.verify(token, &[format!("{}/api", cfg.public_url())]).await?;
    let (issuer, sub) = (claims["iss"].as_str().unwrap_or_default(), claims["sub"].as_str().unwrap_or_default());
    // A role is a group name, and a group name means what one issuer says it means.
    match cfg.operator_issuer() {
        Some(i) if i == issuer => {}
        Some(_) => return Err(AuthError::Invalid("operators sign in through another issuer".into())),
        None => {
            return Err(AuthError::Invalid(
                "more than one issuer is trusted, and the gateway's settings do not name the one that signs operators in".into(),
            ));
        }
    }
    let roles = roles_of(cfg, &claims);
    if roles.is_empty() {
        return Err(AuthError::Invalid("the token carries no Kronborg role".into()));
    }
    Ok(Operator { label: self::names(cfg, "user", issuer, sub).swap_remove(0), roles, through_provider: false })
}

/// The name a person of an issuer is known by in rules and records.
pub fn user_label(cfg: &Config, issuer: &str, subject: &str) -> String {
    names(cfg, "user", issuer, subject).swap_remove(0)
}

/// The console roles that a person's groups give, as the claims of a token of the operator issuer name them.
///
/// Where `KRONBORG_ROLE_GROUPS` names the group of each role, only those groups count, each by its
/// exact name, and a group that is merely called `<prefix><role>` gives nothing.
pub fn roles_of(cfg: &Config, claims: &Value) -> Vec<Role> {
    let names = groups(&claims[&cfg.oidc_groups_claim]);
    // The settings were checked at start. Should they not be readable here, nobody gets a role.
    let named = match cfg.role_groups() {
        Ok(n) if n.is_empty() => None,
        Ok(n) => Some(n),
        Err(_) => Some(Vec::new()),
    };
    if let Some(named) = named {
        let mut roles: Vec<Role> = Vec::new();
        for (role, group) in named {
            if names.contains(&group) && !roles.contains(&role) {
                roles.push(role);
            }
        }
        return roles;
    }
    [
        (Role::Admin, "admin"),
        (Role::Approver, "approver"),
        (Role::Publisher, "publisher"),
        (Role::Reviewer, "reviewer"),
        (Role::Auditor, "auditor"),
    ]
    .into_iter()
    .filter(|(_, n)| names.contains(&format!("{}{n}", cfg.role_group_prefix)))
    .map(|(r, _)| r)
    .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::Parser;

    #[derive(Parser)]
    struct Cli {
        #[command(flatten)]
        config: Config,
    }
    fn with(issuers: &str) -> Config {
        Cli::parse_from(["x", "--oidc-issuers", issuers]).config
    }
    const A: &str = "https://a.example";
    const B: &str = "https://b.example/realm";

    #[test]
    fn a_name_says_which_issuer_once_there_are_two() {
        let (one, two) = (with(A), with(&format!("{A},{B}")));
        // One issuer: the name 0.1.0 used, and the long one, which is the first in neither case.
        assert_eq!(names(&one, "user", A, "alice"), ["user:alice", "user:https://a.example#alice"]);
        assert_eq!(names(&one, "group", A, "#ops"), ["group:#ops", "group:https://a.example##ops"]);
        assert_eq!(names(&two, "user", A, "alice"), ["user:https://a.example#alice"]);
        assert_eq!(names(&two, "user", B, "alice"), ["user:https://b.example/realm#alice"]);
        // A subject that reads like somebody from another issuer is never known by it.
        assert_eq!(names(&one, "user", A, "https://b.example/realm#alice"), ["user:https://a.example#https://b.example/realm#alice"]);
    }

    #[test]
    fn a_rule_that_matches_nobody_says_why() {
        let (none, one, two) = (with(""), with(A), with(&format!("{A},{B}")));
        for cfg in [&none, &one, &two] {
            for subject in ["public", "authenticated", "consumer:con_1"] {
                assert_eq!(unmatched(cfg, subject), None);
            }
        }
        // Without an issuer a rule for a person waits for sign-in, and that is not a fault.
        for subject in ["user:alice", "group:support", "user:https://a.example#alice"] {
            assert_eq!(unmatched(&none, subject), None, "{subject}");
        }
        assert_eq!((unmatched(&one, "user:alice"), unmatched(&one, "group:#ops")), (None, None));
        assert_eq!(unmatched(&one, "user:https://a.example#alice"), None);
        assert!(unmatched(&one, "user:https://b.example/realm#alice").unwrap().contains("https://b.example/realm, which is not among"));
        let why = unmatched(&two, "group:support").unwrap();
        assert!(why.contains("does not say which one") && why.contains("group:https://a.example#support"), "{why}");
        assert_eq!((unmatched(&two, "group:https://a.example#support"), unmatched(&two, "user:https://b.example/realm#x")), (None, None));
        // The issuer has to be named in full.
        assert!(unmatched(&two, "user:https://b.example#x").is_some());
        assert!(unmatched(&two, "user:https://a.example.evil#x").is_some());
    }

    #[test]
    fn a_person_is_known_across_a_change_of_names() {
        assert!(same_person("user:alice", "user:alice"));
        assert!(same_person("user:alice", "user:https://a.example#alice") && same_person("user:https://a.example#alice", "user:alice"));
        assert!(!same_person("user:https://a.example#alice", "user:https://b.example/realm#alice"));
        assert!(!same_person("user:alice", "user:malice") && !same_person("user:alice", "user:https://a.example#malice"));
        assert!(!same_person("user:alice", "operator:alice") && same_person("operator:ann", "operator:ann"));
        assert!(!same_person("operator:ann", "operator:x#ann"));
    }
}
