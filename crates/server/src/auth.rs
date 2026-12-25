//! Who is calling. Two planes, two audiences: a token for one is refused by the other.

use crate::config::Config;
use crate::crypto::token_hash;
use crate::domain::*;
use crate::egress::{Egress, read_capped};
use crate::state::{Caller, Snapshot};
use jsonwebtoken::jwk::{Jwk, JwkSet};
use jsonwebtoken::{Algorithm, DecodingKey, Validation, decode, decode_header};
use serde_json::Value;
use std::collections::HashMap;
use std::time::{Duration, Instant};
use tokio::sync::Mutex;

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

struct IssuerKeys {
    keys: JwkSet,
    fetched: Instant,
}

pub struct Oidc {
    issuers: Vec<String>,
    egress: Egress,
    cache: Mutex<HashMap<String, IssuerKeys>>,
}

impl Oidc {
    pub fn new(config: &Config, egress: Egress) -> Self {
        Self { issuers: config.issuers().map(String::from).collect(), egress, cache: Mutex::new(HashMap::new()) }
    }

    async fn get_json(&self, url: &str) -> anyhow::Result<Value> {
        self.egress.check(url)?;
        let res = self.egress.client.get(url).timeout(Duration::from_secs(5)).send().await?.error_for_status()?;
        let (body, cut) = read_capped(res, 1 << 20).await?;
        anyhow::ensure!(!cut, "the document is over 1 MiB");
        Ok(serde_json::from_slice(&body)?)
    }

    async fn fetch(&self, issuer: &str) -> anyhow::Result<JwkSet> {
        let base = issuer.trim_end_matches('/');
        let meta = match self.get_json(&format!("{base}/.well-known/openid-configuration")).await {
            Ok(m) => m,
            Err(_) => self.get_json(&format!("{base}/.well-known/oauth-authorization-server")).await?,
        };
        anyhow::ensure!(meta["issuer"].as_str() == Some(issuer), "the discovery document names a different issuer");
        let uri = meta["jwks_uri"].as_str().ok_or_else(|| anyhow::anyhow!("the discovery document has no jwks_uri"))?;
        Ok(serde_json::from_value(self.get_json(uri).await?)?)
    }

    async fn key(&self, issuer: &str, kid: &str) -> Result<Jwk, AuthError> {
        let mut cache = self.cache.lock().await;
        if let Some(c) = cache.get(issuer) {
            let age = c.fetched.elapsed();
            let hit = c.keys.find(kid).cloned();
            // An unknown key id triggers a refetch, but not more than twice a minute.
            if (hit.is_some() && age < Duration::from_secs(3600)) || (hit.is_none() && age < Duration::from_secs(30)) {
                return hit.ok_or_else(|| AuthError::Invalid("the token was signed with an unknown key".into()));
            }
        }
        match self.fetch(issuer).await {
            Ok(keys) => {
                let hit = keys.find(kid).cloned();
                cache.insert(issuer.into(), IssuerKeys { keys, fetched: Instant::now() });
                hit
            }
            Err(e) => {
                tracing::error!(issuer, error = %e, "cannot fetch signing keys");
                // Known keys stay valid while the issuer is unreachable.
                cache.get(issuer).and_then(|c| c.keys.find(kid).cloned())
            }
        }
        .ok_or_else(|| AuthError::Invalid("the token was signed with an unknown key".into()))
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

/// Authenticates a caller of `/mcp/<slug>`.
pub async fn caller(cfg: &Config, oidc: &Oidc, snap: &Snapshot, slug: &str, token: Option<&str>) -> Result<Caller, AuthError> {
    let Some(token) = token else { return Err(AuthError::Missing) };
    if token.starts_with("tgk_") {
        let c = snap.credentials.get(&token_hash(token)).filter(|c| c.active());
        let Some(Credential { holder: Holder::Consumer { consumer_id }, .. }) = c else {
            return Err(AuthError::Invalid("the API key is unknown, expired or revoked".into()));
        };
        let consumer =
            snap.consumers.get(consumer_id).filter(|c| !c.disabled).ok_or_else(|| AuthError::Invalid("the consumer is disabled".into()))?;
        return Ok(Caller {
            label: format!("consumer:{}", consumer.slug),
            subjects: vec![format!("consumer:{}", consumer.id), "authenticated".into(), "public".into()],
            daily_quota: consumer.daily_quota,
        });
    }
    let base = cfg.public_url();
    let mut audiences = vec![format!("{base}/mcp/{slug}"), base.to_string()];
    audiences.extend(cfg.oidc_audiences.iter().filter(|a| !a.is_empty()).cloned());
    let claims = oidc.verify(token, &audiences).await?;
    let mut scopes = strings(&claims["scope"]);
    scopes.extend(strings(&claims["scp"]));
    if !cfg.oidc_scope.is_empty() && !scopes.contains(&cfg.oidc_scope) {
        return Err(AuthError::Scope(cfg.oidc_scope.clone()));
    }
    let sub = claims["sub"].as_str().unwrap_or_default();
    let mut subjects = vec![format!("user:{sub}"), "authenticated".into(), "public".into()];
    subjects.extend(groups(&claims[&cfg.oidc_groups_claim]).into_iter().map(|g| format!("group:{g}")));
    Ok(Caller { label: format!("user:{sub}"), subjects, daily_quota: 0 })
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
}

impl Operator {
    pub fn has(&self, role: Role) -> bool {
        self.roles.contains(&Role::Admin) || self.roles.contains(&role)
    }
}

/// Authenticates a caller of the management API.
pub async fn operator(cfg: &Config, oidc: &Oidc, snap: &Snapshot, token: &str) -> Result<Operator, AuthError> {
    if token.starts_with("tgo_") {
        return match snap.credentials.get(&token_hash(token)).filter(|c| c.active()) {
            Some(Credential { name, holder: Holder::Operator { roles }, .. }) => {
                Ok(Operator { label: format!("operator:{name}"), roles: roles.clone() })
            }
            _ => Err(AuthError::Invalid("the operator token is unknown, expired or revoked".into())),
        };
    }
    let claims = oidc.verify(token, &[format!("{}/api", cfg.public_url())]).await?;
    let names = groups(&claims[&cfg.oidc_groups_claim]);
    let roles: Vec<Role> =
        [(Role::Admin, "admin"), (Role::Publisher, "publisher"), (Role::Reviewer, "reviewer"), (Role::Auditor, "auditor")]
            .into_iter()
            .filter(|(_, n)| names.contains(&format!("{}{n}", cfg.role_group_prefix)))
            .map(|(r, _)| r)
            .collect();
    if roles.is_empty() {
        return Err(AuthError::Invalid("the token carries no Toolgantry role".into()));
    }
    Ok(Operator { label: format!("user:{}", claims["sub"].as_str().unwrap_or_default()), roles })
}
