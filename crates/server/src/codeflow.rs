//! The OAuth authorization code flow with PKCE, as the gateway runs it for a person at a browser.
//!
//! It knows nothing of sessions or of the console. It builds the address that a browser is sent
//! to, keeps what has to be remembered until the browser comes back, and turns the answer into
//! tokens, with every check the flow asks for. The console's sign-in uses it with the company's
//! OpenID Connect provider, and so can anything else that sends a person somewhere to sign in.

use crate::auth::Oidc;
use crate::crypto::{Keys, random_bytes};
use crate::egress::{Egress, read_capped};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::time::Duration;

/// Where a person is sent to sign in, and where the gateway takes the code afterwards.
#[derive(Debug, Clone)]
pub struct Provider {
    pub issuer: String,
    pub client_id: String,
    pub client_secret: Option<String>,
    /// How the client says who it is at the token endpoint.
    pub client_auth: ClientAuth,
    pub authorization_endpoint: String,
    pub token_endpoint: String,
    /// Where a browser goes to end the session at the provider, where it publishes that.
    pub end_session_endpoint: Option<String>,
    /// Where a token is handed back (RFC 7009), where the provider publishes that.
    pub revocation_endpoint: Option<String>,
    pub scopes: String,
    /// Whether the answer carries an ID token that has to be verified. True for a sign-in.
    pub openid: bool,
}

/// How a client authenticates at the token endpoint. It is chosen, not guessed, because providers differ in what they take.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ClientAuth {
    /// `client_secret_basic`: the id and the secret as HTTP Basic credentials.
    Basic,
    /// `client_secret_post`: the id and the secret in the form.
    Post,
    /// A public client: the id in the form, and PKCE stands in for a secret.
    None,
}

impl Provider {
    /// The provider as its discovery document describes it.
    pub fn from_metadata(
        meta: &Value,
        issuer: &str,
        client_id: &str,
        client_secret: Option<&str>,
        scopes: &str,
    ) -> anyhow::Result<Provider> {
        let at = |name: &str| meta[name].as_str().filter(|u| u.starts_with("http")).map(String::from);
        let client_secret = client_secret.filter(|s| !s.is_empty()).map(String::from);
        Ok(Provider {
            issuer: issuer.into(),
            client_id: client_id.into(),
            client_auth: if client_secret.is_some() { ClientAuth::Basic } else { ClientAuth::None },
            client_secret,
            authorization_endpoint: at("authorization_endpoint")
                .ok_or_else(|| anyhow::anyhow!("the discovery document has no authorization_endpoint"))?,
            token_endpoint: at("token_endpoint").ok_or_else(|| anyhow::anyhow!("the discovery document has no token_endpoint"))?,
            end_session_endpoint: at("end_session_endpoint"),
            revocation_endpoint: at("revocation_endpoint"),
            scopes: scopes.into(),
            openid: true,
        })
    }
}

/// What the gateway remembers between sending a browser away and its return. It is sealed and
/// given to that browser, so the answer is taken only from the browser that asked.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Pending {
    pub state: String,
    pub nonce: String,
    pub verifier: String,
    pub redirect_uri: String,
    /// Unix time after which the answer is no longer taken.
    pub until: i64,
}

/// How long a person has to come back from the provider.
pub const PENDING_SECONDS: i64 = 600;

impl Pending {
    pub fn seal(&self, keys: &Keys) -> String {
        keys.seal("codeflow", serde_json::to_string(self).expect("a struct of strings").as_bytes())
    }

    pub fn open(keys: &Keys, sealed: &str) -> Option<Pending> {
        let p: Pending = serde_json::from_slice(&keys.open("codeflow", sealed).ok()?).ok()?;
        (p.until >= chrono::Utc::now().timestamp()).then_some(p)
    }
}

/// What came back from the token endpoint.
#[derive(Debug, Clone)]
pub struct Tokens {
    /// The verified claims of the ID token, for a provider with `openid`.
    pub id_claims: Option<Value>,
    /// The ID token as it came, where one came. It is verified only where `id_claims` is set.
    pub id_token: Option<String>,
    pub access_token: String,
    pub refresh_token: Option<String>,
    pub expires_in: Option<i64>,
    /// `scope` and `token_type` as the provider answered them.
    pub scope: Option<String>,
    pub token_type: Option<String>,
}

/// Why a flow did not end in tokens. The text is for a log or an audit record and names no secret.
#[derive(Debug, thiserror::Error, PartialEq)]
pub enum FlowError {
    #[error("the answer does not belong to a sign-in that this browser started")]
    State,
    #[error("the answer names another issuer than the one that was asked")]
    Issuer,
    #[error("the provider answered with an error: {0}")]
    Provider(String),
    #[error("the answer carries no code")]
    NoCode,
    #[error("the provider did not exchange the code: {0}")]
    Exchange(String),
    #[error("the ID token is not acceptable: {0}")]
    IdToken(String),
    #[error("the ID token was made for another sign-in")]
    Nonce,
}

impl FlowError {
    /// The status and the error code with which the provider refused a request at its token
    /// endpoint, where it answered at all. `None` where it could not be reached or the fault is another.
    pub fn provider_said(&self) -> Option<(u16, &str)> {
        let Self::Exchange(m) = self else { return None };
        let (status, code) = m.strip_prefix("status ")?.split_once(", ")?;
        Some((status.parse().ok()?, code))
    }
}

fn random() -> String {
    URL_SAFE_NO_PAD.encode(random_bytes::<32>())
}

/// The address to send the browser to, and what to remember until it returns.
pub fn start(p: &Provider, redirect_uri: &str, extra: &[(&str, &str)]) -> anyhow::Result<(String, Pending)> {
    let pending = Pending {
        state: random(),
        nonce: random(),
        verifier: random(),
        redirect_uri: redirect_uri.into(),
        until: chrono::Utc::now().timestamp() + PENDING_SECONDS,
    };
    let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(pending.verifier.as_bytes()));
    let mut url = url::Url::parse(&p.authorization_endpoint)?;
    {
        let mut q = url.query_pairs_mut();
        q.append_pair("response_type", "code").append_pair("client_id", &p.client_id).append_pair("redirect_uri", redirect_uri);
        // An authorization server that is asked for no scope gives its default (RFC 6749, 3.3).
        if !p.scopes.trim().is_empty() {
            q.append_pair("scope", &p.scopes);
        }
        q.append_pair("state", &pending.state).append_pair("code_challenge", &challenge).append_pair("code_challenge_method", "S256");
        if p.openid {
            q.append_pair("nonce", &pending.nonce);
        }
        for (k, v) in extra {
            q.append_pair(k, v);
        }
    }
    Ok((url.into(), pending))
}

fn same(a: &str, b: &str) -> bool {
    // Both are 43 characters from the gateway's own random source, so the length says nothing.
    a.len() == b.len() && a.bytes().zip(b.bytes()).fold(0, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// Posts a form to one of the provider's endpoints as this client, and reads the JSON answer.
///
/// The address passes the gateway's network rules, the answer is read up to 1 MiB, and an error
/// names the status and the provider's error code only, never anything that was sent or answered
/// besides. The gateway's client follows no redirect that leaves those rules.
pub(crate) async fn post_form(egress: &Egress, p: &Provider, endpoint: &str, form: &[(&str, &str)]) -> Result<Value, FlowError> {
    let failed = |m: String| FlowError::Exchange(m);
    egress.check(endpoint).map_err(|e| failed(e.to_string()))?;
    let mut form: Vec<(&str, &str)> = form.to_vec();
    let mut rq = egress.client.post(endpoint).timeout(Duration::from_secs(10)).header("accept", "application/json");
    let secret = p.client_secret.as_deref().unwrap_or_default();
    match p.client_auth {
        ClientAuth::Basic => rq = rq.basic_auth(&p.client_id, Some(secret)),
        ClientAuth::Post => form.extend([("client_id", p.client_id.as_str()), ("client_secret", secret)]),
        ClientAuth::None => form.push(("client_id", &p.client_id)),
    }
    let res =
        rq.form(&form).send().await.map_err(|e| {
            failed(if e.is_timeout() { "it did not answer in 10 seconds".into() } else { "it could not be reached".into() })
        })?;
    let status = res.status();
    let (body, _) = read_capped(res, 1 << 20).await.map_err(|_| failed("its answer could not be read".into()))?;
    let v: Value = serde_json::from_slice(&body).unwrap_or_default();
    if !status.is_success() {
        // The provider's own word for what is wrong, and never its description, which may quote what was sent.
        let code: String =
            v["error"].as_str().unwrap_or("no reason given").chars().filter(|c| c.is_ascii_alphanumeric() || *c == '_').take(40).collect();
        return Err(failed(format!("status {}, {code}", status.as_u16())));
    }
    Ok(v)
}

async fn tokens(oidc: &Oidc, p: &Provider, v: Value, nonce: Option<&str>) -> Result<Tokens, FlowError> {
    let text = |name: &str| v[name].as_str().filter(|s| !s.is_empty()).map(String::from);
    let id_claims = if p.openid {
        let id = text("id_token").ok_or_else(|| FlowError::IdToken("the answer has none".into()))?;
        let claims = oidc.verify(&id, std::slice::from_ref(&p.client_id)).await.map_err(|e| FlowError::IdToken(e.to_string()))?;
        if claims["iss"].as_str() != Some(p.issuer.as_str()) {
            return Err(FlowError::IdToken("it comes from another issuer".into()));
        }
        // More than one audience needs the party it was made for to be this client.
        if claims["aud"].as_array().is_some_and(|a| a.len() > 1) && claims["azp"].as_str() != Some(p.client_id.as_str()) {
            return Err(FlowError::IdToken("it was made for another client".into()));
        }
        if let Some(n) = nonce
            && !claims["nonce"].as_str().is_some_and(|got| same(got, n))
        {
            return Err(FlowError::Nonce);
        }
        Some(claims)
    } else {
        None
    };
    Ok(Tokens {
        id_claims,
        id_token: text("id_token"),
        access_token: text("access_token").unwrap_or_default(),
        refresh_token: text("refresh_token"),
        expires_in: v["expires_in"].as_i64(),
        scope: text("scope"),
        token_type: text("token_type"),
    })
}

/// Takes the answer that the browser brought back: the query of the redirect address. `extra` goes
/// into the request for the tokens, for instance `resource` (RFC 8707).
pub async fn finish(
    oidc: &Oidc,
    egress: &Egress,
    p: &Provider,
    pending: &Pending,
    query: &HashMap<String, String>,
    extra: &[(&str, &str)],
) -> Result<Tokens, FlowError> {
    let get = |name: &str| query.get(name).map(String::as_str).filter(|s| !s.is_empty());
    // The state comes first: an answer that this browser did not ask for is not looked at further.
    if !get("state").is_some_and(|s| same(s, &pending.state)) {
        return Err(FlowError::State);
    }
    // RFC 9207: a provider that says who it is must be the one that was asked.
    if get("iss").is_some_and(|i| i != p.issuer) {
        return Err(FlowError::Issuer);
    }
    if let Some(e) = get("error") {
        let code: String = e.chars().filter(|c| c.is_ascii_alphanumeric() || *c == '_').take(40).collect();
        return Err(FlowError::Provider(code));
    }
    let code = get("code").ok_or(FlowError::NoCode)?;
    let mut form = vec![
        ("grant_type", "authorization_code"),
        ("code", code),
        ("redirect_uri", pending.redirect_uri.as_str()),
        ("code_verifier", pending.verifier.as_str()),
    ];
    form.extend_from_slice(extra);
    let v = post_form(egress, p, &p.token_endpoint, &form).await?;
    tokens(oidc, p, v, Some(&pending.nonce)).await
}

/// Asks for new tokens with a refresh token. A provider may answer with a new refresh token, which replaces the old one.
pub async fn refresh(oidc: &Oidc, egress: &Egress, p: &Provider, refresh_token: &str, extra: &[(&str, &str)]) -> Result<Tokens, FlowError> {
    let mut form = vec![("grant_type", "refresh_token"), ("refresh_token", refresh_token)];
    form.extend_from_slice(extra);
    let v = post_form(egress, p, &p.token_endpoint, &form).await?;
    tokens(oidc, p, v, None).await
}

/// Hands a token back to the provider (RFC 7009). `Ok(false)` where the provider publishes no address for that.
pub async fn revoke(egress: &Egress, p: &Provider, token: &str) -> Result<bool, FlowError> {
    let Some(endpoint) = &p.revocation_endpoint else { return Ok(false) };
    post_form(egress, p, endpoint, &[("token", token)]).await.map(|_| true)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn provider() -> Provider {
        let meta = serde_json::json!({ "authorization_endpoint": "https://id.example/auth?tenant=a", "token_endpoint": "https://id.example/token", "end_session_endpoint": "https://id.example/logout" });
        Provider::from_metadata(&meta, "https://id.example", "console", Some(""), "openid").unwrap()
    }

    #[test]
    fn the_address_carries_what_the_flow_asks_for() {
        let p = provider();
        assert!(p.client_secret.is_none(), "an empty secret is no secret");
        let (url, pending) = start(&p, "https://gw.example/api/session/callback", &[("prompt", "login")]).unwrap();
        let url = url::Url::parse(&url).unwrap();
        let q: HashMap<String, String> = url.query_pairs().into_owned().collect();
        assert_eq!(url.path(), "/auth");
        assert_eq!(
            (q["tenant"].as_str(), q["response_type"].as_str(), q["client_id"].as_str(), q["prompt"].as_str()),
            ("a", "code", "console", "login")
        );
        assert_eq!(
            (q["state"].as_str(), q["nonce"].as_str(), q["code_challenge_method"].as_str()),
            (pending.state.as_str(), pending.nonce.as_str(), "S256")
        );
        assert_eq!(q["code_challenge"], URL_SAFE_NO_PAD.encode(Sha256::digest(pending.verifier.as_bytes())));
        assert!(!url.as_str().contains(&pending.verifier), "the verifier stays with the gateway");
        let (_, other) = start(&p, "https://gw.example/api/session/callback", &[]).unwrap();
        assert!(other.state != pending.state && other.nonce != pending.nonce && other.verifier != pending.verifier);
    }

    #[test]
    fn what_is_remembered_opens_only_with_the_key_and_in_time() {
        let (keys, other) = (Keys::new(&[7; 32]), Keys::new(&[8; 32]));
        let (_, mut pending) = start(&provider(), "https://gw.example/cb", &[]).unwrap();
        let sealed = pending.seal(&keys);
        assert!(!sealed.contains(&pending.state) && !sealed.contains(&pending.verifier));
        assert_eq!(Pending::open(&keys, &sealed), Some(pending.clone()));
        assert_eq!(Pending::open(&other, &sealed), None);
        assert_eq!(Pending::open(&keys, &format!("{sealed}A")), None);
        pending.until = chrono::Utc::now().timestamp() - 1;
        assert_eq!(Pending::open(&keys, &pending.seal(&keys)), None, "an answer that comes too late is not taken");
    }

    #[test]
    fn a_provider_without_the_two_addresses_is_refused() {
        let meta = serde_json::json!({ "authorization_endpoint": "https://id.example/auth" });
        assert!(Provider::from_metadata(&meta, "https://id.example", "console", None, "openid").is_err());
        let meta = serde_json::json!({ "authorization_endpoint": "javascript:alert(1)", "token_endpoint": "https://id.example/token" });
        assert!(Provider::from_metadata(&meta, "https://id.example", "console", None, "openid").is_err());
    }
}
