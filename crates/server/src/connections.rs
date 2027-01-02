//! Accounts that people connect at an API, and the tokens the gateway calls with for them.
//!
//! A service can say that each person uses their own account at its API. A person then connects
//! that account once, in a browser, by the OAuth authorization code flow with PKCE (`codeflow`).
//! The gateway keeps the tokens sealed in the database, under the person and the service, renews
//! them, and calls the API with that person's token and with nobody else's.
//!
//! Three things hold everywhere in this file. A connection belongs to whoever is signed in to the
//! console when it is made, never to whoever a link was sent by. A token is sealed for one service,
//! one address of its API, one token endpoint and one owner, so it opens nowhere else. And a
//! connection that ends leaves the database with the record of why.

use crate::admin::{Api, ApiError, bad, conflict, missing, need};
use crate::audit::{Event, Stored, Together};
use crate::auth::Operator;
use crate::codeflow::{self, FlowError, Pending, Provider};
use crate::db::{ConnectionRow, Table};
use crate::domain::{PerCaller, ReaderWaits, Role, Service, UpstreamIdentity, Watch, new_id};
use crate::egress::origin;
use crate::signin::Identity;
use crate::state::{App, Caller, LiveService};
use crate::upstream::UpstreamError;
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

/// The cookie that remembers a connection between leaving for the API's authorization server and coming back.
const PENDING: &str = "__Host-kronborg_connect";
/// How long one replica may take to renew a token before another may try.
const CLAIM_SECONDS: i64 = 20;
/// A token is renewed this long before it runs out, so that it does not run out on the way to the API.
const EARLY_SECONDS: i64 = 30;

fn now() -> i64 {
    chrono::Utc::now().timestamp()
}

fn at(seconds: i64) -> String {
    chrono::DateTime::from_timestamp(seconds, 0).unwrap_or_default().to_rfc3339_opts(chrono::SecondsFormat::Secs, true)
}

// ---------- Whose connection ----------

/// The name a person's connections are kept under. Always with the issuer, so that the same
/// subject at two issuers is two people, however many issuers are trusted.
pub fn person_owner(issuer: &str, subject: &str) -> String {
    format!("user:{issuer}#{subject}")
}

/// The name an agent's own connections are kept under.
pub fn agent_owner(agent_id: &str) -> String {
    format!("agent:{agent_id}")
}

/// The name the reading account of a service is kept under: the one account, connected by an
/// administrator, with which the gateway lists the tools of an upstream MCP server where people
/// sign in. No caller is ever this owner, so no call goes out with its token.
pub const READER: &str = "reader";

/// Whose connection a caller's calls use: the person's who signed in, or the agent's own. An
/// agent never stands for its owner here, and a caller that is nobody has none.
pub fn owner_of(caller: &Caller) -> Option<String> {
    match (&caller.person, &caller.agent) {
        (Some(p), _) => Some(person_owner(&p.issuer, &p.subject)),
        (None, Some(a)) => Some(agent_owner(a)),
        (None, None) => None,
    }
}

/// An owner as the console and the audit log name them.
fn shown(app: &App, owner: &str) -> String {
    if let Some((issuer, subject)) = owner.strip_prefix("user:").and_then(|r| r.split_once('#')) {
        return crate::auth::user_label(&app.config, issuer, subject);
    }
    if owner == READER {
        return "the reading account".into();
    }
    match owner.strip_prefix("agent:").and_then(|id| app.snap().consumers.get(id).map(|c| c.slug.clone())) {
        Some(slug) => format!("consumer:{slug}"),
        None => owner.to_string(),
    }
}

/// What a connect address carries to say for whom it was made. It is a keyed digest: it names
/// nobody to a reader, and it is no secret, because it opens nothing.
pub fn made_for(app: &App, owner: &str) -> String {
    app.keys.digest(&format!("connect-for|{owner}"))[..16].to_string()
}

// ---------- The service's settings ----------

/// The settings of a service where each person connects their own account.
pub struct Settings<'a> {
    pub authorization_url: &'a str,
    pub token_url: &'a str,
    pub client_id: &'a str,
    pub scope: &'a str,
    pub revocation_url: &'a str,
    pub issuer: &'a str,
    pub client_auth: codeflow::ClientAuth,
    /// The address of the upstream MCP server that people sign in for. Empty for an HTTP API.
    pub resource: &'a str,
    resource_as: &'a str,
    pub found_at: &'a str,
    pub iss_required: bool,
}

pub fn settings(identity: Option<&UpstreamIdentity>) -> Option<Settings<'_>> {
    match identity? {
        UpstreamIdentity::Known(PerCaller::UserConnection {
            authorization_url,
            token_url,
            client_id,
            scope,
            revocation_url,
            issuer,
            client_auth,
            resource,
            resource_as,
            found_at,
            iss_required,
        }) => Some(Settings {
            authorization_url,
            token_url,
            client_id,
            scope,
            revocation_url,
            issuer,
            client_auth: *client_auth,
            resource,
            resource_as,
            found_at,
            iss_required: *iss_required,
        }),
        _ => None,
    }
}

impl Settings<'_> {
    /// The API's authorization server as the code flow sees it. It gives no ID token: what it says
    /// about the person is between the person and the API.
    fn provider(&self, secret: &str) -> Provider {
        Provider {
            issuer: self.issuer.to_string(),
            client_id: self.client_id.to_string(),
            client_secret: Some(secret.to_string()),
            client_auth: self.client_auth,
            authorization_endpoint: self.authorization_url.to_string(),
            token_endpoint: self.token_url.to_string(),
            end_session_endpoint: None,
            revocation_endpoint: (!self.revocation_url.is_empty()).then(|| self.revocation_url.to_string()),
            scopes: self.scope.to_string(),
            openid: false,
        }
    }

    /// What a remembered flow is tied to: a changed setting takes no answer that was asked for before it.
    fn mark(&self, api_origin: &str) -> String {
        crate::crypto::token_hash(&format!(
            "{}\n{}\n{}\n{}\n{}\n{api_origin}\n{}\n{}",
            self.authorization_url, self.token_url, self.client_id, self.scope, self.issuer, self.resource, self.resource_as
        ))
    }

    /// Whether people sign in here for an upstream MCP server, and not for an HTTP API.
    pub fn for_mcp(&self) -> bool {
        !self.resource.is_empty()
    }

    /// What every request for a token names as the server the token is for (RFC 8707): the MCP
    /// server as its own metadata calls it. Nothing for an HTTP API.
    fn asked_for(&self) -> Vec<(&str, &str)> {
        match (self.resource, self.resource_as) {
            ("", _) => vec![],
            (address, "") => vec![("resource", address)],
            (_, named) => vec![("resource", named)],
        }
    }

    /// The address a token is sealed for: the whole address of the MCP server where people sign
    /// in for one, and otherwise the origin of the API.
    fn sealed_for<'b>(&'b self, api_origin: &'b str) -> &'b str {
        if self.for_mcp() { self.resource } else { api_origin }
    }

    /// The sign-in addresses as one name, to compare with what the MCP server's metadata names now.
    pub fn addresses_mark(&self) -> String {
        crate::discovery::addresses_mark(self.issuer, self.authorization_url, self.token_url, self.revocation_url)
    }
}

/// Whether two spellings are one address: what a parser makes of each, without a slash at the end.
pub fn same_address(a: &str, b: &str) -> bool {
    let spelled = |u: &str| url::Url::parse(u.trim()).ok().map(|u| u.as_str().trim_end_matches('/').to_string());
    spelled(a).is_some() && spelled(a) == spelled(b)
}

/// What a token is sealed for. It opens only for this service, this address of its API, this token endpoint and this owner.
fn context(service_id: &str, api_origin: &str, token_url: &str, owner: &str) -> String {
    // Each part with its length, so that no two sets of parts read as the same words. A subject
    // may hold any character, the one between the parts too.
    let part = |p: &str| format!("{}:{p}", p.len());
    format!("connection|{}|{}|{}|{}", part(service_id), part(api_origin), part(token_url), part(owner))
}

/// Whether people can connect an account at the service: it is set so, and a reviewer approved a
/// revision of it that is live. A setting that somebody saved on a service that nobody approved
/// opens nothing: nobody is sent to its authorization address and nobody is let in for it.
fn connects(s: &Service) -> bool {
    s.live_revision.is_some() && settings(s.identity.as_ref()).is_some()
}

/// Whether a reading account can be connected at the service: it is an upstream MCP server where
/// people sign in. This comes before any revision, because the tools to review are read with it.
fn reads(s: &Service) -> bool {
    settings(s.identity.as_ref()).is_some_and(|set| set.for_mcp())
}

/// The reading account of a service as its page shows it to `reader`. `None` where the service
/// has none to connect. `waits` is an account that somebody signed in to and has not confirmed.
pub async fn reading_account(app: &App, s: &Service, watch: &Watch, reader: &str) -> anyhow::Result<Option<Value>> {
    if !reads(s) {
        return Ok(None);
    }
    let mut v = match app.db.connection(&s.id, READER).await? {
        Some(row) => json!({ "connected": true, "id": row.id, "account": row.upstream_subject, "account_name": row.account_name,
            "made_by": row.made_by, "since": at(row.created_at), "used": at(row.used_at), "renews": !row.refresh.is_empty() }),
        None => json!({ "connected": false }),
    };
    if let Some(w) = watch.reader_waits.as_ref().filter(|w| unconfirmed(w)) {
        // Never a token. The mark is what a decision names.
        v["waits"] = json!({ "mark": w.id, "account": w.account, "account_name": w.account_name, "by": w.by, "at": at(w.at),
            "by_you": crate::auth::same_person(&w.by, reader) });
    }
    Ok(Some(v))
}

/// The word a page is sent back with where a sign-in turned out to be the reading account.
const IS_READER: &str = "reading-account";
/// And where it is the account that somebody signed in as for the reading account and has not confirmed yet.
const WAITS_AS_READER: &str = "reading-account-waits";

/// Whether an account at the server is the one the gateway reads the server's tools with, as the
/// word that says which: the reading account, or the one somebody signed in as for it and has not
/// confirmed yet. Told by the account's id as the server's token names it. A token that names no
/// account is nobody's.
async fn as_reading_account(app: &App, svc: &Service, account_key: &str) -> anyhow::Result<Option<&'static str>> {
    if account_key.is_empty() {
        return Ok(None);
    }
    if app.db.connection(&svc.id, READER).await?.is_some_and(|r| r.account_key == account_key) {
        return Ok(Some(IS_READER));
    }
    let waits = app.db.watch(&svc.id).await?.reader_waits.is_some_and(|w| unconfirmed(&w) && w.account_key == account_key);
    Ok(waits.then_some(WAITS_AS_READER))
}

/// How long a sign-in for the reading account waits for the one who signed in to confirm it.
/// After that it is let go of and its tokens are handed back.
const UNCONFIRMED_SECONDS: i64 = 3600;

/// Whether a sign-in for the reading account can still be confirmed.
fn unconfirmed(w: &ReaderWaits) -> bool {
    w.at + UNCONFIRMED_SECONDS > now()
}

/// A sign-in for the reading account as the connection that it becomes once it is confirmed.
fn as_connection(w: &ReaderWaits, service_id: &str) -> ConnectionRow {
    ConnectionRow {
        id: w.id.clone(),
        service: service_id.into(),
        owner: READER.into(),
        made_by: w.by.clone(),
        access: w.access.clone(),
        refresh: w.refresh.clone(),
        expires_at: w.expires_at,
        scope: w.scope.clone(),
        upstream_subject: w.account.clone(),
        account_name: w.account_name.clone(),
        account_key: w.account_key.clone(),
        created_at: w.at,
        used_at: w.at,
        renewing_until: 0,
    }
}

/// Whether any service lets people connect an account. While one does, a person without a
/// console role may sign in, to reach their own connections and nothing else.
pub async fn offered(app: &App) -> bool {
    match app.db.list::<Service>(Table::Services).await {
        Ok(all) => all.iter().any(connects),
        Err(e) => {
            tracing::error!(error = %e, "cannot read the services, so nobody without a role is let in");
            false
        }
    }
}

/// The address where a person connects their account at a service. It names the service and for
/// whom the call was made, and carries nothing that opens anything: the page behind it asks for sign-in.
pub fn address(app: &App, slug: &str, owner: &str) -> String {
    format!("{}/#/connections?service={slug}&for={}", app.config.public_url().trim_end_matches('/'), made_for(app, owner))
}

/// What a caller is told when a call needs an account that is not connected. A normal result, so
/// that every client passes it on, in the way a waiting approval is told.
pub fn needed(app: &App, svc: &Service, owner: &str) -> Value {
    let url = address(app, &svc.slug, owner);
    let name = crate::show::label(&svc.name);
    let text = format!(
        "This tool works with your own account at {name}, and no account of yours is connected. Nothing has run. \
         Open {url} in a browser, sign in, and connect your account there. Then call the tool again with the same arguments."
    );
    json!({ "content": [{ "type": "text", "text": text }], "isError": false,
            "structuredContent": { "status": "connection_needed", "service": svc.slug, "url": url } })
}

/// The same, as a question to the person at a client that can open an address for them
/// (MCP elicitation in URL mode). The client shows the address and asks before it opens it.
pub fn ask(app: &App, svc: &Service, owner: &str) -> Value {
    let name = crate::show::label(&svc.name);
    json!({
        "resultType": "input_required",
        "inputRequests": { CONNECT_KEY: { "method": "elicitation/create", "params": {
            "mode": "url",
            "url": address(app, &svc.slug, owner),
            "message": format!("This tool works with your own account at {name}. Connect it once in your browser, then the call goes on."),
        } } },
    })
}

/// The name of the question in `inputRequests` and of its answer in `inputResponses`.
pub const CONNECT_KEY: &str = "connect_account";

/// What a caller is told after the person said no to connecting an account.
pub fn declined(svc: &Service) -> String {
    let name = crate::show::label(&svc.name);
    format!(
        "This tool works with the person's own account at {name}, and the person chose not to connect one. Nothing has run. \
         Do not call it again without asking them."
    )
}

/// What an agent's key is told at a service where people connect their own account and nothing
/// is connected for the agent itself. An agent cannot connect an account, and it never uses its owner's.
pub fn agent_unconnected(svc: &Service) -> String {
    let name = crate::show::label(&svc.name);
    format!(
        "This tool works with an account at {name} that is connected for its caller, so that the API applies that caller's own permissions. \
         This call came with an agent's key, and no account is connected for this agent. It was not sent. \
         An administrator can connect an account for the agent itself on the agent's page in the console. \
         An agent never uses the account of the person who owns it."
    )
}

// ---------- The token a call goes out with ----------

/// A connection's token for one call.
#[derive(Clone)]
pub struct Connected {
    pub id: String,
    pub token: Arc<str>,
    /// Who the API's authorization server says this is, where the token names it. For the record only.
    pub subject: Option<String>,
    /// The token as it is stored, to tell later whether it is still the one that was used.
    sealed: String,
    /// The row's `account_key`.
    account: String,
    /// Who connected the account: the person themselves, or for the reading account the
    /// administrator who signed in and confirmed it.
    pub made_by: String,
}

impl Connected {
    /// Which account this is, to compare with the one a call was made with.
    pub fn which(&self) -> Account {
        Account { connection: self.id.clone(), key: self.account.clone() }
    }
}

/// Which account a connection stands for, kept with a call so that it can be told later whether
/// its caller is still connected as the same one. It holds nothing that can be read or shown.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Account {
    /// The connection's id. A connection never changes its account, and connecting again makes a new one.
    pub connection: String,
    /// A keyed digest of the account's id exactly as the API's token says it. Empty where the token names none.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub key: String,
}

impl Account {
    /// Whether `now` is surely the account this one is: the same connection, or another
    /// connection whose token names the same account. Where the token names none, a new
    /// connection cannot be told to be the same account, and is not taken for it.
    pub fn same(&self, now: &Account) -> bool {
        self.connection == now.connection || (!self.key.is_empty() && self.key == now.key)
    }
}

/// Which account `owner` is connected as at the service now, if any.
pub async fn account_at(app: &App, service_id: &str, owner: &str) -> Result<Option<Account>, UpstreamError> {
    match app.db.connection(service_id, owner).await {
        Ok(row) => Ok(row.map(|r| Account { connection: r.id, key: r.account_key })),
        Err(e) => {
            tracing::error!(error = %e, "cannot read a connection");
            Err(UpstreamError::IdentityUnavailable("the gateway could not read its connections".into()))
        }
    }
}

/// Whether `owner` has a connection at the service. Asked before anybody is asked to approve a call.
pub async fn exists(app: &App, service_id: &str, owner: &str) -> Result<bool, UpstreamError> {
    match app.db.connection(service_id, owner).await {
        Ok(row) => Ok(row.is_some()),
        Err(e) => {
            tracing::error!(error = %e, "cannot read a connection");
            Err(UpstreamError::IdentityUnavailable("the gateway could not read its connections".into()))
        }
    }
}

/// The token to call the service with for `owner`, renewed where it was due.
///
/// The row is read from the database on every call, so a connection that ended on any replica is
/// gone for all of them at once. A renewal is claimed in the database first: an authorization
/// server that gives a new refresh token each time takes the old one once, so two replicas must
/// not renew the same connection side by side.
pub async fn token_for(app: &App, svc: &LiveService, owner: &str) -> Result<Connected, UpstreamError> {
    let Some(set) = settings(svc.service.identity.as_ref()) else {
        return Err(UpstreamError::Config("it is not a service where each person connects an account.".into()));
    };
    let Some(secret) = svc.secret.as_deref() else {
        return Err(UpstreamError::Config("its client secret has not been stored yet.".into()));
    };
    if owner == READER {
        // No caller is the reading account. Its token lists tools and is never sent with a call.
        return Err(UpstreamError::Config("a call was about to go out with the reading account. It was not sent.".into()));
    }
    // A token that people signed in for at one MCP server goes to that address and to no other,
    // whatever address a later revision names.
    if set.for_mcp() && !same_address(set.resource, &svc.base_url) {
        return Err(UpstreamError::Config(
            "the address of the approved revision is not the address of the MCP server that people signed in for. \
             Store the sign-in setting again for the new address."
                .into(),
        ));
    }
    let api = origin(&svc.base_url).unwrap_or_default();
    token_at(app, &svc.service.id, &set, secret, set.sealed_for(&api), owner).await
}

/// The reading account's token for an upstream MCP server where people sign in, to list its
/// tools with. It goes to the address in the service's setting and nowhere else.
pub async fn reader_token(app: &App, svc: &Service) -> Result<Connected, UpstreamError> {
    let Some(set) = settings(svc.identity.as_ref()).filter(Settings::for_mcp) else {
        return Err(UpstreamError::Config("it is not an MCP server where people sign in.".into()));
    };
    let secret = match crate::registry::stored_secret(app, &svc.id).await {
        Ok(Some((secret, _))) => secret,
        Ok(None) => return Err(UpstreamError::Config("its client secret has not been stored yet.".into())),
        Err(e) => {
            tracing::error!(error = %e, "cannot read a service's client secret");
            return Err(UpstreamError::IdentityUnavailable("the gateway could not read the service's client secret".into()));
        }
    };
    token_at(app, &svc.id, &set, &secret, set.resource, READER).await
}

/// The token of `owner`'s connection at a service, sealed for `address`, renewed where it was due.
async fn token_at(
    app: &App,
    service_id: &str,
    set: &Settings<'_>,
    secret: &str,
    address: &str,
    owner: &str,
) -> Result<Connected, UpstreamError> {
    let ctx = context(service_id, address, set.token_url, owner);
    let down = |e: anyhow::Error| {
        tracing::error!(error = %e, "cannot read or write a connection");
        UpstreamError::IdentityUnavailable("the gateway could not read its connections".into())
    };
    let mut waits = 0;
    loop {
        let Some(row) = app.db.connection(service_id, owner).await.map_err(down)? else {
            return Err(UpstreamError::ConnectionNeeded);
        };
        let at = now();
        if row.expires_at == 0 || row.expires_at - EARLY_SECONDS > at {
            let Ok(token) = app.keys.open(&ctx, &row.access).map(|b| String::from_utf8_lossy(&b).into_owned()) else {
                // Sealed for another address of the API, another token endpoint or another owner: it is not sent here.
                end(app, &row, "gateway", "its stored tokens cannot be opened for this service, address and person: the service's address or its token endpoint changed since the account was connected, or the stored tokens were changed").await;
                return Err(UpstreamError::ConnectionNeeded);
            };
            if let Err(e) = app.db.connection_used(&row.id, at).await {
                tracing::warn!(error = %e, "cannot note that a connection was used");
            }
            let subject = (!row.upstream_subject.is_empty()).then(|| row.upstream_subject.clone());
            return Ok(Connected {
                id: row.id,
                token: token.into(),
                subject,
                sealed: row.access,
                account: row.account_key,
                made_by: row.made_by,
            });
        }
        if row.refresh.is_empty() {
            end(app, &row, "gateway", "its token ran out, and the API's authorization server gave nothing to renew it with").await;
            return Err(UpstreamError::ConnectionNeeded);
        }
        let claim = at + CLAIM_SECONDS;
        if !app.db.connection_claim(&row.id, at, claim).await.map_err(down)? {
            // Another request is renewing it, here or on another replica. Its result is this one's too.
            waits += 1;
            if waits > 60 {
                return Err(UpstreamError::IdentityUnavailable("renewing your connection is taking too long".into()));
            }
            tokio::time::sleep(Duration::from_millis(200)).await;
            continue;
        }
        // Read again now that the claim is held: another replica may have finished a renewal in between.
        let Some(row) = app.db.connection_by_id(&row.id).await.map_err(down)? else { return Err(UpstreamError::ConnectionNeeded) };
        if row.expires_at == 0 || row.expires_at - EARLY_SECONDS > now() {
            app.db.connection_unclaim(&row.id, claim).await.map_err(down)?;
            continue;
        }
        let Ok(refresh) = app.keys.open(&ctx, &row.refresh).map(|b| String::from_utf8_lossy(&b).into_owned()) else {
            end(app, &row, "gateway", "its stored tokens cannot be opened for this service, address and person: the service's address or its token endpoint changed since the account was connected, or the stored tokens were changed").await;
            return Err(UpstreamError::ConnectionNeeded);
        };
        let tokens = match codeflow::refresh(&app.oidc, &app.egress, &set.provider(secret), &refresh, &set.asked_for()).await {
            Ok(t) if !t.access_token.is_empty() => t,
            Ok(_) => {
                app.db.connection_unclaim(&row.id, claim).await.map_err(down)?;
                return Err(UpstreamError::IdentityUnavailable(
                    "the API's authorization server answered the renewal without a token".into(),
                ));
            }
            Err(e) => {
                return Err(match e.provider_said() {
                    // The grant is over: the person took the access back at the API, or it ran out there.
                    Some((_, "invalid_grant")) => {
                        end(app, &row, "gateway", "the API's authorization server refused to renew it").await;
                        UpstreamError::ConnectionNeeded
                    }
                    // Nothing at that address takes the request: it moved, or it was never the token endpoint.
                    // A redirect is not followed, because the refresh token would go wherever it points.
                    Some((status, _)) if (300..400).contains(&status) || matches!(status, 404 | 405 | 410) => {
                        app.db.connection_unclaim(&row.id, claim).await.map_err(down)?;
                        UpstreamError::Config(format!(
                            "the token URL of this service did not take the request to renew a connection (status {status}). \
                             Check the token URL. The gateway does not follow a redirect from it."
                        ))
                    }
                    // It refused the gateway, not the person. That is for an operator, and nobody's connection ends over it.
                    Some((status, code)) if (400..500).contains(&status) && status != 429 && status != 408 => {
                        app.db.connection_unclaim(&row.id, claim).await.map_err(down)?;
                        UpstreamError::Config(format!(
                            "the API's authorization server refused the gateway when it renewed a connection (status {status}, {code}). \
                             Check the client ID, the client secret and how the client signs in at the token endpoint."
                        ))
                    }
                    _ => {
                        app.db.connection_unclaim(&row.id, claim).await.map_err(down)?;
                        UpstreamError::IdentityUnavailable(match e {
                            FlowError::Exchange(m) => m,
                            other => other.to_string(),
                        })
                    }
                });
            }
        };
        if tokens.token_type.as_deref().is_some_and(|t| !t.eq_ignore_ascii_case("bearer")) {
            app.db.connection_unclaim(&row.id, claim).await.map_err(down)?;
            return Err(UpstreamError::Identity("the API's authorization server issued a token that is not a bearer token.".into()));
        }
        let access = app.keys.seal(&ctx, tokens.access_token.as_bytes());
        // A server that gives no new refresh token means that the old one goes on.
        let next = tokens.refresh_token.as_deref().map_or_else(|| row.refresh.clone(), |t| app.keys.seal(&ctx, t.as_bytes()));
        let expires = tokens.expires_in.filter(|s| *s > 0).map_or(0, |s| now() + s);
        if app.db.connection_renewed(&row.id, &access, &next, expires, claim).await.map_err(down)? {
            let subject = (!row.upstream_subject.is_empty()).then(|| row.upstream_subject.clone());
            return Ok(Connected {
                id: row.id,
                token: tokens.access_token.into(),
                subject,
                sealed: access,
                account: row.account_key,
                made_by: row.made_by,
            });
        }
        // The connection ended meanwhile, or this replica held the answer for longer than its claim lasted. Asked again.
    }
}

/// The API answered 401 to a connection's token. The next call renews it first, and where nothing
/// can renew it the connection ends, so that the person is asked to connect again.
pub async fn refused_by_api(app: &App, used: &Connected) {
    if let Err(e) = app.db.connection_refused(&used.id, &used.sealed).await {
        tracing::warn!(error = %e, "cannot mark a connection's token as refused");
    }
}

// ---------- Ending ----------

/// What it takes to hand one connection's tokens back to the API's authorization server: the
/// server as the gateway is its client, and the tokens in clear. It is in memory only, between
/// reading a connection and handing it back.
struct Held {
    provider: Provider,
    tokens: Vec<String>,
    /// Why they are left at the API although they could be handed back: the service was stopped
    /// when it was deleted, and with the service the stop is gone that would say so.
    keep: Option<&'static str>,
}

/// Reads what it takes to hand a connection back, with the settings and the secret that are
/// stored now. `None` where the service names no address for that.
async fn held(app: &App, svc: &Service, row: &ConnectionRow) -> Back {
    let set = settings(svc.identity.as_ref()).filter(|set| !set.revocation_url.is_empty())?;
    let Some((secret, bound)) = crate::registry::stored_secret(app, &svc.id).await.ok().flatten() else {
        return Some(Err("the service's client secret could not be read, so the tokens were not handed back".into()));
    };
    let ctx = context(&svc.id, set.sealed_for(&bound), set.token_url, &row.owner);
    let mut tokens = vec![];
    // The refresh token first: most servers end the whole grant with it.
    for sealed in [&row.refresh, &row.access] {
        if sealed.is_empty() {
            continue;
        }
        match app.keys.open(&ctx, sealed) {
            Ok(token) => tokens.push(String::from_utf8_lossy(&token).into_owned()),
            Err(_) => return Some(Err("the tokens were stored for another address, so they were not handed back".into())),
        }
    }
    Some(Ok(Held { provider: set.provider(&secret), tokens, keep: None }))
}

/// Hands tokens back to the API's authorization server (RFC 7009).
async fn hand_back(app: &App, held: &Held) -> Result<(), String> {
    for token in &held.tokens {
        // In the words of handing back. The error's own words are about a sign-in.
        codeflow::revoke(&app.egress, &held.provider, token).await.map_err(|e| match e {
            FlowError::Exchange(said) => format!("the API's authorization server did not take the tokens back: {said}"),
            other => format!("the tokens were not handed back: {other}"),
        })?;
    }
    if held.tokens.is_empty() { Err("there was no token to hand back".into()) } else { Ok(()) }
}

/// Why tokens stay at the API's authorization server though the connection they came with is
/// gone here: something else here is still the same account there.
///
/// Many sign-in services keep one grant for an account and a client. Taking one sign-in's tokens
/// back ends other sign-ins of that account as well: Keycloak 26.4 does so for two sign-ins from
/// one browser that carry no offline token, and others do it for every sign-in of the account. A
/// person who connects the same account again would lose the connection they just made. So tokens
/// are handed back only while nothing else that the gateway holds is that account at that client:
/// no connection at this service, none at another service with the same token address and client,
/// and no sign-in for the reading account that waits to be confirmed.
const STOPPED: &str = "the service was stopped, and the gateway sends nothing to a stopped service's API or to where people sign in \
                       for it. The tokens stay valid there until they run out, or until they are ended at the API itself";
const SAME_ACCOUNT: &str =
    "the same account is still connected here, and taking these tokens back could end that connection at the API too";
const CANNOT_TELL: &str = "the tokens do not say which account they are for, so the gateway cannot tell whether the new sign-in is \
                           the same account, and taking these tokens back could end it";

async fn still_in_use(app: &App, row: &ConnectionRow, at: &Provider) -> Option<&'static str> {
    if row.account_key.is_empty() {
        return None;
    }
    let unread = "the gateway could not read whether the same account is still connected here";
    let (Ok(same), Ok(services)) =
        (app.db.services_with_account(&row.account_key, &row.id).await, app.db.list::<Service>(Table::Services).await)
    else {
        tracing::error!("cannot read which connections are the same account");
        return Some(unread);
    };
    // A grant is for an account and a client at one authorization server: this service, and every
    // other one that signs people in there as the same client. The same id at another
    // authorization server, or for another client, is another grant.
    let one_client = |s: &Service| {
        s.id == row.service
            || settings(s.identity.as_ref())
                .is_some_and(|set| same_address(set.token_url, &at.token_endpoint) && set.client_id == at.client_id)
    };
    for svc in services.iter().filter(|s| one_client(s)) {
        if same.contains(&svc.id) {
            return Some(SAME_ACCOUNT);
        }
        match app.db.watch(&svc.id).await {
            Ok(watch) if watch.reader_waits.as_ref().is_some_and(|w| w.id != row.id && w.account_key == row.account_key) => {
                return Some(SAME_ACCOUNT);
            }
            Ok(_) => {}
            Err(_) => return Some(unread),
        }
    }
    None
}

/// A connection that a new sign-in of the same owner took the place of. Its tokens are handed
/// back where the two are known to be different accounts, and nothing else here is the old one.
/// Where a token does not say which account it is for, the new sign-in may be the same account:
/// then the old tokens are left, since taking them back could end the new ones.
async fn replaced(app: &App, svc: &Service, old: &ConnectionRow, new_account: &str, by: &str) {
    match held(app, svc, old).await {
        None => {}
        Some(Ok(_)) if old.account_key.is_empty() || new_account.is_empty() => {
            noted(app, old, by, &svc.slug, Returned::Kept(CANNOT_TELL)).await;
        }
        Some(back) => returned(app, old, by, &svc.slug, back).await,
    }
}

/// Ends a connection. Its tokens leave the database together with the record of why, and after
/// that they are handed back to the API's authorization server where the service names an address
/// for that. `true` for the one caller that ended it.
pub async fn end(app: &App, row: &ConnectionRow, by: &str, why: &str) -> bool {
    let service = app.db.get::<Service>(Table::Services, &row.service).await.ok().flatten();
    let back = match &service {
        Some(svc) => held(app, svc, row).await,
        None => None,
    };
    let slug = service.as_ref().map_or(row.service.as_str(), |s| s.slug.as_str());
    if !remove(app, row, by, why, slug).await {
        return false;
    }
    if let Some(back) = back {
        returned(app, row, by, slug, back).await;
    }
    true
}

/// Takes a connection out of the database together with the record of why. `false` where another
/// request ended it first, or where the record could not be written: then it stays.
async fn remove(app: &App, row: &ConnectionRow, by: &str, why: &str, slug: &str) -> bool {
    let ended = Event {
        kind: "admin",
        actor: by.into(),
        action: "connection.end".into(),
        target: slug.into(),
        outcome: "ok".into(),
        detail: json!({ "connection": row.id, "owner": shown(app, &row.owner), "made_by": row.made_by, "reason": why }),
    };
    let Ok(slot) = app.audit.reserve().await else {
        tracing::error!("the audit log takes no record, so a connection was not ended");
        return false;
    };
    let stored = slot.fill_with(ended, Together::ConnectionEnd { id: row.id.clone() });
    match tokio::time::timeout(Duration::from_secs(10), stored).await {
        Ok(Ok(Stored::Yes)) => true,
        Ok(Ok(Stored::NoLonger)) => false,
        _ => {
            tracing::error!("cannot store the end of a connection with its audit record");
            false
        }
    }
}

/// Hands an ended connection's tokens back and records whether the API took them. This comes
/// after the connection is gone here: whatever the authorization server answers, the gateway no
/// longer has the tokens.
async fn returned(app: &App, row: &ConnectionRow, by: &str, slug: &str, back: Result<Held, String>) {
    // A service is stopped because its API or its credential is in doubt. Handing tokens back
    // sends them, and the client secret, to the address the service names for that. So nothing is
    // handed back while the stop holds, and the record says that the tokens are still valid there.
    let what = match back {
        _ if app.service_stopped(&row.service) => Returned::Kept(STOPPED),
        Ok(Held { keep: Some(why), .. }) => Returned::Kept(why),
        Ok(held) => match still_in_use(app, row, &held.provider).await {
            Some(why) => Returned::Kept(why),
            None => match hand_back(app, &held).await {
                Ok(()) => Returned::Taken,
                Err(e) => Returned::Failed(e),
            },
        },
        Err(e) => Returned::Failed(e),
    };
    noted(app, row, by, slug, what).await;
}

/// What became of a connection's tokens at the API's authorization server.
enum Returned {
    /// The server took them back.
    Taken,
    /// It did not, or it could not be asked.
    Failed(String),
    /// They were left on purpose, and why.
    Kept(&'static str),
}

/// Records what became of the tokens of a connection that is gone here.
async fn noted(app: &App, row: &ConnectionRow, by: &str, slug: &str, what: Returned) {
    let stopped = matches!(what, Returned::Kept(STOPPED));
    let (outcome, reason) = match what {
        Returned::Taken => ("ok", None),
        Returned::Failed(e) => ("failed", Some(e)),
        Returned::Kept(why) => ("kept", Some(why.to_string())),
    };
    let mut detail = json!({ "connection": row.id, "owner": shown(app, &row.owner), "reason": reason });
    if stopped {
        // As a call's record says it, so that one search finds everything a stop held back.
        detail["stopped"] = "service".into();
    }
    let e =
        Event { kind: "admin", actor: by.into(), action: "connection.revoke".into(), target: slug.into(), outcome: outcome.into(), detail };
    if let Err(e) = app.audit.record(e).await {
        tracing::error!(error = %e, "cannot write the audit record of a revocation");
    }
}

/// A service's connections, each with what it takes to hand it back, read while the settings and
/// the secret they were made with are still stored. Whoever is about to replace those settings or
/// delete the service reads this first and ends the connections with it afterwards: by then the
/// gateway could no longer open the tokens, and the API would keep honouring them.
pub struct Leaving {
    slug: String,
    rows: Vec<(ConnectionRow, Back)>,
    /// A sign-in for the reading account that nobody confirmed. The change takes it out of the
    /// watch, or the service goes with its watch; its tokens are handed back like the others.
    waits: Option<(Service, ReaderWaits, Back)>,
}

/// What it takes to hand a connection's tokens back, or why that cannot be done, where the API
/// has an address for it.
type Back = Option<Result<Held, String>>;

pub async fn leaving(app: &App, svc: &Service) -> Leaving {
    let mut rows = vec![];
    for row in app.db.connections(Some(&svc.id)).await.unwrap_or_default() {
        let back = held(app, svc, &row).await;
        rows.push((row, back));
    }
    let waits = match app.db.watch(&svc.id).await.ok().and_then(|w| w.reader_waits) {
        Some(w) => {
            let back = held(app, svc, &as_connection(&w, &svc.id)).await;
            Some((svc.clone(), w, back))
        }
        None => None,
    };
    Leaving { slug: svc.slug.clone(), rows, waits }
}

impl Leaving {
    /// For a service that was stopped when it was deleted. The stop went with the service, and its
    /// rule holds for what the service leaves behind: nothing is handed back.
    pub fn of_stopped_service(mut self, stopped: bool) -> Self {
        if stopped {
            let kept = |back: &mut Back| {
                if let Some(Ok(held)) = back {
                    held.keep = Some(STOPPED);
                }
            };
            self.rows.iter_mut().for_each(|(_, back)| kept(back));
            if let Some((_, _, back)) = &mut self.waits {
                kept(back);
            }
        }
        self
    }

    /// Ends every connection that was read, now that the change is made. They leave the database
    /// before this returns. Handing the tokens back goes on after it, one connection after the
    /// other, so that a service with many connections does not hold the request that changed it.
    pub async fn end(self, app: &App, by: &str, why: &str) {
        let mut hand = vec![];
        for (row, back) in self.rows {
            if remove(app, &row, by, why, &self.slug).await
                && let Some(back) = back
            {
                hand.push((row, back));
            }
        }
        // Only what the change really took away: one that somebody signed in to since is another.
        let gone = match self.waits {
            Some((svc, w, back)) => {
                let still = app.db.watch(&svc.id).await.ok().and_then(|x| x.reader_waits).is_some_and(|now| now.id == w.id);
                (!still).then_some((svc, w, back))
            }
            None => None,
        };
        if hand.is_empty() && gone.is_none() {
            return;
        }
        let (app, by, slug, why) = (app.clone(), by.to_string(), self.slug, why.to_string());
        tokio::spawn(async move {
            for (row, back) in hand {
                returned(&app, &row, &by, &slug, back).await;
            }
            if let Some((svc, w, back)) = gone {
                let_go(&app, &svc, &w, back, &by, &why).await;
            }
        });
    }
}

/// Ends what nobody uses any more: connections that were not used for the number of days the
/// gateway is set to, and those of a service that is gone or no longer connects accounts.
pub async fn sweep(app: &App) {
    let days = i64::from(app.config.connection_idle_days);
    if days > 0 {
        match app.db.connections_unused_since(now() - days * 86_400).await {
            Ok(rows) => {
                // Not at a stopped service: its tokens could not be handed back now. It ends once
                // the service is started again, and then the API is told.
                for row in rows.iter().filter(|row| !app.service_stopped(&row.service)) {
                    end(app, row, "gateway", &format!("it was not used for {days} days")).await;
                }
            }
            Err(e) => tracing::warn!(error = %e, "cannot look for connections that nobody uses"),
        }
    }
    let (Ok(rows), Ok(services)) = (app.db.connections(None).await, app.db.list::<Service>(Table::Services).await) else { return };
    for row in rows {
        if !services.iter().any(|s| s.id == row.service && settings(s.identity.as_ref()).is_some()) {
            end(app, &row, "gateway", "the service is gone, or it no longer lets people connect an account").await;
        }
    }
    // A sign-in for the reading account that the one who signed in never confirmed.
    let Ok(watches) = app.db.watches().await else { return };
    for (id, watch) in watches {
        let (Some(old), Some(svc)) = (watch.reader_waits.filter(|w| !unconfirmed(w)), services.iter().find(|s| s.id == id)) else {
            continue;
        };
        let back = held(app, svc, &as_connection(&old, &svc.id)).await;
        let taken = app.db.modify_watch(&svc.id, |w| w.reader_waits.take_if(|w| w.id == old.id).is_some()).await;
        if taken.is_ok_and(|w| w.reader_waits.is_none()) {
            let_go(app, svc, &old, back, "gateway", "nobody confirmed it within an hour").await;
        }
    }
}

/// Ends every connection at one service without handing anything back: for those that were made
/// in the moment between reading a service's connections (`leaving`) and the change to it. The
/// settings they were made with are the ones that were just replaced.
pub async fn end_all(app: &App, service_id: &str, by: &str, why: &str) {
    let Ok(rows) = app.db.connections(Some(service_id)).await else { return };
    let service = app.db.get::<Service>(Table::Services, service_id).await.ok().flatten();
    let slug = service.as_ref().map_or(service_id, |s| s.slug.as_str());
    for row in rows {
        remove(app, &row, by, why, slug).await;
    }
}

// ---------- The console's side ----------

fn unauthorized(m: &str) -> ApiError {
    ApiError(StatusCode::UNAUTHORIZED, m.into())
}

fn forbidden(m: &str) -> ApiError {
    ApiError(StatusCode::FORBIDDEN, m.into())
}

/// The person a request comes from. Connections are a person's, so a sign-in with an operator token does not do.
async fn person(app: &App, method: &Method, headers: &HeaderMap) -> Result<Identity, ApiError> {
    crate::signin::member(app, method, headers)
        .await?
        .ok_or_else(|| unauthorized("Connecting an account needs you to be signed in through your identity provider."))
}

fn set_cookie(value: &str, seconds: i64) -> HeaderValue {
    HeaderValue::from_str(&format!("{PENDING}={value}; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age={seconds}"))
        .expect("cookie values are base64")
}

fn cookie(headers: &HeaderMap) -> Option<&str> {
    headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(';'))
        .find_map(|c| c.trim().strip_prefix(PENDING)?.strip_prefix('='))
        .filter(|v| !v.is_empty())
}

/// The address that the gateway's client has to be registered with at the API's authorization server.
pub fn redirect_uri(app: &App, slug: &str) -> String {
    format!("{}/api/connections/callback/{slug}", app.config.public_url().trim_end_matches('/'))
}

async fn service_by_slug(app: &App, slug: &str) -> Result<Service, ApiError> {
    let all: Vec<Service> = app.db.list(Table::Services).await?;
    all.into_iter().find(|s| s.slug == slug && settings(s.identity.as_ref()).is_some()).ok_or_else(|| missing("service"))
}

/// The same for connecting an account, which needs a service that a reviewer approved.
async fn service_to_connect(app: &App, slug: &str) -> Result<Service, ApiError> {
    let svc = service_by_slug(app, slug).await?;
    if !connects(&svc) {
        return Err(conflict("No revision of this service is approved and live yet, so nobody can connect an account at it."));
    }
    Ok(svc)
}

async fn record(app: &App, actor: &str, action: &str, target: &str, outcome: &str, detail: Value) {
    let e = Event { kind: "admin", actor: actor.into(), action: action.into(), target: target.into(), outcome: outcome.into(), detail };
    if let Err(e) = app.audit.record(e).await {
        tracing::error!(error = %e, action, "cannot write an audit record about a connection");
    }
}

/// What the API's authorization server calls the account, read from a token it issued, where the
/// token is one that can be read and says so. It is shown to people beside the account's subject
/// and decides nothing. Text from outside: no invisible or control characters, and not long.
fn account_name(token: &str) -> Option<String> {
    let payload = token.split('.').nth(1)?;
    let bytes = base64::Engine::decode(&base64::engine::general_purpose::URL_SAFE_NO_PAD, payload.trim_end_matches('=')).ok()?;
    let claims: Value = serde_json::from_slice(&bytes).ok()?;
    ["preferred_username", "email", "upn", "login", "username", "name"].iter().find_map(|claim| {
        let name = crate::signin::shown(claims[*claim].as_str()?, 120);
        (!name.is_empty()).then_some(name)
    })
}

/// The scope that a token answer names, as it is stored and shown: its words with one space
/// between them, cleaned like every text from outside that a page shows, and not long.
fn scope_shown(scope: &str) -> String {
    crate::signin::shown(&scope.split_whitespace().collect::<Vec<_>>().join(" "), 500)
}

fn row_json(app: &App, row: &ConnectionRow, services: &[Service]) -> Value {
    let svc = services.iter().find(|s| s.id == row.service);
    json!({
        "id": row.id,
        "service": svc.map(|s| s.slug.as_str()),
        "service_name": svc.map(|s| s.name.as_str()),
        "owner": shown(app, &row.owner),
        "agent": row.owner.strip_prefix("agent:"),
        "reader": row.owner == READER,
        "made_by": row.made_by,
        "account": row.upstream_subject,
        "account_name": row.account_name,
        "scope": row.scope,
        "since": at(row.created_at),
        "used": at(row.used_at),
        "renews": !row.refresh.is_empty(),
    })
}

#[derive(Deserialize)]
struct Mine {
    /// The service that a connect address names. It is shown also where nothing is connected yet.
    #[serde(default)]
    service: String,
}

/// The signed-in person's own connections, and the services they could connect an account at.
///
/// An operator sees every such service. A person without a role sees the ones they are connected
/// at, and the one that the address they came with names.
async fn mine(State(app): State<App>, headers: HeaderMap, Query(q): Query<Mine>) -> Api {
    let who = person(&app, &Method::GET, &headers).await?;
    let owner = person_owner(&who.issuer, &who.subject);
    let rows = app.db.connections_of(&owner).await?;
    let all: Vec<Service> = app.db.list(Table::Services).await?;
    let services: Vec<Value> = all
        .iter()
        .filter(|s| settings(s.identity.as_ref()).is_some())
        .filter_map(|s| {
            let row = rows.iter().find(|r| r.service == s.id);
            // A service that nobody approved is not offered. A connection that is there is always shown.
            if row.is_none() && (!connects(s) || (who.roles.is_empty() && s.slug != q.service)) {
                return None;
            }
            let mut v = json!({ "service": s.slug, "service_name": s.name, "connected": row.is_some() });
            if app.service_stopped(&s.id) {
                // Nothing can be connected, and ending a connection leaves its tokens at the API.
                v["stopped"] = true.into();
            }
            if let Some(r) = row {
                for (k, x) in row_json(&app, r, &all).as_object().into_iter().flatten() {
                    v[k] = x.clone();
                }
            }
            Some(v)
        })
        .collect();
    Ok(Json(json!({ "label": who.label, "for": made_for(&app, &owner), "services": services })))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Start {
    /// The service's identifier.
    service: String,
    /// What a connect address carried to say for whom it was made. Empty from the page itself.
    #[serde(default, rename = "for")]
    made_for: String,
    /// An agent, by id or identifier, where an administrator connects an account for the agent itself.
    #[serde(default)]
    agent: String,
    /// An administrator connects the reading account of an upstream MCP server where people sign in.
    #[serde(default)]
    reader: bool,
    /// The one who connects was told that the server signed them in as the reading account, and
    /// says that this is the account they mean. Without it such a sign-in connects nothing.
    #[serde(default)]
    same_as_reader: bool,
    /// The one who connects means another account than the one their browser is signed in as at
    /// the API, so the API is asked to show its sign-in page.
    #[serde(default)]
    another_account: bool,
}

/// Begins a connection: answers the address of the API's authorization server, and gives the
/// browser a sealed note of what was asked, so that the answer is taken only from this browser,
/// for this person and for this service.
async fn start(State(app): State<App>, headers: HeaderMap, Json(b): Json<Start>) -> Api<Response> {
    let who = person(&app, &Method::POST, &headers).await?;
    let svc = if b.reader {
        if !who.roles.contains(&Role::Admin) {
            return Err(forbidden("Connecting the reading account needs the admin role."));
        }
        if !b.agent.is_empty() {
            return Err(bad("A connection is the reading account's or an agent's, not both."));
        }
        if b.same_as_reader || b.another_account {
            return Err(bad(
                "`same_as_reader` and `another_account` are for a person's or an agent's connection, not for the reading account's.",
            ));
        }
        // Before any revision: the tools that a reviewer looks at are read with this account.
        let svc = service_by_slug(&app, &b.service).await?;
        if !reads(&svc) {
            return Err(bad("A reading account is for an upstream MCP server where people sign in. This service is not one."));
        }
        svc
    } else {
        if b.same_as_reader && b.another_account {
            return Err(bad("Either the reading account's own account is meant, or another one, not both."));
        }
        service_to_connect(&app, &b.service).await?
    };
    let set = settings(svc.identity.as_ref()).expect("found by its setting");
    // A service is stopped because its API or its credential is in doubt. A sign-in sends the
    // person to the address the service names, and afterwards the client secret and the person's
    // code to its token address. Nobody is sent there while the stop holds.
    if app.service_stopped(&svc.id) {
        return Err(conflict(stopped_words(&svc.name)));
    }
    // The server's metadata names other sign-in addresses than the ones a reviewer approved. Until
    // a reviewer has decided, nobody new is sent to either. Connections that exist go on renewing.
    if set.for_mcp() && app.db.watch(&svc.id).await?.sign_in.is_some_and(|moved| moved.kept_by.is_none()) {
        return Err(conflict(
            "The MCP server now names other addresses to sign in at than the ones this service was approved with. \
             Nobody new is signed in until a reviewer has decided which addresses hold. Ask a reviewer to look at the service's page.",
        ));
    }
    // Somebody stored another setting for this service, and a second person has not looked at it
    // yet. Until that is decided nobody new is sent anywhere: a connection made now would end
    // with the approval. Connections that exist go on. A change that can no longer be put in
    // effect holds nobody back.
    let bound = app.db.secret_stored(&svc.id).await?.map(|(o, _)| o);
    if let Some(waits) = app.db.watch(&svc.id).await?.credential_change.filter(|c| c.fits(&svc, bound.as_deref())) {
        let what = match waits.identity.as_ref().map(UpstreamIdentity::mode) {
            Some("token_exchange") => {
                "Somebody stored a setting that takes token exchange in place of people's own sign-in for this service"
            }
            Some(_) => "Somebody changed where people sign in for this service",
            None => "Somebody stored a setting under which nobody signs in for this service any more",
        };
        return Err(conflict(format!(
            "{what}, and a second person has to approve that first. \
             Nobody new is signed in until it is decided. Ask a reviewer to look at the service's page."
        )));
    }
    let mine = person_owner(&who.issuer, &who.subject);
    let (owner, back) = if b.reader {
        (READER.to_string(), String::new())
    } else if b.agent.is_empty() {
        // An address that was made for somebody else's call connects nothing here. Whoever opens it
        // would connect their own account, which would not help that call and is not what they were told.
        if !b.made_for.is_empty() && b.made_for != made_for(&app, &mine) {
            record(
                &app,
                &who.label,
                "connection.refuse",
                &svc.slug,
                "denied",
                json!({ "reason": "the address was made for another person's call" }),
            )
            .await;
            return Err(forbidden(
                "This address was made for another person's call, so nothing was connected. \
                 To connect your own account, open My connections in the console.",
            ));
        }
        (mine, String::new())
    } else {
        if !who.roles.contains(&Role::Admin) {
            return Err(forbidden("Connecting an account for an agent needs the admin role."));
        }
        let snap = app.snap();
        let agent = snap.consumers.values().find(|c| c.id == b.agent || c.slug == b.agent).ok_or_else(|| missing("agent"))?;
        (agent_owner(&agent.id), agent.slug.clone())
    };
    let Some((secret, bound)) = crate::registry::stored_secret(&app, &svc.id).await? else {
        return Err(bad("This service's client secret has not been stored yet, so nobody can connect an account."));
    };
    let mut asked = set.asked_for();
    if b.reader || b.another_account {
        // The administrator's browser may be signed in at the server as themselves. The reading
        // account is another one, so the server is asked to have them sign in, whoever is signed in there.
        // The same is asked for whoever got an account that they did not mean.
        asked.push(("prompt", "login"));
    }
    let (url, pending) = codeflow::start(&set.provider(&secret), &redirect_uri(&app, &svc.slug), &asked)
        .map_err(|_| bad("This service's authorization address cannot be used. An administrator has to correct it."))?;
    let remembered = json!({
        "flow": pending, "service": svc.id, "mark": set.mark(&bound), "owner": owner, "agent": back, "reader": b.reader,
        "same_as_reader": b.same_as_reader, "issuer": who.issuer, "subject": who.subject,
    });
    let mut r = Json(json!({ "url": url })).into_response();
    r.headers_mut()
        .append(header::SET_COOKIE, set_cookie(&app.keys.seal("connect", remembered.to_string().as_bytes()), codeflow::PENDING_SECONDS));
    r.headers_mut().insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    Ok(r)
}

/// What a person is told who wants to connect an account at a stopped service.
fn stopped_words(service: &str) -> String {
    format!(
        "{service} is stopped, so the gateway sends nothing to its API or to where people sign in for it, and nobody can connect an \
         account there. An administrator starts the service again on its page, and then you can connect."
    )
}

/// The page a connection was started from.
enum From {
    /// A person's own connections.
    Mine,
    /// An agent's page, by the agent's identifier.
    Agent(String),
    /// A service's page, by the service's id: the reading account is connected there.
    Service(String),
}

/// Back to the console with a word that the page turns into a sentence.
fn back(slug: &str, from: &From, word: &str) -> Response {
    let location = match from {
        From::Mine => format!("/#/connections?service={slug}&result={word}"),
        From::Agent(agent) => format!("/#/agents/{agent}?service={slug}&result={word}"),
        From::Service(id) => format!("/#/services/{id}?reading={word}"),
    };
    let mut r = StatusCode::SEE_OTHER.into_response();
    r.headers_mut().insert(header::LOCATION, HeaderValue::from_str(&location).unwrap_or(HeaderValue::from_static("/")));
    r.headers_mut().insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    r.headers_mut().append(header::SET_COOKIE, set_cookie("", 0));
    r
}

/// Takes the browser back from the API's authorization server and, when everything holds, stores the connection.
async fn callback(
    State(app): State<App>,
    Path(slug): Path<String>,
    headers: HeaderMap,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    // The path is text from outside until a remembered flow names the same service.
    let safe: String = slug.chars().filter(|c| c.is_ascii_alphanumeric() || *c == '-').take(40).collect();
    // A refusal before anybody is known goes to the log and the failure count, and not to the audit
    // log: this address is open to everyone, and nobody may fill the audit log through it.
    let quiet = |reason: &str| {
        app.metrics.auth_failures.with_label_values(&["connect"]).inc();
        tracing::warn!(reason, "an answer to a connection was refused");
    };
    let remembered = cookie(&headers)
        .and_then(|sealed| app.keys.open("connect", sealed).ok())
        .and_then(|raw| serde_json::from_slice::<Value>(&raw).ok());
    let Some(v) = remembered else {
        quiet("this browser has no connection under way");
        return back(&safe, &From::Mine, "expired");
    };
    let text = |k: &str| v[k].as_str().unwrap_or_default().to_string();
    let reading = v["reader"].as_bool() == Some(true);
    let from = match (reading, text("agent")) {
        (true, _) => From::Service(text("service").chars().filter(|c| c.is_ascii_alphanumeric() || *c == '_').take(60).collect()),
        (false, agent) if agent.is_empty() => From::Mine,
        (false, agent) => From::Agent(agent),
    };
    let Some(pending) = serde_json::from_value::<Pending>(v["flow"].clone()).ok().filter(|p| p.until >= now()) else {
        quiet("the answer came later than ten minutes after the question");
        return back(&safe, &from, "expired");
    };
    // The one who is signed in now has to be the one who asked. Otherwise an account would be
    // connected for a person who did not choose it.
    let who = match crate::signin::member(&app, &Method::GET, &headers).await {
        Ok(Some(who)) => who,
        _ => {
            quiet("nobody is signed in at the browser that came back");
            return back(&safe, &from, "signed-out");
        }
    };
    let refuse = |reason: String| {
        let (app, label, slug) = (app.clone(), who.label.clone(), safe.clone());
        async move { record(&app, &label, "connection.refuse", &slug, "denied", json!({ "reason": reason })).await }
    };
    if who.issuer != text("issuer") || who.subject != text("subject") {
        refuse("another person is signed in than the one who started the connection".into()).await;
        return back(&safe, &from, "other-person");
    }
    let owner = text("owner");
    if !matches!(from, From::Mine) && !who.roles.contains(&Role::Admin) {
        refuse("connecting an account for an agent or as the reading account needs the admin role".into()).await;
        return back(&safe, &from, "refused");
    }
    if reading != (owner == READER) {
        refuse("the remembered connection does not say whose it is".into()).await;
        return back(&safe, &from, "refused");
    }
    let svc = match app.db.get::<Service>(Table::Services, &text("service")).await {
        Ok(Some(s)) if s.slug == slug => s,
        Ok(Some(_)) => {
            refuse("the answer arrived at the address of another service than the one that was asked".into()).await;
            return back(&safe, &from, "refused");
        }
        _ => return back(&safe, &from, "changed"),
    };
    let secret = crate::registry::stored_secret(&app, &svc.id).await.ok().flatten();
    let (Some(set), Some((secret, bound))) = (settings(svc.identity.as_ref()), secret) else { return back(&safe, &from, "changed") };
    if set.mark(&bound) != text("mark") {
        refuse("the service's settings changed while the person was away".into()).await;
        return back(&safe, &from, "changed");
    }
    if reading && !set.for_mcp() {
        return back(&safe, &from, "changed");
    }
    // The service was stopped while the person was at the API's sign-in. Finishing would send the
    // client secret and the person's code to the token address, so it is not finished.
    if app.service_stopped(&svc.id) {
        refuse("the service was stopped before the sign-in came back, so nothing was sent to its token address".into()).await;
        return back(&safe, &from, "stopped");
    }
    // RFC 9207: a server that says it names itself in every answer is taken at its word.
    if set.iss_required && q.get("iss").is_none_or(|iss| iss.is_empty()) {
        refuse("the authorization server did not name itself in its answer, and its own metadata says that it always does".into()).await;
        return back(&safe, &from, "issuer");
    }
    let tokens = match codeflow::finish(&app.oidc, &app.egress, &set.provider(&secret), &pending, &q, &set.asked_for()).await {
        Ok(t) if !t.access_token.is_empty() => t,
        Ok(_) => {
            refuse("the authorization server answered without a token".into()).await;
            return back(&safe, &from, "refused");
        }
        Err(e) => {
            let word = match &e {
                // The person said no there, or the server did: its own word for it is in the record.
                FlowError::Provider(_) => "declined",
                FlowError::Issuer => "issuer",
                FlowError::Exchange(m) if !m.starts_with("status 4") => "unreachable",
                _ => "refused",
            };
            refuse(e.to_string()).await;
            return back(&safe, &from, word);
        }
    };
    if tokens.token_type.as_deref().is_some_and(|t| !t.eq_ignore_ascii_case("bearer")) {
        refuse("the authorization server issued a token that is not a bearer token".into()).await;
        return back(&safe, &from, "refused");
    }
    let ctx = context(&svc.id, set.sealed_for(&bound), set.token_url, &owner);
    let at = now();
    let row = ConnectionRow {
        id: new_id("con"),
        service: svc.id.clone(),
        owner: owner.clone(),
        made_by: who.label.clone(),
        access: app.keys.seal(&ctx, tokens.access_token.as_bytes()),
        refresh: tokens.refresh_token.as_deref().map(|t| app.keys.seal(&ctx, t.as_bytes())).unwrap_or_default(),
        expires_at: tokens.expires_in.filter(|s| *s > 0).map_or(0, |s| at + s),
        // What the API's authorization server says about the account is text from outside, and pages show it:
        // the scope, the account's id and its name are cleaned by one rule before they are stored.
        scope: scope_shown(tokens.scope.as_deref().unwrap_or(set.scope)),
        upstream_subject: crate::upstream::subject_of(&tokens.access_token).unwrap_or_default(),
        account_name: tokens.id_token.as_deref().and_then(account_name).or_else(|| account_name(&tokens.access_token)).unwrap_or_default(),
        // Whether two connections are one account is told by the id as it came, whole, and never by what is shown.
        account_key: crate::upstream::raw_subject(&tokens.access_token)
            .map(|s| app.keys.digest(&format!("account|{s}")))
            .unwrap_or_default(),
        created_at: at,
        used_at: at,
        renewing_until: 0,
    };
    if reading {
        // Not a connection yet. The one who signed in is shown the account's name first, and says
        // whether this is the reading account. Until then nothing is read with it.
        return match hold(&app, &svc, row, &who.label).await {
            Ok(()) => back(&safe, &from, "confirm"),
            Err(e) => {
                tracing::error!(error = %e, "cannot keep a sign-in for the reading account, so it was let go of");
                back(&safe, &from, "unreachable")
            }
        };
    }
    // The mirror of the reading account's confirmation. A browser in which somebody signed in as
    // the reading account is still signed in as it at the server, and the server gives that
    // account again without a question. Nobody's calls run as the reading account by accident:
    // the one who connects is told which account it is, and it is taken once they said so.
    let mirror = match as_reading_account(&app, &svc, &row.account_key).await {
        Ok(word) => word,
        Err(e) => {
            tracing::error!(error = %e, "cannot read the reading account, so no account was connected");
            return back(&safe, &from, "unreachable");
        }
    };
    if let Some(word) = mirror.filter(|_| v["same_as_reader"].as_bool() != Some(true)) {
        let detail = json!({
            "sign_in": row.id, "owner": shown(&app, &owner), "account": row.upstream_subject, "confirmed_as_reading_account": word == IS_READER,
            "reason": "the server signed them in as the account that this service's tools are read with, and whoever connects has not said that it is the account they mean",
        });
        record(&app, &who.label, "connection.reading_account", &svc.slug, "confirmation_needed", detail).await;
        // Nothing was stored. What the server gave is let go of: it stays valid there while the
        // reading account is that account, and the gateway has no copy.
        if let Some(back) = held(&app, &svc, &row).await {
            returned(&app, &row, &who.label, &svc.slug, back).await;
        }
        return back(&safe, &from, word);
    }
    // What this owner had at the service before is replaced, and handed back afterwards.
    let before = app.db.connection(&svc.id, &owner).await.ok().flatten();
    let mut detail = json!({
        "connection": row.id, "owner": shown(&app, &owner), "account": row.upstream_subject, "scope": row.scope,
        "renews": !row.refresh.is_empty(), "replaces": before.as_ref().map(|b| b.id.as_str()),
    });
    if mirror.is_some() {
        // Said by the one who connects, after the page told them which account it is.
        detail["same_as_reading_account"] = true.into();
        detail["confirmed"] = true.into();
    }
    let connected = Event {
        kind: "admin",
        actor: who.label.clone(),
        action: "connection.create".into(),
        target: svc.slug.clone(),
        outcome: "ok".into(),
        detail,
    };
    let Ok(slot) = app.audit.reserve().await else {
        tracing::error!("the audit log takes no record, so no account was connected");
        return back(&safe, &from, "unreachable");
    };
    let account = row.account_key.clone();
    let stored = slot.fill_with(connected, Together::Connection(Box::new(row)));
    if !matches!(tokio::time::timeout(Duration::from_secs(10), stored).await, Ok(Ok(Stored::Yes))) {
        tracing::error!("cannot store a connection with its audit record, so no account was connected");
        return back(&safe, &from, "unreachable");
    }
    if let Some(old) = before {
        replaced(&app, &svc, &old, &account, &who.label).await;
    }
    back(&safe, &from, "connected")
}

// ---------- The reading account is confirmed before it is used ----------

/// Keeps a sign-in for the reading account until the one who signed in has confirmed the account.
/// One waits at a time: an earlier one that nobody confirmed is let go of.
async fn hold(app: &App, svc: &Service, row: ConnectionRow, by: &str) -> anyhow::Result<()> {
    let waits = ReaderWaits {
        id: row.id,
        access: row.access,
        refresh: row.refresh,
        expires_at: row.expires_at,
        scope: row.scope,
        account: row.upstream_subject,
        account_name: row.account_name,
        account_key: row.account_key,
        by: by.into(),
        at: row.created_at,
    };
    let mut replaced = None;
    app.db
        .modify_watch(&svc.id, |w| {
            replaced = w.reader_waits.replace(waits.clone());
            true
        })
        .await?;
    let signed_in = Event {
        kind: "admin",
        actor: by.into(),
        action: "reading_account.signed_in".into(),
        target: svc.slug.clone(),
        outcome: "ok".into(),
        detail: json!({ "mark": waits.id, "account": waits.account, "scope": waits.scope, "renews": !waits.refresh.is_empty(),
            "replaces": replaced.as_ref().map(|r| r.id.as_str()) }),
    };
    if let Err(e) = app.audit.record(signed_in).await {
        // Without its record it does not wait either. What waited before it waits again.
        let mut undone = false;
        app.db
            .modify_watch(&svc.id, |w| {
                undone = w.reader_waits.as_ref().is_some_and(|r| r.id == waits.id);
                if undone {
                    w.reader_waits = replaced.clone();
                }
                undone
            })
            .await?;
        if undone {
            // Its tokens go back, unless what waits again, or the reading account itself, is that account.
            let row = as_connection(&waits, &svc.id);
            if let Some(back) = held(app, svc, &row).await {
                returned(app, &row, by, &svc.slug, back).await;
            }
        } else if let Some(old) = replaced {
            // Somebody signed in meanwhile, which let go of this one. The one before it is gone too.
            let back = held(app, svc, &as_connection(&old, &svc.id)).await;
            let_go(app, svc, &old, back, by, "the reading account was signed in to again before this one was confirmed").await;
        }
        return Err(e.into());
    }
    if let Some(old) = replaced {
        let back = held(app, svc, &as_connection(&old, &svc.id)).await;
        let_go(app, svc, &old, back, by, "the reading account was signed in to again before this one was confirmed").await;
    }
    Ok(())
}

/// Records that a sign-in for the reading account became nothing, and hands its tokens back to
/// the server's sign-in service where the service names an address for that. It is out of the
/// watch already when this is called.
async fn let_go(app: &App, svc: &Service, w: &ReaderWaits, back: Back, by: &str, why: &str) {
    let detail = json!({ "mark": w.id, "account": w.account, "signed_in_by": w.by, "signed_in_at": at(w.at), "reason": why });
    record(app, by, "reading_account.rejected", &svc.slug, "ok", detail).await;
    if let Some(back) = back {
        returned(app, &as_connection(w, &svc.id), by, &svc.slug, back).await;
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DecideReader {
    /// The `reading_account.waits.mark` that the decision is about.
    mark: String,
}

const NO_SUCH_SIGN_IN: &str = "No sign-in for the reading account waits under this mark. It may have been decided, replaced by another sign-in, or left for longer than an hour. Load the service again.";

/// The one who signed in for the reading account says that the account they were shown is the
/// reading account. From here on the gateway reads the server's tools with it: it becomes the
/// reading account's connection, in place of the one that was, and where the service has no
/// revision yet its tools are read and put up for review.
async fn confirm_reader(State(app): State<App>, op: Operator, Path(id): Path<String>, Json(b): Json<DecideReader>) -> Api {
    need(&op, Role::Admin)?;
    let svc = crate::admin::find_service(&app, &id).await?;
    let waits = app.db.watch(&svc.id).await?.reader_waits.filter(|w| w.id == b.mark && unconfirmed(w));
    let Some(seen) = waits else { return Err(conflict(NO_SUCH_SIGN_IN)) };
    // Whoever typed the password saw which account it was. Nobody else can say that for them.
    if !crate::auth::same_person(&seen.by, &op.label) {
        return Err(forbidden(
            "Only the person who signed in can confirm that the account is the reading account. \
             Another administrator can turn it down, or sign in for the reading account themselves.",
        ));
    }
    let secret = crate::registry::stored_secret(&app, &svc.id).await?;
    let (Some(set), Some((_, bound))) = (settings(svc.identity.as_ref()).filter(Settings::for_mcp), secret) else {
        return Err(conflict("This service no longer has a reading account to connect."));
    };
    // Taken out in one step, so that of a confirmation and a refusal at the same moment one holds.
    let mut taken = None;
    app.db
        .modify_watch(&svc.id, |w| {
            taken = w.reader_waits.take_if(|w| w.id == b.mark && unconfirmed(w));
            taken.is_some()
        })
        .await?;
    let Some(w) = taken else { return Err(conflict(NO_SUCH_SIGN_IN)) };
    let row = as_connection(&w, &svc.id);
    // Made under the setting that is stored now, or it is no connection at this service.
    let ctx = context(&svc.id, set.sealed_for(&bound), set.token_url, READER);
    if app.keys.open(&ctx, &row.access).is_err() {
        let_go(&app, &svc, &w, None, &op.label, "the sign-in setting changed after the sign-in").await;
        return Err(conflict(
            "The sign-in setting of this service changed after the sign-in, so the account was not taken. Connect the reading account again.",
        ));
    }
    let before = app.db.connection(&svc.id, READER).await?;
    let connected = Event {
        kind: "admin",
        actor: op.label.clone(),
        action: "connection.create".into(),
        target: svc.slug.clone(),
        outcome: "ok".into(),
        detail: json!({
            "connection": row.id, "owner": shown(&app, READER), "account": row.upstream_subject, "scope": row.scope,
            "renews": !row.refresh.is_empty(), "replaces": before.as_ref().map(|b| b.id.as_str()),
            "confirmed": true, "signed_in_at": at(w.at),
        }),
    };
    let stored = match app.audit.reserve().await {
        Ok(slot) => {
            let stored = slot.fill_with(connected, Together::Connection(Box::new(row)));
            matches!(tokio::time::timeout(Duration::from_secs(10), stored).await, Ok(Ok(Stored::Yes)))
        }
        Err(_) => false,
    };
    if !stored {
        // It waits again, unless somebody signed in meanwhile. Then that sign-in waits, and this
        // one can become nothing any more: its tokens go back like those of one that was replaced.
        tracing::error!("cannot store the reading account's connection with its audit record, so it still waits");
        let mut waits_again = false;
        app.db
            .modify_watch(&svc.id, |x| {
                waits_again = x.reader_waits.is_none();
                if waits_again {
                    x.reader_waits = Some(w.clone());
                }
                waits_again
            })
            .await?;
        if !waits_again {
            let back = held(&app, &svc, &as_connection(&w, &svc.id)).await;
            let_go(&app, &svc, &w, back, &op.label, "it could not be stored, and the reading account was signed in to again meanwhile")
                .await;
        }
        return Err(ApiError(
            StatusCode::SERVICE_UNAVAILABLE,
            "The audit log takes no record, so the reading account was not connected. Try again.".into(),
        ));
    }
    if let Some(old) = before.filter(|old| old.id != w.id) {
        replaced(&app, &svc, &old, &w.account_key, &op.label).await;
    }
    // The first reading of the server's tools, which a reviewer then looks at.
    let read = match crate::registry::first_read(&app, &svc, &op.label).await {
        Ok(r) => json!({ "ok": true, "revision": r.map(|r| r.number) }),
        Err(e) => {
            tracing::warn!(error = %e, service = %svc.slug, "the reading account is connected, and the tools could not be read with it");
            json!({ "ok": false })
        }
    };
    Ok(Json(json!({ "ok": true, "read": read })))
}

/// An administrator says that the account somebody signed in to is not the reading account.
/// Nothing was read with it, and its tokens are handed back.
async fn reject_reader(State(app): State<App>, op: Operator, Path(id): Path<String>, Json(b): Json<DecideReader>) -> Api {
    need(&op, Role::Admin)?;
    let svc = crate::admin::find_service(&app, &id).await?;
    // Read while it is still there: what it takes to hand the tokens back.
    let back = match app.db.watch(&svc.id).await?.reader_waits.filter(|w| w.id == b.mark) {
        Some(w) => held(&app, &svc, &as_connection(&w, &svc.id)).await,
        None => return Err(conflict(NO_SUCH_SIGN_IN)),
    };
    let mut taken = None;
    app.db
        .modify_watch(&svc.id, |w| {
            taken = w.reader_waits.take_if(|w| w.id == b.mark);
            taken.is_some()
        })
        .await?;
    let Some(w) = taken else { return Err(conflict(NO_SUCH_SIGN_IN)) };
    let_go(&app, &svc, &w, back, &op.label, "an administrator said that it is not the reading account").await;
    Ok(Json(json!({ "ok": true })))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct EndMine {
    service: String,
}

/// Ends the signed-in person's own connection at one service.
async fn end_mine(State(app): State<App>, headers: HeaderMap, Json(b): Json<EndMine>) -> Api {
    let who = person(&app, &Method::POST, &headers).await?;
    let all: Vec<Service> = app.db.list(Table::Services).await?;
    let svc = all.iter().find(|s| s.slug == b.service).ok_or_else(|| missing("connection"))?;
    let row = app.db.connection(&svc.id, &person_owner(&who.issuer, &who.subject)).await?.ok_or_else(|| missing("connection"))?;
    let ended = end(&app, &row, &who.label, "the person ended it").await;
    Ok(Json(json!({ "ended": ended })))
}

#[derive(Deserialize)]
struct Which {
    #[serde(default)]
    service: String,
}

/// Every connection, for operators: who is connected where, who made it and when it was last used. Never a token.
async fn list(State(app): State<App>, _op: Operator, Query(q): Query<Which>) -> Api {
    let all: Vec<Service> = app.db.list(Table::Services).await?;
    let only = if q.service.is_empty() {
        None
    } else {
        Some(all.iter().find(|s| s.slug == q.service || s.id == q.service).ok_or_else(|| missing("service"))?)
    };
    let rows = app.db.connections(only.map(|s| s.id.as_str())).await?;
    let connections: Vec<Value> = rows.iter().map(|r| row_json(&app, r, &all)).collect();
    Ok(Json(json!({ "connections": connections, "idle_days": app.config.connection_idle_days })))
}

/// An administrator ends anybody's connection.
async fn end_any(State(app): State<App>, op: Operator, Path(id): Path<String>) -> Api {
    need(&op, Role::Admin)?;
    let row = app.db.connection_by_id(&id).await?.ok_or_else(|| missing("connection"))?;
    let ended = end(&app, &row, &op.label, "an administrator ended it").await;
    Ok(Json(json!({ "ended": ended })))
}

pub fn router() -> Router<App> {
    Router::new()
        .route("/connections/mine", get(mine))
        .route("/connections/start", post(start))
        .route("/connections/callback/{slug}", get(callback))
        .route("/connections/end", post(end_mine))
        .route("/connections", get(list))
        .route("/connections/{id}/end", post(end_any))
        .route("/services/{id}/confirm-reading-account", post(confirm_reader))
        .route("/services/{id}/reject-reading-account", post(reject_reader))
}

/// The connections of one agent, for its page: the service, who connected the account and when.
pub async fn of_agent(app: &App, agent_id: &str) -> Vec<Value> {
    let (Ok(rows), Ok(all)) = (app.db.connections_of(&agent_owner(agent_id)).await, app.db.list::<Service>(Table::Services).await) else {
        return vec![];
    };
    rows.iter().map(|r| row_json(app, r, &all)).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_token_is_sealed_for_its_service_address_and_owner() {
        let sealed_for = context("svc_1", "https://api.example.com", "https://login.example.com/token", "user:https://idp#alice");
        for other in [
            context("svc_2", "https://api.example.com", "https://login.example.com/token", "user:https://idp#alice"),
            context("svc_1", "https://api.example.org", "https://login.example.com/token", "user:https://idp#alice"),
            context("svc_1", "https://api.example.com", "https://login.example.org/token", "user:https://idp#alice"),
            context("svc_1", "https://api.example.com", "https://login.example.com/token", "user:https://idp#bob"),
            context("svc_1", "https://api.example.com", "https://login.example.com/token", "agent:alice"),
        ] {
            assert_ne!(sealed_for, other);
        }
        // Parts that run into each other are still different parts: a subject may hold the character between them.
        assert_ne!(context("s", "o", "t|1:user:i#a", "b"), context("s", "o", "t", "user:i#a|1:b"));
        assert_ne!(context("s", "o", "t", "user:i#a|b"), context("s", "o", "t|user:i#a", "b"));
        assert_ne!(context("s|o", "", "t", "u"), context("s", "o", "t", "u"));
    }

    fn token(claims: Value) -> String {
        let part = |v: Value| base64::Engine::encode(&base64::engine::general_purpose::URL_SAFE_NO_PAD, v.to_string());
        format!("{}.{}.signature", part(json!({ "alg": "none" })), part(claims))
    }

    #[test]
    fn an_account_is_the_same_only_where_that_is_sure() {
        let account = |connection: &str, key: &str| Account { connection: connection.into(), key: key.into() };
        // The same connection is the same account, whether or not the API's token names it.
        assert!(account("con_1", "k").same(&account("con_1", "k")));
        assert!(account("con_1", "").same(&account("con_1", "")));
        // Another connection of the account that the token names is the same account.
        assert!(account("con_1", "k").same(&account("con_2", "k")));
        // Another account is not, and neither is a new connection where no token says whose it is.
        assert!(!account("con_1", "k").same(&account("con_2", "other")));
        assert!(!account("con_1", "").same(&account("con_2", "")));
        assert!(!account("con_1", "k").same(&account("con_2", "")));
        assert!(!account("con_1", "").same(&account("con_2", "k")));
        // Kept with a call, it holds nothing to read: an id of the gateway's own and a digest.
        assert_eq!(serde_json::to_value(account("con_1", "")).unwrap(), json!({ "connection": "con_1" }));
    }

    #[test]
    fn the_scope_is_stored_as_words_with_nothing_unseen() {
        assert_eq!(scope_shown(" a.read\n\tb.write  c "), "a.read b.write c");
        assert_eq!(scope_shown("\u{202e}a.read\u{200b} b\u{0007}.write\u{2028}\u{e0041}"), "a.read b.write");
        assert_eq!(scope_shown(&"s ".repeat(600)).chars().count(), 499);
        assert_eq!(scope_shown("\u{200b} \u{feff}"), "");
    }

    #[test]
    fn an_accounts_name_is_read_where_a_token_says_it_and_cleaned() {
        assert_eq!(account_name(&token(json!({ "sub": "1", "preferred_username": "erin" }))).as_deref(), Some("erin"));
        // A user name before an address, and an address before a display name.
        assert_eq!(
            account_name(&token(json!({ "name": "Erin E.", "email": "erin@ledger.example" }))).as_deref(),
            Some("erin@ledger.example")
        );
        assert_eq!(account_name(&token(json!({ "name": "Erin E." }))).as_deref(), Some("Erin E."));
        // What nobody sees and what would turn the line around is taken out, and a name is not long.
        let odd = account_name(&token(json!({ "preferred_username": "\u{202e}nire\n\u{200b} x\u{0007}" }))).unwrap();
        assert_eq!(odd, "nire x");
        assert_eq!(account_name(&token(json!({ "login": "a".repeat(500) }))).unwrap().len(), 120);
        // Nothing to read: a token that is no JWT, claims of another type, and a name of nothing but what is taken out.
        assert_eq!(account_name("opaque-token"), None);
        assert_eq!(account_name(&token(json!({ "preferred_username": 7, "email": ["x"] }))), None);
        assert_eq!(account_name(&token(json!({ "preferred_username": " \u{200b}\n" }))), None);
    }
}
