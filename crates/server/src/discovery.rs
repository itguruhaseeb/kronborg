//! What an upstream MCP server says about signing in at it.
//!
//! An MCP server that wants each caller to sign in answers a request without a token with 401, and
//! names a document about itself (OAuth 2.0 Protected Resource Metadata, RFC 9728). That document
//! names the server's authorization server, whose own document (RFC 8414, or OpenID Connect
//! Discovery) names the addresses where a person signs in and where tokens are issued. The MCP
//! specification's authorization part says in which order a client looks for the two documents.
//!
//! Everything read here is a statement by whoever answers at an address, and text from outside.
//! It is shown to an operator, who stores it with the service, and to a reviewer, who approves it
//! with the service's tools. Nobody is sent to an address, and no token or secret is, because a
//! document named it: only the stored and approved setting counts. A later reading is compared
//! with that setting, and a difference is said and decides nothing by itself.

use crate::egress::read_capped;
use crate::state::App;
use regex::Regex;
use serde::Serialize;
use serde_json::{Value, json};
use std::sync::LazyLock;
use std::time::Duration;

/// The most bytes of one document that are read.
const DOCUMENT_MOST: usize = 256 << 10;
/// How long one address may take to answer.
const WAIT: Duration = Duration::from_secs(10);
/// The most characters of one value from a document that are kept.
const VALUE_MOST: usize = 2000;

/// What an MCP server and its authorization server say about signing in.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Found {
    /// The address of the document about the MCP server.
    pub found_at: String,
    /// What that document calls the server. It is the server's address, or an address above it.
    pub resource: String,
    /// The authorization server that was read: the first one the document names.
    pub issuer: String,
    /// The other authorization servers that the document names. They were not read.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub others: Vec<String>,
    pub authorization_url: String,
    pub token_url: String,
    /// Empty where the authorization server names none.
    pub revocation_url: String,
    /// The scope to ask for: what the server's refusal named, or else what its document lists.
    pub scope: String,
    /// How a client with a secret may say who it is at the token address: `basic`, `post` or
    /// both, the first being the one to take. Empty where the server takes neither, so that this
    /// version cannot be its client.
    pub client_auth: Vec<&'static str>,
    /// The authorization server says that it names itself in every answer (RFC 9207).
    pub iss_required: bool,
    /// It says that it takes a client whose id is the address of a document about the client.
    pub client_metadata_document: bool,
}

impl Found {
    /// A name for exactly these addresses, to tell whether a later reading names the same ones.
    pub fn mark(&self) -> String {
        addresses_mark(&self.issuer, &self.authorization_url, &self.token_url, &self.revocation_url)
    }
}

/// An address as it is compared: what a parser makes of it, so that two spellings of one address are one.
fn spelled(address: &str) -> String {
    url::Url::parse(address.trim()).map_or_else(|_| address.trim().to_string(), |u| u.to_string())
}

/// A name for a set of sign-in addresses. The issuer is compared as it is written, as RFC 9207 has it.
pub fn addresses_mark(issuer: &str, authorization_url: &str, token_url: &str, revocation_url: &str) -> String {
    let revocation = if revocation_url.trim().is_empty() { String::new() } else { spelled(revocation_url) };
    crate::crypto::token_hash(&format!("{issuer}\n{}\n{}\n{revocation}", spelled(authorization_url), spelled(token_url)))
}

static CHALLENGE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?i)\b(resource_metadata|scope|error|error_description)\s*=\s*(?:"((?:[^"\\]|\\.)*)"|([^\s,"]+))"#)
        .expect("static pattern")
});

/// The parts of a `WWW-Authenticate` header that say something about signing in with a bearer token.
#[derive(Debug, Default, PartialEq)]
pub struct Challenge {
    pub resource_metadata: Option<String>,
    pub scope: Option<String>,
    pub error: Option<String>,
    pub error_description: Option<String>,
}

/// Reads a `WWW-Authenticate` header. A header may hold several challenges; only what comes
/// after the word `Bearer` is read.
pub fn challenge(header: &str) -> Challenge {
    let mut c = Challenge::default();
    let lower = header.to_ascii_lowercase();
    let Some(from) = lower.find("bearer") else { return c };
    for m in CHALLENGE.captures_iter(&header[from..]) {
        let value =
            m.get(2).map(|q| q.as_str().replace("\\\"", "\"").replace("\\\\", "\\")).or_else(|| m.get(3).map(|t| t.as_str().to_string()));
        let Some(value) = value.map(|v| crate::signin::shown(&v, VALUE_MOST)).filter(|v| !v.is_empty()) else { continue };
        let slot = match m[1].to_ascii_lowercase().as_str() {
            "resource_metadata" => &mut c.resource_metadata,
            "scope" => &mut c.scope,
            "error" => &mut c.error,
            _ => &mut c.error_description,
        };
        // The first one counts. A second challenge further on does not replace it.
        slot.get_or_insert(value);
    }
    c
}

/// Whether `named`, as a server's document calls the server, is the server at `address`: the same
/// scheme, host and port, and the address at that path or below it.
///
/// RFC 9728 has a client take a document only when it is about the resource that the client asked
/// for. A document about another server at the same host is not about this one.
pub fn names(named: &str, address: &str) -> bool {
    let (Ok(n), Ok(a)) = (url::Url::parse(named), url::Url::parse(address)) else { return false };
    if n.origin() != a.origin() || !n.origin().is_tuple() || n.query().is_some() || n.fragment().is_some() {
        return false;
    }
    let (above, at) = (n.path().trim_end_matches('/'), a.path().trim_end_matches('/'));
    at == above || at.starts_with(&format!("{above}/"))
}

/// Where the document about the MCP server at `address` is looked for when its refusal names
/// none: at the server's own path first, then at the root of its host.
fn resource_documents(address: &url::Url) -> Vec<String> {
    let origin = address.origin().ascii_serialization();
    let path = address.path().trim_end_matches('/');
    let mut out = vec![];
    if !path.is_empty() {
        out.push(format!("{origin}/.well-known/oauth-protected-resource{path}"));
    }
    out.push(format!("{origin}/.well-known/oauth-protected-resource"));
    out
}

/// Where the document of the authorization server `issuer` is looked for, in the order that the
/// MCP specification gives: RFC 8414 first, then the two places of OpenID Connect Discovery.
fn server_documents(issuer: &url::Url) -> Vec<String> {
    let origin = issuer.origin().ascii_serialization();
    let path = issuer.path().trim_end_matches('/');
    if path.is_empty() {
        vec![format!("{origin}/.well-known/oauth-authorization-server"), format!("{origin}/.well-known/openid-configuration")]
    } else {
        vec![
            format!("{origin}/.well-known/oauth-authorization-server{path}"),
            format!("{origin}/.well-known/openid-configuration{path}"),
            format!("{origin}{path}/.well-known/openid-configuration"),
        ]
    }
}

const DECIDES: &str = "What is read there decides where people sign in";

/// Reads one JSON document. `Ok(None)` where nothing is there, so that the next place is tried.
async fn document(app: &App, address: &str) -> Result<Option<Value>, String> {
    crate::upstream::encrypted_way(app, address, DECIDES)
        .await
        .map_err(|e| format!("The address {} cannot be read: {e}.", shown(address)))?;
    let res = match app.egress.client.get(address).timeout(WAIT).header("accept", "application/json").send().await {
        Ok(res) => res,
        Err(_) => return Ok(None),
    };
    if res.status().as_u16() != 200 {
        return Ok(None);
    }
    let Ok((body, cut)) = read_capped(res, DOCUMENT_MOST).await else { return Ok(None) };
    if cut {
        return Err(format!("The document at {} is larger than {} KiB, so it was not used.", shown(address), DOCUMENT_MOST >> 10));
    }
    Ok(serde_json::from_slice::<Value>(&body).ok().filter(Value::is_object))
}

/// An address or a word from outside as a sentence may carry it.
fn shown(text: &str) -> String {
    crate::signin::shown(text, 300)
}

fn text(doc: &Value, name: &str) -> String {
    doc[name].as_str().map(|s| crate::signin::shown(s, VALUE_MOST)).unwrap_or_default()
}

fn words(doc: &Value, name: &str) -> Vec<String> {
    doc[name]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .map(|s| crate::signin::shown(s, 200))
        .filter(|s| !s.is_empty() && !s.contains(char::is_whitespace))
        .take(100)
        .collect()
}

/// Why nothing about signing in was read at an MCP server. Each carries a sentence for the
/// operator who typed the address.
#[derive(Debug, PartialEq)]
pub enum Unread {
    /// The server did not answer a request without a token with 401, or did not answer at all:
    /// nothing says that people sign in at it.
    NotAsked(String),
    /// It asks for a sign-in, and what it publishes about that cannot be used.
    Unusable(String),
}

impl Unread {
    pub fn words(&self) -> &str {
        match self {
            Self::NotAsked(words) | Self::Unusable(words) => words,
        }
    }
}

/// Asks the MCP server at `address` without a token, and reads what it and its authorization
/// server say about signing in.
pub async fn probe(app: &App, address: &str) -> Result<Found, Unread> {
    let parsed = app.egress.check(address).map_err(|e| Unread::NotAsked(format!("The address cannot be used: {e}.")))?;
    let first = json!({ "jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {
        "protocolVersion": crate::upstream::LEGACY[0], "capabilities": {},
        "clientInfo": { "name": "kronborg", "version": env!("CARGO_PKG_VERSION") } } });
    let res = app
        .egress
        .client
        .post(address)
        .timeout(WAIT)
        .header("content-type", "application/json")
        .header("accept", "application/json, text/event-stream")
        .body(first.to_string())
        .send()
        .await
        .map_err(|_| Unread::NotAsked("The MCP server could not be reached.".into()))?;
    let status = res.status().as_u16();
    if status != 401 {
        return Err(Unread::NotAsked(format!(
            "The MCP server did not ask for a sign-in: it answered HTTP {status} to a request without a token."
        )));
    }
    let header: Vec<&str> = res.headers().get_all("www-authenticate").iter().filter_map(|v| v.to_str().ok()).collect();
    let asked = challenge(&header.join(", "));
    published(app, address, &parsed, asked).await.map_err(Unread::Unusable)
}

/// What a server that asked for a sign-in publishes about it.
async fn published(app: &App, address: &str, parsed: &url::Url, asked: Challenge) -> Result<Found, String> {
    // The document about the server: the one its refusal names, or else the two well-known places.
    let mut about = None;
    let places = match &asked.resource_metadata {
        Some(named) => vec![named.clone()],
        None => resource_documents(parsed),
    };
    for place in places {
        if let Some(doc) = document(app, &place).await? {
            about = Some((place, doc));
            break;
        }
    }
    let Some((found_at, about)) = about else {
        return Err("The MCP server answered HTTP 401 and names no document that says where to sign in \
                    (OAuth 2.0 Protected Resource Metadata). It may take a fixed credential instead: store one with the service."
            .into());
    };
    let resource = text(&about, "resource");
    if !names(&resource, address) {
        return Err(format!(
            "The document at {} is about another server ({}) than this address, so it was not used.",
            shown(&found_at),
            if resource.is_empty() { "it names none".to_string() } else { shown(&resource) }
        ));
    }
    let mut servers = words(&about, "authorization_servers").into_iter();
    let Some(issuer) = servers.next() else {
        return Err(format!("The document at {} names no authorization server.", shown(&found_at)));
    };
    let others: Vec<String> = servers.collect();
    let at = url::Url::parse(&issuer).ok().filter(|u| u.origin().is_tuple() && u.query().is_none() && u.fragment().is_none());
    let Some(at) = at else {
        return Err(format!("The authorization server that the MCP server names ({}) is not an address that can be read.", shown(&issuer)));
    };

    // The authorization server's own document. It counts only where it names the issuer it was asked for.
    let mut server = None;
    for place in server_documents(&at) {
        if let Some(doc) = document(app, &place).await?
            && doc["issuer"].as_str() == Some(issuer.as_str())
        {
            server = Some(doc);
            break;
        }
    }
    let Some(server) = server else {
        return Err(format!(
            "The authorization server {} publishes no document about itself that names it as the issuer \
             (RFC 8414 or OpenID Connect Discovery), so its addresses could not be read. Write them by hand.",
            shown(&issuer)
        ));
    };
    let (authorization_url, token_url) = (text(&server, "authorization_endpoint"), text(&server, "token_endpoint"));
    if authorization_url.is_empty() || token_url.is_empty() {
        return Err(format!("The authorization server {} names no address to sign in at, or none for tokens.", shown(&issuer)));
    }
    // A server that does not say it takes PKCE with S256 is not signed in at: the code that comes
    // back through the browser would be all it takes to get a token.
    if !words(&server, "code_challenge_methods_supported").iter().any(|m| m == "S256") {
        return Err(format!(
            "The authorization server {} does not say that it supports PKCE with S256 (code_challenge_methods_supported), \
             so the gateway does not sign people in there from what it publishes. If you know that it does, write its addresses by hand.",
            shown(&issuer)
        ));
    }
    let revocation_url = text(&server, "revocation_endpoint");
    let mut checked = vec![
        ("the address to sign in at", &authorization_url, "The person signs in there and the answer comes back through it"),
        ("the token address", &token_url, "The client secret and each person's tokens are sent there"),
    ];
    if !revocation_url.is_empty() {
        checked.push(("the address to hand tokens back at", &revocation_url, "The client secret and each person's tokens are sent there"));
    }
    for (what, address, sent) in checked {
        crate::upstream::encrypted_way(app, address, sent)
            .await
            .map_err(|e| format!("The authorization server names {} as {what}, which cannot be used: {e}.", shown(address)))?;
    }
    // RFC 8414: a server that lists no ways takes the secret in the Authorization header.
    let ways = words(&server, "token_endpoint_auth_methods_supported");
    let client_auth: Vec<&'static str> = if ways.is_empty() {
        vec!["basic"]
    } else {
        [("client_secret_basic", "basic"), ("client_secret_post", "post")]
            .into_iter()
            .filter(|(listed, _)| ways.iter().any(|w| w == listed))
            .map(|(_, way)| way)
            .collect()
    };
    // What the refusal asked for counts for this server. Else everything its document lists.
    let mut scope: Vec<String> = match &asked.scope {
        Some(s) => s.split_whitespace().map(String::from).collect(),
        None => words(&about, "scopes_supported"),
    };
    // Asked for where the authorization server offers it, so that a token can be renewed.
    if words(&server, "scopes_supported").iter().any(|s| s == "offline_access") && !scope.iter().any(|s| s == "offline_access") {
        scope.push("offline_access".into());
    }
    Ok(Found {
        found_at,
        resource,
        issuer,
        others,
        authorization_url,
        token_url,
        revocation_url,
        scope: scope.join(" "),
        client_auth,
        iss_required: server["authorization_response_iss_parameter_supported"].as_bool() == Some(true),
        client_metadata_document: server["client_id_metadata_document_supported"].as_bool() == Some(true),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_refusal_is_read_for_what_it_says_about_signing_in() {
        let c = challenge(
            r#"Bearer resource_metadata="https://mcp.example.com/.well-known/oauth-protected-resource/mcp", scope="tickets.read tickets.write""#,
        );
        assert_eq!(c.resource_metadata.as_deref(), Some("https://mcp.example.com/.well-known/oauth-protected-resource/mcp"));
        assert_eq!(c.scope.as_deref(), Some("tickets.read tickets.write"));
        // Upper case, no quotation marks, other parts in between, and a challenge of another kind before it.
        let c = challenge(
            r#"Basic realm="x", BEARER realm="y", error=insufficient_scope, Scope=files:write, error_description="Needs \"write\"""#,
        );
        assert_eq!(c.error.as_deref(), Some("insufficient_scope"));
        assert_eq!(c.scope.as_deref(), Some("files:write"));
        assert_eq!(c.error_description.as_deref(), Some("Needs \"write\""));
        assert_eq!(c.resource_metadata, None);
        // The first one counts, and what nobody can see is taken out.
        let c = challenge("Bearer scope=\"a\", scope=\"b\", resource_metadata=\"https://x.example/\u{202e}doc\"");
        assert_eq!(c.scope.as_deref(), Some("a"));
        assert_eq!(c.resource_metadata.as_deref(), Some("https://x.example/doc"));
        // Nothing for a bearer token: nothing is read, whatever else the header names.
        assert_eq!(challenge(r#"Basic realm="x", resource_metadata="https://x.example/doc""#), Challenge::default());
        assert_eq!(challenge(""), Challenge::default());
    }

    #[test]
    fn a_document_counts_only_where_it_is_about_this_server() {
        for (named, address) in [
            ("https://mcp.example.com/mcp", "https://mcp.example.com/mcp"),
            ("https://mcp.example.com/mcp/", "https://mcp.example.com/mcp"),
            ("https://mcp.example.com", "https://mcp.example.com/mcp"),
            ("https://mcp.example.com/", "https://mcp.example.com/a/b"),
            ("https://mcp.example.com/a", "https://mcp.example.com/a/b"),
            ("HTTPS://MCP.example.com:443/mcp", "https://mcp.example.com/mcp"),
        ] {
            assert!(names(named, address), "{named} names {address}");
        }
        for (named, address) in [
            ("https://mcp.example.com/other", "https://mcp.example.com/mcp"),
            ("https://mcp.example.com/mc", "https://mcp.example.com/mcp"),
            ("https://mcp.example.com/mcp/deeper", "https://mcp.example.com/mcp"),
            ("https://evil.example/mcp", "https://mcp.example.com/mcp"),
            ("http://mcp.example.com/mcp", "https://mcp.example.com/mcp"),
            ("https://mcp.example.com:8443/mcp", "https://mcp.example.com/mcp"),
            ("https://mcp.example.com/mcp?x=1", "https://mcp.example.com/mcp"),
            ("https://mcp.example.com/mcp#x", "https://mcp.example.com/mcp"),
            ("", "https://mcp.example.com/mcp"),
            ("mcp.example.com/mcp", "https://mcp.example.com/mcp"),
        ] {
            assert!(!names(named, address), "{named} does not name {address}");
        }
    }

    #[test]
    fn the_documents_are_looked_for_in_the_order_the_specification_gives() {
        let u = |s: &str| url::Url::parse(s).unwrap();
        assert_eq!(
            resource_documents(&u("https://example.com/public/mcp")),
            [
                "https://example.com/.well-known/oauth-protected-resource/public/mcp",
                "https://example.com/.well-known/oauth-protected-resource"
            ]
        );
        assert_eq!(resource_documents(&u("https://example.com/")), ["https://example.com/.well-known/oauth-protected-resource"]);
        assert_eq!(
            server_documents(&u("https://auth.example.com/tenant1")),
            [
                "https://auth.example.com/.well-known/oauth-authorization-server/tenant1",
                "https://auth.example.com/.well-known/openid-configuration/tenant1",
                "https://auth.example.com/tenant1/.well-known/openid-configuration",
            ]
        );
        assert_eq!(
            server_documents(&u("https://auth.example.com")),
            [
                "https://auth.example.com/.well-known/oauth-authorization-server",
                "https://auth.example.com/.well-known/openid-configuration"
            ]
        );
    }

    #[test]
    fn two_spellings_of_the_same_addresses_have_one_mark() {
        let a = addresses_mark("https://id.example", "https://id.example/authorize", "https://ID.example:443/token", "");
        assert_eq!(a, addresses_mark("https://id.example", "https://id.example/authorize", "https://id.example/token", " "));
        assert_ne!(a, addresses_mark("https://id.example", "https://id.example/authorize", "https://id.example/token2", ""));
        assert_ne!(a, addresses_mark("https://id.example/", "https://id.example/authorize", "https://id.example/token", ""));
        assert_ne!(
            a,
            addresses_mark("https://id.example", "https://id.example/authorize", "https://id.example/token", "https://id.example/revoke")
        );
    }
}
