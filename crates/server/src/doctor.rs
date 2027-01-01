//! `kronborg doctor`: looks at the settings a gateway would start with and says what to change.
//!
//! It changes nothing: it creates no database, no key and no token, and it prints no secret. It
//! takes the same settings as `kronborg serve`, so it is run where the gateway runs, with the
//! gateway's environment.

use crate::audit;
use crate::auth::Oidc;
use crate::config::Config;
use crate::crypto::Keys;
use crate::db::Db;
use crate::egress::{Egress, EgressError, explain, permitted};
use clap::Args;
use ipnet::IpNet;
use serde::Serialize;
use std::net::IpAddr;
use std::path::Path;
use std::time::Duration;

#[derive(Debug, Clone, Args)]
pub struct Options {
    #[command(flatten)]
    pub config: Config,

    /// The address of an API, an MCP server or a model provider. The doctor asks it for an answer
    /// the way the gateway would, under the same network rules. May be given several times.
    #[arg(long = "service", value_name = "URL")]
    pub services: Vec<String>,

    /// Print the findings as JSON.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Status {
    Ok,
    /// Worth knowing, and no reason for the gateway not to start.
    Note,
    Problem,
}

#[derive(Debug, Clone, Serialize)]
pub struct Finding {
    pub check: &'static str,
    /// What was looked at, where a check looks at several things: a service's address, an issuer.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub subject: String,
    pub status: Status,
    pub message: String,
    /// What to change. Empty when nothing has to change.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub fix: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct Report {
    pub problems: usize,
    pub findings: Vec<Finding>,
}

impl Report {
    pub fn healthy(&self) -> bool {
        self.problems == 0
    }

    /// The findings as a person reads them, one to three lines each.
    pub fn text(&self) -> String {
        let mut out = String::new();
        for f in &self.findings {
            let mark = match f.status {
                Status::Ok => "ok     ",
                Status::Note => "note   ",
                Status::Problem => "PROBLEM",
            };
            let what = if f.subject.is_empty() { f.check.to_string() } else { format!("{} {}", f.check, f.subject) };
            out.push_str(&format!("{mark}  {what}: {}\n", f.message));
            if !f.fix.is_empty() {
                out.push_str(&format!("         To fix: {}\n", f.fix));
            }
        }
        out.push_str(&match self.problems {
            0 => "\nNothing found that would keep the gateway from working.\n".to_string(),
            1 => "\n1 problem found.\n".to_string(),
            n => format!("\n{n} problems found.\n"),
        });
        out
    }
}

/// Collects findings, and takes every secret it knows out of what it is given before keeping it.
struct Notes {
    findings: Vec<Finding>,
    secrets: Vec<String>,
}

impl Notes {
    fn clean(&self, s: &str) -> String {
        self.secrets.iter().fold(s.to_string(), |s, secret| s.replace(secret.as_str(), "(hidden)"))
    }

    fn add(&mut self, check: &'static str, subject: &str, status: Status, message: impl AsRef<str>, fix: impl AsRef<str>) {
        let f =
            Finding { check, subject: self.clean(subject), status, message: self.clean(message.as_ref()), fix: self.clean(fix.as_ref()) };
        self.findings.push(f);
    }

    fn ok(&mut self, check: &'static str, message: impl AsRef<str>) {
        self.add(check, "", Status::Ok, message, "");
    }

    fn note(&mut self, check: &'static str, message: impl AsRef<str>, fix: impl AsRef<str>) {
        self.add(check, "", Status::Note, message, fix);
    }

    fn problem(&mut self, check: &'static str, message: impl AsRef<str>, fix: impl AsRef<str>) {
        self.add(check, "", Status::Problem, message, fix);
    }
}

/// An address without what may be secret in it: the user, the password and the query.
fn shown(url: &str) -> String {
    match url::Url::parse(url) {
        Ok(mut u) if u.has_host() => {
            let _ = u.set_username("");
            let _ = u.set_password(None);
            u.set_query(None);
            u.set_fragment(None);
            u.to_string()
        }
        _ => url.split(['?', '#']).next().unwrap_or_default().chars().take(200).collect(),
    }
}

/// Everything in the settings that must not be printed, in every form it might turn up in.
fn secrets(cfg: &Config) -> Vec<String> {
    let mut out = vec![];
    for v in [&cfg.master_key, &cfg.bootstrap_token].into_iter().flatten() {
        out.push(v.trim().to_string());
    }
    for u in [&cfg.database_url, &cfg.egress_proxy].into_iter().flatten() {
        if let Ok(u) = url::Url::parse(u) {
            // Both as written in the address and as it reads once decoded.
            for p in u.password().into_iter().flat_map(|p| [p.to_string(), decoded(p)]) {
                out.push(p);
            }
        }
    }
    out.retain(|s| s.len() >= 4);
    out.sort_by_key(|s| std::cmp::Reverse(s.len()));
    out
}

/// What in an address may be secret: the user, the password, and each value of the query, as
/// written and as they read once decoded. Taken from the text itself, so that an address the
/// gateway would refuse is covered as well.
fn carried(address: &str) -> Vec<String> {
    let mut out = vec![];
    let (front, query) = address.split_once('?').map_or((address, ""), |(f, q)| (f, q.split('#').next().unwrap_or_default()));
    let authority = front.split_once("://").map_or(front, |(_, rest)| rest).split('/').next().unwrap_or_default();
    if let Some((user_info, _)) = authority.rsplit_once('@') {
        out.push(user_info.to_string());
        out.extend(user_info.split(':').map(String::from));
    }
    if !query.is_empty() {
        out.push(query.to_string());
        out.extend(query.split('&').filter_map(|pair| pair.split_once('=')).map(|(_, v)| v.to_string()));
    }
    let also: Vec<String> = out.iter().map(|s| decoded(s)).collect();
    out.extend(also);
    out.retain(|s| s.len() >= 4);
    out
}

/// A password as it reads once its percent signs are resolved.
fn decoded(s: &str) -> String {
    let b = s.as_bytes();
    let (mut out, mut i) = (Vec::with_capacity(b.len()), 0);
    while i < b.len() {
        let byte = b.get(i + 1..i + 3).filter(|_| b[i] == b'%').and_then(|h| u8::from_str_radix(std::str::from_utf8(h).ok()?, 16).ok());
        out.push(byte.unwrap_or(b[i]));
        i += if byte.is_some() { 3 } else { 1 };
    }
    String::from_utf8_lossy(&out).into_owned()
}

pub async fn run(o: &Options) -> Report {
    let cfg = &o.config;
    let mut n = Notes { findings: vec![], secrets: secrets(cfg) };
    // An address given to look at may carry a key of its own, in the user part or in the query.
    for given in o.services.iter().map(String::as_str).chain(cfg.issuers()).chain([cfg.public_url()]) {
        n.secrets.extend(carried(given));
    }
    n.secrets.sort_by_key(|s| std::cmp::Reverse(s.len()));

    settings(cfg, &mut n);
    public_url(cfg, &mut n);
    let keys = master_key(cfg, &mut n);
    database(cfg, keys.as_ref(), &mut n).await;

    let proxy = cfg.egress_proxy.as_deref().filter(|p| !p.is_empty());
    let allow: Vec<IpNet> = cfg.egress_allow.iter().flatten().copied().collect();
    match Egress::with_proxy(allow.clone(), proxy) {
        Ok(egress) => {
            if let Some(p) = proxy {
                n.note(
                    "Outbound requests",
                    format!(
                        "every request to an API, a provider or an issuer goes through the proxy {}, so KRONBORG_EGRESS_ALLOW has no say over names: the proxy looks them up",
                        shown(p)
                    ),
                    "Make sure the proxy itself refuses private addresses that no service of yours lives at.",
                );
            }
            for s in &o.services {
                service(s, &egress, &allow, proxy.is_some(), &mut n).await;
            }
            issuers(cfg, &egress, &allow, proxy.is_some(), &mut n).await;
        }
        Err(e) => n.problem(
            "Outbound requests",
            format!("KRONBORG_EGRESS_PROXY cannot be used: {e}"),
            "Give the proxy as a URL, such as http://proxy.internal:3128.",
        ),
    }

    let problems = n.findings.iter().filter(|f| f.status == Status::Problem).count();
    Report { problems, findings: n.findings }
}

fn settings(cfg: &Config, n: &mut Notes) {
    let before = n.findings.len();
    if let Err(e) = cfg.check() {
        n.problem("Settings", e, "Name one of the issuers in KRONBORG_OIDC_ISSUERS, spelled exactly as it is there.");
    }
    for i in cfg.unusable_issuers() {
        n.problem(
            "Settings",
            format!("KRONBORG_OIDC_ISSUERS has the entry {i} with a # in it, which no issuer has, so the gateway ignores it"),
            "Write the issuer as its discovery document names it, without a fragment.",
        );
    }
    if cfg.several_issuers() && cfg.operator_issuer().is_none() {
        n.note(
            "Settings",
            "more than one issuer is trusted and KRONBORG_OIDC_OPERATOR_ISSUER names none of them, so operators can sign in with operator tokens only",
            "Set KRONBORG_OIDC_OPERATOR_ISSUER to the issuer whose groups give operator roles, if operators are to sign in through one.",
        );
    }
    if let Some(t) = cfg.bootstrap_token.as_deref().filter(|t| !t.is_empty())
        && (!t.starts_with("kbo_") || t.len() < 36)
    {
        n.problem(
            "Settings",
            "KRONBORG_BOOTSTRAP_TOKEN does not start with kbo_ followed by at least 32 characters, so a gateway on a new database would not start",
            "Make one with: echo \"kbo_$(openssl rand -hex 24)\"",
        );
    }
    if cfg.listen.rsplit_once(':').and_then(|(_, p)| p.parse::<u16>().ok()).is_none() {
        n.problem(
            "Settings",
            format!("KRONBORG_LISTEN is {}, which is not an address and a port", cfg.listen),
            "Write it as 0.0.0.0:8080, or 127.0.0.1:8080 to listen on this machine only.",
        );
    }
    if n.findings[before..].iter().all(|f| f.status != Status::Problem) {
        n.ok("Settings", "they can be read and fit together");
    }
}

fn public_url(cfg: &Config, n: &mut Notes) {
    const CHECK: &str = "Public URL";
    let given = cfg.public_url();
    let u = match url::Url::parse(given) {
        Ok(u) if matches!(u.scheme(), "http" | "https") && u.has_host() => u,
        _ => {
            return n.problem(
                CHECK,
                format!("KRONBORG_PUBLIC_URL is {}, which is not an http or https URL", shown(given)),
                "Set it to the address clients use to reach the gateway, such as https://kronborg.example.com.",
            );
        }
    };
    let local = matches!(u.host_str(), Some("localhost" | "127.0.0.1" | "[::1]"));
    if u.scheme() != "https" && !local {
        return n.problem(
            CHECK,
            format!("{} is not https, so tokens and agent keys would cross the network unencrypted", shown(given)),
            "Put TLS in front of the gateway and set KRONBORG_PUBLIC_URL to the https:// address.",
        );
    }
    if !u.username().is_empty() || u.password().is_some() || u.query().is_some() || u.fragment().is_some() {
        return n.problem(
            CHECK,
            "KRONBORG_PUBLIC_URL carries a user name, a query or a fragment",
            "Leave only the scheme, the host, the port if any, and a path if the gateway is served under one.",
        );
    }
    if local {
        n.note(
            CHECK,
            format!("{} reaches the gateway from this machine only", shown(given)),
            "Before anybody else uses it, set KRONBORG_PUBLIC_URL to the https:// address they will use. Sign-in compares tokens with it.",
        );
    } else {
        n.ok(CHECK, shown(given));
    }
}

/// The key the gateway would use, when there is one and it can be read.
fn master_key(cfg: &Config, n: &mut Notes) -> Option<Keys> {
    const CHECK: &str = "Master key";
    const MAKE: &str = "Make one with: openssl rand -base64 32";
    let parsed = |text: &str, from: &str, n: &mut Notes| match Keys::parse_master(text) {
        Ok(k) => {
            n.ok(CHECK, format!("32 bytes, from {from}"));
            Some(Keys::new(&k))
        }
        Err(e) => {
            n.problem(
                CHECK,
                format!("the key from {from} cannot be used: {e}"),
                format!("It must be 32 bytes, as base64 or as 64 hex digits. {MAKE}"),
            );
            None
        }
    };
    if let Some(k) = cfg.master_key.as_deref().filter(|k| !k.is_empty()) {
        return parsed(k, "KRONBORG_MASTER_KEY", n);
    }
    if cfg.is_postgres() {
        n.problem(
            CHECK,
            "KRONBORG_MASTER_KEY is not set, and with PostgreSQL the gateway does not start without it, because all replicas must share one key",
            format!("{MAKE} Keep it where the database's backups are not."),
        );
        return None;
    }
    let path = cfg.data_dir.join("master.key");
    if !path.exists() {
        n.note(CHECK, format!("none yet: the gateway writes one to {} when it first starts", path.display()), "");
        return None;
    }
    match std::fs::read_to_string(&path) {
        Ok(text) => {
            // The file holds the key, so nothing read from it may be printed.
            n.secrets.push(text.trim().to_string());
            parsed(&text, &path.display().to_string(), n)
        }
        Err(e) => {
            n.problem(
                CHECK,
                format!("{} cannot be read: {e}", path.display()),
                "Run the doctor as the user the gateway runs as, and give that user the file.",
            );
            None
        }
    }
}

/// The nearest folder above `path` that exists, with whether a file can be made in it.
fn writable_above(path: &Path) -> (std::path::PathBuf, bool) {
    let mut dir = if path.as_os_str().is_empty() { Path::new(".") } else { path };
    while !dir.exists() {
        dir = match dir.parent() {
            Some(p) if !p.as_os_str().is_empty() => p,
            _ => Path::new("."),
        };
    }
    let probe = dir.join(format!(".kronborg-doctor-{}", uuid::Uuid::new_v4().simple()));
    let made = std::fs::File::create(&probe).is_ok();
    let _ = std::fs::remove_file(&probe);
    (dir.to_path_buf(), made)
}

async fn database(cfg: &Config, keys: Option<&Keys>, n: &mut Notes) {
    const CHECK: &str = "Database";
    let given = cfg.database_url.as_deref().filter(|u| !u.is_empty());
    let (url, what) = match given {
        Some(u) if u.starts_with("postgres") => (u.to_string(), format!("PostgreSQL at {}", shown(u))),
        Some(u) if !u.starts_with("sqlite") => {
            return n.problem(
                CHECK,
                "KRONBORG_DATABASE_URL starts with neither sqlite: nor postgres:",
                "Write sqlite:///var/lib/kronborg/kronborg.db for one instance, or postgres://user:password@host/database for several.",
            );
        }
        other => {
            // The file the gateway would open. It is opened for reading, so nothing is created.
            let file = match other {
                Some(u) => {
                    let rest = u.trim_start_matches("sqlite:").split('?').next().unwrap_or_default();
                    std::path::PathBuf::from(rest.strip_prefix("//").unwrap_or(rest))
                }
                None => cfg.data_dir.join("kronborg.db"),
            };
            if !file.exists() {
                let folder = file.parent().unwrap_or(Path::new("."));
                let (found, can) = writable_above(folder);
                return if can {
                    n.note(CHECK, format!("none yet: the gateway creates {} when it first starts", file.display()), "")
                } else {
                    n.problem(
                        CHECK,
                        format!("there is no database at {} yet, and the user running this cannot write to {}", file.display(), found.display()),
                        "Give the folder to the user the gateway runs as (65532 in the image), or point KRONBORG_DATA_DIR at one that user owns.",
                    )
                };
            }
            (format!("sqlite://{}?mode=ro", file.display()), format!("SQLite at {}", file.display()))
        }
    };
    let db = match tokio::time::timeout(Duration::from_secs(8), Db::look(&url)).await {
        Ok(Ok(db)) => db,
        Ok(Err(e)) => {
            let fix = if url.starts_with("postgres") {
                "Check the host, the port, the database's name, the user and the password in KRONBORG_DATABASE_URL, and that this machine may connect to it."
            } else {
                "Check that the file is a Kronborg database and that the user the gateway runs as may read and write it."
            };
            return n.problem(CHECK, format!("{what} cannot be opened: {e:#}"), fix);
        }
        Err(_) => {
            return n.problem(
                CHECK,
                format!("{what} did not answer within 8 seconds"),
                "Check the host and the port in KRONBORG_DATABASE_URL, and that a firewall lets this machine reach it.",
            );
        }
    };
    if db.epoch().await.is_err() {
        return n.note(CHECK, format!("{what} answers and holds no gateway yet: the first start sets it up"), "");
    }
    n.ok(CHECK, format!("{what} answers and holds a gateway's data"));
    if url.starts_with("sqlite") && cfg.database_url.is_none() {
        let (found, can) = writable_above(&cfg.data_dir);
        if !can {
            n.problem(
                CHECK,
                format!("the user running this cannot write to {}", found.display()),
                "Run the doctor as the user the gateway runs as. If this is that user, give it the folder.",
            );
        }
    }
    let Some(keys) = keys else { return };
    match audit::key_fits(&db, keys).await {
        Ok(Some(true)) => n.ok("Master key", "it is the key this database's audit log was written with"),
        Ok(Some(false)) => n.problem(
            "Master key",
            "it is not the key this database was written with: stored credentials could not be read and the audit log would not verify",
            "Use the key the gateway first ran with on this database. It is in KRONBORG_MASTER_KEY of that deployment, or in master.key in its data folder.",
        ),
        Ok(None) => {}
        Err(e) => n.note("Master key", format!("could not be compared with the database: {e:#}"), ""),
    }
}

/// The addresses a name stands for, when it has to be said which of them are refused.
async fn addresses(u: &url::Url) -> Vec<IpAddr> {
    let Some(host) = u.host_str() else { return vec![] };
    let found = tokio::time::timeout(Duration::from_secs(5), tokio::net::lookup_host((host.trim_matches(['[', ']']), 0))).await;
    let mut out: Vec<IpAddr> = found.ok().and_then(Result::ok).into_iter().flatten().map(|a| a.ip().to_canonical()).collect();
    out.sort();
    out.dedup();
    out
}

/// What to say about addresses that the network rules refuse: what they are, and what to change.
fn refused(name: Option<&str>, ips: &[IpAddr], allow: &[IpNet]) -> (String, String) {
    let list = ips.iter().map(ToString::to_string).collect::<Vec<_>>().join(", ");
    let what = match name {
        Some(n) => format!("{n} stands for {list}, which"),
        None => list.clone(),
    };
    let everything: Vec<IpNet> = vec!["0.0.0.0/0".parse().expect("a network"), "::/0".parse().expect("a network")];
    if ips.iter().any(|ip| !permitted(*ip, &everything)) {
        return (
            format!(
                "{what} is an address the gateway never calls, whatever the settings say: it is link-local, as cloud metadata services are"
            ),
            "Give the service an address in a network of your own.".into(),
        );
    }
    let nets = ips.iter().filter(|ip| !permitted(**ip, allow)).map(|ip| match ip {
        IpAddr::V4(_) => format!("{ip}/32"),
        IpAddr::V6(_) => format!("{ip}/128"),
    });
    let have = allow.iter().map(ToString::to_string).chain(nets).collect::<Vec<_>>().join(",");
    (
        format!("{what} is a private or reserved address, and the gateway calls those only when told to"),
        format!("Add the address or its network to the private networks the gateway may call: KRONBORG_EGRESS_ALLOW={have}"),
    )
}

/// Asks an address for any answer, as the gateway would, and says why there was none.
async fn reach(url: &str, egress: &Egress, allow: &[IpNet], proxied: bool) -> Result<reqwest::Response, (String, String)> {
    let u = match egress.check(url) {
        Ok(u) => u,
        Err(EgressError::Blocked(ip)) => {
            let ips: Vec<IpAddr> = ip.parse().into_iter().collect();
            return Err(refused(None, &ips, allow));
        }
        // Said in words of its own: the error would quote the address, with whatever it carries.
        Err(EgressError::BadUrl(_)) => {
            return Err((
                "this is not an absolute http or https URL that the gateway would call".into(),
                "Give the whole address with http:// or https://, and no user name or password in it.".into(),
            ));
        }
    };
    match egress.client.get(u.clone()).timeout(Duration::from_secs(10)).send().await {
        Ok(r) => Ok(r),
        Err(e) => {
            let why = explain(&e);
            if why.contains("private or reserved") {
                return Err(refused(u.host_str(), &addresses(&u).await, allow));
            }
            // What reqwest puts in front repeats the address, which is on the line already.
            let why =
                why.split_once("): ").filter(|(head, _)| head.starts_with("error sending request")).map_or(why.as_str(), |(_, rest)| rest);
            let fix = if e.is_timeout() {
                "Nothing answered in time. Check the address and the port, and that a firewall lets the gateway's machine reach it."
            } else if why.contains("certificate") {
                "The gateway does not trust the certificate the address shows. Use a certificate from an authority this machine trusts, or the name the certificate was made for."
            } else if why.contains("dns") || why.contains("lookup") || why.contains("resolve") {
                "The name cannot be looked up from this machine. Check the spelling, and run the doctor where the gateway runs: a name inside a cluster or a Compose network is known only there."
            } else if proxied {
                "Check that the proxy runs and lets the gateway through to this address."
            } else {
                "Check the address and the port, that the service runs, and that a firewall lets the gateway's machine reach it. Run the doctor where the gateway runs."
            };
            Err((format!("no answer ({why})"), fix.into()))
        }
    }
}

async fn service(url: &str, egress: &Egress, allow: &[IpNet], proxied: bool, n: &mut Notes) {
    const CHECK: &str = "Service";
    let subject = shown(url);
    match reach(url, egress, allow, proxied).await {
        Err((message, fix)) => n.add(CHECK, &subject, Status::Problem, message, fix),
        Ok(r) if r.status().is_redirection() => {
            let to = r.headers().get("location").and_then(|v| v.to_str().ok()).map(shown).unwrap_or_default();
            n.add(
                CHECK,
                &subject,
                Status::Note,
                format!("answers with HTTP {} and points to {to}. The gateway never follows a redirect", r.status().as_u16()),
                "Register the address it points to.",
            );
        }
        Ok(r) => {
            let status = r.status().as_u16();
            let more = match status {
                401 | 403 => ", which is expected here: the doctor sends no credential",
                404 | 405 => ", which is fine here: it shows that the address is reached, not that this path exists",
                500.. => ". It is reached, and it reports a fault of its own",
                _ => "",
            };
            n.add(CHECK, &subject, Status::Ok, format!("answers through the network rules, with HTTP {status}{more}"), "");
        }
    }
}

async fn issuers(cfg: &Config, egress: &Egress, allow: &[IpNet], proxied: bool, n: &mut Notes) {
    const CHECK: &str = "OIDC issuer";
    let oidc = Oidc::new(cfg, egress.clone());
    let all: Vec<&str> = cfg.issuers().collect();
    if all.is_empty() {
        return n.note(CHECK, "none is set, so people and agents sign in with tokens the gateway issues", "");
    }
    for issuer in all {
        let base = issuer.trim_end_matches('/');
        let document = format!("{base}/.well-known/openid-configuration");
        // First whether it can be reached at all, because that has its own remedies.
        if let Err((message, fix)) = reach(&document, egress, allow, proxied).await {
            n.add(CHECK, issuer, Status::Problem, format!("its discovery document cannot be read: {message}"), fix);
            continue;
        }
        match tokio::time::timeout(Duration::from_secs(15), oidc.fetch(issuer)).await {
            Ok(Ok(set)) if set.keys.is_empty() => n.add(
                CHECK,
                issuer,
                Status::Problem,
                "it publishes no signing keys, so no token of its could be checked",
                "Look at the jwks_uri its discovery document names.",
            ),
            Ok(Ok(set)) => n.add(CHECK, issuer, Status::Ok, format!("answers, and publishes {} signing keys", set.keys.len()), ""),
            Ok(Err(e)) => {
                let why = format!("{e:#}");
                let fix = if why.contains("different issuer") {
                    "Write the issuer in KRONBORG_OIDC_ISSUERS exactly as its discovery document names it, with or without the closing slash as it is there."
                } else {
                    "Open the issuer's address followed by /.well-known/openid-configuration. It must be JSON that names this issuer and a jwks_uri the gateway can read."
                };
                n.add(CHECK, issuer, Status::Problem, format!("its discovery document or its keys cannot be used: {why}"), fix);
            }
            Err(_) => n.add(
                CHECK,
                issuer,
                Status::Problem,
                "it did not give its keys within 15 seconds",
                "Check that the issuer is up and that the gateway's machine reaches it quickly. Sign-in waits on it.",
            ),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_address_is_shown_without_what_may_be_secret() {
        assert_eq!(shown("postgres://kron:s3cret@db.internal:5432/kronborg?sslmode=require"), "postgres://db.internal:5432/kronborg");
        assert_eq!(shown("https://api.example.com/v1?key=abc#x"), "https://api.example.com/v1");
        assert_eq!(shown("not a url?token=abc"), "not a url");
    }

    #[test]
    fn a_password_is_hidden_as_written_and_as_it_reads() {
        assert_eq!(decoded("p%40ss%2Fword"), "p@ss/word");
        assert_eq!(decoded("100%"), "100%");
        assert_eq!(decoded("%zz%4"), "%zz%4");
    }

    #[test]
    fn a_secret_that_turns_up_in_a_message_is_taken_out() {
        use clap::Parser;
        #[derive(Parser)]
        struct Cli {
            #[command(flatten)]
            config: Config,
        }
        let url = "postgres://kron:p%40ss-w0rd@db.internal/kronborg";
        let cfg = Cli::parse_from(["x", "--database-url", url, "--master-key", "bWFzdGVyLWtleQ==", "--bootstrap-token", "kbo_first-token"])
            .config;
        let mut n = Notes { findings: vec![], secrets: secrets(&cfg) };
        // A driver or a proxy may quote what it was given. Whatever it quotes, the secret is not kept.
        n.problem(
            "Database",
            "cannot connect with password p@ss-w0rd (given as p%40ss-w0rd)",
            "key bWFzdGVyLWtleQ== token kbo_first-token",
        );
        let f = &n.findings[0];
        assert_eq!(f.message, "cannot connect with password (hidden) (given as (hidden))");
        assert_eq!(f.fix, "key (hidden) token (hidden)");
    }

    #[test]
    fn the_line_to_add_keeps_what_is_allowed_already() {
        let allow: Vec<IpNet> = vec!["10.0.0.0/8".parse().unwrap()];
        let (what, fix) = refused(Some("orders.internal"), &["192.168.1.20".parse().unwrap()], &allow);
        assert!(what.starts_with("orders.internal stands for 192.168.1.20, which is a private"), "{what}");
        assert!(fix.ends_with("KRONBORG_EGRESS_ALLOW=10.0.0.0/8,192.168.1.20/32"), "{fix}");
        let (what, fix) = refused(None, &["169.254.169.254".parse().unwrap()], &allow);
        assert!(what.contains("never calls") && !fix.contains("KRONBORG_EGRESS_ALLOW"), "{what} {fix}");
    }
}
