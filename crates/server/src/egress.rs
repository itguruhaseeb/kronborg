//! Outbound connections. Blocks server-side request forgery at the address level.
//!
//! Checking a URL's host name is not enough, because the name can resolve to
//! something else a moment later. The filter therefore runs inside the resolver
//! that the HTTP client connects with. Redirects are never followed.

use ipnet::IpNet;
use reqwest::dns::{Addrs, Name, Resolve, Resolving};
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

#[derive(Debug, Clone)]
pub struct Egress {
    allow: Arc<Vec<IpNet>>,
    pub client: reqwest::Client,
}

#[derive(Debug, thiserror::Error)]
pub enum EgressError {
    #[error("{0} is not an absolute http or https URL")]
    BadUrl(String),
    #[error("{0} is a private or reserved address; add its network to KRONBORG_EGRESS_ALLOW to permit it")]
    Blocked(String),
}

/// Never reachable, whatever the configuration says: cloud metadata and link-local.
fn forbidden(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v) => {
            v.is_link_local()
                || v.is_multicast()
                || v.is_broadcast()
                || v.is_unspecified()
                || v == std::net::Ipv4Addr::new(100, 100, 100, 200)
        } // Alibaba Cloud metadata
        IpAddr::V6(v) => {
            v.is_multicast() || v.is_unspecified() || v.is_unicast_link_local() || v.segments() == [0xfd00, 0xec2, 0, 0, 0, 0, 0, 0x254] // AWS metadata over IPv6
        }
    }
}

fn private(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v) => {
            let o = v.octets();
            v.is_private()
                || v.is_loopback()
                || v.is_documentation()
                || o[0] == 0
                || o[0] >= 240
                || (o[0] == 100 && (64..128).contains(&o[1]))
                || (o[0] == 198 && (o[1] & 0xfe) == 18)
                || (o[0] == 192 && o[1] == 0 && o[2] == 0)
        }
        IpAddr::V6(v) => {
            let s = v.segments();
            v.is_loopback() || v.is_unique_local()
                || (s[0] == 0x2001 && s[1] == 0xdb8)
                || (s[0] == 0x64 && s[1] == 0xff9b) // NAT64 can reach IPv4 space
                || s[0] == 0x2002 // 6to4 likewise
        }
    }
}

pub fn permitted(ip: IpAddr, allow: &[IpNet]) -> bool {
    let ip = ip.to_canonical();
    !forbidden(ip) && (!private(ip) || allow.iter().any(|n| n.contains(&ip)))
}

struct Guard(Arc<Vec<IpNet>>);

impl Resolve for Guard {
    fn resolve(&self, name: Name) -> Resolving {
        let allow = self.0.clone();
        Box::pin(async move {
            let host = name.as_str().to_string();
            let found: Vec<SocketAddr> = tokio::net::lookup_host((host.as_str(), 0)).await?.collect();
            let ok: Vec<SocketAddr> = found.iter().copied().filter(|a| permitted(a.ip(), &allow)).collect();
            if ok.is_empty() && !found.is_empty() {
                return Err(Box::new(EgressError::Blocked(host)) as Box<dyn std::error::Error + Send + Sync>);
            }
            Ok(Box::new(ok.into_iter()) as Addrs)
        })
    }
}

impl Egress {
    pub fn new(allow: Vec<IpNet>) -> anyhow::Result<Self> {
        Self::with_proxy(allow, None)
    }

    /// With a proxy, the proxy resolves names, so it has to enforce the network rules itself.
    pub fn with_proxy(allow: Vec<IpNet>, proxy: Option<&str>) -> anyhow::Result<Self> {
        let allow = Arc::new(allow);
        let mut builder = reqwest::Client::builder().no_proxy();
        builder = match proxy {
            Some(p) => builder.proxy(reqwest::Proxy::all(p)?),
            None => builder.dns_resolver(Arc::new(Guard(allow.clone()))),
        };
        let client = builder
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(Duration::from_secs(5))
            .pool_idle_timeout(Duration::from_secs(60))
            .pool_max_idle_per_host(64)
            .user_agent(concat!("kronborg/", env!("CARGO_PKG_VERSION")))
            .build()?;
        Ok(Self { allow, client })
    }

    /// Literal addresses skip the resolver, so they are checked here. Call before every request.
    pub fn check(&self, url: &str) -> Result<url::Url, EgressError> {
        let bad = || EgressError::BadUrl(url.chars().take(200).collect());
        let u = url::Url::parse(url).map_err(|_| bad())?;
        if !matches!(u.scheme(), "http" | "https") || !u.username().is_empty() || u.password().is_some() {
            return Err(bad());
        }
        let ip = match u.host().ok_or_else(bad)? {
            url::Host::Ipv4(v) => Some(IpAddr::V4(v)),
            url::Host::Ipv6(v) => Some(IpAddr::V6(v)),
            url::Host::Domain(_) => None,
        };
        match ip {
            Some(ip) if !permitted(ip, &self.allow) => Err(EgressError::Blocked(ip.to_string())),
            _ => Ok(u),
        }
    }

    /// Whether a request to `url` stays inside the networks that the operator opened with
    /// `KRONBORG_EGRESS_ALLOW`: every address it can be connected to is in one of them. A name is
    /// looked up for this, and a name that is not found is not inside.
    ///
    /// Asked before something that must not travel in the open is sent without encryption.
    pub async fn inside(&self, url: &url::Url) -> bool {
        let within = |ip: IpAddr| {
            let ip = ip.to_canonical();
            !forbidden(ip) && self.allow.iter().any(|n| n.contains(&ip))
        };
        match url.host() {
            Some(url::Host::Ipv4(v)) => within(IpAddr::V4(v)),
            Some(url::Host::Ipv6(v)) => within(IpAddr::V6(v)),
            Some(url::Host::Domain(name)) => {
                let Ok(found) = tokio::net::lookup_host((name, 0)).await else { return false };
                // The addresses the client would connect to are the permitted ones. All of them have to be inside.
                let reachable: Vec<IpAddr> = found.map(|a| a.ip()).filter(|ip| permitted(*ip, &self.allow)).collect();
                !reachable.is_empty() && reachable.into_iter().all(within)
            }
            None => false,
        }
    }
}

/// The host and the port that an address leads to, in one spelling: lower case, without a dot at
/// the end of the name, the port written out, and an IPv4 address that is written as IPv6 as IPv4.
/// Two addresses with the same answer reach the same listener, whatever their scheme and path say.
pub fn host_and_port(url: &str) -> Option<String> {
    let u = url::Url::parse(url).ok()?;
    let host = match u.host()? {
        url::Host::Domain(d) => d.trim_end_matches('.').to_ascii_lowercase(),
        url::Host::Ipv4(v) => v.to_string(),
        url::Host::Ipv6(v) => match IpAddr::V6(v).to_canonical() {
            IpAddr::V4(v4) => v4.to_string(),
            v6 => format!("[{v6}]"),
        },
    };
    Some(format!("{host}:{}", u.port_or_known_default()?))
}

/// The addresses that a host leads to. A name is looked up, for three seconds at the most, and a
/// name that is not found leads nowhere.
async fn leads_to(host: url::Host<&str>, port: u16) -> Vec<IpAddr> {
    match host {
        url::Host::Ipv4(v) => vec![IpAddr::V4(v)],
        url::Host::Ipv6(v) => vec![IpAddr::V6(v).to_canonical()],
        url::Host::Domain(name) => {
            let name = name.trim_end_matches('.');
            match tokio::time::timeout(Duration::from_secs(3), tokio::net::lookup_host((name, port))).await {
                Ok(Ok(found)) => found.map(|a| a.ip().to_canonical()).collect(),
                _ => Vec::new(),
            }
        }
    }
}

/// Where two addresses lead to the same listener, the address and port that they share: their
/// ports are equal, and once their names are looked up they have an address in common.
///
/// This is asked of two addresses that are spelled differently (`host_and_port` says whether two
/// are one spelling). Names are looked up at the moment of asking, both at once, so the answer can
/// be another one later, and a name that is not found shares nothing with anything.
pub async fn same_machine(a: &str, b: &str) -> Option<String> {
    let (a, b) = (url::Url::parse(a).ok()?, url::Url::parse(b).ok()?);
    let port = a.port_or_known_default()?;
    if b.port_or_known_default()? != port {
        return None;
    }
    let (a, b) = tokio::join!(leads_to(a.host()?, port), leads_to(b.host()?, port));
    let shared = a.into_iter().find(|ip| b.contains(ip))?;
    Some(SocketAddr::new(shared, port).to_string())
}

/// Reads a body but stops at `limit` bytes. The flag says whether it was cut.
pub async fn read_capped(mut res: reqwest::Response, limit: usize) -> reqwest::Result<(Vec<u8>, bool)> {
    let mut out = Vec::with_capacity(res.content_length().unwrap_or(0).min(limit as u64) as usize);
    while let Some(chunk) = res.chunk().await? {
        if out.len() + chunk.len() > limit {
            out.extend_from_slice(&chunk[..limit - out.len()]);
            return Ok((out, true));
        }
        out.extend_from_slice(&chunk);
    }
    Ok((out, false))
}

/// `scheme://host[:port]`, the unit credentials are bound to.
pub fn origin(url: &str) -> Option<String> {
    let o = url::Url::parse(url).ok()?.origin();
    o.is_tuple().then(|| o.ascii_serialization())
}

/// An error chain as one line, since the useful part is usually the innermost cause.
pub fn explain(e: &dyn std::error::Error) -> String {
    let mut out = e.to_string();
    let mut cur = e.source();
    while let Some(s) = cur {
        let t = s.to_string();
        if !out.contains(&t) {
            out = format!("{out}: {t}");
        }
        cur = s.source();
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn one_listener_has_one_spelling() {
        let same = |a: &str, b: &str| host_and_port(a).is_some() && host_and_port(a) == host_and_port(b);
        assert!(same("https://api.example.com", "https://API.Example.COM:443/oauth/token"));
        assert!(same("https://api.example.com", "https://api.example.com./x?y=1"));
        assert!(same("https://api.example.com", "http://api.example.com:443"), "the scheme does not make another listener");
        assert!(same("http://127.0.0.1:8080/v1", "http://[::ffff:127.0.0.1]:8080"));
        assert!(same("http://127.0.0.1/", "http://2130706433:80/"));
        assert!(!same("https://api.example.com", "https://login.example.com"));
        assert!(!same("https://api.example.com", "https://api.example.com:8443"));
        assert!(!same("https://api.example.com", "https://api.example.com.evil.test"));
        assert_eq!(host_and_port("not an address"), None);
    }

    #[tokio::test]
    async fn another_name_for_one_machine_is_found_by_where_it_leads() {
        // A name for this machine, and the address it stands for.
        assert_eq!(same_machine("http://127.0.0.1:8650/v1", "http://localhost:8650/token").await.as_deref(), Some("127.0.0.1:8650"));
        assert_eq!(same_machine("http://LOCALHOST.:8650/token", "http://[::ffff:127.0.0.1]:8650").await.as_deref(), Some("127.0.0.1:8650"));
        // Another port is another listener, and so is another address.
        assert_eq!(same_machine("http://127.0.0.1:8650/v1", "http://localhost:8651/token").await, None);
        assert_eq!(same_machine("http://127.0.0.1:8650/v1", "http://127.0.0.2:8650/token").await, None);
        // The scheme's own port counts where none is written.
        assert_eq!(same_machine("http://127.0.0.1/v1", "http://localhost:80/token").await.as_deref(), Some("127.0.0.1:80"));
        assert_eq!(same_machine("https://127.0.0.1/v1", "http://localhost/token").await, None);
        // A name that is not found shares nothing, and neither does what is no address.
        assert_eq!(same_machine("http://127.0.0.1:8650", "http://no-such-name.invalid:8650/token").await, None);
        assert_eq!(same_machine("http://127.0.0.1:8650", "not an address").await, None);
    }

    #[tokio::test]
    async fn inside_means_every_address_is_in_an_opened_network() {
        let at = |u: &str| url::Url::parse(u).unwrap();
        let none = Egress::new(vec![]).unwrap();
        let loopback = Egress::new(vec!["127.0.0.0/8".parse().unwrap()]).unwrap();
        assert!(!none.inside(&at("http://127.0.0.1:9/token")).await);
        assert!(loopback.inside(&at("http://127.0.0.1:9/token")).await);
        assert!(loopback.inside(&at("http://[::ffff:127.0.0.1]:9/token")).await);
        assert!(!loopback.inside(&at("http://10.0.0.8/token")).await);
        assert!(!loopback.inside(&at("http://93.184.216.34/token")).await, "a public address is not inside, it is merely reachable");
        assert!(!loopback.inside(&at("http://169.254.169.254/token")).await);
        assert!(!loopback.inside(&at("http://no-such-name.invalid/token")).await);
    }

    #[test]
    fn blocks_private_space_and_never_allows_metadata() {
        let none = Egress::new(vec![]).unwrap();
        for u in [
            "http://127.0.0.1/",
            "http://10.0.0.8/",
            "http://[::1]/",
            "http://[::ffff:127.0.0.1]/",
            "http://2130706433/",
            "http://0x7f.1/",
            "http://169.254.169.254/",
            "http://100.64.0.1/",
            "http://0.0.0.0/",
            "file:///etc/passwd",
            "http://user:pw@example.com/",
            "nonsense",
            "http://[64:ff9b::7f00:1]/",
        ] {
            assert!(none.check(u).is_err(), "{u}");
        }
        assert!(none.check("https://93.184.216.34/x").is_ok());
        let all = Egress::new(vec!["0.0.0.0/0".parse().unwrap(), "::/0".parse().unwrap()]).unwrap();
        assert!(all.check("http://10.0.0.8/").is_ok());
        assert!(all.check("http://169.254.169.254/latest").is_err());
        assert!(all.check("http://[fe80::1]/").is_err());
    }

    #[tokio::test]
    async fn names_that_resolve_to_private_addresses_are_blocked() {
        let e = Egress::new(vec![]).unwrap();
        let err = e.client.get("http://localhost:9/").send().await.unwrap_err();
        assert!(explain(&err).contains("private or reserved"), "{}", explain(&err));
    }
}
