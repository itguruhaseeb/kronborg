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
    #[error("{0} is a private or reserved address; add its network to TOOLGANTRY_EGRESS_ALLOW to permit it")]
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
            .user_agent(concat!("toolgantry/", env!("CARGO_PKG_VERSION")))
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
