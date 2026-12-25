use clap::Args;
use ipnet::IpNet;
use std::path::PathBuf;

/// Every option is also an environment variable, so a container needs no config file.
#[derive(Debug, Clone, Args)]
pub struct Config {
    /// Address to listen on.
    #[arg(long, env = "TOOLGANTRY_LISTEN", default_value = "127.0.0.1:8080")]
    pub listen: String,

    /// URL clients use to reach the gateway. OAuth audiences are derived from it.
    #[arg(long, env = "TOOLGANTRY_PUBLIC_URL", default_value = "http://127.0.0.1:8080")]
    pub public_url: String,

    /// `sqlite://path` for one instance, or `postgres://...` for several.
    #[arg(long, env = "TOOLGANTRY_DATABASE_URL", hide_env_values = true)]
    pub database_url: Option<String>,

    /// Holds the SQLite database and generated keys when they are not configured.
    #[arg(long, env = "TOOLGANTRY_DATA_DIR", default_value = "./data")]
    pub data_dir: PathBuf,

    /// 32 bytes, base64 or hex. Encrypts upstream credentials and signs the audit log.
    #[arg(long, env = "TOOLGANTRY_MASTER_KEY", hide_env_values = true)]
    pub master_key: Option<String>,

    /// Token for the first administrator. Generated and printed once if unset.
    #[arg(long, env = "TOOLGANTRY_BOOTSTRAP_TOKEN", hide_env_values = true)]
    pub bootstrap_token: Option<String>,

    /// Trusted OpenID Connect issuers, comma separated.
    #[arg(long, env = "TOOLGANTRY_OIDC_ISSUERS", value_delimiter = ',')]
    pub oidc_issuers: Vec<String>,

    /// Extra accepted `aud` values for MCP requests, for issuers without RFC 8707.
    #[arg(long, env = "TOOLGANTRY_OIDC_AUDIENCES", value_delimiter = ',')]
    pub oidc_audiences: Vec<String>,

    /// Scope an access token must carry to use MCP endpoints.
    #[arg(long, env = "TOOLGANTRY_OIDC_SCOPE", default_value = "mcp:tools")]
    pub oidc_scope: String,

    /// Claim that lists a user's groups.
    #[arg(long, env = "TOOLGANTRY_OIDC_GROUPS_CLAIM", default_value = "groups")]
    pub oidc_groups_claim: String,

    /// Groups named `<prefix>admin`, `<prefix>publisher`, `<prefix>reviewer` and `<prefix>auditor` get that role.
    #[arg(long, env = "TOOLGANTRY_ROLE_GROUP_PREFIX", default_value = "toolgantry-")]
    pub role_group_prefix: String,

    /// Refuse to let the person who submitted a revision approve it.
    #[arg(long, env = "TOOLGANTRY_TWO_PERSON_REVIEW", default_value_t = false)]
    pub two_person_review: bool,

    /// Browser origins allowed to call the gateway, besides its own.
    #[arg(long, env = "TOOLGANTRY_ALLOWED_ORIGINS", value_delimiter = ',')]
    pub allowed_origins: Vec<String>,

    /// Private networks upstream APIs may live in, as CIDRs. Everything private is blocked otherwise.
    #[arg(long, env = "TOOLGANTRY_EGRESS_ALLOW", value_delimiter = ',', value_parser = network)]
    pub egress_allow: Vec<Option<IpNet>>,

    /// Forward proxy for all outbound requests. The proxy must then block private addresses itself.
    #[arg(long, env = "TOOLGANTRY_EGRESS_PROXY", hide_env_values = true)]
    pub egress_proxy: Option<String>,

    /// Seconds between checks of registered sources for changes. 0 disables them.
    #[arg(long, env = "TOOLGANTRY_DRIFT_INTERVAL", default_value_t = 900)]
    pub drift_interval: u64,

    /// Wait for the audit record to be committed before returning a tool result.
    #[arg(long, env = "TOOLGANTRY_AUDIT_SYNC", default_value_t = false)]
    pub audit_sync: bool,

    /// Largest accepted MCP request body, in bytes.
    #[arg(long, env = "TOOLGANTRY_MAX_REQUEST_BYTES", default_value_t = 1_048_576)]
    pub max_request_bytes: usize,

    /// Serve `/metrics` without a token. Otherwise it needs an operator token.
    #[arg(long, env = "TOOLGANTRY_PUBLIC_METRICS", default_value_t = false)]
    pub public_metrics: bool,

    /// Log as JSON.
    #[arg(long, env = "TOOLGANTRY_LOG_JSON", default_value_t = false)]
    pub log_json: bool,
}

/// Deployment templates pass an empty variable for an empty list, so empty items count as nothing.
fn network(s: &str) -> Result<Option<IpNet>, String> {
    match s.trim() {
        "" => Ok(None),
        s => s.parse().map(Some).map_err(|_| format!("{s} is not a network like 10.0.0.0/8")),
    }
}

impl Config {
    pub fn public_url(&self) -> &str {
        self.public_url.trim_end_matches('/')
    }

    pub fn is_postgres(&self) -> bool {
        self.database_url.as_deref().is_some_and(|u| u.starts_with("postgres"))
    }

    pub fn issuers(&self) -> impl Iterator<Item = &str> {
        self.oidc_issuers.iter().map(|s| s.trim()).filter(|s| !s.is_empty())
    }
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

    #[test]
    fn empty_lists_mean_none() {
        let c = Cli::parse_from(["x", "--egress-allow", "", "--oidc-issuers", ""]).config;
        assert_eq!((c.egress_allow.iter().flatten().count(), c.issuers().count()), (0, 0));
        let c = Cli::parse_from(["x", "--egress-allow", "10.0.0.0/8, fd00::/8"]).config;
        assert_eq!(c.egress_allow.iter().flatten().count(), 2);
        assert!(Cli::try_parse_from(["x", "--egress-allow", "ten"]).is_err());
    }
}
