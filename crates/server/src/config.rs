use crate::domain::Role;
use clap::Args;
use ipnet::IpNet;
use std::path::PathBuf;

/// Every option is also an environment variable, so a container needs no config file.
#[derive(Debug, Clone, Args)]
pub struct Config {
    /// Address to listen on.
    #[arg(long, env = "KRONBORG_LISTEN", default_value = "127.0.0.1:8080")]
    pub listen: String,

    /// URL clients use to reach the gateway. OAuth audiences are derived from it.
    #[arg(long, env = "KRONBORG_PUBLIC_URL", default_value = "http://127.0.0.1:8080")]
    pub public_url: String,

    /// `sqlite://path` for one instance, or `postgres://...` for several.
    #[arg(long, env = "KRONBORG_DATABASE_URL", hide_env_values = true)]
    pub database_url: Option<String>,

    /// Holds the SQLite database and generated keys when they are not configured.
    #[arg(long, env = "KRONBORG_DATA_DIR", default_value = "./data")]
    pub data_dir: PathBuf,

    /// 32 bytes, base64 or hex. Encrypts upstream credentials and signs the audit log.
    #[arg(long, env = "KRONBORG_MASTER_KEY", hide_env_values = true)]
    pub master_key: Option<String>,

    /// Token for the first administrator. Generated and printed once if unset.
    #[arg(long, env = "KRONBORG_BOOTSTRAP_TOKEN", hide_env_values = true)]
    pub bootstrap_token: Option<String>,

    /// Trusted OpenID Connect issuers, comma separated.
    #[arg(long, env = "KRONBORG_OIDC_ISSUERS", value_delimiter = ',')]
    pub oidc_issuers: Vec<String>,

    /// The issuer whose tokens sign operators in to the management API. Needed only with more
    /// than one issuer: with one, it is that one.
    #[arg(long, env = "KRONBORG_OIDC_OPERATOR_ISSUER")]
    pub oidc_operator_issuer: Option<String>,

    /// Extra accepted `aud` values for MCP requests, for issuers without RFC 8707.
    #[arg(long, env = "KRONBORG_OIDC_AUDIENCES", value_delimiter = ',')]
    pub oidc_audiences: Vec<String>,

    /// Scope an access token must carry to use MCP endpoints.
    #[arg(long, env = "KRONBORG_OIDC_SCOPE", default_value = "mcp:tools")]
    pub oidc_scope: String,

    /// Claim that lists a user's groups.
    #[arg(long, env = "KRONBORG_OIDC_GROUPS_CLAIM", default_value = "groups")]
    pub oidc_groups_claim: String,

    /// Groups named `<prefix>admin`, `<prefix>approver`, `<prefix>publisher`, `<prefix>reviewer` and `<prefix>auditor` get that role.
    #[arg(long, env = "KRONBORG_ROLE_GROUP_PREFIX", default_value = "kronborg-")]
    pub role_group_prefix: String,

    /// The group that gives each operator role, as `role=group` pairs, for a provider that names
    /// groups by an id: `admin=4f0c...,approver=91ab...`. A role can be named more than once. With
    /// this set, only the groups named here give a role, and the prefix is not used.
    #[arg(long, env = "KRONBORG_ROLE_GROUPS", value_delimiter = ',')]
    pub role_groups: Vec<String>,

    /// Refuse to let the person who submitted a revision approve it.
    #[arg(long, env = "KRONBORG_TWO_PERSON_REVIEW", default_value_t = false)]
    pub two_person_review: bool,

    /// Days that audit records are kept. Older ones are removed, the oldest part of each chain,
    /// and a signed checkpoint stands in their place. Not set: every record is kept.
    #[arg(long, env = "KRONBORG_AUDIT_RETENTION_DAYS", value_parser = clap::value_parser!(i64).range(1..))]
    pub audit_retention_days: Option<i64>,

    /// Browser origins allowed to call the gateway, besides its own.
    #[arg(long, env = "KRONBORG_ALLOWED_ORIGINS", value_delimiter = ',')]
    pub allowed_origins: Vec<String>,

    /// Private networks upstream APIs may live in, as CIDRs. Everything private is blocked otherwise.
    #[arg(long, env = "KRONBORG_EGRESS_ALLOW", value_delimiter = ',', value_parser = network)]
    pub egress_allow: Vec<Option<IpNet>>,

    /// Forward proxy for all outbound requests. The proxy must then block private addresses itself.
    #[arg(long, env = "KRONBORG_EGRESS_PROXY", hide_env_values = true)]
    pub egress_proxy: Option<String>,

    /// Seconds between checks of registered sources for changes. 0 disables them.
    #[arg(long, env = "KRONBORG_DRIFT_INTERVAL", default_value_t = 900)]
    pub drift_interval: u64,

    /// A replica that could not confirm its configuration for this many seconds refuses agent
    /// traffic and reports not ready, because a stop may not have reached it. 0 disables that.
    #[arg(long, env = "KRONBORG_MAX_CONFIG_AGE", default_value_t = 60)]
    pub max_config_age: u64,

    /// Seconds an approval request waits for a decision before it expires. From 60 to 86400.
    #[arg(long, env = "KRONBORG_APPROVAL_EXPIRY", default_value_t = 3600)]
    pub approval_expiry: u64,

    /// Where a notice goes when a call starts to wait for an approver. Empty sends none.
    #[arg(long, env = "KRONBORG_APPROVAL_WEBHOOK_URL", hide_env_values = true)]
    pub approval_webhook_url: Option<String>,

    /// `generic` for signed JSON, or `slack` for a Slack incoming webhook.
    #[arg(long, env = "KRONBORG_APPROVAL_WEBHOOK_FORMAT", default_value = "generic")]
    pub approval_webhook_format: String,

    /// Signs `generic` notices, so that the receiver knows they are from this gateway. At least 16 characters.
    #[arg(long, env = "KRONBORG_APPROVAL_WEBHOOK_SECRET", hide_env_values = true)]
    pub approval_webhook_secret: Option<String>,

    /// Wait for the audit record to be committed before returning a tool result.
    #[arg(long, env = "KRONBORG_AUDIT_SYNC", default_value_t = false)]
    pub audit_sync: bool,

    /// Largest accepted MCP request body, in bytes.
    #[arg(long, env = "KRONBORG_MAX_REQUEST_BYTES", default_value_t = 1_048_576)]
    pub max_request_bytes: usize,

    /// Largest accepted request to a model, in bytes. Images travel in these, so it is far above the one for tools.
    #[arg(long, env = "KRONBORG_MODEL_MAX_REQUEST_BYTES", default_value_t = 20_971_520)]
    pub model_max_request_bytes: usize,

    /// Tokens reserved from an agent's budget for each image or file in a request to a model.
    #[arg(long, env = "KRONBORG_MODEL_MEDIA_TOKENS", default_value_t = 1_600)]
    pub model_media_tokens: u64,

    /// Requests to models that one agent may have running at once.
    #[arg(long, env = "KRONBORG_MODEL_MAX_CONCURRENT", default_value_t = 8)]
    pub model_max_concurrent: u32,

    /// Longest time a request to a model may take, in seconds, streamed answer included.
    #[arg(long, env = "KRONBORG_MODEL_TIMEOUT", default_value_t = 600)]
    pub model_timeout: u64,

    /// The client that the gateway is at the operator issuer, for signing people in to the console
    /// through it. Console sign-in through the provider is offered once this is set.
    #[arg(long, env = "KRONBORG_OIDC_CLIENT_ID")]
    pub oidc_client_id: Option<String>,

    /// That client's secret, where the provider gave one.
    #[arg(long, env = "KRONBORG_OIDC_CLIENT_SECRET", hide_env_values = true)]
    pub oidc_client_secret: Option<String>,

    /// Takes operator tokens again at start, where they were switched off in the console. The way
    /// back when the company's sign-in does not work and the emergency token is lost. While this
    /// is set, operator tokens cannot be switched off.
    #[arg(long, env = "KRONBORG_OPERATOR_TOKENS_ON", default_value_t = false)]
    pub operator_tokens_on: bool,

    /// Scopes asked for at console sign-in. Add `offline_access` where the provider gives a refresh token only for it.
    #[arg(long, env = "KRONBORG_OIDC_CONSOLE_SCOPES", default_value = "openid profile")]
    pub oidc_console_scopes: String,

    /// Hours after which a console session ends and the person signs in again, whatever the provider says. From 1 to 168.
    #[arg(long, env = "KRONBORG_SESSION_HOURS", default_value_t = 12, value_parser = clap::value_parser!(u32).range(1..=168))]
    pub session_hours: u32,

    /// Days after which an account that a person connected at an API is disconnected when no call used it. 0 keeps it until
    /// the person or an administrator ends it.
    #[arg(long, env = "KRONBORG_CONNECTION_IDLE_DAYS", default_value_t = 90, value_parser = clap::value_parser!(u32).range(0..=3650))]
    pub connection_idle_days: u32,

    /// Scope an access token must carry to use model routes. Agent keys need none.
    #[arg(long, env = "KRONBORG_OIDC_MODEL_SCOPE", default_value = "models:use")]
    pub oidc_model_scope: String,

    /// Where spans are sent over OTLP/HTTP as JSON, such as `http://collector:4318`. Nothing is exported without it.
    #[arg(long, env = "KRONBORG_OTLP_ENDPOINT")]
    pub otlp_endpoint: Option<String>,

    /// Headers for the collector, as `name=value` pairs separated by commas.
    #[arg(long, env = "KRONBORG_OTLP_HEADERS", hide_env_values = true)]
    pub otlp_headers: Option<String>,

    /// The `service.name` that exported spans carry.
    #[arg(long, env = "KRONBORG_OTLP_SERVICE_NAME", default_value = "kronborg")]
    pub otlp_service_name: String,

    /// Serve `/metrics` without a token. Otherwise it needs an operator token.
    #[arg(long, env = "KRONBORG_PUBLIC_METRICS", default_value_t = false)]
    pub public_metrics: bool,

    /// Log as JSON.
    #[arg(long, env = "KRONBORG_LOG_JSON", default_value_t = false)]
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

    /// The trusted issuers. An entry with a `#` is left out: no issuer has one, so no token was
    /// ever accepted for it, and a person's name is `<issuer>#<subject>`, which has to read one way.
    pub fn issuers(&self) -> impl Iterator<Item = &str> {
        self.oidc_issuers.iter().map(|s| s.trim()).filter(|s| !s.is_empty() && !s.contains('#'))
    }

    /// Entries of the issuer list that cannot be issuers.
    pub fn unusable_issuers(&self) -> impl Iterator<Item = &str> {
        self.oidc_issuers.iter().map(|s| s.trim()).filter(|s| s.contains('#'))
    }

    /// Whether a person's name has to say which issuer it is from.
    pub fn several_issuers(&self) -> bool {
        self.issuers().nth(1).is_some()
    }

    /// The issuer that may sign operators in. Roles come from group names, and a group name means
    /// what one issuer says it means, so with several issuers the configuration has to name one.
    pub fn operator_issuer(&self) -> Option<&str> {
        match self.oidc_operator_issuer.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            Some(named) => Some(named),
            None if self.several_issuers() => None,
            None => self.issuers().next(),
        }
    }

    /// The groups that give operator roles by name of their own, as (role, group). Empty where roles go by the prefix.
    pub fn role_groups(&self) -> Result<Vec<(Role, String)>, String> {
        let mut out = Vec::new();
        for pair in self.role_groups.iter().map(|p| p.trim()).filter(|p| !p.is_empty()) {
            let wrong = |why: &str| {
                format!(
                    "KRONBORG_ROLE_GROUPS: \"{pair}\" {why}. Write role=group pairs with commas between them, such as admin=4f0c2a9e,auditor=91ab77d0"
                )
            };
            let (role, group) = pair.split_once('=').ok_or_else(|| wrong("has no = sign"))?;
            let role = match role.trim() {
                "admin" => Role::Admin,
                "approver" => Role::Approver,
                "publisher" => Role::Publisher,
                "reviewer" => Role::Reviewer,
                "auditor" => Role::Auditor,
                _ => return Err(wrong("names a role that does not exist: the roles are admin, approver, publisher, reviewer and auditor")),
            };
            if group.trim().is_empty() {
                return Err(wrong("names no group"));
            }
            out.push((role, group.trim().to_string()));
        }
        Ok(out)
    }

    /// What is wrong with the settings, if anything, in words for whoever starts the gateway.
    pub fn check(&self) -> Result<(), String> {
        self.role_groups()?;
        if let Some(named) = self.oidc_operator_issuer.as_deref().map(str::trim).filter(|s| !s.is_empty())
            && !self.issuers().any(|i| i == named)
        {
            return Err(format!("KRONBORG_OIDC_OPERATOR_ISSUER: {named} is not among KRONBORG_OIDC_ISSUERS"));
        }
        if !(60..=86_400).contains(&self.approval_expiry) {
            return Err("KRONBORG_APPROVAL_EXPIRY must be between 60 and 86400 seconds".into());
        }
        if let Some(url) = self.approval_webhook() {
            // The value is not repeated: with Slack the address is the secret.
            if !reqwest::Url::parse(url).is_ok_and(|u| matches!(u.scheme(), "http" | "https") && u.has_host()) {
                return Err("KRONBORG_APPROVAL_WEBHOOK_URL is not an absolute http or https URL".into());
            }
            let secret = self.approval_webhook_secret.as_deref().map(str::trim).unwrap_or_default();
            match self.approval_webhook_format.trim() {
                "slack" => {}
                "generic" if secret.chars().count() >= 16 => {}
                "generic" => {
                    return Err("KRONBORG_APPROVAL_WEBHOOK_SECRET must have at least 16 characters: it signs each notice, \
                                and the receiver cannot tell a notice from a forgery without it"
                        .into());
                }
                other => return Err(format!("KRONBORG_APPROVAL_WEBHOOK_FORMAT: {other} is neither generic nor slack")),
            }
        }
        Ok(())
    }

    /// Where notices about waiting approvals go, if anywhere.
    pub fn approval_webhook(&self) -> Option<&str> {
        self.approval_webhook_url.as_deref().map(str::trim).filter(|u| !u.is_empty())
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
    fn role_groups_are_pairs_of_a_role_that_exists_and_a_group() {
        let with = |v: &str| Cli::parse_from(["x", "--role-groups", v]).config;
        assert_eq!(Cli::parse_from(["x"]).config.role_groups(), Ok(vec![]));
        assert_eq!(with("").role_groups(), Ok(vec![]), "an empty setting is no setting");
        let c = with("admin=4f0c2a9e-0000-4000-8000-000000000001, auditor = Audit Team ,admin=second");
        let want = vec![
            (Role::Admin, "4f0c2a9e-0000-4000-8000-000000000001".to_string()),
            (Role::Auditor, "Audit Team".into()),
            (Role::Admin, "second".into()),
        ];
        assert_eq!((c.role_groups(), c.check()), (Ok(want), Ok(())));
        for wrong in ["owner=abc", "admin=", "admin", "=abc", "admin=a,root=b", "Admin=a"] {
            let e = with(wrong).check().expect_err(wrong);
            assert!(e.starts_with("KRONBORG_ROLE_GROUPS: ") && e.contains("role=group"), "{wrong}: {e}");
        }
        assert!(with("owner=abc").check().unwrap_err().contains("admin, approver, publisher, reviewer and auditor"));
    }

    #[test]
    fn empty_lists_mean_none() {
        let c = Cli::parse_from(["x", "--egress-allow", "", "--oidc-issuers", ""]).config;
        assert_eq!((c.egress_allow.iter().flatten().count(), c.issuers().count()), (0, 0));
        let c = Cli::parse_from(["x", "--egress-allow", "10.0.0.0/8, fd00::/8"]).config;
        assert_eq!(c.egress_allow.iter().flatten().count(), 2);
        assert!(Cli::try_parse_from(["x", "--egress-allow", "ten"]).is_err());
    }

    #[test]
    fn who_signs_operators_in() {
        let with = |args: &[&str]| Cli::parse_from([&["x"], args].concat()).config;
        let one = with(&["--oidc-issuers", "https://a.example"]);
        assert_eq!((one.several_issuers(), one.operator_issuer(), one.check()), (false, Some("https://a.example"), Ok(())));
        let two = with(&["--oidc-issuers", "https://a.example, https://b.example"]);
        assert_eq!((two.several_issuers(), two.operator_issuer(), two.check()), (true, None, Ok(())));
        let named = with(&["--oidc-issuers", "https://a.example,https://b.example", "--oidc-operator-issuer", "https://b.example"]);
        assert_eq!((named.operator_issuer(), named.check()), (Some("https://b.example"), Ok(())));
        assert!(with(&["--oidc-issuers", "https://a.example", "--oidc-operator-issuer", "https://c.example"]).check().is_err());
        let odd = with(&["--oidc-issuers", "https://a.example/#x,https://b.example"]);
        assert_eq!((odd.issuers().collect::<Vec<_>>(), odd.unusable_issuers().count()), (vec!["https://b.example"], 1));
        assert_eq!(with(&[]).operator_issuer(), None);
    }

    #[test]
    fn approvals_have_limits() {
        let with = |args: &[&str]| Cli::parse_from([&["x"], args].concat()).config;
        assert_eq!((with(&[]).approval_expiry, with(&[]).approval_webhook(), with(&[]).check()), (3600, None, Ok(())));
        for ok in ["60", "86400"] {
            assert_eq!(with(&["--approval-expiry", ok]).check(), Ok(()));
        }
        for bad in ["59", "86401"] {
            assert!(with(&["--approval-expiry", bad]).check().is_err(), "{bad}");
        }
        // A notice that nobody can check is not sent: the generic form needs a secret to sign with.
        let hook = ["--approval-webhook-url", "https://hooks.example/kronborg"];
        assert!(with(&hook).check().is_err());
        assert!(with(&[&hook[..], &["--approval-webhook-secret", "too-short"]].concat()).check().is_err());
        let signed = with(&[&hook[..], &["--approval-webhook-secret", "sixteen-or-more-characters"]].concat());
        assert_eq!((signed.check(), signed.approval_webhook()), (Ok(()), Some("https://hooks.example/kronborg")));
        assert_eq!(with(&[&hook[..], &["--approval-webhook-format", "slack"]].concat()).check(), Ok(()));
        assert!(with(&[&hook[..], &["--approval-webhook-format", "teams"]].concat()).check().is_err());
        assert_eq!(with(&["--approval-webhook-url", " "]).approval_webhook(), None);
        // A mistyped address stops the start, and the message does not repeat it: it can be a secret.
        let mistyped =
            with(&["--approval-webhook-url", "hooks.example/services/T0/B0/s3cret", "--approval-webhook-format", "slack"]).check();
        assert!(mistyped.as_ref().is_err_and(|m| m.contains("KRONBORG_APPROVAL_WEBHOOK_URL") && !m.contains("s3cret")), "{mistyped:?}");
    }
}
