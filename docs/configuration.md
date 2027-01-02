# Configuration

Every setting is an environment variable and a flag of `kronborg serve`. For example, `KRONBORG_PUBLIC_URL` is `--public-url`. Everything about services, servers and access lives in the database and is changed in the console or through the [API](api.md).

| Variable | Default | Meaning |
|---|---|---|
| `KRONBORG_LISTEN` | `127.0.0.1:8080` (`0.0.0.0:8080` in the image) | Address to listen on |
| `KRONBORG_PUBLIC_URL` | `http://127.0.0.1:8080` | The URL clients use. OAuth audiences and the allowed browser origin come from it |
| `KRONBORG_DATABASE_URL` | SQLite in the data directory | `sqlite://path` for one instance, `postgres://...` for several |
| `KRONBORG_DATA_DIR` | `./data` (`/data` in the image) | SQLite database and generated master key |
| `KRONBORG_MASTER_KEY` | Generated with SQLite, required with PostgreSQL | 32 bytes as base64 or hex. Encrypts upstream credentials and signs the audit log |
| `KRONBORG_BOOTSTRAP_TOKEN` | Generated and printed once | First administrator's token, starting with `kbo_` |
| `KRONBORG_OIDC_ISSUERS` | none | Trusted OpenID Connect issuers, comma separated. With more than one, [names carry the issuer](authentication.md#more-than-one-issuer) |
| `KRONBORG_OIDC_OPERATOR_ISSUER` | the issuer, if there is one | With several issuers: the one whose groups give operator roles |
| `KRONBORG_OIDC_AUDIENCES` | none | Extra accepted `aud` values for MCP requests |
| `KRONBORG_OIDC_SCOPE` | `mcp:tools` | Scope a caller's token must carry. Empty skips the check |
| `KRONBORG_OIDC_GROUPS_CLAIM` | `groups` | Claim that lists a user's groups |
| `KRONBORG_ROLE_GROUP_PREFIX` | `kronborg-` | Groups with this prefix give operator roles |
| `KRONBORG_ROLE_GROUPS` | none | The group that gives each operator role, as `role=group` pairs with commas between them, for a provider that names groups by an id: `admin=4f0c...,auditor=91ab...`. A role can be named more than once. With this set, only these groups give a role and the prefix is not used. A role that does not exist or a pair without a group stops the start |
| `KRONBORG_OIDC_CLIENT_ID` | none | The client the gateway is at the operator issuer. Setting it turns on [sign-in to the console through your provider](sign-in.md) |
| `KRONBORG_OIDC_CLIENT_SECRET` | none | That client's secret, where the provider gave one |
| `KRONBORG_OIDC_CONSOLE_SCOPES` | `openid profile` | Scopes asked for at console sign-in. Some providers give a refresh token only for `offline_access` |
| `KRONBORG_OPERATOR_TOKENS_ON` | `false` | `true` takes operator tokens again at start, where they were [switched off](sign-in.md#if-nobody-can-sign-in) in the console, and writes that to the audit log. For the day nobody can sign in. While it is set, they cannot be switched off |
| `KRONBORG_SESSION_HOURS` | `12` | Hours after which a console session from your provider ends, whatever the provider says. 1 to 168 |
| `KRONBORG_CONNECTION_IDLE_DAYS` | `90` | Days after which an [account that a person connected](upstream-identity.md#when-a-connection-ends) at an API ends when no call used it. 0 keeps it until somebody ends it. 0 to 3650 |
| `KRONBORG_TWO_PERSON_REVIEW` | `false` (`true` in the Helm chart) | Refuse approval by a revision's own authors |
| `KRONBORG_AUDIT_RETENTION_DAYS` | none (`auditRetentionDays` in the Helm chart) | Days that audit records are kept. Older ones are removed and a signed checkpoint stands in their place, see [how long records are kept](governance.md#how-long-records-are-kept). Not set, every record is kept. At least 1 |
| `KRONBORG_ALLOWED_ORIGINS` | none | Browser origins whose pages may call MCP endpoints, besides the gateway's own. They get the answers a browser asks for first (CORS) |
| `KRONBORG_EGRESS_ALLOW` | none | Private networks the gateway may call, as CIDRs |
| `KRONBORG_EGRESS_PROXY` | none | Forward proxy for outbound requests. The proxy must then block private addresses itself |
| `KRONBORG_DRIFT_INTERVAL` | `900` | Seconds between checks of registered sources. `0` turns them off |
| `KRONBORG_MAX_CONFIG_AGE` | `60` | Seconds for which a replica serves agents without having read the database. After that it refuses agent traffic and reports not ready, because a [pause or a stop](governance.md#pause-and-stop) may not have reached it. `0` turns this off. [What to choose](deployment.md#when-things-fail) |
| `KRONBORG_APPROVAL_EXPIRY` | `3600` | Seconds a call waits in the [approvals inbox](governance.md#approvals-inbox) before its request expires. From 60 to 86400 |
| `KRONBORG_APPROVAL_WEBHOOK_URL` | none | Where a notice goes when a call starts to wait for an approver. The address must be one the gateway may call, so a private one needs `KRONBORG_EGRESS_ALLOW`. A Slack webhook address is a secret: the gateway writes it into no log line and no answer, and does not start when it is not an absolute http or https URL |
| `KRONBORG_APPROVAL_WEBHOOK_FORMAT` | `generic` | `generic` sends JSON, signed with the secret. `slack` sends one line of text for a Slack incoming webhook |
| `KRONBORG_APPROVAL_WEBHOOK_SECRET` | none | Signs notices in the format `generic`. Required there, at least 16 characters |
| `KRONBORG_AUDIT_SYNC` | `false` | Return a result only once its audit record is committed |
| `KRONBORG_MAX_REQUEST_BYTES` | `1048576` | Largest MCP request body |
| `KRONBORG_MODEL_MAX_REQUEST_BYTES` | `20971520` | Largest request to a [model route](models.md) |
| `KRONBORG_MODEL_MAX_CONCURRENT` | `8` | Requests to models that one agent may have running at once |
| `KRONBORG_MODEL_MEDIA_TOKENS` | `1600` | Tokens reserved against a budget for each picture or file in a request to a model |
| `KRONBORG_MODEL_TIMEOUT` | `600` | Seconds a request to a model may take, streamed or not |
| `KRONBORG_OIDC_MODEL_SCOPE` | `models:use` | Scope a signed-in caller's token must carry on a model route. Empty skips the check |
| `KRONBORG_OTLP_ENDPOINT` | none | Address of an OpenTelemetry collector that takes OTLP over HTTP, such as `http://otel-collector:4318`. `/v1/traces` is added. When set, every tool call and every request to a model is sent as a span. See [deployment](deployment.md#traces) |
| `KRONBORG_OTLP_HEADERS` | none | Headers for the collector, as `Name=value,Other=value`. For a collector that wants a key, so treat it as a secret |
| `KRONBORG_OTLP_SERVICE_NAME` | `kronborg` | The `service.name` the spans carry |
| `KRONBORG_PUBLIC_METRICS` | `false` | Serve `/metrics` without a token |
| `KRONBORG_LOG_JSON` | `false` | Log as JSON |
| `RUST_LOG` | `info` | Log filter |

## Per service

Set these in a service's settings.

| Setting | Default | Meaning |
|---|---|---|
| `timeout_ms` | `30000` | Longest wait for one call |
| `max_response_bytes` | `1048576` | Larger responses become an error that asks for less |
| `retries` | `2` | Extra attempts, only for tools that are safe to repeat |
| `quarantine_on_drift` | `false` | Withhold changed tools until review |

After 5 failures in a row, the gateway pauses calls to a service for 10 seconds.
