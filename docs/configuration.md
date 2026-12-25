# Configuration

Every setting is an environment variable and a flag of `toolgantry serve`. For example, `TOOLGANTRY_PUBLIC_URL` is `--public-url`. Everything about services, servers and access lives in the database and is changed in the console or through the [API](api.md).

| Variable | Default | Meaning |
|---|---|---|
| `TOOLGANTRY_LISTEN` | `127.0.0.1:8080` (`0.0.0.0:8080` in the image) | Address to listen on |
| `TOOLGANTRY_PUBLIC_URL` | `http://127.0.0.1:8080` | The URL clients use. OAuth audiences and the allowed browser origin come from it |
| `TOOLGANTRY_DATABASE_URL` | SQLite in the data directory | `sqlite://path` for one instance, `postgres://...` for several |
| `TOOLGANTRY_DATA_DIR` | `./data` (`/data` in the image) | SQLite database and generated master key |
| `TOOLGANTRY_MASTER_KEY` | Generated with SQLite, required with PostgreSQL | 32 bytes as base64 or hex. Encrypts upstream credentials and signs the audit log |
| `TOOLGANTRY_BOOTSTRAP_TOKEN` | Generated and printed once | First administrator's token, starting with `tgo_` |
| `TOOLGANTRY_OIDC_ISSUERS` | none | Trusted OpenID Connect issuers, comma separated |
| `TOOLGANTRY_OIDC_AUDIENCES` | none | Extra accepted `aud` values for MCP requests |
| `TOOLGANTRY_OIDC_SCOPE` | `mcp:tools` | Scope a caller's token must carry. Empty skips the check |
| `TOOLGANTRY_OIDC_GROUPS_CLAIM` | `groups` | Claim that lists a user's groups |
| `TOOLGANTRY_ROLE_GROUP_PREFIX` | `toolgantry-` | Groups with this prefix give operator roles |
| `TOOLGANTRY_TWO_PERSON_REVIEW` | `false` (`true` in the Helm chart) | Refuse approval by a revision's own authors |
| `TOOLGANTRY_ALLOWED_ORIGINS` | none | Browser origins that may call the gateway, besides its own |
| `TOOLGANTRY_EGRESS_ALLOW` | none | Private networks the gateway may call, as CIDRs |
| `TOOLGANTRY_EGRESS_PROXY` | none | Forward proxy for outbound requests. The proxy must then block private addresses itself |
| `TOOLGANTRY_DRIFT_INTERVAL` | `900` | Seconds between checks of registered sources. `0` turns them off |
| `TOOLGANTRY_AUDIT_SYNC` | `false` | Return a result only once its audit record is committed |
| `TOOLGANTRY_MAX_REQUEST_BYTES` | `1048576` | Largest MCP request body |
| `TOOLGANTRY_PUBLIC_METRICS` | `false` | Serve `/metrics` without a token |
| `TOOLGANTRY_LOG_JSON` | `false` | Log as JSON |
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
