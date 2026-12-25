# Sign-in and OAuth

There are two separate audiences: **callers** use MCP servers, and **operators** use the console and management API. A credential for one never works for the other.

## Callers

**API keys** (`tgk_...`) belong to a consumer, such as one agent or application. They are shown once, stored as a hash, can expire and can be revoked. Revoking takes effect within about a second on every replica.

**Access tokens** come from your identity provider. Set its issuer:

```bash
TOOLGANTRY_OIDC_ISSUERS=https://login.example.com/realms/work
```

The gateway acts as an OAuth resource server. It publishes [protected resource metadata](https://www.rfc-editor.org/rfc/rfc9728) for each MCP server and points clients to it when they arrive without a token. A token is accepted when all of this holds:

- It is a JWT signed with an asymmetric key that the issuer publishes.
- `iss` is a configured issuer, and `exp`, `nbf` and `sub` are valid.
- `aud` is the MCP server's URL, such as `https://mcp.example.com/mcp/support`, or the gateway's public URL. If your provider cannot set these, list what it does set in `TOOLGANTRY_OIDC_AUDIENCES`.
- `scope` or `scp` contains `mcp:tools`. Change this with `TOOLGANTRY_OIDC_SCOPE`, or set it empty to skip the check.

The user's groups come from the `groups` claim (`TOOLGANTRY_OIDC_GROUPS_CLAIM`), for rules such as `group:support`.

The gateway never forwards a caller's token upstream. It calls the API with the service's own credential.

## Operators

| Role | May |
|---|---|
| `publisher` | Register services, submit revisions and edit pending ones |
| `reviewer` | Approve, reject and edit pending revisions |
| `auditor` | Read the audit log |
| `admin` | Everything, including servers, consumers and operators |

Every operator can read the configuration, without secrets.

Operators sign in with a token (`tgo_...`) that an administrator creates under **Operators**. The first administrator uses the bootstrap token. After creating your own, revoke that one.

The management API also accepts access tokens from the configured issuers with the audience `<public URL>/api`. Groups named `toolgantry-admin`, `toolgantry-publisher`, `toolgantry-reviewer` and `toolgantry-auditor` give the roles. Change the prefix with `TOOLGANTRY_ROLE_GROUP_PREFIX`.

The console itself has no single sign-on button yet. It takes either kind of token in its sign-in form and keeps an encrypted, HTTP-only session cookie for 8 hours.
