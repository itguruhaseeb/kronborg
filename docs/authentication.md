# Sign-in and OAuth

There are two separate audiences: **callers** use MCP servers, and **operators** use the console and management API. A credential for one never works for the other.

## Callers

**API keys** (`kbk_...`) belong to an [agent](governance.md#agents): one assistant, pipeline or application. They are shown once, stored as a hash, can expire and can be revoked. Revoking takes effect within about a second on every replica. An agent can also be [paused](governance.md#pause-and-stop), which leaves its keys as they are.

**Access tokens** come from your identity provider. Set its issuer:

```bash
KRONBORG_OIDC_ISSUERS=https://login.example.com/realms/work
```

The gateway acts as an OAuth resource server. It publishes [protected resource metadata](https://www.rfc-editor.org/rfc/rfc9728) for each MCP server and points clients to it when they arrive without a token. A token is accepted when all of this holds:

- It is a JWT signed with an asymmetric key that the issuer publishes.
- `iss` is a configured issuer, and `exp`, `nbf` and `sub` are valid.
- `aud` is the MCP server's URL, such as `https://mcp.example.com/mcp/support`, or the gateway's public URL. If your provider cannot set these, list what it does set in `KRONBORG_OIDC_AUDIENCES`. A client finds the first in the resource metadata the `401` points to, at `/.well-known/oauth-protected-resource/mcp/<server>`. The second is named by the document at `/.well-known/oauth-protected-resource` without a path, for a client that looks only there.
- `scope` or `scp` contains `mcp:tools`. Change this with `KRONBORG_OIDC_SCOPE`, or set it empty to skip the check.

The user's groups come from the `groups` claim (`KRONBORG_OIDC_GROUPS_CLAIM`), for rules such as `group:support`.

A token that the identity provider gave without a sign-in, for an identity assertion from the company's provider, is taken in the same way: [Enterprise-Managed Authorization](claude-connector.md) says what was run and lists Claude's connector requirements one by one.

By default the API behind a tool does not learn who the person is: every caller shares the service's credential. A service can exchange the person's token for one of their own at the API instead, or let each person connect the account they have at the API. [Each caller as themselves at your API](upstream-identity.md) has the settings.

The issuer's signing keys are kept for an hour. They are read again when a token names a key that is not among them, at most every 30 seconds for each issuer. While an issuer does not answer, the keys it gave last stay valid, and nobody who signs in elsewhere waits for it.

### More than one issuer

`KRONBORG_OIDC_ISSUERS` takes several issuers, separated by commas. Two issuers can give two people the same subject and two groups the same name. So with more than one issuer, a name says which issuer it is from:

```
user:https://login.example.com/realms/work#alice
group:https://login.partner.example#support
```

This is the form for [access rules](governance.md#access-rules) and for [pausing a person](governance.md#pause-and-stop), and the form in which the audit log, the limits and the reviews name a person. A rule without an issuer, such as `user:alice`, then matches nobody. The management API refuses a new rule like that. A server that still has one from the time with one issuer is marked in the console and shows it under `unmatched`, with the reason.

With one issuer, names stay as short as they were (`user:alice`, `group:support`), and the long form works as well. So rewrite the rules in the long form before you add a second issuer, and nothing stops matching when you do. [Two-person review](governance.md#reviews) takes `user:alice` and `user:<issuer>#alice` for one person, so nobody can approve their own revision because their name changed in between.

An issuer's address has no `#`. An entry with one is ignored, and the log says so at startup.

The gateway never forwards a caller's token upstream. It calls the API with the service's own credential.

## Operators

| Role | May |
|---|---|
| `publisher` | Register services, submit revisions and edit pending ones |
| `reviewer` | Approve, reject and edit pending revisions |
| `auditor` | Read the audit log and [runs](governance.md#runs) |
| `approver` | [Pause](governance.md#pause-and-stop) agents and people, and stop all agent traffic. Resuming takes an administrator. Read [runs](governance.md#runs), and not the audit log |
| `admin` | Everything, including servers, agents and operators |

Every operator can read the configuration, without secrets.

Operators sign in with a token (`kbo_...`) that an administrator creates under **Operators**. With more than one replica, a new token is known to every replica within about a second; until then a replica that has not learned of it answers 401. The first administrator uses the bootstrap token. After creating your own, revoke that one, unless your team will sign in through the company's provider and switch operator tokens off: then the first administrator's token is the [emergency token](sign-in.md#the-emergency-token), the one token that still works on the day the provider does not. Keep it in the company's password vault, or issue a new emergency token later under **Settings, Sign-in**.

The management API also accepts access tokens from the configured issuer with the audience `<public URL>/api`. Groups named `kronborg-admin`, `kronborg-publisher`, `kronborg-reviewer`, `kronborg-auditor` and `kronborg-approver` give the roles. Change the prefix with `KRONBORG_ROLE_GROUP_PREFIX`. Where the issuer names groups by an id, as Microsoft Entra ID does, name the group of each role with `KRONBORG_ROLE_GROUPS=admin=<id>,auditor=<id>`: then only those groups give a role, and a group that is merely called `kronborg-admin` gives none.

A role is a group name, and a group name means what one issuer says it means. So with more than one issuer, name the one that signs operators in with `KRONBORG_OIDC_OPERATOR_ISSUER`. Tokens of the other issuers never give a role. Without that setting, operators sign in with operator tokens only, and the log says so at startup.

The console signs people in through the same issuer once the gateway is registered there as a client: see [Sign-in to the console](sign-in.md). Without that, the console takes an operator token in its sign-in form and keeps an encrypted, HTTP-only session cookie for 8 hours.
