# Sign-in to the console

People can sign in to the console with the account they have at your company, through any provider that speaks OpenID Connect. The gateway does the sign-in itself: the browser goes to your provider and comes back with a code, and the gateway exchanges it. No token ever reaches the browser.

Without this, people sign in with operator tokens (`kbo_...`). Both can be in use at once, and you can [switch operator tokens off](#switching-operator-tokens-off) once everybody signs in through the provider.

| Provider | State |
|---|---|
| [Keycloak](#keycloak) 26.4 | Run by us. CI signs in through it in a browser on every change (`make signin-check`) |
| [Microsoft Entra ID](#microsoft-entra-id) | Written from Microsoft's documentation. Not run by us |
| [Okta](#okta) | Written from Okta's documentation. Not run by us |

Any other provider with a discovery document, the authorization code flow and PKCE (S256) should work the same way. If yours does not, [tell us](https://github.com/itguruhaseeb/kronborg/issues).

## Set it up

1. At your provider, register the gateway as a client (also called an application) of the kind for a web application with a server:
   - Redirect address: `<public URL>/api/session/callback`
   - Address after sign-out: `<public URL>/`
   - Flow: authorization code. The gateway always uses PKCE with S256.
   - Let the ID token carry the person's groups in a claim named `groups`, or name your claim with `KRONBORG_OIDC_GROUPS_CLAIM`.
2. Create the groups that give roles in the console, and put people in them: `kronborg-admin`, `kronborg-publisher`, `kronborg-reviewer`, `kronborg-approver`, `kronborg-auditor`. The [roles](authentication.md#operators) are the same as for operator tokens. Another prefix than `kronborg-` is set with `KRONBORG_ROLE_GROUP_PREFIX`. Where the provider sends groups as ids and not as names, say which group gives which role with `KRONBORG_ROLE_GROUPS=admin=<id>,approver=<id>` instead. Only the groups named there then give a role.
3. Start the gateway with:

   ```bash
   KRONBORG_OIDC_ISSUERS=https://id.example.com/realms/acme
   KRONBORG_OIDC_CLIENT_ID=kronborg-console
   KRONBORG_OIDC_CLIENT_SECRET=...        # where the provider gave one
   ```

   With Docker Compose they go into `.env`, and `docker compose up -d` starts the gateway with them. `compose.yaml` hands the gateway the sign-in settings that `.env.example` lists, which are the ones on this page: the client, the scopes, the groups claim, the role groups, the session hours and `KRONBORG_OPERATOR_TOKENS_ON`. With the Helm chart these are `oidc.issuers`, `oidc.console.clientId`, and the key `oidc-client-secret` of your secret with `oidc.console.clientSecretFromSecret: true`. The gateway must be able to reach the provider: if it is on a private network, add it to `KRONBORG_EGRESS_ALLOW`.
4. Open the console. The first page now has **Sign in with your company account**.

With [more than one issuer](authentication.md#more-than-one-issuer), people sign in through the one named by `KRONBORG_OIDC_OPERATOR_ISSUER`. Groups of the other issuers never give a role.

The console has to be served over HTTPS, because the session cookie is marked `Secure`. Chrome and Firefox make an exception for `http://localhost` and `http://127.0.0.1`, which is enough to try it on your own machine. We ran it in Chromium only.

## What a session is

- **In the browser:** one cookie, `__Host-kronborg_session`, with `Secure`, `HttpOnly` and `SameSite=Lax`. It holds a random value and nothing else. Scripts cannot read it.
- **In the database:** a hash of that value, the person (issuer and subject), their roles, and the refresh token, encrypted with the master key. So a session works on every replica, and ends on all of them at once.
- **The person** is known by issuer and subject, as in rules and in the audit log. The console shows the name the provider gives (`name`, or else `preferred_username`) beside it. Nothing is decided or recorded by that name.
- **The name is kept for display.** So that an approval from last week still reads "Ada Example (sub-ada)" and not a bare subject, the gateway keeps what the provider called each person at their last sign-in, in its database, in a table of its own. Every page that names a person shows it with the subject beside it, "Ada Example (sub-ada)", and in a column where people stand beside the gateway's own labels, such as the actor of an audit record or the caller of a run, the label comes first and the name after it, so that no name can be read as another actor: the approvals inbox, runs, undo, agents, services and their revisions, connections, and the audit page. It is in no audit record, log line, metric or trace, and nothing an agent or an API receives carries it. A name goes 90 days after the person last signed in or their session was last renewed. An administrator can remove one person's name at once under Settings, Sign-in, "Names kept for display", or with `POST /api/people/forget`; the removal is recorded by the subject, without the name, and a request for somebody no name is kept for is refused and not recorded. A name that reads like one of the gateway's own labels, such as `operator:bootstrap`, is not taken: that person is shown by the subject alone. A person who signs in again afterwards is known by name again, so a person who is to stay forgotten has to be removed at the provider. People who only call tools through an MCP client and never open the console have no name here.
- **Roles** come from the person's groups in the ID token, with the same mapping as for bearer tokens. A person whose groups give no role gets no session, and the sign-in page says why. There is one exception: while a service lets each person [connect their own account](upstream-identity.md#who-may-sign-in-to-connect) at an API, such a person gets a session that reaches their own connections and nothing else. It is listed under **Signed in now** with no role.
- **Renewal:** a session is renewed at the provider when its ID token runs out, and after an hour at the latest. Each renewal reads the groups again. Take a person out of their group, or disable them at the provider, and the console stops working for them at the next renewal. If the provider gives no refresh token, the session ends when the ID token runs out. While the provider cannot be reached, a session that is due is refused and not extended; it works again when the provider is back.
- **End:** after 12 hours the person signs in again, whatever the provider says (`KRONBORG_SESSION_HOURS`).
- **Sign-out** ends the session in the database first, which holds on every replica and does not need the provider. Then the browser is sent to the provider's own sign-out address, where it publishes one. The gateway does not listen for sign-outs that start at the provider (back-channel logout): such a session lasts until its next renewal.
- **Requests that change something** and come with the cookie must also carry a header that only the console can set, with a value of that session, and must not name another origin. A page of another site that makes the browser send a request is refused (403). Requests with a bearer token are as before.
- **The audit log** has every sign-in (`session.create`), every sign-in of a person the provider vouched for that the gateway refused (`session.refuse`), a renewal that changed the roles (`session.renew`), and every end with the reason (`session.end`), each with issuer and subject. It never has a token, a code or the cookie's value. An answer that was refused before anybody was identified, such as one with a wrong state, is in the gateway's log with its reason and in the metric `kronborg_auth_failures_total`, and not in the audit log, because anybody can send one.

An administrator sees who is signed in under **Settings, Sign-in**, and can end all sessions of one person there. That signs them out; it does not stop them from signing in again. To keep somebody out, take them out of the group at your provider, or [pause](governance.md#pause-and-stop) them.

## Switching operator tokens off

An operator token does not end when its holder leaves the company. Once people sign in through your provider, an administrator can switch operator tokens off under **Settings, Sign-in**:

- Every operator token is then refused, on the console and on the management API, on every replica. Each refused use is in the audit log (`operator.refuse`) under the operator's name.
- **The emergency token still works.** It is there for the day your provider is down or misconfigured. Every request made with it is in the audit log (`emergency.use`), so watch for that record.
- Agent keys are not affected. Nor are people's own tokens on MCP endpoints and model routes.
- Scripts that use an operator token stop working. Give them an access token of the operator issuer with the audience `<public URL>/api` instead.

Switching them off is only possible from a console session that came through the provider, as an administrator. That shows the provider sign-in works for an administrator before tokens stop working. Switching them on again takes any administrator, with the emergency token too.

Switch them off only once every replica runs a version with this setting. A replica of an earlier version does not know it and goes on taking operator tokens.

### The emergency token

The emergency token is an administrator's operator token that is taken while all others are refused. At first it is the first administrator's token: the one from `KRONBORG_BOOTSTRAP_TOKEN`, or the one the gateway printed at its first start. **Settings, Sign-in** names it and says when it was made.

- **Without an emergency token that works, operator tokens cannot be switched off.** If you revoked the first administrator's token earlier, the gateway refuses the switch (409) and says why. Issue an emergency token on the same page first. It is shown once.
- **Issuing a new one replaces the one before it**, which stops working at once. That is also how you change it after somebody who knew it has left.
- **While operator tokens are off, the emergency token cannot be revoked** (409). Replace it, or take operator tokens again first.
- **Keep it where an administrator can get it on the day the provider is down, and nobody else can**: your company's password vault, or a sealed envelope in a safe. It is not for scripts. To read `/metrics` while tokens are off, let the scraper come without a token from inside your network (`KRONBORG_PUBLIC_METRICS`, see [Configuration](configuration.md)) or give it a token of the operator issuer: each request with the emergency token writes a record.

### If nobody can sign in

The provider is down or set up wrongly, and the emergency token is lost. Whoever runs the deployment can still take operator tokens again, without touching the database:

1. Start the gateway with `KRONBORG_OPERATOR_TOKENS_ON=true` (Docker Compose: in `.env`, then `docker compose up -d`; Helm: `extraEnv`). At its start it takes operator tokens again and writes that to the audit log (`settings.operator_tokens`, by `gateway`). One replica started this way is enough: the setting is in the database.
2. Sign in with an operator token of an administrator. The gateway never lets the last administrator token be revoked, so there is one.
3. Repair the provider sign-in, issue a new emergency token, remove `KRONBORG_OPERATOR_TOKENS_ON` and start the gateway again. While that setting is there, operator tokens cannot be switched off.

## Keycloak

Run by us, version 26.4. `examples/keycloak/realm.json` is a whole realm to look at or import: the client, the groups, two people and the mappers. `make signin-check` starts Keycloak with it, signs in through a browser and checks what this page says. What we ran is that realm file; the steps below are the same settings as the admin console names them.

1. **Clients, Create client.** Client type OpenID Connect, client ID `kronborg-console`. Client authentication on, Standard flow on, everything else off.
2. Valid redirect URIs: `<public URL>/api/session/callback`. Valid post logout redirect URIs: `<public URL>/`. Under **Advanced**, Proof Key for Code Exchange: `S256`.
3. **Credentials** tab: copy the client secret into `KRONBORG_OIDC_CLIENT_SECRET`.
4. **Client scopes**, the client's dedicated scope, **Add mapper, By configuration, Group Membership.** Token claim name `groups`, Full group path off, Add to ID token on.
5. **Groups:** create `kronborg-admin` and the others, and add people.
6. `KRONBORG_OIDC_ISSUERS=https://<keycloak>/realms/<realm>`.

Keycloak's ID tokens last as long as the realm's access tokens (five minutes unless changed), so a removed group takes effect within that time. Keycloak gives a refresh token without a further scope, and asks the person to confirm at sign-out.

For people to call MCP endpoints with their own Keycloak token as well, the example realm has a client scope `mcp:tools` with an Audience mapper that adds the gateway's public URL.

## Microsoft Entra ID

Written from [Microsoft's documentation](https://learn.microsoft.com/en-us/entra/identity/hybrid/connect/how-to-connect-fed-group-claims). Not run by us.

1. **App registrations, New registration.** Redirect URI of type Web: `<public URL>/api/session/callback`. Under **Authentication**, front-channel logout is not needed.
2. **Certificates & secrets:** a client secret, into `KRONBORG_OIDC_CLIENT_SECRET`. The application (client) ID goes into `KRONBORG_OIDC_CLIENT_ID`.
3. **Groups.** Create a group for each role you need, assign those groups to the application under **Enterprise applications, Users and groups**, and in the app registration's manifest set `"groupMembershipClaims": "ApplicationGroup"`, so that only those groups are sent. Nested groups are not included: a person has to be a direct member. With "All groups" or "Security groups" instead, a person in more than 200 groups gets no groups claim at all.
4. Entra ID sends each group as its object ID. Copy the object ID of each group from its overview page and tell the gateway which gives which role:

   ```bash
   KRONBORG_OIDC_ISSUERS=https://login.microsoftonline.com/<tenant ID>/v2.0
   KRONBORG_OIDC_CLIENT_ID=<application (client) ID>
   KRONBORG_OIDC_CONSOLE_SCOPES="openid profile offline_access"
   KRONBORG_ROLE_GROUPS=admin=<object ID>,approver=<object ID>,auditor=<object ID>
   ```

   `offline_access` is there because Entra ID gives a refresh token only for it.

Go by the object ID and not by the display name, which Entra ID can send instead: display names there are not unique and can be changed, so a second group with the same name would give the role too.

## Okta

Written from [Okta's documentation](https://help.okta.com/en/prod/Content/Topics/Apps/Apps_App_Integration_Wizard_OIDC.htm). Not run by us.

1. **Applications, Create App Integration.** Sign-in method OIDC, application type Web Application.
2. Grant types: Authorization Code and Refresh Token. Sign-in redirect URIs: `<public URL>/api/session/callback`. Sign-out redirect URIs: `<public URL>/`. Assign the people or groups who may use the console.
3. **Sign On** tab, OpenID Connect ID Token: Groups claim type **Filter**, claim name `groups`, and a filter that matches your role groups, such as "Starts with `kronborg-`".
4. `KRONBORG_OIDC_ISSUERS=https://<your org>.okta.com` (the Issuer shown on the Sign On tab), the client ID and secret from the **General** tab, and `KRONBORG_OIDC_CONSOLE_SCOPES="openid profile groups offline_access"`.

## When it does not work

The sign-in page says in a sentence why a sign-in did not end in a session. The gateway's log has the exact reason in a line "a sign-in to the console was refused", for instance that the ID token was made for another client, or that the provider refused the code. What to look at first:

- **"No role in this console":** the ID token has no `groups` claim, or no group with the prefix. Look at the token your provider issues for this client.
- **"Could not be reached":** the gateway cannot fetch `<issuer>/.well-known/openid-configuration`. `kronborg doctor` says whether the network rules allow it.
- **The browser comes back and is asked to sign in again:** the console is not served over HTTPS, so the browser dropped the cookie.
