# Enterprise-Managed Authorization, and Claude's connector requirements

With Enterprise-Managed Authorization a person does not see a consent screen for each MCP server. The company's identity provider signs a short statement about the person, an identity assertion (ID-JAG). The MCP client hands it to the authorization server that the MCP server trusts, and gets an access token for it through the JWT bearer grant.

Kronborg is the MCP server in that picture, not the authorization server. It is given the access token and nothing else, so it needs no setting for this and has none.

**What was shown.** A token obtained this way works unchanged at the gateway. It was shown with Keycloak 26.7, where the grant is an experimental feature. Nothing on this page was run with Claude or with any other MCP client product: every line that needs one is marked "not run".

## What runs in CI

`make idjag-check` (`scripts/idjag_check.sh`, needs Docker) runs on every change:

1. Keycloak 26.7 starts with `--features=identity-assertion-jwt` and the example realm. The gateway starts with `KRONBORG_OIDC_ISSUERS` set to that realm, as for any other sign-in.
2. An issuer inside the script stands for the company's identity provider. Keycloak 26.7 takes assertions and issues none, so something else has to sign them. Keycloak is told to trust that issuer, which client may use the grant, and which of its users each subject of the issuer is.
3. The issuer signs an assertion for a person. The client sends it to Keycloak's token endpoint and gets an access token.
4. The gateway is called with that token. It runs the tool as that person, and the audit log names them by the subject Keycloak gave them.
5. The same grant gives a token for another resource. The gateway refuses it, and refuses the assertion itself.
6. Keycloak refuses twenty assertions or requests that are wrong in one thing each: the cases are in the table below.
7. The same once more with no shared secret and no RSA key. A second issuer signs its assertion with ES256. A second client has no secret: it sends an assertion about itself that it signed with ES256 (`private_key_jwt`), and Keycloak reads its public key from an address the administrator entered. Keycloak signs that client's access token with ES256, and the gateway takes it. Keycloak refuses thirteen more requests that are wrong in one thing each.

The run prints what it saw of the things Keycloak 26.7 does not check. Those lines are in the table as "not met".

## Set it up with Keycloak 26.7

The gateway's part is what [Sign-in and OAuth](authentication.md#callers) describes: the issuer, and an audience and scope that the token carries. The rest is in Keycloak, and [its guide](https://www.keycloak.org/securing-apps/identity-assertion-jwt-authorization-grant) is the reference:

1. Start Keycloak with `--features=identity-assertion-jwt`.
2. Add the company's identity provider as an identity provider of the realm, with its issuer, the address of its keys, and the JWT authorization grant switched on.
3. Switch the JWT authorization grant on for the MCP client's client, and name that identity provider there.
4. Link each user to their subject at the identity provider.
5. Give the client a scope that puts the MCP server's address into the token's audience. In `examples/keycloak/realm.json` that is the scope `mcp:tools`.

Step 5 matters more than it looks: see "Resource" in the table. Keycloak 26.7 decides the token's audience by the scope that was asked for, not by the resource the assertion names.

## The requirements, one by one

Claude's requirements for connectors are on two pages: [Authentication for connectors](https://claude.com/docs/connectors/building/authentication) and [Enterprise Managed Auth for connectors](https://claude.com/docs/connectors/building/enterprise-managed-auth). They were read on 2 January 2027. Most lines are requirements on the authorization server, which is yours. For those the mark says what Keycloak 26.7.5 did in this project's CI; another authorization server, or a later Keycloak, can differ.

- **met**: a check in CI shows it.
- **not met**: a check in CI shows the opposite.
- **not run**: nothing here shows it either way.

### The MCP server: the gateway's own part

| Requirement | Mark | What shows it |
|---|---|---|
| A request without a token gets `401` with `WWW-Authenticate: Bearer resource_metadata="..."` | met | `idjag-check`, first check |
| The metadata's `resource` equals the MCP server's address as the person enters it, with its path | met | `idjag-check`. The address is built from `KRONBORG_PUBLIC_URL`, so that setting has to be the address people enter |
| `authorization_servers` lists the issuer, the primary one first | met | `idjag-check`, with one issuer. With [more than one](authentication.md#more-than-one-issuer) they are listed in the order of `KRONBORG_OIDC_ISSUERS`, and Claude's page says that Claude uses only the first |
| The metadata is also at `/.well-known/oauth-protected-resource/<path of the MCP server>`, where a client looks when the `401` has no pointer | met | `idjag-check` |
| The metadata is at `/.well-known/oauth-protected-resource` without a path, the second place a client looks when the `401` has no pointer | served; `resource` is the gateway's address | `idjag-check` and a server test show that it is served. A gateway has several MCP servers behind one address, so this document cannot name one of them: its `resource` is the gateway's public address, which every MCP server of the gateway accepts as a token's audience. Claude's page asks that `resource` equals the address the person entered, with its path, so by that page this document alone would not be accepted. Claude does not get that far: the gateway's `401` carries the pointer, and the address with the path is tried first. Both name the MCP server exactly |
| The `401` names the scope to ask for | met | `idjag-check` |
| A token from the JWT bearer grant is taken like a token from a sign-in | met | `idjag-check`: the tool runs and the record names the person |
| A token for another resource is refused | met | `idjag-check`: a token from the same grant with the audience of another API gets `401`, `invalid_token` |
| Reachable over `https` from Anthropic's published addresses | not run | A matter of where you deploy it |
| Added in Claude as a connector, and a tool called from there | not run | Needs a Claude organization and a public address |

### The authorization server: sign-in in general

| Requirement | Mark | What shows it |
|---|---|---|
| Publishes its metadata at a `/.well-known/` path, with `issuer` equal to the address it was read from | met | `idjag-check` reads `/.well-known/openid-configuration` |
| Supports PKCE with S256 and says so in `code_challenge_methods_supported` | met for the metadata, not run for a sign-in by Claude | `idjag-check` prints the metadata. `signin-check` and `vendor-check` sign in with S256, on Keycloak 26.4 |
| Claude can become a client: a `registration_endpoint`, or `client_id_metadata_document_supported: true` together with `none` in `token_endpoint_auth_methods_supported`, or a client you create for it | a registration endpoint is published; the two values for a Client ID Metadata Document are not; a client created by hand is what the check uses | `idjag-check` prints the metadata. Registration by a client that Keycloak has never seen was not run |
| Accepts the redirect address `https://claude.ai/api/mcp/auth_callback`, and a loopback address on any port for Claude Code | not run | A matter of how the client is registered |
| The token endpoint takes `application/x-www-form-urlencoded` | met | Every request of `idjag-check` is sent that way |
| A refresh token that is no longer valid gets `invalid_grant`; refresh tokens of public clients are rotated | not run | |
| Discovery, registration and token endpoints answer within 10 seconds | not run | Not measured. On the CI machine each answer came within the check's own limit of 30 seconds |

### The authorization server: Enterprise Managed Auth

| Requirement | Mark | What shows it |
|---|---|---|
| Lists `urn:ietf:params:oauth:grant-type:jwt-bearer` in `grant_types_supported` and takes it at the token endpoint | met | `idjag-check` |
| `token_endpoint` is on the same domain as `issuer` | met | `idjag-check` |
| Takes the client's secret in the request body (`client_secret_post`), and refuses a wrong one | met | `idjag-check` |
| Takes a signed client assertion (`private_key_jwt`) from Claude's `confidential_client` document | met for a client whose key address the administrator entered; not run with Claude's document | `idjag-check`, signed with ES256. Refused: a key the client does not publish, an assertion presented a second time, an expired one, one made out to another server, one with no `jti`, an unsigned one, a signature in DER form, one client's key in another client's name, and that client sending no assertion or a secret instead |
| Answers with a standard token response that has `expires_in` and no refresh token | met | `idjag-check` |
| 1. Issuer: `iss` matches a registered issuer in full, path included | met | Refused: an issuer nobody registered, one that differs only in its path, one that was removed, and one registered for another client |
| 2. Keys: read through `<iss>/.well-known/openid-configuration`; a key named in the assertion's header is ignored | not met as written | Keycloak read the keys from the address its administrator entered and did not read the issuer's configuration document. A key in the header was not run |
| 3. Signature: verified against the issuer's keys; only ES256 and RS256 | met for RS256 and ES256 | A token was given for each. Refused: a key the issuer does not publish (both kinds), an unsigned assertion, the issuer's public key used as a shared secret (HS256), and an ES256 assertion whose header says RS256. Whether any other algorithm is refused was not run |
| 4. Type: the `typ` header is `oauth-id-jag+jwt` | not met | An assertion with `typ` `JWT` got a token |
| 5. Audience: `aud` is the authorization server's issuer, as one value | not met as written | Refused: another authorization server, and two audiences. Accepted: the issuer, alone or as a list of one, and also the address of the token endpoint |
| 6. Client: the `client_id` claim is the client of the request | met | Refused: another client, and no `client_id` claim |
| 7. Subject: `sub` is there | met | Refused without it |
| 8. Time: `exp` has not passed and `iat` is not in the future | met | Refused: expired, issued in the future, no `exp`. The allowed difference between clocks was not measured |
| 9. Replay: each `jti` once; no `jti`, no token | met | Refused: the same assertion a second time, and one without `jti` |
| 10. Resource: the `resource` claim and parameter each name one of your servers, and the token is only for that server | not met | An assertion and a request that named another server got a token for the gateway. The audience came from the scope that was asked for. The same holds for scope: a scope in the request that the assertion did not carry was granted |
| A failed check gets `invalid_grant` (`invalid_target` for the resource parameter) | met for what was refused | Every refusal above was `invalid_grant`; a wrong client secret was `unauthorized_client` |
| The user is found by `iss` and `sub` together, for an assertion from an identity provider | met | The token names the Keycloak user who was linked to that subject of that issuer |
| The user is found by `email`, for an assertion issued by Claude | not run | |
| A valid assertion for someone who is not a member gets `access_denied` | not met | A subject with no user got `invalid_grant`, "User not found" |
| `aud_tenant` chooses the workspace | not run | |
| Administrators can switch this on and off and set trusted issuers, `https` only | partly run | The check does both through Keycloak's admin API. The issuer in the check is on `http` on the same machine, and Keycloak took it |
| Express admin setup: the scope `ema_issuer:manage`, a setup endpoint, `iss` in every redirect | not met | `ema_issuer:manage` is not among the scopes Keycloak publishes. Its metadata does say `authorization_response_iss_parameter_supported: true` |
| The connection test in Claude passes, for an assertion from an identity provider and for one issued by Claude | not run | Needs a Claude organization on a Team or Enterprise plan |

## What this means for a deployment

- The gateway checks every token the same way, however it was obtained: signature, issuer, expiry, audience and scope. A token that is not for the gateway does not get in. That is the part this project can vouch for.
- Whether an assertion should have become a token is the authorization server's decision. Where the table says "not met", Keycloak 26.7 is more lenient than Claude's page asks. The one with consequences is "Resource": give the MCP client's client only the scopes that lead to servers it may reach.
- The feature is experimental in Keycloak 26.7. Read its guide again before you rely on it.
