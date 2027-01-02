# Each caller as themselves at your API

A service has one credential, and every caller shares it. Your API then sees the gateway, whoever asked: it cannot apply its own permissions, and its own log names one account for everybody.

There are two ways to let the API see the person instead. Both are set for each service, and a service that sets neither works as before. The second also works in front of [an MCP server that a vendor runs](#an-upstream-mcp-server-where-each-person-signs-in), where each person signs in with their own account.

| | Use it when | What the person does |
|---|---|---|
| [**Token exchange**](#token-exchange) | Your identity provider can issue a token for the API: the API trusts the same sign-in as the gateway | Nothing. They are signed in already |
| [**A connected account**](#a-connected-account) | The API has accounts and a sign-in of its own, as most software bought from others has | Connects their account once, at the API's own sign-in |

In both, the API decides what this person may do, as it does for every other client of theirs. The gateway decides nothing for it.

## Token exchange

The gateway takes the access token the person signed in with, exchanges it at your identity provider for a token that is made for your API, and calls the API with that.

### What happens on a call

1. A person signs in at your identity provider and calls a tool with their access token. [Sign-in and OAuth](authentication.md) says which tokens the gateway accepts.
2. The gateway decides as always: access rules, limits, confirmation, approval.
3. It sends the person's token to the service's token address, signed in as its own client, and asks for a token for your API. The token address is the one written on the service, or the one your issuer publishes where none is written. This is [OAuth 2.0 Token Exchange](https://www.rfc-editor.org/rfc/rfc8693).
4. It calls the API with the token it got back, and with nothing else.
5. The [audit record](governance.md#audit-log) of the call names who the API saw.

An API key of an [agent](governance.md#agents) has no person behind it. A call with one is refused on such a service, with the outcome `no_person`, and nothing is sent anywhere. So is a call from a server that lets callers in without signing in.

### What the gateway holds to

- **The person's own token never reaches the API.** It goes to the service's token address and nowhere else. That address cannot be the API's own: an address with the API's host and port is refused when it is set, in any spelling, and again at every call, also where the issuer publishes it.
- **Another name for the API's machine is warned of, not refused.** A sign-in provider and an API behind one shared entry point are common, so a token address under another host name is taken even where that name leads to the same machine and port as the API. The gateway looks both names up each time the review is opened. Where they lead to the same place, the review says so in words as a warning under **Credential**, with the address that both reach. An approval is then taken only from somebody who was shown the warning, and its record in the audit log says that it was shown. The service's page carries the same warning for as long as it is true, also when it becomes true after the approval, because a name can be pointed somewhere else later. The gateway cannot see what answers behind a shared entry point: whether it is your sign-in provider is for the reviewer to know.
- **The way to the token address is encrypted.** It has to start with `https://`. Plain `http://` is taken only for an address inside the networks you opened with `KRONBORG_EGRESS_ALLOW`, which is how a test on one machine runs, and the review page then says "not encrypted".
- **It goes there only when it comes from the service's issuer.** A service names one issuer. A token that another trusted issuer signed is refused before anything is sent.
- **The token address passes the same [network rules](security.md) as an API's address**, and a redirect from it is not followed: it is answered as a wrong setting, and no second request is made.
- **Exchanged tokens are kept in memory only**, for that person, that token of theirs and that service, until 30 seconds before they expire, and are dropped at once when the API answers 401. A restart forgets them. They are in no database, log, trace, metric, audit record or answer of the management API.
- **The client secret is encrypted with the master key**, like every credential, and is never shown.
- **Nothing is decided by the gateway for the API.** Whether the exchanged token may do what the tool asks is the API's answer.

### Set it up

#### At the identity provider

The gateway needs a client of its own that is allowed to exchange tokens, and the API needs to be something a token can be issued for. With Keycloak 26.2 or later, which is what this was run against:

1. Create a confidential client for the gateway, here `kronborg-gateway`, and turn on **Standard token exchange** in its capability settings. Note its secret.
2. Make the gateway's client part of the audience of the tokens people call with. Keycloak exchanges a token only for a client that the token names in `aud`. An audience mapper on the scope that callers ask for does this.
3. Give the gateway's client what it may ask for on a person's behalf: a client scope, here `orders`, with an audience mapper for your API, as an optional scope of the gateway's client.

[`examples/keycloak/realm.json`](../examples/keycloak/realm.json) is a realm with exactly this, and `scripts/exchange_check.sh` starts Keycloak with it and runs the whole path.

#### At the gateway

The gateway must trust the issuer, with `KRONBORG_OIDC_ISSUERS`. Then, on the service's page, under **Credential**, choose **Each caller as themselves, by token exchange** and fill in:

| Field | What it is |
|---|---|
| **Token URL** | Where every caller's sign-in token is sent to be exchanged: the token endpoint of the identity provider. For Keycloak, `https://<host>/realms/<realm>/protocol/openid-connect/token`. Leave it empty to use the `token_endpoint` that the issuer publishes in its metadata |
| **Client ID**, **Client secret** | The gateway's own client. The gateway signs in with HTTP basic authentication |
| **Audience** | Whom the new token is for, as the identity provider names your API. May be empty where the scope decides it. Client ID, audience and scope are refused if they hold a character that cannot be seen |
| **Scope** | What the new token may do at your API. May be empty |
| **Issuer** | Whose sign-ins are exchanged. Leave it empty when the gateway trusts one issuer, which is then filled in |

Through the API it is the same request that stores a credential:

```bash
curl -X PUT "$URL/api/services/$SERVICE/credential" -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' -d '{
  "identity": {
    "mode": "token_exchange",
    "token_url": "https://login.example.com/realms/work/protocol/openid-connect/token",
    "client_id": "kronborg-gateway",
    "audience": "orders-api",
    "scope": "orders"
  },
  "secret": "<the client secret>"
}'
```

`auth` is left out or `none`: the API gets the exchanged token and no other credential. To go back to a shared credential, store one with `auth` and without `identity`.

**It is part of what a reviewer approves.** The review page says in words that every caller's sign-in token is sent to the token address, and shows the address that is in use, also where it is the issuer's published one. It shows the mode, the client, the audience, the scope and the issuer, and the approval is bound to them: if any of them changes after a reviewer read the page, the approval is answered with 409 until the page is read again. With [two-person review](governance.md#reviews), whoever set them cannot approve the service, and on a service that is live only an administrator may store another setting, which then [waits for a second person](#another-setting-on-a-live-service-waits-for-a-second-person).

### Another setting on a live service waits for a second person

Every caller's company sign-in token is sent to the token address, and the client, the audience and the scope decide what comes back for it. So on a service with a live revision, another token exchange setting is not for one person to put under tools that are in use. That is every change of the setting but a new client secret: the token address, the client, the audience, the scope, the issuer, and also giving token exchange to a live service that had another credential.

With [two-person review](governance.md#reviews) on:

- **Storing it puts nothing in effect.** `PUT /api/services/{id}/credential` by an administrator answers 202 with `"waits": true`. Calls go out as they did: exchanged at the address the service holds, as the client, for the audience and with the scope it holds, or with the shared credential it had. No caller's token is sent to the address that waits.
- **The page shows both.** The service's page says at its top that another token exchange setting waits, who stored it and when, and each part that differs: what the service holds, and what it would hold. `GET /api/services/{id}` carries the same as `credential_change`. The client secret that was stored with it is kept encrypted and is shown nowhere.
- **Somebody else approves.** A reviewer sends `POST /api/services/{id}/approve-credential-change` with `{"mark": "<the mark shown>", "note": "..."}`. The person who stored the change gets 403, whatever their role. From the approval on, callers' tokens are exchanged as the new setting says. Nothing that was exchanged under the old one is used again. Where people had connected accounts at the service before, those connections end. The record `service.credential.approved` names who stored it and who approved it.
- **Or it is turned down.** `POST /api/services/{id}/reject-credential-change` with the same body, by a reviewer, or by the person who stored it to take it back. Nothing changes (`service.credential.rejected`).

These are the requests and the records of [a changed sign-in setting](#a-change-on-a-live-service-waits-for-a-second-person), and the same holds here: one setting waits at a time, a later one replaces it (`service.credential.proposed` says which), and a new client secret alone takes effect at once and leaves a waiting change where it is. A change that waits [belongs to the setting it was stored beside](#a-waiting-change-belongs-to-the-setting-it-was-stored-beside) here too. Where it would take the place of one shared credential, a new secret of the same kind leaves it waiting, and another kind of shared credential waits in its place.

With two-person review off, an administrator changes the setting alone and it takes effect at once. The record `service.credential` then carries `"decided_by_one_person": true`.

Going back to one shared credential waits for a second person too, like [every other change of what the calls carry](governance.md#a-change-of-the-credential-waits-for-a-second-person): under it every caller would act with that one credential's rights at the API. Until it is approved, callers' tokens are exchanged as before. Approved, no caller's token is sent anywhere any more.

Run in the project's CI on every change, in a browser with Keycloak 26.4 (`scripts/vendor_check.sh`): an administrator stores another token address on a live service, the page shows the address held and the one that waits, she cannot approve it herself, and a second person does. Then she stores one shared credential in its place, and after that none at all: the page shows each beside the setting in effect, she cannot approve either, a new client secret meanwhile is in effect at once, and a second person turns both down. That no caller's token reaches an address that waits is run in the project's tests with a stand-in token endpoint.

### When a call is refused

| Outcome | What happened | Who can act |
|---|---|---|
| `no_person` | The caller used an agent's key, or did not sign in | The caller signs in, or the tool moves to a service with a shared credential |
| `identity_refused` | The token is from another issuer than the service's, or the identity provider refused the exchange. The message quotes what the provider said, such as "Client is not within the token audience" | Whoever runs the identity provider |
| `identity_unavailable` | The identity provider did not answer, or answered with a server error or 429 | Nobody. The next call tries again |
| `misconfigured` | The identity provider refused the gateway as a client: a wrong client ID or secret, or an audience it does not know. Or the token address is wrong: nothing that exchanges tokens is there (it answered 404, 405 or a redirect), it is not encrypted, or it is the API's own address | An operator, on the service's page |

What the identity provider says is text from outside the gateway. Its description is shown as a quoted value of at most 300 characters, on one line, and without anything that is a token or a secret or has the shape of one: what the gateway sent is taken out, and so is any long run of characters without a space, and so are characters that draw nothing or turn the direction of the text. Its error code is cleaned in the same way and kept to 60 letters, digits, dots, hyphens and underscores.

A call without a person, or with a token of another issuer, is refused before anybody is asked to confirm or approve it. The exchange itself is made when the call is about to go out, so what the identity provider says comes after a confirmation or an approval. All four are counted on the [Overview](governance.md#the-overview) among the calls the gateway stopped, and none of them reaches the API. A call that did reach the API and was refused there with 401 or 403 is the API's answer about that person, and is recorded as a failed call like any other.

### Limits of this version

- **HTTP APIs only.** A service that is an upstream MCP server is called with its own credential or none.
- **Undo is not offered** for a call on such a service. An [undo](governance.md#undo) is made later, by an operator, and the gateway keeps nothing of the caller's that it could act with. It does not act as the operator instead.
- **A call that waited for approval runs in a request of its caller,** with the token the caller holds then. An approval given to one person runs nothing for another, and nothing is exchanged for a call that is still waiting.
- **The definition is read without the person.** `source_url` is fetched with no credential on such a service, so publish the definition where that is enough, or register it from a file.
- **An address that the issuer publishes is not held by the service.** Where the token address is left empty, the gateway takes the one the issuer publishes, and asks for it at every call. If the issuer publishes another one later, callers' tokens go there without anybody storing a change, so nothing waits for a second person. It is the issuer that the gateway trusts for every sign-in. Write the address into the setting to have it held.
- **The identity provider and the API are at different addresses.** An identity provider that is served from the API's own host and port cannot be used: the gateway cannot tell it from the API, which must never get a caller's own token. One that has a host name of its own on the same machine can be used, and the review [warns](#what-the-gateway-holds-to) of it.
- **The warning looks at names when a page is read, not at every call.** It compares where the two names lead from the gateway's own network at that moment. A name that is moved onto the API's machine after the approval shows on the service's page the next time somebody opens it, and stops no call. A name that the gateway cannot look up within three seconds gives no warning.
- **Upgrade every replica before you choose it.** A replica that runs 0.2 does not know the setting. It calls the API of such a service with no credential at all, and then only the API stands in the way: an API that answers some requests without a sign-in answers them to every caller of that replica. Such a replica also drops the setting when it rewrites the service, and every replica then calls without a credential until the setting is stored again.
- **Which identity providers.** Run, in the project's CI on every change: Keycloak 26.4. Not run: any other. A provider that implements RFC 8693 with an access token as the subject and a client that signs in with a secret should work with the same five settings. Okta documents that shape for custom authorization servers. Microsoft Entra ID does not use this grant for the purpose: its on-behalf-of flow is a different request, and it is not built.

## A connected account

Many APIs have accounts of their own. Your identity provider cannot issue a token for them, so there is nothing to exchange. Each person instead signs in at the API once and lets the gateway act for them there. This is the OAuth 2.0 authorization code flow with PKCE, the same one that "Sign in with" buttons use. The gateway keeps what the API gives it, renews it, and uses it for that person's calls and for nobody else's.

### What a person sees

1. They call a tool, signed in with their company account as for every other tool. No account of theirs is connected, so the call does not run. The answer is an ordinary result, not an error: it says that an account has to be connected and carries the address to do it at. A client that can open an address for its person (MCP elicitation in URL mode) is asked to open it instead.
2. They open the address in a browser and sign in to the console with their company account. They need no role in the console for this. What they get is one page, **My connections**, and nothing else of the gateway.
3. They press **Connect your account**, sign in at the API and say yes there. The API sends them back, and the page says that the account is connected and as whom.
4. They call the tool again. It runs at the API as their account there.

After that they are not asked again. The gateway renews the API's token by itself. On **My connections** they see each account, when it was last used, and a **Disconnect** button.

### What holds for a connected account

- **An account is connected for the person who is signed in, and for nobody else.** The address in a call's answer says for whom it was made, without naming them. Opened by another signed-in person, it connects nothing and is recorded as refused. The answer from the API is taken only in the browser that started, only while the same person is signed in there, and only once.
- **The answer is checked four ways before a code is exchanged:** it carries the state this browser was given, the gateway proves with its PKCE verifier that it asked the question, it arrived at the address of the service it was asked for, and where the API's sign-in server names itself in its answer ([RFC 9207](https://www.rfc-editor.org/rfc/rfc9207)) the name is the one written on the service. An answer that names a server while none is written is refused, and the page says what to set.
- **Tokens are encrypted with the master key**, bound to the service, the API's address, the token address and the person. They are in no log, trace, metric, audit record or answer of the management API, and no page shows them, also not to the person themselves. A token is of no use under another service or for another person, also to somebody who can write to the database.
- **The API gets its own token and nothing else.** The person's company sign-in is never sent to the API or to its sign-in server.
- **The addresses are encrypted.** The authorization, token and revocation addresses have to start with `https://`, pass the same [network rules](security.md) as an API's address, and a redirect from the token address is not followed. Plain `http://` is taken only inside the networks you opened with `KRONBORG_EGRESS_ALLOW`, and the review page then says so in red.
- **What the API says about an account is cleaned before it is kept.** The account's id, its name and the scope come from the API's sign-in server and are shown on pages and in records. Control characters and characters that draw nothing or turn the direction of the text are taken out before they are stored, and a page draws each apart from the text around it. So none of them can be drawn as something it does not say. Whether two connections are the same account is told by the id exactly as it came, which is kept as a keyed digest and shown nowhere.
- **Nobody is sent to an address that no reviewer approved.** An account can be connected only at a service that has a live revision. A setting that somebody saved on a service that is still waiting for review opens nothing.
- **Nobody borrows an account.** A call with an agent's key has no person, and is refused with `no_person`. It never runs with the account of the agent's owner or of whoever set the agent up. An approver who undoes a call does not act with their own account either, see below.
- **Two replicas never use one refresh token twice.** A replica claims the renewal in the database before it asks, and the others wait for its result. This matters at APIs that take each refresh token once and end the account's access when they see one again.

### Setting up a connected account

#### At the API

Register the gateway as a client (an "OAuth app") at the API. It needs:

- a **client ID** and a **client secret**. A client without a secret is not taken.
- the **redirect address** `<the gateway's public address>/api/connections/callback/<the service's identifier>`. The credential dialog shows it with a button to copy it. Register it exactly.
- the **scopes** that the tools need, and no more. Every person is asked for the same ones.

#### At the gateway, for a connected account

People have to be able to sign in to the console with their company account, so [console sign-in](sign-in.md) must be set up. Without it the setting is refused, because there would be nobody to connect an account for.

On the service's page, under **Credential**, choose **Each caller as themselves, with an account they connect** and fill in:

| Field | What it is |
|---|---|
| **Authorization URL** | Where a person signs in at the API and gives the access. It may carry what that server needs besides, such as a tenant. It must not set what the gateway sets itself on every sign-in: `response_type`, `client_id`, `redirect_uri`, `scope`, `state`, `code_challenge`, `code_challenge_method` and `nonce` |
| **Token URL** | Where the gateway gets the tokens and renews them. No address may carry a fragment, the part after `#` |
| **Client ID**, **Client secret** | The gateway's client at the API |
| **Scope** | What the gateway asks for, for every person. May be empty, and the API then decides. Like the client ID, it is refused if it holds a character that cannot be seen, such as a line break inside a word or a zero-width character |
| **The secret is sent** | In the Authorization header (HTTP basic authentication), or in the form. The API's documentation says which it takes |
| **Revocation URL** | Where the gateway hands tokens back when a connection ends ([RFC 7009](https://www.rfc-editor.org/rfc/rfc7009)). Leave it empty if the API has none |
| **Issuer** | The name the API's sign-in server gives itself in its answers, if it gives one. Keycloak does: `https://<host>/realms/<realm>` |

Through the API:

```bash
curl -X PUT "$URL/api/services/$SERVICE/credential" -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' -d '{
  "identity": {
    "mode": "user_connection",
    "authorization_url": "https://ledger.example.com/oauth/authorize",
    "token_url": "https://ledger.example.com/oauth/token",
    "revocation_url": "https://ledger.example.com/oauth/revoke",
    "client_id": "kronborg",
    "scope": "ledger.read ledger.write"
  },
  "secret": "<the client secret>"
}'
```

**It is part of what a reviewer approves.** The review page says in words where people sign in, where the gateway gets tokens, as which client and with which scope, and whether tokens are handed back. The approval is bound to these. With [two-person review](governance.md#reviews), whoever set them cannot approve the service, and on a service that is live another setting [waits for a second person](#a-change-on-a-live-service-waits-for-a-second-person).

**Changing the settings ends every connection.** If anything but the client secret changes, the accounts that people connected under the old settings are forgotten, and each person connects again. The dialog says so before you save. Storing a new client secret alone ends nothing.

### A change on a live service waits for a second person

People type their password where this setting sends them. So on a service with a live revision, another sign-in setting is not for one person to put under tools that are in use. That is every change of the setting but a new client secret: an address, the client, the scope, how the secret is sent, and also giving this setting to a live service that had another credential. [Token exchange](#another-setting-on-a-live-service-waits-for-a-second-person) is held in the same way. It holds for an API and for an [upstream MCP server](#an-upstream-mcp-server-where-each-person-signs-in) alike, and for addresses written by hand as for addresses the gateway read.

With [two-person review](governance.md#reviews) on:

- **Storing it puts nothing in effect.** `PUT /api/services/{id}/credential` by an administrator answers 202 with `"waits": true`. The service keeps the setting it has. Accounts that are connected go on, and are renewed at the addresses the service holds.
- **Nobody new is signed in until it is decided.** `POST /api/connections/start` answers 409 for a person, for an agent and for the reading account. Nobody is sent to the new address before a second person has seen it, and nobody is sent to the old one under a setting that is about to go.
- **The page shows both.** The service's page says at its top that another setting waits, who stored it and when, and each part that differs: what the service holds, and what it would hold. `GET /api/services/{id}` carries the same as `credential_change`: the `identity` it would hold, `by`, `at`, a `mark`, and `stored_by_you`. The client secret that was stored with it is kept encrypted and is shown nowhere.
- **Somebody else approves.** A reviewer sends `POST /api/services/{id}/approve-credential-change` with `{"mark": "<the mark shown>", "note": "..."}`. The person who stored the change gets 403, whatever their role. Approved, the setting takes effect exactly as it was stored, every connection ends, and each person connects again. The record `service.credential.approved` names who stored it and who approved it.
- **Or it is turned down.** `POST /api/services/{id}/reject-credential-change` with the same body, by a reviewer, or by the person who stored it to take it back. Nothing changes, and new sign-ins go on as before (`service.credential.rejected`).

One setting waits at a time. Storing another one replaces it, and the record `service.credential.proposed` says which one it replaced. A new client secret alone takes effect at once and leaves a waiting change where it is. Taking this setting away again, for one shared credential or for none, waits for a second person [in the same way](governance.md#a-change-of-the-credential-waits-for-a-second-person): nobody new is signed in meanwhile, who is connected goes on, and the connections end when it is approved.

With two-person review off, an administrator changes the setting alone and it takes effect at once. The record `service.credential` then carries `"decided_by_one_person": true`.

#### A waiting change belongs to the setting it was stored beside

Whoever approves is shown what the service holds beside what it would hold. So a change is put in effect only over the setting it was stored beside, and ends when the service has another one:

- **Replaced here.** With two-person review on, another setting that an administrator stores waits too and takes the place of the one that waited, which `service.credential.proposed` names. A setting is replaced under a waiting change only where nothing holds it back: two-person review was switched off since, and one person stored another setting. That takes the waiting change away, and the record `service.credential.ended` names the change, who stored it, and the reason.
- **Changed by another version.** [A replica of an older version](deployment.md#backup-and-upgrades) that rewrites the service drops a setting it does not know, for example when an administrator stores a credential through it during a way back. The change that waited is still there afterwards, but the setting it was stored beside is not. The service's page then says that the change can no longer be put in effect and offers only to take it away, `credential_change` carries `"lapsed": true`, and it holds no new sign-in back. `approve-credential-change` answers 409 to everybody, also to the person who stored it, ends the change, and records `service.credential.ended` with the reason and the setting the service has now. Whoever still wants the change stores it again.

The setting that a change was stored beside is how the shared credential is sent, the setting for each caller's own identity, and the host the stored secret is bound to. The secret is not a part of it.

The page and how a change ends that another version wrote under are run in the project's CI on every change, in a browser with Keycloak 26.4 (`scripts/vendor_check.sh`). The service is rewritten in the database there, the way an older replica does it. The end by a replacement without two-person review is run in the project's tests.

### Who may sign in to connect

A person whose groups give no console role is normally not let in to the console. While at least one service that a reviewer approved connects accounts, such a person is let in, and gets a session that reaches four things: who they are, their own connections, connecting and ending one, and signing out. Every other address of the management API answers 403, and the console shows them the one page.

The session is recorded, renewed and ended like every session. It is listed on **Sign-in** under **Signed in now** with no role, and an administrator can end it there. When the last service that connects accounts stops doing so, such sessions end at their next renewal, and such a person is not let in again. A service counts only while it has a live revision: a setting that a publisher saved and no reviewer approved lets nobody in.

### Accounts for agents

An agent's key stands for no person, so a call with one is refused at such a service. Where an agent itself is to work at the API, an administrator connects an account for the agent: on the agent's page, under **Accounts at APIs**, choose the service and sign in at the API with the account the agent is to use, such as a service account. The record names the administrator who did it. The administrator must be signed in with their company account; a session that began with an operator token has no person the record could name.

The agent's calls then run as that account, and only that one. An account that a person connected for themselves is never used for an agent, also not for an agent they own.

### When a connection ends

| What ends it | What is recorded |
|---|---|
| The person presses **Disconnect** on **My connections** | `connection.end`, by the person |
| An administrator presses **End** on the service's or the agent's page | `connection.end`, by the administrator |
| The API refuses to renew it (`invalid_grant`): the person took the access back there, or it ran out | `connection.end`, by the gateway |
| The API gave nothing to renew it with, and the token ran out | `connection.end`, by the gateway |
| Nobody used it for `KRONBORG_CONNECTION_IDLE_DAYS` days (90 unless you set it; 0 keeps it for ever) | `connection.end`, by the gateway |
| An administrator changes how the service connects accounts: anything in the setting but the client secret | `connection.end`, by the administrator, or with two-person review by whoever approved the change |
| The service is deleted | `connection.end`, by whoever deleted it |
| The service lost the setting another way, such as a replica of an older version that rewrote the service | `connection.end`, by the gateway, at its next hourly look |

An ended connection is deleted, with its tokens, in the same step as its record. Where a revocation URL is set, the gateway then hands the refresh token and the access token back to the API, and records whether the API took them (`connection.revoke`). When the setting is changed or the service is deleted, it reads the tokens before the change and hands them back as the client they were given to, after it has answered the request: with many connections the last of these records come a little later. Only in the last case of the table nothing is handed back, because the gateway can no longer open the tokens: they are deleted here, and the API honours them until they run out there.

A connection is gone from the gateway whether or not the API takes the tokens back. Where the API answers with an error, or cannot be reached, the `connection.revoke` record has the outcome `failed` and what the API said, and the tokens last at the API until they run out or somebody ends them there. Filter the audit log for `connection.revoke` to find those. The next call of that person says again where to connect. It holds on every replica at once: each call reads the connection from the database.

**Nothing is handed back while the service is stopped.** A service is [stopped](governance.md#pause-and-stop) when its API or its credential is in doubt, and handing tokens back sends them, with the client secret, to the address the service names for that. A connection that ends while its service is stopped is erased here, and its `connection.revoke` record has the outcome `kept` and `stopped: "service"`: the tokens last at the API until they run out or somebody ends them there. The same holds for the connections of a stopped service that is deleted or gets another setting. Nobody can connect an account at a stopped service either.

**Tokens are not handed back while the same account is still connected.** Many authorization servers keep one grant for an account and a client, so that a token taken back ends the account's other sign-ins with it. Keycloak 26.4 does this for two sign-ins from one browser that carry no offline token, and some do it for every sign-in of the account. A person who connected the same account once more would lose the connection they had just made. So the gateway hands tokens back only when nothing else it holds is that account at that client: no other connection at the service, none at another service that gets its tokens at the same token address as the same client, and no sign-in for a [reading account](#the-reading-account) that waits to be confirmed. Otherwise the `connection.revoke` record has the outcome `kept` and says why. The tokens are deleted here all the same, and the API's grant goes back with the last connection of that account. This is what happens when a person connects the same account again, when two people are connected as one account and one of them disconnects, and when a reading account is signed in to once more.

Which account a token is for is read from the token, where it is a JWT that names a `sub`. Where it names none, the gateway cannot tell whether a person who connects again connected the same account, and leaves the tokens of the connection that was replaced (`kept`, with that reason). They are deleted here, and last at the API until they run out or the access is ended there. A connection whose token names no account is still handed back when it ends, and at an API that keeps one grant for an account this can end another connection of the same account: the next call through that one says where to connect again.

### Undo and approval

- **A call that waited for approval runs with the caller's account as it is when it runs.** If the account was disconnected while the call waited, the approved call does not run, and the caller is told where to connect. Nobody is asked to approve a call that has no account to go out with.
- **An [undo](governance.md#undo) goes out with the account of whoever made the call**, and never with the account of the operator who presses the button. The undo page says so, and the record names the operator and whom they acted as. If that account is not connected any more, the undo is not offered and the page says why. The gateway does not make it with anybody else's.
- **An undo goes out only with the account the call ran with.** If the caller has since connected another account at the API, the undo is not offered and the page says that the person is now connected as another account. It is asked again at the moment of the undo, of the connection whose token is about to be sent, so a request that is sent directly is refused and nothing reaches the API. A caller who connects the same account again can be undone for as before. Where the API's token does not name the account, the gateway cannot tell that a new connection is the same one, and does not offer the undo after the caller connected again.

### Outcomes with a connected account

| Outcome | What happened | Who can act |
|---|---|---|
| `connection_needed` | The caller has no account connected at this service, or it ended. The answer carries the address to connect at. Not an error: nothing is wrong | The caller, in a browser |
| `no_person` | The call came with an agent's key and no account is connected for the agent, or the caller did not sign in | An administrator, on the agent's page |
| `identity_unavailable` | The API's sign-in server did not answer when a token had to be renewed, or answered with a server error. The connection stays | Nobody. The next call tries again |
| `misconfigured` | The API's sign-in server refused the gateway as a client when it renewed (a wrong client secret), or nothing at the token address takes the request (404, 405, a redirect). Nobody's connection ends over it | An operator, on the service's page |

A call that reached the API and was refused there with 401 is recorded as a failed call, and the gateway renews the token before that person's next call. A 403 is the API's answer about what that account may do.

`connection_needed` is counted on the [Overview](governance.md#the-overview) among the calls the gateway stopped to ask somebody, beside confirmations and approvals.

### Limits of connected accounts

- **One scope for everybody.** Every person is asked for the scopes written on the service. A person cannot connect with less.
- **A client with a secret.** A public client, and a client that signs in with a key or a certificate, are not built. Neither is registering the gateway at the API by itself (dynamic client registration).
- **The definition is read without the person.** `source_url` is fetched with no credential on such a service.
- **Tokens that were left at the API.** Where a connection's tokens were [kept](#when-a-connection-ends) because the same account was still connected, or because the gateway could not tell, they are gone here and nothing hands them back later by themselves. At an API that keeps one grant for an account they end with the last connection of that account. At one that keeps a grant for each sign-in they last until they run out, or until somebody ends the access there. The `connection.revoke` records with the outcome `kept` say which.
- **Upgrade every replica before you choose it.** A replica that runs an earlier version does not know the setting, calls the API of such a service with no credential at all, and drops the setting when it rewrites the service.
- **Which sign-in servers.** Run, in the project's CI on every change: Keycloak 26.4, as the API's own sign-in, with `scripts/connect_check.sh`. It walks the whole path in a browser: a person without a role connects an account, calls, is renewed after the token ran out, connects the same account once more and is still connected, and disconnects; an administrator connects one for an agent. Not run: any other. An API that implements the authorization code flow with PKCE (S256), a client secret and refresh tokens should work with the settings above. Where an API gives no refresh token, a person connects again each time the token runs out.

## An upstream MCP server where each person signs in

Software that a company buys now often comes with an MCP server of the vendor's own. Many of these ask each person to sign in, as the [MCP authorization specification](https://modelcontextprotocol.io/specification/draft/basic/authorization) describes: the server answers a request without a token with 401 and says where to sign in. Put behind the gateway with one stored credential, such a server sees one account for everybody. With the setting of this section it sees each person, and applies what that person may do there. The gateway adds what it adds for every service: a reviewed list of tools, approvals, stops and one record.

It is a [connected account](#a-connected-account), and everything in that section holds here too. This section says what is different.

### What the gateway reads from the server

The gateway asks the server once without a token. Where the answer is 401, it reads:

1. the document the server names about itself ([RFC 9728](https://www.rfc-editor.org/rfc/rfc9728), Protected Resource Metadata), from the address in the refusal or else from the two well-known places;
2. the document of the first authorization server that document names ([RFC 8414](https://www.rfc-editor.org/rfc/rfc8414) or OpenID Connect Discovery).

From these come the address where a person signs in, the token address, the address to hand tokens back at, the issuer, the scopes and how the server takes a client secret. The gateway uses them only where all of this holds:

- the first document is about this server: the `resource` it names is the server's address or an address above it;
- the second document names the issuer that it was asked for, exactly;
- the authorization server says that it supports PKCE with S256;
- every address passes the same [network rules](security.md) as an API's address and starts with `https://`, unless it is inside the networks you opened with `KRONBORG_EGRESS_ALLOW`;
- the authorization server takes a client secret in the Authorization header or in the form.

Otherwise registering is refused with the reason, and you can write the addresses by hand. The scopes asked for are the ones the refusal names, or else the ones the first document lists. `offline_access` is added where the authorization server offers it, so that a token can be renewed.

### Registering such a server

**At the vendor**, register the gateway as a client of the authorization server: a client ID, a client secret, and the redirect address that the gateway names in the next step. The gateway does not register itself there (no dynamic client registration), and it does not yet publish a Client ID Metadata Document.

**At the gateway**, register the server by its address, without a credential:

```bash
curl -X POST "$URL/api/services" -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d '{"slug": "desk", "name": "Desk", "kind": "mcp", "base_url": "https://desk.example.com/mcp"}'
```

Nothing is stored yet. The answer is 400 and says that the server asks each person to sign in. Under `sign_in` it carries what the gateway read: `found_at`, `resource`, `issuer`, `authorization_url`, `token_url`, `revocation_url`, `scope`, `client_auth`, `iss_required`, further authorization servers under `others`, the `redirect_uri` to register at the vendor, and a `mark` that stands for the addresses. Read the addresses: they are where your people will type their passwords.

Then send the request again with the client:

```bash
curl -X POST "$URL/api/services" -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' -d '{
  "slug": "desk", "name": "Desk", "kind": "mcp", "base_url": "https://desk.example.com/mcp",
  "identity": {"mode": "user_connection", "client_id": "kronborg"},
  "secret": "<the client secret>",
  "sign_in_mark": "<the mark from the first answer>"
}'
```

The gateway reads the server once more. If it names other addresses now than the ones you were shown, nothing is stored and the answer is 409. Otherwise the service is stored with the addresses, and with no revision: nothing can be listed at such a server without an account.

**In the console** it is the same two steps. Under **Services**, **Register a service**, choose **Existing MCP server**, type the address and press **Register**. The dialog then shows where people sign in, where the gateway gets tokens and hands them back, what the sign-in server calls itself, the scope, and where all of it was read. Addresses that are plain `http://` are named in red. Below are the redirect address to register at the vendor, with a button to copy it, and the fields for the client. Nothing is stored before you send that second step.

**The addresses can be written by hand** instead, as for any connected account: `authorization_url`, `token_url` and the rest in `identity`. Use this where the server publishes nothing the gateway can use. Addresses written by hand are never compared with what the server publishes later.

### The reading account

The gateway needs one account at the vendor to list the tools with. An administrator connects it: on the service's page, under **Reading account**, with **Connect the reading account**, or `POST /api/connections/start` with `{"service": "desk", "reader": true}`. Either way they are signed in to the console with their company account, and then sign in at the vendor in the browser. Use an account that sees what your people are to be offered, such as a service account, and not a person's own. Whoever connects the reading account is the first person who is sent to the sign-in address, and no reviewer has looked at it yet. The panel names the address beside the button, and the API shows it as `identity.authorization_url` on the service: read it before you sign in there.

**The account is confirmed before it is used.** A browser that is already signed in at the vendor tends to come back with the account it is signed in with: the administrator's own, and not the one that was meant. So the gateway does two things. It asks the vendor's sign-in to have the person sign in whoever the browser is signed in as (`prompt=login`). And it takes what comes back for nothing yet: the service's page shows the account's name to the person who signed in and asks whether this is the reading account.

- **Only the person who signed in can say yes**, with **Yes, read the tools with this account** or `POST /api/services/{id}/confirm-reading-account` and the `mark` that the page shows. They typed the password, so they are the one who knows which account it was. It then becomes the reading account, in place of the one that was.
- **Any administrator can turn it down** (`POST /api/services/{id}/reject-reading-account`). Its tokens are handed back to the vendor, unless the account is the one that reads already: those [are kept](#when-a-connection-ends), so that the reading account goes on reading.
- **Until then nothing is read with it.** A reading account that was confirmed before goes on reading meanwhile.
- **One sign-in waits at a time, for an hour.** Signing in again takes its place. Another sign-in setting for the service takes it away, like the accounts that are connected. Each of these is recorded as `reading_account.rejected` with the reason, the sign-in itself as `reading_account.signed_in`, and the confirmation as `connection.create`.

The vendor's sign-in need not do as asked: `prompt` belongs to OpenID Connect, and a plain OAuth server may not know it. Some keep the name of the account that is signed in and ask for its password only, with a link to start over as somebody else; Keycloak does that. So sign out at the vendor first, or use a private window, and read the name the page shows before you say yes. Where the vendor's token does not name its account, the page says that it cannot show which account it is. The panel says as which account the reading account is connected, and **Connect another account** begins a new sign-in.

**A sign-in that comes back as the reading account connects nothing by itself.** The same happens the other way round. A browser that is signed in at the vendor as the reading account is given that account again when somebody connects an account of their own in it, or one for an agent, and the vendor asks nothing. Their calls would then run as the reading account and not as themselves. So where the account that comes back is the reading account, or the one that waits to be confirmed as it, the gateway connects nothing. The page says that the vendor signed them in as the reading account, and the person chooses:

- **Sign in as another account** begins again and asks the vendor to show its sign-in: `POST /api/connections/start` with `"another_account": true`, which sends `prompt=login`. Where the vendor shows the reading account's name and asks for its password only, start over as somebody else there, or use a private window.
- **Use the reading account for my calls**, on an agent's page **for this agent**, begins again with `"same_as_reader": true`. What comes back is then connected, and `connection.create` says `same_as_reading_account` and `confirmed`. It is a connection of its own with tokens of its own: the reading account's token is still never sent with a call. For an account that is not the reading account the word changes nothing.
- **What came back the first time is not kept.** It is recorded as `connection.reading_account` with the outcome `confirmation_needed`, the owner and the account. Its tokens are erased here and [left at the vendor](#when-a-connection-ends), because taking them back could end the reading account's sign-in. A connection that the person had before stays as it was.

The gateway tells that it is the same account by the account's id in the vendor's token. Where the token names no account it cannot tell, and connects what comes back. It asks when an account is connected, and not later: a connection that was made before the same account became the reading account goes on as it was.

- **What the reading account lists becomes the first revision**, right after it is confirmed (recorded as `service.read`), and a reviewer decides about it like about any other. The [checks for changes](governance.md#when-a-source-changes) read with it from then on.
- **Whoever connected it is an author of what is read with it.** A server can list other tools, or other words for them, for one account than for another. So with [two-person review](governance.md#reviews) on, the administrator who signed in and confirmed the reading account cannot approve a revision that was read with it: the first one, one that somebody asked for, or one that a check raised by itself. The review names them. After another administrator connected another account, that person is an author of what is read from then on.
- **Its token is never sent with a call.** No caller is the reading account, and a call that would go out with it is stopped in the gateway. A person who has not connected is told where to connect, also while the reading account is connected.
- **A caller is offered the approved list and nothing beyond it**, whatever their own account would be shown at the vendor. A tool that their account may not use there is refused by the vendor, and the agent is told so in words: that the server answered 403, that the person's own account is not allowed to do this, which permission the server named, and the server's own words.
- `GET /api/services/{id}` shows it as `reading_account`: `connected`, and where connected the `account`, `account_name`, `made_by`, `since`, `used` and `renews`. While a sign-in waits to be confirmed, `waits` holds its `mark`, the `account` and `account_name`, who signed in (`by`), when (`at`), and `by_you`. It ends like every connection, and the next check then says that an administrator has to connect one again.

### What holds at such a server

- **A token is asked for this server and sent to this server only.** Each request to sign in, to get a token and to renew one names the server's address as `resource` ([RFC 8707](https://www.rfc-editor.org/rfc/rfc8707)), so that a vendor with several servers issues a token that only this one takes. Where the server's own document calls it by an address above its own, that name is used. The token is encrypted for that address, and it goes out to the address people signed in for and to no other. A revision that names another address gets no token, a caller's or the reading account's, until the sign-in setting is stored again for the new address.
- **Each connection has its own session at the server.** A server that keeps sessions never gets one person's token in another person's session.
- **A token the server refuses is renewed once, inside the same call.** Where the server answers 401, it did not run the call. The gateway renews that person's token and sends the same call once more, under the same approval if there was one. It does so once, and only after a 401. Where nothing can renew the token the connection ends, and the person is told where to connect again. Where the server refuses the renewed token too, the call has not run and the agent is told to end the connection and connect again.
- **An approval is used up by a call that the server refused.** An approved call that met a 401 which could not be renewed away, or two of them, does not run, and the approval is spent. After the person connected again, the same call waits for a new yes.
- **A server that says it names itself in every answer is held to it.** Where the authorization server's document has `authorization_response_iss_parameter_supported`, an answer from the sign-in without `iss` is refused ([RFC 9207](https://www.rfc-editor.org/rfc/rfc9207)).
- **What the server says reaches the agent cleaned.** Its error texts are cut, and characters that draw nothing or turn the direction of the text are taken out.
- **An agent's key is nobody here too.** A call with one is refused with `no_person` before anybody is asked to approve it, until an administrator [connects an account for the agent](#accounts-for-agents). It never uses the reading account or its owner's.

### When the server names other addresses to sign in at

People type their passwords at the sign-in address, so it must not change without anybody looking. At each check of the source the gateway reads the server's two documents again. Where they name another issuer, sign-in, token or revocation address than the ones the service holds:

- **Nobody new is signed in.** `POST /api/connections/start` answers 409 for a person, for an agent and for the reading account, and sends nobody to either set of addresses.
- **Connections that exist go on**, and are renewed at the addresses the service holds. No token and no client secret goes to the new ones.
- `GET /api/services/{id}` shows `sign_in_moved`: the `issuer`, `authorization_url`, `token_url` and `revocation_url` that the server names now, a `mark` for them, and `since`. The record is `sign_in.moved`, with both sets.

Then somebody decides:

- **The addresses the service holds stay.** A reviewer sends `POST /api/services/{id}/keep-sign-in` with `{"mark": "<the mark shown>", "note": "..."}`. New sign-ins go on at the addresses the service holds, `sign_in_moved` stays on the service with `kept_by`, and the record `sign_in.keep` names the reviewer. Should the server name yet other addresses later, it is asked again.
- **The new addresses are taken.** An administrator stores the sign-in setting again: `PUT /api/services/{id}/credential` with `identity` and the client secret. Where `identity` carries the client and no addresses, the gateway reads the server's documents and stores what they name. With `sign_in_mark` set to the `mark` under `sign_in_moved`, it stores them only if they are still the ones that were shown, and answers 409 otherwise. The console's **Take the new addresses** does exactly this. As with every change of that setting, every connection ends, each person connects again at the new addresses, and the reading account is connected again. With two-person review, the stored setting [waits for a second person](#a-change-on-a-live-service-waits-for-a-second-person) first, and the hold stays until then.

Storing the client secret again, with the addresses as they are, changes nothing about this: the hold stays, and so does a reviewer's decision. Where the server goes back to naming the addresses the service holds, the hold ends by itself (`sign_in.back`). A check that could not read the documents changes nothing in either direction.

### Limits at an upstream MCP server

- **A client with an ID and a secret, registered by hand.** A Client ID Metadata Document and dynamic client registration are not built.
- **The first authorization server.** Where the server's document names several, the gateway uses the first and lists the others.
- **Addresses written by hand are not watched.** Only addresses that the gateway read itself are compared with what the server publishes later.
- **A check that cannot read the documents says nothing.** A server whose documents are unreachable for a while is not held, and not reported.
- **Tools only.** The server's resources and prompts, and questions it asks the person during a call, are not passed on.
- **Whether a call can be undone is not known.** MCP has no field for it, so an approver reads that the server does not say.
- **Upgrade every replica before you choose it.** A replica that runs 0.2 does not know the setting. It sends calls to such a server with no credential at all, which the server refuses, and it drops the setting when it rewrites the service.
- **Signing in as another account can sign the browser out of the reading account.** Keycloak 26.4 ends the browser's session at the vendor when somebody starts over there as another account. Tokens that live with that session end with it. Tokens that were issued for `offline_access`, which the gateway asks for where the server lists it, do not. Where the reading account stops reading after that, "Check for changes" on the service's page says so, and an administrator connects it again. A private window for your own account avoids it.
- **Keycloak does not act on `resource` yet.** Keycloak 26.4 takes the parameter and issues a token without regard to it. A server that checks the audience of its tokens, as the specification asks, needs the audience from elsewhere: in Keycloak, an audience mapper on the scope that the server asks for. The example in `examples/keycloak` and `scripts/vendor_check.sh` sets it up that way.
- **What was run.** In the project's CI on every change, with `scripts/vendor_check.sh`: a server built with the official MCP Python SDK (`examples/vendor-mcp/reference_server.py`, `mcp` 2.4.1), which checks the signature, issuer, audience and scope of every token itself, with Keycloak 26.4 as its authorization server. In a browser an administrator registers the server in the console and connects the reading account: her browser is signed in at Keycloak as herself, Keycloak has her sign in again, she is shown her own account and turns it down, starts over as the reading account and confirms that. A second person approves. The administrator then opens the reading account's own page at Keycloak, which signs her browser in as that account: Keycloak listed no browser session for it after the sign-in for the gateway, and would have asked the next sign-in who they are. In that browser she connects an account for an agent and then one for herself: both times the page says that Keycloak signed her in as the reading account, and nothing is connected. She takes it for her own calls once, which the record says, connects again and is asked again, and then signs in as herself. Another person connects in a browser of her own. The server sees each of the two as their own account, also under 24 calls at once, and never the reading account. Its tokens live for 30 seconds, so every later call is renewed. An agent's key is refused, and another client stored on the live service waits for a second person. At the end the server is started again with another sign-in server: the page shows the addresses held and the ones named now, nobody new is signed in, and a reviewer keeps the old ones. Besides, in the project's tests on every change, a stand-in MCP server with an authorization server of its own: a server that keeps sessions, renewal after a refused token, moved addresses. Not run: any vendor's own server.
