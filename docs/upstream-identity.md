# Each caller as themselves at your API

A service has one credential, and every caller shares it. Your API then sees the gateway, whoever asked: it cannot apply its own permissions, and its own log names one account for everybody.

There are two ways to let the API see the person instead. Both are set for each service, and a service that sets neither works as before.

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

**It is part of what a reviewer approves.** The review page says in words that every caller's sign-in token is sent to the token address, and shows the address that is in use, also where it is the issuer's published one. It shows the mode, the client, the audience, the scope and the issuer, and the approval is bound to them: if any of them changes after a reviewer read the page, the approval is answered with 409 until the page is read again. With [two-person review](governance.md#reviews), whoever set them cannot approve the service, and on a service that is live only an admin may change them.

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

**It is part of what a reviewer approves.** The review page says in words where people sign in, where the gateway gets tokens, as which client and with which scope, and whether tokens are handed back. The approval is bound to these. With [two-person review](governance.md#reviews), whoever set them cannot approve the service, and on a service that is live only an admin may change them.

**Changing the settings ends every connection.** If anything but the client secret changes, the accounts that people connected under the old settings are forgotten, and each person connects again. The dialog says so before you save. Storing a new client secret alone ends nothing.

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
| An administrator changes how the service connects accounts: anything in the setting but the client secret | `connection.end`, by the administrator |
| The service is deleted | `connection.end`, by whoever deleted it |
| The service lost the setting another way, such as a replica of an older version that rewrote the service | `connection.end`, by the gateway, at its next hourly look |

An ended connection is deleted, with its tokens, in the same step as its record. Where a revocation URL is set, the gateway then hands the refresh token and the access token back to the API, and records whether the API took them (`connection.revoke`). When the setting is changed or the service is deleted, it reads the tokens before the change and hands them back as the client they were given to, after it has answered the request: with many connections the last of these records come a little later. Only in the last case of the table nothing is handed back, because the gateway can no longer open the tokens: they are deleted here, and the API honours them until they run out there.

A connection is gone from the gateway whether or not the API takes the tokens back. Where the API answers with an error, or cannot be reached, the `connection.revoke` record has the outcome `failed` and what the API said, and the tokens last at the API until they run out or somebody ends them there. Filter the audit log for `connection.revoke` to find those. The next call of that person says again where to connect. It holds on every replica at once: each call reads the connection from the database.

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

- **HTTP APIs only.** A service that is an upstream MCP server is called with its own credential or none.
- **One scope for everybody.** Every person is asked for the scopes written on the service. A person cannot connect with less.
- **A client with a secret.** A public client, and a client that signs in with a key or a certificate, are not built. Neither is registering the gateway at the API by itself (dynamic client registration).
- **The definition is read without the person.** `source_url` is fetched with no credential on such a service.
- **Upgrade every replica before you choose it.** A replica that runs an earlier version does not know the setting, calls the API of such a service with no credential at all, and drops the setting when it rewrites the service.
- **Which sign-in servers.** Run, in the project's CI on every change: Keycloak 26.4, as the API's own sign-in, with `scripts/connect_check.sh`. It walks the whole path in a browser: a person without a role connects an account, calls, is renewed after the token ran out, and disconnects; an administrator connects one for an agent. Not run: any other. An API that implements the authorization code flow with PKCE (S256), a client secret and refresh tokens should work with the settings above. Where an API gives no refresh token, a person connects again each time the token runs out.
