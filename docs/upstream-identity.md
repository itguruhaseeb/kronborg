# Each caller as themselves at your API

A service has one credential, and every caller shares it. Your API then sees the gateway, whoever asked: it cannot apply its own permissions, and its own log names one account for everybody.

With **token exchange** the API sees the person. The gateway takes the access token the person signed in with, exchanges it at your identity provider for a token that is made for your API, and calls the API with that. The API decides what this person may do, as it does for every other client of theirs.

This is set for each service. A service that does not set it works as before.

## What happens on a call

1. A person signs in at your identity provider and calls a tool with their access token. [Sign-in and OAuth](authentication.md) says which tokens the gateway accepts.
2. The gateway decides as always: access rules, limits, confirmation, approval.
3. It sends the person's token to the service's token address, signed in as its own client, and asks for a token for your API. The token address is the one written on the service, or the one your issuer publishes where none is written. This is [OAuth 2.0 Token Exchange](https://www.rfc-editor.org/rfc/rfc8693).
4. It calls the API with the token it got back, and with nothing else.
5. The [audit record](governance.md#audit-log) of the call names who the API saw.

An API key of an [agent](governance.md#agents) has no person behind it. A call with one is refused on such a service, with the outcome `no_person`, and nothing is sent anywhere. So is a call from a server that lets callers in without signing in.

## What the gateway holds to

- **The person's own token never reaches the API.** It goes to the service's token address and nowhere else. That address cannot be the API's own: an address with the API's host and port is refused when it is set, in any spelling, and again at every call, also where the issuer publishes it.
- **The way to the token address is encrypted.** It has to start with `https://`. Plain `http://` is taken only for an address inside the networks you opened with `KRONBORG_EGRESS_ALLOW`, which is how a test on one machine runs, and the review page then says "not encrypted".
- **It goes there only when it comes from the service's issuer.** A service names one issuer. A token that another trusted issuer signed is refused before anything is sent.
- **The token address passes the same [network rules](security.md) as an API's address**, and a redirect from it is not followed: it is answered as a wrong setting, and no second request is made.
- **Exchanged tokens are kept in memory only**, for that person, that token of theirs and that service, until 30 seconds before they expire, and are dropped at once when the API answers 401. A restart forgets them. They are in no database, log, trace, metric, audit record or answer of the management API.
- **The client secret is encrypted with the master key**, like every credential, and is never shown.
- **Nothing is decided by the gateway for the API.** Whether the exchanged token may do what the tool asks is the API's answer.

## Set it up

### At the identity provider

The gateway needs a client of its own that is allowed to exchange tokens, and the API needs to be something a token can be issued for. With Keycloak 26.2 or later, which is what this was run against:

1. Create a confidential client for the gateway, here `kronborg-gateway`, and turn on **Standard token exchange** in its capability settings. Note its secret.
2. Make the gateway's client part of the audience of the tokens people call with. Keycloak exchanges a token only for a client that the token names in `aud`. An audience mapper on the scope that callers ask for does this.
3. Give the gateway's client what it may ask for on a person's behalf: a client scope, here `orders`, with an audience mapper for your API, as an optional scope of the gateway's client.

[`examples/keycloak/realm.json`](../examples/keycloak/realm.json) is a realm with exactly this, and `scripts/exchange_check.sh` starts Keycloak with it and runs the whole path.

### At the gateway

The gateway must trust the issuer, with `KRONBORG_OIDC_ISSUERS`. Then, on the service's page, under **Credential**, choose **Each caller as themselves, by token exchange** and fill in:

| Field | What it is |
|---|---|
| **Token URL** | Where every caller's sign-in token is sent to be exchanged: the token endpoint of the identity provider. For Keycloak, `https://<host>/realms/<realm>/protocol/openid-connect/token`. Leave it empty to use the `token_endpoint` that the issuer publishes in its metadata |
| **Client ID**, **Client secret** | The gateway's own client. The gateway signs in with HTTP basic authentication |
| **Audience** | Whom the new token is for, as the identity provider names your API. May be empty where the scope decides it |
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

## When a call is refused

| Outcome | What happened | Who can act |
|---|---|---|
| `no_person` | The caller used an agent's key, or did not sign in | The caller signs in, or the tool moves to a service with a shared credential |
| `identity_refused` | The token is from another issuer than the service's, or the identity provider refused the exchange. The message quotes what the provider said, such as "Client is not within the token audience" | Whoever runs the identity provider |
| `identity_unavailable` | The identity provider did not answer, or answered with a server error or 429 | Nobody. The next call tries again |
| `misconfigured` | The identity provider refused the gateway as a client: a wrong client ID or secret, or an audience it does not know. Or the token address is wrong: nothing that exchanges tokens is there (it answered 404, 405 or a redirect), it is not encrypted, or it is the API's own address | An operator, on the service's page |

What the identity provider says is text from outside the gateway. Its description is shown as a quoted value of at most 300 characters, on one line, and without anything that is a token or a secret or has the shape of one: what the gateway sent is taken out, and so is any long run of characters without a space, and so are characters that draw nothing or turn the direction of the text. Its error code is cleaned in the same way and kept to 60 letters, digits, dots, hyphens and underscores.

A call without a person, or with a token of another issuer, is refused before anybody is asked to confirm or approve it. The exchange itself is made when the call is about to go out, so what the identity provider says comes after a confirmation or an approval. All four are counted on the [Overview](governance.md#the-overview) among the calls the gateway stopped, and none of them reaches the API. A call that did reach the API and was refused there with 401 or 403 is the API's answer about that person, and is recorded as a failed call like any other.

## Limits of this version

- **HTTP APIs only.** A service that is an upstream MCP server is called with its own credential or none.
- **Undo is not offered** for a call on such a service. An [undo](governance.md#undo) is made later, by an operator, and the gateway keeps nothing of the caller's that it could act with. It does not act as the operator instead.
- **A call that waited for approval runs in a request of its caller,** with the token the caller holds then. An approval given to one person runs nothing for another, and nothing is exchanged for a call that is still waiting.
- **The definition is read without the person.** `source_url` is fetched with no credential on such a service, so publish the definition where that is enough, or register it from a file.
- **The identity provider and the API are at different addresses.** An identity provider that is served from the API's own host and port cannot be used: the gateway cannot tell it from the API, which must never get a caller's own token.
- **Upgrade every replica before you choose it.** A replica that runs 0.2 does not know the setting. It calls the API of such a service with no credential at all, and then only the API stands in the way: an API that answers some requests without a sign-in answers them to every caller of that replica. Such a replica also drops the setting when it rewrites the service, and every replica then calls without a credential until the setting is stored again.
- **Which identity providers.** Run, in the project's CI on every change: Keycloak 26.4. Not run: any other. A provider that implements RFC 8693 with an access token as the subject and a client that signs in with a secret should work with the same five settings. Okta documents that shape for custom authorization servers. Microsoft Entra ID does not use this grant for the purpose: its on-behalf-of flow is a different request, and it is not built.
- **Not built yet:** a person connecting their own account at the API, for an API that your identity provider cannot issue a token for (OAuth with a consent page for each person).
