# Management API

The console uses this API, so everything it does can be automated. Send an operator token:

```bash
curl -H "Authorization: Bearer $KRONBORG_TOKEN" https://mcp.example.com/api/services
```

Requests and responses are JSON. An error has a status code and `{"error": "..."}`. Services can be named by id or identifier. Unknown fields are refused, so a typing mistake does not pass silently.

| Method and path | Role | Does |
|---|---|---|
| `GET /api/me` | any | Who the token belongs to, and which issuers are trusted (`issuers`, `operator_issuer`). `through_provider` says whether the request came with a console session from [your provider](sign-in.md), and `name` is then what the provider calls the person, for display. `connects` says whether this person can [connect an account](upstream-identity.md#a-connected-account) at an API here, and `member` is true for a person who is signed in without a role |
| `GET /api/session/options` | none | What the console's sign-in page offers: `provider`, `issuer`, and `tokens`, which is false while operator tokens are switched off |
| `GET /api/session/start?return_to=` | none | Sends the browser to the provider. `return_to` is a console address such as `/#/approvals`; anything else leads to the first page |
| `GET /api/session/callback` | none | Where the provider sends the browser back. Gives the session cookie, or leads to the sign-in page with the reason |
| `DELETE /api/session` | none | Signs the browser out. Answers `provider` with the provider's own sign-out address, where it publishes one |
| `GET /api/sessions` | admin | The open console sessions from the provider: `person`, `name`, `issuer`, `subject`, `roles`, `since`, `until`. `roles` is empty for a person who is signed in only to [connect an account](upstream-identity.md#who-may-sign-in-to-connect) |
| `GET /api/people` | any | What the provider called each person at their last console sign-in, for display: `names` maps a person such as `user:alice` to a name, and `kept_days` says how long one is [kept](sign-in.md). At most the 10,000 people who signed in last |
| `POST /api/people/forget` | admin | Forgets the name of `person`, given by the label the list shows, at once. Answers 404, and records nothing, where no name is kept for it |
| `POST /api/sessions/end` | admin | Ends every session of `person`, such as `user:alice`. Answers `ended` with their number |
| `GET /api/connections/mine?service=` | a console session | The signed-in person's own [connected accounts](upstream-identity.md#a-connected-account): for each service that connects accounts, `service`, `service_name`, `connected`, `stopped: true` while an operator has [stopped the service](governance.md#pause-and-stop), and where connected `account`, `account_name`, `scope`, `since`, `used`, `renews`. A person without a role sees the services where they are connected, and the one that `service` names. `for` is what a connect address made for this person carries. Never a token |
| `POST /api/connections/start` | a console session | `{"service"}` begins a connection for the signed-in person and answers `url`, the API's own sign-in address to send the browser to. `for` is what the connect address carried: 403 where it was made for another person. `agent` connects the account for an agent instead, and needs the admin role. `"reader": true` signs in for the [reading account](upstream-identity.md#the-reading-account) of an upstream MCP server where people sign in, needs the admin role too, and works before the service has a revision. The server is then asked to have the person sign in (`prompt=login`), and the account is used only once it is confirmed. `"another_account": true` asks the API to show its sign-in for a person's or an agent's connection too, for whoever is signed in there as an account they do not mean. `"same_as_reader": true` says that the [reading account's own account](upstream-identity.md#the-reading-account) is the one that is meant: without it a sign-in that comes back as that account connects nothing. The two cannot be sent together, and neither with `reader`. 409 while the server [names other sign-in addresses](upstream-identity.md#when-the-server-names-other-addresses-to-sign-in-at) and no reviewer has decided 409 with words while the service is [stopped](governance.md#pause-and-stop): nobody is sent to sign in at a stopped service. |
| `GET /api/connections/callback/{service}` | none | Where the API sends the browser back. Leads to the console with `result=connected`, or with the reason why nothing was connected: among them `result=reading-account` where the API signed the browser in as the service's reading account, and `result=reading-account-waits` where it is the account that waits to be confirmed as it. For a reading account it leads to the service's page with `reading=confirm`, where the person who signed in is shown the account and asked whether it is the reading account, or with the reason why nothing came back `result=stopped` where the service was stopped while the person was at the sign-in: the code is not sent to the token address. |
| `POST /api/connections/end` | a console session | `{"service"}` ends the signed-in person's own connection at that service and hands its tokens back to the API, unless the same account is still connected there ([why](upstream-identity.md#when-a-connection-ends)) or the service is [stopped](governance.md#pause-and-stop) |
| `GET /api/connections` | any role | Every connected account: `id`, `service`, `owner`, `agent`, `reader` (true for the reading account of an upstream MCP server), `made_by`, `account`, `account_name`, `scope`, `since`, `used`, `renews`. Never a token |
| `POST /api/connections/{id}/end` | admin | Ends one connection, whoever it belongs to |
| `GET /api/settings/operator-tokens` | admin | Whether operator tokens are taken (`allowed`), the `emergency` token that works now (name, first characters, when it was made; never the token), and `kept_on_at_start` |
| `PUT /api/settings/operator-tokens` | admin | `{"allowed": false}` [switches operator tokens off](sign-in.md#switching-operator-tokens-off), except the emergency token. 403 unless the request comes with a console session from the provider. 409 while there is no emergency token that works, or while the gateway runs with `KRONBORG_OPERATOR_TOKENS_ON`. `{"allowed": true}` takes them again |
| `POST /api/settings/operator-tokens/emergency` | admin | Issues a new [emergency token](sign-in.md#the-emergency-token) and revokes the one before it. The answer has the `token`, once, its `name`, and the names it `replaces` |
| `GET /api/overview` | any | The figures of the console's first page. Under `waiting`, what waits for a person: `approvals` and `reviews`. Under `active`, who called a tool or a model in the last 24 hours: `callers`, `agents`, and `busiest`, the five who called most. Under `stopped`, what the gateway itself stopped in that time, [by reason](#shapes), the most frequent first. Under `today`, what the UTC day cost so far: `tokens`, `cost_micro`, `requests` and `resets_in_seconds`. Under `hours`, the tool calls of the last 24 hours by hour and `outcome`, each with `stopped`, which is true where the gateway stopped the call. Beside them the totals of what is in service |
| `POST /api/compile` | publisher | Compiles a definition without storing it |
| `GET /api/services` | any | Lists services |
| `POST /api/services` | publisher | Registers a service. An upstream MCP server that asks each person to sign in is answered 400 with `sign_in`, what the gateway read from it, and is registered by a second request with `identity`, `secret` and `sign_in_mark`: see [An upstream MCP server where each person signs in](upstream-identity.md#registering-such-a-server). That answer is 201 with `"revision": null`, the `identity` as stored and the `redirect_uri` |
| `GET /api/services/{id}` | any | One service with its revisions. For an upstream MCP server where people sign in also `reading_account` (with `waits` while a sign-in for it is not confirmed yet), and `sign_in_moved` while the server names other sign-in addresses than the service holds. `credential_change` while [another credential, or none](governance.md#a-change-of-the-credential-waits-for-a-second-person), [another sign-in setting](upstream-identity.md#a-change-on-a-live-service-waits-for-a-second-person) or [another token exchange setting](upstream-identity.md#another-setting-on-a-live-service-waits-for-a-second-person) waits for a second person: `auth`, `identity` where it has one, the `origin` its secret is bound to, `by`, `at`, `mark` and `stored_by_you`, never the secret, with `"lapsed": true` once the service has another setting than the one the change was [stored beside](upstream-identity.md#a-waiting-change-belongs-to-the-setting-it-was-stored-beside) |
| `PATCH /api/services/{id}` | publisher | Changes `name`, `owner`, `source_url` or `settings` |
| `DELETE /api/services/{id}` | admin | Removes a service that no server uses, and ends a stop on it |
| `PUT /api/services/{id}/credential` | publisher, or admin | Stores the upstream credential. With [two-person review](governance.md#reviews), storing, replacing or removing the credential of a service that has a live revision needs admin, and is 403 for anyone else. In place of `auth`, `identity` makes the API see [each caller as themselves](upstream-identity.md), with the client secret as `secret`. With two-person review, whatever changes how the calls of a service with a live revision reach its API [is not put in effect](governance.md#a-change-of-the-credential-waits-for-a-second-person): another kind of credential or the same kind sent another way, another host (`revision`), a first credential, none, another sign-in or token exchange setting, and going back from one to a shared credential. The answer is 202 with `"waits": true` and the `credential_change`, until a second person decides. A new secret of the same kind for the same host does not wait: 200. It is written only over the setting it was stored for: if a second person approved another one in the same moment, the answer is 409 and nothing is written. For an upstream MCP server, `identity` without addresses takes the ones the server names, and with `sign_in_mark` only if they are the ones that mark stands for (409 otherwise) |
| `POST /api/services/{id}/revisions` | publisher | Submits a new definition |
| `POST /api/services/{id}/edit` | publisher or reviewer | Opens a copy of the live revision for changes |
| `POST /api/services/{id}/check` | publisher | Checks the source for changes now |
| `POST /api/services/{id}/keep-sign-in` | reviewer | `{"mark", "note"}` keeps the sign-in addresses the service holds while its MCP server [names others](upstream-identity.md#when-the-server-names-other-addresses-to-sign-in-at). `mark` is the one under `sign_in_moved`: 409 where the server names yet others by now, or somebody decided already |
| `POST /api/services/{id}/approve-credential-change` | reviewer | `{"mark", "note"}` puts the change that waits in effect, whether it is a shared credential, none, a sign-in setting or a token exchange setting, ends every connection of the service, and records `service.credential.approved`. `mark` is the one under `credential_change`: 409 where another change waits by now, or none. 409 too where the service no longer has the setting the change was stored beside: the change is ended then, and `service.credential.ended` says why. 403 for the person who stored the change while two-person review is on |
| `POST /api/services/{id}/reject-credential-change` | reviewer | `{"mark", "note"}` turns the waiting change down, or takes it back, or takes away one that can no longer be put in effect. The service keeps what it has, and new sign-ins go on (`service.credential.rejected`) |
| `POST /api/services/{id}/stop` | approver | [Stops the service](governance.md#pause-and-stop): nothing goes to its API from then on. Needs `reason` |
| `POST /api/services/{id}/start` | admin | Starts a stopped service again. Needs `reason` |
| `POST /api/services/{id}/confirm-reading-account` | admin | `{"mark"}` says that the account that was signed in to is the [reading account](upstream-identity.md#the-reading-account). Only the person who signed in: 403 for anybody else. It becomes the reading account's connection, and where the service has no revision yet its tools are read and put up for review. Answers `read.ok`, and `read.revision` where one was made. 409 where no sign-in waits under that mark, where it waited for longer than an hour, or where the sign-in setting changed since |
| `POST /api/services/{id}/reject-reading-account` | admin | `{"mark"}` turns the account that was signed in to down. Nothing was read with it, and its tokens are handed back to the server's sign-in service, unless that account is still connected at the service ([why](upstream-identity.md#when-a-connection-ends)). 409 where no sign-in waits under that mark |
| `GET /api/revisions` | any | Lists revisions waiting for review |
| `GET /api/revisions/{id}` | any | Tools, findings, comparison, the service's `credential` as a reviewer sees it, and `content_hash` |
| `PATCH /api/revisions/{id}` | publisher or reviewer | Changes `overrides` of a pending revision. With `declared`, reviewer: [what a reviewer declares](governance.md#what-a-reviewer-declares-for-a-vendors-tool) for tools of an upstream MCP server, such as `{"declared": {"close_ticket": {"class": "reversible", "undo": "reopen_ticket", "within": "P7D"}}}`; `null` for a tool takes it away |
| `POST /api/revisions/{id}/approve` | reviewer | Publishes it. Needs the `content_hash` that was read. 409 if the revision or the service's credential changed since, and 409 without `same_machine_seen` where the review [warns](#shapes) that the token address leads to the API's own machine |
| `POST /api/revisions/{id}/reject` | reviewer | Rejects it |
| `GET /api/servers`, `GET /api/servers/{id}` | any | MCP servers |
| `POST /api/servers`, `PUT /api/servers/{id}`, `DELETE /api/servers/{id}` | admin | Creates, replaces, removes |
| `GET /api/agents`, `GET /api/agents/{id}` | any | [Agents](#shapes) and their keys, without the secrets. One agent also carries `connections`, the [accounts connected for it](upstream-identity.md#accounts-for-agents) at APIs, without tokens |
| `POST /api/agents`, `PUT /api/agents/{id}`, `DELETE /api/agents/{id}` | admin | Creates, replaces, removes. Removing an agent revokes its keys and ends its pause |
| `POST /api/agents/{id}/keys` | admin | Creates a key. The response shows it once |
| `POST /api/agents/{id}/pause` | approver | [Pauses](governance.md#pause-and-stop) the agent. Needs `reason` |
| `POST /api/agents/{id}/resume` | admin | Resumes it. Needs `reason` |
| `GET /api/pauses` | any | Every stop in force: on agents, on people, on services and on all agent traffic |
| `POST /api/pauses` | approver | Pauses a person who signs in. Needs `subject`, such as `user:alice`, and `reason` |
| `POST /api/pauses/resume` | admin | Resumes a person. Needs `subject` and `reason` |
| `GET /api/stop` | any | Whether all agent traffic is stopped, how many agents and people are paused (`paused`), how many services are stopped (`services_stopped`), and how many calls are at upstream APIs now |
| `POST /api/stop` | approver | Stops all agent traffic. Needs `reason` and `"confirm": "stop everything"` |
| `POST /api/stop/resume` | admin | Resumes it. Needs `reason` |
| `GET /api/approvals` | any | The [approvals inbox](governance.md#approvals-inbox): `waiting`, oldest first, and `closed`, the last thirty that were decided, ran or expired. An approver gets the arguments of each waiting call under `arguments`, shortened where a call is long. Everyone else gets `argument_names` only |
| `GET /api/approvals/{id}` | any | One [request](#shapes). For an approver with every value whole |
| `POST /api/approvals/{id}/approve` | approver | Approves that one call. 403 for the caller itself and, with two-person review, for whoever issued the key that the call came with or a key of the calling agent that is active now. 409 when somebody decided first, when the request expired, when the tool changed since the call, when the agent was removed or turned off, or when the arguments can no longer be read. 503 when the decision cannot be written together with its audit record, and then nothing is stored |
| `POST /api/approvals/{id}/refuse` | approver | Refuses it. Takes `note`, up to 500 characters, which the agent is told. 409 when somebody decided first or the request expired |
| `GET /api/undo/{id}` | approver | One call whose arguments were kept for an [undo](governance.md#undo): `state` (`open`, `running`, `done`, `unknown`, `expired` or `erased`), `until`, the call's `arguments`, `undo` with the tool, `by` and what it does in words, `sends` with exactly what the API will get, `available` with what the call also had that the undo tool allows, `missing` with the parameters to type, `offered` and otherwise `why_not`, and `digest`. `?whole=true` shows long values complete. 403 for every other role |
| `POST /api/undo/{id}/run` | approver | Runs the undo. Takes `digest` from the page, `typed` with a text for each parameter in `missing` and no other, `add` with names from `available` to send too, and `again: true` after an end that is not known. Answers with `outcome` (`ok`, `refused`, `not_sent`, `unknown`), the API's `status` and masked `answer`, and the call. 409 when somebody else is undoing it or has, when it is not offered, or when the page is out of date |
| `GET /api/servers/{id}/kept-for-undo` | any | How much the server keeps for undo: `bytes`, `calls`, `oldest`, `limit_bytes` and `full`. No value |
| `GET /api/notifications` | any | Where notices about waiting calls go. `approvals.configured` says whether an address is set, and if so `format` (`generic` or `slack`), `host`, `signed`, and `refused` with the reason where the network rules do not let the gateway call that address. The address itself is never shown, because it can be a secret |
| `POST /api/notifications/test` | admin | Sends one test notice there and answers `delivered`, and `problem` where it failed. Nothing is retried. 400 when no address is set |
| `GET /api/operators`, `POST /api/operators` | admin | Operators, each with its `roles`. The response to creating one shows its token once |
| `DELETE /api/credentials/{id}` | admin | Revokes a key or operator token. 409 for the last administrator token, and for the emergency token while operator tokens are switched off |
| `GET /api/audit` | auditor | Audit records, newest first. Filters: `kind`, `outcome`, `q`, `before`, `limit`. `outcome` takes one outcome, or several with commas between them, and anything else there is a 400 and never read as no filter. For the next page, pass the `at` of the last record as `before`. A page never ends between records of the same time, so it can be a little longer than `limit` |
| `GET /api/audit/verify` | auditor | Checks every signature. The answer has `ok`, `records` (those that are there), `removed` (those that went [for their age](governance.md#how-long-records-are-kept)) and `chains`. Each chain has `records`, `problem`, and where records were removed `removed`, `removed_through` (the time of the last one) and `removed_at` |
| `GET /api/agents/{id}/uses` | any | What the agent may use, by the rules that serve its requests: under `servers` the tools on each MCP server that admits it, each with `risk`, `effect` and whether a person is asked first (`asks_first`), and for the server who that person is (`asks`: `client`, `inbox` or `client_or_inbox`); under `routes` the models on each model route; under `turned_off` the servers and routes that have a rule for it and are turned off. For auditors and approvers also `runs`, its newest five [runs](governance.md#runs) |
| `GET /api/runs` | auditor or approver | The [runs](governance.md#runs) among the newest 3,000 calls, newest first, each with `caller`, `by` (`run` or `trace`), `id`, `first`, `last` and `totals`; and under `outside`, for each caller, how many of those calls belong to no run. `before` takes `more_before` of the last answer for older ones. It names a record, so no call is skipped or given twice |
| `GET /api/runs/one?caller=&run=` or `&trace=` | auditor or approver | One run of one caller: `steps` oldest first, each of `type` `tool`, `model`, `approval` or `stop`, with `totals` and `calls` of the whole run, `replicas`, and `truncated` when the run has more than the 2,000 calls shown as steps. 404 when the caller has no such run |
| `GET /api/runs/outside?caller=` | auditor or approver | The caller's newest calls that belong to no run, newest first |
| `GET /api/model-providers`, `POST /api/model-providers` | any, admin | [Model providers](models.md#providers). `POST` takes `slug`, `name`, `format`, `base_url`, `models`, `prices`, `usage_in_stream` and, once, `secret`. The key is never returned: `credential` says whether one is stored, for which host, by whom, and whether it is `usable` |
| `GET`, `PUT`, `DELETE /api/model-providers/{id}` | any, admin, admin | One provider. A provider that a route uses cannot be deleted (409) |
| `PUT /api/model-providers/{id}/credential` | admin | Stores the provider's key from `{"secret": "..."}`. An empty `secret` removes it |
| `GET /api/model-routes`, `POST /api/model-routes` | any, admin | [Model routes](models.md#routes). `POST` takes `slug`, `name`, `enabled`, `providers`, `access` and `default_max_output`. The answer adds `provider_list`, `endpoints` (the base URL for each SDK) and `attention` (rules that match nobody or no model, each with the reason) |
| `GET`, `PUT`, `DELETE /api/model-routes/{id}` | any, admin, admin | One route |
| `GET /api/model-budgets` | any | Every agent with its daily budget and what it used today, and everyone else who called a model today |
| `GET /api/agents/{id}/budget`, `PUT /api/agents/{id}/budget` | any, admin | An agent's [daily budget](models.md#usage-budgets-and-money): `daily_tokens` and `daily_cost` in US dollars. `0` or no value is no limit. `GET` adds `used` |

A role in the table means that role or `admin`. `/api/consumers` is the earlier name of `/api/agents`. Every path under it still answers, in the same way.

## From definition to endpoint

This is the whole path as a script. It uses the sample API from `kronborg demo-api`.

```bash
api() { curl -fsS -X "$1" -H "Authorization: Bearer $KRONBORG_TOKEN" -H 'Content-Type: application/json' "$KRONBORG_URL/api$2" ${3:+-d "$3"}; }

# Register. Give source_url, or the definition itself as a string in "spec".
service=$(api POST /services '{
  "slug": "shop", "name": "Shop", "owner": "Commerce team",
  "source_url": "http://127.0.0.1:9100/openapi.json",
  "auth": {"type": "header", "name": "X-Api-Key"}, "secret": "demo-key"
}')
revision=$(jq -r .revision <<<"$service")

# Review, then approve exactly what was read.
api GET "/revisions/$revision" > review.json
jq -r '.catalog.tools[] | [.risk, .name, .description] | @tsv' review.json
api POST "/revisions/$revision/approve" "$(jq '{content_hash, note: "Checked"}' review.json)"

# Give an agent a key and publish a server for it.
agent=$(api POST /agents '{"slug": "copilot", "name": "Copilot", "owner": "Support team", "daily_quota": 5000}' | jq -r .id)
api POST "/agents/$agent/keys" '{"name": "laptop", "expires_days": 90}' | jq -r .token
api POST /servers "$(jq -n --arg s "$(jq -r .id <<<"$service")" --arg c "agent:$agent" '{
  slug: "shop", name: "Shop",
  members: [{service_id: $s, exclude: ["deleteOrder"]}],
  access: [{subject: $c, max_risk: "write"}],
  rate_per_minute: 120
}')"
```

## Shapes

**Upstream sign-in** (`auth`), with the secret given separately:

```json
{"type": "none"}
{"type": "bearer"}
{"type": "basic"}
{"type": "header", "name": "X-Api-Key"}
{"type": "query", "name": "api_key"}
{"type": "client_credentials", "token_url": "https://...", "client_id": "...", "scope": "..."}
```

For `basic`, the secret is `user:password`.

**Each caller as themselves** (`identity`), in place of `auth`, with the gateway's client secret given separately. [Each caller as themselves at your API](upstream-identity.md) says what the fields mean:

```json
{"mode": "token_exchange", "token_url": "https://...", "client_id": "...", "issuer": "https://...", "audience": "...", "scope": "..."}
```

```json
{"mode": "user_connection", "authorization_url": "https://...", "token_url": "https://...", "revocation_url": "https://...", "client_id": "...", "scope": "...", "issuer": "", "client_auth": "basic"}
```

For an upstream MCP server where each person signs in, the second form has more fields, and the gateway fills them in itself where the addresses are left out:

```json
{"mode": "user_connection", "client_id": "...", "resource": "https://desk.example.com/mcp", "resource_as": "", "found_at": "https://desk.example.com/.well-known/oauth-protected-resource/mcp", "iss_required": true, "authorization_url": "https://...", "token_url": "https://...", "revocation_url": "https://...", "issuer": "https://...", "scope": "...", "client_auth": "basic"}
```

`resource` is the server's address, which every token is asked for and sent to. `resource_as` is the name the server's own document gives it where that is an address above its own. `found_at` says where the gateway read the addresses, and only the gateway sets it: sent with other addresses than the stored ones it is refused (400). The three are refused on a service that is an HTTP API, and an upstream MCP server takes no other `mode` than `user_connection`.

The first is token exchange, the second an account that each person connects. For the second, `revocation_url`, `scope` and `issuer` may be empty, `client_auth` is `basic` or `post`, and the setting is refused (400) while the console has no [sign-in through your provider](sign-in.md). In both, an address with a fragment is refused, and so is a `client_id`, `audience` or `scope` with a control character or a character that draws nothing or turns the text. `authorization_url` may carry a query, but not one that sets `response_type`, `client_id`, `redirect_uri`, `scope`, `state`, `code_challenge`, `code_challenge_method` or `nonce`. An account can be connected once the service has a live revision: before that `POST /api/connections/start` answers 409. Changing anything in it but the secret ends the connections that people made.

For token exchange, `issuer` may be left out where the gateway trusts one issuer, and `audience` and `scope` may be empty. `token_url` may be left out too, and the `token_endpoint` that the issuer publishes is then used. It has to start with `https://` unless it is inside the networks of `KRONBORG_EGRESS_ALLOW`, and it is refused (400) where it has the host and port of the service's API. A service shows it as `identity`, and a revision shows it under `credential.identity`, where it is part of what an approval names. Beside it, `credential.tokens_sent_to` says where every caller's sign-in token goes: `address`, `published` (true where the issuer's address is used) and `encrypted`. Where the token address has another host name than the API and both lead to the same machine and port, looked up when the revision is read, it also has `same_machine`: `api`, the origin of the API, and `at`, the address and port that both reach. `POST /api/revisions/{id}/approve` then needs `"same_machine_seen": true` and answers 409 without it, and the `revision.approve` record has `detail.credential.token_address_same_machine` with `api`, `at` and `warning_shown`. `GET /api/services/{id}` carries `tokens_sent_to` in the same shape for the API that is called now, and the `service.credential` record has `detail.token_address_same_machine` where it was so when the setting was stored. A record of a call on such a service has `detail.identity`: `mode`, `issuer` and `subject` of the caller, and `upstream_subject`, which is the subject of the token the API was sent where that token says one. No token is in any record.

**Overrides** of a revision, by tool name:

```json
{"overrides": {"searchOrders": {"accept_effect": true}, "deleteOrder": {"enabled": false}, "getOrder": {"description": "..."}, "listOrders": {"risk": "write"}}}
```

`accept_effect` accepts what the definition [declares](governance.md#declared-effects) for that tool, and the risk follows the declaration. It is refused for a tool without a declaration. A `risk` given in the same override wins. `accept_preview` accepts the declared preview as well, and is refused unless the tool declares one and `accept_effect` is set with it. In a revision, each entry of `effective` has `declared` with the declared `class`, the `risk` it asks for, a `summary` in words, `in_force`, `accepted`, the declared `preview` if there is one, and `preview_accepted`. A preview counts only when `preview_accepted` is true.

**Who brought a revision in.** Besides `created_by` and `edited_by`, a revision lists `contributors`: whoever chose the address its content was read from, and whoever asked for the check that found it. With [two-person review](governance.md#reviews), none of these may approve it, and neither may whoever last stored, replaced or removed the service's credential (see `credential.set_by_you` below). A service names who chose its source URL in `source_set_by`, a list: one name, or two where a database from 0.1.0 does not say which of two people it was, or none where nobody is on record. A revision repeats it as `service.source_set_by`.

**Why the gateway stopped a call.** `stopped` in `GET /api/overview` groups the outcomes of calls and model requests that the gateway itself ended, so nothing of them ran at an API or a provider. One of them can still have been seen there: `misconfigured` is also what a call gets when an upstream MCP server turns away the credential that the service holds, and then the server saw a request and refused it before any tool ran. Each group has a `reason`, its number of `calls`, and the `outcomes` in it with their `kind`:

| `reason` | Outcomes |
|---|---|
| `paused` | `paused` |
| `service` | `service_stopped` |
| `rule` | `denied`, `unknown_tool`, `unknown_model`, `blocked`, `approval_by_key_issuer`, `key_revoked` |
| `person` | `declined`, `approval_refused` |
| `asked` | `confirmation_requested`, `confirmation_unavailable`, `approval_requested`, `waiting_for_approval` |
| `limit` | `rate_limited`, `quota_exceeded`, `too_many`, `approval_inbox_full` |
| `budget` | `budget_exceeded` |
| `check` | `invalid_arguments`, `bad_arguments`, `misconfigured`, `confirmation_rejected`, `approval_outdated`, `approval_too_large`, `no_person`, `identity_refused` |
| `unavailable` | `quota_unavailable`, `budget_unavailable`, `approval_unavailable`, `not_current`, `identity_unavailable` |

Every other outcome but `ok` is of a call that got past the gateway and failed there, or that the client ended. To read the records behind a group, pass its outcomes to `GET /api/audit` as `outcome`, with commas between them.

**The credential of a service** is never shown. A service shows the host it is sent to as `credential_origin`, and the last change as `credential_changed`: `by`, `at`, and `stored`, which is false where the credential was removed. `by` is null for a credential that 0.1.0 stored, which kept the time only. The audit log has those changes as `service.credential`.

**What an approval names.** A revision is read with `credential`, which is the credential its calls would carry: `version` (a number that every store, replace and remove raises), `stored`, `auth` (how it is sent), `origin` (the host it is bound to), `by` and `at` (who stored or removed it last, and when), `sent` (false where no secret is stored, or where it is stored for another host than this revision calls), and `set_by_you` (true where the operator who reads it made that last change, which with two-person review means an approval by them is refused with 403; always false where nobody is on record for the change). `content_hash` is two hashes joined by a dot. The first is over the revision: its address, its tools and the reviewer's changes. The second is over the credential: `version`, `auth`, `origin` and the time it was stored. Neither is made from the secret. An approval sends `content_hash` back as it was read. If the first half no longer matches, the answer is 409 "The revision changed after you opened it". If the second does not, or is missing, it is 409 "The credential of this service changed after you opened this page". Read the revision again and decide on what it shows now.

**A change nobody has reviewed.** While the source of a service differs from its live revision and no reviewer has decided about that, the service has `drift`: `catalog`, the hash of what the source holds, `tools`, the names that differ, and `since`. With [quarantine](governance.md#when-a-source-changes) on, those tools are withheld, and a `PATCH` that switches quarantine off or changes `source_url` is answered with 409 until a reviewer has decided. Where no pending revision holds the change, a reviewer decides with `POST /api/services/{id}/keep-live` and `{"catalog": "<drift.catalog>", "note": "..."}`: the live revision stays, `drift` ends, and the service shows the decision as `kept_over` with `catalog`, `live` (the revision that stayed), `by`, `at` and `note`. A reviewer who rejects the revision that a check raised decides the same thing, and the service shows that as `kept_over` with `how` `rejected`. The decision ends when another revision goes live, unless that revision is the same as the one before: the same address written the same way, the same tools, the same settings of a reviewer on them, the credential sent in the same way, and not written or brought in by the one who decided. Then the decision holds on, still with its own `by`, `at` and `live`, and `carried_to` names the revision it was taken over for; the `revision.approve` record says so under `decision_taken_over`. A decision that 0.1 stored is never taken over. `keep-live` answers 409 while a pending revision holds the change, and when `catalog` is not the recorded one.

**Agent:**

| Field | Default | Meaning |
|---|---|---|
| `slug`, `name` | | The audit log names the agent's calls `consumer:<slug>` |
| `owner` | empty | The team or person to ask about it |
| `purpose` | empty | What it is for, in a sentence |
| `daily_quota` | `0` | Calls per UTC day across all servers. `0` is unlimited |
| `disabled` | `false` | Refuses its keys as unknown. Kept from 0.1. A pause is the better tool, because it says who and why |

When the API shows an agent, it adds `id`, `created_at`, `keys`, `status`, which is `active` or `paused`, and for a paused agent `paused_by`, `paused_at` and `pause_reason`. `last_seen` is the time of its newest call in the audit log, found by the agent's `slug`, so it starts again when the `slug` changes. `at_upstream` is the number of its calls that are at an upstream API now, on all replicas, as each replica reported it within the last seconds. An agent can be sent back as it was read: `PUT` leaves these fields out. Pausing and resuming are the only way to change `status`.

**Pausing and stopping.** Each of the eight requests takes `reason`, 1 to 500 characters, which the caller is never told. A pause or a stop answers with `already`, the `pause` in force with `subject`, `by`, `at` and `reason`, and `at_upstream`, the number of calls that were at upstream APIs and could not be recalled. `already` is true when it was in force before, and then nothing changed and the first reason stands. A resume answers with `already`, which is true when nothing was stopped, and with `was`, the stop it lifted. Its audit record is written before the stop is lifted, and if the log cannot be written within five seconds the answer is 503 and the stop stays. A person is named as in an [access rule](governance.md#access-rules): `user:alice` with one issuer, `user:https://login.example.com#alice` with several. Only a `user:` subject can be paused this way, and only while at least one issuer is trusted. `GET /api/pauses` lists each stop with its `kind`, which is `agent`, `user`, `service` or `everything`, and for an agent or a service its `id`, `slug` and `name`. A stopped service is kept under the subject `service:<id>`. While it is stopped, the service shows `stopped` with `by`, `at` and `reason`, in the list and on its own. `GET /api/services/{id}` also has `at_upstream`: the calls and undos that are at its API now, on every replica, which the `at_upstream` of a stop repeats. The record of a deletion (`service.delete`) says in `was_stopped` whether a stop ended with the service.

**What a stopped caller gets** at an MCP endpoint: for a tool call, a result with `isError` and the text "An operator paused this agent." or "An operator stopped all agent traffic on this gateway.". A call of a tool of a stopped service gets "An operator stopped this service." the same way, if the caller may call that tool, and every other request is answered as always: the tools stay listed. For any other request, a JSON-RPC error with the code `-32030` and the same text, with the status 403 for a client on the 2026-07-28 protocol. A replica that has not been able to read its configuration for `KRONBORG_MAX_CONFIG_AGE` seconds answers every MCP request with the status 503 and the code `-32031`. In the audit log, the first ten refused calls of a caller on a server in a minute, on each replica, are records of their own with the outcome `paused`. The rest of that minute are one record with the action `(refused calls)` and, in `detail`, `sum: true`, their number as `calls`, and the minute as `from` and `to`. The calls that a stopped service refuses have the outcome `service_stopped` and `"stopped": "service"` in `detail`, and are counted the same way for each caller and service, with the sum's target naming both (`server/service`).

**A request for approval** has `id`, `status` (`waiting`, `approved`, `refused`, `used` once the approved call has run, or `expired`), `requested_at`, `expires_at`, `caller`, `client`, `agent` with its `name`, `owner` and `purpose`, `server`, `service`, `tool`, `title`, `risk`, `effect` with `class` and `text`, `argument_names`, `arguments_digest`, and after a decision `decided_by`, `decided_at`, `note` and `by_key_issuer`. A waiting one adds what the operator who asks may do: `may_approve`, `may_refuse`, `why_not` with the reason, `issued_key`, `tool_changed`, and `stopped` (`caller`, `everything` or `service`) when a pause or a stop holds the caller or the tool's service. For an approver it has `arguments`: `lines`, each with `name`, `value`, `shortened` and `sensitive` (a kind of data that the server masks, which the console covers until asked), and `values`, `shortened`, `left_out` and `not_shown`, which say how much of a long call the list leaves out. `GET /api/approvals/{id}` leaves nothing out. The values are gone from the answer, and from the database, once the call has run, was refused or expired.

**What a waiting caller gets** from a tool call: a result with `isError: false`, a text that says the call waits and to call again with the same arguments, and `structuredContent` with `status: "waiting_for_approval"`, `approval_id` and `expires_at`. After a refusal: `isError: true`, the approver's note in the text, and `status: "refused"`. Kronborg publishes no output schema for its tools, so these results are valid for every client. In the audit log the outcomes are `approval_requested`, `waiting_for_approval`, `approval_refused`, and for calls that could not ask or could not go on `approval_inbox_full`, `approval_too_large`, `approval_unavailable`, `approval_outdated`, `approval_by_key_issuer` (with two-person review, an approved call that came through a key its approver issued) and `key_revoked` (the key was revoked, or its agent removed or turned off, while the call was held).

**A key** of an agent shows `issued_by`, the operator who created it, for keys made with 0.2. `GET /api/stop` adds `approvals_waiting`, the number of calls that wait for an approver.

**Operator roles** are `admin`, `approver`, `publisher`, `reviewer` and `auditor`. An operator's `roles` is one list wherever the API shows it.

**MCP server:**

| Field | Default | Meaning |
|---|---|---|
| `slug`, `name` | | The endpoint is `/mcp/<slug>` |
| `instructions` | empty | Sent to clients when they connect |
| `members` | none | `service_id`, with `include` and `exclude` name patterns |
| `access` | none | [Access rules](governance.md#access-rules). An agent is named `agent:<id>` |
| `mode` | `direct` | `search` shows two tools instead of all |
| `prefix_names` | `true` | Start tool names with the service. Can be off when there is one member |
| `confirm_at` | `destructive` | Lowest risk that asks a person. `null` never asks |
| `confirm_by` | `client_or_inbox` for a new server | [Who is asked](governance.md#confirmation): `client`, `inbox` or `client_or_inbox`. A server stored by 0.1 has `client`. `PUT` without the field keeps what is stored |
| `approval_wait_seconds` | `20` | How long a call is held open for an approver's decision, 0 to 60. `0` answers at once |
| `keep_for_undo` | `false` | Keeps the arguments of calls that can be undone, encrypted, so that an approver can [take them back](governance.md#undo). Turning it off erases them |
| `undo_keep_mib` | `256` | The most that the server keeps for undo, 1 to 256 MiB. At the limit calls keep nothing |
| `redact` | `["credential", "financial"]` | Also `personal` |
| `rate_per_minute` | `0` | Per caller. `0` is unlimited |
| `enabled` | `true` | |

When the API shows a server, it adds `url`, `tools`, `clashes` and `unmatched`, and the list adds `tokens`. `clashes` lists each name that two tools would answer to, with the tools. Neither is offered until one is left out. `unmatched` lists each access rule that matches nobody because of the issuer it names: one that is not trusted, or none where several are trusted. Each comes with the `reason`. A rule for a user or a group on a gateway that trusts no issuer yet is not listed, because it only waits for sign-in to be set up. Both lists are empty when nothing needs attention. A server can be sent back as it was read: `POST` and `PUT` accept these fields and leave them out.
