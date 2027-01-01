# Management API

The console uses this API, so everything it does can be automated. Send an operator token:

```bash
curl -H "Authorization: Bearer $KRONBORG_TOKEN" https://mcp.example.com/api/services
```

Requests and responses are JSON. An error has a status code and `{"error": "..."}`. Services can be named by id or identifier. Unknown fields are refused, so a typing mistake does not pass silently.

| Method and path | Role | Does |
|---|---|---|
| `GET /api/me` | any | Who the token belongs to, and which issuers are trusted (`issuers`, `operator_issuer`) |
| `GET /api/overview` | any | Totals and calls of the last 24 hours |
| `POST /api/compile` | publisher | Compiles a definition without storing it |
| `GET /api/services` | any | Lists services |
| `POST /api/services` | publisher | Registers a service |
| `GET /api/services/{id}` | any | One service with its revisions |
| `PATCH /api/services/{id}` | publisher | Changes `name`, `owner`, `source_url` or `settings` |
| `DELETE /api/services/{id}` | admin | Removes a service that no server uses |
| `PUT /api/services/{id}/credential` | publisher, or admin | Stores the upstream credential. With [two-person review](governance.md#reviews), storing, replacing or removing the credential of a service that has a live revision needs admin, and is 403 for anyone else |
| `POST /api/services/{id}/revisions` | publisher | Submits a new definition |
| `POST /api/services/{id}/edit` | publisher or reviewer | Opens a copy of the live revision for changes |
| `POST /api/services/{id}/check` | publisher | Checks the source for changes now |
| `GET /api/revisions` | any | Lists revisions waiting for review |
| `GET /api/revisions/{id}` | any | Tools, findings, comparison and `content_hash` |
| `PATCH /api/revisions/{id}` | publisher or reviewer | Changes `overrides` of a pending revision |
| `POST /api/revisions/{id}/approve` | reviewer | Publishes it. Needs `content_hash` |
| `POST /api/revisions/{id}/reject` | reviewer | Rejects it |
| `GET /api/servers`, `GET /api/servers/{id}` | any | MCP servers |
| `POST /api/servers`, `PUT /api/servers/{id}`, `DELETE /api/servers/{id}` | admin | Creates, replaces, removes |
| `GET /api/consumers` | any | Consumers and their keys, without the secrets |
| `POST /api/consumers`, `PUT /api/consumers/{id}`, `DELETE /api/consumers/{id}` | admin | Creates, replaces, removes |
| `POST /api/consumers/{id}/keys` | admin | Creates a key. The response shows it once |
| `GET /api/operators`, `POST /api/operators` | admin | Operators. The response to creating one shows its token once |
| `DELETE /api/credentials/{id}` | admin | Revokes a key or operator token |
| `GET /api/audit` | auditor | Audit records, newest first. Filters: `kind`, `outcome`, `q`, `before`, `limit`. For the next page, pass the `at` of the last record as `before`. A page never ends between records of the same time, so it can be a little longer than `limit` |
| `GET /api/audit/verify` | auditor | Checks every signature |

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
consumer=$(api POST /consumers '{"slug": "copilot", "name": "Copilot", "daily_quota": 5000}' | jq -r .id)
api POST "/consumers/$consumer/keys" '{"name": "laptop", "expires_days": 90}' | jq -r .token
api POST /servers "$(jq -n --arg s "$(jq -r .id <<<"$service")" --arg c "consumer:$consumer" '{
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

**Overrides** of a revision, by tool name:

```json
{"overrides": {"searchOrders": {"accept_effect": true}, "deleteOrder": {"enabled": false}, "getOrder": {"description": "..."}, "listOrders": {"risk": "write"}}}
```

`accept_effect` accepts what the definition [declares](governance.md#declared-effects) for that tool, and the risk follows the declaration. It is refused for a tool without a declaration. A `risk` given in the same override wins. `accept_preview` accepts the declared preview as well, and is refused unless the tool declares one and `accept_effect` is set with it. In a revision, each entry of `effective` has `declared` with the declared `class`, the `risk` it asks for, a `summary` in words, `in_force`, `accepted`, the declared `preview` if there is one, and `preview_accepted`. A preview counts only when `preview_accepted` is true.

**Who brought a revision in.** Besides `created_by` and `edited_by`, a revision lists `contributors`: whoever chose the address its content was read from, and whoever asked for the check that found it. With [two-person review](governance.md#reviews), none of these may approve it. A service names who chose its source URL in `source_set_by`, a list: one name, or two where a database from 0.1.0 does not say which of two people it was, or none where nobody is on record. A revision repeats it as `service.source_set_by`.

**The credential of a service** is never shown. A service shows the host it is sent to as `credential_origin`, and the last change as `credential_changed`: `by`, `at`, and `stored`, which is false where the credential was removed. `by` is null for a credential that 0.1.0 stored, which kept the time only. The audit log has those changes as `service.credential`.

**A change nobody has reviewed.** While the source of a service differs from its live revision and no reviewer has decided about that, the service has `drift`: `catalog`, the hash of what the source holds, `tools`, the names that differ, and `since`. With [quarantine](governance.md#when-a-source-changes) on, those tools are withheld, and a `PATCH` that switches quarantine off or changes `source_url` is answered with 409 until a reviewer has decided. Where no pending revision holds the change, a reviewer decides with `POST /api/services/{id}/keep-live` and `{"catalog": "<drift.catalog>", "note": "..."}`: the live revision stays, `drift` ends, and the service shows the decision as `kept_over` with `catalog`, `live` (the revision that stayed), `by`, `at` and `note`. The decision ends when another revision goes live. It answers 409 while a pending revision holds the change, and when `catalog` is not the recorded one.

**MCP server:**

| Field | Default | Meaning |
|---|---|---|
| `slug`, `name` | | The endpoint is `/mcp/<slug>` |
| `instructions` | empty | Sent to clients when they connect |
| `members` | none | `service_id`, with `include` and `exclude` name patterns |
| `access` | none | [Access rules](governance.md#access-rules) |
| `mode` | `direct` | `search` shows two tools instead of all |
| `prefix_names` | `true` | Start tool names with the service. Can be off when there is one member |
| `confirm_at` | `destructive` | Lowest risk that asks a person. `null` never asks |
| `redact` | `["credential", "financial"]` | Also `personal` |
| `rate_per_minute` | `0` | Per caller. `0` is unlimited |
| `enabled` | `true` | |

When the API shows a server, it adds `url`, `tools`, `clashes` and `unmatched`, and the list adds `tokens`. `clashes` lists each name that two tools would answer to, with the tools. Neither is offered until one is left out. `unmatched` lists each access rule that matches nobody because of the issuer it names: one that is not trusted, or none where several are trusted. Each comes with the `reason`. A rule for a user or a group on a gateway that trusts no issuer yet is not listed, because it only waits for sign-in to be set up. Both lists are empty when nothing needs attention. A server can be sent back as it was read: `POST` and `PUT` accept these fields and leave them out.
