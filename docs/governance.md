# Governance

## From definition to agent

```mermaid
flowchart LR
  A[Definition] -->|compile| B[Pending revision]
  B -->|review| C{Decision}
  C -->|approve this exact content| D[Live revision]
  C -->|reject| E[Rejected]
  D --> F[MCP servers]
  F --> G[Agents]
  A2[Source changes] -->|detected| B
```

A **service** is one upstream API. Each version of its definition is an immutable **revision**. At most one is live. An **MCP server** publishes tools from one or more services to the callers its rules allow.

## Reviews

An approval names the hash of what the reviewer saw: the tools, the upstream address and the reviewer's changes. If any of these changed in the meantime, the approval fails.

Set `TOOLGANTRY_TWO_PERSON_REVIEW=true` to stop people approving their own work. Anyone who submitted or edited a revision then counts as an author.

A reviewer's changes carry over to the next revision only for tools whose definition stayed the same.

### Findings

The compiler reports problems for the reviewer. Tools with a **high** finding start switched off.

| Severity | Examples |
|---|---|
| High | The description hides something from the user, contains a pseudo-system tag, instructs the model about other tools, or has invisible characters |
| Warning | A `GET` that looks like it changes something |
| Info | Missing descriptions, a `POST` that looks read-only |

Detection is pattern matching. It catches known shapes of prompt injection, not every one. The protection that does not depend on it is the review itself: changed text never reaches a model unreviewed.

## Risk

| Risk | Default for |
|---|---|
| Read | `GET` and `HEAD` |
| Write | `POST`, `PUT`, `PATCH`, and a `GET` whose name suggests a change |
| Destructive | `DELETE`, and other writes whose name suggests deletion, payment or the like |

Tools from another MCP server count as writes. Their own annotations can raise the risk and never lower it. Only a reviewer can lower a risk.

## Declared effects

An HTTP method is a poor guide to what an operation does. A `POST` may only search, a "cancel" may be undone for a week, and a `POST` that sends an email creates nothing you could delete. The author of an API knows, and can say so in the definition with [`x-effect`](../standards/operation-effects.md):

```yaml
/orders/{id}/cancel:
  post:
    operationId: cancelOrder
    x-effect:
      state: change
      undo: { by: restore, operationId: reopenOrder, within: P7D }
```

The gateway reads the declaration as a claim by the API's author, not as a fact.

| The declaration asks for | What happens |
|---|---|
| More caution than the gateway would apply | The risk goes up at once. |
| The same | The declaration is in force. Agents are told the effect, the undo tool and the preview. |
| Less caution | Nothing changes. The review shows the claim, and a reviewer can **accept the declaration**. |

![A declaration that asks for less caution, waiting for the reviewer](images/effect.png)

An acceptance is tied to the content of the declaration. If a later revision declares something else, the acceptance lapses and the claim waits again. A new claim that asks for less caution than the approved one is called out in the comparison.

Two parts of a declaration depend on the server that publishes the tool:

- **Undo.** A tool counts as undoable only where the caller can reach the undo tool: it must be on the same server, and every rule that gives the tool must give the undo tool as well. Otherwise the tool counts as irreversible there, and its risk rises to match.
- **Preview.** If an operation declares a preview argument, such as `dry_run`, a call with that argument counts as a read. It needs no confirmation and is logged as a preview.

`toolgantry lint` prints the declared class next to the risk, with an asterisk on claims that are waiting.

## Definition digests

Every tool the gateway publishes carries a [digest](../standards/tool-definition-digest.md) of its definition in `_meta`: a SHA-256 over the canonical form of exactly what the agent reads. A client can remember the digest when a person approves a tool, and ask again when it changes. Remembering the name is not enough, since a server can keep a name and change everything else.

The gateway uses the same value on its side: each audit record of a call names the digest that was in force, and a person's confirmation is bound to it, so an answer given for one text cannot be used after the text changed. To check any MCP server, including one that is not behind this gateway:

```bash
toolgantry digest tools-list.json --write-lock mcp.lock.json   # remember
toolgantry digest tools-list.json --lock mcp.lock.json         # exit 1 if anything was added, changed or removed
```

## When a source changes

The gateway checks registered URLs every `TOOLGANTRY_DRIFT_INTERVAL` seconds. A difference becomes a pending revision with a comparison: added and removed tools, changed text, new required inputs. Meanwhile agents keep the approved version.

Turn on **quarantine** for a service to also withhold the changed tools until review. Use it where calling a tool with an outdated definition could do harm.

## Access rules

An MCP server has a list of rules. A caller gets a tool if any one rule allows it. No rule means no access.

| Field | Meaning |
|---|---|
| `subject` | `consumer:<id>`, `group:<name>`, `user:<subject>`, `authenticated` or `public` |
| `max_risk` | The highest risk this caller may use |
| `tools` | Name patterns such as `orders_get*`. Empty means all |
| `skip_confirmation` | For unattended jobs that have nobody to ask |

`public` needs no credential, so it only ever gives read tools. A tool the caller may not use looks exactly like one that does not exist. The audit log records the difference.

## Confirmation

By default a destructive call needs a person's yes. The gateway answers the first request with an MCP elicitation, the client shows it, and the client repeats the call with the answer. The approval is sealed, expires after 5 minutes, works once, and covers one caller, one tool definition and those exact arguments.

Clients on a protocol older than 2026-07-28 cannot be asked this way. The gateway refuses the call and explains why, unless the caller's rule skips confirmation.

A call that uses an operation's [declared preview](#declared-effects) changes nothing, so it is not confirmed.

The client shows the question, so a malicious client could answer it by itself. Confirmation protects people from a mistaken or manipulated model, not from their own client. For that, use access rules.

## Limits

- **Per server:** calls per minute for each caller, in fixed one-minute windows.
- **Per consumer:** calls per UTC day, across all servers.

With PostgreSQL, replicas share both counts. If the database is unreachable, each replica counts calls per minute by itself, and calls that depend on a daily quota are refused.

## Masking

Each server chooses which kinds of data are masked in responses: **credentials**, **payment and bank details**, **personal details**. The first two are on by default. Masking looks at field names and at known formats such as card numbers, API keys and email addresses. It covers what a model reads, and it is not a substitute for an API that returns less.

## Audit log

Every tool call and every change is recorded: who, what, the [digest](#definition-digests) of the definition the agent had read, the effect class in force, the outcome and the time taken. For arguments, the log keeps names and a keyed digest, never values.

Each record's signature covers the record before it, keyed by the master key. Editing, removing or inserting a record breaks the chain, which **Verify the chains** reports. Each process writes its own chain, and a new chain records where the others ended. Someone who can write to the database could still cut off the end of the newest chain. The process log carries the same records, so ship it elsewhere if that matters to you.

A call starts only when the log has room for its record. With `TOOLGANTRY_AUDIT_SYNC=true`, its result is also held back until the record is committed.

The gateway never deletes audit records. Plan for the growth, and archive before deleting, since a gap shows as a broken chain.

## Search mode

A server can present its tools as a **full list** or through **search**. In search mode agents get `search_tools` and `call_tool`, whatever the catalog's size. All rules apply in the same way: search shows only tools the caller may use, and calls are checked, confirmed and logged under the real tool's name.

Use search when the list is more than a few dozen tools. Below that, a full list lets the model choose better.
