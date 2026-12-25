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

The client shows the question, so a malicious client could answer it by itself. Confirmation protects people from a mistaken or manipulated model, not from their own client. For that, use access rules.

## Limits

- **Per server:** calls per minute for each caller, in fixed one-minute windows.
- **Per consumer:** calls per UTC day, across all servers.

With PostgreSQL, replicas share both counts. If the database is unreachable, each replica counts calls per minute by itself, and calls that depend on a daily quota are refused.

## Masking

Each server chooses which kinds of data are masked in responses: **credentials**, **payment and bank details**, **personal details**. The first two are on by default. Masking looks at field names and at known formats such as card numbers, API keys and email addresses. It covers what a model reads, and it is not a substitute for an API that returns less.

## Audit log

Every tool call and every change is recorded: who, what, which definition, the outcome and the time taken. For arguments, the log keeps names and a keyed digest, never values.

Each record's signature covers the record before it, keyed by the master key. Editing, removing or inserting a record breaks the chain, which **Verify the chains** reports. Each process writes its own chain, and a new chain records where the others ended. Someone who can write to the database could still cut off the end of the newest chain. The process log carries the same records, so ship it elsewhere if that matters to you.

A call starts only when the log has room for its record. With `TOOLGANTRY_AUDIT_SYNC=true`, its result is also held back until the record is committed.

The gateway never deletes audit records. Plan for the growth, and archive before deleting, since a gap shows as a broken chain.

## Search mode

A server can present its tools as a **full list** or through **search**. In search mode agents get `search_tools` and `call_tool`, whatever the catalog's size. All rules apply in the same way: search shows only tools the caller may use, and calls are checked, confirmed and logged under the real tool's name.

Use search when the list is more than a few dozen tools. Below that, a full list lets the model choose better.
