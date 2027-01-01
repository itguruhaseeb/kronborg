# Architecture

```mermaid
flowchart LR
  subgraph callers [Callers]
    A[Agents and MCP clients]
    O[Operators and CI]
  end
  subgraph gw [Kronborg, any number of replicas]
    M[MCP endpoint<br/>/mcp/name]
    P[Call pipeline]
    S[(Snapshot<br/>in memory)]
    C[Management API<br/>and console]
    K[Compiler]
  end
  D[(SQLite or<br/>PostgreSQL)]
  U[HTTP APIs]
  X[MCP servers]
  A --> M --> P
  P --> U & X
  P -.reads.-> S
  P -.audit.-> D
  O --> C --> K
  C --> D
  S -.polls each second.-> D
```

## Parts

| Path | Responsibility |
|---|---|
| `crates/compiler` | Pure library: definition in, catalog of tools out. Parsing, schema conversion, risk, findings, comparison, HAR inference. No I/O |
| `crates/server` | The gateway: MCP, management API, storage, upstream calls, audit |
| `console` | React console, built once and embedded in the binary |

## One tool call

1. **Authenticate** the API key or access token.
2. **Reserve** space in the audit log. Without it, the call does not start.
3. **Find** the tool among those this caller's rules allow.
4. **Limit** the caller's rate.
5. **Validate** the arguments against the approved schema.
6. **Confirm** with a person if the risk needs it.
7. **Count** the daily quota, so refused calls do not use it up.
8. **Call** the upstream with the service's credential.
9. **Mask** sensitive values and cap the size.
10. **Record** the outcome, even if the client has gone away.

## Decisions

**Compile, then pin.** Tools could be generated from the definition on each request. Then whoever controls the definition controls what the model reads. Compiling into a stored, hashed revision makes approval meaningful and calls fast.

**Snapshots instead of reads.** Requests are served from an immutable in-memory snapshot, replaced when the configuration's version number changes. A call needs no database read unless a shared limit applies. The cost is that a change takes up to about a second to reach every replica.

**Stops travel apart from the snapshot.** A pause or a stop has to hold at once, and loading a snapshot can take a while. So each replica asks the database twice a second for the version number and the stops together, in one small query, and applies the stops before anything else. A call asks the stops in memory when it arrives and once more just before it leaves for the upstream. A replica that gets no answer for `KRONBORG_MAX_CONFIG_AGE` seconds takes itself out of service, since a stop may not have reached it. Stops are rows of their own and not fields of an agent, so that a replica of an earlier version, which writes an agent back whole, cannot drop one.

**No sessions.** What a client must carry between requests, such as a pending confirmation, travels in a sealed token. Any replica can continue it. Only the fact that a confirmation was used goes to the database, so it cannot be used twice.

**SQLite and PostgreSQL, no Redis.** The shared state is small: configuration, counters, used confirmations and audit. One database keeps deployment simple. Shared rate limits are the part that would outgrow it first.

**Rust.** The gateway parses untrusted input, holds credentials and sits in the path of every call. Memory safety without garbage collection pauses, a single small binary and strong typing fit that. The cost is slower builds and fewer potential contributors than Python would have.

**Search ranking without embeddings.** Search uses BM25 over names and descriptions, with a small list of synonyms. It needs no model, sends nothing elsewhere, gives the same answer each time and takes milliseconds. Embeddings would likely find more for loosely worded questions.

## From definition to tool

- Names come from `operationId`, made unique and at most 64 characters.
- Path, query, header and body parameters become one input schema. Links between types are inlined up to a budget, then kept as shared `$defs`. Beyond a second budget, deep parts are cut and say so.
- Operations that cannot be represented faithfully are skipped with a finding, such as multipart uploads.
- Text that a model will read is scanned for injected instructions.
