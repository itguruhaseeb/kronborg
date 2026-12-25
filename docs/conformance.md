# Conformance

## Official suite

`tests/conformance/run.sh` runs the [official MCP conformance suite](https://github.com/modelcontextprotocol/conformance), version 0.2.0, against a gateway with the suite's fixture tools behind it.

| Protocol version | Checks passed | Checks failed |
|---|---:|---:|
| 2026-07-28 | 100 | 33 |
| 2025-11-25 | 48 | 19 |

Measured on 25 December 2026. The failures come from two causes:

- **Features the gateway does not offer:** resources, prompts, completion, logging, progress, and relaying an upstream server's requests to the client.
- **Checks that need special diagnostic tools** the fixture does not provide.

Each expected failure is listed in `tests/conformance/expected-failures-*.yaml`. The run fails if any other check fails, or if a listed one starts to pass.

```bash
cargo build && tests/conformance/run.sh
```

## Client libraries

The official Python SDK 2.4.1 and TypeScript client 2.6.0 were run against a published server, in both the stateless and the older protocol. Each lists tools and calls them, and in the stateless protocol confirms a destructive call. The scripts are in `tests/clients`.

## Behavior by protocol version

| | 2026-07-28 | 2025-11-25, 2025-06-18, 2025-03-26 |
|---|---|---|
| Start | `server/discover`, no session | `initialize`, no session id |
| Confirmation | Elicitation | Refused with an explanation |
| Hearing about changed tools | `subscriptions/listen` | List again |
| Masking, access, limits, audit | Same | Same |
