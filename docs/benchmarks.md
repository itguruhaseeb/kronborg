# Benchmarks

All figures are from 25 December 2026, version 0.1.0, on a cloud virtual machine with 4 CPU cores. Treat them as indications. Run them on your own hardware before planning around them.

## Time added to a call

The same `GET` request, sent straight to the sample API and through the gateway. The load generator, the gateway and the API shared the 4 cores, so this understates what a dedicated machine does. Storage was SQLite. No call failed.

| Clients | Path | Calls/s | p50 | p99 |
|---:|---|---:|---:|---:|
| 1 | Direct | | 0.09 ms | |
| 1 | Gateway | | 0.41 ms | 0.79 ms |
| 16 | Direct | 41,967 | | |
| 16 | Gateway | 8,977 | 1.67 ms | 3.94 ms |
| 64 | Gateway | 8,574 | 7.30 ms | 13.21 ms |
| 256 | Gateway | 8,557 | 27.70 ms | 78.27 ms |

Each gateway call includes authentication, access rules, schema validation, masking and an audit record. Resident memory was about 75 MB afterwards.

```bash
kronborg demo-api & KRONBORG_EGRESS_ALLOW=127.0.0.0/8 kronborg serve &
KEY=$(scripts/demo.py --token kbo_...)
cargo run --release --example load -- "$KEY"
```

## Time added to the first byte of a model answer

Measured on 1 January 2027 on the 0.2 development branch, on a cloud virtual machine with 4 CPU cores. The same streamed chat completion request was sent straight to the mock provider and through a [model route](models.md), 2,000 times each in turns, by one client, and the time until the first byte of the answer was taken. The mock answers at once, so this is the gateway's own time: authentication, the access rule, the reservation against the budget, and the connection to the provider. The client, the gateway, the mock and the database shared the 4 cores. No real provider was called.

| Database | Agent | Direct p50 | Gateway p50 | Gateway p99 | Added at the median |
|---|---|---:|---:|---:|---:|
| SQLite | without a budget | 0.33 ms | 1.18 ms | 1.73 ms | 0.84 ms |
| SQLite | with a budget | 0.52 ms | 1.17 ms | 4.64 ms | 0.65 ms |
| PostgreSQL 16, same machine | without a budget | 0.32 ms | 1.12 ms | 1.65 ms | 0.81 ms |
| PostgreSQL 16, same machine | with a budget | 0.49 ms | 1.64 ms | 4.19 ms | 1.15 ms |

An agent with a budget costs one transaction in the database before the request goes out, so with a database on another machine the time to reach it comes on top. The two direct medians differ between runs on the same machine, by about 0.2 ms, which is the size of the noise here.

```bash
KRONBORG_MOCK_DELAY_MS=0 kronborg demo-api & KRONBORG_EGRESS_ALLOW=127.0.0.0/8 kronborg serve &
# Store a provider at http://127.0.0.1:9100/mock/openai/v1 with the model mock-small and a route "llm" for an agent, then:
cargo run --release --example model_ttfb -- http://127.0.0.1:9100/mock/openai/v1/chat/completions http://127.0.0.1:8080/models/llm kbk_...
```

## Run pages with 100,000 audit records

Measured on 1 January 2027 on the same kind of machine, with a release build and the database on the same machine. The log held 100,000 records, half of them of one agent, which is the slow case for a run page because a run is read from its agent's records. Each request was made five times through the management API, and the table has the slowest.

| Request | SQLite | PostgreSQL 16 |
|---|---:|---:|
| List of runs, `GET /api/runs` | 199 ms | 137 ms |
| A run of the busy agent, early in the log | 44 ms | 83 ms |
| A run of the busy agent, late in the log | 33 ms | 41 ms |
| The busy agent's calls outside any run | 45 ms | 53 ms |
| Overview, `GET /api/overview` | 65 ms | 82 ms |

The runs in this log are short, 20 steps each. Run it again with `cargo test -p kronborg --release --test runs -- --ignored --nocapture`, and with `TEST_POSTGRES_URL` set for PostgreSQL.

## Real definitions

Published definitions, compiled as they are. Every input schema was valid JSON Schema, and every name was unique and at most 64 characters.

| API | Tools | Read / write / destructive | Compile time | Tokens for the full list |
|---|---:|---|---:|---:|
| GitHub (14.7 MB) | 1,307 | 675 / 419 / 213 | 0.57 s | 496,113 |
| Kubernetes | 1,169 | | 1.29 s | 3,544,648 |
| Stripe (8.3 MB) | 611 | | 2.07 s | 458,187 |
| Slack | 174 | | | 28,549 |
| DigitalOcean | 116 | | 0.09 s | |
| Petstore | 19 | | | |

Token counts are estimates of four characters each.

```bash
scripts/fetch-definitions.sh /tmp/specs
SPEC_DIR=/tmp/specs cargo test --release -p kronborg-compiler --test real_definitions -- --nocapture
```

The definitions change over time, so later runs differ.

## Search mode

How often the right tool is among the first results for a question written the way a person would ask it.

| API | Questions | First | First 3 | First 5 | First 10 |
|---|---:|---:|---:|---:|---:|
| GitHub | 40 | 22 | 31 | 32 | 35 |
| Slack | 25 | 15 | 19 | 21 | 22 |

The ranking was tuned on the GitHub questions. The Slack questions were kept apart. Both sets are small and were written by the project, so this is not a neutral benchmark.

| API | Full list, as MCP sends it | Search mode | One answer with 10 results | Search time |
|---|---:|---:|---:|---:|
| GitHub | 564,918 tokens | 275 tokens | 4,663 tokens | 5.2 ms |
| Slack | 36,120 tokens | 275 tokens | 2,272 tokens | 2.4 ms |

```bash
benchmarks/search.py --token kbo_... --specs /tmp/specs
```

**An outside benchmark.** GatewayBench (Zheng, Chen, Li and Li, 2026, [arXiv:2610.23449](https://arxiv.org/abs/2610.23449)) compares seven gateways on 524 tasks, with up to 1,500 unrelated tools mixed in. It calls a gateway that sends the full list *flattened* and one that offers discovery tools instead *hierarchical*. With few tools the flattened gateways were faster. With many tools and the stronger of its two models, the hierarchical ones kept their task success, used a number of tokens that did not grow with the tool set, and were misled less often by injected tools. Kronborg offers both forms for each server, and search mode is the hierarchical one. Kronborg has not been run through GatewayBench, because its harness was not public on 25 December 2026. The numbers above are our own and measure whether the right tool is found, not whether an agent finishes its task.

## Failure tests

Two replicas behind nginx with PostgreSQL, from `compose.yaml`. One client called a tool about 6 times a second for 14 seconds.

| Event | Calls that succeeded | Failed | Slowest |
|---|---:|---:|---:|
| One replica stopped, then started again | 84 | 0 | 1.01 s |
| One replica killed | 90 | 0 | 0.03 s |
| PostgreSQL stopped for 5 seconds | 55 | 2 | 5.01 s |

The 2 failures were refusals: the caller had a daily quota, which cannot be checked without the database. This light load does not show what happens to calls in flight when a busy replica is killed. Those can fail, and the client should not repeat them blindly.
