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
