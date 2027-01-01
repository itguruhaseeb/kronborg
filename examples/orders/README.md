# The sample application: Northwind Orders

A small order API that ships inside the gateway binary, and an end-to-end test that drives the
gateway against it the way a team would in its first week. Use it to see the gateway work before
you point it at an API of your own, and to check a deployment after you set one up.

| File | What it is |
|---|---|
| [`openapi.json`](openapi.json) | The API definition, with an [`x-effect`](../../standards/operation-effects.md) declaration on each of its ten operations. A test keeps it identical to what `kronborg demo-api` serves. |
| [`e2e.py`](e2e.py) | The end-to-end test: 60 checks, standard library only. |

## Run it

On your machine, with Rust and Python 3 installed:

```sh
make demo     # gateway + sample API + sample data; prints the console address and a token
make e2e      # gateway + sample API, runs the 60 checks, stops both
```

Both use free ports and a throwaway database, and stop what they started. For the web console in
`make demo`, build it once first with `make console`.

Against a deployment, for example the Compose stack with two replicas and PostgreSQL:

```sh
docker compose --profile demo up -d
examples/orders/e2e.py --url http://localhost:8080 --token "$KRONBORG_BOOTSTRAP_TOKEN" \
    --api http://172.31.250.10:9100 --api-direct http://127.0.0.1:9100
```

`--api` is the sample API as the gateway reaches it; `--api-direct` is the same API as the test
reaches it. The test creates a service, servers and agents with a random suffix, removes them
at the end, and resets the sample data. It exits 1 if any check fails.

The test also stops all agent traffic on the gateway once, for about two seconds, to see that the
stop holds on every replica. Run it against a gateway that is yours to test with, or pass
`--no-stop` to leave those three checks out.

## The API

Ten operations over four orders and three customers. They were chosen so that the HTTP method
alone gives the wrong answer for several of them:

```console
$ kronborg lint examples/orders/openapi.json
Northwind Orders 1.0.0: 10 tools, about 955 tokens
RISK        EFFECT        QUALITY TOKENS  NAME
read        read              100    103  listOrders
write       compensable       100    144  createOrder
read        read              100     60  getOrder
destructive irreversible       95     63  deleteOrder
write       read*             100    133  searchOrders
destructive reversible*       100     75  cancelOrder
write       reversible        100     64  reopenOrder
destructive irreversible*      95    129  refundOrder
read        read              100     64  getCustomer
destructive irreversible      100    120  notifyCustomer
```

RISK is what the gateway enforces. EFFECT is what the API's author declared. An asterisk marks a
declaration that asks for less caution than the gateway would apply by itself, which stays a claim
until a reviewer accepts it:

- `searchOrders` is a `POST` that changes nothing. Without the declaration it is treated as a write.
- `cancelOrder` sounds destructive, and `reopenOrder` undoes it within a week.
- `notifyCustomer` is a `POST` that creates nothing you could delete, and the message cannot be
  recalled. Its declaration raises the risk, and a raise applies at once.
- `refundOrder` moves money and declares a preview (`dry_run`). That is a claim as well: once a reviewer
  accepts it, a call with `dry_run` runs without asking a person. Until then it is confirmed like the refund.
- `createOrder` can be compensated by `cancelOrder`, as long as the caller can reach that tool.

The API also has three switches that the test uses, none of them published as tools:

| Request | What it does |
|---|---|
| `GET /demo/state` | Orders, the outbox of sent messages, and how many requests have arrived. |
| `POST /demo/reset` | Puts the data back as it was at start. |
| `POST /demo/spec-version/2` | Serves a changed definition: one new tool, a description with instructions hidden in it, a parameter that became required, and a weaker claim about `deleteOrder`. |

## What the test checks

After each step the test looks at the sample API directly, so a pass means the thing happened
(or did not happen) upstream, and not only that the gateway said so.

| Part | Checks | In short |
|---|---|---|
| Setup | 1 to 3 | The gateway is ready and the admin API refuses a request without a token. |
| Register and review | 4 to 11 | Ten tools wait for review, nothing is served before approval, claims wait for the reviewer, a declared preview among them, a raise applies at once, and an approval of an earlier state is refused. |
| Connect | 12 to 15 | Clients on the 2026-07-28 and 2025-11-25 protocols see the same tools; missing and wrong keys get 401. |
| What the tools say | 16 to 21 | Every tool publishes a [digest](../../standards/tool-definition-digest.md) that a second implementation recomputes, the effect and undo tool are published as declared, and a preview that nobody accepted is not. |
| Calls that should work | 22 to 26 | Reads, a search, a write, and a cancel that the declared undo restores, each confirmed upstream. |
| Calls that should be stopped | 27 to 38 | Schema violations, masking, destructive calls without a person, a declined confirmation, an approval reused or moved to another order, a preview that nobody accepted, and an accepted one that changes nothing. |
| Who may do what | 39 to 46 | Read-only agents, guessed tool names, keys on the wrong server, a server without the undo tool, rate limits, and search mode under the same rules. |
| Stopping an agent | 47 to 55 | A paused agent gets an error and no tool list, none of its calls reaches the API two seconds later, it is not told the reason, other agents go on, and it works again when resumed. Stopping all agent traffic needs the words that confirm it, holds for every agent, and leaves operators working. |
| The API changes | 56 to 63 | Drift opens a revision, agents keep the approved text, the hidden instructions are switched off, the weaker claim is called out, and quarantine withholds the changed tools. |
| The record | 64 to 71 | Each call is logged with the digest and effect class in force, argument names without values, calls refused by a pause or a stop, who paused and resumed and why, a verified chain, and metrics. |

The Rust integration tests in [`crates/server/tests`](../../crates/server/tests) cover the same
ground case by case, on SQLite and on PostgreSQL. This test is the one to run against a real
deployment.
