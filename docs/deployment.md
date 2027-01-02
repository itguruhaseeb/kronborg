# Deployment

## Choose a shape

| | One instance | Several replicas |
|---|---|---|
| Database | SQLite, built in | PostgreSQL |
| Master key | Generated in the data directory | You supply it |
| Survives losing a machine | No | Yes, if PostgreSQL does |
| Good for | Trying it, a small team | Production |

Replicas keep no state of their own. MCP 2026-07-28 has no sessions and the gateway gives older clients none either, so any load balancer works without sticky sessions.

## Container

```bash
docker run -d --name kronborg -p 8080:8080 -v kronborg:/data \
  -e KRONBORG_PUBLIC_URL=http://localhost:8080 ghcr.io/itguruhaseeb/kronborg:0.2.1
docker logs kronborg    # shows the first administrator token, once
```

Released images are at `ghcr.io/itguruhaseeb/kronborg` for amd64 and arm64, tagged with the version and with `latest`. The image is about 23 MB compressed, has no shell, and runs as user 65532. It works with a read-only root file system and no capabilities.

To build it yourself, run `docker build -t kronborg .` in a clone of the repository. Behind a company mirror, pass `--build-arg NODE_IMAGE=`, `RUST_IMAGE=` and `RUNTIME_IMAGE=`.

## Docker Compose

`compose.yaml` runs two replicas behind nginx with PostgreSQL. Copy `.env.example` to `.env`, fill in the three secrets and run `docker compose up -d`. This pulls the latest released image. Add `--build` to build from the source instead, or set `KRONBORG_IMAGE`, for example to `ghcr.io/itguruhaseeb/kronborg:0.2.1`, to stay on one version. Scale with `--scale gateway=4`.

Put TLS in front of it before real use, and set `KRONBORG_PUBLIC_URL` to the `https://` address.

The gateway gets the settings that `compose.yaml` lists under `environment`, with their values from `.env`: the database, the keys, the public address, the networks it may call, and everything for sign-in. `.env.example` names them. A setting that is not in that list does nothing when it is only written into `.env`: add a line for it under `environment` in `compose.yaml` as well.

## Kubernetes

```bash
kubectl create secret generic kronborg \
  --from-literal=database-url='postgres://user:password@host/kronborg' \
  --from-literal=master-key="$(openssl rand -base64 32)" \
  --from-literal=bootstrap-token="kbo_$(openssl rand -hex 24)"

helm install kronborg deploy/helm/kronborg \
  --set publicUrl=https://mcp.example.com \
  --set ingress.enabled=true --set ingress.host=mcp.example.com
```

The chart uses the released image of its own version. To take the image from your own registry, set `image.repository`. The chart sets probes, a disruption budget, and a restricted security context. Autoscaling and a Prometheus `ServiceMonitor` are options in [values.yaml](../deploy/helm/kronborg/values.yaml), and so are the approval notices (`approvals.webhook`), the limits for requests to models (`models`) and the export of spans (`otlp`). Any other setting of `kronborg serve --help` goes into `extraEnv`.

To let people sign in to the console with their company account, set `oidc.console.clientId` and see [Sign-in to the console](sign-in.md). The console must then be served over HTTPS.

With an ingress in front, let it accept requests as large as `models.maxRequestBytes` and wait as long as `models.timeoutSeconds`, or requests to models with images and long streamed answers end at the ingress. For ingress-nginx that is `nginx.ingress.kubernetes.io/proxy-body-size` and `proxy-read-timeout` under `ingress.annotations`.

Each change is tested by installing the chart on a [kind](https://kind.sigs.k8s.io/) cluster with two replicas and a PostgreSQL, and running the end-to-end test against it. The ingress, autoscaling and the `ServiceMonitor` are rendered there and not run.

## Check the settings: `kronborg doctor`

When the gateway does not start, a service cannot be registered or sign-in fails, run the doctor where the gateway runs, with the gateway's settings. It takes the same environment variables and flags as `kronborg serve`.

```bash
kronborg doctor --service http://orders.internal:8080/openapi.json
docker exec kronborg /usr/local/bin/kronborg doctor                   # in the running container
docker compose exec gateway /usr/local/bin/kronborg doctor            # in the Compose deployment
kubectl exec deploy/kronborg -- /usr/local/bin/kronborg doctor        # in the cluster
```

```text
ok       Settings: they can be read and fit together
PROBLEM  Public URL: http://kronborg.example.com/ is not https, so tokens and agent keys would cross the network unencrypted
         To fix: Put TLS in front of the gateway and set KRONBORG_PUBLIC_URL to the https:// address.
PROBLEM  Master key: the key from KRONBORG_MASTER_KEY cannot be used: the master key is 5 bytes; it must be 32
         To fix: It must be 32 bytes, as base64 or as 64 hex digits. Make one with: openssl rand -base64 32
note     Database: none yet: the gateway creates ./data/kronborg.db when it first starts
PROBLEM  Service http://orders.internal:8080/openapi.json: orders.internal stands for 10.20.4.17, which is a private or reserved address, and the gateway calls those only when told to
         To fix: Add the address or its network to the private networks the gateway may call: KRONBORG_EGRESS_ALLOW=10.20.4.17/32

3 problems found.
```

| It looks at | And finds |
|---|---|
| Settings | An operator issuer that is not among the issuers, an issuer written with a `#`, a first administrator token in the wrong form, a listen address without a port |
| Public URL | An address that is not a URL, and one without `https` on a host that is not this machine |
| Master key | A key that is not 32 bytes, a missing key with PostgreSQL, a key file that cannot be read, and a key that is not the one the database was written with |
| Database | A database that cannot be reached or opened, and a data folder the gateway's user cannot write to |
| Each `--service` address | An address the [network rules](configuration.md) refuse, with the line for `KRONBORG_EGRESS_ALLOW` that allows it, and a service that does not answer. Any answer counts, also 401 or 404: the doctor sends no credential. Give it the address of an API, of its definition, of an MCP server or of a model provider, as often as you like |
| Each OIDC issuer | An issuer that cannot be reached, one whose discovery document names another issuer, and one that publishes no keys |

A line that starts with `note` is worth knowing and keeps nothing from working. The command exits with 1 when it found a problem and with 0 otherwise, and `--json` prints the findings for a script. A setting that cannot be read at all, such as a network that is no network, is refused by name before any check runs, with the exit status 2.

The doctor changes nothing: it creates no database, no key and no token, and it opens an SQLite database for reading only. Reading an SQLite database that a gateway has open gives its `kronborg.db-shm` file a new time stamp, and nothing in the database, its log or the key file changes. It prints no secret. Passwords in addresses, the master key and tokens are left out of every line, and so are the user part and the query of any address, also of one given with `--service`.

What it cannot tell you: whether clients reach the public URL from where they are, and whether a credential you stored for a service is right. It looks from the place where it runs, so a name that only the cluster or the Compose network knows has to be checked from inside.

## The load balancer

- **Never repeat a request that reached a replica.** Tool calls are `POST`s that may not be safe to run twice. `deploy/nginx.conf` moves on only when a replica could not be reached.
- **Keep the connect timeout short**, about a second, so a dead replica costs little.
- **Do not buffer, and allow long reads.** Clients can keep a stream open to hear about changes.

## When things fail

These were tested on the Compose deployment by calling a tool several times a second. The conditions are in [Benchmarks](benchmarks.md#failure-tests).

| Event | Effect |
|---|---|
| A replica is stopped or killed | Its calls move to the others. Some take up to about a second longer |
| PostgreSQL is unreachable for up to a minute | Replicas keep serving the last configuration. Calls that depend on a daily quota are refused. Changes and sign-in stop |
| PostgreSQL is unreachable for longer | After `KRONBORG_MAX_CONFIG_AGE` seconds, 60 by default, a replica answers every MCP request with the status 503 and reports not ready. It serves again as soon as it has read the database |
| An upstream fails repeatedly | Calls to it are refused at once for 10 seconds, then tried again. Other services are unaffected |
| Audit records cannot be stored | They queue in memory, and calls pause when the queue is full. Records queued when a process dies survive only in its log |

**Why a replica stops serving agents after a minute without the database.** An operator can [pause an agent or stop all agent traffic](governance.md#pause-and-stop), and replicas learn of that from the database, twice a second. A replica that cannot read the database cannot learn of it. It is given `KRONBORG_MAX_CONFIG_AGE` seconds, and then it takes itself out of service, so that a stop holds everywhere after that time at the latest. This is the one exception to the two seconds in which a stop otherwise takes hold. Pauses and stops that a replica already knows stay in force on it throughout.

Before 0.2 a replica served its last configuration for as long as an outage lasted. `KRONBORG_MAX_CONFIG_AGE=0` keeps that: agents are served through an outage of any length, and a stop that is set during the outage reaches a cut-off replica only when the database is back. Choose by which is worse for you, agents that stand still while the database is away, or an agent that cannot be stopped while it is.

Once every replica reports not ready, a load balancer or a Kubernetes Service has nowhere to send a request, and clients get its error in place of the gateway's own.

## Monitoring

| Path | For |
|---|---|
| `/healthz` | Liveness |
| `/readyz` | Readiness. Not ready while shutting down, and once the configuration is older than `KRONBORG_MAX_CONFIG_AGE`. The answer has `config_current` and `database` |
| `/metrics` | Prometheus. Needs an operator token unless `KRONBORG_PUBLIC_METRICS=true` |

Useful alerts:

- `kronborg_config_age_seconds > 30`: a replica cannot read its configuration.
- `kronborg_pending_revisions > 0` for a day: a change waits for review.
- `kronborg_approvals_waiting > 0` for longer than an approver should take: calls wait in the [approvals inbox](governance.md#approvals-inbox). A rise in `kronborg_approval_notices_total` with `outcome="failed"` or `outcome="refused"` says that the notices about them do not arrive.
- `kronborg_pauses > 0` for longer than you expect: an agent or a person is still paused, or all agent traffic is still stopped.
- `kronborg_audit_retention_passes_total{result="finished"}` not rising for two hours on a replica where a limit on the age of audit records is set: the hourly pass does not come to its end there. Each finished pass also writes the log line "a pass over audit records past their time is finished", with how many records it removed.
- `kronborg_audit_removals_total{result="refused"} > 0`: an old audit record does not verify, so its chain is [not being shortened](governance.md#how-long-records-are-kept). Run **Verify the chains**.
- A rise in `kronborg_auth_failures_total`, or in `kronborg_tool_calls_total` with `outcome="denied"` or `outcome="paused"`.

### Traces

The gateway passes on `traceparent`, or starts a trace, and records the trace id and its own span id with each call. For a tool call it reads the trace from `_meta.traceparent` of the MCP request first, then from the header.

With `KRONBORG_OTLP_ENDPOINT` set, it also sends one span for every tool call and every request to a model to an OpenTelemetry collector, as OTLP over HTTP in JSON:

```sh
KRONBORG_OTLP_ENDPOINT=http://otel-collector:4318
KRONBORG_OTLP_HEADERS=Authorization=Bearer <the collector's key>   # only if the collector wants one
```

The span of a call has the id that the API or the provider received as its parent, so the gateway sits between the agent's span and the API's span in one trace. A span is made from the call's audit record, after the record is signed and stored. `detail.trace` and `detail.span` of a record are the ids of its span, so you can go from a trace to the record and back.

| Span | Attributes |
|---|---|
| `tools/call <tool>`, kind server | `mcp.method.name`, `gen_ai.operation.name` (`execute_tool`), `gen_ai.tool.name`, `network.transport`, `error.type`, and `kronborg.server`, `kronborg.service`, `kronborg.caller`, `kronborg.outcome`, `kronborg.tool.risk`, `kronborg.tool.effect`, `kronborg.tool.digest`, `kronborg.confirmed`, `kronborg.preview`, `kronborg.stopped`, `kronborg.upstream.status_code` |
| `chat <model>`, kind client | `gen_ai.operation.name` (`chat`), `gen_ai.provider.name`, `gen_ai.request.model`, `gen_ai.usage.input_tokens`, `gen_ai.usage.output_tokens`, `gen_ai.usage.cache_read.input_tokens`, `error.type`, and `kronborg.route`, `kronborg.provider`, `kronborg.caller`, `kronborg.outcome`, `kronborg.usage.estimated`, `kronborg.cost_micro_usd`, `kronborg.first_byte_ms`, `kronborg.stream`, `kronborg.run`, `kronborg.stopped`, `kronborg.provider.status_code` |

A call that the gateway refused or that failed has the status "error" and its outcome in `error.type`, such as `denied`, `paused` or `budget_exceeded`.

What a span never holds: argument values or names, what a tool answered, a prompt, a model's answer, a key or a token, the reason an operator gave for a pause, and a tool name or model name that matched nothing (the span is then `tools/call` or `chat unknown`). It does hold the caller as the audit log names it, such as `consumer:billing-bot` or, for a person, `user:<issuer>#<subject>` with the issuer and the subject of that person, and the run name an agent sent in `X-Kronborg-Run`. Send spans only to a collector that may see those.

What to know before relying on it:

- The names `mcp.*` and `gen_ai.*` follow OpenTelemetry's semantic conventions for MCP and for generative AI as they stood on 1 January 2027. Both are marked "Development" there and may change, and these attributes will then change with them. The `kronborg.*` names are the gateway's own.
- Spans are sent after the caller has its answer, in batches, and never hold a call up. A replica keeps at most 8,192 spans waiting. While that many wait because the collector is away, further calls are not exported, and the log says how many. A batch that fails is tried once more and then dropped. The audit log is the record. The trace is a view of it that can have gaps.
- Every call is exported, whatever the sampling flag of the incoming `traceparent` says. Sample in the collector.
- `tools/list` and `search_tools` are not exported. Neither is anything an operator does.
- Only OTLP over HTTP in JSON. A collector takes that on port 4318 by default. There is no gRPC export, and no metrics or logs over OTLP. Metrics stay at `/metrics`.
- The collector's address is not held to `KRONBORG_EGRESS_*`, and spans do not go through `KRONBORG_EGRESS_PROXY`. It is a setting of the operator, like the database's address.
- `gen_ai.provider.name` is the format the provider speaks, `openai` or `anthropic`. For another server that speaks OpenAI's format it still says `openai`; `kronborg.provider` names the provider you stored.
- At shutdown a replica waits up to five seconds for the last spans to go out.
- This was tested against a stand-in collector that checks the JSON, not against the OpenTelemetry Collector or a tracing product.

## Backup and upgrades

- **Back up the database and the master key, separately.** Without the key, stored credentials cannot be read and the audit log cannot be verified. There is no key rotation command yet.
- Schema migrations run at startup. Back up first. With several replicas, update them one after another.
- **Going back.** `helm rollback` to the release before is tried for every change: on a test cluster the last released chart is installed with its image, upgraded to the new one and rolled back, and the end-to-end test, which reads the whole audit log for its signatures, passes at each of the three. Before the way back a service is left that only the newer version can make, one whose callers reach the API as themselves, and a second one where a person has connected an account of theirs, signed in through Keycloak on the cluster, with a change of its sign-in setting that waits for a second person. The older version must still list both and find the audit log good. Then the chart is upgraded once more: a call by that person must still reach the API as the account they connected, the change must still wait, a second person puts it in effect, and the audit log verifies across the whole trip. That covers one release back, with two replicas on PostgreSQL. It does not undo what the newer version stored: the older one serves beside it, as the notes below say for each version.
- While replicas of two versions run side by side, each behaves as its own version does. So a fix in the newer version is complete only once the last older replica has stopped: until then, what the older version allowed is still possible through it. The newer replicas keep their own records out of an older replica's reach, and count what it did within a second or two of hearing of it. Keep that time short for a release that fixes a security problem.
- Pausing and stopping came with 0.2, and a replica that runs 0.1 knows nothing of them: it goes on serving an agent that is paused, and it serves while everything is stopped. A rule written as `agent:<id>` matches nobody there, and an operator who holds only the `approver` role has no role there. So finish the upgrade before you rely on a pause, write rules as `agent:<id>` only after it, and do not pause in place of upgrading. Approvals are bound to the service's credential from 0.2 on: a review page that was read from a 0.1 replica does not approve on a 0.2 replica, which answers 409 until the page is read again, and a 0.1 replica still approves without looking at the credential.
- Stopping one service came with 0.3. A replica that runs 0.2 knows nothing of it and goes on calling a stopped service, and so does every replica after a way back to 0.2. Finish the upgrade before you rely on such a stop, and before going back take a stopped service off its MCP servers.
- The approvals inbox came with 0.2 too. A replica that runs 0.1 asks the person at the client on every server, also on one set to `inbox`, and refuses a client that cannot be asked. And 0.1 drops the setting when it rewrites a server, which then asks the client again. So choose `inbox` or `client_or_inbox` for a server only after the last 0.1 replica has stopped.
- Undo and model routes came with 0.2 as well. A replica that runs 0.1 keeps no arguments, so a call that went through it cannot be taken back. It also drops **Keep arguments for undo** when it rewrites a server, and the newer replicas then erase what that server had kept, within seconds: those calls cannot be taken back either. A 0.1 replica does not serve `/models/...`. It answers such a request with status 200 and the console's page, which a client reports as an answer it cannot read. So turn on keeping, and give agents the address of a model route, only after the last 0.1 replica has stopped.
- [Each caller as themselves](upstream-identity.md) came after 0.2. A replica that runs 0.2 does not know the setting: it calls the API of such a service without any credential. Nobody is seen as somebody else that way, but only the API stands in the way then, and an API that answers some requests without a sign-in answers them. Such a replica also drops the setting when it rewrites the service, which then calls without a credential on every replica until the setting is stored again. Where people had [connected accounts](upstream-identity.md#when-a-connection-ends) at that service, those connections end within the hour and their tokens are not handed back to the API: everybody connects again. A change of the setting that waited for a second person is still there once every replica is on this version again, but [the setting it was stored beside](upstream-identity.md#a-waiting-change-belongs-to-the-setting-it-was-stored-beside) is gone: nobody can approve it, and the service's page offers only to take it away. So upgrade every replica before you choose it for a service.
- A change of a credential, a sign-in setting or a token exchange setting that waits for a second person is held against the setting as the version that stored it wrote it. If a later version writes the same setting in another form, a change that waited through the upgrade shows as one that [can no longer be put in effect](upstream-identity.md#a-waiting-change-belongs-to-the-setting-it-was-stored-beside), and whoever still wants it stores it again. So decide about the changes that wait before you upgrade.
- These notes were checked with the published 0.1.2 image and an image built from this version as two replicas on one PostgreSQL. The 0.1.2 replica went on serving its tools beside the newer one, and each found every signature in the audit log good, including records of kinds that 0.1.2 has no name for. After the newer replica had created its tables, held a call for approval, kept and erased arguments and answered a model request, 0.1.2 started again on that database, served the same tools and found the audit log good.
- [Removing audit records for their age](governance.md#how-long-records-are-kept) came after 0.2 and is off until you set `KRONBORG_AUDIT_RETENTION_DAYS`. A replica that runs 0.2 or earlier does not know checkpoints: once records were removed, its **Verify the chains** reports them as missing or gone, although nothing is wrong, and that stays so after a way back to it. So set the limit only after the last older replica has stopped, and only once you no longer expect to go back. Run with 0.2.1 on PostgreSQL after this version had removed every record of a chain: 0.2.1 started, served, and reported that chain's last record as gone.
- Going back to an earlier version needs that version to start on the database as the later one left it. The changelog of each release says whether it does.

**What the gateway keeps about people.** Beside issuer and subject, which rules and the audit log go by, the database holds the name your sign-in provider gave each person who signed in to the console, in the table `people`, for display in the console only. It is kept for 90 days after the person last signed in, and an administrator can [remove one at once](sign-in.md). Audit records hold subjects and never names.

## Size

One instance with GitHub's full API registered used about 160 MB of memory at rest, and briefly about 610 MB while compiling it. Start with 256 MB and a limit of 1 GB.
