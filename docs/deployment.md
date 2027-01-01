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
  -e KRONBORG_PUBLIC_URL=http://localhost:8080 ghcr.io/itguruhaseeb/kronborg:0.1.2
docker logs kronborg    # shows the first administrator token, once
```

Released images are at `ghcr.io/itguruhaseeb/kronborg` for amd64 and arm64, tagged with the version and with `latest`. The image is about 21 MB compressed, has no shell, and runs as user 65532. It works with a read-only root file system and no capabilities.

To build it yourself, run `docker build -t kronborg .` in a clone of the repository. Behind a company mirror, pass `--build-arg NODE_IMAGE=`, `RUST_IMAGE=` and `RUNTIME_IMAGE=`.

## Docker Compose

`compose.yaml` runs two replicas behind nginx with PostgreSQL. Copy `.env.example` to `.env`, fill in the three secrets and run `docker compose up -d`. This pulls the latest released image. Add `--build` to build from the source instead, or set `KRONBORG_IMAGE`, for example to `ghcr.io/itguruhaseeb/kronborg:0.1.2`, to stay on one version. Scale with `--scale gateway=4`.

Put TLS in front of it before real use, and set `KRONBORG_PUBLIC_URL` to the `https://` address.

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

The chart uses the released image of its own version. To take the image from your own registry, set `image.repository`. The chart sets probes, a disruption budget, and a restricted security context. Autoscaling and a Prometheus `ServiceMonitor` are options in [values.yaml](../deploy/helm/kronborg/values.yaml). The chart is linted and rendered in tests. It has not been run on a live cluster yet.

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
- `kronborg_pauses > 0` for longer than you expect: an agent or a person is still paused, or all agent traffic is still stopped.
- A rise in `kronborg_auth_failures_total`, or in `kronborg_tool_calls_total` with `outcome="denied"` or `outcome="paused"`.

The gateway passes on `traceparent`, or starts a trace, and records the trace id with each call. It does not export spans itself.

## Backup and upgrades

- **Back up the database and the master key, separately.** Without the key, stored credentials cannot be read and the audit log cannot be verified. There is no key rotation command yet.
- Schema migrations run at startup. Back up first. With several replicas, update them one after another.
- While replicas of two versions run side by side, each behaves as its own version does. So a fix in the newer version is complete only once the last older replica has stopped: until then, what the older version allowed is still possible through it. The newer replicas keep their own records out of an older replica's reach, and count what it did within a second or two of hearing of it. Keep that time short for a release that fixes a security problem.
- Pausing and stopping came with 0.2, and a replica that runs 0.1 knows nothing of them: it goes on serving an agent that is paused, and it serves while everything is stopped. A rule written as `agent:<id>` matches nobody there, and an operator who holds only the `approver` role has no role there. So finish the upgrade before you rely on a pause, write rules as `agent:<id>` only after it, and do not pause in place of upgrading. Approvals are bound to the service's credential from 0.2 on: a review page that was read from a 0.1 replica does not approve on a 0.2 replica, which answers 409 until the page is read again, and a 0.1 replica still approves without looking at the credential.
- Going back to an earlier version needs that version to start on the database as the later one left it. The changelog of each release says whether it does.

## Size

One instance with GitHub's full API registered used about 160 MB of memory at rest, and briefly about 610 MB while compiling it. Start with 256 MB and a limit of 1 GB.
