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
  -e KRONBORG_PUBLIC_URL=http://localhost:8080 ghcr.io/itguruhaseeb/kronborg:0.1.0
docker logs kronborg    # shows the first administrator token, once
```

Released images are at `ghcr.io/itguruhaseeb/kronborg` for amd64 and arm64, tagged with the version and with `latest`. The image is about 21 MB compressed, has no shell, and runs as user 65532. It works with a read-only root file system and no capabilities.

To build it yourself, run `docker build -t kronborg .` in a clone of the repository. Behind a company mirror, pass `--build-arg NODE_IMAGE=`, `RUST_IMAGE=` and `RUNTIME_IMAGE=`.

## Docker Compose

`compose.yaml` runs two replicas behind nginx with PostgreSQL. Copy `.env.example` to `.env`, fill in the three secrets and run `docker compose up -d`. This pulls the latest released image. Add `--build` to build from the source instead, or set `KRONBORG_IMAGE`, for example to `ghcr.io/itguruhaseeb/kronborg:0.1.0`, to stay on one version. Scale with `--scale gateway=4`.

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

## The load balancer

- **Never repeat a request that reached a replica.** Tool calls are `POST`s that may not be safe to run twice. `deploy/nginx.conf` moves on only when a replica could not be reached.
- **Keep the connect timeout short**, about a second, so a dead replica costs little.
- **Do not buffer, and allow long reads.** Clients can keep a stream open to hear about changes.

## When things fail

These were tested on the Compose deployment by calling a tool several times a second. The conditions are in [Benchmarks](benchmarks.md#failure-tests).

| Event | Effect |
|---|---|
| A replica is stopped or killed | Its calls move to the others. Some take up to about a second longer |
| PostgreSQL is unreachable | Replicas keep serving the last configuration. Calls that depend on a daily quota are refused. Changes and sign-in stop |
| An upstream fails repeatedly | Calls to it are refused at once for 10 seconds, then tried again. Other services are unaffected |
| Audit records cannot be stored | They queue in memory, and calls pause when the queue is full. Records queued when a process dies survive only in its log |

## Monitoring

| Path | For |
|---|---|
| `/healthz` | Liveness |
| `/readyz` | Readiness |
| `/metrics` | Prometheus. Needs an operator token unless `KRONBORG_PUBLIC_METRICS=true` |

Useful alerts:

- `kronborg_config_age_seconds > 30`: a replica cannot read its configuration.
- `kronborg_pending_revisions > 0` for a day: a change waits for review.
- A rise in `kronborg_auth_failures_total`, or in `kronborg_tool_calls_total` with `outcome="denied"`.

The gateway passes on `traceparent`, or starts a trace, and records the trace id with each call. It does not export spans itself.

## Backup and upgrades

- **Back up the database and the master key, separately.** Without the key, stored credentials cannot be read and the audit log cannot be verified. There is no key rotation command yet.
- Schema migrations run at startup. Back up first. With several replicas, update them one after another.
- While replicas of two versions run side by side, each behaves as its own version does. So a fix in the newer version is complete only once the last older replica has stopped: until then, what the older version allowed is still possible through it. The newer replicas keep their own records out of an older replica's reach, and count what it did within a second or two of hearing of it. Keep that time short for a release that fixes a security problem.
- Going back to an earlier version needs that version to start on the database as the later one left it. The changelog of each release says whether it does.

## Size

One instance with GitHub's full API registered used about 160 MB of memory at rest, and briefly about 610 MB while compiling it. Start with 256 MB and a limit of 1 GB.
