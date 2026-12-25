<p align="center"><img src="console/public/logo.svg" width="72" alt=""></p>
<h1 align="center">Toolgantry</h1>
<p align="center">Turn your organization's APIs into governed MCP servers.</p>

Toolgantry is a self-hosted gateway between AI agents and the systems they use. You register an API, the gateway compiles it into tools, a person reviews them, and agents get one MCP endpoint with access control, confirmation, masking, limits and an audit log.

It is one Rust binary with a built-in web console. It needs no other service for a single instance, and PostgreSQL for several.

![Reviewing an API update that hides instructions for the model](docs/images/review.png)

*An API changed its definition and slipped in instructions for the model. The gateway kept serving the approved version, left the changed tool off, and shows the reviewer what is different.*

## Why another gateway

Most MCP gateways route to servers that already exist and trust what those servers say about their tools. Toolgantry treats every tool definition as untrusted input that needs a decision.

- **Any API becomes tools.** Register OpenAPI 3.x, Swagger 2.0 or another MCP server. For an application with no definition, record its traffic in a browser and register the HAR file.
- **Agents see only what a person approved.** An approval is tied to a hash of the exact definitions. When the source changes later, agents keep the approved version and the change waits for review.
- **Risk is explicit.** Each tool is read, write or destructive. The gateway raises a doubtful tool's risk but never lowers it on its own.
- **People stay in the loop.** Destructive calls ask the person through MCP elicitation. One approval covers one call with those exact arguments.
- **Credentials stay put.** Upstream secrets are encrypted and bound to the host they were stored for. Agents never see them.
- **Large APIs fit.** Search mode replaces GitHub's 1,307 tools, about 565,000 tokens of definitions, with two tools of about 275 tokens.
- **Current protocol.** It serves the stateless MCP 2026-07-28 and older clients (2025-03-26 to 2025-11-25) at the same URL.

## Quick start

You need Docker and `git`. The first build takes a few minutes.

```bash
git clone https://github.com/itguruhaseeb/toolgantry && cd toolgantry
cat > .env <<EOF
POSTGRES_PASSWORD=$(openssl rand -hex 24)
TOOLGANTRY_MASTER_KEY=$(openssl rand -base64 32)
TOOLGANTRY_BOOTSTRAP_TOKEN=tgo_$(openssl rand -hex 24)
EOF
docker compose --profile demo up -d --build
```

This starts two gateway replicas behind nginx, PostgreSQL and a sample order API. Fill it with sample data, then sign in at <http://localhost:8080> with the bootstrap token from `.env`:

```bash
scripts/demo.py --token "$(grep -oP 'BOOTSTRAP_TOKEN=\K.*' .env)" --url http://localhost:8080 --api http://172.31.250.10:9100
```

The script prints an agent key. Point any MCP client at the published server:

```json
{
  "mcpServers": {
    "support": {
      "type": "http",
      "url": "http://localhost:8080/mcp/support",
      "headers": { "Authorization": "Bearer tgk_..." }
    }
  }
}
```

To register your own API instead, follow [Publish your first API](docs/getting-started.md).

## How it looks

| | |
|---|---|
| ![Overview](docs/images/overview.png) Overview | ![An MCP server and its rules](docs/images/server.png) Who may use a server, and what they see |
| ![Audit log](docs/images/audit.png) Audit log | ![Review in dark mode](docs/images/review-dark.png) Review, dark mode |

## Measured

Everything here can be reproduced from this repository. [Benchmarks](docs/benchmarks.md) has the method, the machine and the caveats.

| What | Result |
|---|---|
| Time added to a call, one client | 0.3 ms at the median |
| Calls through one instance, load generator on the same 4 cores | about 8,600 per second |
| Compiling GitHub's 14.7 MB definition into 1,307 tools | 0.6 s |
| Right tool among the first 5 search results | 32 of 40 on GitHub, 21 of 25 on Slack |
| Calls lost when one of two replicas is stopped or killed | 0 at about 6 calls per second |
| Official MCP conformance suite 0.2.0 | [100 checks pass, 33 do not](docs/conformance.md), all from features the gateway does not offer |

## When to use something else

- You mainly need to route LLM traffic or agent-to-agent traffic: look at [agentgateway](https://github.com/agentgateway/agentgateway) or [Bifrost](https://github.com/maximhq/bifrost).
- You need MCP resources and prompts, or a plugin ecosystem, today: look at [ContextForge](https://github.com/IBM/mcp-context-forge).
- You already run [Kong](https://github.com/Kong/kong) or [Tyk](https://github.com/TykTechnologies/tyk) and want MCP there: check their MCP features first.

Toolgantry is young. Version 0.1 has automated tests and no production users yet. The [known limits](docs/security.md#known-limits) are written down.

## Documentation

| | |
|---|---|
| [Publish your first API](docs/getting-started.md) | From a definition to a working agent |
| [Governance](docs/governance.md) | Reviews, risk, drift, access rules, confirmation, audit |
| [Deployment](docs/deployment.md) | Docker, Compose, Kubernetes, scaling, backup, monitoring |
| [Configuration](docs/configuration.md) | Every setting |
| [Sign-in and OAuth](docs/authentication.md) | API keys, OpenID Connect, roles |
| [Management API](docs/api.md) | Automate everything the console does |
| [Architecture](docs/architecture.md) | How it works and why |
| [Security](docs/security.md) | Threat model and known limits |
| [Conformance](docs/conformance.md), [benchmarks](docs/benchmarks.md) | Evidence |

## Citing

Use GitHub's "Cite this repository" button or [CITATION.cff](CITATION.cff):

```bibtex
@software{toolgantry,
  author  = {Mohammed Afsar, Haseeb},
  title   = {Toolgantry: a governed gateway from organizational APIs to Model Context Protocol servers},
  year    = {2026},
  version = {0.1.0},
  url     = {https://github.com/itguruhaseeb/toolgantry}
}
```

## License

Toolgantry is free software under the [GNU AGPL v3](LICENSE). You can use, change and host it, including at work. If you change it and let others use it over a network, you must offer them your source. Organizations that cannot accept those terms can ask for a commercial license. See [LICENSING.md](LICENSING.md).

Contributions are welcome under the [contributor agreement](CLA.md). Start with [CONTRIBUTING.md](CONTRIBUTING.md).
