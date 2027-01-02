<p align="center"><img src="docs/brand/hero.png" alt="Kronborg. Nothing passes undeclared. One open source gateway for what AI agents think with and what they act on. A person can approve or stop any of it, and one record shows what happened." width="100%"></p>

# Kronborg

[![DOI](https://zenodo.org/badge/DOI/10.5281/zenodo.25641309.svg)](https://doi.org/10.5281/zenodo.25641309)

**One gateway for what your agents think with and what they act on.**

Kronborg is a self-hosted gateway between AI agents and the systems they use: your organization's APIs, published as MCP tools once a person has reviewed them, and the models the agents call. Every model request and every tool call passes the same gate. Each agent has an owner, a person can approve or stop what it does, and one page shows what happened. It is one Rust binary with a built-in web console. It needs no other service for a single instance, and PostgreSQL for several.

<p align="center"><a href="https://itguruhaseeb.github.io/kronborg/demo/"><img src="docs/images/demo.gif" alt="Twenty seconds from a screen recording of Kronborg 0.2.1: a refund that an agent asked for waits until a person approves it, a changed tool description that tells a model to hide something from the user is marked for review, and an operator pauses the agent" width="960"></a></p>

*Twenty seconds of version 0.2.1. **[Watch the whole recording](https://itguruhaseeb.github.io/kronborg/demo/)**: seven steps in three minutes, no sound needed. It was recorded on the published image with the sample data; the agent is the scripted sample, and its model requests went to the built-in stand-in for a model provider.*

![One run of an agent on one page: its model calls and tool calls in order, the refund that waited, who approved it, and the pause](docs/images/run.png)

*One run of the demo agent, in order. It asked a model, read an order and asked for a refund, which waited until dana approved it. Then dana paused the agent, and its next call was refused.*

<p align="center"><img src="docs/images/approval-phone.png" alt="A refund that an agent asked for, on a phone: what it does, that it cannot be undone, who asked, the arguments, and the buttons Approve and Refuse" width="330"></p>

*The same refund while it waited, on dana's phone. The API's definition says that a refund cannot be undone, so it runs only with a person's yes. The yes is for this call with these arguments and for no other.*

**See this in five minutes.** The [quick start](#quick-start) plays this story on your machine, with a sample API, a mock model provider and a scripted agent. It needs no account and no key of a model provider.

**Try one part without installing anything.** [Paste an API definition into this page](https://itguruhaseeb.github.io/kronborg/) and see which of its operations an agent could not take back. The check runs in your browser and nothing is uploaded.

**Already approving vendors' MCP servers?** [What Kronborg adds to a vendor's own controls](#already-approving-vendors-mcp-servers), and what it cannot do there yet.

## Why another gateway

Most gateways for agents route calls and count them. Kronborg is built around the decisions a person has to make: which tools an agent may see, which calls need a yes, when an agent has to stop, and what happened afterwards. It is for the platform or security engineer who has to let a team's agents use an internal API and answer for it afterwards.

- **Every agent has an owner and a stop button.** An operator pauses one agent, or stops all agent traffic, with a reason on record. It holds on every replica within two seconds, for tools and for models.
- **A person approves what is risky.** A destructive call waits for a yes: from the person at the client through MCP elicitation, or from an approver in the console's [inbox](docs/governance.md#approvals-inbox) when the agent runs by itself. The approver sees every argument and whether the call can be undone, and one approval covers one call with exactly those arguments.
- **Models pass the same gate.** An agent calls its [models](docs/models.md) through the gateway with the key it uses for tools, in the OpenAI or the Anthropic format. A route's rules say which agent may use which model, each agent can have a daily budget in tokens or in money, the provider's key stays in the gateway, and a pause cuts off an answer that is still being written.
- **One page for each run.** What an agent did in one piece of work is on [one page](docs/governance.md#runs), in order: model calls, tool calls, who approved what, what was refused and why. The record holds names and digests, never a prompt, an answer or the value of an argument.
- **A call can be taken back where its API declares how.** An approver [undoes it](docs/governance.md#undo) from the run's page, with the call's own arguments, once, and also while all agents are stopped. This is off until you turn it on for a server, because it means keeping those arguments: encrypted, for as long as the API says the call can be undone, and never more than 30 days.

What an agent gets to see at all is decided earlier, when an API is registered. Kronborg treats every tool definition as untrusted input:

- **Any API becomes tools.** Register OpenAPI 3.x, Swagger 2.0 or another MCP server. For an application with no definition, record its traffic in a browser and register the HAR file.
- **Agents see only what a person approved.** An approval is tied to a hash of the exact definitions. When the source changes later, agents keep the approved version and the change waits for review.
- **Risk is explicit, and definitions are pinned.** Each tool is read, write or destructive. An API's author can [declare what an operation does](standards/operation-effects.md), which the gateway takes as a claim until a reviewer accepts it. Every published tool carries a [digest](standards/tool-definition-digest.md) of exactly what the agent reads, and approvals and audit records refer to it.
- **Credentials stay put.** Upstream secrets are encrypted and bound to the host they were stored for. Agents never see them.
- **Large APIs fit, and current clients connect.** Search mode replaces GitHub's 1,307 tools, about 565,000 tokens of definitions, with two tools of about 275 tokens. The gateway serves the stateless MCP 2026-07-28 and older clients (2025-03-26 to 2025-11-25) at the same URL.

![Reviewing an API update that hides instructions for the model](docs/images/review.png)

*An API changed its definition and slipped in instructions for the model. The gateway kept serving the approved version, left the changed tool off, and shows the reviewer what is different.*

**Where it stands.** Kronborg is young. No team outside the project runs it yet, nobody outside has audited its security, and its model routes were tested against a mock provider only. It does not promise to stop prompt injection: it limits what an agent can reach and do, asks a person before what cannot be undone, and keeps the record. The [known limits](docs/security.md#known-limits) are written down.

## Already approving vendors' MCP servers?

A vendor's own controls, such as those of ServiceNow or Databricks, decide who may use which tool inside that product, and they know its users and its data better than any gateway can. Keep them. They are made for that vendor's product first. One answer across all of them, in a place that you run yourself, is what Kronborg adds:

- **a person's yes for one call**, with its exact arguments, whichever vendor the tool belongs to,
- **a hold when a vendor changes a tool**: agents keep the text that a reviewer approved until somebody has looked at the change,
- **one stop button and one record** for every vendor's server, every internal API and every model request.

Three limits to know before you try it. In 0.2.1 every caller reaches a vendor's server with one shared credential, so the vendor sees one identity and its rules for each user do not tell your people apart. The gateway cannot sign in to a server that takes only a person's OAuth sign-in, and ServiceNow's is one of those. And for a vendor's tool the approver is not told whether the call can be undone, because MCP has no field for it. With one vendor and read-only use you do not need Kronborg.

The first two of these limits, one identity at the vendor and no sign-in of a person there, are what is being built for version 0.3. That is not released, and nothing here describes it.

**[The whole answer](docs/vendor-mcp.md)** says what 0.2.1 does in front of such a server step by step, what was run and what was only read.

## Quick start

You need Docker, `git` and Python 3. The commands work on Linux and on macOS.

```bash
git clone https://github.com/itguruhaseeb/kronborg && cd kronborg
cat > .env <<EOF
POSTGRES_PASSWORD=$(openssl rand -hex 24)
KRONBORG_MASTER_KEY=$(openssl rand -base64 32)
KRONBORG_BOOTSTRAP_TOKEN=kbo_$(openssl rand -hex 24)
EOF
docker compose --profile demo up -d
```

This pulls the released image, about 23 MB for amd64 or arm64, and starts two gateway replicas behind nginx, PostgreSQL and a sample order API. To run the code you cloned instead of the latest release, add `--build`. The first build takes a few minutes.

Fill it with sample data, then sign in at <http://localhost:8080> with the bootstrap token from `.env`:

```bash
key=$(scripts/demo.py --token "$(sed -n 's/^KRONBORG_BOOTSTRAP_TOKEN=//p' .env)" \
    --api http://172.31.250.10:9100 --api-direct http://localhost:9100)
echo "Agent key: $key"
```

Keep the bootstrap token: if your team later signs in through the company's provider and switches operator tokens off, it is the [emergency token](docs/sign-in.md#the-emergency-token), the one that still works when the provider does not.

The sample API has two addresses here. The gateway reaches it inside Docker's network at the first one, and the script reaches it from your machine at the second. The same program also answers as a mock model provider, so nothing here calls a real model.

The console now shows two agents, two MCP servers, a model route and six runs of the agents, and four of their calls already wait under **Approvals**.

Now let an agent work, and keep the console open beside it:

```bash
scripts/demo_agent.py --url http://localhost:8080 --key "$key"
```

`demo_agent.py` is a script with canned model answers, not an agent that decides. What the gateway does with it is real. It asks a model, reads an order and asks for a refund, and the refund waits under **Approvals** until you approve or refuse it. Then pause the agent on its page under **Agents**, and the script ends because the gateway stops answering it. **Runs** has all of it on one page.

To connect an MCP client of your own, give it the key and the address of the published server:

```json
{
  "mcpServers": {
    "support": {
      "type": "http",
      "url": "http://localhost:8080/mcp/support",
      "headers": { "Authorization": "Bearer kbk_..." }
    }
  }
}
```

To register an API of your own, follow [Publish your first API](docs/getting-started.md), or [Put Kronborg in front of your own API](docs/own-api.md) for an internal one with a credential.

Without Docker, with Rust, Node.js and Python 3 installed, `make demo` builds the gateway with its console, starts it with the sample API on your machine, and prints how to sign in and the command for the demo agent.

## Check that it works

The repository carries a [sample application](examples/orders/README.md) and an end-to-end test that uses it the way a team would: register the API, review it, connect clients, make calls that should work and calls that should be stopped, wait for an approval, use up a budget, stop everything, change the API behind the gateway's back, and read the audit log. After each step the test looks at the sample API directly.

```bash
make e2e                # a local gateway and the sample API: about a hundred checks in under a minute once built
make story              # the demo above from a fresh start, with its agent, an approval and a pause
examples/orders/e2e.py --url http://localhost:8080 --token kbo_... \
    --api http://172.31.250.10:9100 --api-direct http://127.0.0.1:9100     # the Compose stack above
```

## Standards

Building the gateway turned up two questions that every gateway, agent host and API team answers alone today, each in its own way. Both answers are written up as short specifications that work without this gateway. Each has test vectors and two implementations that were written separately and agree. The text is under CC BY 4.0 and the schemas, vectors and reference code under Apache-2.0, so anyone can implement them.

| Specification | Question | In one line |
|---|---|---|
| [Operation Effects](standards/operation-effects.md) | What does this operation do, and can it be taken back? | `x-effect` on an OpenAPI operation: what changes, what leaves the API, how to undo it, how to preview it |
| [Tool Definition Digest](standards/tool-definition-digest.md) | Is this tool exactly the one that was approved? | One SHA-256 over the canonical form of an MCP tool definition |

```console
$ kronborg lint examples/orders/openapi.json
RISK        EFFECT        QUALITY TOKENS  NAME
write       read*             100    133  searchOrders
destructive reversible*       100     75  cancelOrder
destructive irreversible      100    120  notifyCustomer
…
$ kronborg digest tools-list.json --lock mcp.lock.json
```

Why this matters: in 2,628 public API definitions, only 195 of 13,255 delete operations (1.5%) say anything about whether the deletion can be taken back. A language model assigned those labels and no person has checked them yet. [The study, its data and its scripts](research/can-it-be-undone/README.md) are in this repository.

To see it for an API of your own, open [Can it be undone?](https://itguruhaseeb.github.io/kronborg/). It runs the same check as `kronborg lint`, in the browser, and offers a declaration to start from for every operation that says nothing.

[![The page checking the sample API: with nothing declared, six of ten operations say nothing about undoing; with declarations, none](docs/images/can-it-be-undone.gif)](https://itguruhaseeb.github.io/kronborg/)

Both are version 0.1, published as public drafts for comment. The entry for `x-effect` in the OpenAPI Initiative's extension registry is [under review](https://github.com/OAI/spec.openapis.org/pull/175). [Read more](standards/README.md), [say what is wrong with them](https://github.com/itguruhaseeb/kronborg/issues/new?template=standard.yml), or [implement one in your language](standards/IMPLEMENTATIONS.md).

## How it looks

| | |
|---|---|
| ![Overview](docs/images/overview.png) Overview: what waits for a person, which agents are active, what was stopped and why, what today cost | ![Calls that wait for an approver](docs/images/approvals.png) Approvals: each call that waits, with what it would do |
| ![Agents, one paused, with all agent traffic stopped](docs/images/agents.png) Agents, one paused, and all agent traffic stopped | ![The dialog that stops all agent traffic](docs/images/stop.png) Stopping everything takes a reason and the words |
| ![An MCP server and its rules](docs/images/server.png) Who may use a server, and what they see | ![Model routes, usage and budgets](docs/images/models.png) Model routes, with each agent's usage and budget |
| ![Audit log](docs/images/audit.png) Audit log | ![Review in dark mode](docs/images/review-dark.png) Review, dark mode |

Every page also works on a phone. `make screenshots` takes these pictures again from the sample data.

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

## The name

For four centuries, ships passing between the North Sea and the Baltic stopped at Helsingør, where Kronborg Castle guards the narrowest point of the Sound, to declare their cargo and pay the Sound Toll. The captain stated the value of the cargo himself, and the Crown kept the right to buy it at that price, so declarations stayed honest. The toll registers survive: about 1.8 million passages between 1497 and 1857.

The gateway works the same way. An API declares what each tool does and is held to it, nothing reaches an agent without being cleared, and every passage is in the register. The [brand guide](docs/brand.md) has the logo, colours and wording.

## When to use something else

- You need agent-to-agent traffic: Kronborg does not carry it. [agentgateway](https://github.com/agentgateway/agentgateway) describes itself as a gateway for models, MCP and A2A.
- You mainly need to reach many model providers, with fallback, load balancing or caching between them: look at [LiteLLM](https://github.com/BerriAI/litellm) or [Bifrost](https://github.com/maximhq/bifrost). Kronborg's model routes speak the OpenAI and the Anthropic chat formats, have no fallback and no cache, and were tested against a mock provider only.
- You need MCP resources and prompts, or a plugin ecosystem, today: look at [ContextForge](https://github.com/IBM/mcp-context-forge).
- You already run [Kong](https://github.com/Kong/kong) or [Tyk](https://github.com/TykTechnologies/tyk) and want MCP there: check their MCP features first.

Where Kronborg stands today, and what it does not promise, is said [above](#why-another-gateway) and under [known limits](docs/security.md#known-limits).

## Documentation

| | |
|---|---|
| [Publish your first API](docs/getting-started.md) | From a definition to a working agent |
| [Put Kronborg in front of your own API](docs/own-api.md) | An internal API, its credential, a review, an agent and a client, in 30 minutes |
| [In front of vendors' own MCP servers](docs/vendor-mcp.md) | What Kronborg adds to a vendor's own controls, what 0.2.1 cannot do there, and when you do not need it |
| [Governance](docs/governance.md) | Reviews, risk, declared effects, digests, drift, agents, access rules, confirmation and the approvals inbox, undo, pause and stop, runs, audit |
| [Standards](standards/README.md) | Operation Effects and Tool Definition Digest: specifications, vectors, reference code |
| [Check a definition in a browser](https://itguruhaseeb.github.io/kronborg/) | A page that runs the compiler as WebAssembly and shows which operations change something without saying whether that can be undone. Nothing is uploaded. [How it is built](site/README.md) |
| [Research](research/can-it-be-undone/README.md) | "Can It Be Undone?": what 13,255 delete operations in public API definitions say about recovery, with data and scripts |
| [Sample application](examples/orders/README.md) | The order API, and the end-to-end test that runs against any deployment |
| [Models](docs/models.md) | Model calls through the gateway: providers, routes, budgets, what is recorded |
| [Deployment](docs/deployment.md) | Docker, Compose, Kubernetes, scaling, backup, monitoring |
| [Configuration](docs/configuration.md) | Every setting |
| [Sign-in and OAuth](docs/authentication.md) | API keys, OpenID Connect, roles |
| [Sign-in to the console](docs/sign-in.md) | People sign in with their company account: Keycloak, Microsoft Entra ID, Okta |
| [Management API](docs/api.md) | Automate everything the console does |
| [Architecture](docs/architecture.md) | How it works and why |
| [Security](docs/security.md) | Threat model and known limits |
| [Conformance](docs/conformance.md), [benchmarks](docs/benchmarks.md) | Evidence |
| [Brand](docs/brand.md) | Name, logo, colours and wording |

## Contributing

Kronborg is new and there is room to shape it. Good places to start:

- Run `kronborg lint` on an API you know and [report](https://github.com/itguruhaseeb/kronborg/issues/new/choose) where the risk or the effect is wrong.
- Take a [`good first issue`](https://github.com/itguruhaseeb/kronborg/issues?q=is%3Aissue+is%3Aopen+label%3A%22good+first+issue%22) or a [`help wanted`](https://github.com/itguruhaseeb/kronborg/issues?q=is%3Aissue+is%3Aopen+label%3A%22help+wanted%22) issue.
- Implement one of the [standards](standards/IMPLEMENTATIONS.md) in another language. The test vectors tell you when you are done.

[CONTRIBUTING.md](CONTRIBUTING.md) has the setup and how review works. [GOVERNANCE.md](GOVERNANCE.md) says how decisions are made.

## Supporting the project

Kronborg is free to use, and one person maintains it. If it is useful to you, you can [sponsor its maintainer on GitHub](https://github.com/sponsors/itguruhaseeb), once or monthly. A sponsorship supports the work and is not a purchase: the software is the same for everyone, and sponsors do not decide what is merged. It is also not a commercial license. If your organization needs one, see [LICENSING.md](LICENSING.md).

## Citing

Use GitHub's "Cite this repository" button or [CITATION.cff](CITATION.cff). Every release is archived at Zenodo: [10.5281/zenodo.25859665](https://doi.org/10.5281/zenodo.25859665) is version 0.1.1, and [10.5281/zenodo.25641309](https://doi.org/10.5281/zenodo.25641309) always leads to the latest version. `CITATION.cff` lists the DOI of each version. Each [specification](standards/README.md) has its own citation at its end.

```bibtex
@software{kronborg,
  author  = {Mohammed Afsar, Haseeb},
  title   = {Kronborg: a governed gateway from organizational APIs to Model Context Protocol servers},
  year    = {2027},
  version = {0.1.1},
  doi     = {10.5281/zenodo.25859665},
  url     = {https://github.com/itguruhaseeb/kronborg}
}
```

## License

Kronborg is free software under the [GNU AGPL v3](LICENSE). You can use, change and host it, including at work. If you change it and let others use it over a network, you must offer them your source. Organizations that cannot accept those terms can ask for a commercial license. See [LICENSING.md](LICENSING.md).

Contributions are welcome under the [contributor agreement](CLA.md). Start with [CONTRIBUTING.md](CONTRIBUTING.md).
