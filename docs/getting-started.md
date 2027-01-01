# Publish your first API

This takes an API from definition to working agent, on one machine, without Docker. For a real deployment, see [Deployment](deployment.md).

To put a gateway that already runs in front of an internal API of yours, follow [Put Kronborg in front of your own API](own-api.md). It goes through the network rule, the credential, the review and the clients step by step.

## 1. Start the gateway

You need Rust 1.90 or later and Node.js 22 or later.

```bash
(cd console && npm ci && npm run build)
cargo install --path crates/server
kronborg serve
```

The first start creates `./data`, prints an administrator token once, and serves the console at <http://127.0.0.1:8080>. Save the token.

By default the gateway refuses to call private addresses. If your API runs on this machine or an internal network, allow that network:

```bash
KRONBORG_EGRESS_ALLOW=127.0.0.0/8,10.20.0.0/16 kronborg serve
```

If something does not work, `kronborg doctor --service <the API's address>` says what to change. [Deployment](deployment.md#check-the-settings-kronborg-doctor) shows what it looks at.

To try this without an API of your own, run `kronborg demo-api` in another terminal. Its definition is at `http://127.0.0.1:9100/openapi.json`, and its key is `demo-key` in the header `X-Api-Key`.

## 2. Register the API

In the console, choose **Services**, then **Register**. Give the definition in one of these ways:

| You have | Give the gateway | Notes |
|---|---|---|
| OpenAPI 3.x or Swagger 2.0 | Its URL, or the JSON or YAML file | With a URL, the gateway checks it for changes every 15 minutes |
| Another MCP server | Its Streamable HTTP URL | Its tool list is checked for changes too |
| No definition | A HAR recording | See below |

![The registration form](images/register.png)

Then say how the gateway signs in to the API: bearer token, basic, a header, a query parameter, or OAuth client credentials. The secret is encrypted and only sent to the host you register it for, or to the token endpoint you name for client credentials.

### An application without a definition

1. Open the application in a browser with the developer tools' **Network** panel recording.
2. Do the things agents should be able to do.
3. Export the recording as HAR and upload it as the definition.

The gateway infers paths, parameters and types. It discards header values, cookies and observed payload values, but the HAR file itself contains them, so delete it afterwards. Inferred tools are only as complete as the recording, so review them closely.

## 3. Review and approve

Nothing is live yet. Open the revision and check, for each tool, what agents will read, its risk and any findings. You can switch tools off, change a risk, or rewrite a description. Then choose **Approve and publish**. If anything changed since you loaded the page, the approval is refused.

Preview the result without a gateway, for example in a pull request check:

```bash
kronborg lint openapi.yaml
```

It exits with status 1 on a high-severity finding.

## 4. Publish an MCP server

Choose **MCP servers**, then create one. Add the service, and give at least one access rule. Without a rule, nobody can use the server.

![An MCP server's settings](images/server.png)

Under **What a caller sees**, pick a caller to check exactly which tools they get.

## 5. Connect an agent

Choose **Agents**, add one with its owner, and create a key for it. The key is shown once. Give the client the server's URL and the key:

```json
{
  "mcpServers": {
    "orders": {
      "type": "http",
      "url": "http://127.0.0.1:8080/mcp/orders",
      "headers": { "Authorization": "Bearer kbk_..." }
    }
  }
}
```

Every call now appears in **Audit log**. Should the agent ever have to stop, **Pause…** beside its name refuses its calls at once and leaves its key as it is. [Governance](governance.md#pause-and-stop) has the details.

## Keep it in step from CI

Submit each new version of a definition for review from the API's own pipeline:

```bash
export KRONBORG_URL=https://mcp.example.com KRONBORG_TOKEN=kbo_...   # publisher role
kronborg push --service orders --note "Release 4.2" openapi.yaml
```

The service is created if it does not exist. Add `--base-url https://orders.example.com` if the definition names no server. The submission waits for a reviewer like any other change.
