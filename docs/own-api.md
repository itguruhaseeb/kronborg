# Put Kronborg in front of your own API

This guide takes one internal API of yours from "agents cannot reach it" to "an agent calls a tool that a person reviewed", in about 30 minutes. It uses the console, and each step also has the commands for a terminal.

At the end you have:

- your API registered, with its credential sealed in the gateway,
- its operations reviewed as tools and approved by you,
- one agent with an owner and a key of its own,
- one MCP endpoint that gives this agent those tools,
- a coding assistant connected to it, and every call in the audit log.

The example is an API called "Warehouse stock" at `http://10.20.4.17:8080`, with its definition at `/openapi.json` and a bearer token. Put your own names and addresses in its place.

**You need**

- A running gateway and an operator token with the `admin` role. The [quick start](../README.md#quick-start) gives you both in a few minutes, and [Deployment](deployment.md) has the other ways to run it. The first administrator's token is the one you set as `KRONBORG_BOOTSTRAP_TOKEN`, or the one the gateway printed at its first start.
- An API that the machine running the gateway can reach, and a credential for it that you are allowed to give to agents. Start with one that has limited rights.
- Its OpenAPI 3.x or Swagger 2.0 definition, as an address or a file. If there is none, [record the application in a browser](getting-started.md#an-application-without-a-definition) and use the HAR file.

The terminal commands use `curl` 7.76 or later and `jq`, and these two lines. When the gateway refuses a request, the helper prints the gateway's answer, which says why:

```bash
export KRONBORG_URL=http://localhost:8080 KRONBORG_TOKEN=kbo_...
api() { curl -sS --fail-with-body -X "$1" -H "Authorization: Bearer $KRONBORG_TOKEN" -H 'Content-Type: application/json' "$KRONBORG_URL/api$2" ${3:+-d "$3"}; }
```

`KRONBORG_URL` is the address you open the console at. On your own machine `http://localhost:8080` and the `http://127.0.0.1:8080` that the binary prints at its start are the same gateway, and this guide uses the first.

## 1. Let the gateway reach the API

An internal API lives at a private address, and the gateway refuses to call private addresses until you name the network. That rule is what keeps an agent from using the gateway to reach everything else inside your network, so allow the API's address or its subnet, not `10.0.0.0/8`.

Set `KRONBORG_EGRESS_ALLOW` to the address with `/32`, or to the network, and start the gateway again:

| You run | Set it |
|---|---|
| The Compose file of this repository | `KRONBORG_EGRESS_ALLOW=10.20.4.17/32` in `.env`, then `docker compose up -d`. Keep `172.31.250.10/32` in the list, separated by a comma, if you still want the sample API |
| `docker run` | `-e KRONBORG_EGRESS_ALLOW=10.20.4.17/32` |
| The Helm chart | `--set 'egressAllow={10.20.4.17/32}'` |
| The binary | `KRONBORG_EGRESS_ALLOW=10.20.4.17/32 kronborg serve` |

If you do not know which address the gateway sees behind the API's name, ask the doctor. Run it where the gateway runs, so that it looks from the same place:

```bash
docker compose exec gateway /usr/local/bin/kronborg doctor --service http://stock.internal:8080/openapi.json
```

```text
PROBLEM  Service http://stock.internal:8080/openapi.json: stock.internal stands for 10.20.4.17, which is a private or reserved address, and the gateway calls those only when told to
         To fix: Add the address or its network to the private networks the gateway may call: KRONBORG_EGRESS_ALLOW=172.31.250.10/32,10.20.4.17/32
```

After the change the same command says `ok` for the service, with the HTTP status it answered. A status such as 401 is fine here: the doctor sends no credential. [Deployment](deployment.md#check-the-settings-kronborg-doctor) lists what else it checks.

With the binary, run `kronborg doctor` on the same machine and with the same settings as `kronborg serve`. The doctor reads its own environment: started without `KRONBORG_EGRESS_ALLOW` it reports the address as a problem although the gateway may call it.

```bash
KRONBORG_EGRESS_ALLOW=10.20.4.17/32 kronborg doctor --service http://stock.internal:8080/openapi.json
```

Two things that cost people time at this step:

- **An API on the same machine as a gateway in Docker** is not at `127.0.0.1` for the gateway: that is the container itself. Use the machine's address in Docker's network, or `host.docker.internal` where Docker provides it, and allow that address.
- **With `KRONBORG_EGRESS_PROXY` set**, the proxy looks names up, so it is the proxy that has to let the gateway through to the API.

## 2. Register the API with its credential

In the console, open **Services** and choose **Register a service**.

| Field | What to enter |
|---|---|
| **From a URL**, **From a file** or **Existing MCP server** | Where the definition comes from. With a URL, the gateway looks at it again every 15 minutes and holds any change for review |
| **Name** | What people will call it: `Warehouse stock` |
| **Identifier** | Short, lowercase: `stock`. It starts every tool name, as in `stock_getItem` |
| **API or definition URL** | `http://10.20.4.17:8080/openapi.json` |
| **Base URL** | Leave it empty if the definition names the server. Fill it in if the definition names none, or names an address the gateway cannot use, such as `localhost` |
| **Owner** | The team to ask about this API |
| **Credential the gateway sends** | How the API wants to be signed in to: a bearer token, an API key in a header or in the query string, basic authentication, or OAuth client credentials. Then the **Secret** |

The secret is encrypted with the gateway's master key and is only ever sent to the host you registered it for. No agent sees it, and the console never shows it again.

Choose **Register**. The gateway reads the definition and shows you what it became. Nothing reaches agents yet.

From a terminal:

```bash
service=$(api POST /services '{
  "slug": "stock", "name": "Warehouse stock", "owner": "Logistics team",
  "source_url": "http://10.20.4.17:8080/openapi.json",
  "auth": {"type": "bearer"}, "secret": "the-token-of-the-api"
}')
revision=$(jq -r .revision <<<"$service")
```

The other forms of `auth` are in the [API reference](api.md#shapes). To send a file, put its text in `"spec"` in place of `source_url`.

**If registering fails**, the answer starts with "Could not read a definition" and then says why:

- "…is a private or reserved address": step 1 is not in force on the gateway that answered.
- "…answered HTTP 401" or another status, "and no definition was found in the usual places": the gateway reached the address, and the definition is not there or wants a sign-in the gateway could not give. The definition is read with the credential you entered, so a 401 or 403 here often means that the credential is wrong or of the wrong kind. If the definition lives somewhere with a different sign-in, download it, register it **From a file** and fill in the **Base URL**.
- "…is not an API definition": the address answered with something else, such as the API's data. Give the address of the OpenAPI document.
- "…tcp connect error" or a timeout: nothing answers at that address from where the gateway runs. The doctor from step 1 says the same and what to check.

## 3. Review and approve

You are now on the revision's page. It lists every operation as the tool an agent would see. Before you approve, look at three things:

- **The text.** A tool's name and description are read by a model and steer it. Read them as you would read a prompt that a stranger wrote. Rewrite a description that is vague or that gives instructions.
- **The risk.** Each tool is `read`, `write` or `destructive`. The gateway derives it from the HTTP method and from what the definition says, and errs towards the higher one. Correct it where you know better. A rule later says which agent may go how far, and a destructive call asks a person first.
- **What should not be there.** Switch off every tool agents have no business calling. A tool that is off does not exist for them.

The **Findings** column says what the gateway noticed, and **Needs attention** filters to those tools. [Governance](governance.md#reviews) explains each kind.

Then choose **Approve and publish**. The approval is for exactly what was on the page: if the definition changed in the meantime, it is refused and you look again.

From a terminal:

```bash
api GET "/revisions/$revision" > review.json
jq -r '.catalog.tools[] | [.risk, .name, .description] | @tsv' review.json
api POST "/revisions/$revision/approve" "$(jq '{content_hash, note: "Checked"}' review.json)"
```

If the gateway runs with `KRONBORG_TWO_PERSON_REVIEW=true`, as the Helm chart does by default, the person who registered the API cannot approve it. A second operator with the `reviewer` role has to.

## 4. Give the agent a name, an owner and a key

Open **Agents** and choose **Add an agent**. Enter a **Name**, the **Owner** to ask about it, and its **Purpose** in a sentence. Whoever has to decide later whether to pause it reads these. Choose **Save**.

Then choose **Create a key** beside the agent, give the key a **Label** such as `laptop` and an expiry, and copy the key. It starts with `kbk_` and is shown once.

Use one agent for each assistant, pipeline or application, not one for a whole team. Then the audit log says who did what, and you can [pause](governance.md#pause-and-stop) one without stopping the others.

From a terminal:

```bash
agent=$(api POST /agents '{"slug": "stock-helper", "name": "Stock helper", "owner": "Logistics team",
  "purpose": "Answers questions about stock and books corrections"}' | jq -r .id)
api POST "/agents/$agent/keys" '{"name": "laptop", "expires_days": 90}' | jq -r .token
```

## 5. Publish an MCP server for it

Open **MCP servers**, choose **New server**, name it and choose **Create server**. On its page:

1. Under **Services offered**, pick your API in **Add a service…**. To leave tools out for this server only, name them under **Never these**.
2. Under **Who may use it**, choose **Add a rule**, pick your agent as the **Caller**, and set **Up to** to the highest risk it may use: `read` to look, `write` to change data. Without a rule nobody can use the server.
3. Under **Policy**, **Ask a person before** says which calls need a person's yes. It starts at **Destructive calls**.
4. Choose **Save changes**.

Under **What a caller sees**, pick the agent in **View as…**. The list is exactly what this agent will get. If it is empty, the API has no approved revision yet or the rule allows less than the tools need.

From a terminal:

```bash
api POST /servers "$(jq -n --arg s "$(jq -r .id <<<"$service")" --arg c "agent:$agent" '{
  slug: "stock", name: "Warehouse stock",
  members: [{service_id: $s}],
  access: [{subject: $c, max_risk: "write"}]
}')"
```

The endpoint is the gateway's public URL followed by `/mcp/` and the server's identifier: `http://localhost:8080/mcp/stock`.

## 6. Check it before you connect a client

Two requests show whether everything up to here works, without any client in the way. They are the requests a client sends.

```bash
KEY=kbk_...
mcp() { curl -sS -X POST "$KRONBORG_URL/mcp/stock" -H "Authorization: Bearer $KEY" \
  -H 'Content-Type: application/json' -H 'Accept: application/json, text/event-stream' -d "$1"; echo; }

mcp '{"jsonrpc":"2.0","id":1,"method":"tools/list"}' | jq -r '.result.tools[].name'
mcp '{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"stock_getItem","arguments":{"sku":"B-200"}}}'
```

The first prints the tool names. A tool above the risk that the agent's rule allows is not in the list: with `max_risk: "write"` the destructive tools are missing, and that is the rule at work. The second answers with what your API returned, under `result.content`. Use one of your own read tools and its arguments. A tool that sends a JSON body takes it under `body`, as the tool's `inputSchema` in the list shows.

Then open **Audit log** in the console. The call is there, with the agent, the tool, the outcome and the names of the arguments. Argument values are never recorded. Listing the tools is not recorded: the log has calls and refusals, not every request.

## 7. Connect a client

The server's page has a panel **Connect a client** with the configuration to copy. Each client below was checked against its own documentation on 1 January 2027. The table says what was run and what was only read.

| Client | What was checked |
|---|---|
| Claude Code 2.1.358 | **Run.** The command below was run against a gateway with an API that is not the sample, and `claude mcp list` showed the server as connected. A session in which the model calls a tool was not run |
| Cursor | **Documented only.** Written from its documentation, not run |
| VS Code with GitHub Copilot | **Documented only.** Written from its documentation, not run |

Keep the key out of files that are shared. Each client below can read it from an environment variable.

### Claude Code

```bash
claude mcp add --transport http stock http://localhost:8080/mcp/stock \
  --header "Authorization: Bearer kbk_..."
claude mcp list        # stock: http://localhost:8080/mcp/stock (HTTP) - Connected
```

This stores the server for you in the current project. To share it with the project's team, put it in `.mcp.json` at the project's root and let each person set the variable:

```json
{
  "mcpServers": {
    "stock": {
      "type": "http",
      "url": "http://localhost:8080/mcp/stock",
      "headers": { "Authorization": "Bearer ${KRONBORG_KEY}" }
    }
  }
}
```

Claude Code needs `"type": "http"` in such an entry. Inside a session, `/mcp` shows the server and its tools. Source: [Connect Claude Code to tools via MCP](https://code.claude.com/docs/en/mcp).

### Cursor

Create `.cursor/mcp.json` in the project, or `~/.cursor/mcp.json` for every project:

```json
{
  "mcpServers": {
    "stock": {
      "url": "http://localhost:8080/mcp/stock",
      "headers": { "Authorization": "Bearer ${env:KRONBORG_KEY}" }
    }
  }
}
```

Note the different form of the variable, `${env:KRONBORG_KEY}`. Source: Cursor's MCP page, `cursor.com/docs/context/mcp`. On 1 January 2027 that address led to [docs.grok.com](https://docs.grok.com/build/agents-window/mcp), where the product is called Grok Build, and the file names above are the ones given there.

### VS Code with GitHub Copilot

VS Code's documentation now describes two places, both with the same `mcpServers` form: `~/.copilot/mcp-config.json` for yourself, and `.mcp.json` at the workspace's root to share with a team. The guided setup offers the workspace file only while the experimental setting `chat.mcp.workspaceRootConfig.enabled` is on. A file that is already there is read either way. In the editor, run **MCP: Add Server**, choose **HTTP**, enter the endpoint and choose **Copilot Global**. Then add the header in the file:

```json
{
  "mcpServers": {
    "stock": {
      "type": "http",
      "url": "http://localhost:8080/mcp/stock",
      "headers": { "Authorization": "Bearer ${KRONBORG_KEY}" },
      "tools": ["*"]
    }
  }
}
```

Set `KRONBORG_KEY` in the environment VS Code starts from. The earlier `.vscode/mcp.json` with a top-level `servers` object belongs to what the documentation calls the Local harness, which it says will be removed in February 2027, so do not start there. Source: [MCP configuration reference](https://code.visualstudio.com/docs/agents/reference/mcp-configuration).

### Any other client

Anything that speaks MCP over Streamable HTTP works: give it the endpoint and the header `Authorization: Bearer kbk_...`. Clients on the protocol versions 2025-03-26 to 2026-07-28 are served at the same address.

People can also sign in through your identity provider in place of a key. [Sign-in and OAuth](authentication.md) has the settings.

## 8. Calls that need a person

With **Ask a person before** set to **Destructive calls**, a call to a destructive tool is not sent to your API until a person agrees to that one call with those arguments. **Who is asked**, beside it, says which person:

- **The agent's user, or an approver**, which a new server has. A client with a person at it asks that person, through MCP elicitation. Where the client cannot ask, the call waits in the console under **Approvals**.
- **An approver.** The call always waits under **Approvals**. Choose this for an agent that runs by itself: whoever runs the agent is then never the one who says yes.
- **The agent's user.** A client that cannot ask gets a refusal that says why.

An approver is an operator with the `approver` role. Create one under **Operators**, or with `api POST /operators '{"name":"dana","roles":["approver"]}'`, and give that person the token the answer shows once. An administrator may approve too. If you issued the agent's key yourself, the console marks your approval as given by the person who issued the key, and with two-person review on it is refused, so a second person is the better habit from the start.

**Try it.** Pick a tool of yours that changes data and can be repeated without harm. So that it needs a yes, set **Ask a person before** to **Any call that changes data** and **Who is asked** to **An approver** on the server's page, and save.

From a terminal, read the server, change the two settings and store it again. `PUT` replaces the whole server, which is why the command sends back everything it read:

```bash
server=$(api GET /servers | jq '.[] | select(.slug == "stock")')
api PUT "/servers/$(jq -r .id <<<"$server")" "$(jq '.confirm_at = "write" | .confirm_by = "inbox"' <<<"$server")" | jq '{confirm_at, confirm_by}'
```

Then call the tool as the agent, with the helper from step 6:

```bash
mcp '{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"stock_setCount","arguments":{"sku":"B-200","body":{"count":12}}}}' | jq .result.structuredContent
```

The request stays open for up to 20 seconds, in case somebody decides in that time, and then answers:

```json
{"status": "waiting_for_approval", "approval_id": "apr_...", "expires_at": "..."}
```

Nothing has reached your API. The answer is not an error, and its text tells the agent to send the same call again with the same arguments. Now decide it:

1. Open **Approvals** as the approver. The request shows the tool, its risk, what it does, the agent with its owner, and every argument on a line of its own. A value of a kind the server masks is covered until you choose **Show**.
2. Choose **Approve…** and confirm, or **Refuse…** with a note for the agent.

From a terminal, with the approver's token:

```bash
KRONBORG_TOKEN=kbo_... api GET /approvals | jq '.waiting[] | {id, tool, agent: .agent.name, arguments: .arguments.lines}'
KRONBORG_TOKEN=kbo_... api POST /approvals/apr_.../approve '{"note":"Counted by hand."}'
```

Send the same `mcp` line again. After an approval it runs and returns what your API answered. After a refusal it returns an error with the approver's note. While nobody has decided it returns the same waiting answer, and makes no second request.

What to know before you rely on it:

- An approval is for one call: this agent, this tool as it was defined when the agent called, and these exact arguments. A call that differs in any of them is a new request.
- An approval is good for 15 minutes and runs one call. A request that nobody decides ends after an hour, and the agent's next call asks again.
- The arguments of a waiting call are kept sealed with the master key so that an approver can read them, and are erased when the call has run, is refused or ends. The audit log keeps the names of the arguments only.
- **Hold the call open, seconds** on the server's page sets how long the first call waits for a decision. With 0 the agent is answered at once. An agent that gives up on a slow request should have its timeout above this number.
- An agent must be written to send the call again. One that treats the waiting answer as the result has not done what it was asked.

When you have tried it, set **Ask a person before** back to what you want for this server (from a terminal, the same command with `"destructive"` and `"client_or_inbox"`, which a new server starts with). [Approvals inbox](governance.md#approvals-inbox) has the rest: who may decide, the limits, and notices to a webhook or Slack when a call starts to wait.

## 9. See what happened, and stop it if you must

- **Audit log** has every call and every refusal, with the agent, the tool, the outcome, the duration and the names of the arguments. It is signed, and **Verify the chains** checks the signatures.
- **Pause…** beside an agent refuses its calls at once on every replica and leaves its key as it is. You give a reason, and the agent is told only that an operator paused it.
- **Stop all agents…** on the Overview refuses every agent until an administrator resumes.

When the API's definition changes, agents keep the version you approved, and the change waits under **Reviews** with a comparison.

## When something does not work

| What you see | What to look at |
|---|---|
| Registering says the address is private or reserved | Step 1. Run `kronborg doctor --service <address>` where the gateway runs |
| Registering says no definition was found | The status in the message. With 401 or 403, check the credential. Otherwise register the definition **From a file** with the **Base URL** filled in |
| The client connects and lists no tools | **What a caller sees** on the server's page. Usually no approved revision, no rule for this agent, or **Up to** lower than the tools' risk |
| 401 from `/mcp/...` | The key: copied whole, not expired, not revoked, and sent as `Authorization: Bearer kbk_...`. An operator token (`kbo_`) does not work there |
| A call answers that the arguments do not match the schema | A JSON body goes under `body`. The tool's `inputSchema` says so |
| A call fails with 401 or 403 from your API | The credential in step 2, and whether it was stored for the host the calls go to. The service's page shows both under **Credential** |
| A call is refused with "An operator paused this agent." | **Agents** in the console: it is paused, or all traffic is stopped |
| Sign-in to the console works on the machine and not from elsewhere | `KRONBORG_PUBLIC_URL` must be the address people type, with `https` |

## Tell us how it went

If you followed this guide with an API of your own, three answers help more than anything else: what you connected, where you got stuck, and whether you would run it for a team. [Answer them here](https://github.com/itguruhaseeb/kronborg/issues/new?template=feedback.yml). The issue is public, so leave out addresses and keys.
