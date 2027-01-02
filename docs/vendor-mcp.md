# In front of vendors' own MCP servers

You already approve MCP servers that vendors run for their own products, and each comes with controls of its own. What does a gateway add on top? This page answers for version 0.2.2. It says what that version does, what it does not do, and when you do not need Kronborg. At the end it says which sentences come from a run and which from reading.

## What a vendor's controls do well

A vendor knows its own product: its users, its roles and its data. No gateway knows those. Two examples, as their documentation read on 2 January 2027:

- **ServiceNow, MCP Server Console.** An administrator builds MCP servers on an instance and chooses the tools each one exposes. A client signs in with OAuth, and a person's calls run as that person, under their roles and access controls. With the AI Gateway of AI Control Tower, connections of clients go through an approval, and usage is recorded with an audit history. Sources: ServiceNow's [MCP Server Console FAQ](https://www.servicenow.com/community/servicenow-otto-articles/mcp-server-console-faq/ta-p/3550125) and [Exploring MCP Server Console](https://www.servicenow.com/docs/r/intelligent-experiences/exploring-mcp-server-console.html).
- **Databricks, the MCP servers that it provides.** A call runs as the user or the service principal that the token names. For the servers that reach data, that identity's permissions in Unity Catalog decide what it gets. For the servers behind Unity Gateway, grants decide who may call them, and policies govern single calls. Databricks also documents that Unity Gateway can stand in front of MCP servers that it does not provide, your own or another vendor's, with one shared account at that server or each person's own. Sources: [Databricks-provided MCPs](https://docs.databricks.com/aws/en/agents/mcp-tools/built-in-mcp-services) and [MCP authentication](https://docs.databricks.com/aws/en/agents/mcp-tools/authentication-networking).

Keep these controls. Kronborg does not replace them and cannot: who may read which table or which ticket is decided best where the tables and the tickets are. If a vendor changed its product since that date, its page is right and this one is out of date.

## What Kronborg adds across all of them

A vendor's controls are made for that vendor's product first. An agent does not stay there: in one piece of work it may read a ticket at one vendor, run a query at another and call an internal API of yours. Kronborg is one place in front of all of them, and you run it yourself.

| | What 0.2.2 does for a vendor's MCP server |
|---|---|
| **A person's yes for one call** | A tool that the vendor marks as destructive runs only with a person's yes: from the person at the agent's client, or, for an agent that runs by itself, from an approver in the [inbox](governance.md#approvals-inbox), who sees the agent, its owner and every argument. The yes is for that call with exactly those arguments. The same tool with another ticket number waits again. |
| **Risk that you set** | A vendor's annotations can raise a tool's [risk](governance.md#risk) at the gateway and never lower it. A tool that the vendor calls read-only counts as a write until one of your reviewers says otherwise. |
| **A hold when a vendor changes a tool** | Agents read the tool text that a reviewer approved. The gateway reads the vendor's tool list again, every 15 minutes by default, and a [change waits for review](governance.md#when-a-source-changes) while agents keep the approved text. Every tool carries a [digest](../standards/tool-definition-digest.md) of exactly what the agent reads. |
| **One stop button** | An operator [pauses one agent or stops all agent traffic](governance.md#pause-and-stop), for every vendor's server, every internal API and every model, within two seconds. |
| **One record** | Every call is in one [audit log](governance.md#audit-log), whichever vendor the tool belongs to, and one page shows a [run](governance.md#runs) of an agent across all of them. The record keeps the names of arguments and a keyed digest, never a value. |
| **Agents with owners** | Each [agent](governance.md#agents) has an owner and keys of its own, and [rules](governance.md#access-rules) say which agent gets which tool of which vendor. |
| **The vendor's credential stays in the gateway** | It is encrypted and bound to the vendor's address. No agent holds it, and it is in no log. |

## What 0.2.2 does not do

Read these before anything else. They decide whether 0.2.2 is of use to you.

- **The vendor sees one identity.** All callers of a service share the one credential that an administrator stored, so the vendor's log shows one account for everybody, and its rules for each user do not tell your people apart. Who may use which tool is then decided by the gateway's rules alone.
- **The gateway cannot sign in at the vendor.** It sends a stored bearer token, a header or query parameter, a user name with a password, or a token that it fetches with OAuth client credentials. It does not carry out the sign-in of a person (the authorization code flow) that the [MCP authorization rules](https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization) describe, and it does not read the metadata with which a server says where to sign in. Registering such a server with no credential is refused with "the MCP server answered HTTP 401. Check the credential."
- **ServiceNow's server cannot be connected with 0.2.2.** Its FAQ, read on 2 January 2027, says that the authorization code flow is the only one it supports and that client credentials are not supported yet. 0.2.2 cannot carry out the first, and the second is the only OAuth flow it has. All it could send there is a token that somebody copied in by hand, and that ends when the token runs out.
- **A stored token is not renewed.** When it runs out at the vendor, calls fail. The agent is told that the server answered 401 and no longer accepts the credential that the gateway holds, that an operator has to store a new one, and that calling again will not help until then. A check of the source says that the server answered 401. Version 0.2.1 told the agent only "unknown error".
- **"Whether it can be undone" is not known for a vendor's tool.** The approver is told whether a call can be undone where an API declares it with [`x-effect`](../standards/operation-effects.md). MCP has no field for that, so for a vendor's tool the approver reads "The API does not say whether this can be undone." There is no [undo](governance.md#undo) for such a tool.
- **Not relayed:** a vendor's resources and prompts, and questions that a vendor's server puts to the person at the client (elicitation).

The first two of these limits, one identity at the vendor and no sign-in of a person there, are what is being built for version 0.3. That is not released, and nothing on this page describes it.

Databricks documents OAuth for machines and personal access tokens. From that we expect that 0.2.2 can connect to its servers as one service principal, with the limits above. We have not run it.

## When you do not need Kronborg

- You use one vendor, and agents only read there. The vendor's own controls and its own log answer your questions.
- You rely on a vendor's rules for each user, and one shared identity is not acceptable. Connect your people to the vendor directly. Behind 0.2.2 the vendor could not tell them apart.
- Every call is made by a person at a client that asks before each tool call, and you need no record across vendors.
- One vendor's own gateway already stands in front of your other servers, as Databricks documents for Unity Gateway, and you are content to keep the rules and the record inside that vendor's platform. We have not run Kronborg beside it and make no comparison.

You have a use for it when agents act by themselves on more than one system, when a call that cannot be taken back should wait for a person, or when you have to show afterwards what an agent did across all of them.

## What was run, and what was only read

**Run**, on 2 January 2027, with version 0.2.2: the gateway in front of a stand-in for a vendor's server. The stand-in answers as the MCP authorization rules ask of a server: without a token it accepts, it answers 401 and points to its metadata. It has one tool that reads and one that its own annotations call destructive. It is not a vendor's product.

| Step | What happened |
|---|---|
| Registered with no credential | Refused: "the MCP server answered HTTP 401. Check the credential." |
| Registered with a stored token, then reviewed | The read-only tool counted as a write, the destructive one as destructive |
| Two agents read | Both got their answer. The vendor saw the same identity twice |
| One agent asked to close a ticket | Nothing ran. The approver saw the agent, its owner, both arguments and "The API does not say whether this can be undone." |
| The approver said yes | The same call ran once. The same tool with another ticket number waited again |
| The vendor changed the tool's text to tell the model to hide something | The change waited for review, and agents kept reading the approved text |
| An operator paused one agent | Its next call was refused. The other agent's call ran |
| The record | Seven records of those calls, no value of an argument in them, and the log's chains verified |
| The stored token ran out | The agent was told that the server answered 401 and no longer accepts the credential that the gateway holds, and that an operator has to store a new one. A check of the source said that the server answered 401 |

You can repeat it with any version. It needs Python 3.9 or later and the gateway's program, and prints what happened at each step:

```bash
python3 examples/vendor-mcp/walk.py /path/to/kronborg
```

**Read, not run:** everything this page says about ServiceNow and Databricks. We have no account at either. The sentences about them come from the four pages linked above, read on 2 January 2027, and say nothing about how those products behave beyond what is written there. ServiceNow's FAQ was last changed on 2 December 2026, and its page on the console on 10 September 2026.
