# In front of vendors' own MCP servers

You already approve MCP servers that vendors run for their own products, and each comes with controls of its own. What does a gateway add on top? This page answers for version 0.3. It says what that version does, what it does not do, and when you do not need Kronborg. At the end it says which sentences come from a run and which from reading.

## What a vendor's controls do well

A vendor knows its own product: its users, its roles and its data. No gateway knows those. Two examples, as their documentation read on 2 January 2027:

- **ServiceNow, MCP Server Console.** An administrator builds MCP servers on an instance and chooses the tools each one exposes. A client signs in with OAuth, and a person's calls run as that person, under their roles and access controls. With the AI Gateway of AI Control Tower, connections of clients go through an approval, and usage is recorded with an audit history. Sources: ServiceNow's [MCP Server Console FAQ](https://www.servicenow.com/community/servicenow-otto-articles/mcp-server-console-faq/ta-p/3550125) and [Exploring MCP Server Console](https://www.servicenow.com/docs/r/intelligent-experiences/exploring-mcp-server-console.html).
- **Databricks, the MCP servers that it provides.** A call runs as the user or the service principal that the token names. For the servers that reach data, that identity's permissions in Unity Catalog decide what it gets. For the servers behind Unity Gateway, grants decide who may call them, and policies govern single calls. Databricks also documents that Unity Gateway can stand in front of MCP servers that it does not provide, your own or another vendor's, with one shared account at that server or each person's own. Sources: [Databricks-provided MCPs](https://docs.databricks.com/aws/en/agents/mcp-tools/built-in-mcp-services) and [MCP authentication](https://docs.databricks.com/aws/en/agents/mcp-tools/authentication-networking).

Keep these controls. Kronborg does not replace them and cannot: who may read which table or which ticket is decided best where the tables and the tickets are. If a vendor changed its product since that date, its page is right and this one is out of date.

## What Kronborg adds across all of them

A vendor's controls are made for that vendor's product first. An agent does not stay there: in one piece of work it may read a ticket at one vendor, run a query at another and call an internal API of yours. Kronborg is one place in front of all of them, and you run it yourself.

| | What 0.3 does for a vendor's MCP server |
|---|---|
| **Each person as themselves at the vendor** | Where a vendor's server asks each person to sign in, each of your people connects their own account there once, in a browser. From then on the vendor sees that person on every call and applies their roles, and the gateway renews their token. See [An upstream MCP server where each person signs in](upstream-identity.md#an-upstream-mcp-server-where-each-person-signs-in). |
| **A second look at where people type their password** | The gateway reads where people sign in from the vendor's server itself, and shows the addresses before anything is stored. A reviewer approves them together with the tools. Where the server later names other addresses, or somebody stores other ones, nobody new is signed in until a reviewer has decided, and with two-person review nobody changes them alone. |
| **A person's yes for one call** | A tool that the vendor marks as destructive runs only with a person's yes: from the person at the agent's client, or, for an agent that runs by itself, from an approver in the [inbox](governance.md#approvals-inbox), who sees the agent, its owner and every argument. The yes is for that call with exactly those arguments. The same tool with another ticket number waits again. |
| **Risk that you set** | A vendor's annotations can raise a tool's [risk](governance.md#risk) at the gateway and never lower it. A tool that the vendor calls read-only counts as a write until one of your reviewers says otherwise. |
| **A hold when a vendor changes a tool** | Agents read the tool text that a reviewer approved. The gateway reads the vendor's tool list again, every 15 minutes by default, and a [change waits for review](governance.md#when-a-source-changes) while agents keep the approved text. Every tool carries a [digest](../standards/tool-definition-digest.md) of exactly what the agent reads. |
| **One stop button** | An operator [pauses one agent or stops all agent traffic](governance.md#pause-and-stop), for every vendor's server, every internal API and every model, within two seconds. |
| **One record** | Every call is in one [audit log](governance.md#audit-log), whichever vendor the tool belongs to, and one page shows a [run](governance.md#runs) of an agent across all of them. The record keeps the names of arguments and a keyed digest, never a value. |
| **Agents with owners** | Each [agent](governance.md#agents) has an owner and keys of its own, and [rules](governance.md#access-rules) say which agent gets which tool of which vendor. |
| **What the vendor issued stays in the gateway** | A stored credential and each person's tokens are encrypted and bound to the vendor's address. No agent holds them, no page shows them, and they are in no log. |

## What 0.3 does not do

Read these before anything else. They decide whether 0.3 is of use to you.

- **The gateway's client at the vendor is registered by hand.** Somebody who administers the vendor's product creates a client for the gateway there, with a client ID, a client secret and the redirect address that the gateway names. The gateway does not register itself (dynamic client registration), does not publish a Client ID Metadata Document, and does not sign in without a secret or with a key.
- **One account reads the tools.** The list that your reviewers approve is the one that a single account sees at the vendor, which an administrator connects for that purpose and confirms by its name before anything is read with it. Each person is offered that list. A tool that their own account may not use there is refused by the vendor when it is called, and the agent is told so in words. The reading account's token is never sent with anybody's call.
- **An agent's key is nobody at the vendor.** A call with one is refused, unless an administrator connected an account for that agent. It never runs with its owner's account or with the reading account.
- **The gateway notices the reading account only by the vendor's token.** Where somebody connects an account and the vendor signs their browser in as the reading account, nothing is connected until they have said which account they mean. The gateway tells by the account's id in the vendor's token. Where the token names no account, it cannot tell and connects what comes back.
- **With one stored credential the vendor sees one identity.** Where a vendor's server takes a fixed credential and you choose that way, all callers share it: the vendor's log shows one account for everybody, and who may use which tool is decided by the gateway's rules alone. Such a stored token is not renewed. When it runs out, the agent is told that the server answered 401 and no longer accepts the credential that the gateway holds, and that an operator has to store a new one.
- **No vendor's own server was run.** What was run is at the end of this page. ServiceNow's FAQ, read on 2 January 2027, says that the authorization code flow is the only one its server supports and that a client is registered there by hand. That is the flow 0.3 carries out, so we expect that it can connect, each person as themselves. We have no instance and have not run it. Databricks documents OAuth for machines and personal access tokens, so we expect that 0.3 can connect to its servers as one service principal with a stored credential. We have not run that either.
- **"Whether it can be undone" is the reviewer's word for a vendor's tool, not the vendor's.** The approver is told whether a call can be undone where an API declares it with [`x-effect`](../standards/operation-effects.md). MCP has no field for that, so for a vendor's tool the approver reads "The API does not say whether this can be undone." until a reviewer [declares it](governance.md#what-a-reviewer-declares-for-a-vendors-tool). From then on the approver reads what was declared, with "Declared by the reviewer, not by the vendor" and the reviewer's name. Nothing checks the declaration against what the vendor's server does.
- **Not relayed:** a vendor's resources and prompts, and questions that a vendor's server puts to the person at the client (elicitation).

## When you do not need Kronborg

- You use one vendor, and agents only read there. The vendor's own controls and its own log answer your questions.
- Every call is made by a person at a client that asks before each tool call, and you need no record across vendors.
- One vendor's own gateway already stands in front of your other servers, as Databricks documents for Unity Gateway, and you are content to keep the rules and the record inside that vendor's platform. We have not run Kronborg beside it and make no comparison.

You have a use for it when agents act by themselves on more than one system, when a call that cannot be taken back should wait for a person, or when you have to show afterwards what an agent did across all of them.

## What was run, and what was only read

**Run on every change, each person as themselves.** The project's CI runs the gateway in front of an MCP server that Kronborg did not write. The server is built with the official MCP Python SDK (`mcp` 2.4.1) and checks the signature, issuer, audience and scope of every token itself. Keycloak 26.4 is its authorization server, and a second Keycloak realm is the company's own sign-in. It is not a vendor's product. A browser walks through it, first on 2 January 2027:

| Step | What happened |
|---|---|
| An administrator registered the server in the console, with no credential | The dialog showed the sign-in, token and revocation addresses that the gateway had read from the server, the scope it asks for, and the redirect address to register |
| She signed in for the reading account, in a browser that was signed in at Keycloak as herself | Keycloak had her sign in again, as the gateway asked, and she came back as herself. The page showed that account's name and asked whether it is the reading account. Nothing was read with it, and she turned it down |
| She started over at Keycloak as the reading account, and said yes to its name | The server's three tools waited for review. With two-person review she could not approve them herself |
| She connected an account for an agent, and then one for herself, in a browser that was signed in at Keycloak as the reading account | Keycloak gave the reading account without asking. Both times the page said so and nothing was connected: the agent's call and her own did not run. She took the reading account for her own calls once, which the record says, and then signed in as herself |
| A second person connected her own account, in a browser of her own | The server saw every call of the two come from the caller's own account, also with 24 calls at once, and never from the reading account |
| One of them closed a ticket of hers | It was closed for her, and the other person's tickets were untouched. Asked to close it again, the agent was told what the server said |
| A call with an agent's key | Refused. No account was used for it |
| The server's tokens ran out, after 30 seconds | The next calls of both people ran: the gateway had renewed their tokens |
| The administrator stored another client for the live service | Nothing of it was in effect. The page showed what the service holds and what it would hold, she could not approve it herself, a new sign-in was held, and a second person turned it down |
| The server was started again with another sign-in server, as a vendor that moves its sign-in | The page showed the addresses the service holds beside the ones the server named now, and nobody new was signed in at either. The administrator took the new ones, and that waited for a second person. A reviewer kept the old ones, and people were signed in there again |
| The record and the log | No token and no client secret in either |

You can repeat it. It needs Docker, Python 3.10 or later and Node.js with Playwright:

```bash
scripts/vendor_check.sh
```

Keycloak 26.4 does not act on the `resource` parameter with which the gateway asks for a token for one server only. The example gives the token its audience with a mapper on the scope instead, and the [guide](upstream-identity.md#limits-at-an-upstream-mcp-server) says so.

**Run, with one stored credential,** on 2 January 2027 with this version: the gateway in front of a stand-in for a vendor's server. The stand-in answers 401 without a token that it accepts and points to its metadata, and its authorization server publishes nothing about itself. It has one tool that reads and one that its own annotations call destructive. It is not a vendor's product.

| Step | What happened |
|---|---|
| Registered with no credential | Refused with the reason: the server's authorization server publishes no document about itself, so the gateway could not read where people sign in, and the addresses have to be written by hand |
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
