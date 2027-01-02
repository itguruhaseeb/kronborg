# Governance

## From definition to agent

```mermaid
flowchart LR
  A[Definition] -->|compile| B[Pending revision]
  B -->|review| C{Decision}
  C -->|approve this exact content| D[Live revision]
  C -->|reject| E[Rejected]
  D --> F[MCP servers]
  F --> G[Agents]
  A2[Source changes] -->|detected| B
```

A **service** is one upstream API. Each version of its definition is an immutable **revision**. At most one is live. An **MCP server** publishes tools from one or more services to the callers its rules allow. An **agent** is a caller with keys of its own: one assistant, pipeline or scheduled job, with an owner on record.

## Reviews

An approval names the hash of what the reviewer saw: the tools, the upstream address and the reviewer's changes. If any of these changed in the meantime, the approval fails.

Set `KRONBORG_TWO_PERSON_REVIEW=true` to stop people approving their own work. Everyone who had a hand in a revision then counts as an author of it:

- whoever submitted or edited it,
- whoever chose the address its content was read from: the source URL of a definition, or the address of an MCP server,
- whoever asked for the check that found a change at that address,
- for an MCP server where each person signs in: whoever connected the [reading account](upstream-identity.md#the-reading-account) that the server listed its tools for. What such a server lists depends on the account.

A revision that the scheduled check raised has nobody who asked, and still has the person who chose the source and the person who connected the reading account. The review names all of them, and an approval by any of them is refused.

Two limits of this rule are worth knowing. The gateway cannot tell who runs an upstream: someone who can change what an API's source or an MCP server says, and who is also a reviewer, can change the content there and approve it here, unless they also chose the address. For an MCP server, whoever chose an address is everyone who submitted a revision with exactly that address, however many revisions ago: the person who chose it first, and anyone who pointed the service back to it later. Someone who opened a copy of the live revision to change its settings did not choose its address. And for a service that 0.1.0 registered, the person who chose the source is worked out from the audit log at the first start of a later version. Where that log cannot tell two people apart, both count. Where it names nobody, the review says so.

**The credential.** What approved tools can do at the API depends on the credential they carry as much as on their definition. So with two-person review on, once a service has a live revision, only an administrator can store, replace or remove its credential, or change how it is sent. A publisher gets 403, and what calls carry stays as it is. That includes the first credential of a service that went live without one, because it gives approved tools authority they did not have when they were reviewed. While a service has no live revision, a publisher stores and corrects its credential freely. Each change is an audit record of its own (`service.credential`), and so is each refused attempt. The service page shows who last changed the credential and when. And an administrator does not decide it alone either: every change but a new secret [waits for a second person](#a-change-of-the-credential-waits-for-a-second-person). With two-person review off, a publisher replaces a credential as before.

**The credential is part of what a reviewer approves.** The review page shows, under **Credential**, whether a secret is stored, how it is sent, the host it is bound to, who stored it and when, and whether calls of this revision would carry it. The secret itself is never shown, and nothing made from it leaves the gateway. Every time a credential is stored, replaced or removed, a number for that service goes up by one, and the page shows it as the credential version. The hash that an approval sends back names the revision and, after a dot, this credential: its version, how it is sent, its host and the time it was stored. So if anyone changes the credential after the reviewer opened the page, on a first revision or a later one, the approval is refused with "The credential of this service changed after you opened this page", and the reviewer looks again. Storing a credential and removing it again counts as two changes, so it ends an approval too. A credential changes as a whole: the secret, how it is sent, who changed it and its version are written in one step, so a reviewer never reads one of which only a part is there yet. An approval and a change at the same moment are put in an order. Either the change comes first, and the approval is refused. Or the revision goes live with the credential that was reviewed, and the change is then one under tools in use, which with two-person review only an administrator makes. The audit record of an approval says which credential version it was for.

**Whoever set the credential is an author.** With two-person review on, the person who last stored, replaced or removed a service's credential cannot approve a revision of that service while that is the last change. The credential is part of what is approved, so a second person has to see it. Otherwise someone with the publisher and the reviewer role could put a credential of their choice on another person's revision and approve it alone. The rule is the same as for everyone else who worked on a revision, so the admin role is no exception, and removing a credential counts like storing one. The review page says so to the person concerned, and the API answers 403. Once someone else changes the credential, it is that person who cannot approve. One limit: a credential that version 0.1 stored has no record of who stored it, in a database that was upgraded or from a replica that still runs 0.1. Nobody is held back for such a credential, because the gateway does not guess who it was. The page then shows the time and says that nobody was noted.

A reviewer's changes carry over to the next revision only for tools whose definition stayed the same.

### A change of the credential waits for a second person

What the calls of a live service carry is not for one person to change, whatever their role. With two-person review on, every other way for the calls of a service with a live revision to reach its API is stored and not put in effect until a second person has looked at it:

- another kind of credential, or the same kind sent another way: another header or parameter name, another token address, client or scope for client credentials,
- another host that the secret is bound to,
- a first credential for a service that went live without one,
- no credential at all,
- a setting that makes the API see [each caller as themselves](upstream-identity.md), by token exchange or with an account each person connects, every change of such a setting but its client secret, and going back from it to one shared credential. Under a shared credential every caller acts with that credential's rights at the API, which can be more than their own.

**The one change that does not wait is a new secret of the same kind for the same host.** An administrator stores it and it is in effect at once, recorded as `service.credential`, so that a leaked secret is replaced without waiting for anybody.

For everything else:

- **Storing it puts nothing in effect.** `PUT /api/services/{id}/credential` by an administrator answers 202 with `"waits": true`. The calls keep what was approved. Where people sign in for the service, nobody new is signed in until it is decided, and who is connected goes on.
- **The page shows both.** The service's page says at its top what waits, who stored it and when, and each part that differs: what the service holds, and what it would hold. `GET /api/services/{id}` carries the same as `credential_change`: `auth`, `identity` where it has one, the `origin` its secret is bound to, `by`, `at`, a `mark`, and `stored_by_you`. The secret that was stored with it is kept encrypted and is shown nowhere.
- **Somebody else approves.** Somebody with the reviewer role sends `POST /api/services/{id}/approve-credential-change` with `{"mark": "<the mark shown>", "note": "..."}`. The person who stored the change gets 403, whatever their role. Approved, it takes effect exactly as it was stored. The record `service.credential.approved` names who stored it, who approved it, and what the service held before. The person who stored it stays the one who set the credential, so they cannot approve a revision that runs with it.
- **Or it is turned down.** `POST /api/services/{id}/reject-credential-change` with the same body, by a reviewer, or by the person who stored it to take it back. Nothing changes (`service.credential.rejected`).

One change waits at a time. Storing another one takes its place, and the record `service.credential.proposed` says which one it replaced. A change is put in effect only over the setting it was [stored beside](upstream-identity.md#a-waiting-change-belongs-to-the-setting-it-was-stored-beside).

**Moving a live service to another host** takes two approvals, because a secret works only for the host it was stored for: the revision with the new address, and the credential for that host. In the console the revision comes first. Its review page says that the stored credential stays behind, and the credential is then entered again on the service's page, where it waits for its second person. Through the API the credential can be stored for the revision before that is live (`"revision": "<its id>"` in the request), so that one reviewer approves the credential change and the revision one right after the other. Either way, between the two approvals the calls of the service are refused, and nothing is sent to one host with a secret that was stored for the other.

With two-person review off, one person changes the credential and it takes effect at once. Under a live revision the record `service.credential` then carries `"decided_by_one_person": true`.

**Stopping is never held.** While a change waits, and at any other time, an administrator alone stops the calls of a service at once by taking it off each MCP server that publishes it: `PUT /api/servers/{id}` without the service among `members`, or removing it from the server under **Servers** in the console. Its tools are gone from that server and no call reaches the API from then on. Nothing else is touched: what waits keeps waiting, and the service is put back the same way. [Pausing an agent or a person and stopping all agent traffic](#pause-and-stop) work as at any other time. None of these helps against a secret that leaked, because whoever has it can use it at the API directly: replace it at the API and store the new one, which does not wait.

### Findings

The compiler reports problems for the reviewer. Tools with a **high** finding start switched off.

| Severity | Examples |
|---|---|
| High | The description hides something from the user, contains a pseudo-system tag, instructs the model about other tools, or has invisible characters: zero-width and direction marks, tag characters, fillers, and variation selectors where ordinary text has none |
| Warning | A `GET` that looks like it changes something |
| Info | Missing descriptions, a `POST` that looks read-only |

Detection is pattern matching. It catches known shapes of prompt injection, not every one. The protection that does not depend on it is the review itself: changed text never reaches a model unreviewed.

## Risk

| Risk | Default for |
|---|---|
| Read | `GET` and `HEAD` |
| Write | `POST`, `PUT`, `PATCH`, and a `GET` whose name suggests a change |
| Destructive | `DELETE`, and other writes whose name suggests deletion, payment or the like |

Tools from another MCP server count as writes. Their own annotations can raise the risk and never lower it. Only a reviewer can lower a risk.

## Declared effects

An HTTP method is a poor guide to what an operation does. A `POST` may only search, a "cancel" may be undone for a week, and a `POST` that sends an email creates nothing you could delete. The author of an API knows, and can say so in the definition with [`x-effect`](../standards/operation-effects.md):

```yaml
/orders/{id}/cancel:
  post:
    operationId: cancelOrder
    x-effect:
      state: change
      undo: { by: restore, operationId: reopenOrder, within: P7D }
```

The gateway reads the declaration as a claim by the API's author, not as a fact.

| The declaration asks for | What happens |
|---|---|
| More caution than the gateway would apply | The risk goes up at once. |
| The same | The declaration is in force. Agents are told the effect and the undo tool. A declared preview waits for a reviewer all the same, see below. |
| Less caution | Nothing changes. The review shows the claim, and a reviewer can **accept the declaration**. |

![A declaration that asks for less caution, waiting for the reviewer](images/effect.png)

An acceptance is tied to the content of the declaration. If a later revision declares something else, the acceptance lapses and the claim waits again. A new claim that asks for less caution than the approved one is called out in the comparison.

Two parts of a declaration depend on the server that publishes the tool:

- **Undo.** A tool counts as undoable only where the caller can reach the undo tool: it must be on the same server, and every rule that gives the tool must give the undo tool as well. Otherwise the tool counts as irreversible there, and its risk rises to match.
- **Preview.** An operation can declare a preview argument, such as `dry_run`: a call with it is said to change nothing. Nothing checks that, and if it is wrong, a real change runs without anyone being asked. So the review shows the declaration as a finding, the comparison calls out a preview that is new or changed, and a reviewer has to **accept the preview** by name before it counts: accepting the declared class does not cover it. Until then a call with that argument is treated like any other call to the tool, with the same risk and the same confirmation, and agents are not told about it. Once the class and the preview are both accepted, such a call counts as a read, needs no confirmation and is logged as a preview.

`kronborg lint` prints the declared class next to the risk, with an asterisk on claims that are waiting.


### What a reviewer declares for a vendor's tool

A tool of an upstream MCP server comes with no declaration: the protocol has no field in which a vendor could say whether a call can be undone. So an approver reads "The API does not say whether this can be undone.", and there is no [undo](#undo) for such a tool.

A reviewer can say it in the vendor's place. On the review page, each tool of an upstream MCP server has **Whether it can be undone**, with four choices: it changes nothing, it can be undone, it can be made good with a trace remaining, or it cannot be undone. For the middle two the reviewer can name the tool of the same server that undoes it, and for how long. For an HTTP API there is no such choice: its publisher adds `x-effect` to the definition.

- **It is shown as what it is.** On the review page, in the approver's inbox, on the run page and on the undo page it reads "Declared by the reviewer, not by the vendor", with the reviewer: the name they signed in with and, beside it, the subject the gateway knows them by, or that alone where no name is known. The name is for reading only; the audit log and two-person review go by the subject. Neither the declaration nor a call's record, nor a request for approval or what is sent about it to a channel, holds the name: they keep the subject, and the console puts the name beside it from the [names kept for display](sign-in.md), so a name that was forgotten is gone from these pages too. Agents are told the class and the undo tool with `declaredBy: reviewer`. Nothing checks it against what the vendor's server does.
- **It is approved with the revision.** Declaring takes the `reviewer` role and a waiting revision. Nothing of it is in force until the revision is approved, and with two-person review whoever declared cannot approve it. The audit record of the change names the class and the undo tool.
- **It sets the risk** as an accepted declaration of an API would: "changes nothing" makes the tool `read`, "cannot be undone" makes it `destructive`, the other two `write`. There is one exception. A tool that the gateway rated `destructive`, which it does for every tool that the vendor marks destructive and for names such as "delete", keeps that risk whatever is declared. So it still waits for a person where the server asks one at that risk. A reviewer who wants it lower sets the risk by hand, as before.
- **It holds for the texts it was made for.** When the vendor changes the text of the tool, or of the tool named as its undo, or that tool is gone, the new revision holds no declaration. The reviewer is shown what was declared before and can declare it again. Until then calls of the tool cannot be undone from here, also those made before the change. This starts when a [check](#when-a-source-changes) notices the change, not when a reviewer gets to it: while the changed text waits, the declaration does not hold.
- **The vendor's text is read again before an undo is sent.** A vendor can change a tool between two checks. So when an approver presses Undo for a declared undo, the gateway first reads the server's tools, as it does for a check, and sends nothing if the undoing tool's text is not the one the declaration was made for, or if the tools cannot be read, or if the server has not answered within 10 seconds. The approver is told which of these it was, and the refusal is in the audit log as `undo.refused`, with who pressed, which call, and the reason. The call can still be undone later.
- **Undo works as for an API**, under every rule [below](#undo): the tool that undoes has to be within the caller's reach on the same server, an approver presses once, and on a service where each person uses their own account it goes out with the account of the person who made the call.
- **With no tool named**, "can be undone" says that it can be undone at the vendor, not from the gateway. The approver reads that, and no undo is offered.

A gateway of version 0.2 that runs on the same database, during an upgrade or after a way back, does not know declarations. It shows and rates the tools as it did before, and a revision that it approves or changes loses them.

## Definition digests

Every tool the gateway publishes carries a [digest](../standards/tool-definition-digest.md) of its definition in `_meta`: a SHA-256 over the canonical form of exactly what the agent reads. A client can remember the digest when a person approves a tool, and ask again when it changes. Remembering the name is not enough, since a server can keep a name and change everything else.

The gateway uses the same value on its side: each audit record of a call names the digest that was in force, and a person's confirmation is bound to it, so an answer given for one text cannot be used after the text changed. To check any MCP server, including one that is not behind this gateway:

```bash
kronborg digest tools-list.json --write-lock mcp.lock.json   # remember
kronborg digest tools-list.json --lock mcp.lock.json         # exit 1 if anything was added, changed or removed
```

## When a source changes

The gateway checks registered URLs every `KRONBORG_DRIFT_INTERVAL` seconds. It compares the source with what agents use now, the live revision at its address, also while another revision waits for review. A difference becomes a pending revision with a comparison: added and removed tools, changed text, new required inputs. Meanwhile agents keep the approved version.

Turn on **quarantine** for a service to also withhold the changed tools until review. Use it where calling a tool with an outdated definition could do harm.

A quarantine ends only when the source goes back to what is live, or a reviewer decides about the change. Approving the changed definition publishes it. Rejecting it brings the approved tools back, and the same change is not raised again while that revision is live. Uploading another definition, or approving or rejecting one, is not a decision about the change: the tools that still differ from the source stay withheld. While a difference is on record, a check leaves a revision that someone else put up for review in place, and raises the change again once nothing is waiting. While tools are withheld, the quarantine cannot be switched off and the source address cannot be changed, by anyone.

Sometimes no revision holds the change any more, for instance because an upload replaced it and the source has gone away since, so that no check can read it. Then a reviewer can **keep the live revision** on the service page: what the source said is not taken, the withheld tools return as they were approved, the decision is in the audit log, and the same content is not raised again while that revision is live. A publisher cannot do this alone.

A decision against a change, by rejecting it or by keeping the live revision, is about the revision that was live then. When another revision goes live, the decision ends and the same content at the source is a change again, which a reviewer decides about again. There is one exception: the next live revision is the same as the one before in everything a call depends on, which happens when somebody copies the live revision to change a setting and changes nothing. That means the same address written the same way, the same tools, the same settings of a reviewer, and the credential sent in the same way. Then the decision holds on. It stays the decision of the person who made it, at the time they made it, and the service page and the audit log say that it was taken over. It is not taken over for a revision that the same person wrote or brought in, and a decision from version 0.1 is never taken over.

A decision against a change is about the revision that was live when it was made. Once another revision is live, the source is compared with that one, and a difference is raised and withheld again, also where its content was rejected or passed over before.

For an MCP server, a recorded difference is about the tools at one address. It ends when a revision with another address goes live.

The service page shows since when the source has differed and how many tools are withheld.

## Agents

An agent is one program that calls tools with a key of its own. The console lists them under **Agents**. Each has a name, an **owner**, which is the team or person to ask about it, a **purpose** in a sentence, an optional daily limit, and its keys. The console asks for the owner when an agent is added. The list shows whether each agent is active or [paused](#pause-and-stop), and when it last called a tool.

Give each agent a record and a key of its own, and not one key to several. Then its calls can be told apart in the audit log, its limit is its own, and it can be paused alone.

People who sign in through your identity provider are not in this list. They have no key here, and a rule names them as a user or through a group.

Agents were called consumers before 0.2. The management API still answers at `/api/consumers`, and a rule written as `consumer:<id>` still matches. The audit log names an agent's calls `consumer:<identifier>` as before, so that records from before and after the change read alike.

Each agent has a page of its own in the console, reached from its name under **Agents**: owner and purpose, its state with **Pause…** and **Resume…**, its keys, the tools it may use on each MCP server and the models on each route, what it used of its model budget today, and its recent [runs](#runs). What it may use is worked out by the rules that serve its requests, so the page and the agent's own `tools/list` agree. A server or route that has a rule for the agent and is turned off serves nothing, and the page names it as turned off. For a tool that needs a person first, the page says who that is on that server: the person at the client, an approver, or either. Keys are made and revoked by an administrator, and runs are shown to auditors and approvers, as elsewhere.

![One agent's page: the calls of it that wait, its owner and keys, each tool it may use with its risk, effect and who is asked first, its models, its budget and its recent runs](images/agent.png)

## Access rules

An MCP server has a list of rules. A caller gets a tool if any one rule allows it. No rule means no access.

| Field | Meaning |
|---|---|
| `subject` | `agent:<id>`, `group:<name>`, `user:<subject>`, `authenticated` or `public`. `consumer:<id>` is the earlier spelling of `agent:<id>` and means the same |
| `max_risk` | The highest risk this caller may use |
| `tools` | Name patterns such as `orders_get*`. Empty means all |
| `skip_confirmation` | For unattended jobs that have nobody to ask |

`public` needs no credential, so it only ever gives read tools. A tool the caller may not use looks exactly like one that does not exist. The audit log records the difference.

With more than one issuer, a rule for a user or a group names the issuer: `user:https://login.example.com#alice`. [Sign-in and OAuth](authentication.md#more-than-one-issuer) has the details. A rule that names an issuer the gateway does not trust, or names none where several are trusted, matches nobody. It is refused when it is new, and listed for the server under `unmatched` when it is already stored. While no issuer is trusted at all, a rule for a user or a group is accepted and waits: it matches nobody until sign-in is set up, and the console says so beside the rule.

**One name, one tool.** On a server, a tool's name is the service's identifier, an underscore and the tool's own name. Two services can arrive at the same name that way: `admin_users` of `crm` and `users` of `crm-admin` are both `crm_admin_users`. An agent could not tell them apart, so the gateway never offers two tools under one name. Saving a server that would have such a pair is refused (400), and so is approving a revision that would bring one to a server (409). Both answers name the two tools. Leave one of them out with the server's `exclude` list, or switch it off in the revision. The same holds for a tool that would take the name of `search_tools` or `call_tool` on a server in search mode. Should a pair be in the database anyway, neither tool is offered, and the server lists the pair under `clashes`.

## Confirmation

By default a destructive call needs a person's yes. A server says who that person is, under **Who is asked** (`confirm_by`):

| Setting | Who says yes |
|---|---|
| `client` | The person at the agent's own client, through MCP elicitation. This section describes it |
| `inbox` | An approver in the console, under **Approvals**. See [Approvals inbox](#approvals-inbox) |
| `client_or_inbox` | The person at the client if the client can ask, and an approver if it cannot |

A server made with 0.2 uses `client_or_inbox` unless it names another. A server that 0.1 stored keeps `client`, so nothing changes for it with the upgrade.

With `client`, the gateway answers the first request with an MCP elicitation, the client shows it, and the client repeats the call with the answer. The approval is sealed, expires after 5 minutes, works once, and covers one caller, one tool definition and those exact arguments.

The question lists the arguments one per line, each under the name of the field it sits in, such as `body.subject`. Line breaks inside a value, invisible characters and characters that reorder text on a screen are written as escapes, so a value cannot pass for a second line or hide part of itself. A call too large to show whole, which is more than 4,000 characters or a value of more than 400, is still asked about, with three safeguards:

- The first line says that not all of the call is shown, and how many values are shortened or left out.
- The values that the tool's definition names come first, so a call cannot bury them under fields of its own invention. Among the rest, the shortest come first, so a long value cannot push a short one out of sight.
- A shortened value keeps its beginning and its end and says how many characters are missing between them.
- The last lines name what has no line, place by place: `body.note (300 characters)`, `ids[...] (1,800 more values)`, `70 values in body: x330, x331 and 68 more`.

The audit record of the question notes how much was shown. Decline such a call if you need to see all of it.

Clients on a protocol older than 2026-07-28 cannot be asked this way. With `client`, the gateway refuses the call and explains why, unless the caller's rule skips confirmation. With `client_or_inbox`, the call goes to the approvals inbox.

A call that uses an operation's [declared preview](#declared-effects) is not confirmed once a reviewer has accepted that preview. Until then it is confirmed like any other call.

The client shows the question, so a malicious client could answer it by itself. Confirmation by the client protects people from a mistaken or manipulated model, not from their own client. For that, use access rules, or the approvals inbox, where the yes comes from somebody else.

## Rules on arguments

Risk and access decide by which tool is called. A rule decides by what the call says: "refunds over 100 need a person". Each MCP server has a set of rules, under **Rules on arguments** on its page:

```yaml
rules:
  - id: refunds-over-100
    sentence: Refunds over 100 need a person
    tools: [shop_refundOrder]
    when: args.body.amount > 100
    effect: ask
  - id: no-refund-over-1000
    sentence: Nobody refunds more than 1000 through an agent
    tools: [shop_refundOrder]
    when: args.body.amount > 1000
    effect: refuse
```

| Key | Meaning |
|---|---|
| `id` | The rule's name in records: lowercase letters, digits and hyphens |
| `sentence` | What people read: the approver of a call the rule holds, and the caller of a call it refuses. One line |
| `tools` | The tools it is about, by their names on this server, or `*` for all of them |
| `when` | The condition, in [CEL](https://cel.dev). `args` are the call's arguments and `tool` is the tool's name. A tool made from an API has its request body under `args.body` |
| `effect` | `ask`: the call waits for a person. `refuse`: the call is not run, and the caller is told the sentence |

**Rules only narrow.** There is no effect that lets a call through. A call that a rule does not hold is held by risk, access and confirmation exactly as without rules, and a rule that asks holds a caller whom an access rule exempts from confirmation. Who is asked is the server's **Who is asked** setting: the person at the client reads "Held because:" and the sentence in the question, and an approver reads it on the request under Approvals, beside the arguments. A rule that refuses wins over rules that ask, and an approver's yes does not outweigh it. A rule holds the form of a call that the API declares a preview like any other form: write `!(has(args.dry_run) && args.dry_run)` into the condition where the preview should pass.

**What cannot be evaluated waits.** A rule whose condition fails for a call makes that call wait for a person, with the reason "the rule could not be evaluated" and the rule's name: an amount sent as text where the rule compares numbers, an argument that is missing, an answer that is neither yes nor no, a division by zero. The same holds for a limit: the loops of one condition go round at most 10,000 times for one call, and all rules of a set together have 25 milliseconds. Nothing of this lets a call through, drops a rule silently or refuses on its own. Write `has(args.body.amount) && args.body.amount > 100` where a missing amount should pass. CEL's `&&` and `||` are as in CEL: `false && ...` is no, whatever the other side would have been.

**A set is reviewed.** An administrator proposes a set, through the page or `PUT /api/servers/{id}/policies`, and it waits. An operator with the `reviewer` or `admin` role approves or turns down exactly the set they read: the decision names its hash, so a set that was changed meanwhile is another set and is not approved by it. With two-person review on, whoever proposed a set cannot approve it. Taking every rule away is a change like any other. A set is refused when it is proposed if a condition cannot be read, names a tool the server does not have, or names an argument that a tool in its scope does not have.

**What a waiting set would hold less** is shown first, above its rules: each rule of the set in effect that it takes away, that would ask where it refuses now, or that would be about fewer tools, and each rule with another condition, with the condition in effect beside it. Whether another condition holds less is for the reader to judge.

**A waiting set is tried on the calls that come.** Until it is decided, a waiting set decides nothing. For every call it says what it would have done, and that is counted by rule and shown to the reviewer: how many calls it looked at, and how many each rule would have held, refused, or could not evaluate. Rules cannot be tried on past calls, because the audit log holds no argument values.

**On record.** A call that a rule held or refused says so in its record: `policy` with the set's hash and, for each rule, its name and `ask`, `refuse` or `unevaluated` (with `error`, `not_yes_or_no`, `limit` or `argument_gone`). A refused call has the outcome `policy_refused`. What a waiting set would have done is in `policy_shadow`, in the same form. Proposing, approving and turning down are `policy.proposed`, `policy.approved` (with the counts) and `policy.rejected`. No record, log line, metric or span holds a value of an argument or what a condition was given. The metric `kronborg_policy_outcomes_total` counts by outcome.

**When a tool changes.** A revision that changes or takes away the input of a tool that a rule is about shows the rule on its review page. If the revision goes live and a rule names an argument the tool no longer has, every call of that tool waits for a person until the rules are changed, and the server's page says so beside the rule. A rule about a tool that is no longer on the server holds nothing, which the page says too.

**When tools get other names.** A rule names a tool by its name on the server, and a rule whose tool is called otherwise holds nothing. A change of the server that gives tools other names while they stay, which is what turning the service's name in front of tool names on or off does, is therefore refused while a rule names one of them by the name it has now, in the set in effect or in the one that waits. The refusal lists the rules and the names. Change the set first so that it no longer names these tools (`*` and a condition on `tool` holds under either name), have it approved, and make the change then.

**In files.** With [config as code](config-as-code.md), a server's rules are the file `rules/<server>.yaml`. `kronborg apply` proposes what the file says as a set that waits, and never approves one.

**Cost.** Measured on a 4-core cloud machine, 50 rules add 0.07 ms to a call at the median and 0.2 ms at the 99th of 100 (`cargo test --release -p kronborg --lib fifty_rules -- --nocapture`).

**Limits.** At most 100 rules in a set, and 2,000 bytes in a condition. Rules are per server: there is no rule for all servers or for one agent. A condition sees the arguments and the tool's name, not the caller, the time or earlier calls. The gateway of 0.3 and earlier does not know rules: while replicas of both versions run, a call through an older one is not held by a rule.

## Approvals inbox

An agent that runs by itself has no person at its client to ask. On a server where an approver is asked, a call that needs a yes waits in the console under **Approvals** until an operator with the `approver` role approves or refuses it. The caller never decides about its own call.

![The inbox with four calls that wait, each with what it would do, who asked and the buttons Approve and Refuse](images/approvals.png)

**What the agent sees.** The call is answered with a result that is not an error and says that the call waits, that nothing has run, and to call the same tool again with the same arguments. Its `structuredContent` is `{"status": "waiting_for_approval", "approval_id": "apr_...", "expires_at": "..."}`. The same call, sent again:

- while nobody has decided, gets the same answer, and makes no second request;
- once it is approved, runs, and returns the tool's result;
- once it is refused, gets an error result that says an approver refused it, with the approver's note if there is one. It is not told who.

The server's **Hold the call open** (`approval_wait_seconds`, 0 to 60, 20 for a new server) keeps the first call open for that long. If the decision comes in that time, that call itself returns the result or the refusal, and the agent does not have to ask again. A held call uses no database connection, and at most 20 calls of one caller are held on a replica at a time: a further one is answered at once.

**What an approval is for.** One call: this caller, this server, this tool as it was defined when the agent called, and these exact arguments. A call that differs in any of them is a new request. An approval is good for 15 minutes and runs one call, also when ten retries arrive at once on several replicas. When the approved call comes, the gateway looks again: the tool must still be served with the same definition, the caller must still be allowed to use it, and no [pause or stop](#pause-and-stop) may hold. Otherwise nothing runs, and the agent is told to call again.

**What the approver sees.** The tool's title and name, its risk, what it does to the world in a sentence from its [declared effect](#declared-effects), the agent with its owner, the client it called through, the server and the service, and when the request ends. Then every argument on a line of its own under the name of its field, written as the [confirmation](#confirmation) writes them, so a value cannot hide part of itself or pass for a second line. Two things are held back until asked for:

- A value of a kind that the server [masks](#masking) is covered, with **Show** beside it. The box that asks "Approve this one call?" says when a value is still covered.
- In the list, a long call is shortened as in a confirmation. Such a call has no **Approve** there. The page of the one request shows every value whole, and that is where it is approved.

Operators without the `approver` role see that a call waits and the names of its arguments, and no value.

**Who may decide.**

- An operator with the `approver` role, or `admin`. One is enough, and any approver decides any request.
- Never the caller. When the person who signs in as the caller is also an operator, approving is refused with 403, and the page says why. With several issuers, the same subject at two issuers is two people.
- An operator who issued a key of the calling agent may hold that key. With [two-person review](#reviews) on, such an operator cannot approve that agent's calls (403). That holds for whoever issued the key that the call came with, whatever became of that key since, and for whoever issued a key of the agent that is active when they decide. An approval is also not used through a key that its approver issued, whenever they issued it: that call is refused, and the approval stays for a call through somebody else's key. With two-person review off there may be nobody else, so the approval is allowed, and the page, the request and the audit record mark it as given by the person who issued the key.
- A request of an agent that was removed or turned off cannot be approved (409).
- Anyone who may approve may refuse, and so may the two above.
- When two approvers decide at the same moment, the first decision stands, and the second is told whose it was (409).
- A request whose tool changed since the call, or whose arguments can no longer be read, cannot be approved (409). It can be refused, or left to expire.

**Limits, so that an agent cannot flood the inbox.** A caller has at most 20 requests open, and the next call that would need one is refused and says so. Arguments of more than 256 KiB are not put before a person, and the call is refused. A caller without an identity, on a public server, cannot ask an approver, because all such callers are one to the gateway. A request that nobody decides expires after `KRONBORG_APPROVAL_EXPIRY` seconds, one hour unless set, and the agent's next call asks anew.

**What is kept.** The arguments of a waiting call are stored sealed with the master key, so that an approver can read them. They are erased when the call has run, when it is refused and when the request expires. What stays is what the audit log has of every call: the names of the arguments and a keyed digest. Ended requests leave the inbox's table after two days.

**Stops come first.** A pause of the caller or a stop of all agent traffic ends a held call within two seconds. An approval given while the caller is stopped runs nothing until the stop is lifted, and the request's page says so. The same goes for the key: a held call ends when the key it came with is revoked, or when its agent is removed or turned off, and whatever an approver says afterwards runs nothing through that key.

**Notices.** With `KRONBORG_APPROVAL_WEBHOOK_URL` set, the gateway sends one request to that address when a call starts to wait. It carries the request's id and a link to its page, the agent, the server, the service, the tool with its title, the risk, the effect, and the two times, and never a value of an argument. In the format `generic` it is signed: the header `X-Kronborg-Signature` is `sha256=` and the HMAC-SHA256, in hex, of the header `X-Kronborg-Timestamp`, a dot and the body, keyed with `KRONBORG_APPROVAL_WEBHOOK_SECRET`. Check both, and refuse a timestamp that is old. The format `slack` sends one line of text to a Slack incoming webhook, which has no signature. A notice is tried four times within a quarter of a minute. A receiver that fails, hangs or is refused by the [network rules](configuration.md) changes nothing for the call: it waits in the inbox all the same. `kronborg_approval_notices_total` counts what was sent, what failed and what was refused. The console's **Notifications** page, under Settings, says whether notices are sent, to which host and in which format, and whether the network rules let the gateway call that address. An administrator can send a test notice from there and read what the receiver answered. The page never shows the address itself, which can be a secret.

**On record.** Every step is in the [audit log](#audit-log) and in the agent's [run](#runs): the call that asked (`approval_requested`), each call that found the request still open (`waiting_for_approval`), the decision with the approver, the note and whether they had issued a key (`approval.approve`, `approval.refuse`), the expiry (`approval.expire`), and the call that ran, which names the request and the approver under `detail.approval`. A decision and its record are stored in one transaction, and so is an expiry, so no call runs on an approval that the log does not have. A decision that cannot be written that way is answered with 503, and is not made later. Metrics: `kronborg_approvals_total` by `event`, `kronborg_approvals_waiting` and `kronborg_approvals_held`.

What to know:

- The gateway knows who issued a key, not who holds it now. Someone who was given an agent's key by the person who issued it is not held back from approving that agent's calls. Keep the people who run agents and the people with the `approver` role apart.
- An approver decides on what the gateway shows: the call as the agent sent it, and what the API declares about the operation. The API is not asked what the call would do.
- There is one inbox. Requests are not routed to a team, and a request does not need more than one yes.
- A replica that still runs 0.1 knows nothing of the inbox. On a server set to `inbox` it asks the client, as 0.1 does. Finish the upgrade before you choose `inbox`.

## Undo

An agent cancels the wrong order. Where the API says that the call can be undone, an approver takes it back from the agent's run, with the call's own arguments, without asking the agent for anything.

**Off until you turn it on.** Undoing a call needs its arguments, and the gateway keeps no argument value unless a server is told to: **Keep arguments for undo** on the server's page (`keep_for_undo`), off for every server, new ones and those from before this version. With it on, when a call runs and the tool's [declared effect](#declared-effects) is in force and names an undo that is a tool on the same server, the gateway stores the call's arguments:

- encrypted with the master key, in the database, up to 256 KiB a call. A larger call is not kept and cannot be undone from here
- for as long as the API says the call can be undone (`undo.within`), 7 days where it names no time, and never more than 30 days
- up to a limit for each server, **Keep at most** (`undo_keep_mib`, 256 MiB, which is also the most). At the limit calls run as before, keep nothing and cannot be undone from here. The server's page says how much is kept, from how many calls and since when, and says so when the limit is reached
- erased when that time is over, when the call is undone, and the moment the setting is turned off or the server is deleted. A replica that starts erases what ran out while none was up

Only an operator with the `approver` role can read them, on the page of that one call. They are in no log, no audit record, no notice and no trace. The API's answers are not kept. A call that the API refused, a preview and a call that cannot be undone leave nothing.

**Taking a call back.** On the run's page, and on the list of an agent's calls outside any run, such a call says **undo it** to an approver. The page behind it shows the call's arguments, what undoing does in words, and exactly what will be sent to the API. Values of a kind that the server masks are covered until you ask for them.

- Where the API restores (`"by": "restore"`), the page says "Restores", and the button is **Undo the call**.
- Where the API compensates (`"by": "compensate"`), the page says "Makes good, a trace remains", and the button is **Run the compensation**. The earlier state does not come back: a refund follows a charge, and both stay on the books.

The undo tool gets the parameters it requires, with the call's value where the call had one of the same name that fits. Nobody can change those, also not with a request of their own to the API. A value of the call that the undo tool allows and does not require, a note for example, is not sent by itself: the page lists it, and it goes along only if the approver ticks it. What the undo tool requires and the call did not have, such as the number of an order that the call created, the approver types. It is usually in the API's answer, which the gateway does not keep, so look it up in the API. The body of the call is never passed on as the body of the undo.

**Whose call it is.** The undo is the approver's call and not the agent's. The agent's access rule, quota, budget and pause do not apply to it, and it runs while [all agent traffic is stopped](#pause-and-stop), which is when it is needed. What protects the API does apply: the undo tool has to be approved and served on that server today, its arguments are checked against its schema, the API is called with the service's credential through the same egress rules, and the answer you are shown is masked like any result. Seeing the exact call and pressing the button is the confirmation. No second person is asked.

**Once.** A call is undone once. Of several approvers who press at the same moment, on any replica, one call reaches the API and the others are told that somebody else was first. What happens then depends on the API's answer:

| The API | The page says | Then |
|---|---|---|
| answers with success | The API took the call back | The arguments are erased. Nothing more can be sent |
| refuses, with a status from 400 to 499 | The API refused, with its answer | The gateway takes every such status as "nothing changed", and you can try again. If your API can change something and still answer so, look at the API first |
| fails with 500 or above, answers too late or cannot be reached | The end is not known | The API may have acted. The gateway sends nothing again until a person ticks that they looked at the API and the undo did not take effect |

A replica that stops while an undo is at the API leaves it without an end. After eleven minutes, which is longer than any API is given to answer, that counts as an end that is not known.

**When it is not offered.** The page says why: the time is over, the arguments were erased, the server is turned off, the tool changed since the call or is withheld after a [change at the source](#when-a-source-changes), the tool no longer declares this undo or a reviewer no longer accepts the declaration, or the undo tool is not served on that server any more. It is never offered for a call on a service whose API sees [each caller as themselves](upstream-identity.md): nothing is kept of such a call, because the gateway could only take it back as somebody else.

**On record.** The start (`undo.start`) and the end (`undo.end`, with the outcome `ok`, `refused`, `not_sent` or `unknown`) are in the [audit log](#audit-log) under the approver's name, with the call they belong to, the names of the arguments, a keyed digest of them and the API's status. The start is stored in the same transaction that takes the call, before anything is sent. The run's page says who undid the call. An undo is not a step of the agent's run and does not count in its totals.

What to know:

- An undo does what the API's undo operation does. The gateway does not check afterwards that the state is as before.
- A declared undo counts only once a reviewer has accepted what the API says about the operation, as for every declared effect.
- Calls made by operators are not kept, so an undo cannot itself be undone from here.
- The limit on what a server keeps is counted by each replica for itself, so calls that arrive at the same moment can pass it by their own size.
- A replica that still runs 0.1 keeps nothing and offers nothing, and a server that it writes back loses the setting, which erases what was kept. Finish the upgrade before you turn the setting on.

## Limits

- **Per server:** calls per minute for each caller. The limit holds for any 60 seconds, not for each minute of the clock, so a caller cannot spend one allowance at the end of a minute and another at the start of the next. Time is counted in whole seconds. Only calls that were let through count, and a refused caller is told in how many seconds a call fits again.
- **Per agent:** calls per UTC day, across all servers.

With PostgreSQL, replicas share both counts, and the time a call is counted at is the database's, so replicas whose clocks differ count as one. If the database is unreachable, each replica counts calls per minute by itself and starts from nothing: for that time a caller can have one allowance from each replica, also a caller that had just used its own. Calls that depend on a daily quota are refused.

## Pause and stop

Three controls stop calls at once, without touching keys, rules or revisions. Each needs a reason. The reason goes into the audit log and is never shown to the caller.

| Control | What it stops | Who may | Who may lift it |
|---|---|---|---|
| Pause an agent | Every request made with that agent's keys, on every MCP server and every model route | `approver` or `admin` | `admin` |
| Pause a person | Every request made with that person's tokens, on every MCP server and every model route | `approver` or `admin` | `admin` |
| Stop all agent traffic | Every request to every MCP server and every model route, whether it comes with a key, with a token or with neither | `approver` or `admin`, after typing `stop everything` | `admin` |

In the console, **Pause…** stands beside each agent on the Overview and under **Agents**. **Pause a person…** is under **Agents** once an issuer is set up. **Stop all agents…** is at the top of both pages. While everything is stopped, a red banner on every page says who stopped it, when and why. Operators, the console and the management API keep working throughout.

![The Agents page with one agent paused and all agent traffic stopped](images/agents.png)

**What a stopped caller gets.** A tool call is answered with a tool error: "An operator paused this agent.", or "An operator stopped all agent traffic on this gateway." Every other request, such as asking for the list of tools, gets the same words as an error with the code `-32030`. So a paused agent sees an error and never an empty list. The caller learns nothing else: not the reason, and not whether the tool it asked for exists.

**What the log holds.** A refused call is recorded with the outcome `paused`. An agent is often paused because it runs wild, and it keeps calling, so the log does not take one record for each refusal without end. On each replica, the first ten refused calls of a caller on a server in a minute get a record each. The rest of that minute are one record with `sum: true` and their number in `calls`, written when the minute is over. The metric `kronborg_tool_calls_total` with `outcome="paused"` counts every one.

**How fast.** The replica that takes the stop holds it before it answers the operator. The other replicas ask the database twice a second. A call that starts more than two seconds after a stop was acknowledged is refused on every replica that reaches the database. A replica that does not reach the database cannot learn of a stop. It goes on with the configuration it has for `KRONBORG_MAX_CONFIG_AGE` seconds, 60 unless you change it, then refuses all agent traffic and reports not ready until it has read the database again. On such a replica a stop therefore holds after that time at the latest, and not after two seconds. [Deployment](deployment.md#when-things-fail) says what this means for an outage of the database.

**Work that is already running.**

- A call that is at an upstream API when the stop arrives cannot be recalled. The upstream may have acted on it, or may yet. The gateway stops waiting for it, does not pass its answer on, and records the call as `paused` with `sent: true`. The dialogs that pause and stop say how many such calls there are at that moment, and the audit record of the stop keeps the number.
- A [confirmation](#confirmation) that a person gave before the stop cannot be used while it holds.
- A stream that a client holds open to hear about changes is closed.
- All three controls cover [model routes](models.md) as well. A new request to a model is refused, and an answer that is streaming is ended with an error event that says why.

**How long.** A stop holds until an administrator lifts it. It is stored in the database, it is read before a starting gateway serves its first request, and a replica that loses the database afterwards keeps it. Pausing what is already paused changes nothing: the first operator, time and reason stay on record. Removing an agent ends its pause, because its keys are gone with it.

**A pause is not a revocation.** The keys stay valid, and the agent works again the moment it is resumed. To end a key for good, revoke it. An agent also has an older switch, `disabled`, which refuses its keys as if they were unknown and keeps no record of who set it or why. The console shows that switch only on an agent that has it set, so that it can be cleared. Use a pause in its place.

**The record.** `agent.pause`, `agent.resume`, `user.pause`, `user.resume`, `gateway.stop` and `gateway.resume` are audit records with the operator, the time and the reason. A resume also records who had stopped it, when and why. The record of a resume is written before the stop is lifted. If the log cannot be written, the answer is 503 and the stop stays, so nobody runs again without a record of who allowed it.

Nothing pauses an agent by itself yet. These are controls for a person.

## Masking

Each server chooses which kinds of data are masked in responses: **credentials**, **payment and bank details**, **personal details**. The first two are on by default. Masking looks at field names and at known formats such as card numbers, API keys and email addresses. It covers everything a model reads from a result: text, structured content, the names of fields where a name is itself data, links and embedded resources, and the text of an error that quotes the upstream. A card number is also found where it is a bare number and not text, however the number is written, and text that is itself JSON is masked field by field wherever it stands. In an image or a sound, only the encoded bytes are left as they are. Two things it does not find: a card number written with an exponent, such as `4.111111111111111e15`, in the middle of ordinary prose, and a field name such as `password` in text that is JSON only in part, for example JSON after a prefix or several JSON documents line by line. Known formats are still found in such text. One thing it leaves on purpose: digits inside a UUID, such as the id of a user or of a record, are not read as a card number, because about one UUID in ten thousand has digits that pass a card number's check digit by chance. Masking is not a substitute for an API that returns less.

## Audit log

Every tool call and every change is recorded: who, what, the [digest](#definition-digests) of the definition the agent had read, the effect class in force, the outcome and the time taken. For arguments, the log keeps names and a keyed digest, never values.

Each record's signature covers the record before it, keyed by the master key. Editing, removing or inserting a record breaks the chain, which **Verify the chains** reports. Each process writes its own chain, and a new chain records where the others ended. Someone who can write to the database could still cut off the end of the newest chain. The process log carries every record as well, in a line with the target `audit` that has all of its fields and its signature, so ship that log elsewhere if this matters to you.

A call starts only when the log has room for its record. With `KRONBORG_AUDIT_SYNC=true`, its result is also held back until the record is committed.

### How long records are kept

Unless you say otherwise the gateway keeps every record, and the table grows. With `KRONBORG_AUDIT_RETENTION_DAYS` set, records older than that many days are removed, about once an hour, by one replica at a time.

- **What goes.** Always the oldest part of a chain, up to the first record that is not yet old enough. Nothing is taken out of the middle.
- **What stands in its place.** A checkpoint: how many records the chain had up to there, the signature of the last one, which the next record is chained to, and its time, signed with the same key. **Verify the chains** starts from the checkpoint, and says for each chain how many records were removed, through which time and when. A record changed or removed after the checkpoint is found as before. A checkpoint that was changed is found by its signature, one that was taken away by the records that then have nothing before them, and an earlier one put back in its place by the records that are missing after it.
- **Checked before it goes.** The part to be removed is verified first. If a record in it was changed, nothing of that chain is removed: a checkpoint would sign the change away. The chain then stays whole, **Verify the chains** reports the record, the process log has an error line, and `kronborg_audit_removals_total{result="refused"}` counts it. `result="removed"` counts the records that went.
- **On record.** Each removal is a record itself, `audit.remove` by `gateway`: the chain, the number of the last record removed, its signature and time, how many went, and the limit that applied. Nothing else is in it. While that record is kept, it also gives away a checkpoint of a chain that has no records left.
- **What holds it back.** Some records are still read. Removal stops before the records of a call that an approver can still [take back](#undo), of a request that still waits in the [inbox](#approvals-inbox), and of the issue of an agent's key from before 0.2, which does not itself say who issued it: two-person review reads that from the log. Once the undo's time is over, the request is decided or the key is replaced, they go with the rest.
- **What goes with the records.** [Runs](#runs), who approved a call and what was undone are read from the log. A run older than the limit is gone from the console too.
- **If you need them longer.** Nothing is exported before it is removed. The process log carries every record, so keep that log for as long as you need the records. How long that is for you is not something this document can say.
- **At size.** A million records of one chain were written, verified and removed in one pass, with new records written all the while, on a machine with four cores and the database beside the gateway. On PostgreSQL 16 verifying the million took 11 seconds and removing them 12. A record written during the removal was stored within 2 ms half of the time, within 27 ms 99 times in 100, and the slowest took 61 ms. On SQLite verifying took 26 seconds and removing 24, with 3 ms, 45 ms and 137 ms. Afterwards the log verified from its checkpoint in under a tenth of a second. The table was as large right after the removal as before it, 340 MiB on PostgreSQL and 375 MiB on SQLite: the room is the database's to use again, and whether it goes back to the disk is up to the database's own upkeep, which was not run. These are the numbers of one run on one machine, with small records and one replica. Yours will differ. The run is the test `at_size_old_records_go_while_new_ones_are_written` in `crates/server/tests/retention.rs`.
- **What it does not change.** Someone who can write to the database can still cut off the end of the newest chains: what a replica wrote after the last start of another one. And every replica has to run a version that knows checkpoints. An earlier one reports the removed records as missing or gone.

## The Overview

The console opens with four answers, so that nobody has to go looking for them:

- **Waiting for a person.** The calls that wait for an approver, and the changes of an API that wait for a reviewer. Each links to where it is decided.
- **Active agents.** How many of the agents called a tool or a model in the last 24 hours, and the five that called most. A paused agent that keeps calling is marked.
- **Stopped by the gateway.** What the gateway itself ended in the last 24 hours, so that nothing of it ran at an API or a model, by reason: the agent was paused, a rule does not allow it, a person said no, it is held for a person to decide, a rate limit or a quota, the budget of the day, a check of the gateway, or a limit that could not be checked. Each reason links to the audit log with exactly those records. [The API](api.md#shapes) lists the outcomes behind each reason.
- **Cost today.** The tokens of the UTC day over all agents, in money where the models have prices, and when the day starts again.

Under them, the steps to set a gateway up stay until each is done: a service, a live revision, an MCP server, an agent with a key, and, for models, a provider and a route. The steps for models can be set aside with **Not now**.

The figures are counted from the audit log when the page opens, and again every 30 seconds while it is open. With 100,000 records in one day that takes about a third of a second on SQLite and less on PostgreSQL. SQLite has one connection, which the page holds for that long, so a gateway that busy belongs on PostgreSQL.

## Runs

A run is what one agent did in one piece of work: its requests to models, its tool calls, the decisions on what it asked for, and the pauses and stops that fell into it, in the order they happened. The console shows them under **Runs**, with how long each step took, its outcome, its risk and declared effect, its tokens and who approved.

![One run on one page: model calls, tool calls, a refund that waited, who approved it, and the moment the agent was paused](images/run.png)

An agent makes a run in one of two ways:

- It sends the header `X-Kronborg-Run` with a name of its own on every request of that work, to MCP servers and to model routes alike: `X-Kronborg-Run: refund-1002`. A name is at most 64 letters, digits and dashes. Anything else is not a name, and the request is served and belongs to no run.
- It traces its work. Requests that carry the same trace in `traceparent` (for a tool call also in `_meta.traceparent`) are one run. When a request carries both, the name counts.

A call with neither gets a trace of its own from the gateway. Such calls are listed by agent and time under **Calls outside any run**, and are not shown as a run.

What to know:

- A run belongs to the caller that made it. Two agents that send the same name have two runs, and no agent can put a call into another agent's run.
- Nothing new is stored for a run. It is read from the [audit log](#audit-log), from the records of every replica, ordered by the time each call ended and then by replica. Two calls that ended in the same millisecond on two replicas can appear in either order.
- A run shows the names of arguments and never values, and nothing of a prompt or an answer, because none of that is recorded.
- The `auditor` and the `approver` role open runs. A publisher and a reviewer cannot. An approver still cannot open the audit log: a run shows the fields named above and nothing else of a record, so no signatures, digests or changes to the configuration.
- A pause or a stop appears in a run when it concerned that agent and fell between the run's first and last call. A decision on a request for approval appears whenever it was made.
- A call that carries both a name and a trace is in the named run alone, not on the trace's page.
- One page shows the first 2,000 calls of a run as steps and says so when there are more. Its numbers (calls, tokens, cost, how long it lasted) are of the whole run, up to 50,000 calls, and beyond that the page says that they are of the first 50,000. The list of runs is made from the newest 3,000 calls.
- With 100,000 audit records the list and a run page answered in under 250 ms on SQLite and PostgreSQL ([benchmarks](benchmarks.md)). A run page reads the records of its agent, so it slows down as one agent's records grow into the millions.

## Search mode

A server can present its tools as a **full list** or through **search**. In search mode agents get `search_tools` and `call_tool`, whatever the catalog's size. All rules apply in the same way: search shows only tools the caller may use, and calls are checked, confirmed and logged under the real tool's name. A search is a call too. It counts against the server's rate limit, and the audit log records it under `search_tools` with the names of its arguments and how many tools were searched and found.

Use search when the list is more than a few dozen tools. Below that, a full list lets the model choose better.
