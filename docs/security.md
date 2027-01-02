# Security

To report a vulnerability, see [SECURITY.md](../SECURITY.md).

## Threat model

| Threat | Protection |
|---|---|
| An API definition or upstream MCP server slips instructions to the model into tool text | Changed text waits for review. Known patterns are flagged and start switched off |
| A definition changes after approval | Agents keep the approved version. Approval covers a hash of the exact content |
| A definition points approved tools, and their credential, at another host | The address is part of what is approved. A credential works only for the host it was stored for |
| A publisher swaps the credential under approved tools for one that may do more | With two-person review, only an administrator changes the credential of a service that is live. Every change and every refused attempt is in the audit log |
| Someone puts a credential of their choice on a revision that waits, and approves it | The credential is part of what an approval names, and with two-person review whoever set it last cannot approve, administrators included |
| A publisher changes the credential while a reviewer is looking at a revision, so that what is approved is not what goes live | The reviewer is shown the credential, and the approval names its version. Any store, replace or remove since the page was read makes the approval fail, also one at the same moment |
| A manipulated model tries something destructive | Risk limits per caller, and confirmation by a person for each call |
| A caller probes for tools they may not use | Forbidden and missing tools give the same answer |
| An agent misbehaves, or its key has leaked | An operator [pauses it or stops all agent traffic](governance.md#pause-and-stop). It holds within two seconds on every replica that reaches the database, and a replica that does not reach it stops serving agents after a minute |
| The gateway is used to reach internal systems (SSRF) | Private addresses are refused unless allowed, checked after name resolution. Link-local and cloud metadata addresses are always refused. Redirects are not followed |
| A token for another service is replayed | The audience must match. The caller's token is never sent upstream |
| Secrets leak through responses to the model | Masking by field name and format |
| Someone with database access reads credentials | AES-256-GCM, with the key outside the database |
| Someone edits the audit log | Keyed hash chain |
| A web page makes the operator's browser act | Origin checks, `SameSite=Strict` cookie and a required header |
| An upstream sends huge or endless responses | Size and time limits, and a pause after repeated failures |

## What it does not protect against

- **The host or the master key.** Whoever has both the key and the database has everything.
- **A malicious administrator.** Administrators can change rules. Two-person review and the audit log limit and expose this, not prevent it. An administrator can also create a second operator and act as that one, for example to approve a revision they submitted themselves, or a call of an agent whose key they issued. Creating the operator and the approval are both in the audit log. Where that matters, let operators sign in through your identity provider and keep the number of administrators small.
- **A malicious client.** It can confirm its own calls. Use access rules for callers you do not trust.
- **Data in ordinary responses.** A tool result can itself contain instructions for the model. The gateway masks sensitive values in results but does not judge their text.
- **Mistakes in review.** Risk classification and findings are aids.
- **A call that has already left.** A pause or a stop refuses what comes after it. A call that is at an upstream API at that moment cannot be recalled, and the upstream may complete it.

## Hardening checklist

- [ ] TLS in front of the gateway, and `KRONBORG_PUBLIC_URL` with `https://`
- [ ] Master key in a secret manager, backed up apart from the database
- [ ] Bootstrap token revoked after you create named operators
- [ ] `KRONBORG_TWO_PERSON_REVIEW=true`
- [ ] `KRONBORG_EGRESS_ALLOW` as narrow as possible
- [ ] Upstream credentials with the least access that the approved tools need
- [ ] Process logs shipped off the machine
- [ ] Alerts from [Deployment](deployment.md#monitoring)
- [ ] More than one person with the `approver` or `admin` role, so that someone can pause an agent at any hour, and each agent with an owner on record

## Known limits

Version 0.2 does not have:

- Per-user access to an upstream MCP server. An HTTP API can see [each caller as themselves](upstream-identity.md); an upstream MCP server is called with the service's credential, for every caller.
- MCP resources, prompts, completion, logging and progress. Requests from an upstream MCP server to the client, such as elicitation, are not relayed.
- GraphQL, gRPC and multipart uploads.
- OpenTelemetry metrics and logs, and traces over gRPC. Spans go out as OTLP over HTTP, see [deployment](deployment.md#traces). Metrics are Prometheus.
- Master key rotation.
- An export of audit records before they are removed. [Retention](governance.md#how-long-records-are-kept) removes records past a limit you set and leaves a signed checkpoint, and the process log is the copy to keep.
- Automatic pausing. An agent is paused by a person. Nothing pauses one because of what it does.
- Routing of approvals. There is one [inbox](governance.md#approvals-inbox): any approver decides any request, one yes is enough, and notices go to one webhook. The gateway knows who issued an agent's key and not who holds it now, so it cannot stop an approver who was handed a key from approving that agent's calls.
- Undo for everything. An approver can [take a call back](governance.md#undo) only where the API declares an undo, a reviewer accepted it, and the server was set to keep arguments before the call. Those arguments are then in the database, encrypted with the master key, for up to 30 days: whoever has the database and the master key can read them, and an approver can read them in the console.
- An independent security audit.

Model routes were tested against a mock provider only, and have [limits of their own](models.md#limits).

All callers of a public server without a credential share one limit.

## Security releases

What a security release fixed is written up here once the fixed version is published. Only the latest release gets fixes, so the advice is always to upgrade.

### 0.1.2, 1 January 2027

Fixes the rest of what the review behind 0.1.1 found in versions 0.1.0 and 0.1.1: gaps in masking, in telling people apart when several issuers are trusted, in tool names, in two-person review and in the record. The project's own review found them, not a report from outside, and we know of no case where any was used. It does not make the gateway complete: the limits that remain are under [What it does not protect against](#what-it-does-not-protect-against) and [Known limits](#known-limits). If you run 0.1.0 or 0.1.1, upgrade. Nothing has to be run, and [the changelog](../CHANGELOG.md) says what changes for a deployment with several issuers or with two-person review.

| In 0.1.0 and 0.1.1 | Since 0.1.2 |
|---|---|
| **Masking.** What a server was set to mask could reach the model through parts of an answer that the masking did not read: the text of an error that quotes the upstream, a link or an embedded resource, the name of a field where a name is itself data, and a card number written as a bare number. | Masking reads these parts of an answer as well: error text, links and embedded resources, names of fields, every field of a content block, text that is itself JSON, and card numbers that are numbers, however the number is written. It does not read the encoded bytes of an image or a sound, so what is written in a picture passes. It also misses a card number written with an exponent in the middle of prose, and a field name such as `password` in text that is JSON only in part. [Masking](governance.md#masking) has the whole list. |
| **Several issuers.** With more than one issuer trusted for sign-in, a person or a group from one issuer passed a rule written for the same name from another. Both also shared one name in the audit log and one rate limit, and the groups of any issuer could give operator roles. | With several issuers a name says which issuer it is from, as in `user:https://login.example.com#alice`, in rules, limits, reviews and the audit log. A rule that names no issuer then matches nobody, and the console marks it. Operator roles come from the groups of one issuer, named with `KRONBORG_OIDC_OPERATOR_ISSUER`. With one issuer nothing changes. |
| **Tool names.** Two services on one server could arrive at the same tool name, as `admin_users` of `crm` and `users` of `crm-admin` do. One took the place of the other without a notice, so a name on a reviewed list could lead to another operation. | Saving such a server, or approving a revision that would bring such a pair to a server, is refused, and the answer names both tools. A pair that is already stored is offered under neither name and listed for the server. |
| **Two-person review and the credential.** With two-person review on, a publisher could replace or remove the credential that the calls of a live service carry, alone. | Only an administrator changes the credential of a service that has a live revision. A refused attempt is an audit record too, as every change already was, and the service page says who last changed the credential and when. |
| **Two-person review and MCP servers.** Of several people who had submitted a revision with an MCP server's address, only the first counted as an author of what that server listed later. | Everyone who submitted a revision with that address counts, and so does whoever points a service back to an address it had before. |
| **Search mode.** A search for tools did not count against the server's rate limit and left no record, though the documents said that every tool call is recorded. | A search is a call. It is limited, and recorded under `search_tools` without the words that were searched for. |
| **Reading the audit log.** Read page by page through the API, records that shared a time with the last record of a page could be left out of the answer. The log itself lost nothing. | A page never ends between records of the same time. |
| **The process log.** The line that the process log carries for each audit record left out its detail and its time, so a shipped log could not stand in for the table, as the documents said it could. | The line has every field of the record. |
| **Sign-in while an issuer is away.** While an issuer did not answer, anyone sending tokens with unknown key ids could hold up every caller who signs in with OAuth, by seconds each time. | An issuer that does not answer holds up nobody who signs in elsewhere. Its keys are kept for an hour and read again at most every 30 seconds. |
| **Allowed origins.** `KRONBORG_ALLOWED_ORIGINS` had no effect in browsers: the request a browser sends first was refused. | Pages from the origins listed there, and no others, get the answers a browser asks for at MCP endpoints. The management API gives none. |

If a server of yours masked data under 0.1.0 or 0.1.1, values of the kinds it named may have reached the model, and with it the model's provider, through the parts in the first row. The audit log cannot say which calls: it holds the names of arguments and never a value from an answer. Treat a credential that one of your APIs can return in an error, a link or a field name as seen, and replace it.

If you use two-person review, look through the audit log for records of the action `service.credential`: each is one change of a credential, with the person and the service, in those versions too. A change to a service that was live, by someone who is not an administrator, is one to ask about. The record does not hold the credential, so where you are in doubt, store the one you expect again.

If you trusted more than one issuer under 0.1.0 or 0.1.1, look through the audit log for calls by `user:` names that exist at both issuers: the log of those versions cannot say which of the two people called. After the upgrade, rewrite the rules for users and groups in the long form, as the changelog describes. Until then they match nobody.

If two of your services share a tool name on a server, the server's page names the pair after the upgrade. Before it, calls to that name went to one of the two operations, and the audit record of each call says to which service, under its target.

### 0.1.1, 1 January 2027

Fixes four ways in which version 0.1.0 let a person's decision be avoided or misled, and two smaller gaps. A review that the project runs on its own work found them, not a report from outside. We know of no case where any was used. If you run 0.1.0, upgrade: there is nothing to run, and [the changelog](../CHANGELOG.md) says what the first start does with a 0.1.0 database.

| In 0.1.0 | Since 0.1.1 |
|---|---|
| **Confirmation.** The question for a person showed a long or large call shortened and did not say so. A person could confirm a call without having seen all of its arguments, and text in an argument could imitate the lines of the question. | Every argument is on a line of its own under the name of its field, with control and invisible characters written out. When a call is too large to show whole, the first line says so and the question names what is shortened or left out. |
| **Declared previews.** A definition could declare a preview form of an operation with `x-effect`, and calls in that form were then not confirmed, though no reviewer had accepted the preview. | A preview counts only after a reviewer accepted it by name. Until then a call in preview form is confirmed like any other. |
| **Two-person review.** Whoever chose the address that a definition is read from, or the address of an MCP server, was not counted as an author of what was read there. One person could point a service at content of their own and approve it. | Whoever chose the address, and whoever asked for the check that found a change, count as authors and cannot approve it. |
| **Quarantine.** With quarantine on, changed tools came back into service when someone uploaded, approved or rejected another definition, without a reviewer having decided about the change. | Quarantine ends only when a reviewer decides about the change at the source. While tools are withheld, the setting cannot be switched off and the source cannot be pointed elsewhere. |
| A live MCP server was not checked for changes while a revision with another address waited for review. | The check always compares the source with the live revision at its address. |
| Some kinds of invisible text in descriptions were not reported. | Variation selectors, filler and blank characters and further format marks are found. |

If you relied on two-person review under 0.1.0, look in the audit log for the three ways in which one person could choose an address and later approve what a check found there:

- a `service.create` record that registered a service with a source address,
- a `service.update` record that changed a source address,
- a `revision.create` record that submitted a revision with the address of an MCP server,

each followed by a `revision.approve` record by the same person, for a revision of that service that a check raised (its origin is `drift`). Such a pair is what the rule should have refused.
