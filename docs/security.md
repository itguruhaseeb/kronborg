# Security

To report a vulnerability, see [SECURITY.md](../SECURITY.md).

## Threat model

| Threat | Protection |
|---|---|
| An API definition or upstream MCP server slips instructions to the model into tool text | Changed text waits for review. Known patterns are flagged and start switched off |
| A definition changes after approval | Agents keep the approved version. Approval covers a hash of the exact content |
| A definition points approved tools, and their credential, at another host | The address is part of what is approved. A credential works only for the host it was stored for |
| A publisher swaps the credential under approved tools for one that may do more | With two-person review, only an administrator replaces the credential of a service that is live. Every change and every refused attempt is in the audit log |
| A manipulated model tries something destructive | Risk limits per caller, and confirmation by a person for each call |
| A caller probes for tools they may not use | Forbidden and missing tools give the same answer |
| The gateway is used to reach internal systems (SSRF) | Private addresses are refused unless allowed, checked after name resolution. Link-local and cloud metadata addresses are always refused. Redirects are not followed |
| A token for another service is replayed | The audience must match. The caller's token is never sent upstream |
| Secrets leak through responses to the model | Masking by field name and format |
| Someone with database access reads credentials | AES-256-GCM, with the key outside the database |
| Someone edits the audit log | Keyed hash chain |
| A web page makes the operator's browser act | Origin checks, `SameSite=Strict` cookie and a required header |
| An upstream sends huge or endless responses | Size and time limits, and a pause after repeated failures |

## What it does not protect against

- **The host or the master key.** Whoever has both the key and the database has everything.
- **A malicious administrator.** Administrators can change rules. Two-person review and the audit log limit and expose this, not prevent it.
- **A malicious client.** It can confirm its own calls. Use access rules for callers you do not trust.
- **Data in ordinary responses.** A tool result can itself contain instructions for the model. The gateway masks sensitive values in results but does not judge their text.
- **Mistakes in review.** Risk classification and findings are aids.

## Hardening checklist

- [ ] TLS in front of the gateway, and `KRONBORG_PUBLIC_URL` with `https://`
- [ ] Master key in a secret manager, backed up apart from the database
- [ ] Bootstrap token revoked after you create named operators
- [ ] `KRONBORG_TWO_PERSON_REVIEW=true`
- [ ] `KRONBORG_EGRESS_ALLOW` as narrow as possible
- [ ] Upstream credentials with the least access that the approved tools need
- [ ] Process logs shipped off the machine
- [ ] Alerts from [Deployment](deployment.md#monitoring)

## Known limits

Version 0.1 does not have:

- Single sign-on in the console. It accepts a token in its form instead.
- Per-user access to upstream APIs. All callers of a service share its credential, so the API's own log shows the gateway. Token exchange (RFC 8693) is the likely way to add it.
- MCP resources, prompts, completion, logging and progress. Requests from an upstream MCP server to the client, such as elicitation, are not relayed.
- GraphQL, gRPC and multipart uploads.
- OpenTelemetry export. It has Prometheus metrics, logs and trace propagation.
- Master key rotation, and retention for the audit log.
- An independent security audit.

Rate limits use fixed windows, so a caller can briefly reach twice the limit across a boundary. All callers of a public server without a credential share one limit.
