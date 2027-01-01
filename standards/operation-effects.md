# Operation Effects

**An OpenAPI extension that says what an operation does: `x-effect`**

| | |
|-|-|
| Version | 0.1 (draft) |
| Date | December 2026 |
| Author and editor | Haseeb Mohammed Afsar ([ORCID 0009-0000-4038-1272](https://orcid.org/0009-0000-4038-1272)) |
| Status | Public draft for comment, published on 25 December 2026, with a reference implementation and test vectors. Anything here can still change before 1.0. [How it changes](PROCESS.md). |
| Reference implementation | [`crates/compiler/src/effect.rs`](../crates/compiler/src/effect.rs) (Rust), [`reference/effects.py`](reference/effects.py) (Python) |
| Test vectors | [`vectors/effects.json`](vectors/effects.json) |
| Schema | [`schemas/x-effect.schema.json`](schemas/x-effect.schema.json) |
| Licence | Text: CC BY 4.0. Schema, vectors and reference code: Apache-2.0. |
| Comments | [Open an issue](https://github.com/itguruhaseeb/kronborg/issues/new?template=standard.yml) |

The words MUST, MUST NOT, SHOULD, SHOULD NOT and MAY are used as in BCP 14 (RFC 2119, RFC 8174) when they appear in capitals.

## Abstract

An API description says how to call an operation. It does not say what the call does. People get that from the prose. Software that calls APIs for people, such as an AI agent or the gateway in front of it, has to guess from the HTTP method and the operation's name.

This document defines `x-effect`, a small declaration on an OpenAPI operation. It states whether the operation changes anything, whether that change can be taken back and by which operation, and whether anything leaves the API, such as money, a message or a shipment. From the declaration, a consumer derives one of four effect classes, and the hints that the Model Context Protocol and other systems already use. The document also sets three rules for how far a consumer may rely on a declaration, because a declaration is written by the party it describes.

## 1. The problem

A person who is about to click "Delete" knows three things without thinking: that something will change, whether it can be brought back, and whether anyone else will notice. An agent that is about to call `POST /orders/1001/refund` knows none of them. That is the information every approval decision needs: can this call run without asking a person, and what happens if it was a mistake?

What exists today falls short in the same few ways.

**The HTTP method.** RFC 9110 defines safe and idempotent methods. That helps for `GET` and `DELETE`. It says nothing about `POST`, which is where searches, refunds, messages and bulk jobs all live. It also has no notion of undo.

**MCP tool annotations.** The Model Context Protocol gives a tool four optional booleans: `readOnlyHint`, `destructiveHint`, `idempotentHint` and `openWorldHint`. The protocol calls them hints and tells clients to treat them as untrusted unless the server is trusted. Three measurements from 2026 show how that works out:

- The annotations are often missing. A random draw from the MCP registry measured how often servers leave them out [Afsar 2026].
- They cannot express an effect that can be made good but not erased, such as a refund after a charge. A study of 536 tools on 20 servers found that a mapping from the hints disagrees with a five-level reversibility classification for 118 of 481 comparable tools [Waghmare and Sufi 2026].
- Nobody is reliably asking. An estimated 90% of destructive tools have no confirmation on the server side, and 32 of 41 hosts and SDKs have no approval step by default. The obvious fix, "ask unless the tool is annotated as safe", would cut unapproved destructive calls to 5.4% of pairs and raise the share of harmless tools that prompt from 32.5% to 82.6% [Yao et al. 2026].

The last number is the cost of coarse information. With one bit per tool, a host either asks too rarely or asks so often that people stop reading the prompt.

**Vendor extensions.** `x-openai-isConsequential` is one boolean. Other vendors have built their own keys. Cloudflare's API description puts `x-forge-require-confirmation` on 289 of its 4,159 operations, 215 of them deletions. Its value is a sentence for a person, such as "Are you sure? This action cannot be undone." [Cloudflare]. Sentry's marks 24 of its 295 operations with `x-sentry-idempotent` [Sentry]. These show that API owners already want to say this. Each key covers one part of the question for one vendor's tools, and a program cannot learn from a sentence whether the effect can be taken back, or by which operation. A discussion in the OpenAPI repository asked for standard metadata about operation effects, and pointed to an extension as the place to start [OAI 5255]. An Internet-Draft on APIs for agents recommends that providers "mark high-risk operations with explicit metadata" and offer a dry-run mode, and leaves the format open [Gaikwad 2026].

**Earlier extensions for the same question.** Two extensions describe what an operation means, and not how one vendor's tool treats it. SAP's `x-sap-operation-intent` is one string from a fixed list on the Operation Object, such as `create-single`, `read-collection`, `upsert-multiple` and `action`. It classifies the kind of operation. Its list has no value for a deletion, and `action` is defined as "unspecific action" [SAP]. `x-intentops-semantics`, which grew out of the OpenAPI discussion cited above, carries a class name for the operation and a list of effects. Each effect has a kind (`read`, `mutate`, `delete`, `notify`, `external_call`, `financial_transfer`, `provision` or `compute`) and optionally a target, a risk level and a data class [IntentOps]. Its kinds cover much of what `state` and `external` say here. Neither extension says whether an effect can be taken back, by which operation, or for how long. That is what a consumer needs in order to decide whether to ask a person first, and it is what this document adds.

**The prose.** The text of a definition rarely says it either. In the newest version of each API in the APIs.guru directory, 195 of 13,255 delete operations (1.5%; 95% interval 0.7 to 3.3) say anything about whether the deletion can be taken back, and only 39 of 298 providers say it for any delete operation. The labels in that study were assigned by a language model and have not yet been checked by a person [Afsar 2026b].

So the gap is specific. There is no small, shared, checkable way for the owner of an API to state what each operation does, at the one place every downstream tool already reads: the API description.

## 2. Design

Seven decisions shape the rest of the document.

1. **Facts, not policy.** A declaration says what happens. Who may call the operation, and whether a person is asked first, stays with whoever runs the consumer.
2. **Declared at the source.** The owner of the API knows what an operation does. They say it once, in the API description. Every other form (MCP hints, a vendor flag, a line in a review screen) is derived from it by rule.
3. **A declaration is a claim.** It is written by the party it describes. A consumer may act on a claim that asks for more caution at once. A claim that asks for less needs someone accountable to accept it (section 6.2).
4. **A declaration is complete.** An effect that is not declared is declared absent. This makes a declaration something that can be wrong, and therefore something that can be tested and held against its author (section 6.1).
5. **Undo is an operation the actor can call.** "Can be undone" means little if only a database administrator can do it. An undo is a named operation of the same API, and it counts only for an actor who can call it (section 6.3).
6. **Small.** Four states, one list, two optional objects. The common case is one word.
7. **Failure leans toward caution.** A declaration that is not valid counts as no declaration. An unknown member makes a declaration invalid, so a typo cannot quietly remove a safeguard.

## 3. The declaration

`x-effect` is a member of the OpenAPI Operation Object. It can be used with OpenAPI 3.0, 3.1 and 3.2, and with Swagger 2.0. Its value describes a **successful** call.

The value is a string or an object.

```yaml
paths:
  /orders/{id}:
    get:
      operationId: getOrder
      x-effect: none                    # shorthand for { state: none }
  /orders/{id}/cancel:
    post:
      operationId: cancelOrder
      x-effect:
        state: change
        idempotent: true
        undo: { by: restore, operationId: reopenOrder, within: P7D }
  /orders/{id}/refund:
    post:
      operationId: refundOrder
      x-effect:
        state: change
        external: [payment]
        preview: { parameter: dry_run }
```

### 3.1 Members

| Member | Type | Required | Default | Meaning |
|-|-|-|-|-|
| `state` | string | yes | | What happens to the state the API owns (3.2). |
| `idempotent` | boolean | no | see 3.3 | Whether repeating the same call leaves the same result as making it once. |
| `undo` | object | no | none | The operation that takes the effect back (3.4). |
| `external` | list of strings | no | `[]` | Effects that leave the API (3.5). |
| `scope` | string | no | `one` | How much one call can touch (3.6). |
| `preview` | object | no | none | A form of the call that changes nothing (3.7). |
| `description` | string | no | | A note for people. It has no effect on processing. |
| `x-…` | any | no | | Members whose names start with `x-` are ignored. |

Any other member makes the declaration invalid.

### 3.2 `state`

The state the API owns is everything that a later call to this API, by any client, could observe. Logs, metrics, caches and rate counters are not part of it, in the same way that RFC 9110 does not count them against a safe method.

| Value | Meaning |
|-|-|
| `none` | Nothing changes. |
| `add` | Something new is created. Nothing that existed before is altered or removed. |
| `change` | Something that existed is altered. This includes replacing it, moving it to another status, and creating it when it is missing. |
| `remove` | Something that existed is deleted or made unavailable. |

When an operation does more than one of these, declare the one that comes last in the table.

### 3.3 `idempotent`

`true` means that making the same call twice leaves the same state, and causes the same external effects once, as making it once. This is what tells a client whether a call is safe to retry after a timeout.

When the member is absent:

- it is `true` if `state` is `none` and `external` is empty, because repeating a call that changes nothing changes nothing;
- otherwise it is what the HTTP method implies: `true` for `PUT`, `DELETE` and the safe methods, `false` for the rest.

`idempotent: false` together with `state: none` and no external effect is a contradiction and makes the declaration invalid.

### 3.4 `undo`

| Member | Type | Required | Meaning |
|-|-|-|-|
| `by` | string | yes | `restore` or `compensate`. |
| `operationId` | string | yes | The `operationId` of another operation in the same document. |
| `within` | string | no | How long after the call the undo stays possible, as an ISO 8601 duration with whole numbers, such as `P30D` or `PT1H`. Absent means no stated limit. |

`restore` means that after the undo operation succeeds, the state is what it was before the call. Nothing is lost and nothing the call did remains visible, apart from history that the API keeps on purpose, such as an audit trail.

`compensate` means that a further operation reaches a state the API owner accepts as a correction, and a trace remains. A refund compensates a charge: the customer has their money and two lines on their statement.

The undo is always an operation of the API. Recovery that needs a support ticket, a backup or a database administrator is not an undo in this sense.

`undo` on an operation that changes nothing (`state: none`, no external effect) makes the declaration invalid.

### 3.5 `external`

An external effect leaves the state the API owns. The API cannot take it back by itself, because someone or something else has already seen it or acted on it.

| Value | The call … | Examples |
|-|-|-|
| `message` | sends something a person or another system will read | email, text message, chat post, webhook to a third party |
| `payment` | moves money or creates an obligation to pay | charge, refund, payout, purchase order |
| `physical` | causes something in the physical world | shipment, print job, door, machine |
| `publication` | makes content visible beyond the caller's organization | publishing a page, posting publicly, releasing a package |
| `access` | changes who can do what | granting a role, sharing a file, issuing or revoking a credential |
| `execution` | runs code or commands whose effects the API does not bound | running a script, triggering a deployment, calling a URL the caller supplies |

Other values are allowed if they start with `x-`, for example `x-legal-filing`. Any other string makes the declaration invalid. Order and repeats do not matter.

An operation can have an external effect and leave the API's own state alone. Sending a message is `state: none` with `external: [message]`. It is not a read.

### 3.6 `scope`

| Value | One call can touch |
|-|-|
| `one` | a single item that the request names |
| `many` | a bounded set that the request names or selects |
| `all` | everything of a kind, or a set with no stated bound |

Scope does not change the effect class. It tells a consumer how large a mistake can be, which is a reasonable input to its own policy.

### 3.7 `preview`

| Member | Type | Required | Default | Meaning |
|-|-|-|-|-|
| `parameter` | string | yes | | The name of a parameter of this operation. |
| `value` | any | no | `true` | The value that selects the preview form. |

When the named parameter has exactly this value, the call reports what would happen and MUST change nothing: no state change and no external effect. A call in preview form has the effect class `read`.

`preview` on an operation that changes nothing makes the declaration invalid.

## 4. Processing

### 4.1 Validity

A declaration is valid if it satisfies section 3. The JSON Schema in [`schemas/x-effect.schema.json`](schemas/x-effect.schema.json) expresses the same rules.

A declaration that is not valid MUST be treated as if it were absent, and a tool SHOULD report it. It MUST NOT be repaired by guessing.

### 4.2 Normal form

The normal form of a valid declaration is an object with every default filled in:

- `state`;
- `idempotent`, from the declaration or from 3.3;
- `undo`, if declared, with `by`, `operationId` and, if declared, `within`;
- `external`, with repeats removed and sorted by code point;
- `scope`, from the declaration or `one`;
- `preview`, if declared, with `parameter` and `value`.

`description` and `x-…` members are not part of it. Two declarations with the same normal form are the same declaration. Wherever this document speaks of a declaration changing, it means the normal form.

`"none"` on a `GET` and `{ "state": "none", "idempotent": true, "external": [], "scope": "one" }` are the same declaration.

### 4.3 References

After reading a document, a processor resolves what the declarations point to.

- `undo.operationId` MUST name an operation in the same document other than the declaring operation. If it does not, the processor MUST treat the declaration as if `undo` were not there, and SHOULD report it.
- `preview.parameter` MUST name a parameter that the operation accepts. If it does not, the processor MUST treat the declaration as if `preview` were not there, and SHOULD report it.

Both rules drop only the part that cannot be relied on. What remains is a more cautious declaration, never a less cautious one.

## 5. Effect class

Every valid declaration has exactly one effect class. The classes are ordered from least to most final.

| Class | When | In words |
|-|-|-|
| `read` | `state` is `none` and `external` is empty | Nothing happens that anyone could later notice. |
| `reversible` | not `read`, `undo.by` is `restore`, and `external` is empty | The call can be taken back completely. |
| `compensable` | not `read`, `undo` is declared, and the call is not `reversible` | The call can be made good. A trace remains. |
| `irreversible` | not `read` and no `undo` | The API offers no way back. |

`read` < `reversible` < `compensable` < `irreversible`.

Two consequences are worth spelling out.

**An external effect cannot be restored.** If `external` is not empty, `undo.by: restore` yields `compensable`. A message that was read stays read, whatever the API does to its own record of it.

**"Irreversible" is a statement about the API.** It means the API description names no operation that takes the effect back. A deployment may know better, for example because it has backups. That knowledge belongs in the deployment's policy.

## 6. Rules for consumers

A consumer is anything that reads a declaration to decide something: a gateway, an agent host, a code generator, a linter.

### 6.1 A declaration is complete

A consumer MAY assume that a declared operation has no effect beyond what it declares. If an operation declared `state: add` with no external effect also sends an email, the declaration is wrong.

This is what separates a declaration from documentation. It can be tested: call the operation in a test environment and look for effects that were not declared. And it gives the author something to be held to.

The absence of a declaration says nothing. A consumer MUST NOT treat a missing declaration as `none`.

### 6.2 A declaration is a claim

Most consumers already have an estimate of what an operation does, from its HTTP method, its name, or a classifier. A declaration is new evidence from an interested party.

- If the declaration asks for **more caution** than the consumer's estimate, the consumer SHOULD apply it at once.
- If the declaration asks for **less caution**, the consumer MUST NOT apply it on its own. It applies once a party that the consumer trusts for this API has accepted it. Until then the consumer keeps its estimate, and SHOULD show the pending claim to whoever can accept it.
- An acceptance is tied to the normal form. If the declaration changes, the acceptance lapses.

"More caution" is measured in whatever terms the consumer uses for its decisions, with the class order of section 5 as the reference.

The effect is a ratchet. A provider can make a consumer more careful just by saying so. A provider cannot make a consumer less careful just by saying so. An attacker who can edit an API description gains nothing by adding `x-effect: none` to a destructive operation, and a reviewer sees exactly which claims are waiting.

A consumer that has no estimate of its own and applies every declaration as written is trusting the author of the document completely. That can be the right choice inside one team. The consumer SHOULD make that choice explicit.

### 6.3 An undo has to be within reach

An undo counts for an actor only if that actor can call the undo operation. If the consumer exposes `cancelOrder` to an agent and does not expose `reopenOrder` to the same agent, then for that agent the cancellation cannot be undone.

A consumer that derives a class for an actor MUST treat `undo` as absent when the undo operation is not available to that actor. As in 4.3, this can only raise the class.

### 6.4 A preview is a different call

A call in preview form has the class `read`, and a consumer MAY skip steps it reserves for consequential calls, such as asking a person. This relies on the declaration like anything else: a consumer that has not accepted the declaration under 6.2 treats a preview call like the full call.

## 7. Consistency with HTTP

A declaration can contradict the HTTP method. The method is what caches, crawlers and retrying clients act on, so a contradiction is worth reporting even when the declaration is the more accurate of the two.

| Code | Condition | Level |
|-|-|-|
| `effect_unsafe_method` | A safe method (`GET`, `HEAD`, `OPTIONS`, `TRACE`, `QUERY`) is declared with a class other than `read`. | warning |
| `effect_contradicts_method` | `DELETE` is declared with the class `read`. | warning |
| `effect_not_idempotent` | `PUT` or `DELETE` is declared with `idempotent: false`. | note |
| `effect_invalid` | The declaration is not valid (4.1). | warning |
| `effect_undo_missing` | `undo.operationId` does not resolve (4.3). | warning |
| `effect_preview_missing` | `preview.parameter` does not resolve (4.3). | warning |

Three further codes report the outcome of rules 6.2 and 6.4 and are specific to a consumer with an estimate of its own: `effect_raises_risk`, `effect_claims_lower` and `effect_preview_claim`.

## 8. Projections

A projection turns a declaration into a form that an existing system understands. Projections are functions of the normal form. They never say less than the declaration does.

### 8.1 MCP tool annotations

| Annotation | Value |
|-|-|
| `readOnlyHint` | class is `read` |
| `destructiveHint` | class is `compensable` or `irreversible`, and the call is not purely additive |
| `idempotentHint` | `idempotent` |
| `openWorldHint` | `external` is not empty |

"Purely additive" means `state: add` with an empty `external`. MCP defines `destructiveHint: false` as "only additive updates", so an operation that only adds stays non-destructive even when it cannot be undone.

| Declaration | Class | readOnly | destructive | idempotent | openWorld |
|-|-|-|-|-|-|
| `none` on `GET` | read | true | false | true | false |
| `add` on `POST` | irreversible | false | false | false | false |
| `change` with `undo` by restore, on `POST` | reversible | false | false | false | false |
| `change` on `PATCH` | irreversible | false | true | false | false |
| `remove` on `DELETE` | irreversible | false | true | true | false |
| `none` with `external: [message]`, on `POST` | irreversible | false | true | false | true |
| `change` with `external: [payment]` and `undo` by compensate | compensable | false | true | false | true |

Two of these rows carry information that the hints lose and the declaration keeps: the reversible change and the compensable payment. That is the reason to also carry the declaration itself (section 9).

### 8.2 `x-openai-isConsequential`

`true` if the class is not `read`, otherwise `false`.

### 8.3 HTTP semantics

A declared operation is safe in the sense of RFC 9110 section 9.2.1 exactly when its class is `read`, and idempotent in the sense of section 9.2.2 exactly when `idempotent` is `true`.

### 8.4 Reversibility Classes

Waghmare and Sufi define five classes for agent actions, R0 to R4. The mapping below is informative.

| Effect class | Reversibility class |
|-|-|
| `read` | R0, no effect |
| `reversible` | R1, restorable |
| `compensable` | R2, compensable |
| `irreversible` | R4, irreversible |

R3, "hard to recover", describes recovery by means outside the API, such as restoring a backup. An API description cannot know about those, so no declaration maps to R3. A deployment that knows its recovery options can lower R4 to R3 in its own policy. Their paper also sets out what exact restoration needs: the prior state was recorded, the actor has the authority to restore it, and nobody outside observed the intermediate state. Sections 3.4, 6.3 and 5 are this document's form of those three conditions.

### 8.5 Other interface languages

These mappings help to generate declarations from descriptions that already carry part of the information. They are informative.

| Source | Maps to |
|-|-|
| Smithy `@readonly` | `state: none` |
| Smithy `@idempotent` | `idempotent: true` |
| Protocol Buffers `idempotency_level = NO_SIDE_EFFECTS` | `state: none` |
| Protocol Buffers `idempotency_level = IDEMPOTENT` | `idempotent: true` |
| GraphQL query | `state: none`, by convention |
| GraphQL mutation | no information beyond "not a query" |

None of these sources has a notion of undo or of an effect that leaves the API.

## 9. Carrying a declaration to MCP clients

A server or gateway that builds MCP tools from declared operations MAY publish the declaration in the tool's `_meta` under the key `io.github.itguruhaseeb/effect`. The key will move to a neutral name if this proposal is taken up by a standards body, which is one reason the version is 0.1.

```json
{
  "name": "shop_cancelOrder",
  "annotations": { "readOnlyHint": false, "destructiveHint": false, "idempotentHint": true, "openWorldHint": false },
  "_meta": {
    "io.github.itguruhaseeb/effect": {
      "class": "reversible",
      "state": "change",
      "idempotent": true,
      "external": [],
      "scope": "one",
      "undo": { "by": "restore", "tool": "shop_reopenOrder", "within": "P7D" }
    }
  }
}
```

| Member | Meaning |
|-|-|
| `class` | The effect class for the actor that receives this listing. |
| `state`, `idempotent`, `external`, `scope` | From the normal form. |
| `undo.by`, `undo.within` | From the normal form. |
| `undo.tool` | The name of the tool, on the same server, that performs the undo. |
| `preview.argument`, `preview.value` | The tool argument and value that select the preview form. |

A server MUST publish only what it stands behind:

- a declaration that is subject to rule 6.2 is published only once it has been accepted;
- `undo` is published only if the undo tool is offered to the same actor (rule 6.3), and `class` is derived accordingly;
- the annotations of the tool agree with the published declaration (section 8.1).

A client treats this `_meta` entry exactly as it treats annotations: as a statement by the server, to be believed as far as the server is trusted. The value is not meant for the model. A server MUST NOT rely on the model reading it as its only safeguard.

## 10. A worked example

The sample API in this repository declares ten operations. The table shows what a processor derives. "Estimate" is what the gateway infers from the method and the name alone.

| Operation | Method | `x-effect` | Class | Estimate | Outcome of rule 6.2 |
|-|-|-|-|-|-|
| `listOrders` | GET | `none` | read | read | agrees |
| `getOrder` | GET | `none` | read | read | agrees |
| `searchOrders` | POST | `none` | read | write | claims less: waits for a reviewer |
| `createOrder` | POST | `add`, undo by compensate via `cancelOrder` | compensable | write | agrees |
| `cancelOrder` | POST | `change`, undo by restore via `reopenOrder` within `P7D` | reversible | destructive | claims less: waits for a reviewer |
| `reopenOrder` | POST | `change`, undo by restore via `cancelOrder` | reversible | write | agrees |
| `refundOrder` | POST | `change`, `external: [payment]`, preview by `dry_run` | irreversible | destructive | agrees |
| `deleteOrder` | DELETE | `remove` | irreversible | destructive | agrees |
| `getCustomer` | GET | `none` | read | read | agrees |
| `notifyCustomer` | POST | `none`, `external: [message]` | irreversible | write | asks for more: applied at once |

Three rows show what the declaration adds. `searchOrders` is a `POST` that reads, which no method-based rule can tell. `cancelOrder` sounds destructive and is in fact reversible for a week. `notifyCustomer` sounds harmless and sends an email that cannot be recalled. The first two become less restrictive only after a person accepts them. The third becomes more restrictive immediately.

## 11. Security considerations

**A false declaration.** The author of an API description can be wrong or hostile. Rule 6.2 exists for this: a false claim of safety has no effect until someone accountable accepts it, and that acceptance is recorded against a specific normal form.

**A declaration that changes later.** An accepted declaration can be replaced by a weaker one in the next version of the document. Acceptance lapses when the normal form changes (6.2). A consumer SHOULD also pin the tool definitions it has approved, for example with a [Tool Definition Digest](tool-definition-digest.md), so that the change cannot go unnoticed.

**An undo that is not really available.** The undo operation can exist and still fail for this actor: missing permission, an expired window, a state that no longer allows it. Rule 6.3 covers what a consumer can know in advance. A consumer SHOULD NOT present a `reversible` call to a person as free of risk.

**A preview that is not harmless.** A preview form that changes something breaks the declaration in the way that matters most, because consumers skip confirmation for it. An API owner SHOULD test the preview form specifically.

**Effects that depend on arguments.** A declaration describes the operation, not one call. An operation whose effect depends on its arguments, such as a `PATCH` that can also set `status: deleted`, MUST be declared by its most consequential case.

**Models and metadata.** A declaration informs software that enforces policy. Putting "this is safe" into a tool description so that the model reads it is not an application of this document, and is the kind of text that a tool-poisoning scan should flag.

**Disclosure.** A declaration tells a reader which operations move money or delete data. So does the API description it sits in.

## 12. Limits and open questions

- **Per operation, not per call.** Conditional effects ("irreversible only when `force` is true") would be more precise and harder to verify. Version 0.1 uses the worst case and offers `preview` for the most common conditional.
- **Reads are not all alike.** A read that returns personal data is a `read` here. What the data is belongs to other extensions in the OpenAPI registry, such as `x-data-classification` and `x-sensitive-data`.
- **Cost.** An operation that is metered and expensive to call is not described.
- **Idempotency keys.** Many APIs become idempotent when the client sends a key. A future version may name the header.
- **Asynchronous effects.** An operation that only queues work is declared by what the queued work does.
- **Other description formats.** The model does not depend on HTTP. Bindings for AsyncAPI, gRPC and GraphQL are possible and not defined here.

## 13. Conformance

An implementation conforms to this version if, for every entry in [`vectors/effects.json`](vectors/effects.json), it produces the expected result:

- for a valid declaration: the normal form, the class, the four MCP annotations, the `x-openai-isConsequential` value and the method findings of section 7;
- for an invalid declaration: that it is invalid.

Each vector has an `id`, the HTTP `method`, the `declaration`, and what to `expect`. The two implementations in this repository are written independently and both pass all vectors:

```bash
python3 standards/reference/effects.py standards/vectors/effects.json
cargo test -p kronborg-compiler --test standards
```

## 14. Registration

The OpenAPI Initiative keeps a registry of extension names. The entry for `x-effect` is in [`registry/x-effect.md`](registry/x-effect.md). It was submitted on 25 December 2026 as [OAI/spec.openapis.org#175](https://github.com/OAI/spec.openapis.org/pull/175) and is under review. Until that pull request is merged, `x-effect` is not in the registry.

## How to cite

> H. Mohammed Afsar. "Operation Effects: an OpenAPI extension that says what an operation does." Version 0.1, December 2026. <https://github.com/itguruhaseeb/kronborg/blob/main/standards/operation-effects.md>. Archived with Kronborg 0.1.0, <https://doi.org/10.5281/zenodo.25641310>.

```bibtex
@misc{mohammedafsar2026operationeffects,
  author       = {Mohammed Afsar, Haseeb},
  title        = {Operation Effects: an {OpenAPI} extension that says what an operation does},
  year         = {2026},
  month        = dec,
  note         = {Specification, version 0.1. Archived with Kronborg v0.1.0},
  doi          = {10.5281/zenodo.25641310},
  howpublished = {\url{https://github.com/itguruhaseeb/kronborg/blob/main/standards/operation-effects.md}}
}
```

## Acknowledgements

This draft rests on the measurements it cites. People whose proposals change it are named here, with what they contributed, as [the process](PROCESS.md) says.

## References

- [Afsar 2026] H. M. Afsar. "What a random draw from the MCP registry contains, and what tool-use benchmarks contain instead." arXiv:2609.10962.
- [Afsar 2026b] H. M. Afsar. "Can It Be Undone? What Public API Definitions Tell an AI Agent." Preprint, version 1, December 2026. <https://github.com/itguruhaseeb/kronborg/tree/main/research/can-it-be-undone>
- [Cloudflare] Cloudflare API description, `openapi.json` at commit `194ec6f`, read on 25 December 2026. <https://github.com/cloudflare/api-schemas>
- [Gaikwad 2026] M. Gaikwad. "Design Considerations and Profile for HTTP APIs Consumed by AI Agents." Internet-Draft draft-gaikwad-agent-friendly-http-api-profile-01, June 2026. Work in progress.
- [IntentOps] `x-intentops-semantics`, schema version 1 and its field definitions, published by the GitHub user shaalin, read on 25 December 2026. <https://github.com/shaalin/x-intent-schema>
- [MCP] Model Context Protocol specification, version 2026-07-28. <https://modelcontextprotocol.io/specification/2026-07-28>
- [OAI 5255] "Proposal: Standardized operation intent/effects metadata for agent-ready OpenAPI." OpenAPI-Specification discussion 5255, March 2026. <https://github.com/OAI/OpenAPI-Specification/discussions/5255>
- [OAI registry] OpenAPI Initiative Registry, extensions. <https://spec.openapis.org/registry/extension/>
- [RFC 9110] R. Fielding, M. Nottingham, J. Reschke. "HTTP Semantics." June 2022.
- [SAP] SAP. "SAP Extensions for OpenAPI Specification v3.0", section `x-sap-operation-intent`, read on 25 December 2026. <https://github.com/SAP/openapi-specification/tree/main/sap-schemas/v3.0>
- [Sentry] Sentry API description, `openapi-derefed.json` at commit `d8e95f7`, read on 25 December 2026. <https://github.com/getsentry/sentry-api-schema>
- [Waghmare and Sufi 2026] D. Waghmare, S. Sufi. "Can You Undo It? Reversibility Classes for AI Agent Actions." arXiv:2611.22075.
- [Yao et al. 2026] J. Yao, Z. Yang, Z. Wang, Y. Zhou, W. Ye. "When Neither Side Confirms: Destructive Tool Approval Across MCP Servers and Hosts." arXiv:2611.02527.
