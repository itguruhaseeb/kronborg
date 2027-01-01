# Standards

Two small specifications that came out of building this gateway. Each one fills a gap that every MCP gateway, agent host and API team currently fills on its own, differently.

| | Question it answers | Where it lives |
|-|-|-|
| [**Operation Effects**](operation-effects.md) | What does this operation do, and can it be taken back? | `x-effect` on an OpenAPI operation |
| [**Tool Definition Digest**](tool-definition-digest.md) | Is this tool exactly the one that was approved? | `sha256:…` computed from an MCP tool definition |

Both are version 0.1, published on 25 December 2026 as public drafts for comment. Both have a specification, test vectors, and two implementations that were written separately and agree on every vector. The author and editor of both is Haseeb Mohammed Afsar.

## Declare, pin, prove

The two specifications and the gateway's audit log form one chain.

1. **Declare.** The owner of an API states what each operation does: what changes, what leaves the API, how to undo it. A declaration is a claim. It can make a consumer more careful at once. It can make a consumer less careful only after a person accepts it.
2. **Pin.** A reviewer approves the resulting tool definitions. The approval is tied to the digest of each definition, so it stops applying the moment a definition changes.
3. **Prove.** Every call is recorded with the digest and the effect class that were in force. The record can show later what the agent had been told the tool does, and what the gateway believed the call would do.

Each step is useful alone. An API team can adopt `x-effect` without running this gateway. A client can compute digests against any MCP server.

## What the numbers say

| Finding | Source |
|-|-|
| 195 of 13,255 delete operations in public API definitions (1.5%) say anything about whether the deletion can be taken back. Labels assigned by a language model, not yet checked by a person. | [Can It Be Undone?](../research/can-it-be-undone/README.md), this repository |
| Cloudflare's API description carries a confirmation prompt in a field of its own on 289 of 4,159 operations. | [Cloudflare's API description](https://github.com/cloudflare/api-schemas), read on 25 December 2026 |
| An estimated 90% of destructive MCP tools have no confirmation on the server side, and 32 of 41 hosts and SDKs have no approval step by default. | Yao et al., arXiv:2611.02527 |
| "Ask unless annotated safe" would raise the share of harmless tools that prompt from 32.5% to 82.6%. | Yao et al., arXiv:2611.02527 |
| MCP's hints cannot express an effect that can be compensated but not erased. A mapping from the hints disagrees with a reversibility classification for 118 of 481 tools. | Waghmare and Sufi, arXiv:2611.22075 |
| 8 of 9 audited hosts key a remembered approval on the tool's name. | Luo et al., arXiv:2612.25397 |

## Try it

In a browser, with nothing to install: [Can it be undone?](https://itguruhaseeb.github.io/kronborg/) checks an API definition you paste, shows which operations change something without saying whether that can be undone, and offers a declaration to start from. The definition is not uploaded.

On the command line, declare effects in an API definition and see what a consumer derives:

```bash
kronborg lint examples/orders/openapi.json
```

```text
Northwind Orders 1.0.0: 10 tools, about 955 tokens
RISK        EFFECT        QUALITY TOKENS  NAME
read        read              100    103  listOrders
write       compensable       100    144  createOrder
read        read              100     60  getOrder
destructive irreversible       95     63  deleteOrder
write       read*             100    133  searchOrders
destructive reversible*       100     75  cancelOrder
write       reversible        100     64  reopenOrder
destructive irreversible*      95    129  refundOrder
read        read              100     64  getCustomer
destructive irreversible      100    120  notifyCustomer
```

RISK is what the gateway applies and EFFECT is the class the definition declares. An asterisk marks a declaration that asks for less caution than the gateway applies: a lower risk, or a preview, which is a form of the call that would run unconfirmed. It waits for a reviewer.

Compute digests for any MCP server's tools, and fail a build when one changes:

```bash
kronborg digest tools-list.json --write-lock mcp.lock.json
kronborg digest tools-list.json --lock mcp.lock.json
```

## Check an implementation

```bash
python3 standards/reference/effects.py standards/vectors/effects.json   # 50 declarations
python3 standards/reference/digest.py                                   # 19 definitions, 4 refusals, 2,244 numbers
cargo test -p kronborg-compiler --test standards                      # the same files against the Rust code
python3 standards/reference/schema.py                                   # the JSON Schema against the vectors (needs jsonschema)
node standards/reference/make-vectors.mjs                               # regenerate the digest and number vectors with V8
```

To check your own implementation, read the same files. Their format is described in the last section of each specification.

## Layout

| Path | Contents |
|-|-|
| `operation-effects.md` | Specification of `x-effect` |
| `tool-definition-digest.md` | Specification of the digest |
| `schemas/x-effect.schema.json` | JSON Schema for the value of `x-effect` |
| `vectors/effects.json` | 50 declarations with the expected normal form, class, annotations and findings |
| `vectors/digests.json` | 19 tool definitions with digests, and 4 texts that must be refused |
| `vectors/numbers.json` | 2,244 doubles with their ECMAScript text |
| `reference/` | Python implementations, the vector generator, the schema check |
| `registry/x-effect.md` | Entry for the OpenAPI Initiative extension registry. Submitted as [OAI/spec.openapis.org#175](https://github.com/OAI/spec.openapis.org/pull/175), under review. |
| `PROCESS.md` | How a specification changes, how versions work and how contributors are credited |
| `IMPLEMENTATIONS.md` | Implementations that pass the vectors, and how to add yours |
| `LICENSE.md` | Licences for this directory: CC BY 4.0 for text, Apache-2.0 for the rest |

## Status and what comes next

- The names under `_meta` (`io.github.itguruhaseeb/effect` and `…/digest`) are placeholders tied to this repository. They move to neutral names if a standards body takes either proposal up.
- `x-effect` was submitted to the OpenAPI Initiative's extension registry on 25 December 2026 as [OAI/spec.openapis.org#175](https://github.com/OAI/spec.openapis.org/pull/175). It is under review and not in the registry yet. The reviewers of that registry have asked earlier submissions for a namespaced name and for use beyond one project, so [an implementation of your own](IMPLEMENTATIONS.md) or an API description that declares `x-effect` helps it along.
- The digest is meant as input to the MCP community's work on tool identity. The MCP process asks for a sponsor from a working group before a formal proposal, so the first step there is discussion.
- Feedback is welcome through the ["Standards" issue form](https://github.com/itguruhaseeb/kronborg/issues/new?template=standard.yml). [`PROCESS.md`](PROCESS.md) says how a specification changes.
- Implementations in other languages are wanted. [`IMPLEMENTATIONS.md`](IMPLEMENTATIONS.md) says how to get yours listed.

## Cite

Each specification ends with a "How to cite" section that has a plain reference and a BibTeX entry. Name the version, for example "Operation Effects, version 0.1". Version 0.1 of both is archived with Kronborg 0.1.0 at <https://doi.org/10.5281/zenodo.25641310>. To cite the gateway, use [`CITATION.cff`](../CITATION.cff).
