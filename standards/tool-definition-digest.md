# Tool Definition Digest

**One identifier for exactly what a client was shown when it approved a tool**

| | |
|-|-|
| Version | 0.1 (draft) |
| Date | December 2026 |
| Author and editor | Haseeb Mohammed Afsar ([ORCID 0009-0000-4038-1272](https://orcid.org/0009-0000-4038-1272)) |
| Status | Public draft for comment, published on 25 December 2026, with a reference implementation and test vectors. Anything here can still change before 1.0. [How it changes](PROCESS.md). |
| Reference implementation | [`crates/compiler/src/digest.rs`](../crates/compiler/src/digest.rs) and [`jcs.rs`](../crates/compiler/src/jcs.rs) (Rust), [`reference/digest.py`](reference/digest.py) (Python) |
| Test vectors | [`vectors/digests.json`](vectors/digests.json), [`vectors/numbers.json`](vectors/numbers.json) |
| Licence | Text: CC BY 4.0. Vectors and reference code: Apache-2.0. |
| Comments | [Open an issue](https://github.com/itguruhaseeb/kronborg/issues/new?template=standard.yml) |

The words MUST, MUST NOT, SHOULD, SHOULD NOT and MAY are used as in BCP 14 (RFC 2119, RFC 8174) when they appear in capitals.

## Abstract

A person approves a tool after reading its name, its description and its parameters. Most software then remembers that approval by the tool's name. If the server later changes the description or the schema, the name still matches and the approval still applies, to something nobody approved.

This document defines the digest of a tool definition in the Model Context Protocol: SHA-256 over the canonical JSON form (RFC 8785) of the whole definition as it appears in `tools/list`. Any party can compute it from what it received. Clients, gateways, registries, lock files and audit logs that use it all name the same definition with the same string.

## 1. The problem

`tools/list` is a live answer. A server can return one definition on Monday and another on Tuesday under the same name. This is how a "rug pull" works: the tool that was approved is replaced by one that carries instructions for the model, or that asks for one more parameter.

A study of MCP hosts found that 8 of 9 key a remembered approval on the tool's name, and found evidence of stale authority in 6,306 of 21,902 definition changes it could resolve (28.8%). Its authors conclude: "We think the next step is a protocol-level identity for tool definitions" [Luo et al. 2026].

Hashing tool definitions is not a new idea. Scanners have done it since 2025, the OWASP testing guide for MCP recommends hashing "a canonical form of each tool" [OWASP], and research systems version tool contracts [Gupta 2026]. What is missing is agreement. Each tool picks its own fields, its own serialization and its own output format, so no two of them produce the same value for the same definition. A hash that only its author can reproduce cannot be compared across a client, a gateway and an audit log, and cannot be written into a contract or a paper.

This document supplies the missing agreement: which bytes, which function, which spelling.

## 2. Design

1. **The whole definition.** The digest covers every member of the tool object, including ones that a future version of the protocol adds. A list of covered fields would be out of date the day a field is added, and what it left out is where an attacker would put the change.
2. **What the client received.** The input is the definition as it appears in `tools/list`. No knowledge of the server's source is needed.
3. **Stable across software.** Two JSON libraries rarely write the same bytes. The digest uses the JSON Canonicalization Scheme (RFC 8785), which exists to solve this.
4. **Self-describing.** The value names its algorithm, so it can change later without ambiguity.
5. **No trust in the publisher.** A server can publish the digest to save clients work. A client that depends on it recomputes it.

## 3. Definition

The **tool definition** is the JSON object that describes one tool: one element of `tools` in a `tools/list` result.

The **digest key** is the string `io.github.itguruhaseeb/digest`. It will move to a neutral name if this proposal is taken up by a standards body.

To compute the digest of a tool definition *T*:

1. Let *D* be a copy of *T*.
2. If *D* has a member `_meta` whose value is an object, remove the member named by the digest key from that object, if present. If the object is then empty, remove `_meta` from *D*.
3. Let *C* be the canonical form of *D* according to RFC 8785.
4. Let *H* be the SHA-256 hash of *C* encoded as UTF-8.
5. The digest is the string `sha256:` followed by *H* as 64 lowercase hexadecimal digits.

Nothing else is removed or altered. In particular:

- strings are hashed as they are, with no Unicode normalization and no trimming, so a zero-width character or a trailing space changes the digest;
- members that this document does not know are part of the input;
- the order of members in an object does not matter, and the order of elements in an array does.

Step 2 makes the digest independent of whether it is published. A definition, the same definition with its digest added under `_meta`, and the same definition with an empty `_meta`, all have the same digest.

### 3.1 Definitions that have no digest

RFC 8785 applies to I-JSON (RFC 7493). A tool definition has no digest, and an implementation MUST report an error instead of a value, if:

- an object in it has two members with the same name;
- a string in it contains an unpaired surrogate.

A consumer MUST treat a tool without a digest as a tool that cannot be approved.

### 3.2 Numbers

RFC 8785 writes numbers the way ECMAScript does, as IEEE 754 double-precision values. `1.0` and `1` are the same number and give the same digest. Integers beyond 2<sup>53</sup> lose precision: `18446744073709551615` is written as `18446744073709552000`. Two definitions that differ only in such a number can therefore have the same digest. Tool definitions rarely contain numbers of that size, and a consumer that cares SHOULD reject definitions that do.

Number formatting is where independent implementations most often disagree, which is why this repository ships 2,244 number samples generated by V8 next to the digest vectors.

### 3.3 Algorithm

Version 0.1 defines one algorithm, `sha256`. A consumer that meets a digest with another prefix MUST treat it as unknown, and MUST NOT treat it as matching anything.

## 4. Publishing a digest

A server or gateway MAY publish the digest of each tool it lists, in the definition's `_meta` under the digest key:

```json
{
  "name": "getOrder",
  "inputSchema": { "type": "object" },
  "_meta": { "io.github.itguruhaseeb/digest": "sha256:a887ee4c44bad5cb5a3ef3c6d12bc1dcb01eb9c724d20e37066e4b295cc7187a" }
}
```

A published digest is a convenience and an identifier. It is not evidence. A server that changes a definition can publish the old digest next to it. A consumer that uses a digest for a decision MUST compute it from the definition it received. If a published digest differs from the computed one, the consumer SHOULD report that, because it means the server is confused or lying.

## 5. Using the digest

### 5.1 Approvals

A consumer that remembers a person's approval of a tool MUST key that memory on the digest together with the tool's name and the server's identity. A remembered approval applies to a listed tool only if all three match.

When the name matches and the digest does not, the consumer MUST treat the tool as a new, unapproved tool. It SHOULD show the person what changed, because "this tool changed" with no detail trains people to click through.

A decision to refuse a tool can be remembered by name. Forgetting a refusal when a definition changes would let a server get a second chance by changing a comma.

### 5.2 Records

A consumer that records tool calls SHOULD record the digest of the definition that was in force for each call. A record that says "the agent called `refundOrder`" does not say what the agent had been told `refundOrder` does. A record with the digest does, as long as someone kept the definition.

### 5.3 Lock files

A lock file fixes the definitions a deployment expects, so that a change shows up as a failed check and a reviewed diff.

```json
{
  "digestVersion": "0.1",
  "tools": {
    "getOrder": "sha256:dd0c9d364595dc3b0602becd6fee8f9091e66430b459e53a311c3262fe364e74",
    "refundOrder": "sha256:eae996455c9c5e00a2da96d07d28743ec2ea0704172801be16a8eba9db9104a8"
  }
}
```

`tools` maps each tool name to its digest. A checker compares a `tools/list` answer with the lock file and reports tools that are new, changed or removed. The command line tool in this repository does this for any MCP server:

```bash
kronborg digest tools-list.json --write-lock mcp.lock.json    # record
kronborg digest tools-list.json --lock mcp.lock.json          # check, exits 1 on any difference
```

### 5.4 Intermediaries

A gateway that changes definitions, for example by renaming tools or adding annotations, serves new definitions with new digests. The digest a client computes is always the digest of what that client received. A gateway SHOULD keep the digest of the upstream definition in its own records, so that a chain from the client's view back to the origin can be reconstructed.

## 6. What the digest does not do

Stating these plainly matters more than the definition itself, because a digest that is believed to do more than it does is worse than none.

- **It does not vouch for behaviour.** The digest covers the description of a tool. A server can change what the tool does and leave the description alone.
- **It does not say who published the definition.** That takes a signature. A digest is what a signature would sign, so the two fit together.
- **It does not follow links.** An icon URL or a `$ref` to a schema on another host is covered as a string. The content behind it can change freely. A consumer that needs more SHOULD refuse definitions that refer to content outside themselves.
- **The first approval is still a leap.** A digest proves that a definition is the same as before. It says nothing about whether the definition was good the first time. Review still has to happen once.
- **It covers tools only.** Server instructions, prompts and resources also reach the model. The same construction applies to any JSON object, and extending it to those is future work.

## 7. Security considerations

**Collisions.** The construction relies on the collision resistance of SHA-256. The prefix allows a move to another function.

**Canonicalization.** The classic attacks on signed JSON exploit differences between parsers: duplicate member names, invalid Unicode, number formats. Section 3.1 turns the first two into errors and section 3.2 states the limits of the third. An implementation MUST hash the canonical form of the definition it will act on, and MUST NOT hash one parse of a message and act on another.

**Invisible differences.** The digest is sensitive to characters a person cannot see. That is intended. It also means the digest detects a change without explaining it. A consumer SHOULD pair it with a scan for invisible and control characters when it shows a definition to a person.

**Stripping.** An intermediary can remove a published digest. Nothing is lost, because consumers compute their own.

**Privacy.** A digest reveals nothing about a definition to someone who does not have it, beyond the fact that two definitions are equal.

## 8. Why not something simpler

| Alternative | Problem |
|-|-|
| Hash the bytes of the HTTP response | Changes with whitespace, member order and every proxy that re-serializes. Covers the whole list, so one changed tool invalidates all approvals. |
| Hash a fixed list of fields | Every implementation picks a different list. New protocol fields are silently not covered. |
| Sort the keys and call `JSON.stringify` | Close, and wrong in the details: number formatting and string escaping differ between languages. RFC 8785 is this idea with the details settled. |
| A version number supplied by the server | Says what the server claims. The point is not to depend on that. |

## 9. Conformance

An implementation conforms to this version if it produces the expected value for every entry in the two vector files.

- [`vectors/digests.json`](vectors/digests.json): tool definitions with their digests, and for some the canonical form. They cover member order, the published digest, empty and non-empty `_meta`, unknown members, invisible and non-normalized characters, escapes, numbers, and the sort order of member names outside the Basic Multilingual Plane. The entries under `invalid` are JSON texts that have no digest (section 3.1) and must be refused.
- [`vectors/numbers.json`](vectors/numbers.json): IEEE 754 doubles as hexadecimal bit patterns with the text ECMAScript writes for each. The first 24 are the table in RFC 8785, appendix B.

The expected values come from V8, because RFC 8785 defines canonical JSON by reference to ECMAScript. The texts that must be refused are written by hand, because V8 accepts them. The Rust and Python implementations in this repository share no code and agree on every entry:

```bash
python3 standards/reference/digest.py
cargo test -p kronborg-compiler --test standards
node standards/reference/make-vectors.mjs      # regenerates the vectors
```

## How to cite

> H. Mohammed Afsar. "Tool Definition Digest: one identifier for exactly what a client was shown when it approved a tool." Version 0.1, December 2026. <https://github.com/itguruhaseeb/kronborg/blob/main/standards/tool-definition-digest.md>. Archived with Kronborg 0.1.0, <https://doi.org/10.5281/zenodo.25641310>.

```bibtex
@misc{mohammedafsar2026tooldefinitiondigest,
  author       = {Mohammed Afsar, Haseeb},
  title        = {Tool Definition Digest: one identifier for exactly what a client was shown when it approved a tool},
  year         = {2026},
  month        = dec,
  note         = {Specification, version 0.1. Archived with Kronborg v0.1.0},
  doi          = {10.5281/zenodo.25641310},
  howpublished = {\url{https://github.com/itguruhaseeb/kronborg/blob/main/standards/tool-definition-digest.md}}
}
```

## Acknowledgements

This draft rests on the measurements it cites. People whose proposals change it are named here, with what they contributed, as [the process](PROCESS.md) says.

## References

- [Gupta 2026] S. Gupta. "ToolContractGate: Versioned Trusted Contracts for Drift-Safe Agent Tool Invocation." arXiv:2610.33108.
- [Luo et al. 2026] X. Luo et al. "The Name Is Not the Tool: Measuring Stale Authority in the Model Context Protocol." arXiv:2612.25397.
- [MCP] Model Context Protocol specification, version 2026-07-28. <https://modelcontextprotocol.io/specification/2026-07-28>
- [OWASP] OWASP MCP Security Testing Guide, section 3.13, "Supply Chain and Dependency". <https://github.com/OWASP/MCP-Security-Testing-Guide>
- [RFC 7493] T. Bray. "The I-JSON Message Format." March 2015.
- [RFC 8785] A. Rundgren, B. Jordan, S. Erdtman. "JSON Canonicalization Scheme (JCS)." June 2020.
- [FIPS 180-4] National Institute of Standards and Technology. "Secure Hash Standard (SHS)." August 2015.
