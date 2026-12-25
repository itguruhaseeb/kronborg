---
title: "Can It Be Undone? What Public API Definitions Tell an AI Agent"
---

::: author
Haseeb Mohammed Afsar\
Independent researcher · ORCID 0009-0000-4038-1272\
Preprint, version 1, 25 December 2026. Not peer reviewed.
:::

## Abstract

AI agents increasingly call existing web APIs through tools generated from OpenAPI definitions. Before a destructive call, an agent or the person approving it needs to know whether the effect can be taken back. We measure how often public API definitions say so. In the newest version of each API in the APIs.guru directory (2,628 APIs, 125,242 operations), 265 of 13,255 delete operations match a broad vocabulary about undoing, restoring or permanence. After labelling every distinct matching text, 195 operations (1.5%; 95% interval 0.7 to 3.3, resampling providers) actually say something about recovery. Only 39 of 298 providers do so for any delete operation. A random sample of one delete operation per provider agrees: 6 of 298 (2.0%) are clear. Current definitions from 15 large vendors show the same pattern, with a wide spread from 0% to 33%. One vendor, Cloudflare, attaches a confirmation prompt to 289 operations through a private extension, which suggests the need is felt but has no shared form. We release the data, labels and scripts, and discuss what a machine-readable declaration would need.

## 1 Introduction

An OpenAPI definition tells a program how to call an operation. Tools for AI agents are now generated from such definitions, often through the Model Context Protocol (MCP). The definition then becomes most of what the agent knows about the call, and most of what a person sees when asked to approve it.

For a destructive call, one question matters more than most: can it be undone? HTTP does not answer it. RFC 9110 [1] defines which methods are safe and which are idempotent, but no method property describes recovery. MCP offers optional hints, including `destructiveHint`, but no hint for recovery. The remaining place to look is the text of the definition.

This paper asks how often that text answers the question. We make three contributions:

- a measurement over 13,255 delete operations from 298 providers, with every distinct match labelled;
- two checks on it: a random sample read without the vocabulary, and current definitions from 15 large vendors;
- the released data, labels and scripts.

## 2 Related work

**Approval of destructive tools.** Yao et al. [2] estimate that 90% of destructive tools on MCP registry servers have no server-side confirmation, and that 32 of 41 open-source hosts and SDKs have no approval step by default. They study whether anyone is asked. We study what the person who is asked could learn from the definition.

**Reversibility.** Waghmare and Sufi [3] define five reversibility classes and a registry covering 536 tools on 20 MCP servers. MCP's own annotations differ from their draft labels for 118 of 481 comparable tools. Their classes are assigned by the registry's authors. We measure what API owners state themselves.

**Annotations.** Our earlier study [4] found that 58.8% of 2,766 tools from a random draw of MCP servers carry no safety annotations.

**Changing definitions.** Luo et al. [5] show that a remembered approval can later cover an interface the user never saw. A statement about recovery has the same weakness if it is not tied to a version.

**Documentation quality.** Rocha Lima et al. [6] report 2,450 documentation and REST smells across 600 endpoints of 16 production APIs. We look at one property, over many more APIs.

## 3 Method

**Corpus.** We use the APIs.guru OpenAPI directory [7] at commit `f04b8d0` (20 April 2026) and keep the newest version of each of its 2,658 APIs, ordered by the numbers in the version name. Twenty files did not parse and ten had no operations, leaving 2,628. We count `GET`, `HEAD`, `POST`, `PUT`, `PATCH` and `DELETE` operations, and read each one's `summary` and `description`. A provider is the directory's top-level name, such as `stripe.com`.

**Unit.** We study operations that use the HTTP `DELETE` method. This misses deletions made through `POST` and includes some calls that remove little, such as ending a session.

**Vocabulary.** A case-insensitive pattern matches words about undoing, reversing, restoring, recovering, permanence, soft or hard deletion, trash and archiving. It is meant to be generous.

**Labels for matches.** The 265 matches contain 236 distinct texts. Each was read around its first two matching passages and labelled as saying something about recovery or not. Text such as "permanently deletes" counts as a statement. Text such as "deletes a recovery point" does not.

**Random sample.** To look for statements the vocabulary misses, we drew one delete operation at random from each of the 298 providers that have one (seed 20261225) and labelled it as clear, borderline or silent. Long texts were shortened to their opening and the sentences containing a wider list of related words.

**Current vendor definitions.** The directory contains old definitions. On 25 December 2026 we downloaded the current definitions of 18 vendors from their public repositories. Slack and Plaid have no delete operations. DigitalOcean's operations sit in separate files that we did not resolve. The other 15 are reported. Matches here were not labelled.

**Who labelled.** All labels were assigned by a large language model (Claude, Anthropic). The same model later read the relevant sentences of all 236 matching texts again and changed four labels from no to yes: three describe archiving, soft deletion or both, and one says that emptying a recycle bin is irreversible. The released labels mark these four. No person has checked the labels yet.

## 4 Results

### 4.1 Delete operations rarely mention recovery

| Measure | Value |
|:--|--:|
| Delete operations | 13,255 |
| Match the vocabulary | 265 (2.0%) |
| Say something about recovery, after labelling | 195 (1.5%) |
| 95% interval, resampling providers | 0.7% to 3.3% |
| Mean of the provider shares | 2.6% |
| Providers with at least one such operation | 39 of 298 (13.1%) |

: Table 1. Delete operations in the APIs.guru directory.

Of the matches, 70 (26%) were false, mostly names such as "recovery group" or "migration archive". Microsoft accounts for 4,313 of the delete operations. Without it, 189 of 8,942 (2.1%) say something about recovery.

The texts are short. The median is six words, 642 operations (4.8%) have no text at all, and 2,995 (22.6%) have five words or fewer. A typical one is "Delete a webhook".

### 4.2 A random sample agrees

Of 298 sampled operations, 6 are clear (2.0%; 95% Wilson interval 0.9 to 4.3). Five more are borderline, for example a text saying that a record is marked as deleted. Counting them gives 11 (3.7%; 2.1 to 6.5). The vocabulary found 5 of the 6 clear cases. It missed one because the definition misspells "irreversible".

### 4.3 Current definitions vary by vendor

Across the 15 vendors, 106 of 3,813 delete operations (2.8%) match. Microsoft Graph contributes 2,397 of these operations. The median vendor is at 4.9%. Figure 1 shows the spread.

::: figure
![Share of delete operations whose text matches the vocabulary, by vendor](figure-1.svg)

Figure 1. Share of delete operations whose text matches the vocabulary, in current definitions from 15 vendors. Matches were not labelled, so these are likely upper estimates.
:::

Vendors at the top use consistent sentences. Linode writes that deleting a resource "is a destructive action and cannot be undone". Asana says that a ticket moves to the trash, "where it can be restored".

### 4.4 One vendor has built its own field

Cloudflare's current definition carries `x-forge-require-confirmation` on 289 operations, including 215 of its 536 delete operations. The value is a prompt for a person, such as "This operation permanently deletes the MCP portal." This covers far more operations than its descriptions do (31 of 536 match). It also covers `POST` and `PUT` operations. But it is free text under a private name, so a program cannot tell from it whether an undo exists or which operation performs it.

## 5 Discussion

**Silence is ambiguous.** A definition that says nothing may describe a deletion that is final, one that can be reversed for 30 days, or one that is trivial to repeat. An agent cannot tell these apart, and neither can the person approving the call.

**The cost of stating it is low.** The vendors that do well mostly use one sentence per operation.

**Text alone is not enough.** A program needs to know whether the effect can be taken back, by which operation, and for how long. We have drafted an OpenAPI extension, `x-effect`, that records these facts [8]. It is one possible form. Cloudflare's field shows that others are possible, and a shared one would need agreement between vendors. A declaration is also only a claim by the API's owner, so a consumer should be slower to accept claims that lower its caution.

## 6 Limitations

- **Labels.** One model assigned every label, and its second reading is not an independent check. A human pass is needed to report agreement.
- **Corpus.** The directory is a collection, not a random sample of APIs. It holds old definitions and near-copies, such as several GitHub Enterprise versions counted as separate APIs.
- **Where we looked.** We did not read tag descriptions, response descriptions, introductions or documentation outside the definition. Some vendors may explain recovery there.
- **Method.** `DELETE` is a stand-in for destructive operations. Results for other methods could differ.
- **Truth.** We measure whether a definition says something, not whether it is correct.
- **Vendors.** The 15 vendors were chosen because their definitions are public and well known. They do not represent all vendors.

## 7 Conclusion

Public API definitions almost never tell a caller whether a deletion can be undone. That was tolerable when a developer read the documentation before writing the call. It is less so when an agent reads only the definition, and a person has a few seconds to approve.

## Data and code

The delete operations, labels, scripts and file hashes are at https://github.com/itguruhaseeb/kronborg/tree/main/research/can-it-be-undone. The script `analyse.py` recomputes the counts, shares and intervals in Section 4 from them. The vendors' definitions are identified by hash and not republished.

## Use of AI

Claude (Anthropic) wrote the analysis scripts, assigned the labels, checked the figures and citations, and drafted this text at the author's direction. The author read and approved the draft before that check, which corrected the four labels described in Section 3 and the figures that depend on them.

## References

1. R. Fielding, M. Nottingham, J. Reschke (eds.). HTTP Semantics. RFC 9110, 2022.
2. J. Yao, Z. Yang, Z. Wang, Y. Zhou, W. Ye. When Neither Side Confirms: Destructive Tool Approval Across MCP Servers and Hosts. arXiv:2611.02527, 2026.
3. D. Waghmare, S. Sufi. Can You Undo It? Reversibility Classes for AI Agent Actions. arXiv:2611.22075, 2026.
4. H. Mohammed Afsar. What a Random Draw from the MCP Registry Contains, and What Tool-Use Benchmarks Contain Instead. arXiv:2609.10962, 2026.
5. X. Luo, R. Zhang, H. Zhou, et al. The Name Is Not the Tool: Measuring Stale Authority in the Model Context Protocol. arXiv:2612.25397, 2026.
6. R. Rocha Lima, D. G. Assuncao Pinheiro, T. Medeiros de Menezes, et al. Making OpenAPI Documentation Agent-Ready: Detecting Documentation and REST Smells with a Multi-Agent LLM System. arXiv:2605.14312, 2026.
7. APIs.guru. OpenAPI Directory. https://github.com/APIs-guru/openapi-directory
8. H. Mohammed Afsar. Operation Effects, version 0.1 (draft). https://github.com/itguruhaseeb/kronborg/blob/main/standards/operation-effects.md
