# Can It Be Undone? What Public API Definitions Tell an AI Agent

Haseeb Mohammed Afsar, preprint, version 1, 25 December 2026. Not peer reviewed.

**[Read the paper (PDF)](can-it-be-undone.pdf)** or [its source](paper.md).

We looked at 13,255 delete operations in 2,628 public API definitions. Only 195 of them (1.5%; 95% interval 0.7 to 3.3) say anything about whether the deletion can be taken back. An AI agent, or the person asked to approve its call, usually cannot tell from the definition.

All labels were assigned by a language model. No person has checked them yet. The paper lists this and other limits in Section 6.

## Reproduce

```bash
python3 analyse.py    # recomputes the paper's counts, shares and intervals from data/
```

It needs only the Python standard library and takes about a second.

| Path | Contents |
|-|-|
| `data/deletes.jsonl.gz` | The 13,255 delete operations, with their summaries and descriptions |
| `data/corpus.json` | Counts of files and operations in the directory |
| `data/match-labels.csv` | The 236 distinct texts that match the vocabulary, and their labels. Texts are cut at 400 characters. |
| `data/sample-labels.csv` | The random sample of one operation per provider, and its labels |
| `data/vendors.csv` | Counts for current definitions from 15 vendors |
| `data/vendor-sha256.txt` | Hashes of the vendor files that were read on 25 December 2026 |
| `extract.py` | Rebuilds `deletes.jsonl.gz` and `corpus.json` from the APIs.guru directory at commit `f04b8d0` |
| `vendors.py` | Rebuilds `vendors.csv` from downloaded vendor files |

Corrections are welcome as an issue, especially a label you disagree with.

## Licences

The paper and the labels are under [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/), the scripts under [Apache-2.0](https://www.apache.org/licenses/LICENSE-2.0). The operations come from the [APIs.guru OpenAPI directory](https://github.com/APIs-guru/openapi-directory), which is published under CC0 1.0. Copyright in the original descriptions, if any, stays with their owners.

## Cite

```bibtex
@misc{mohammedafsar2026undone,
  author = {Mohammed Afsar, Haseeb},
  title  = {Can It Be Undone? What Public API Definitions Tell an AI Agent},
  year   = {2026},
  note   = {Preprint, version 1. Archived with Kronborg v0.1.0},
  doi    = {10.5281/zenodo.25641310},
  url    = {https://github.com/itguruhaseeb/kronborg/tree/main/research/can-it-be-undone}
}
```
