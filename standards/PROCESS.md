# How the specifications change

This applies to [Operation Effects](operation-effects.md) and [Tool Definition Digest](tool-definition-digest.md). The editor of both is Haseeb Mohammed Afsar.

## Principles

1. **Vectors decide.** A rule without a test vector is not yet part of a specification. A change to a rule comes with the vectors that pin it down.
2. **Two implementations.** A change is merged when the Rust and the Python implementation in this repository both pass the new vectors. They share no code, so a rule that can be read two ways shows up as a disagreement. CI runs both.
3. **One question each.** Operation Effects answers what an operation does and whether it can be taken back. The digest answers whether a tool is the one that was approved. A proposal that answers another question belongs in a new document.
4. **Evidence over opinion.** A proposal is stronger with a real API or a real tool definition that the current text handles badly.

## Proposing a change

1. Open an issue with the "Standards" form. Say what is wrong or missing, give one concrete operation or tool definition, and say what you would change.
2. The discussion happens in that issue. The editor answers within a week and labels it `accepted`, `needs evidence` or `declined`, with the reason.
3. A pull request then changes the text, the vectors, the schema where there is one, and both implementations. `make standards` must pass.
4. A change that alters the expected result of an existing vector is a breaking change. It stays open for at least 14 days, and the maintainers of the [listed implementations](IMPLEMENTATIONS.md) are asked for their view in the issue.

Corrections to wording that change no result need only a pull request.

## Versions

- Both specifications are at 0.1. Until 1.0, a new minor version (0.2, 0.3) may break the one before. Each version is tagged in this repository, so the text of an older version stays readable.
- Where a format carries a version, such as `digestVersion` in a lock file, the value changes with the specification.
- A specification reaches 1.0 when two implementations that the editor did not write pass its vectors and the open questions listed in its text are closed.

## Credit

- The editor is named at the top of each specification.
- A person whose proposal changes a specification is named in its acknowledgements, with what they contributed.
- Every implementation is [listed](IMPLEMENTATIONS.md) with its author.

To cite a specification, use the entry in its "How to cite" section.

## Where the specifications may go

`x-effect` is meant for the OpenAPI Initiative's registry of extensions, and its entry is under review there as [OAI/spec.openapis.org#175](https://github.com/OAI/spec.openapis.org/pull/175). The digest is meant as input to the Model Context Protocol community's work on the identity of tools. If either is taken up there, the names under `_meta` move from this repository's prefix to neutral names, further changes are made in that body's process, and the text here stays as the record of the draft.

## Licence of contributions

The [contributor agreement](../CLA.md) applies here as in the rest of the repository. What is merged into this directory is published under [this directory's licences](LICENSE.md): CC BY 4.0 for the text, Apache-2.0 for schemas, vectors and reference code.
