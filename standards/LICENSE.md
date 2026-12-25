# Licences for this directory

The gateway in this repository is under AGPL-3.0-only. This directory is not. A standard is only useful if anyone can implement it, in any product, under any licence. So everything here is under permissive terms:

| What | Licence | Text |
|-|-|-|
| The specifications: `operation-effects.md`, `tool-definition-digest.md`, `README.md`, `registry/` | [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/) | [`LICENSES/CC-BY-4.0.txt`](LICENSES/CC-BY-4.0.txt) |
| Schemas, test vectors and reference code: `schemas/`, `vectors/`, `reference/` | [Apache-2.0](https://www.apache.org/licenses/LICENSE-2.0) | [`LICENSES/Apache-2.0.txt`](LICENSES/Apache-2.0.txt) |

You can implement either specification without using any code from this repository. The Rust implementation in `crates/compiler/` is part of the gateway and stays under the gateway's licence. The Python implementation in `reference/` is here so that there is one you can copy.

Copyright 2026 Haseeb Mohammed Afsar.
