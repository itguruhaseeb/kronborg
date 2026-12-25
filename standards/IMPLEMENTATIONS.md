# Implementations

Software that implements [Operation Effects](operation-effects.md) or [Tool Definition Digest](tool-definition-digest.md). An implementation is listed when its author states that it passes the test vectors of the version named, and says how to run that check.

## Operation Effects

| Implementation | Language | Version | Vectors | Author |
|-|-|-|-|-|
| [Kronborg compiler](../crates/compiler/src/effect.rs) | Rust | 0.1 | 50 of 50, in CI | Haseeb Mohammed Afsar |
| [Reference](reference/effects.py) | Python, standard library only | 0.1 | 50 of 50, in CI | Haseeb Mohammed Afsar |

## Tool Definition Digest

| Implementation | Language | Version | Vectors | Author |
|-|-|-|-|-|
| [Kronborg compiler](../crates/compiler/src/digest.rs) | Rust | 0.1 | 19 definitions, 4 refusals, 2,244 numbers, in CI | Haseeb Mohammed Afsar |
| [Reference](reference/digest.py) | Python, standard library only | 0.1 | 19 definitions, 4 refusals, 2,244 numbers, in CI | Haseeb Mohammed Afsar |
| [Vector generator](reference/make-vectors.mjs) | JavaScript (V8) | 0.1 | Produces the expected values | Haseeb Mohammed Afsar |

## Add yours

Open a pull request that adds one row. Say in the description how to run your implementation against the vector files:

- [`vectors/effects.json`](vectors/effects.json) for Operation Effects. Section 13 of the specification describes the format.
- [`vectors/digests.json`](vectors/digests.json) and [`vectors/numbers.json`](vectors/numbers.json) for the digest. Section 9 of the specification describes the format.

Your implementation can live anywhere and have any licence. The vectors are under Apache-2.0, so you can copy them into your own tests.

If a vector is unclear, or your implementation disagrees with it and you think the vector is wrong, open an issue with the "Standards" form. That is the most useful report a specification can get.

## Wanted

- TypeScript, Go, Java and C# implementations of either specification.
- A rule set for an OpenAPI linter, such as Spectral or Redocly, that checks `x-effect` against [the schema](schemas/x-effect.schema.json) and reports operations that change something and declare nothing.
- A check in an MCP client or SDK that compares the digest of each listed tool with the one that was approved.
