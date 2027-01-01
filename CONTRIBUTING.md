# Contributing

Kronborg is young and has one maintainer, so a contribution here carries real weight. Code, documentation, test vectors, an implementation of one of the [standards](standards/README.md) in another language, and a report of where the gateway judged an API wrongly are all welcome.

Report vulnerabilities [privately](SECURITY.md), not in an issue.

## Ways to help

| If you have | You could |
|-|-|
| Ten minutes | Run `make demo` or `make e2e` and open an issue for anything that surprised you. Or run `kronborg lint` on an API definition you know well and tell us where the risk or the effect is wrong. |
| An hour | Take an issue labelled [`good first issue`](https://github.com/itguruhaseeb/kronborg/issues?q=is%3Aissue+is%3Aopen+label%3A%22good+first+issue%22). Each one says where the code is and how to check the result. |
| An afternoon or more | Take an issue labelled [`help wanted`](https://github.com/itguruhaseeb/kronborg/issues?q=is%3Aissue+is%3Aopen+label%3A%22help+wanted%22), or implement one of the standards in your language and add it to [the list of implementations](standards/IMPLEMENTATIONS.md). |
| An opinion about a standard | Open an issue with the "Standards" form. [The process](standards/PROCESS.md) says how a specification changes and how you are credited. |

Comment on an issue before you start, so two people do not do the same work. For a larger change that has no issue yet, open one first, so nobody builds something that will not be merged.

## Set up

You need Rust 1.90 or later and Node.js 22 or later.

```bash
(cd console && npm ci && npm run build)    # the server embeds the result
cargo test --workspace
```

For work on the console, run `kronborg serve` and, in `console`, `npm run dev`. To fill the gateway with sample data, use `make demo`.

## Before you open a pull request

```bash
make lint          # formatting, clippy and the licences of dependencies
make test          # unit and integration tests on SQLite
make standards     # the test vectors, against both implementations
make e2e           # the whole job of an agent against a local gateway and the sample API
make console-check # if you touched the console: every page in a browser, from a phone to a desktop, with long names and larger text, and by keyboard (needs Node.js with Playwright)
TEST_POSTGRES_URL=postgres://user:password@127.0.0.1:5432 cargo test -p kronborg   # creates its own databases
tests/conformance/run.sh        # if you touched the MCP endpoint
```

- Add a test that fails without your change.
- A change to what a caller may do, or to what reaches a model, needs a test for the case that must be refused.
- Update the documentation in the same pull request.
- A new dependency must have a permissive licence (MIT, Apache-2.0, BSD and similar). `make lint` checks this. [LICENSING.md](LICENSING.md) says why it matters.
- Tick the box for the [contributor agreement](CLA.md) in the pull request form. A check looks for it.

## How review works

- You get a first answer within two working days in most cases. If a week passes without one, say so in the pull request.
- CI must pass. It runs everything listed above, on SQLite and PostgreSQL, and builds the container image. A second check, `macOS`, runs the quick start's commands and the end-to-end test on a Mac, so a command in the README or in a script has to work with the tools a Mac has. `scripts/quickstart_check.py` checks that on your machine. GitHub sometimes has no Mac free and cancels that check before it starts. That says nothing about your change, and a maintainer runs it again.
- The first review is often written with an AI assistant on the maintainer's behalf, and says so. The maintainer decides what is merged.
- Code that decides what a caller may do gets a slower and closer review: `crates/server/src/call.rs`, the checks on outgoing addresses, and anything that touches keys or the audit log.
- Pull requests are squashed into one commit. Write the title as the commit message you would want to read in a year.

## Credit

Everyone whose change is merged is named in the release notes. A change to a specification is credited in that specification's acknowledgements. Implementations of the standards are listed with their authors.

## Where things are

See [Architecture](docs/architecture.md). Keep the compiler free of I/O, and keep every rule about a tool call in `crates/server/src/call.rs`, where one reader can check them together.

How decisions are made is in [GOVERNANCE.md](GOVERNANCE.md).
