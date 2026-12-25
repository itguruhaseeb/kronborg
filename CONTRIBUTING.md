# Contributing

Bug reports, documentation fixes and code are all welcome. For a larger change, open an issue first, so nobody builds something that will not be merged.

Report vulnerabilities [privately](SECURITY.md), not in an issue.

## Set up

You need Rust 1.90 or later and Node.js 22 or later.

```bash
(cd console && npm ci && npm run build)    # the server embeds the result
cargo test --workspace
```

For work on the console, run `toolgantry serve` and, in `console`, `npm run dev`. To fill the gateway with sample data, use `scripts/demo.py`.

## Before you open a pull request

```bash
cargo fmt --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
TEST_POSTGRES_URL=postgres://user:password@127.0.0.1:5432 cargo test -p toolgantry   # creates its own databases
tests/conformance/run.sh        # if you touched the MCP endpoint
```

- Add a test that fails without your change.
- A change to what a caller may do, or to what reaches a model, needs a test for the case that must be refused.
- Update the documentation in the same pull request.
- Agree to the [contributor agreement](CLA.md) in your first pull request. [LICENSING.md](LICENSING.md) says why it exists.

## Where things are

See [Architecture](docs/architecture.md). Keep the compiler free of I/O, and keep every rule about a tool call in `crates/server/src/call.rs`, where one reader can check them together.
