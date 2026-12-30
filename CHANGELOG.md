# Changelog

This project follows [semantic versioning](https://semver.org). Before 1.0, a minor version can contain breaking changes, which are listed here.

## Unreleased

- Kronborg can be sponsored through GitHub Sponsors. The README has the link, `LICENSING.md` says how a sponsorship differs from a commercial license, and `GOVERNANCE.md` says that it buys no influence on decisions.
- Fixed: the quick start failed on macOS in two places. Reading the token from `.env` used an option that the grep of macOS does not have. And `scripts/demo.py` called the sample API at its address inside Docker's network, which a Mac cannot reach. The script has a new `--api-direct` option for the published port, as the end-to-end test already had, and it now says what to do when it cannot reach an address. A check runs the quick start's commands and the end-to-end test on macOS, for every pull request and once a week.
- The quick start and the deployment guide use the released image at `ghcr.io/itguruhaseeb/kronborg` (amd64 and arm64) and no longer build it first. `--build` still builds from the source.
- Citing: release 0.1.0 is archived at Zenodo. The DOI of that version is 10.5281/zenodo.25641310, and 10.5281/zenodo.25641309 always leads to the latest version. Both are in `CITATION.cff`, the README and the "How to cite" sections of the specifications and the study.
- Standards: the registry entry for `x-effect` was submitted to the OpenAPI Initiative as [OAI/spec.openapis.org#175](https://github.com/OAI/spec.openapis.org/pull/175) and is under review. The specification, the standards overview and the README say so.

## 0.1.0, 2026-12-25

First version.

- Compiler from OpenAPI 3.x, Swagger 2.0, HAR recordings and MCP servers to tool catalogs, with risk and findings
- Reviews tied to a content hash, optional two-person review, detection of upstream changes and quarantine
- MCP 2026-07-28 and older protocol versions at one URL
- Access rules, confirmation by a person, argument validation, limits, quotas and masking
- API keys and OAuth access tokens
- Search mode for large catalogs
- Tamper-evident audit log, Prometheus metrics and trace propagation
- Web console, management API and commands for CI
- Container image, Docker Compose file and Helm chart
- Operation Effects 0.1 (`x-effect`): specification, JSON Schema, 50 test vectors, implementations in Rust and Python. The gateway reads declarations as claims, publishes the ones in force to agents, and lets a reviewer accept the rest
- Tool Definition Digest 0.1: specification, test vectors, implementations in Rust, Python and JavaScript. Every published tool carries its digest, audit records and confirmations refer to it, and `kronborg digest` checks any MCP server against a lock file
- Sample order API with declared effects, `make demo`, and an end-to-end test (`make e2e`) that runs against any deployment
- "Can It Be Undone?", a study of what public API definitions say about undoing a deletion, with its data, labels and scripts (`research/can-it-be-undone`)
- Contributor guide, project governance, a written process for changing the specifications, a list of implementations, and checks in CI for the contributor agreement and for the licences of dependencies
- A page that checks an API definition in a browser (`site/`). It runs the compiler as WebAssembly, so the definition is not uploaded, and shows which operations change something without saying whether that can be undone, in a declaration or in words. `make site` builds and checks it, and a workflow publishes it to <https://itguruhaseeb.github.io/kronborg/>
- Operation Effects compares itself with two earlier extensions, SAP's `x-sap-operation-intent` and `x-intentops-semantics`, and cites the OpenAPI discussion by its real title. The registry entry names the page that checks a description in a browser
