# Changelog

This project follows [semantic versioning](https://semver.org). Before 1.0, a minor version can contain breaking changes, which are listed here.

## Unreleased

- Security: four protections of a person's decision are stricter. Read the note on upgrading below the list.
  - **Confirmation.** The question lists every argument on a line of its own, under the name of the field it sits in. Line breaks, invisible characters and characters that reorder text are written as escapes. When a call is too large to show whole, the first line says so and counts what is shortened or left out, the shortest values come first, a shortened value says how many characters are missing, and the audit record notes how much was shown.
  - **Declared previews.** A preview declared with `x-effect` counts only after a reviewer accepted the declaration, also where the declared class agrees with the gateway's. The review shows it as the finding `effect_preview_claim`, and the comparison calls out a preview that is new or changed. Until it is accepted, a call in preview form is confirmed like any other and agents are not told about the preview.
  - **Two-person review.** Whoever chose the address a revision's content was read from, and whoever asked for the check that found it, count as its authors and cannot approve it. A revision lists them as `contributors`, and a service names who chose its source in `source_set_by`.
  - **Quarantine.** It ends only when a reviewer approves or rejects the change at the source. Uploading, approving or rejecting another definition does not end it: the tools that still differ stay withheld, and the next check puts the change up for review again. While tools are withheld, the quarantine setting cannot be switched off and the source address cannot be changed (409). A service shows the open difference as `drift`.
  - The check for changes compares the source with the live revision at its address, also while another revision waits for review.
  - Two requests that change one service at the same moment no longer undo each other.
  - More kinds of invisible text are found in descriptions: variation selectors where ordinary text has none, filler characters, and further direction and format marks.
- Upgrading from 0.1.0: nothing to migrate. A tool whose definition declares a preview is published without it until a reviewer accepts the declaration: open the service, choose **Change tools**, accept the declaration and have the revision approved. Until then its digest differs from before and calls in preview form are confirmed. Revisions that wait for review keep working, and the rule about who chose the source applies to them too.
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
