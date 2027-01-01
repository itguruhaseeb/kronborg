# Changelog

This project follows [semantic versioning](https://semver.org). Before 1.0, a minor version can contain breaking changes, which are listed here.

## 0.1.2, 2027-01-01

The rest of what the review behind 0.1.1 found, and a console that can be used on a phone. Everyone should upgrade. Nothing has to be run, and the notes on upgrading are at the end of the list.

- Sign-in with more than one issuer. Two issuers can give two people the same subject and two groups the same name, so with more than one issuer a name says which issuer it is from: `user:https://login.example.com#alice`. Access rules, limits, reviews and the audit log use that form. With one issuer nothing changes, and the long form works there too. Read the note on upgrading below the list.
  - A rule for a user or a group that names no issuer matches nobody once there are several. A new rule that can match nobody is refused (400). A stored one is listed for its server under `unmatched` with the reason, and the console marks the server as needing attention. While no issuer is trusted at all, a rule for a user or a group only waits for sign-in, and the console says that beside the rule without a warning.
  - Operator roles come from the groups of one issuer. With several issuers, name it with the new setting `KRONBORG_OIDC_OPERATOR_ISSUER` (Helm: `oidc.operatorIssuer`). Without it, operators sign in with operator tokens only.
  - Two-person review takes `user:alice` and `user:<issuer>#alice` for one person.
  - An issuer that does not answer no longer holds up callers who sign in elsewhere. Its keys are kept for an hour, read again at most every 30 seconds when a token names an unknown key, and the last ones stay valid while it is away.
- One name, one tool. Two services can arrive at the same tool name on a server, as `admin_users` of `crm` and `users` of `crm-admin` do. Saving such a server is refused (400), and so is approving a revision that would bring such a pair to a server (409). Both answers name the tools. A pair that is already stored is offered under neither name, and the server lists it under `clashes`.
- Two-person review and the credential. With two-person review on, only an administrator can store, replace or remove the credential of a service that has a live revision. A publisher gets 403 and what calls carry stays as it is. That includes the first credential of a service that went live without one. While nothing is live, a publisher stores the credential as before. Every change and every refused attempt is an audit record, and the service page shows who last changed the credential and when (`credential_changed`). Without two-person review nothing changes.
- Two-person review and MCP servers. Everyone who submitted a revision with an MCP server's address counts as an author of what that server lists later, not only the first person. That includes whoever points a service back to an address it had before.
- Masking covers more of what a model reads: the text of an error that quotes the upstream, links and embedded resources, the names of fields where a name is itself data, every field of a content block, text that is itself JSON wherever it stands, and card numbers that are bare numbers, however the number is written.
- Search mode: a search is a call. It counts against the server's rate limit and is in the audit log under `search_tools`.
- Audit log: the API pages without losing records that share a time. Pass the `at` of the last record as `before`. The line that the process log carries for each record now has all of its fields, so a shipped log can stand in for the table.
- `KRONBORG_ALLOWED_ORIGINS` works in browsers: pages from those origins get the answers a browser asks for first (CORS) at MCP endpoints.
- Console on a phone: nothing has to be scrolled sideways any more. A table is shown as a list of blocks, one for each row, with the heading of the column above each value. The table under the chart keeps to the width of the screen in any typeface and with larger text. The menu shows every page, and the dialog for registering a service fits the screen. Warnings on the review page wrap, and the bar with the decision is on the screen from the start.
- Console: the second button of a confirmation is called **Cancel**. Servers that need attention are marked in the list.
- A server can be sent back to the API as it was read: `POST` and `PUT` accept the fields that the API adds and leave them out.
- While a replica that runs 0.1.0 is still up, an address it set is attributed from its audit record. If that record is late, the gateway asks the log again for a minute and does not settle on a guess. The first start reads the log once for all services.
- A check of the console in a browser runs for every push: each page on a phone, on a phone with larger text and on a desktop, with no script errors, no warning on the sample data, nothing cut off or to be scrolled sideways on the phone, and every control reachable by keyboard. `make console-check` runs it locally.
- Upgrading from 0.1.1 or 0.1.0: nothing to run, and the database stays usable by both.
  - If you use one issuer or none, rules and names work as before.
  - If you use several issuers: rewrite `user:` and `group:` rules in the long form, which you can do before upgrading, and set `KRONBORG_OIDC_OPERATOR_ISSUER` if operators sign in with OAuth. Until then those rules match nobody and operators need operator tokens. The console shows which servers are affected.
  - If two-person review is on: changing the credential of a live service now needs the admin role.
  - If two of your services already share a tool name on a server, neither tool is offered until one is left out. The server's page names them.

## 0.1.1, 2027-01-01

A security release. Everyone who runs 0.1.0 should upgrade.

- Security: four protections of a person's decision are stricter. Read the note on upgrading below the list.
  - **Confirmation.** The question lists every argument on a line of its own, under the name of the field it sits in. Line breaks, invisible characters and characters that reorder text are written as escapes. When a call is too large to show whole, the first line says so and counts what is shortened or left out, the values that the tool's definition names come first, single fields before the items of lists, and then the shortest, a shortened value says how many characters are missing, the last lines name what has no line, and the audit record notes how much was shown.
  - **Declared previews.** A preview declared with `x-effect` counts only after a reviewer accepted it by name, with the new override `accept_preview`, also where the declared class agrees with the gateway's. The review shows it as the finding `effect_preview_claim`, and the comparison calls out a preview that is new or changed. Until it is accepted, a call in preview form is confirmed like any other and agents are not told about the preview.
  - **Two-person review.** Whoever chose the address a revision's content was read from, and whoever asked for the check that found it, count as its authors and cannot approve it. A revision lists them as `contributors`, and a service names who chose its source in `source_set_by`.
  - **Quarantine.** It ends only when a reviewer decides about the change at the source. Uploading, approving or rejecting another definition does not end it: the tools that still differ stay withheld. While tools are withheld, the quarantine setting cannot be switched off and the source address cannot be changed (409). A service shows the open difference as `drift`. Where no revision holds the change any more, a reviewer can keep the live revision (`POST /api/services/{id}/keep-live`, or the button on the service page), which is recorded. A decision against a change, by rejecting it or by keeping the live revision, is about the revision that was live then: the same content is not raised again while that one is live, and is raised again once another is.
  - The check for changes compares the source with the live revision at its address, also while another revision waits for review. Once a difference is on record, a check no longer replaces a revision that someone else put up for review.
  - Two requests that change one service at the same moment no longer undo each other, and two checks or uploads at the same moment no longer fail on the revision number.
  - More kinds of invisible text are found in descriptions: variation selectors after letters of any alphabet, filler and blank characters, and further direction and format marks. The joiners that Persian and emoji need are no longer reported where writing uses them.
- Upgrading from 0.1.0: nothing to run. This version keeps records that 0.1.0 did not, in a table of their own (`watches`) that 0.1.0 neither reads nor writes. The first start fills it before anything is served.
  - Who chose each service's source, taken from the audit log. Where the log cannot tell two people apart, both count as authors under two-person review. Where it names nobody, the review of a change from that source says so, and the rule cannot count that person until someone sets the source address again.
  - A record of each difference from a source that a check had found and nobody had reviewed, so that a quarantine holds from the first moment. That includes a difference whose revision was replaced by an upload under 0.1.0, which put the changed tools back into service then: with quarantine on, those tools are withheld again until a reviewer decides. The service page shows it, and offers **Keep the live revision** where that is the decision.
  - With several replicas, update them one after another as before, and finish soon. A replica that still runs 0.1.0 behaves as 0.1.0 does, so until the last one has stopped, what this release fixes is still possible through it. It cannot drop this version's records, and the updated replicas count what it did, such as a source address it set or a change it found and let go of, within a second or two. 0.1.0 still starts on the database afterwards, so going back is possible.
  - A preview is in force only once a reviewer accepts it by name. An acceptance made under 0.1.0, which did not show the preview, does not cover it: open the service, choose **Change tools**, accept the class and the preview and have the revision approved. Until then the tool's digest differs from before and calls in preview form are confirmed.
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
