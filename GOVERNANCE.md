# Project governance

This says how decisions are made in Kronborg today. It is short because the project is small. It will change as people join, and this file will record how.

## Roles

| Role | Who | What it means |
|-|-|-|
| Maintainer | Haseeb Mohammed Afsar ([@itguruhaseeb](https://github.com/itguruhaseeb)) | Decides what is merged and released. Edits the two specifications. Is the contact for security reports and commercial licences. |
| Contributor | Anyone with a merged pull request | Named in the release notes. |
| Reviewer | Contributors the maintainer has asked to review one area, listed in [`.github/CODEOWNERS`](.github/CODEOWNERS) | Their approval is asked for on changes to that area. There are none yet. The usual way in is several merged pull requests in one area. |
| Implementer | Anyone who maintains a listed [implementation](standards/IMPLEMENTATIONS.md) of one of the standards | Asked for their view before a specification changes in a way that would break their implementation. |

## How decisions are made

- **Fixes, tests and documentation** are decided in review on the pull request.
- **New features and changes in behaviour** start as an issue. The maintainer decides and writes the reason in the issue.
- **Anything that makes the gateway less careful** is never changed quietly. This covers what is refused, what needs a person's confirmation and what reaches a model. Such a change needs an issue, a test for the case that must still be refused, and a line in the changelog.
- **The specifications** change as [`standards/PROCESS.md`](standards/PROCESS.md) says. Test vectors decide what a rule means.
- **Money** does not decide. A sponsor's issue or pull request is reviewed like anyone else's, and a sponsorship buys no feature, date or change to a specification.
- **Disagreement** is argued in the issue. The maintainer decides and writes down why. A decision can be reopened with new evidence.

## Licence and ownership

- The gateway is under the GNU AGPL v3, and a commercial licence is available. [LICENSING.md](LICENSING.md) explains both.
- Contributors keep the copyright to their work and sign the [contributor agreement](CLA.md), which lets the project offer both licences. Everything merged stays available under the AGPL or another licence approved by the Open Source Initiative.
- The specifications, schemas, test vectors and reference code under `standards/` have [permissive licences](standards/LICENSE.md), so that anyone can implement them in any product.
- Dependencies must have permissive licences. CI checks this.
- Use of the name and the logo is described in [docs/brand.md](docs/brand.md).

## What contributors can expect

- A first answer on an issue or a pull request within two working days in most cases.
- An answer to a security report as [SECURITY.md](SECURITY.md) says.
- Every breaking change listed in the [changelog](CHANGELOG.md).
- Credit, as [CONTRIBUTING.md](CONTRIBUTING.md) describes.

## How this may change

When the project has regular contributors, the intention is to give reviewers the right to merge in their areas and to write down how a reviewer is added and removed. If a standards body takes up one of the specifications, its text and its future move there, and the copy here stays as the record of the draft.

This document changes by pull request, decided by the maintainer.
