# Releasing

1. Update the version in `Cargo.toml`, `deploy/helm/toolgantry/Chart.yaml`, `CITATION.cff` and `CHANGELOG.md`, and add `date-released` to `CITATION.cff`.
2. Push a tag such as `v0.1.0`. The release workflow publishes the image to `ghcr.io/itguruhaseeb/toolgantry`.
3. Create the GitHub release from the tag.

## A DOI for citations

Do this once, before the first release, when the repository is public:

1. Sign in to [Zenodo](https://zenodo.org) with GitHub.
2. Under **GitHub** in the account menu, switch on `toolgantry`.

Zenodo then archives each GitHub release and gives it a DOI, using `.zenodo.json`. Add the DOI that covers all versions to `CITATION.cff` as `doi:` and to the README.
