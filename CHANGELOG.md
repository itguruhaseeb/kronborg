# Changelog

This project follows [semantic versioning](https://semver.org). Before 1.0, a minor version can contain breaking changes, which are listed here.

## 0.1.0, unreleased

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
