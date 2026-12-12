# Security Policy

Status: Draft

## Supported Versions

Security triage covers the latest published 0.2.0-alpha prerelease,
[0.2.0-alpha.5](docs/ops/publications/0.2.0-alpha.5.publication.json), and main.
Earlier prereleases have no separate backport commitment. See the [release policy](docs/ops/release.md).
The proxy enforces the MCP protocol boundary. It cannot sandbox the upstream process.
Use public issues for non-sensitive defects with synthetic reproductions only.

## Reporting a Vulnerability

Report vulnerabilities privately when they involve:

- bypasses of documented policy behavior
- raw secret, environment, prompt, path, or tool-argument exposure
- unsafe examples that encourage overbroad file, shell, network, or token access
- denial behavior that can be mistaken for OS sandboxing
- dependency, release, or package-distribution risks

Use the [private advisory flow](https://github.com/0disoft/mcp-security-proxy/security/advisories/new) when available. If that flow is unavailable, contact the
maintainer through a private channel before publishing exploit details.

## Public and Private Boundary

Public repository content may include source code, schemas, documentation, synthetic fixtures,
deny-by-default examples, and high-level threat-model notes.

Do not publish real user audit logs, real company policy files, real MCP server captures, private
credentials, reporter identities, embargoed bypass details, or exploit corpus data.

## Response Expectations

- Acknowledge actionable reports when maintainer availability allows.
- Keep exploit details private until a fix, mitigation, or disclosure decision exists.
- Add regression fixtures for confirmed bypasses using synthetic data only.
- Update documentation when a security boundary or limitation was unclear.


## Stable review policy

Before 1.0 review, 0disoft must demonstrate private intake, reproduction with
synthetic data, severity triage and a coordinated fix or mitigation. Prioritize
critical and high reports before promotion. Coordinate disclosure with the reporter
and publish affected and fixed versions and safe upgrade or rollback guidance after
remediation. Once 1.x ships, support the latest 1.x patch on the current minor
line. Older lines require explicit support decisions. This policy sets no guaranteed
response time. See the [stable review gate](docs/ops/stable-review.md).
