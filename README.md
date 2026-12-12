# MCP Security Proxy

Status: Draft
Scope: general
Repository Type: cli-tool
Addons: library

MCP Security Proxy is a local policy boundary for Model Context Protocol servers. It runs in front
of one or more MCP servers, filters tool discovery, evaluates tool calls against explicit policy,
redacts sensitive audit fields, and records what was allowed or denied.

The project starts as a CLI and reusable library. The CLI should make local experimentation and
host integration easy. The library should let editors, CLI agents, and internal agent runners embed
the same policy and audit behavior without shelling out.

This is not an OS sandbox. It cannot stop a server process from doing work outside MCP messages.
Its job is narrower and sharper: inspect the MCP protocol boundary before an agent gets a tool or
before a tool call leaves the host.

## Quick Start

Node.js 24 or newer is required. Install the published CLI and the pinned filesystem MCP server:

```sh
npm install --global @0disoft/mcp-security-proxy-cli@0.2.0-alpha.5 @modelcontextprotocol/server-filesystem@2026.7.4
```

Then follow the [npm CLI Quick Start](packages/cli/README.md#quick-start) to create a deny-by-default
policy, validate it, and generate or apply a host registration. The example exposes only
`read_text_file` under one explicit lexical path. It does not turn the filesystem server into an OS
sandbox or protect against symlink and junction escapes outside the MCP argument boundary.

## Development CLI

The source build reports `1.9.0`. New policies use explicit discovery and per-argument
permissions. Try the [copy example](docs/cli/README.md#replay-a-10-case) and read the
[migration guide](docs/library/migration-guide.md) before switching existing profiles.

After `pnpm build`, run `node packages/cli/dist/main.js --version --json` to see the source
version and schema IDs. The [candidate installation check](docs/ops/release.md#candidate-installation)
uses isolated local archives. The public install above follows the approved release records.
See the [host compatibility matrix](docs/ops/ci.md#host-lifecycle-evidence) for tested combinations.

The [offline policy walkthrough](docs/cli/README.md#try-the-development-cli-offline) covers
initialization, diagnostics, rule review and request simulation from a source build. These
commands are pending release and are unavailable in the published alpha above.

Use the [policy comparison walkthrough](docs/cli/README.md#compare-v2-policies-offline)
to check approval changes before rollout. Use `audit trace` to follow one invocation.

In a 1.9.0 source build, add `--audit-completion` to a v2 run for result status and
timing. With rotation enabled, use `audit trace --input audit.jsonl --invocation <id> --archives 4 --json`
to include the four newest archives. See the [CLI contract](docs/cli/command-contract.md#invocation-trace-17).

[Verify policy and fleet expectations](docs/cli/README.md#verify-a-policy-or-fleet-offline)
with repeatable offline cases and optional CI checks for coverage and permission changes.

For [verified rollout in 1.9.0](docs/cli/command-contract.md#verified-policy-changes-in-18),
add `--watch-policy --reload-cases suite.json` to a v2 run. Preview a fleet change offline with
`mcp-security-proxy fleet plan --before current.json --fleet candidate.json --json`.

Try [multi-page replay](docs/cli/README.md#replay-multiple-discovery-pages) or use `--jsonl --summary` for large verification runs.

See [offline policy authoring](docs/cli/README.md#explain-a-role-decision) to explain individual roles and create a closed policy from a capture.

[Verify synthetic tool responses](docs/cli/command-contract.md#synthetic-results-in-16) and [filter structured results](docs/architecture/04-policy-model.md#structured-results-in-16) with v2 policies.

## Source Files

- AGENTS.md: agent working rules
- CHECKLIST.md: checklist router
- VALIDATION.md: validation names and reporting requirements
- .agents/context-map.md: agent route map
- docs/: design, operations, architecture, and engineering standards

## Initial Product Direction

Implemented foundation:

- stdio MCP proxy through `mcp-security-proxy run`
- deny-by-default sample policy
- explicit MCP method allowlist
- tool list filtering
- tool call allow/deny decisions
- path, command, and argument-level network policy matching
- upstream error data and sensitive error-message redaction
- JSON Lines audit events
- hot-reloadable OpenFeature gating for optional ops metrics, isolated from every security decision
- dry-run policy evaluation through `check-policy`, `inspect-tools`, and `eval-call`
- read-only `config-snippet --target stdio-json` output with policy/profile validation and exact
  upstream argv preservation
- read-only Codex registration descriptors verified with a pinned Codex CLI and isolated temporary
  `CODEX_HOME`
- read-only project-scoped Gemini registration descriptors verified with a pinned Gemini CLI,
  temporary home, and temporary project
- bounded JSON-RPC frame size and parsed depth guards
- stable decision evidence codes for audit consumers
- embeddable runtime approval hook API for approval-required tool calls

Still intentionally narrow:

- only stdio transport is implemented
- network policy is argument-level intent policy, not OS socket enforcement
- opt-in one-time POSIX terminal approvals with `run --approval-ui terminal`
- streaming `audit summary`, `audit tail` and `audit explain` plus optional log rotation
- [CLI options and examples](docs/cli/command-contract.md)
- the five `0.2.0-alpha.5` packages are published to npm with provenance; the exact publication
  receipt and post-publication registry evidence are tracked under `docs/ops/publications/`
- product packages intentionally remain MCP SDK-free; pinned SDKs are used only as isolated
  external compatibility clients

## Non-Goals

- Replacing OS sandboxing, containers, or endpoint security
- Hosting an MCP server marketplace
- Building an agent runtime
- Storing secrets or raw tool arguments in audit logs
- Supporting every MCP transport in the first version
- Claiming to block network sockets or file access that bypasses MCP messages

## Repository Hygiene

.editorconfig, .gitattributes, and .gitignore are generated to keep line endings,
binary diffs, local files, build outputs, caches, and secret files under control.

## License and Security

This repository is licensed under Apache-2.0. Security reporting and public/private data boundaries
are documented in SECURITY.md.

## Scope Notes

Implementation direction is TypeScript with pnpm, recorded in
docs/adr/0004-implementation-stack-direction.md. The current scaffold targets Node.js `>=24.0.0`
and keeps the root workspace and testkit private. The published `0.2.0-alpha.5` release record names
the five public npm packages and artifact boundaries, and the matching publication receipt records
the completed npm release and provenance checks. ADR 0008 keeps product packages independent from
MCP SDK runtime dependencies. The pinned external stdio client matrix is recorded in
docs/adr/0007-external-client-compatibility-matrix.md and backed by tracked JavaScript and Python
client fixture evidence. It is not a claim of compatibility with arbitrary MCP clients or servers.

### Multiple local servers

Use [one local manifest](fixtures/fleet/local.json) for common rules and per-server limits.
Run `mcp-security-proxy fleet check --fleet fixtures/fleet/local.json` to review it.
[Generate separate registrations](docs/cli/README.md#manage-independent-local-servers)
or embed the [runtime supervisor](docs/library/public-api.md#unreleased-08-runtime-and-cli).
Each connection has its own policy, tool names, request IDs and audit sink.
