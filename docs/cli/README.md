# CLI Tool

Status: Draft
Repository Type: cli-tool

## Repository Type Contract

This repository type owns command behavior, arguments, flags, config loading, exit codes, terminal output, JSON output, runtime compatibility, and shell integration contracts.

## Source of Truth

- Product decision: docs/product/02-spec.md
- Technical owner: 0disoft
- Related ADR: docs/adr/0001-initial-architecture-boundaries.md

## Required Decisions

- Command list and flag ownership: docs/cli/command-contract.md
- Exit-code taxonomy: docs/cli/output-and-exit-codes.md
- Machine-readable output contract: JSON output must be redacted and fixture-tested.
- Config precedence and default behavior: docs/cli/configuration.md
- Runtime compatibility floor: Node.js `>=24.0.0`.

## CLI Purpose

The CLI should make MCP policy review usable without writing host integration code first. It should
run a local stdio proxy, print a read-only host configuration descriptor, validate policies,
inspect discovered tools, and dry-run tool calls.

Host-specific descriptors target the official Codex and Gemini `mcp add` commands. They generate
registration argv only and never edit host configuration directly.

The live `run` command keeps stdout reserved for newline-delimited MCP JSON-RPC messages. Startup
errors and usage errors go to stderr, and audit events go to the selected profile's audit file or
the explicit `--audit-log` override.
Optional structured lifecycle metrics go to the JSON Lines file selected by `--ops-log`.
An optional `--ops-feature-flags` snapshot can hot-reload `mcp.ops.metrics.enabled` for that ops
file only. It cannot enable tools, change policy, suppress audit writes, or change approval results.
Help requests exit before the live proxy starts, so `--help`, `<command> --help`, and
`help <command>` may print usage text to stdout without starting an upstream process.

## CLI Non-Goals

- Managing remote MCP servers
- Providing a hosted policy UI
- Acting as a shell sandbox
- Persisting secrets
- Replacing host approval UX

## Review Blockers

- A command changes without updating help, examples, output, and exit-code expectations.
- JSON output exposes generated or existing file contents.
- Runtime compatibility changes without smoke validation.

## Try the development CLI offline

From the repository root, build once and use an unused output path. The generated profile
denies all calls. Compare it with the sample policy before deciding which rules to adopt.

```sh
pnpm build
cli=packages/cli/dist/main.js
node "$cli" init --output review-policy.json --profile local
node "$cli" doctor --policy review-policy.json --profile local
node "$cli" lint-policy --policy fixtures/policies/local-dev.json
node "$cli" diff-policy --before review-policy.json --after fixtures/policies/local-dev.json
node "$cli" simulate --policy fixtures/policies/local-dev.json --profile local \
  --tools fixtures/mcp/tools-list-basic.json --request fixtures/mcp/request-read-file.json --explain
```

The final command should show `allow` and `allow-public-files`. Repeat with
`--policy review-policy.json` to see a hidden tool denied. Neither simulation reads the target file.
See the [command contract](command-contract.md#local-policy-workflow-unreleased-04).

## Review a server's tools

```sh
node "$cli" tools snapshot --profile local --input fixtures/mcp/tools-list-basic.json --output tools.lock.json
node "$cli" tools diff --profile local --input fixtures/mcp/tools-list-basic.json --baseline tools.lock.json
node "$cli" tools verify --profile local --input fixtures/mcp/tools-list-basic.json --baseline tools.lock.json --json
```

Use a fresh output path. See [tools](command-contract.md) for capture and exit requirements.

## Local operations

```sh
node "$cli" audit summary --input audit.jsonl --ops-log ops.jsonl
node "$cli" audit tail --input audit.jsonl --limit 20
node "$cli" audit explain --input audit.jsonl --line 12 --json
```

For piped MCP sessions on a trusted POSIX terminal, opt into one-time approvals with
`run --approval-ui terminal --approval-timeout-ms 30000` alongside the usual policy,
profile and upstream options. See [the CLI contract](command-contract.md) for preview,
rotation and timeout behavior. Do not enable terminal approvals on a shared terminal.

## Manage independent local servers

From the repository root after building, inspect [the sample fleet](../../fixtures/fleet/local.json).

```sh
node "$cli" fleet check --fleet fixtures/fleet/local.json --json
node "$cli" fleet effective --fleet fixtures/fleet/local.json --server public --output public-policy.json
node "$cli" fleet registrations --fleet fixtures/fleet/local.json
node "$cli" run --fleet fixtures/fleet/local.json --server public
```

The final command serves one MCP client over stdin and stdout. Register one command per
server. The same tool name may appear on different connections. Only run trusted manifests.

## Replay a 1.0 case

After building, run the following offline example. Expect `approval_required` for the destination.
Omit `--approval-hook` to see the call denied when no reviewer is available.

```sh
node packages/cli/dist/main.js eval-call --policy fixtures/policies/roles-v2.json \
  --profile local --input fixtures/mcp/copy-case-v2.json --approval-hook --json
```

Use `mcp-security-proxy migrate` as described in the [migration guide](../library/migration-guide.md).

## Compare v2 policies offline

After building, try the same policy on both sides as a control. The capture contains
a normal copy and one with reversed paths. Expect zero expansions.

```sh
cli=packages/cli/dist/main.js
policy=fixtures/policies/roles-v2.json
node "$cli" diff-policy --before "$policy" --after "$policy" --profile local \
  --cases fixtures/mcp/copy-replay-v2.json --fail-on-expansion --json
```

For a second run, point `--after` at a candidate policy. Changing the destination
rule from approval_required to allow should return 3 for this example.
After a live session, locate a call with `audit tail --input audit-v2.jsonl --json`
and pass its invocationId to `audit trace --input audit-v2.jsonl --invocation <id>`.

## Verify a policy or fleet offline

After `pnpm build`, try the checked-in suites from the repository root.

```sh
cli=packages/cli/dist/main.js
node "$cli" check-policy --policy fixtures/policies/roles-v2.json --profile local \
  --cases fixtures/mcp/verify-copy.json --require-coverage --json
node "$cli" fleet verify --fleet fixtures/fleet/verify-v2.json \
  --cases fixtures/mcp/verify-fleet.json --require-coverage --json
```

The first command checks destination approval and a reversed-path denial. The second
checks four calls with the same tool and profile names on two servers. Each server permits
only its own directory. Both reports should have zero failures and complete coverage.
For CI, add `--before previous-fleet.json --fail-on-expansion` to the fleet command.
Use synthetic cases. See the [verification contract](command-contract.md#verification-suites-12-development).

## Replay multiple discovery pages

Run the bundled suite from the repository root after building.

```sh
node packages/cli/dist/main.js check-policy --policy fixtures/policies/roles-v2.json --profile local --cases fixtures/mcp/verify-pages.json --require-coverage --summary --json
```

Both cases use the same named capture. Expect two cases and zero failures.
Remove `--summary` to inspect each decision. For larger runs use
[JSONL verification](command-contract.md#paged-captures-and-streaming-verification-in-14)
with one standalone case per line.

## Explain a role decision

Run these commands from the repository root after building.

```sh
node packages/cli/dist/main.js eval-call --policy fixtures/policies/roles-v2.json --profile local --input fixtures/mcp/copy-case-v2.json --explain --approval-hook
node packages/cli/dist/main.js lint-policy --policy fixtures/policies/roles-v2.json
node packages/cli/dist/main.js init --tools fixtures/mcp/tools-list-basic.json --profile local --output draft.json
```

The source role matches `read-input`. The destination role matches `write-output`
and requires approval. Remove `--approval-hook` from the first command to see the
final denial when no approval path is available. The last command requires a fresh
output path and leaves every captured tool hidden.
