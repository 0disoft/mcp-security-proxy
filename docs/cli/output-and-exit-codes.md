# Output and Exit Codes

Status: Draft
Repository Type: cli-tool

## Repository Type Contract

This repository type owns command behavior, arguments, flags, config loading, exit codes, terminal output, JSON output, runtime compatibility, and shell integration contracts.

## Source of Truth

- Product decision: docs/product/02-spec.md
- Technical owner: 0disoft
- Related ADR: docs/adr/0001-initial-architecture-boundaries.md

## Output Principles

- Human output should explain what policy did and what the user can change.
- JSON output should be stable, redacted, and safe to pipe into tests or host integrations.
- Audit output should be JSON Lines and should not duplicate full raw tool arguments.
- Denial messages should name the rule, capability, and high-level reason without exposing secrets.
- A policy deny decision is a valid policy result, not a CLI crash.

## Provisional Exit Codes

| Code | Meaning |
| ---: | --- |
| 0 | Command completed successfully, including dry-run commands that return an allow or deny decision |
| 1 | Handled runtime failure outside normal policy decision flow |
| 2 | CLI usage error |
| 3 | Policy file parse or validation error |
| 4 | Upstream MCP server startup, protocol, or non-zero exit failure |
| 5 | Audit output failure |

## JSON Result Shape

The exact schema is not final, but JSON command output should follow this shape:

```json
{
  "ok": true,
  "command": "eval-call",
  "profile": "local-files",
  "decision": {
    "action": "deny",
    "evidence": [
      {
        "code": "policy.rule_deny",
        "ruleId": "deny-private-files",
        "capability": "file-read",
        "reason": "matched deny rule"
      }
    ]
  },
  "redaction": {
    "applied": true,
    "counts": {
      "secret": 1
    }
  }
}
```

## Config Snippet Shape

Successful `config-snippet --target stdio-json` output is the descriptor itself, without an `ok`
wrapper:

```json
{
  "command": "mcp-security-proxy",
  "args": [
    "run",
    "--policy",
    "./policy.json",
    "--profile",
    "local",
    "--",
    "node",
    "server.js"
  ]
}
```

The command and each argument are separate JSON strings; consumers must not join them into a shell
command. The output may contain user-supplied local paths, but it never contains policy file
contents, environment values, audit events, or upstream process output. Usage failures use exit
code 2, policy or profile failures use exit code 3, and errors go to stderr because no descriptor
was produced. User-supplied upstream arguments are reproduced exactly and may themselves be
sensitive; credentials must not be placed in argv or committed with generated host configuration.

For `--target codex-cli-json`, the outer descriptor invokes Codex without executing it during
generation:

```json
{
  "command": "codex",
  "args": [
    "mcp",
    "add",
    "secured-filesystem",
    "--",
    "mcp-security-proxy",
    "run",
    "--policy",
    "./policy.json",
    "--profile",
    "local",
    "--",
    "node",
    "server.js"
  ]
}
```

The Codex descriptor is registration instructions, not proof that it was executed or that an
authenticated Codex session successfully used a tool.

For `--target gemini-cli-json`, the descriptor explicitly selects project-scoped stdio
registration. Two consecutive separators at the proxy's upstream boundary are intentional:
Gemini's parser consumes one and writes the second into `.gemini/settings.json`.

```json
{
  "command": "gemini",
  "args": [
    "mcp",
    "add",
    "--scope",
    "project",
    "--transport",
    "stdio",
    "secured-filesystem",
    "mcp-security-proxy",
    "run",
    "--policy",
    "./policy.json",
    "--profile",
    "local",
    "--",
    "--",
    "node",
    "server.js"
  ]
}
```

The generator never emits Gemini's `--trust` option. This descriptor proves neither execution nor
an authenticated Gemini session.

## Review Blockers

- A command changes without updating help, examples, output, and exit-code expectations.
- JSON output exposes generated or existing file contents.
- Runtime compatibility changes without smoke validation.

## Unreleased 0.4 policy commands

All five commands accept `--json` and include `ok` and `command` in completed reports.
`init` returns `created`, `template` and `profile`. `doctor` returns `profile`, `checks` and
`warnings`. A null check denotes an unavailable probe. `simulate` returns `profile`, `stage`,
`visible` and `decision`. `lint-policy` returns `warnings` and `diff-policy` returns `changes`.
A policy denial, warnings or changes exit 0. In CI, inspect the arrays and decision action.
File creation failure, failed host checks or inaccessible audit output exit 1. Invalid arguments
or unreadable capture files exit 2. Invalid policies, missing profiles and incompatible audit
destinations exit 3. A failed diagnostic can return a completed report with `ok: false`.
Other JSON errors use `{ "ok": false, "error": { "code": 2, "message": "..." } }`.

`tools snapshot` reports a count. `tools diff` and `tools verify` report a changes array
with name and change fields. Verify exits 3 on differences. See [tools](command-contract.md).

`audit` reports use exit 0 on success and 2 for invalid options, malformed logs or a
missing selected line. `config-snippet --preview` returns a read-only JSON difference
report, with exit 0 even if arguments changed. Terminal rejection denies the individual
call. No terminal messages are written to MCP stdout.

`fleet check` prints IDs, rule counts and limits. `fleet registrations` emits descriptors
keyed by ID. `fleet effective` writes the policy exclusively and prints a confirmation.
Usage and existing output errors return 2. Manifest validation and unknown server IDs
return 3. Selected fleet sessions use the existing live exit codes.

## 1.1 development additions

A completed `diff-policy --cases` report with `--fail-on-expansion` returns 3 and
`ok: false` on observed expansion and includes the rows for review. A mismatched policy
identity returns 3. Invalid case input returns 2. An absent, ambiguous or oversized
`audit trace` selection returns 2. See the [command contract](command-contract.md).

## 1.2 verification suites

`check-policy --cases` and `fleet verify` return 0 when configured checks pass.
Invalid or duplicate cases and invalid option combinations return 2. Incompatible
policies, unknown server IDs, expectation mismatches, and triggered expansion or
coverage gates return 3. In a completed report, `failed` counts failed rows. A coverage
gate can return 3 with zero failed rows. Check `ok` and `complete` independently.
