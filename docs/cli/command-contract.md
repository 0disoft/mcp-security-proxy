# Command Contract

Status: Draft
Repository Type: cli-tool

## Repository Type Contract

This repository type owns command behavior, arguments, flags, config loading, exit codes, terminal output, JSON output, runtime compatibility, and shell integration contracts.

## Source of Truth

- Product decision: docs/product/02-spec.md
- Technical owner: 0disoft
- Related ADR: docs/adr/0001-initial-architecture-boundaries.md

## Required Decisions

- Command list and flag ownership: dry-run commands are implemented; live `run` starts an upstream
  stdio MCP process behind the runtime message gate.
- Exit-code taxonomy: docs/cli/output-and-exit-codes.md
- Machine-readable output contract: JSON output must never include raw secret-bearing payloads.
- Config precedence and default behavior: explicit CLI flags override policy file paths and profile
  selection; policy decisions remain file-owned.
- Runtime compatibility floor: Node.js `>=24.0.0`.

## Provisional Commands

### `mcp-security-proxy run`

Implemented for newline-delimited stdio MCP servers. The command starts the upstream process named
after `--`, gates client and upstream JSON-RPC lines through policy, writes only MCP messages to
stdout, and writes JSON Lines audit events to the selected profile's `audit.path`. An explicit
`--audit-log` overrides that path.
When `--ops-log` is supplied, the command also writes structured JSON Lines lifecycle and policy
reload metrics to that file. Ops events are diagnostic and do not replace audit events.
`--ops-feature-flags <path>` may accompany `--ops-log` to hot-reload only the
`mcp.ops.metrics.enabled` boolean. The provider default is enabled, preserving existing
`--ops-log` behavior when the key is absent. The flag cannot affect policy or audit behavior.
Upstream stderr is not relayed to stdout or copied into audit logs; the runtime records only a
redacted stderr line-count summary.

Required inputs:

- policy path
- profile name
- `--` separator followed by the upstream server command
- profile with a file audit destination and path

Optional inputs:

- audit output path override
- `--shutdown-grace-ms <0..2147483647>` controls how long `run` waits after client input closes
  before terminating the upstream process tree. The default is 1000 ms. Managed shutdown uses a
  POSIX process group or Windows `taskkill.exe /T`, then escalates to forced termination.
- `--max-frame-bytes <1..16777216>` controls the maximum UTF-8 byte length of one JSON-RPC line.
  The default is 1048576 bytes.
- `--max-json-depth <1..256>` controls the maximum parsed JSON nesting depth. The default is 64.
- `--ops-log <path>` writes optional lifecycle and bounded counter events as JSON Lines.
- `--ops-feature-flags <path>` watches a stable OpenFeature local-provider snapshot and gates only
  `--ops-log` event writes. It requires `--ops-log`; invalid replacements retain the last valid
  snapshot.
- `--watch-policy` watches the policy file's parent directory and atomically replaces the active
  policy only after full validation. The active profile and audit contract must remain available
  and unchanged. Rejected candidates leave the previous policy active.

On Windows, `run` resolves the operating system's absolute Windows PowerShell path instead of using
`PATH`, starts a non-interactive guardian with a minimal environment, and establishes a nested Job
Object with `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` before spawning the upstream command. The guardian
receives only the proxy PID, never the upstream argv or policy contents. If the guardian cannot
start, compile its fixed Win32 binding, or assign the proxy to the Job, `run` fails with exit code 4
before starting the upstream. Abrupt proxy termination then closes the last Job handle through the
guardian and reclaims the upstream tree. On POSIX, a detached Node guardian receives a bounded
startup control frame before MCP traffic and treats proxy-pipe EOF as parent death. It reclaims the
dedicated upstream process group after the same shutdown grace; deliberately re-sessioned descendants
still require an external supervisor.

### `mcp-security-proxy config-snippet`

Implemented as a read-only host configuration generator. The command requires a supported
`--target`, a valid policy path and existing profile, and an explicit `--` separator before the
upstream command. It emits exactly one JSON object with `command` and `args` fields. Arguments remain
an array so spaces, quotes, and Windows paths are not reconstructed through a shell string.

`--proxy-command <path>` selects the proxy executable stored in the output and defaults to
`mcp-security-proxy`. The command reads the policy only to validate it and confirm the profile. It
does not emit policy contents, inspect environment values, start a process, or modify policy and
host configuration files. Control characters in generated values are rejected. Supplied upstream
arguments are reproduced verbatim, so users must not put credentials or secret values in argv.

`--target codex-cli-json` additionally requires `--name <server>` and wraps the proxy descriptor as
`codex mcp add <server> -- <proxy> [args...]`. `--codex-command <path>` selects the Codex executable
stored in that descriptor and defaults to `codex`. Generation does not execute Codex or modify
`CODEX_HOME`; the descriptor changes Codex configuration only if a user explicitly runs it.

`--target gemini-cli-json` requires an underscore-free `--name <server>` and emits project-scoped
stdio `gemini mcp add` argv. `--gemini-command <path>` selects the executable and defaults to
`gemini`. The doubled `--` at the nested upstream boundary is intentional: Gemini consumes one
separator while storing the second as part of the proxy argv. Generation never writes
`.gemini/settings.json` and never enables Gemini's `--trust` option.

### `mcp-security-proxy check-policy`

Implemented. Validates policy syntax, schema version, method policy, profiles, rules, audit
settings, and redaction settings without starting a server.

### `mcp-security-proxy inspect-tools`

Implemented for captured tool-list JSON files. Reports inferred capabilities, classifier evidence,
and whether the selected profile has covering policy rules.

### `mcp-security-proxy eval-call`

Implemented for captured normalized tool-call JSON files. Evaluates one call against policy and
prints the decision without forwarding it.

## Flag Principles

- `--help`, `<command> --help`, and `help <command>` print CLI usage without loading policy files,
  starting upstream processes, or writing audit events.
- `--json` returns machine-readable summaries only.
- `--policy` points to the local policy file.
- `--profile` selects the server policy profile.
- `--input` points to captured tool-list or tool-call JSON for dry-run commands.
- `--target` selects `stdio-json`, `codex-cli-json`, or `gemini-cli-json` output.
- `--name` supplies the safe MCP server name required by host-specific targets.
- `--proxy-command` selects the proxy executable referenced by `config-snippet` without invoking it.
- `--codex-command` selects the Codex executable referenced by `codex-cli-json` without invoking it.
- `--gemini-command` selects the Gemini executable referenced by `gemini-cli-json` without invoking it.
- `--approval-hook` marks approval hook availability for dry-run call evaluation.
- `--audit-log` optionally overrides the selected profile's JSON Lines audit file for live proxy
  behavior. CLI `run` rejects profiles configured with `audit.destination: stdout`.
- `--ops-log` selects optional JSON Lines operational metrics output for live proxy behavior.
- `--ops-feature-flags` selects an optional local OpenFeature snapshot whose
  `mcp.ops.metrics.enabled` boolean controls only operational metric emission.
- `--shutdown-grace-ms` selects the live proxy shutdown grace window in milliseconds.
- `--max-frame-bytes` and `--max-json-depth` select live proxy frame guards.
- `--watch-policy` opts live `run` into atomic policy replacement and accepts no value.

`run` does not support `--json` because stdout is reserved for MCP protocol messages after the live
proxy starts. `run --help` exits before startup and may print usage text to stdout.
The upstream command must appear after an explicit `--` separator so CLI flags and upstream argv
cannot be confused.
`config-snippet` also requires that separator and preserves every upstream argument as a distinct
JSON array entry. It does not accept `--json` because its successful output is already the exact
JSON descriptor.
The CLI `run` command rejects `--approval-hook`. Use the terminal option below for local review. The `eval-call`
command may still use `--approval-hook` to dry-run how a call would classify when a hook is
available.

An accepted watched replacement clears remembered discovery state and aborts pending approval
hooks with the stable `policy.reloaded` decision code. It does not cancel calls already forwarded
upstream. Read, validation, active-profile, audit-change, watcher, and runtime-validation failures
are reported with stable redacted ops codes and never echo policy contents.

Ops feature snapshot updates are applied through OpenFeature
`PROVIDER_CONFIGURATION_CHANGED`. Read, parse, watch, or evaluation failures emit only stable
stderr reason codes and keep the last valid snapshot. Security decisions, audit events, and
upstream lifecycle are deliberately outside this flag boundary.

## Review Blockers

- A command changes without updating help, examples, output, and exit-code expectations.
- JSON output exposes generated or existing file contents.
- Runtime compatibility changes without smoke validation.

## Local policy workflow (unreleased 0.4)

These commands support `--json`. Only `init` writes a file. None start an upstream, register a
host, invoke an approval hook or append an audit event. Use non-sensitive profile and rule IDs
because the diagnostics identify them.

### `mcp-security-proxy init`

`init [--template local-dev] [--output <path>] [--profile <name>] [--tools <path>]` creates a new policy.
Defaults are `policy.json` and profile `default`. The local-dev template starts with no rules,
denies all tool calls and selects fail-closed file auditing at `audit.jsonl` relative to the
working directory of the proxy. It never grants access from the repository example policy.
Existing files are never replaced. The CLI requests mode 0600 where supported.

### `mcp-security-proxy doctor`

`doctor --policy <path> [--profile <name>] [--host-config <path>]` checks the Node runtime,
profile (default `default`), distinct file audit destination and current write permissions.
A missing log requires a writable parent directory. The probe does not create or modify the log.
The optional JSON file must contain one descriptor generated by `config-snippet` for stdio,
Codex or Gemini using the same policy path string and profile. The check covers registration
argument layout. It does not execute commands, check credentials or confirm host installation.
An empty rule set, approval rules without a CLI hook or best-effort audit mode yield warnings.

### `mcp-security-proxy simulate`

`simulate --policy <path> --tools <path> --request <path> [--profile <name>] [--explain]`
replays one complete tools/list result or JSON-RPC response and a tools/call JSON-RPC request
through a fresh ProxySession. Use the default profile unless specified. The session applies
the normal frame limits to compact JSON. A non-final page is rejected. No tool runs. Approval
requirements fail closed as in the standalone CLI. Use `--explain` for the decision stage,
visibility, evidence codes, capabilities and rule IDs. JSON always includes the decision.
Supply normalized calls to `eval-call` instead.

### `mcp-security-proxy lint-policy`

`lint-policy --policy <path> [--profile <name>] [--approval-hook]` reviews all profiles or a single selected
profile. It flags duplicate rules, different actions for identical selectors, broader
argument-independent denies covering all selected tools and capabilities, and rules trying
to allow only the unknown capability. Conflicting actions require review. A finding does not
prove that a rule is unreachable. Tool, capability and method selector order is ignored.
Matcher arrays retain their order, including command arguments.

### `mcp-security-proxy diff-policy`

`diff-policy --before <path> --after <path>` compares validated policies by profile and rule ID.
Review any `possible_expansion` first. This includes removed denies, removed approval requirements,
added allowances and scope edits. `restricted` describes a change in the restrictive direction.
`review` covers ordering, redaction and audit changes. These are conservative structural findings.
Run representative simulations on both policies to confirm actual behavior. A rename appears
as removal and addition. Rule changes include the prior or new action when available. Output omits matcher values, audit paths and replacement strings.

### `mcp-security-proxy tools`

Use one distinct `--profile` per upstream server. Supply a complete raw tools/list result
or JSON-RPC success response, or a complete page chain via `--input`. Partial captures and duplicate
tool names are rejected. Input and baseline files are limited to 16 MiB and 4,096 tools.

- `tools snapshot --profile local --input capture.json --output tools.lock.json` creates
  a new file exclusively. Review the source capture before trusting its fingerprints.
- `tools diff --profile local --input capture.json --baseline tools.lock.json` lists added,
  removed and changed names. A successful comparison exits 0 even with changes.
- `tools verify --profile local --input capture.json --baseline tools.lock.json` exits 3 on
  drift. Invalid baseline structure or a mismatched server ID also returns 3. Usage, file
  and capture errors return 2.

All three accept `--json`. No upstream process runs. Snapshot output contains only serverId,
names and SHA-256 fingerprints. Embed that object into the matching profile as described in
[the policy model](../architecture/04-policy-model.md). The proxy never auto-accepts drift.

### Local approvals and log options for run

`--approval-ui terminal` opts into one-time POSIX prompts. Run with piped MCP stdin/stdout
and a trusted controlling terminal. The helper shows profile, tool, capabilities, rule IDs,
evidence codes, counts of redacted facts and the remaining time at dispatch. Enter denies.
Type `cancel` to dismiss or type the exact displayed `allow` phrase including its eight
hex digits. No other input grants access. Unsafe or oversized labels, a missing terminal,
timeout, Windows and stale approvals fail closed. The default `--approval-timeout-ms` is
30000, including queue time. Range 1..2147483647. No remembered approvals.

Enable rotation with both `--rotate-bytes` (positive safe integer) and `--keep-logs`
(1..100 archives per destination). Defaults leave rotation and deletion disabled.
`doctor --ops-log <path>` checks write access and separation alongside the audit target.
See [observability](../ops/observability.md) for operational requirements.

### `mcp-security-proxy audit`

Read a local JSONL file with `--input <path>`. All three operations accept `--json`.
Malformed records, unknown codes and lines exceeding 1 MiB return exit 2. Reports use
projected fields and never print raw evidence reasons or request arguments.

- `audit summary` counts call decisions by tool and denial codes. Approved calls are
  included in allowed calls. Result redactions are excluded from the call count.
  Approval latency uses available duration samples. Optional `--ops-log <path>` counts
  policy reload events across the supplied ops file separately.
- `audit tail --limit 20` returns the last 1..1000 events in order. Default 20.
  This command stops at EOF.
- `audit explain --line 12` selects a one-based file line and explains the decision
  using local guidance. Missing lines return exit 2.

### Host preview

Add `--preview <path>` to `config-snippet` to compare a saved command/args descriptor.
The JSON report lists the target, whether the executable changed and changed zero-based
argument positions. No values are printed and no files are modified. A difference exits 0.
Use `doctor --host-config` to check registration structure for the selected profile.

### `mcp-security-proxy fleet`

A trusted local `msp.fleet.v1` manifest binds 1..32 named upstream commands to independent
stdio sessions. See [the example](../../fixtures/fleet/local.json) and
[the composition rules](../architecture/04-policy-model.md). The CLI accepts local JSON
files up to 16 MiB. No upstream is started by these offline operations.

- `fleet check --fleet <path> [--json]` validates every server and reports IDs, rule counts
  and resource limits without printing commands, arguments or policy values.
- `fleet registrations --fleet <path>` emits a JSON object keyed by server ID. Each entry
  contains a proxy command and argv with an absolute manifest path. The host launches
  one process per entry. Descriptors are host-neutral and do not modify host settings.
- `fleet effective --fleet <path> --server <id> --output <new-path> [--json]` exclusively
  creates a standalone policy file. Review it locally before launch. The full policy can
  contain sensitive matcher values. Only the confirmation goes to stdout.

### `mcp-security-proxy run --fleet <path> --server <id>`

This live variant selects exactly one server. No trailing command, policy overrides,
limit overrides or live reload are accepted. Optional flags are `--ops-log`,
`--approval-ui terminal` and the paired rotation flags. Give every session a distinct
ops file. A malformed manifest, missing binding, invalid policy or conflicting audit
path fails before spawn with exit 3. Unsupported flags or extra argv return 2. Live
stdout remains reserved for the selected server's MCP messages.

### `mcp-security-proxy migrate` (1.0 development)

- `migrate policy --from old.json --out new.json [--profile local --cases cases.json] [--json]`
- `migrate fleet --from fleet.json --out new-fleet.json [--json]`
- `migrate verify --before old.json --after new.json --profile local --cases cases.json [--json]`

Conversion creates a new file exclusively. The output requires review. Verification replays a
nonempty array of cases in fresh sessions with approval availability simulated. It reports
visibility, action and reason codes without echoing arguments. A visibility or action difference
returns 3. Reason-only differences are informational. Invalid case format returns 2.
The default profile is `default`. See the [migration guide](../library/migration-guide.md).

The source CLI reports `1.9.1` with `--version`. Its `init` writes a closed v2 policy.
With a v2 policy, `eval-call --input` takes one case with `tools` (complete tools/list
result, response or ordered pages) and `request` (tools/call JSON-RPC request). The v1 input stays a normalized
call. `--approval-hook` previews a pending review without granting it. Neither mode executes a tool.

For v2 baselines use `tools snapshot|diff|verify --server <id>` with the profile's serverId.
The legacy `--profile` alias remains available. Supplying both selectors returns 2.

### Observed policy impact (1.1 development)

`mcp-security-proxy diff-policy --before old.json --after candidate.json --profile local --cases cases.json [--fail-on-expansion] [--json]`
retains the static changes and adds one row per case. Both policies must be v2 with the same
selected profile and server ID. The profile defaults to `default`. Supply 1–256 cases using
the v2 eval-call format. Use a complete discovery capture with exactly one definition of
the requested tool. Both sides preview approvals in isolated sessions without an upstream.

Each row has a zero-based index, before and after visibility, action and evidence codes,
changed and expanded flags, and changed roles keyed by binding ID. A newly visible tool or
an increase from deny to review or allow, or from review to allow, counts as expansion.
If a candidate call can proceed directly or after review, relaxing a role or removing a
denial or review requirement also counts. A renamed review role can therefore require review.
The gate returns 3 if any case expands. Without the gate a successful report returns 0.
Static findings and changed rule IDs alone do not trip the gate. Without cases the original
static comparison remains available. The gate and profile selector require cases.

### Invocation trace (1.7)

Use `run --audit-completion` with v2 policy to emit `call-completed` for observed invocation
outcomes. The completion status is `forwarded`, `redacted`, `denied`, `invalid_format`,
`call_denied`, `upstream_error` or `tool_error`. Duration includes approval wait and elapsed
time from registration through result inspection. Local denials include only approval wait.
Both times are in milliseconds. A forwarded decision does not confirm client delivery.
Use `--ops-latency` with `--ops-log <path>` for stage histograms.

Trace reports `status` from completion, falls back to explicit denial or redaction evidence
and otherwise reports `incomplete`. Optional `--archives N` selects the newest 1–32 managed
archives under `<input>.msp-archives` and scans oldest first, then the active file.
Line numbers span the selected files.

`mcp-security-proxy audit trace --input audit.jsonl --invocation <id> [--archives N] [--json]` scans the active
log by default. Copy the ID from a v2 call shown by `audit tail` or `audit explain`.
The output contains up to 64 projected events. A trace can include a subsequent result
denial or redaction. A normal result may produce no separate event. A missing ID, conflicting
session, server, profile, revision, tool, descriptor or generation, or excess records returns
2. Legacy events have no invocation ID and never join a trace. Raw arguments, result content
and evidence reason text are excluded.

### Verification suites (1.2 development)

- `mcp-security-proxy check-policy --policy <path> --profile <name> --cases <suite> [--require-coverage] [--jsonl] [--summary] [--json]`
- `mcp-security-proxy fleet verify --fleet <candidate> --cases <suite> [--before <baseline> [--fail-on-expansion]] [--require-coverage] [--jsonl] [--summary] [--json]`

Use a v2 policy or v2 fleet and a [verification array](../../packages/contracts/schemas/verification.v1.schema.json)
with 1–256 cases and at most 16 MiB of UTF-8 JSON. Each case has a unique short `id`,
`serverId`, `tools`, `request` and `expect`. Use synthetic, non-sensitive labels.
The tools/list capture must be complete with exactly one
definition of the requested tool. The request is a tools/call JSON-RPC request.
The single-policy profile defaults to `default`. The fleet uses each effective profile
and its frame and depth limits. No command starts an upstream or invokes an approval hook.

Each expectation requires `visible` and `action`. For `approval_required` supply
`approvals` with the exact set of pending binding IDs, including any generated requirements
such as `@definition`. For other actions omit it or use an empty array. Optional `rules`
and `codes` compare exact sets of matched rule IDs and evidence codes. Order is ignored.
Duplicate labels, duplicate case IDs, unknown expectation fields and invalid captures
are errors. A denial that matches its expectation passes.

The JSON report includes one row per case with the actual decision summary, mismatched
field names and optional baseline impact. Coverage lists the effective policy revision,
case count, remaining published tool count and unseen binding IDs for each server.
`--require-coverage` requires at least one case per server, each published tool to be
visible as the requested tool in a case, and every declared binding to reach evaluation.
A denied role counts as evaluated. Coverage does not prove every rule or branch was tested.
A server with no published tools can be checked using a hidden-tool expectation.

The baseline must contain the same server IDs and profile mapping, in any order. The
candidate is checked against expectations. The baseline provides the comparison only.
`--fail-on-expansion` uses the 1.1 observed expansion criteria. Omit it for reporting only.
The comparison does not inspect command lines, deployment settings or actual tool results.

### Shared verification in 1.3

The CLI reads the cases file and delegates the 1–256 case suite to the same
`verifyPolicySuite` used by embedded hosts. It retains file size enforcement,
output formatting and exit status mapping. See the [SDK contract](../library/public-api.md)
for the in-memory equivalent.

### Paged captures and streaming verification in 1.4

Use a complete result, a JSON-RPC success response or an object containing `pages`.
The [two-page fixture](../../fixtures/mcp/verify-pages.json) uses the following shape.

```json
{
  "pages": [
    { "result": { "tools": [{ "name": "read_file" }], "nextCursor": "second" } },
    { "cursor": "second", "result": { "tools": [{ "name": "copy_file" }] } }
  ]
}
```

Omit the first request cursor and the last response's `nextCursor`. Each continuation
must exactly match the previous cursor. Repeated cursors, missing continuations
and duplicate tool names are invalid. The chain allows up to 256 pages, 4,096
tools and 16 MiB of serialized responses. Replay also applies per-frame limits.
Tool baselines store the same fingerprints regardless of page boundaries.

For JSON verification, an object with `captures` and `cases` can replace the array.
Map up to 256 names to captures. In a case set `tools` to `{"capture":"files"}`
to reference the local entry named `files`. Names follow the case ID syntax.
The entire document remains limited to 16 MiB and 1–256 cases.

For `check-policy` and `fleet verify`, add `--jsonl` to read one self-contained case
per UTF-8 line. Supply 1–65,536 unique cases, each up to 16 MiB. No blank records
or cross-line references are allowed. The last newline is optional. Any invalid
record returns 2 without emitting a partial report. Add `--summary` with either
format to replace JSON `rows` with the total `cases` count and omit per-case text.
The CLI retains distinct IDs and coverage totals. Detailed output also retains
the result rows. Both modes return 3 for failed expectations or gates.

### Offline policy authoring in 1.5

Add `--explain` to a v2 `eval-call` or `simulate` to see role outcomes alongside the
final decision. The CLI returns 2 for v1 `eval-call --explain`. Existing v1 simulation
keeps its evidence view. No command invokes an approval hook. With `eval-call`,
`--approval-hook` models its availability. Without it an approval requirement
can produce a final denial. Early method and visibility denials use decision evidence.

JSON `explanation.roles` lists up to 16 candidates per evaluated role. The winner
is always included. Relevant selectors get preference, with entries displayed in
document order. `selected` identifies the winner, `mismatch` lists failed condition
kinds, `lower_priority` identifies a matching lower-priority action and `later_rule`
identifies a later match of the same priority. Deny precedes approval and approval
precedes allow. A role with no matching rule receives `policy.default_deny`.
Output includes policy identifiers. Choose non-sensitive identifiers.

For v2 profiles, `lint-policy` reports `unpublished_binding`, `role_matcher_conflict`
and `unreachable_rule` for disabled methods, hidden tools or impossible role matches.
`approval_hook_unconfirmed` is a review reminder. Pass `--approval-hook` when a
host provides approval. This declaration does not test the host or change the policy.
Warnings keep exit status 0. Invalid policies still return 3.

`diff-policy` compares published tool names and binding IDs. It reports
`tool_published`, `tool_unpublished`, `binding_added`, `binding_removed` and
`binding_changed`. Binding changes list affected fields and capabilities without
pointer values. Tool policy changes include capability additions and removals.
Rule changes show binding IDs and approval transitions. Static findings describe
potential effects. Only observed replay differences drive `--fail-on-expansion`.

`init --tools <capture>` accepts the same complete capture formats as `tools snapshot`.
The new file contains names and SHA-256 fingerprints under deny-mode tool trust.
The profile name is also the initial server ID. Review the inventory and identity
before adding explicit discovery, bindings and rules. No tool is published by default.
JSON reports `reviewRequired` and `capturedTools`. Invalid captures return 2
before any output file is created.

### Synthetic results in 1.6

Use `check-policy --cases` or `fleet verify --cases` with JSON or JSONL.
Add a `response` object containing only `jsonrpc` set to `"2.0"`, the same
`id` as the request, and a synthetic `result`. Pair it with `expect.result`
containing `status` and `masked`. The case must expect a visible tool and an
allow or approval-required decision. Only approval-required cases with a
response require `"approval": "approve"`. Existing expected approval IDs still
apply. No external approval or server runs.

| Status | Meaning |
| --- | --- |
| `forwarded` | Unchanged response, including when no result policy applies |
| `redacted` | Text replaced or structured fields removed or masked |
| `denied` | Result rejected by sensitivity or size, depth or item bounds |
| `invalid_format` | Result rejected for unsupported shape |

`masked` counts text replacements or JSON masks. Exclusions do not increase
the count. Require zero unless status is `redacted`. A blocked call cannot
satisfy a blocked result expectation. Invalid response frames return 2,
mismatches return 3, and successful suites return 0. Baseline impact still
compares invocation access. Result expectations apply to the candidate.
Summary mode retains the same gates and omits individual outcomes.

```sh
node packages/cli/dist/main.js check-policy --policy fixtures/policies/results-v2.json --profile local --cases fixtures/mcp/verify-results.json --require-coverage --json
```

The [four-case suite](../../fixtures/mcp/verify-results.json) exercises all statuses.

## Verified policy changes in 1.8

```sh
mcp-security-proxy run --policy active.json --profile local --watch-policy \
  --reload-cases suite.json --ops-log ops.jsonl -- node server.mjs
mcp-security-proxy fleet plan --before current.json --fleet candidate.json --json
mcp-security-proxy run --policy active.json --profile local --restore-policy previous.json \
  --restore-revision "$PREVIOUS_REVISION" --reload-cases suite.json --ops-log ops.jsonl -- node server.mjs
```

Use a single-server v2 JSON verification suite. The watcher loads it once at startup and
checks each replacement against the active revision. Run `check-policy --cases` separately
to validate the starting policy. Plain `--watch-policy` retains its existing behavior.
Only supplied cases are compared. Verification models the approval requirement even if no
interactive hook is installed. A rejected change leaves the session running.

For recovery, supply the full 64-character policy fingerprint from an earlier ops record.
The current file supplies the baseline. The previous file must retain the profile, server
and audit settings and pass the same expectation and expansion checks. A mismatched pin
or failed verification returns 3 before spawning. Invalid flag combinations or suite input
return 2. Recovery starts directly from the validated previous document, leaves both files
untouched and excludes watch mode.

Fleet planning requires both manifests. JSON `changes` rows give the server ID, action and
available previous and candidate revisions. Changes to commands, limits, audit configuration,
profile identity, schema version or legacy policies require restart. Only v2 policy-only
changes qualify for reload. The command performs no deployment.

## Build identification in 1.9

`mcp-security-proxy --version` prints the plain source version and exits successfully.
`mcp-security-proxy --version --json` returns a JSON object with `version` and a deduplicated
`schemas` array for policy, decision, audit, ops and fleet wire formats. Both forms run
without a policy file or upstream process. The version identifies the executing code.
Consult the approved release records for public package availability.
