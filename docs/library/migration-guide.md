# Migration Guide

Status: Draft
Repository Type: library

## Repository Type Contract

This repository type owns public API surface, package compatibility, semantic versioning, migration guidance, distribution artifacts, and consumer-facing deprecation policy.

## Source of Truth

- Product decision: docs/product/02-spec.md
- Technical owner: 0disoft
- Related ADR: docs/adr/0001-initial-architecture-boundaries.md

## Required Decisions

- Public API ownership: docs/library/public-api.md
- Semantic versioning policy: docs/library/semver.md
- Runtime and platform compatibility: docs/library/compatibility.md
- Package artifact and export surface: docs/library/package-surface.md
- Deprecation and migration policy: documented here.

## Migration Note Requirements

Migration notes are required when a change affects:

- policy schema fields, defaults, rule ordering, or matcher semantics
- audit event schema fields, redaction behavior, or event classification
- public library exports, public type names, or package entrypoints
- CLI output, JSON output, exit codes, config precedence, or shell completion behavior
- runtime compatibility floors
- deny-by-default sample policies or security examples

Migration notes must include:

- affected versions
- affected users or consumers
- before and after behavior
- exact policy, API, or CLI changes required
- security impact, especially when behavior can allow or deny different MCP tool calls
- rollback or downgrade notes when possible

## Release 1.9.1

The approved `1.9.1` candidate requires no schema or policy migration. Upgrade all five packages together.
npm symlink launches now run the CLI directly. The filesystem example moves
from the retired date-based line to 2.4.3 (Node.js 24+). Recheck tool descriptors
before reusing an existing policy. To roll back, pin 1.9.0 and invoke the CLI
via Node with the absolute path to its dist/main.js entry point.

## Release 1.9.0

The latest published release is `1.9.0`. The approved `1.9.0` candidate includes the following changes since the last
published alpha. The intervening milestones below refer to source development.
Upgrade the five packages as one set. Review v1 to v2 changes before switching.

## 1.9 changes

The additive version export needs no policy conversion. Run `pnpm run package-surface`
to install the local candidate packages in isolation, compile a TypeScript consumer and
exercise `migrate policy` followed by `migrate verify`. Review your own migration with
representative cases before replacing a policy. Keep the original file to roll back.

## 1.8 changes

Extend strict ops readers for optional `change` metadata and handle `verification_failed`
and `access_expanded` in reload switches. Host implementations of `FleetSupervisor` must
provide `applyPolicies`. Existing `startFleet` callers receive this method automatically.
To downgrade, stop submitting stages, preserve the active per-server policies and launch
the previous runtime from reviewed files. Retain a compatible reader for prior logs.

## 1.7 changes

Recompile exhaustive audit switches with a `call-completed` case and update strict v2 audit
and v1 ops validators before enabling recording. Count calls from `call-decision` only.
Leave `auditCompletion` and `measureLatency` unset to retain existing writer output.
Trace consumers should accept the additional status field and text heading. On downgrade
keep readers capable of processing previously written events.

## 1.6 development changes

Existing text policies and suites without responses remain valid. Narrow
`toolPolicy.result` by format when reading its text-specific `sensitive` field.
Deploy compatible readers before enabling JSON policies or response cases.
Check that upstream tools provide empty content alongside the structured object.
For rollback, unpublish affected tools and restore the previous reviewed policy
and invocation-only suites before switching binaries. Removing an inspection
rule while leaving a tool published could expose its entire response.

## 1.5 development changes

Existing policies, captures and audit documents require no conversion. CLI consumers
should accept new lint warnings and handle per-tool and per-binding changes in place
of coarse `discovery_changed` and `bindings_changed` entries. Rule changes can now
report `approval_added`. Keep non-sensitive IDs for tools, roles and rules because
reports display those identifiers. Older clients can still use generated v2 drafts.
To roll back, remove the new flags, explanation imports and detailed report parsing,
then restore the previous CLI and package set. Keep a reviewed copy of the original
policy until the draft has passed verification.

## 1.4 development changes

Existing complete single-page captures, verification arrays and baseline files
remain usable. Remove duplicate tool names across the entire capture. Split large
verification runs into JSONL records or reference a shared capture within a JSON
document. JSON inputs for capture inspection, simulation and policy comparisons
now have a 16 MiB budget. To roll back, expand references, combine ordered pages
into a complete result only if it fits the old frame budget, and split suites into
arrays of up to 256 cases. Remove the new switches and SDK imports. Keep 1.4 for
captures that cannot fit one frame or require the actual page generation.

## 1.3 development changes

Existing conforming policies and suites need no conversion. Comparison and verification
use shared capture checks. Supply a complete list without `nextCursor`, exactly one
matching tool, and only `name` and optional `arguments` in call params. Remove unsupported
params or recapture malformed responses before replay. To roll back, switch embedded
verification to the 1.2 CLI and remove imports of the new SDK symbols before restoring
the previous package set. Policy revisions retain the 1.2 format.

## 1.2 development changes

Existing policy and fleet documents need no edits. Verification suites require v2.
Keep the original comparison array for diff-policy and migrate verify. For the new
verification commands, make a copy and add id, serverId and expect to each case.
See the [examples](../cli/README.md#verify-a-policy-or-fleet-offline). For rollback,
remove verification steps, restore the 1.1 executable and replace replay API calls
with the previous host integration. No persisted state conversion is required.

## 1.1 development changes

Existing policies, fleets, approval hooks and log files need no conversion. Review new
`diff-policy --cases` reports before enabling the optional expansion gate. Preserve stable
binding IDs across revisions. Use synthetic cases and keep captures out of logs. To roll
back, remove the new flags and trace command from scripts and restore the 1.0 executable.
The gate only covers the supplied cases and preview decisions. It does not execute tools,
check returned content or predict how a human reviewer would respond.

## 1.0 development changes

Keep the old executable, policy, fleet and logs. Build the source CLI and use fresh output
paths. The published alpha remains separate. A v1 normalized call has lost the field positions
needed by v2. Prepare a nonempty JSON array of cases like
[the copy capture](../../fixtures/mcp/copy-case-v2.json), using synthetic values.

```sh
cli=packages/cli/dist/main.js
node "$cli" migrate policy --from old.json --out next.json --profile local --cases cases.json
node "$cli" migrate fleet --from fleet.json --out next-fleet.json
node "$cli" check-policy --policy next.json --json
node "$cli" migrate verify --before old.json --after next.json --profile local --cases cases.json --json
```

1. Review every rule. The converter initially uses the profile ID as serverId. Without cases,
   nothing is published. Only visible, allowed calls with one unambiguous supported fact and
   capability can propose a binding. Fleet drafts start closed for each server. Review profileId,
   server identity, baselines, discovery, bindings and audit paths separately.
2. Assign bindingId to restrict rules to individual roles. Review unscoped rules carefully.
   See [the sample policy](../../fixtures/policies/roles-v2.json). Validate again after editing.
   Compare visibility and actions for each profile with approval availability simulated.
   Exit 3 indicates differences or invalid policy. Review reason codes even on exit 0.
   Sample equivalence covers only the supplied cases.
3. Upgrade approval hooks and audit readers using the [SDK contract](public-api.md).
   Read both msp.audit-event.v1 and msp.audit-event.v2. Check the nested decision version
   independently. Invocation decisions include evaluations and identity. Early denials can
   have no role evaluations. Protocol events can contain msp.decision.v1.
4. Drain active sessions and restart with the reviewed v2 files and separate logs. Verify fresh
   discovery and approval before enabling clients. To roll back, stop the new sessions, restore
   the old executable, host adapter and original files, then restart. Keep v2 logs separate.
   Cross-version hot reload and reverse conversion are unsupported.

## 0.8 development changes

Existing run and runStdioProxy callers need no changes. Add `fleet` to exhaustive CLI
switches. The launch manifest is separate from msp.policy.v1. Review each exported
policy before switching registrations. The new runtime message ports and supervisor
are additive. Pending limits, TTL and an AbortSignal are optional for stdio callers.
To downgrade, export the reviewed effective policies, configure each corresponding
command separately and restore the previous binary. Recheck limits because older
CLI versions cannot apply all per-server settings.

## 0.7 development changes

Add `audit` to exhaustive CLI switches. Embedders can implement the four optional
callbacks in [public-api.md](public-api.md) before opting into the new commands.
Existing policies and JSONL formats are unchanged. Keep audit, ops, policy and flag
files separate. Live runs now reject overlapping log and configuration destinations.
Doctor emits `approval_requires_ui_or_host_hook` in place of `cli_has_no_approval_hook`.
It accepts only command/args descriptors without extra fields. To downgrade, remove the
new options, keep archives outside the active path and restore the previous executable.
Calls requiring approval then fail closed unless an embedding host supplies a hook.

## 0.6 development changes

Existing policies keep their behavior. The new fields are opt-in additions to the draft v1
schema. Upgrade all readers before adding them. Exhaustive command and decision handlers
must accept `tools` and the four new `tool.*` codes listed in decision-codes.md. Implementations
of CompiledPolicy need `toolSettings`. Rebuild via compilePolicy for the default implementation.

A profile ID binds one server baseline. Review a complete raw discovery capture offline and
embed the resulting lock object as `toolTrust.baseline`. Keep the lock under operator control.
A live reload replaces the embedded copy. Review mode requires a host approval hook to proceed.
Use simulate instead of eval-call for requests with structured constraints. Older binaries
reject the new fields. Roll back with a previously reviewed compatible policy and binary
together, since dropping tool checks can expand permissions.

## 0.5 development changes

Core consumers may call `compilePolicy` once per validated document. Existing
`evaluateToolCall` calls remain supported. No policy or audit schema migration is required.

Stdio hosts must correlate replies by ID and support concurrent approval prompts. A waiting
prompt previously stalled unrelated frames. Up to 16 pending prompts share a 16 MiB frame
budget per session. Calls exceeding either limit fail closed. Client EOF cancels unanswered
prompts. Replacing discovery invalidates pending grants even for the same tool name.

CLI operators should use regular files for audit and ops logs. Symlink destinations are
rejected. New log files request mode 0600. To roll back, restore the previous binary and
use the original evaluator API. The previous bridge serializes approval waits again.

## 0.4 development changes

CLI consumers with exhaustive command switches must handle five more CommandName values.
The original five registry entries remain first. The new entries are `init`, `doctor`,
`simulate`, `lint-policy` and `diff-policy`. Hosts may supply optional CliIo callbacks for
exclusive file creation and read-only audit file checks. Missing callbacks disable initialization
or mark the write probe as skipped. The binary supplies both callbacks. Duplicate options and
missing option values now fail with usage code 2. Pass each flag once with its documented value.

Existing policies and audit schemas need no migration. Initialization grants no tool permissions.
On downgrade, retain your policy files and use the prior check-policy and eval-call workflows.
The prior CLI accepts normalized calls only for offline evaluation.

## 0.3 development changes

Hosts using `ProxySession` or the stdio bridge must start `tools/list` without a cursor. Earlier
builds treated any string cursor as a continuation. Send only the last returned `nextCursor`
once. A fresh request immediately clears prior visibility, so wait for discovery before calling
tools. The proxy rejects stale approvals if rediscovery has replaced the selected tool.

An invalid cursor receives `jsonrpc.invalid` before forwarding. A repeated cursor from the server,
a tool name repeated across pages, or exceeding 256 pages, 4,096 entries or 16 MiB of response
frames invalidates the chain. An upstream list error also clears visibility. Start over without
a cursor after an error. After a policy reload, use a fresh request ID. Late list responses from
the prior revision return a sanitized error without changing the new list.

No policy file, exported TypeScript signature, CLI flag or audit schema migration is required.
To roll back, restore all five packages at `0.2.0-alpha.5` together and restart sessions. The
older release lacks these chain checks. Prefer a single-page server during rollback.

## Current Migration Notes

The latest published prerelease is `0.2.0-alpha.5`. It contains the additive and
security-hardening changes below.

`0.2.0-alpha.5` contains these changes after `0.2.0-alpha.4`:

- Forced-shutdown stream handling: when the runtime exhausts its bounded upstream termination
  window and deliberately destroys still-open stdout or stderr pipes, Node may report
  `ERR_STREAM_PREMATURE_CLOSE`. The bridge now treats that error as expected only for pipes it
  destroyed during its own forced-shutdown path and preserves the upstream failure exit code 4.
  Other stream failures remain fatal. No public option, policy, schema, or host configuration
  changes are required. Rollback to `0.2.0-alpha.4` restores the risk that a forced shutdown is
  misclassified as a generic runtime failure and may surface an unhandled stream rejection.
- Publication evidence hardening: tracked publication receipts now have closed Draft 2020-12 JSON
  Schemas for v1 and v2 plus fixed positive and negative fixtures. This is an operations-only
  validation contract and does not add a runtime package export or require a consumer migration.
- Registry onboarding validation now exercises installed CLI ops feature-flag reload, valid
  configuration-change events, invalid replacement retention, and redacted audit output. This
  strengthens post-publication evidence only; the public CLI behavior was already shipped in
  `0.2.0-alpha.4`.

`0.2.0-alpha.4` adds these fixes and clarifications after `0.2.0-alpha.3`:

- Ops-only feature reload: CLI `run` adds optional `--ops-feature-flags <path>`, which requires
  `--ops-log` and evaluates only `mcp.ops.metrics.enabled`. Existing invocations are unchanged.
  Valid provider configuration-change events update future ops writes; invalid replacements retain
  the last valid snapshot. Policy, discovery, calls, approvals, audit, and containment are
  unaffected. Rollback is to omit `--ops-feature-flags` and keep the existing always-on
  `--ops-log` behavior.
- Runtime correlation fix: pending client requests now expire at `pendingRequestTtlMs`, matching the
  documented server-origin behavior. Before this fix, client requests remained correlated without
  a TTL; after it, late upstream responses are dropped as `jsonrpc.unmatched_response`, and the
  expired ID may be reused. Embedders that need a longer response window should increase
  `pendingRequestTtlMs`. Rollback restores stale correlation and its memory and response-confusion
  risk; no policy schema edit is required.
- Command matcher clarification: a command rule `argv` array must have the same length as the
  observed argv, and each `*` entry matches exactly one argument at that position. It never matches
  zero or multiple arguments. This documents existing behavior; no policy edit or rollback is
  required.
- Windows startup hardening: the fail-closed system PowerShell guardian now allows a longer bounded
  cold-start window before returning exit code 4. The Job Object containment model and policy
  configuration are unchanged. Rollback restores the shorter window and its hosted-runner flake
  risk.

- `0.2.0-alpha.2` CLI addition: `config-snippet --target stdio-json` adds a read-only command and
  extends the public `CommandName` union. Existing commands and exit codes are unchanged. Users
  previously hand-authored a host command and argv array; they may now generate the same descriptor
  after the CLI validates the policy and profile. No existing configuration edit is required. The
  output may contain supplied local paths but never policy contents or environment values. Rollback
  is to ignore the additive command and continue invoking `run` directly. This is minor/additive API and
  CLI surface.
- `0.2.0-alpha.2` Codex adapter addition: `config-snippet --target codex-cli-json` requires a safe
  `--name` and emits `codex mcp add` command/argv without executing it. Existing `stdio-json` output
  is unchanged. No user Codex configuration is migrated automatically; rollback is to ignore the
  new target or remove a registration separately through Codex if the generated command was run.
- `0.2.0-alpha.2` Gemini adapter addition: `config-snippet --target gemini-cli-json` requires an
  underscore-free `--name` and emits project-scoped `gemini mcp add` argv without executing it.
  Existing targets are unchanged. Rollback is to ignore the target or remove the project-scoped
  registration through Gemini if the descriptor was run.

- `0.2.0-alpha.3` schema versions remain `msp.policy.v1`, `msp.decision.v1`, and
  `msp.audit-event.v1`.
- `0.2.0-alpha.3` decision note: decision evidence requires a stable `code` field. The
  `decision.v1.schema.json` asset requires the same code values exported by the contracts package.
  Rule decisions, method decisions, protocol-boundary decisions, runtime failures, and pre-rule
  fail-closed decisions now emit stable codes so consumers do not parse human-readable reason text.
- `0.2.0-alpha.3` runtime API note: proxy session and stdio bridge options may include an optional
  approval timeout. Existing embedders that omit it keep the previous no-runtime-timeout behavior.
- `0.2.0-alpha.3` policy reload note: CLI `run --watch-policy` is additive and opt-in. Existing runs
  remain startup-only. Valid replacements must preserve the active profile and its audit settings;
  accepted replacements clear discovery state and abort pending approvals with `policy.reloaded`.
  Embedders may use additive `ProxySession.replacePolicy`, the one-shot
  `preparePolicyReplacement` commit API, `PolicyReloadSource`, and `PolicyReloadUpdate`. Rollback is
  to omit `--watch-policy` or restart with the last known-good policy. No `msp.policy.v1` file edit
  is required.
- `0.2.0-alpha.3` approval hook note: `ApprovalRequest` now adds opaque `approvalId`, `profileId`, and
  `signal` fields. Existing hooks may ignore the additive fields, but hosts with pending UI or
  background work should stop it when `signal` aborts and key concurrent prompts by `approvalId`.
  Hook results now require an exact boolean `approved` field; malformed JavaScript results fail
  closed. `runApprovalHookConformance` is an additive runtime export for synthetic host validation.
  Rollback removes cancellation and conformance support and restores the older timeout leak risk.
- `0.2.0-alpha.3` audit policy note: `includeFullPaths` is fixed to `false` because full-path capture
  is not implemented. CLI `run` requires `audit.destination: file`, uses the profile `audit.path`
  by default, and treats `--audit-log` as an explicit path override. Embedding hosts may still own
  a stdout sink when they can keep it separate from MCP protocol output.
- `0.2.0-alpha.3` audit correlation note: audit events may now include an optional `correlation`
  object with `correlationVersion: msp.audit-correlation.v2`. Existing v1 consumers must ignore
  unknown optional fields. Opt-in consumers may route by session ID, transport event ID, sequence,
  and HMAC-hashed JSON-RPC ID; they must not expect hashes to remain stable across sessions.
- `0.2.0-alpha.3` runtime lifecycle note: `UpstreamProcess.kill` may now return a promise so hosts can
  complete process-tree termination. Existing synchronous implementations remain valid. The stdio
  bridge bounds a hanging or rejected termination callback and continues shutdown escalation.
- `0.2.0-alpha.3` Windows containment note: installed CLI `run` now starts a fixed, non-interactive
  system PowerShell guardian before the upstream server, assigns the proxy to a nested Job Object,
  and reclaims descendants after abrupt proxy termination. No policy or host configuration edit is
  required. A Windows host without system PowerShell or usable nested Job support now fails closed
  with exit code 4 before upstream startup instead of running without crash containment. Rollback is
  to use the previous CLI with an external process supervisor, accepting the older orphan risk.
- POSIX parent-death containment note: this is an additive prerelease API change; the original
  package version was `0.2.0-alpha.5`. CLI `run` now inserts a detached Node guardian between the proxy and upstream process. The
  guardian receives startup data through a private bounded control frame, forwards stdio
  transparently, and reclaims the dedicated upstream process group after proxy-pipe EOF. `spawnUpstream`
  receives an additive `UpstreamSpawnContext`; existing one-argument callbacks may ignore it, while
  embedding hosts remain responsible for equivalent cleanup. Deliberately re-sessioned descendants
  still require an external supervisor.
- `0.2.0-alpha.3` path-policy clarification: existing `msp.policy.v1` path rules retain lexical
  behavior. They do not resolve symlinks or prove the target opened by an upstream server. No policy
  edit is required; integrations making stronger claims must narrow those claims or add a separate
  host/OS enforcement boundary.
- `pnpm run migration-check` verifies that current schema versions and migration-note blockers stay
  represented here before release validation passes.

## Migration Principles

- Do not make a previously denied tool call become allowed without an explicit migration note.
- Do not weaken redaction defaults silently.
- Do not rename policy fields without either compatibility handling or a documented manual edit.
- Do not change audit event meaning without telling log consumers how to update parsers.
- Prefer deny-by-default examples during migration, even when documenting compatibility shims.
- Keep migration examples free of real secrets, raw prompts, and raw MCP tool arguments.

## Review Blockers

- Public exports change without semver and migration notes.
- Compatibility claims lack runtime or consumer evidence.
- Package artifacts drift from documented public API.
- Policy, audit, output, or exit-code compatibility changes lack migration notes.
- Migration examples include secret-like values or captured sensitive payloads.

## API review 40dd19c78a7dd59222113f8a0b9a4778be4262af132d78b4551dcfcf1c1ffbf1

Impact: baseline — alpha.5 signatures remain unchanged. Explicit @public tags mark the beta review surface.
Migration: keep existing imports. The alpha.1 local-dev policy is replayed by package-surface against installed tarballs. For live stdio move the audit destination from stdout to a separate file with a local path. The change is additive for this policy and preserves public read and private deny decisions. Removing required defaultAction is incompatible (major) and the consumer rejects that fixture.
Rollback: restore the previous package set and policy together. Never use stdout for audit in a live MCP session.

For changed reports, review the five reports together. Append a new API review using the
digest printed by api-report and the major, minor or patch impact from semver.md. Include
consumer actions, decision and redaction effects, and rollback. A matching digest proves
the review covers that exact report set. Maintainers verify the classification.

## API review 86c96c41e2582b2c84c80c1c4028ad92bc81d47b92e8cae34b6a44c21e624632

Impact: major — 1.9.0 changes the public policy and invocation model, discovery, decision evidence, audit events, runtime session and CLI contracts compared with 0.2.0-alpha.5.
Migration: upgrade all five package roots together, run migrate policy and migrate verify on copies, and review v2 discovery, role binding, redaction, approval and result decisions before enabling new profiles. Recompile consumers and update strict readers as described above.
Rollback: keep the original v1 files and readers. Stop live sessions, restore 0.2.0-alpha.5 as a set and restart with the original policy. Do not feed v2 files to the alpha CLI.

## API review ea18563d313291107171fdfc5195ae1fa664f33a7a78a75591f568b9ff38977c

Impact: patch — only the MSP_VERSION literal changes to 1.9.1. Policy decisions, redaction and schemas are unchanged.
Migration: upgrade the five packages together and update exact version assertions. The npm executable now handles symlinks.
Rollback: restore the 1.9.0 package set with the same policy and launch the CLI through Node as described above.
