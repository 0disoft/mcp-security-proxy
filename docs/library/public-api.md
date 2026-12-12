# Public API

Status: Draft
Repository Type: library

## Repository Type Contract

This repository type owns public API surface, package compatibility, semantic versioning, migration guidance, distribution artifacts, and consumer-facing deprecation policy.

## Source of Truth

- Product decision: docs/product/02-spec.md
- Technical owner: 0disoft
- Related ADR: docs/adr/0001-initial-architecture-boundaries.md

## Required Decisions

- Public API ownership: policy parsing, MCP method policy, tool classification, normalized call
  evaluation, redaction, and audit event formatting.
- Semantic versioning policy: public types and decision semantics are semver-covered once the first
  package release is cut.
- Runtime and platform compatibility: TypeScript, pnpm, and Node.js `>=24.0.0` for the current
  published packages.
- Package artifact and export surface: the five published package entry points are documented in docs/library/package-surface.md; registry
  publication remains a release-readiness decision.
- Deprecation and migration policy: breaking policy schema or audit schema changes require migration
  notes.

## Beta review inventory

The installed release remains alpha. For beta review, all @public declarations in the
five [API reports](../../etc/api/) are supported at their package roots, including approval,
reload and ops types. API Extractor rejects missing tags. No deep imports, testkit,
private workspace commands or generated metadata are supported. The four v1 files in
packages/contracts/schemas, [decision codes](decision-codes.md), [CLI commands](../cli/command-contract.md),
[output and exit codes](../cli/output-and-exit-codes.md), [approval hooks](approval-hooks.md)
and [runtime matrix](compatibility.md) complete the beta contract. All listed formats,
default denials and redaction rules require semver review even with unchanged signatures.
Host-specific registration examples and the Agent Plugin are experimental. HTTP is excluded.

## Supported modules

- `policy`: parse policy JSON text with `parsePolicyDocumentJson`, validate already-parsed
  unknown values with `validatePolicyDocument`, and normalize policy files.
- `method-policy`: classify supported, unsupported, and denied MCP methods.
- `classifier`: map MCP tool descriptors to capability labels.
- `compilePolicy(document)` validates and freezes a private copy, throwing TypeError on invalid
  policy. The resulting `CompiledPolicy` exposes its immutable `policy`, `evaluate` with the same
  inputs as `evaluateToolCall` except policy, and `covers(profileId, toolName, capabilities)`
  for discovery. Coverage alone never authorizes a call. Compile again after a policy change.
- `evaluator`: evaluate tool calls against policy and return allow, deny, or approval-required.
- `tool-policy-coverage`: require non-deny discovery coverage for every classified capability.
- `redactor`: redact secret-like values before output.
- `audit`: create audit event objects with `createAuditEvent` and format one JSON Lines record
  with `formatAuditEventJsonLine`.
- `audit correlation`: use the optional `AuditCorrelation` event field and runtime
  `AuditCorrelator` to connect redacted protocol events without exposing raw JSON-RPC IDs.
- `path matching`: current matcher exports consume lexical argument facts only. No filesystem
  resolver or containment API is exported.
- `runtime lifecycle`: `UpstreamProcess.kill(force?)` accepts synchronous or asynchronous
  process-tree termination implementations.
- `ops`: structured local runtime lifecycle and policy-reload metrics types, stable reload rejection
  codes, and the `msp.ops-event.v1` schema contract.
- `mcp`: protocol adapter types for MCP messages and `normalizeToolCallEnvelope` for deriving
  normalized tool-call facts without binding the package to one host.
- `proxy-runtime`: evaluate newline-delimited JSON-RPC messages at the proxy boundary and return
  forward, denial, and audit actions without owning subprocess IO. The package also exports
  `runApprovalHookConformance` for synthetic approval, rejection, error, abort, and concurrent hook
  validation. `ProxySession.preparePolicyReplacement` validates and freezes a candidate, aborts
  pending approvals, and returns a one-shot commit; `replacePolicy` prepares and commits
  immediately. `PolicyReloadSource` and `PolicyReloadUpdate` let embedding bridges supply accepted
  or redacted rejected candidates.
- `approval`: host-owned approval callback types used by the runtime before forwarding
  approval-required calls. Requests carry opaque approval identity, profile identity, immutable
  normalized facts, and an abort signal. The approval hook API and conformance contract is
  docs/library/approval-hooks.md.

## Public Type Principles

- Decision results must include rule evidence when a rule wins.
- Decision evidence must include a stable machine-readable `code`. Consumers should use `code`
  for programmatic routing and treat `reason` as human-readable operator text.
- The complete draft code catalog is docs/library/decision-codes.md and must stay aligned with
  `DECISION_REASON_CODES` and `decision.v1.schema.json`.
- Policy evaluator rule decisions use `policy.rule_allow`, `policy.rule_deny`, and
  `policy.rule_approval_required`. Pre-rule fail-closed decisions use specific codes such as
  `policy.ambiguous_path`, `policy.free_form_shell`, `policy.ambiguous_network`,
  `policy.secret_capability_required`, and `policy.unknown_capability` instead of relying on
  reason text.
- Unsupported-method decisions must use the same evidence model as tool-call decisions.
- Redaction summaries must count replacements without exposing original values, and `redactText`
  must honor policy redaction detector kinds and replacement tokens when a policy redaction block
  is supplied.
- Policy errors must be value-based and testable.
- Policy JSON parse errors must not echo the original policy text because policy files can contain
  sensitive local paths, labels, or operational details.
- JSON-RPC adapter types must distinguish requests, notifications, and responses while still
  allowing the runtime to sanitize non-standard envelope fields before forwarding.
- Tool descriptors must preserve upstream identity without inventing tools.
- Secret-like descriptor names or descriptions may infer the `secret` capability, but the
  classifier must not treat `api` alone as secret-bearing material.
- Core policy exports should remain independent from filesystem, subprocess, network, and SDK IO.

## API Report Review

The five publishable packages have tracked API Extractor reports under `etc/api/`. Source files,
declaration output, package manifests, schemas, and the contracts documented in this directory
remain the source of truth. The reports are generated review baselines only; they make additions,
removals, and signature changes visible in code review and must not be used to invent behavior.

`pnpm run api-report` builds declarations and fails when the current public surface differs from
the tracked reports. After deciding the semver and migration impact, a maintainer may regenerate
the baselines with `pnpm build` followed by
`node scripts/check-api-reports.mjs --update`. The changed reports must be reviewed and committed
with the implementation and its version or migration notes. Forgotten exports fail extraction so
public signatures cannot refer to unnamed package-private types. Release-tag enforcement remains a
separate future documentation task and is intentionally not represented as report noise during the
alpha API inventory.

The current runtime-facing library surface includes a newline-delimited JSON-RPC session gate that
returns forward lines, denial response lines, and redacted audit events. Subprocess lifecycle,
stdio wiring, and CLI output routing belong to the CLI/runtime bridge, not the core evaluator.
Approval hooks receive normalized call facts and policy decision evidence, not raw MCP payloads.
Hosts own the user experience and final approval source. Hook rejection reasons are treated as
host-owned input and are not forwarded or stored verbatim by the proxy runtime. Embedders may set
an optional approval timeout on the runtime session or stdio bridge; timed-out hooks fail closed
without forwarding the call. Host-specific approval UX acceptance criteria are documented in
docs/architecture/08-host-approval-ux-plan.md.
Policy replacement is additive and opt-in for the CLI. Embedders calling `replacePolicy`, or
preparing then committing a replacement around an audit-before-forward critical section, must
retain the active profile and should treat the returned revision as session-local. A prepared
commit is single-use. Replacement clears tool visibility and aborts pending approvals; it does not
cancel already-forwarded calls.

## Review Blockers

- Public exports change without semver and migration notes.
- Compatibility claims lack runtime or consumer evidence.
- Package artifacts drift from documented public API.
- API report changes lack an explicit semver and migration review.

## Unreleased CLI additions

The CLI package extends `CommandName` and `createCommandRegistry()` with `init`, `doctor`,
`simulate`, `lint-policy`, `diff-policy` and `tools`. Only `run` forwards tool calls. `CliIo` and the
derived `CliRunIo` support two optional synchronous callbacks. `createTextFile(path, text)` must
create exclusively or throw, including on existing files. `canAppendFile(path)` reports whether
the audit target is usable without writing. See the [migration guide](migration-guide.md).


## Unreleased tool policy API

Contracts export `ToolBaseline`, `isToolBaseline`, `ToolTrust`, `ToolPolicy`, `ArgumentConstraint`
and `ToolResultPolicy`. ServerProfile gains optional `toolTrust` and `toolPolicies`.
Core exports `fingerprintTool` for JSON descriptors and `ToolSettings` for
`CompiledPolicy.toolSettings(profileId, name)`. Both evaluators accept optional
`descriptorHash` and `toolArguments`. Supply these from trusted discovery and the
actual request respectively. Missing inputs cannot satisfy argument checks or a pinned hash.
Use a proxy session for complete classification, approval and response inspection.

## Unreleased 0.7 CLI API

`CommandName` and the registry include `audit`. Optional CliIo callbacks
`readLogChunks(path)` and `sameFile(a, b)` supply synchronous byte chunks and file
identity checks. CliRunIo adds optional `createTerminalApproval(timeoutMs)` for a
per-run runtime ApprovalHook and `configureLogRotation(bytes, keep)` for the writer.
The executable supplies these callbacks. The runtime approval interface is unchanged.

## Unreleased 0.8 runtime and CLI

`createFleetPlan(input)` validates and freezes a copy of the composed FleetServer array.
Each entry exposes its ID, policy, executable and argv, auditLog and ServerLimits.
`startFleet(input, bindings)` expects a ReadonlyMap keyed by those IDs. Supply a distinct
FleetBinding with client, connect and writeAuditEvent per server. Optional writeOpsEvent
and approveToolCall callbacks remain local. The host must actually route each audit event
to the selected sink and reject failed writes. The CLI handles file writes automatically.

```ts
import { startFleet, stdioTransport, stdioUpstream } from "@0disoft/mcp-security-proxy-runtime";

// The embedding host supplies dedicated streams, process management and audit writers.
const bindings = new Map(hosts.map(host => [host.id, {
  client: stdioTransport(host.input, host.output),
  connect: (server, context) => stdioUpstream(host.spawn(server.command, context)),
  writeAuditEvent: event => host.appendAudit(event)
}]));
const supervisor = startFleet(manifest, bindings);
for (const [id, completion] of supervisor.sessions) {
  completion.then(result => recordExit(id, result.exitCode));
}
// During shutdown use await supervisor.stop(id) or await supervisor.stop().
```

FleetSupervisor.sessions contains independent result promises. A bad plan or incomplete
binding set throws before launch. Startup failures return 4, audit failures 5, and active
cancellation 1. Stop is idempotent for known IDs. A transport or sink must settle its
callbacks promptly. A host callback that never resolves can delay shutdown.

`runTransportProxy` accepts TransportProxyOptions with a client MessageTransport and
a connect callback returning UpstreamTransport. FrameSource.consume must deliver complete
JSON message strings in order, await each handler, enforce the supplied UTF-8 byte cap,
resolve at EOF and reject on failure. FrameSink.send resolves after acceptance or rejects
on failure. End closes writes and destroy releases resources. Upstreams supply exit and
kill, optionally a diagnostic stderr source. No raw diagnostics enter audit events.
`createMemoryTransportPair()` connects two such endpoints with a 256-message and 16 MiB
queue bound per direction. A full queue rejects the write. The adapter is for local tests.
The CLI registry includes the offline `fleet` command. Only `run` starts an upstream.

## 1.0 development interfaces

Use `createDenyByDefaultPolicyV2` or validate a v2 document before calling `compilePolicy`.
For v2, use `evaluateDiscovery` and `evaluateInvocation` in place of `covers` and `evaluate`.
Pass an `InvocationContext` containing serverId, profileId, invocationId, policyRevision
(the compiled revision), discoveryGeneration, descriptorHash, toolName, capabilities,
toolArguments and approvalMode. A direct SDK caller owns the trusted discovery snapshot.
Use `createProxySession` to have the runtime track it. Keep `previewApprovals` for offline
sessions only. Live sessions use `handleClientLineWithApproval`.

Narrow `PolicyDecision` by schemaVersion. For v2 requests, return approvalId, invocationId,
policyRevision and one resolution per pending bindingId as requirementId with outcome
`approve` or `reject`. Use `resolveRequirements(request, approved)` for a single host decision
covering all requirements, or `adaptSingleApproval` for a legacy host limited to one.
Run `runApprovalHookConformance(adapter, { contract: "v2" })` to exercise bound responses.
The default conformance mode exercises v1. Do not log request.call or raw arguments.

## 1.1 development interfaces

Core exports `compareInvocationOutcomes(previous, next)`, `ReplayOutcome`, `OutcomeSummary`
and `InvocationImpact`. Pass the visible flag and policy decision from each replay of
the same request with the same tool capture and approval availability. The caller is
responsible for matching server and profile identities. The CLI checks them before replay.
The comparison ignores generated invocation IDs and revision hashes. Changes include
role capability, action, matched rule and reason code differences. See the
[CLI contract](../cli/command-contract.md) for the expansion criteria.

## 1.2 development interfaces

The runtime exports `createPolicyReplay`, `PolicyReplayOptions`, `PolicyReplay` and
`ReplayResult`. Construct a replay for one policy and profile using parsed JSON values.
Its revision identifies a compiled snapshot. Every evaluation starts an isolated session.

```ts
import { createPolicyReplay } from "@0disoft/mcp-security-proxy-runtime";

const replay = createPolicyReplay({ policy, profileId: "local", approvalHookAvailable: true });
const outcomes = cases.map(({ tools, request }) => replay.evaluate(tools, request));
```

The result includes stage, visibility and decision. Approval availability defaults to
false. Enabling it previews requirements without granting them. Optional maxFrameBytes
and maxJsonDepth configure session limits. A malformed capture can throw or produce a
protocol denial. Construct a new replay after policy changes. The CLI additionally
validates verification cases and treats protocol errors as input failures.

## Unreleased 1.3 verification API

Given a parsed suite input and a validated v2 policy with a local profile, a host
can check the document separately or pass the input directly to the runtime.

```ts
import { validateVerificationSuite } from "@0disoft/mcp-security-proxy-contracts";
import { verifyPolicySuite } from "@0disoft/mcp-security-proxy-runtime";

const parsed = validateVerificationSuite(input);
if (!parsed.ok) throw new Error(parsed.errors.join(", "));
const report = verifyPolicySuite(parsed.value, {
  targets: [{ policy, profileId: "local" }],
  requireCoverage: true
});
```

The runtime validates the suite on every call. Use `validateReplayCase` for an
individual replay capture without expectations. Each verification target identifies
a unique server and can override `limits.maxFrameBytes` and `limits.maxJsonDepth`.
An optional `baseline` uses the same server and profile pairs in any order.
Set `failOnExpansion` only with a baseline. Check `report.ok` for failed expectations
and gates. Catch `VerificationError` and inspect `kind` for input or policy errors.
Hosts own file reading and byte limits. Core exports `fingerprintPolicy(policy)`
for obtaining the compiled revision without building the evaluation indexes.

## Unreleased 1.4 verification API

Contracts exports `DISCOVERY_LIMITS` and `validateDiscoveryCapture(input)`. A successful
parse returns ordered pages with a response and optional request cursor. Pass the
original capture to `createPolicyReplay(...).evaluate(capture, request)`.
`validateVerificationSuite` resolves document-local references into ordinary cases.
`verifyPolicySuite` accepts either the original document or the resolved array.

Runtime exports `verifyPolicyStream(records, options)` for a synchronous iterable
of standalone case objects. It consumes up to `MAX_STREAM_CASES` (65,536) distinct
case IDs. Both verification functions accept `summary: true` to skip retaining
rows. The returned `rows` array is then empty. Sum `coverage[].cases` for the count.
The CLI accepts an optional `CliIo.readInputChunks` for bounded file reads.
For JSONL, provide that callback or the existing `readLogChunks` callback.

Each offline evaluation releases its own audit context on return or failure.
If you own a separate `AuditCorrelator`, call `dispose()` after the final frame
and all asynchronous work have finished. It disables the underlying async storage.
Do not dispose a shared correlator while a session is still using it.

## Unreleased 1.5 offline analysis

Pass the original compiled policy and its invocation result to core's
`explainInvocation(compiled, result)`. The function checks server, profile and
revision, then returns `InvocationExplanation` with action precedence and role rows.
Keep the original result private because its normalized call contains argument facts.
`roleMatcherConflicts(rule, kind)` checks matcher presence for a single bound role.
It does not evaluate actual argument values.

```ts
import { createPolicyReplay } from "@0disoft/mcp-security-proxy-runtime";

const replay = createPolicyReplay({ policy, profileId: "local", explain: true });
const { decision, explanation } = replay.evaluate(capture, request);
```

Only v2 calls reaching invocation evaluation have an `explanation`. Inspect the
decision evidence for earlier rejections. A role has up to 16 candidate rules with
one-based positions and an omitted count. See the [CLI contract](../cli/command-contract.md)
for candidate statuses. The live session API and audit schemas are unchanged.

## Unreleased 1.9 API

Import `MSP_VERSION` from `@0disoft/mcp-security-proxy-contracts` to identify the SDK build.
This constant also supplies the CLI version and candidate package builder. Use the exported
schema constants for wire compatibility decisions. The product version alone does not
identify a policy format.

## Unreleased 1.8 API

`verifyPolicyChange(previous, candidate, cases)` returns a `PolicyChange` with two policy
fingerprints and a verification result. Transport and stdio options accept
`reloadVerification: { cases }`. A source may also provide `verification` and an
`onOutcome` observer on an accepted update. A source acceptance alone does not confirm
that the runtime committed the candidate.

```ts
const changes = compareFleetPlans(createFleetPlan(current), createFleetPlan(candidate));
const results = await supervisor.applyPolicies(candidate, [
  { id: "public", cases: publicCases },
  { id: "docs", cases: docsCases }
]);
```

Use one JSON suite per selected server. Each result has a server ID and status of
`applied`, `unchanged`, `rejected` or `stopped`. Attempted policy changes include the
runtime policy event in `outcome`. Structural changes, duplicate stages and concurrent
batches are rejected before applying the batch. Unselected servers keep their own state.
A rejected or stopped stage ends the batch and returns the attempted prefix.

## Unreleased 1.7 API

- Runtime `createApprovalDisplay(request)` returns an `ApprovalDisplay` for host rendering.
  Optional `ApprovalRequest.definitionChanged` supplies descriptor comparison context.
- `ProxySessionOptions.auditCompletion` enables v2 completion events. Transport, stdio and
  fleet bindings expose `auditCompletion`, `measureLatency` and an optional `writeAuditBatch`
  callback. Resolve the callback only after appending all supplied records in order.
- Contracts export `CallCompletion`, `CALL_COMPLETION_STATUSES` and `LATENCY_BOUNDS_MS`.
  Narrow `AuditEvent` by `kind === "call-completed"` before accessing `completion`.
  The original `AUDIT_EVENT_KINDS` list describes the v1 kinds.
- Embedded CLI callers supply `CliIo.listAuditArchives` for archive tracing.

## Unreleased 1.6 result API

Contracts exports `ResultPolicy`, the union of the existing text `ToolResultPolicy`
and `JsonResultPolicy`. Narrow on `format` before accessing format-specific fields.
Only v2 policies can opt into JSON projection.

`PolicyReplay.evaluate(capture, request, scenario?)` accepts an optional
`ReplayResponse` containing a synthetic JSON-RPC success response and optional
`approval: "approve"`. For an approval preview, enable `approvalHookAvailable`
and pass the approval explicitly. The decision still reports the original
approval requirement. No hook runs. A blocked call or missing approval does not
produce a result. An invalid response ID or frame raises an input error.

`ReplayResult.result` and verification row `actual.result` expose a `ResultOutcome`
with status and masked count. No response body is returned. See the
[verification contract](../cli/command-contract.md#synthetic-results-in-16).
