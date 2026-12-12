# Product Specification

Status: Draft
Owner: 0disoft

## Purpose

Define the first product contract for MCP Security Proxy: a local proxy that mediates MCP tool
discovery and tool calls through explicit policy, redaction, and audit events.

## Source of Truth

- Product decision: this specification
- Technical owner: 0disoft
- Related ADR: docs/adr/0001-initial-architecture-boundaries.md

## Required Decisions

- Boundary: stdio MCP proxy first; HTTP transport is a later compatibility target.
- Data ownership: all policy and audit files are local to the user or embedding host.
- Failure and recovery behavior: deny-by-default for unsupported methods, unknown high-risk
  capability, ambiguous matcher input, and missing approval hooks; explain denial and keep policy
  evaluation deterministic.
- Validation needed before merge: VALIDATION.md

## MVP Scope

- Start an MCP server behind a stdio proxy.
- Terminate the managed upstream process tree after the bounded shutdown grace period.
- On Windows, reclaim the upstream process tree after abrupt proxy termination through a Job
  Object kill-on-close guardian established before the upstream starts.
- On POSIX, place a detached guardian at the process-group root and reclaim inherited descendants
  when proxy-pipe EOF signals abrupt parent termination.
- Read a local policy file.
- Support a narrow method allowlist for `initialize`, `notifications/initialized`, `ping`,
  `tools/list`, and `tools/call`.
- Require request-style methods `initialize`, `ping`, `tools/list`, and `tools/call` to carry a
  JSON-RPC `id`; require `notifications/initialized` to omit `id`.
- Accept JSON-RPC `id` values only when they are strings, safe integer numbers, `null`, or absent
  where the message shape allows absence.
- Deny unsupported MCP methods instead of passing them through by default.
- Gate server-origin method-bearing messages by direction. Only payload-free liveness `ping` is
  forwarded from upstream server to client in the current contract.
- Forward JSON-RPC requests and notifications across the proxy boundary only after rebuilding the
  request envelope with `jsonrpc`, `method`, optional `id`, and optional `params`; unknown request
  envelope fields are removed before forwarding.
- Forward `tools/call` requests only after rebuilding `params` from the canonical evaluated shape:
  a non-empty string `name` and optional `arguments`. Unknown `tools/call.params` fields are denied
  instead of forwarded because the evaluator did not inspect them.
- Forward upstream responses only when their JSON-RPC `id` exactly matches a pending client
  request, including the original id type.
- Forward client responses only when their JSON-RPC `id` exactly matches a pending upstream
  server-origin request that the proxy forwarded to the client.
- Forward client responses to server-origin `ping` only when the response is an empty `result`
  object.
- Forward JSON-RPC responses across the proxy boundary only after rebuilding the response envelope
  with `jsonrpc`, `id`, and exactly one of `result` or `error`; unknown response envelope fields are
  removed before forwarding.
- Filter tool discovery output before the client sees it.
- Forward only sanitized `tools/list` success result fields: `tools` and optional string
  `nextCursor`.
- Forward only sanitized visible tool descriptors from discovery: `name`, optional `title`,
  optional `description`, object-valued `inputSchema`, object-valued `outputSchema`, and
  object-valued `annotations`.
  Unknown top-level descriptor fields and `_meta` are not forwarded by the MVP proxy. Nested
  discovery metadata keys that commonly carry example values, such as `default`, `example`,
  `examples`, `$comment`, and `_meta`, are removed from forwarded schema and annotation objects.
- Sanitize malformed `tools/list` success results to an empty `tools` array instead of forwarding
  raw malformed discovery payloads.
- Hide every descriptor for duplicate visible tool names in a filtered discovery response so
  call-time state and client-visible discovery remain unambiguous.
- Start a fresh discovery chain on an accepted cursorless request. Accept only the immediately
  preceding page's string cursor once, in the same session and policy revision.
- Limit one discovery chain to 256 pages, 4,096 descriptor entries and 16 MiB of cumulative
  UTF-8 response frames. Reject repeated cursors, names repeated across pages and over-budget
  chains. Clear visibility on a failed chain. Late responses for an older policy revision must
  never replace or extend the current chain.
- Evaluate tool calls before forwarding them.
- Reduce secret-like argument keys to label-only policy facts and deny them unless the tool
  explicitly declares the `secret` capability.
- Support embedding-host approval hooks for approval-required calls. Calls must be forwarded only
  when the hook approves.
- Deny approval-required calls when no runtime approval hook is available.
- Deny approval-required calls when an approval hook rejects them, without forwarding or storing
  the hook's raw rejection reason.
- Fail closed per call when an approval hook errors, without storing hook error details.
- Match lexical path arguments against allow and deny scopes without claiming filesystem
  containment or symlink enforcement.
- Match shell commands against executable and argv allowlists.
- Express network domain allow and deny rules as argument-level intent policy.
- Redact environment values, secret-like strings, and sensitive audit fields.
- Forward only upstream JSON-RPC error `code` and sanitized `message`; remove `error.data` and any
  non-standard upstream error fields before forwarding. Replace sensitive-looking upstream
  `error.message` strings with a generic message.
- Bound newline-delimited JSON-RPC frame size and parsed JSON depth.
- Emit JSON Lines audit events.
- Correlate protocol-bound audit events with per-session identifiers, ordered sequence numbers,
  discovery generations, bounded durations, and keyed hashes instead of raw JSON-RPC IDs.
- Include stable decision evidence codes alongside human-readable reasons.
- Support dry-run policy evaluation for a captured tool list or tool call envelope.

## Policy Model

The policy model should be explicit and boring:

- default action: deny
- server profile: named policy section for one MCP server
- optional tool trust: report, deny or review new and changed descriptors against a reviewed baseline
- optional per-tool policies: add inferred capability coverage requirements, constrain structured
  arguments and inspect bounded text and structured JSON results as specified in docs/architecture/04-policy-model.md
- method policy: allow supported methods and deny unsupported method families
- tool rule: allow, deny, or require approval by tool name and capability
- path rule: allowed roots and denied roots after lexical string normalization
- command rule: executable plus an argv pattern with the same argument count; each `*` entry matches
  exactly one argument and every other entry matches exactly, not free-form shell acceptance
- network rule: domain allowlist and denylist for values present in tool-call arguments
- secret rule: label allowlist for redacted secret facts such as `api-key`, never raw values
- redaction rule: named detector with replacement token
- audit rule: event destination and content-capture limits
- decision evidence: stable code plus human-readable reason

## CLI Surface

Implemented command names:

- `mcp-security-proxy run`: run a server behind the proxy, optionally by fleet ID.
- `mcp-security-proxy fleet`: validate one local manifest, export one effective policy or
  generate isolated stdio registrations. The library supervisor supports up to 32 separate
  sessions without aggregating their tools. See ADR 0019.
- `mcp-security-proxy config-snippet`: emit a read-only `command` and `args` JSON descriptor for a
  validated policy, profile, and upstream stdio command. Host-specific targets emit official
  registration argv without executing the selected host or editing its configuration. Codex and
  project-scoped Gemini CLI targets are fixture-backed.
- `mcp-security-proxy check-policy`: validate a policy file.
- `mcp-security-proxy inspect-tools`: classify a server tool list.
- `mcp-security-proxy eval-call` evaluates an already normalized call.
- `mcp-security-proxy tools` captures, compares and verifies server-profile tool fingerprints offline.
- `mcp-security-proxy init` exclusively creates a local policy with no grants.
- `mcp-security-proxy doctor` checks the runtime, profile, audit destination and an optional
  generated registration descriptor without launching a host.
- `mcp-security-proxy simulate` uses the runtime session to replay single-page discovery and a
  JSON-RPC tool request offline. It never forwards the request or writes an audit log.
- `mcp-security-proxy lint-policy` warns about identical selectors and conflicting actions.
- `mcp-security-proxy diff-policy` compares profiles and rule IDs and flags potential expansions.
  Structural checks cannot prove that two policies permit exactly the same calls.

The `run` command uses stdout only for MCP protocol messages after startup. Usage errors go to
stderr, audit events go to the selected profile's file destination unless `--audit-log` overrides
that path, and optional lifecycle metrics go to the file selected by `--ops-log`. Profiles using
an audit stdout destination are rejected by CLI `run` because stdout is reserved for MCP protocol
messages.
When `--ops-feature-flags <path>` accompanies `--ops-log`, the stable
`mcp.ops.metrics.enabled` boolean flag may hot-reload operational metric emission. It never changes
policy, discovery filtering, tool-call decisions, approval hooks, audit writes, or process
containment. Invalid replacements retain the last valid flag snapshot.
The CLI offers opt-in one-time POSIX terminal approval and offline audit queries under ADR 0018.
Log rotation and retention require explicit settings. Host descriptor previews are read-only.
Approval hooks remain a runtime-library integration point for
embedding hosts; `eval-call --approval-hook` only simulates hook availability for dry-run review.

## Library Surface

The first library should expose policy parsing, tool classification, call evaluation, redaction, and
audit event formatting as separate units so hosts can embed them without using the CLI process.

## Exclusions

- Complete OS sandboxing
- Process isolation
- Malware detection
- Secret vault behavior
- Hosted policy management
- MCP marketplace or registry

## Review Blockers

- The change weakens deny-by-default behavior.
- The change stores raw secret-bearing values in audit logs.
- The change treats tool schemas as sufficient proof of safety.
- The change passes unsupported MCP methods through without policy.
- The change adds broad shell or path allowances without testable matching semantics.
- The change describes network policy as OS-level socket enforcement.
- The change weakens validation or skips required evidence.
- The change relies on generated, cache, or build output as source truth.

## 1.0 development acceptance criteria

A local operator can publish a copy tool, allow reading a source under one root and require
approval for writing the destination under another. Reversed, missing or unbound path roles
must fail before prompting. An incomplete or stale response must never forward a call.
Operators can replay captured requests against two policy generations before switching.
See [ADR 0020](../adr/0020-role-bound-invocations.md) and the [migration guide](../library/migration-guide.md).

## 1.1 development acceptance criteria

Operators can compare two v2 policies offline and gate observed permission increases,
including a removed approval when another role still needs review. They can follow
a single invocation across interleaved audit events without exposing arguments.
Indexed evaluation must preserve action precedence, first matching rule in document
order and isolation between roles. Existing v1 and v2 input formats remain valid.

## 1.2 development acceptance criteria

An operator can verify visibility, decision, approval requirements, evidence codes and
matched rules offline. A fleet suite must distinguish servers sharing profile and tool
names, identify untested servers, tools and roles, and optionally fail on an observed
expansion against a previous fleet. Invalid cases must not satisfy expected denials.
A replay must isolate discovery and request IDs between cases while reusing its compiled policy.

## 1.3 development acceptance criteria

A host can verify a suite without spawning a process or writing files. For the same
targets and baseline, CLI JSON and SDK reports agree on mismatches, coverage and
expansions. Existing v1 and v2 fixture revisions remain stable. Discovery and CLI
inspection agree on explicit capabilities regardless of unrelated binding count.

## 1.4 development acceptance criteria

A complete paged capture produces the same tool baseline as the equivalent single
list. Reject broken cursor chains, duplicate names and partial captures before writing.
Replaying shared captures preserves tool visibility and discovery generation while
isolating invocation IDs, approvals and pending requests. JSONL verification can exceed
the JSON document size limit and the 256-case array limit. A malformed final record
must fail the entire run. Summary mode preserves all gates and coverage counts.

## 1.5 development acceptance criteria

Operators can identify the winning rule, failed constraint kinds and priority for
each evaluated role without exposing arguments or matcher values. Explanations must
retain the winner even when a candidate list is truncated. Live sessions do not
collect these explanations. Lint distinguishes proven reachability problems from
approval dependencies that need host confirmation. Reordering publication or role
lists alone produces no permission change. A captured inventory grants no access
and creates no published tools, bindings or permission rules.

## 1.6 development acceptance criteria

A v2 tool can restrict structured results by exact JSON Pointer. Enforce size
before and after filtering, and count nested items and depth before removing any
branch. Unsupported shapes fail closed. A synthetic success response must match
the call ID. Verification distinguishes a rejected call, a rejected result,
an invalid result format, a filtered result and an unchanged result. Only explicit
simulated approval can take an approval-required case into the response stage.
Reports and audit events omit result values.

## Approval and observability acceptance criteria for 1.7

- Terminal and embedded approval views expose role reasons and distinguish unchecked definitions from unchanged ones without showing argument values.
- A v2 run with completion recording can distinguish a normal result from a missing outcome across retained logs. Summaries count each decision once.
- Latency recording uses fixed storage per session. A failed mandatory batch prevents forwarding.

## Verified deployment acceptance criteria for 1.8

- A gated replacement must pass the supplied expectations without an observed increase in
  access. A failed verification preserves the active revision, discovery and pending approvals.
- Planning reports additions, removals, restarts, reloads and unchanged servers without
  launching any process. A staged failure leaves earlier commits in place.
- A recovery launch requires an explicit policy file, revision and suite. Never write
  policy bodies or verification inputs into operational history.

## Distribution acceptance criteria for 1.9

- The installed candidate CLI, contracts SDK, package manifests and internal dependencies
  agree on one version. A v1 migration preserves both an allowed and a denied sample.
- Host evidence identifies the CLI version, platform, scope of approval checks and any
  combinations awaiting execution.
- A mixed Fleet run verifies both server identities, discovery pagination, approval counts,
  masking and successful replacement counts before reporting latency and heap observations.
