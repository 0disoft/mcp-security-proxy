# Policy Model

Status: Draft

## Purpose

Define the policy vocabulary independently from implementation language, package format, and the
MCP SDK-free runtime boundary recorded in ADR 0008.

## Source of Truth

- Product decision: docs/product/02-spec.md
- Technical owner: 0disoft
- Related ADR: docs/adr/0001-initial-architecture-boundaries.md

## Policy Shape

A policy contains:

- schema version
- default action
- one or more server profiles
- method allowlist and unsupported-method behavior
- discovery rules for tool visibility
- call rules for allow, deny, or approval-required decisions
- path, command, network, and redaction matchers
- secret label matchers
- audit destination and failure behavior

The default action must be deny. Unknown capabilities, unsupported MCP methods, ambiguous matcher
inputs, and missing approval hooks must resolve to deny unless a future ADR records a narrower
exception.
Secret-like argument keys are reduced to label-only facts, such as `token` or `api-key`, without
retaining the raw value. A call that contains a secret fact must declare the `secret` capability
and match an explicit secret label rule before any allow or approval-required rule can match.
Policy validation must reject ambiguous configuration before runtime use. This includes duplicate
profile ids, duplicate rule ids within a profile, duplicate method allowlist entries, empty
selector arrays, empty path/network matchers, unsupported rule method entries, invalid redaction
detectors, and audit destinations whose `path` setting contradicts the selected destination.

## Live Snapshot Replacement

Policy reload is opt-in runtime behavior; it does not change the `msp.policy.v1` file shape. A live
session owns one validated, immutable policy snapshot and a session-local revision. A candidate
becomes visible only after complete parse, semantic validation, active-profile validation, and
audit-contract comparison succeed. Runtime preparation produces a one-shot commit so pending
approvals can be aborted before the commit waits behind an in-flight audit-before-forward write.
There is no field-by-field mutation window and no old-policy forward after a newer revision commits.

The audit destination, path, failure action, and capture flags are fixed for the lifetime of a CLI
run because their writer is assembled at startup. Accepted replacements clear discovery-derived
visibility and abort pending approvals, but they cannot undo a call already forwarded to the
upstream process. Rejected candidates leave the prior snapshot and revision unchanged.

## Decision Order

Decision order is:

1. protocol method policy
2. explicit deny rules
3. approval-required rules
4. explicit allow rules
5. default deny

The evaluator must return rule evidence for the winning decision. Classifier output may explain why
a rule matched, but classifier output alone must not grant permission.
Decision evidence includes a stable machine-readable code and a human-readable reason. The reason
is for operators; the code is for tests, audit consumers, and future integrations.
Rule decisions must use action-specific codes (`policy.rule_allow`, `policy.rule_deny`, or
`policy.rule_approval_required`). Fail-closed checks that happen before rule evaluation must use
specific denial codes for ambiguous paths, free-form shell wrappers, ambiguous network targets,
missing secret capability, and unknown capabilities so consumers do not parse operator text.

## Path Matching

Path rules are lexical argument policy based on allowed and denied roots, not broad glob shortcuts.

Before a path decision, the implementation must define how it handles:

- absolute path normalization
- relative paths and home-directory expansion
- symbolic links and realpath resolution
- non-existent write targets by checking the parent directory
- Windows drive letters, UNC paths, and case-insensitive filesystems
- Unicode normalization differences
- traversal segments such as `..`

The current MVP matcher canonicalizes argument-level path strings only. It normalizes separators,
removes `.` segments, lowercases Windows drive-letter prefixes, and then compares remaining path
segments case-sensitively. It rejects traversal, encoded separators, home-directory expansion, UNC
paths, NUL bytes, and non-NFC Unicode as ambiguous. It does not claim symlink or OS-level realpath
containment; that belongs to a future filesystem-aware resolver or sandbox boundary.

ADR 0006 owns the durable boundary: future host attestation is explicit, fail-closed, and still
does not prove containment unless the host or OS forces the upstream operation to use the attested
object or capability.

Ambiguous paths must fail closed.

## Command Matching

Command policy should match executable identity plus an argv array. Free-form shell strings are not
safe defaults. A rule `argv` array must have the same length as the observed argv. A `*` rule entry
matches exactly one argument at that position; it does not absorb zero or multiple arguments. Every
other entry matches exactly.

The default policy posture must deny:

- `sh -c`
- `bash -c`
- `zsh -c`
- `powershell -Command`
- `pwsh -Command`
- `cmd /c`

Any future support for shell strings must require an explicit high-risk rule and dedicated tests.

## Network Matching

Network rules are argument-level intent policy. They inspect URL, hostname, domain, IP, or request
metadata that appears in MCP tool arguments. They do not block sockets opened directly by an
upstream server process outside the MCP message boundary.

Default-deny targets should include localhost, private IP ranges, link-local ranges, and cloud
metadata endpoints unless an explicit policy permits them.

## Audit Matching

Audit policy controls event destination, content limits, retention hints, and failure behavior.
Audit events must receive redacted summaries, not raw prompts, raw environment values, raw secrets,
or full sensitive tool arguments.

## Tool trust and structured controls

The profile ID is the operator's logical server ID. Use a different profile for each upstream.
For example, add these fields to the `local` profile and replace the empty baseline object
with the output of a reviewed `tools snapshot`. An empty baseline in deny mode hides all tools.

```json
{
  "toolTrust": { "mode": "deny", "baseline": { "serverId": "local", "tools": [] } },
  "toolPolicies": [
    {
      "name": "query",
      "capabilities": ["database"],
      "arguments": [
        { "path": ["options", "limit"], "type": "integer", "required": true, "min": 1, "max": 100 },
        { "path": ["mode"], "type": "string", "allowed": ["read"] }
      ],
      "result": { "format": "text", "maxBytes": 8192, "sensitive": "redact" }
    }
  ]
}
```

These fields never grant permission. A separate matching rule must cover every capability.
Explicit capabilities augment inference. They can classify a previously unknown tool.
The runtime rejects duplicate tool entries and server ID mismatches.

The fingerprint covers the complete raw JSON descriptor before discovery filtering.
Keys sort recursively by UTF-16 code units. Arrays retain order. SHA-256 hashes compact
UTF-8 JSON after parsing. New or changed tools produce a count-only audit event.
`report` keeps ordinary evaluation, `deny` removes the tool from discovery, and `review`
adds a per-call approval requirement after ordinary policy checks. A deny always wins.
Missing names count at the end of a complete discovery chain. A hash cannot establish
server identity or prove the implementation behind an unchanged descriptor.

All constraints must pass. Each path selects up to 32 nested own object keys under
params.arguments. Arrays, coercion and wildcards are unsupported. A missing field is allowed
unless required. A wrong intermediate type fails. Scalar types are string, boolean, finite
number and safe integer. Numeric min and max are inclusive. Allowed lists compare exact
values. Limits are 64 constraints per tool and 256 allowed values per constraint.

A text result policy accepts only an object containing content and optional boolean isError.
Each content item must have exactly type "text" and a text string. The maximum compact JSON
size in UTF-8 bytes applies before and after inspection. The four built-in detector families
run on each text item with fixed [REDACTED] replacements. Choose `deny` to reject any match
or `redact` to forward the filtered result. Unsupported fields, structured content and
non-text items fail closed. JSON-RPC errors follow the separate upstream error policy.

### Structured results in 1.6

For v2 policies and fleets, set a tool policy's `result` as in the
[structured result example](../../fixtures/policies/results-v2.json).

```json
{
  "format": "json",
  "maxBytes": 2048,
  "maxDepth": 3,
  "maxItems": 8,
  "allow": ["/summary"],
  "exclude": ["/summary/internal"],
  "mask": ["/summary/owner"]
}
```

Require an empty `content` array and an object in `structuredContent`. The optional
`isError` field must be boolean. Mixed text, extra fields, JSON strings and array
roots are rejected. JSON-RPC errors still follow the upstream error policy.

Use exact JSON Pointers relative to `structuredContent`. Escape a slash as `~1`
and a tilde as `~0`. Each list accepts up to 256 unique pointers of up to 1,024
UTF-16 code units. There are no wildcards. The required nonempty `allow` list
selects each named field and its subtree. Only this list accepts the empty pointer,
which includes the entire root. Review broad selections when upstream fields change.

An excluded subtree is always dropped. A mask replaces an allowed field or subtree
with `[REDACTED]`. A mask cannot publish a field outside the allow list.
Traversal stops at excluded or masked ancestors. Omitted array positions before
a retained index serialize as null, and omitted trailing elements disappear.
No matching fields yields an empty object. Only explicit masks replace values.
Text detection is separate from JSON selection.

`maxBytes` ranges from 1 to 16,777,216 compact UTF-8 bytes for the complete result
before and after projection. `maxDepth` ranges from 1 to 256 container levels with
the structured root at 1. `maxItems` ranges from 1 to 65,536 object properties and
array elements summed across the original structured tree. Hidden branches count.
Transport frame and depth limits apply independently.

## Fleet composition

[The sample manifest](../../fixtures/fleet/local.json) uses `msp.fleet.v1`. It is local
launch configuration. Keep it under the same access controls as executable code.
The top-level fields are schemaVersion, common and servers. Common supplies methodPolicy,
rules, audit and optional redaction. Common audit must set onFailure to fail_closed and
both includeRawArguments and includeFullPaths to false. Every server supplies id, command,
args, auditLog and rules, with optional toolTrust, toolPolicies and limits. The ID is the
profile and trust baseline server ID. IDs start with an ASCII alphanumeric and use up to
64 ASCII letters, digits, underscores or hyphens. The array holds 1 to 32 unique IDs.

The runner builds an independent deny-by-default v1 policy for each server. Common rules
precede server rules within each action. Deny takes precedence over approval and allow.
A common grant applies to every server unless restricted. Duplicate rule IDs in a composed
profile, invalid tool settings, unknown keys and conflicting log paths fail validation.
No implicit overriding, nested includes, environment expansion or remote downloads occur.

| Server limit | Default | Range |
| --- | ---: | ---: |
| maxFrameBytes | 1048576 | 1..16777216 |
| maxJsonDepth | 64 | 1..256 |
| maxPendingRequests | 1024 | 1..4096 |
| pendingRequestTtlMs | 300000 | 1..2147483647 |
| shutdownGraceMs | 1000 | 0..2147483647 |
| approvalTimeoutMs | 30000 | 1..2147483647 |

Use absolute paths for deployments. Relative executable arguments and audit paths use the
launching process's working directory. The CLI checks existing filesystem aliases. Library
hosts must prevent shared underlying files and transports even when wrapped separately.

## 1.0 development policy model

For `msp.policy.v2`, each profile requires `serverId`, `discovery` and `bindings`.
Discovery lists exact names. An empty list hides every tool. Visibility grants no call permission.
Each binding has a profile-unique ID, tool name, JSON Pointer relative to arguments, fact
kind and capability. Escape slash as `~1` and tilde as `~0`. Array indexes are literal.
A path uses file-read or file-write, a command uses shell, and network and secret use
their corresponding capabilities. A secret label can coexist with a value at the same location.

Rules with `bindingId` apply to that role only. Other rules apply across matching units.
Every declared role must be present and every detected fact must be bound. Capabilities
without a binding get an independent evaluation. Unknown capabilities and more than
62 role/capability units are denied. The latter records the count in `omittedEvaluations`. Deny takes precedence over approval and allow.
Definition review adds its own requirement. See [ADR 0020](../adr/0020-role-bound-invocations.md).

## 1.1 compiled evaluation

Each immutable profile snapshot indexes discovery names, bindings by tool and rules
by action. A rule enters one selector category in priority order of binding, tool,
capability and general. For each action the evaluator checks candidate buckets and picks
the matching rule with the smallest original position. Role-specific rules are considered
only for that binding. Per-call facts are keyed by kind and escaped pointer. A policy
replacement rebuilds the indexes. No argument values, approval responses or decisions
are cached across calls.

## 1.2 replay isolation

A replay owns one immutable compiled policy snapshot. Session state, discovery pages,
request tracking, approval coordination and correlation are recreated per case. Only
the compiled snapshot is reused. Fleet verification constructs independent replays per
server and revision. Comparisons join on server ID and verify profile identity, even
when several servers use the same profile and tool names. No replay sends a frame to
a client, starts a server, approves an operation or writes an audit file.

## Compiled discovery metadata

CLI inspection and runtime discovery read `toolSettings(name).explicitCapabilities`
from the compiled profile. The index preserves tool policy order followed by binding
order and removes duplicates. Inference remains separate. Compilation and the policy
file watcher share the same normalized revision calculation through core.

## Offline role explanations

The replay engine opts into detailed explanations by wrapping the compiled invocation
entry point for one evaluation. Core uses the original revision, decision and normalized
facts. It restricts each role to its own pointer and kind, then evaluates a bounded
selection of rules with the same matcher functions. Binding selectors are checked
explicitly because live selection already isolates them in the rule index.
An early rejection has no hypothetical rule matches. Approval availability can
still change the aggregate decision after the role outcomes have been computed.

The lint check for a role's matcher kinds uses the same fact-presence logic as the
evaluator. A deny can omit the matcher for a present fact. Allows and approval
rules need that matcher. A matcher for a different kind cannot use facts belonging
to a second role.
