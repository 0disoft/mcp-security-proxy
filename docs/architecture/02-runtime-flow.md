# Runtime Flow

Status: Draft

## Startup Flow

1. CLI receives a profile name, policy path, server command or endpoint, and optional audit path
   override.
2. Policy file is parsed and validated.
3. Proxy starts the upstream MCP server or connects to it.
4. Proxy initializes MCP session negotiation through the supported method policy.
5. Proxy prepares audit redaction and decision logging.
6. When `--watch-policy` is present, the CLI watches the policy file's parent directory and
   subscribes the stdio bridge to validated replacement candidates.

## Policy Reload Flow

1. A directory change for the configured policy filename schedules one debounced read.
2. The CLI parses and validates the whole candidate without mutating the active session.
3. Candidates missing the active profile or changing its audit contract are rejected.
4. The runtime validates the candidate again and prepares an immutable snapshot. Preparation aborts
   pending approval hooks so affected calls fail closed with `policy.reloaded`.
5. A one-shot commit runs in the same serial order as audit-before-forward protocol writes, then
   swaps the session policy and revision and clears remembered visible tools.
6. Rejected replacements retain the previous policy. Calls already forwarded upstream remain
   outside the reach of a later policy swap.
7. The stdio bridge emits redacted `policy.reload_applied` or `policy.reload_rejected` ops evidence.

## Method Policy Flow

1. Proxy receives an MCP message.
2. The runtime parses one newline-delimited JSON-RPC message at a time.
3. Proxy checks the method against the supported MVP method set.
4. Supported methods continue to method-specific handling.
5. Unsupported methods return an MCP-compatible denial and are not forwarded upstream.
6. Proxy records a redacted method-denial audit event.

## Runtime Message Gate

The implemented runtime gate accepts one client or upstream server JSON-RPC line, then returns the
line to forward, a denial response line, and redacted audit events. The CLI `run` command now wraps
this gate with a stdio subprocess bridge.

Current implemented responsibilities:

- deny unsupported client methods before upstream forwarding
- deny unsupported upstream server-origin methods before response correlation
- enforce request-vs-notification JSON-RPC id shape for supported MCP methods
- allow only payload-free server-origin `ping` in the current direction policy
- rebuild forwarded JSON-RPC request envelopes with only `jsonrpc`, `method`, optional `id`, and
  optional `params`
- track `tools/list` request IDs so discovery responses can be filtered
- reject concurrent `tools/list` requests while a discovery response for the same policy revision is pending
- require upstream responses to match a pending client request id before forwarding
- bound pending client and server-origin request state with a maximum in-flight count and TTL
- rebuild forwarded JSON-RPC response envelopes with only `jsonrpc`, `id`, and exactly one of
  `result` or `error`
- classify discovered tools and hide tools without allow or approval coverage
- rebuild visible discovery descriptors with only the MVP-forwarded descriptor fields
- evaluate `tools/call` requests using remembered tool capabilities and extracted argument facts
- call an embedding host approval hook before forwarding approval-required tool calls
- deny approval-required tool calls when no runtime approval hook is available
- reject oversized JSON-RPC frames at the stdio transport boundary before waiting for a newline
  delimiter, then reject overly deep parsed JSON messages after parsing
- remove upstream JSON-RPC error data and extra fields, and redact sensitive-looking upstream error
  messages
- avoid raw tool arguments in audit events
- include stable decision evidence codes in audit decisions
- optionally replace the active policy atomically without exposing partially read or invalid state
- start one upstream stdio process from the CLI command after `--`
- keep stdout reserved for MCP protocol messages
- append audit events to the selected profile audit file or the explicit `--audit-log` override
- summarize upstream stderr as redacted audit metadata without storing raw stderr lines
- map non-zero upstream exits to the CLI upstream-failure exit code and record a redacted audit event
- after client input closes, end upstream stdin and terminate the upstream process tree if it does
  not exit within a bounded grace window
- after upstream stdout closes, terminate the upstream process tree if it does not exit within the
  same bounded grace window
- on POSIX, start a detached Node guardian as process-group leader, pass the allowlisted upstream
  startup data through a bounded control frame, and signal the group with `SIGTERM`, then `SIGKILL`
- before starting an upstream process on Windows, start a system PowerShell guardian outside the
  proxy's nested Job Object, configure `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`, assign the proxy to the
  Job, and wait for the guardian readiness handshake
- on Windows, call `taskkill.exe` directly with `/PID` and `/T`, adding `/F` only during forced
  escalation; fall back to direct child termination when tree termination fails
- allow the CLI `run` command to configure the shutdown grace window with
  `--shutdown-grace-ms`, defaulting to 1000 ms
- allow the CLI `run` command to configure frame guards with `--max-frame-bytes`, defaulting to
  1048576 bytes, and `--max-json-depth`, defaulting to 64
- wait for protocol writes to flush and fail closed when output streams error or close before a
  write completes

Retry policy, richer upstream stderr policy controls, broader lifecycle policy, and non-stdio
transports remain future runtime responsibilities.

## Tool Discovery Flow

1. An accepted cursorless request clears the previous list. A continuation consumes the last
   issued cursor exactly once. An invalid request leaves the valid cursor untouched.
2. The proxy tracks one pending list per policy revision. Old requests retain their IDs until
   response or expiry. A matched stale response becomes a redacted JSON-RPC error and cannot
   modify a newer list. The upstream returns tool descriptors for the current revision.
3. The proxy checks the cumulative limits in the product specification, rejects cursor cycles
   and names repeated across pages, then classifies tools by name and description.
4. Proxy applies discovery filtering rules.
5. Proxy rebuilds each visible descriptor with only `name`, optional `title`, optional `description`,
   object-valued `inputSchema`, object-valued `outputSchema`, and object-valued `annotations`,
   while removing nested `default`, `example`, `examples`, `$comment`, and `_meta` metadata.
6. Proxy hides every descriptor for duplicate visible tool names within a page.
7. Proxy rebuilds the `tools/list` success result with only `tools` and optional string
   `nextCursor`.
8. Malformed discovery success results are normalized to an empty `tools` array.
9. Client receives only sanitized tools allowed for discovery.
10. Proxy records a redacted discovery audit event.

## Tool Call Flow

1. Client sends a tool call.
2. Proxy normalizes policy inputs such as path, command, domain, and argument metadata.
3. Proxy evaluates method policy, deny rules, approval rules, allow rules, then default deny.
4. If denied, proxy returns an MCP-compatible error and does not forward the call.
5. If approval is required and a runtime approval hook exists, proxy forwards only after the hook
   approves.
6. If approval is required and no runtime approval hook exists, proxy denies the call.
7. If allowed, proxy forwards the call to the upstream server.
8. Proxy redacts and writes the decision audit event.

## Failure Flow

- Invalid policy: startup fails with configuration error.
- Unclassified risky capability: call is denied by default.
- Unsupported method: request is denied by default and is not passed through.
- JSON-RPC request envelope with unknown trace, debug, or vendor fields: envelope is rebuilt before
  forwarding and the extra fields are recorded as redaction.
- Approval hook rejection: call is denied and is not passed through; the hook's raw rejection reason
  is not forwarded or stored in audit events.
- Approval hook failure: call fails closed with a redacted denial instead of forwarding or storing
  hook error details.
- Approval hook unavailable: approval-required call is denied and is not passed through.
- Policy replacement while approval is pending: the hook receives an abort signal and the call is
  denied with `policy.reloaded`.
- Invalid watched policy, missing active profile, audit contract change, read failure, or watcher
  failure: the active policy remains unchanged and a stable redacted ops rejection is recorded.
- Unmatched upstream response: response is dropped with a redacted audit event.
- Pending request state expiration or capacity exhaustion: stale responses are treated as
  unmatched, and new over-capacity requests are denied before forwarding.
- Concurrent tool discovery: a second `tools/list` request is denied while the previous discovery
  response for the same policy revision is still pending.
- Oversized or overly deep JSON-RPC message: message is denied or dropped before forwarding.
- Upstream error response with data, non-standard fields, or sensitive message: error is sanitized
  before forwarding.
- JSON-RPC response envelope with unknown trace, debug, or vendor fields: envelope is rebuilt
  before forwarding and the extra fields are recorded as redaction.
- Malformed tool discovery result: visible tool state is cleared and an empty tool list is
  forwarded without the malformed raw payload.
- Audit write failure: fail closed by default; policy may explicitly choose warn-and-continue.
- Upstream server crash: proxy exits with the upstream-failure CLI code and records a redacted error
  audit event without converting the crash into policy success.
- Upstream shutdown hang: proxy kills the process after the shutdown grace window and records a
  redacted upstream-failure audit event.
- Upstream stdout close without process exit: proxy kills the process after the shutdown grace
  window and records a redacted upstream-failure audit event.
- Abrupt proxy termination on Windows signals the guardian's parent-process handle. The guardian
  closes the last nested Job Object handle, and Windows terminates the upstream process tree. If the
  system PowerShell guardian or Job assignment cannot be established, `run` fails before spawning
  the upstream server.
- Abrupt proxy termination on POSIX closes the guardian pipes. The guardian ends upstream stdin and,
  after the configured grace window, escalates the dedicated upstream process group from `SIGTERM` to
  `SIGKILL`. Descendants that deliberately create a new session leave that group and still require
  an external supervisor.

## Indexed sessions and approval scheduling

Each validated snapshot owns its profile and action indexes. Tool, capability and general
candidate buckets retain source order. The first matching rule within the highest-priority
action wins. Policy commit swaps the whole compiled snapshot and clears discovery.
Fixed pending-request TTLs use a monotonic clock, so expiry stops at the first live entry.

The stdio bridge releases its queue only during the host approval wait. A reserved client
ID cannot match an upstream response until a grant commits. The continuation restores
the frame correlation, checks the revision and discovered descriptor identity, and runs
the final decision, audit and write in the serialized queue. See docs/library/approval-hooks.md
for limits and cancellation.

## Tool checks

Discovery hashes raw descriptors when a baseline is configured, then merges profile mappings
with inferred capabilities. Argument constraints run before the ordinary capability rules.
A changed tool in review mode can only add an approval requirement. Both synchronous and
approved calls bind result inspection to the pending request ID. After matching a response
the proxy applies that request's result policy before it writes to the client.
See [the policy model](04-policy-model.md) for formats and limits.

## Independent multi-server execution

The stdio adapter creates FrameSource and FrameSink ports and delegates to runTransportProxy.
Each runner validates the profile before connecting, uses a new session engine and correlator,
and owns one upstream lifecycle. A client EOF drains the upstream within the configured
grace period. A fatal error or explicit stop requests termination. The supervisor exposes
each result separately. No policy, pending request map or discovery cursor crosses a
connection. See [ADR 0019](../adr/0019-local-fleet-and-message-transport.md).

## Session decision boundaries

The session engine owns pending calls, queue transitions and outbound effects.
`call-preparation.ts` prepares calls, `approval-decision.ts` resolves approval outcomes
and `result-frame.ts` handles response decisions. Shared envelope encoding keeps
their frame representation consistent.

## Offline discovery replay in 1.4

The contracts parser checks the complete cursor chain and cumulative limits.
On a cache miss the replay engine issues a fresh list request followed by requests
with the recorded continuation cursors. Each pair passes through the normal session
frame checks and discovery state. Only a completed chain can populate the cache.

Each compiled replay keeps one snapshot keyed by the SHA-256 digest of the serialized
capture. Profile, policy revision, server and frame budgets are fixed for that replay.
Changes to the capture invalidate the entry. On a hit, a fresh session receives only
the requested tool's frozen metadata and the generation count. Candidate and baseline
replays have separate caches. No request, approval or invocation ID is restored.

Every offline call owns its audit correlator. A finally block disables its
async context even if discovery fails. This keeps completed replays from
accumulating active context stores across a long synchronous JSONL run.

## Result handling in 1.6

Result inspection retains the compact serialized value and its UTF-8 size. An
unchanged result reuses its initial serialization. Changed results are serialized
once after filtering. The frame encoder accounts for the escaped ID and envelope
before forwarding. A matched request supplies its original result policy even
when the current policy has changed.

Offline replay can register an approval preview as pending exclusively for an
explicit synthetic approval. It never sends the request to an upstream. A fresh
session consumes the synthetic response through the normal pending request and
result inspection paths. Only outcome and mask count leave the replay boundary.

## Completion and write ordering in 1.7

With completion enabled, the pending request retains its original v2 invocation decision
across reload. Result inspection appends the outcome after any result policy event. An
immediate invocation denial records its outcome locally. Expiry and disconnect can leave
no observed outcome. No completion is synthesized for calls without a v2 invocation.

A fail-closed writer can append multiple records from one frame in order. The runtime
awaits the whole write before forwarding. Failure stops the run with exit 5 without
retrying a potentially partial append. Rotation in the CLI and warn-and-continue handling
retain individual writes. Latency observations use the existing send promise and lifecycle
events copy the counters at emission.

## Verified replacement in 1.8

An optional session-wide suite is captured before startup and takes precedence over a
per-update suite. The runtime copies the candidate before waiting on the session queue.
Inside that queue it compares the candidate with the last successful snapshot using the
same profile and frame limits. Both replay revisions must match the policy fingerprints.
Verification runs before preparation can cancel approvals. Commit consumes the verified
snapshot without reopening a file. A successful commit advances the comparison baseline.
The outcome callback receives a copy of the decision after the state transition.

Fleet sessions use independent reload subscriptions. The supervisor snapshots the submitted
plan and selected suites before waiting for startup. It awaits each decision in caller order,
updates its per-server baseline on success and ends the batch on rejection or shutdown.
