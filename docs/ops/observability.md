# Observability

Status: Draft

## Operational Contract

Cover logs, metrics, traces, dashboards, alerts, health checks, sampling, retention, and incident evidence quality.

## Owners

- Primary owner: 0disoft
- Backup owner: 0disoft for audit-event contracts; local operators for audit-log retention
- Escalation path: SECURITY.md for sensitive security evidence; repository issues for
  non-sensitive operational defects

## Current Signals

- CLI stderr is human-readable operational output.
- CLI stdout is reserved for MCP protocol frames in live `run` mode.
- The selected profile's file audit destination writes redacted JSONL audit events; `--audit-log`
  may override the profile path.
- `--ops-log` optionally writes structured JSONL lifecycle and policy-reload events with bounded
  counters.
- Upstream stderr is summarized by line count and is not copied raw.
- Upstream response `error.data` is stripped before forwarding.
- Sensitive upstream `error.message` content is redacted before forwarding.

## Audit Export Rules

Audit export is append-only JSON Lines at the selected profile path or its CLI override. Each line is one
`msp.audit-event.v1` object. Export tools may forward those lines to local files, object storage,
or external log collectors, but this repository does not own collector agents, hosted storage,
dashboards, alert routing, or SIEM integrations.

Protocol-bound events include optional `msp.audit-correlation.v2` metadata. JSON-RPC IDs are
represented only by a per-session HMAC-SHA-256 hash. The hash, session ID, transport event ID, and
sequence support local routing; none is a cross-session or machine identity.

Export allowlist:

- `schemaVersion`
- `kind`
- `profileId`
- optional `toolName`
- optional `method`
- `decision.action`
- `decision.evidence[].code`
- `decision.evidence[].ruleId`
- `decision.evidence[].capability`
- `decision.evidence[].reason`
- `redaction.applied`
- `redaction.counts`
- optional `correlation` fields defined by `msp.audit-correlation.v2`

Exported audit events must not contain raw secrets, environment values, prompt contents, full tool
arguments, raw upstream stderr lines, `error.data`, or unredacted upstream error messages. Audit
events include stable decision codes, method names, profile names, tool names, rule ids,
capabilities, human-readable decision reasons, and redaction counts.

Operator responsibilities:

- choose an audit-log path outside generated, cache, dependency, and build output;
- configure file permissions, rotation, retention, backup, deletion, and sharing outside this
  repository;
- treat audit logs as sensitive operational evidence even when redacted;
- preserve redacted excerpts rather than full local audit files for public issues;
- verify collector transforms do not add raw request payloads or environment snapshots.

Failure and recovery:

- Live `run` must fail closed when audit writes fail.
- `policy.reload_applied` records the active profile, monotonically increasing session-local policy
  revision, and counters. Rejection codes include `read_failed`, `invalid_policy`,
  `profile_missing`, `audit_changed`, `watch_failed`, `runtime_validation_failed`,
  `verification_failed` and `access_expanded`.
- Verified attempts include `change.previousRevision`, `change.candidateRevision` and
  `change.verification` alongside the event timestamp. A successful recovery records
  the same fields on `proxy.start`. Failures before verification can lack revision data.
  Retain ops logs separately if revision history is needed.
- `policyReloadsApplied` and `policyReloadsRejected` are cumulative for the live process and appear
  on policy events and the final `proxy.stop` event. Policy contents, parser exceptions, and local
  paths are excluded.
- Ops log write failures are diagnostic-only and do not change forwarding or audit fail-closed
  behavior.
- Rotation or collector failures are local operator incidents, not repository-managed retry queues.
- Recovery evidence should name the command, exit code, policy profile, audit event kind, decision
  action, and redaction summary without attaching raw prompts or raw arguments.

## Release Observability Gate

Before public release, validation evidence must include:

- a denied call audit fixture;
- redaction behavior for sensitive upstream failures;
- documented stdout/stderr separation for live `run`;
- operator guidance for audit log path ownership and retention;
- export guidance that names the audit field allowlist and forbidden raw data;
- lifecycle metrics evidence for live `run` when `--ops-log` is configured;
- stable OpenFeature `mcp.ops.metrics.enabled` reload evidence when `--ops-feature-flags` is
  configured, including last-known-good retention after an invalid replacement;
- applied and rejected atomic policy-reload metrics without raw policy details;
- `auditWriteFailures` distinguishes an empty audit stream from failed writes under
  `warn_and_continue`;
- incident evidence that does not require raw prompts, raw tool arguments, or raw secrets.

## Validation

- Required validation names: docs, artifact-safety, repository-hygiene, smoke, check.
- Release blocker status: public release is blocked if audit retention ownership is omitted or
  described as repository-managed storage.
- Local `audit trace` correlates retained invocation records. There is no distributed tracing,
  dashboard, alerting or built-in health endpoint. Lifecycle metrics remain local JSON Lines.
  See the [operational contract](00-operational-contract.md#optional-telemetry-in-17) for
  optional completion records, histogram interpretation and rollback.

## Local file writer

The CLI keeps one append handle per configured path and checks regular-file identity,
owner, group and mode before each append. Rotation reopens the destination on the next
observed change. Use trusted directories and regular files. A path change during a write
can still leave that entry in the old file. Restart the proxy after changing access controls
such as ACLs. New files request mode 0600. Each writer admits 64 outstanding entries and
drains on normal shutdown. Failed appends are reported to the sink caller without replay
because a partial write may already exist. Successful writes do not imply an fsync.

## Opt-in CLI rotation and recovery

Use a trusted local directory and one writer per target. Audit and ops keep separate
writers. Pair `--rotate-bytes 10485760 --keep-logs 5` to keep five completed archives
per target in addition to the active file. Without both options rotation is disabled
and specifying only one is a usage error. Never combine managed and external rotation.
Run `doctor --policy <path> --profile <id> --ops-log <path>` to check target separation
and permissions. Check parent write access and disk capacity separately.

Before a record would exceed the byte budget on a nonempty file, the CLI moves the
active file into the adjacent `<path>.msp-archives` directory. It checks POSIX ownership
and private permissions. One large record may exceed the limit to preserve JSONL
boundaries. Only regular files with managed sequence and UUID names are pruned after
a successful rename. Reserve that directory exclusively for the writer. Back up needed
archives elsewhere before reducing retention. Removing both flags stops rotation and
leaves archives intact.

A rotation or append error follows the configured audit failure policy. Ops failures
remain diagnostic. On error stop the writer, check permissions and space, preserve
the active and archived files separately and inspect the last record for partial
writes. Restart with a fresh target. Restore backups to a separate read-only location.
Do not replay partial records. Restrict access to reports and follow the repository
incident process if identifiers or audit data were exposed.

Audit queries read a single file at a time. Include an ops file for policy reload totals.
Totals cover the supplied files without inferring a shared session. Tool summaries group
by name across profiles, with an overflow bucket after 1,024 names. Unsafe or oversized
labels appear as [hidden]. Treat names, profiles and rule IDs as sensitive metadata.
