# Operational Contract

Status: Draft

## Operational Contract

MCP Security Proxy is currently a local CLI and library boundary for stdio MCP servers. It is not a
hosted service and does not own fleet uptime, tenant routing, remote storage, dashboards, or a
managed control plane.

Current critical journeys:

- validate a local policy file before use;
- run a stdio MCP server behind the proxy;
- keep live `run` stdout reserved for MCP protocol frames;
- deny unsupported, ambiguous, or approval-required calls unless the configured runtime path can
  safely approve them;
- write redacted JSONL audit events to the operator-selected path;
- optionally write structured JSONL lifecycle metrics to the operator-selected ops path;
- fail closed on policy parse, audit write, upstream protocol, or approval-hook failures.

## Owners

- Primary owner: 0disoft
- Backup owner: 0disoft for repository-owned behavior; local operators for policy and audit
  retention
- Escalation path: SECURITY.md for sensitive security issues; repository issues for non-sensitive
  operational defects

## Operational Priorities

1. Do not leak secrets, raw prompts, raw environment values, or full sensitive tool arguments.
2. Preserve MCP protocol framing on stdout in live `run` mode.
3. Prefer denial or startup failure over silent passthrough when policy, audit, protocol, or
   approval state is uncertain.
4. Keep compatibility claims fixture-backed.

## Data Ownership

- Policy files are local operator-owned inputs.
- Audit logs are local operator-owned outputs.
- Ops logs are local operator-owned diagnostic outputs.
- The repository owns schemas, redaction rules, and CLI behavior, not retention infrastructure.
- No project-owned database exists in the current architecture.

## Validation

- Required validation names: docs, package-surface, secret-scan, artifact-safety,
  repository-hygiene, validation-registry, ci-contract, contract, test, smoke, check.
- Release blocker status: public release is blocked when local `check`, audit redaction, stdout
  separation, or package-surface validation fails.
- Remaining operational risk: no hosted health endpoint, dashboards, tracing, or alerting exists;
  local JSONL lifecycle metrics are acceptable for local stdio MVP but not sufficient for future
  hosted or HTTP transport modes.

## Optional telemetry in 1.7

Upgrade readers before enabling `--audit-completion` or `--ops-latency`. Monitor disk usage
and retention because a completed invocation can now add a second copy of decision metadata.
Use `audit trace --archives 4` with the active input path and invocation ID to check recent
segments. Missing evidence may reflect retention or an interrupted session. For rollback,
remove the flags and start fresh log paths before switching readers. Preserve the old files.

With `--ops-log <path> --ops-latency`, `metrics.latency` contains session counts for synchronous
frame evaluation (`evaluation`), approval wait (`approval`), audit groups (`audit`) and outbound
sends (`transport`). Each observation increments one bin with inclusive upper limits of
1, 5, 10, 50, 100, 500, 1000 and 5000 ms, followed by overflow. Compare deltas between snapshots.
Stage counts differ and concurrent waits can overlap.

## Verified rollout in 1.8

Keep a separate reviewed copy of each active policy and its full revision. Use a fixed
suite from an independent location and restart the watcher to change it. Verification
runs synchronously in the session queue, so limit live suites to representative cases.
Resolve rejected files on disk before restarting. The watcher retains the last successful
snapshot in memory only.

Run `fleet plan` before choosing stages. Apply one canary with the embedded supervisor,
inspect its result and operational metrics, then submit the remaining stages. Reconcile
partial success per server. There is no global rollback or cross-process coordinator.
For a reversal, submit the prior reviewed manifest with its suites. An observed expansion
will still block recovery.
