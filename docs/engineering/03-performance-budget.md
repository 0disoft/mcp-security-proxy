# Performance Budget

Status: Draft

## Source of Truth

- Product decision: docs/product/02-spec.md
- Technical owner: 0disoft
- Related checklist: .agents/checklists/performance.md

## Hot Paths

- MCP method dispatch
- `tools/list` filtering
- `tools/call` fact normalization
- policy evaluation
- redaction summary generation
- audit event formatting and write
- newline-delimited JSON-RPC frame validation

## Frame budgets

Implemented live stdio frame guards:

- default maximum JSON-RPC line size: 1048576 UTF-8 bytes
- CLI-supported maximum JSON-RPC line size: 16777216 UTF-8 bytes
- default parsed JSON depth: 64
- CLI-supported maximum parsed JSON depth: 256

## Session measurements

Node 24.11.1 runs performance-smoke separately on ubuntu-latest and windows-latest.
Keep each job's Session budget JSON with its run ID and commit. Times are milliseconds,
nearest-rank p50 and p95 and operations/s over measured work. Peak RSS is in KiB.
Use 20 warm-ups per series and the following inputs from scripts/measure-session.mjs.

| Operation | Samples | Input |
| --- | ---: | --- |
| Parse and validate | 100 | local-dev.json, five rules |
| Redact | 1,000 | one synthetic marker |
| Replace policy | 100 | same profile |
| Discover | 100 | tools-list-basic.json, four descriptors |
| Append | 200 | one denied-call audit batch per synchronous append to a temporary file |
| Deny | 5,000 | one session, unique private path with 8 KiB suffix |

The session feeds stdio frames to the public runtime in memory, excluding pipe scheduling.
Reject a retained heap increase of 16 MiB or more across the call series after forced
collections. Retaining each 8 KiB path would exceed 39 MiB. Timing, throughput and
peak RSS are informational on shared runners. Investigate a twofold p95 increase
on three comparable runs of the same OS. Change limits only with both platforms'
before/after logs and an explanation. Keep the aggregate time ceilings below.
The file sink assumes local buffered writes without fsync. A slow required sink
delays progress and a failed required write fails closed.

## Local Smoke Budgets

`pnpm run performance-smoke` is not a production SLO. It is a local regression guard for the current
small fixture corpus. It must pass these bounded hot-path checks on the supported Node.js runtime:

- policy parse and validation: 100 iterations within 2000 ms total
- tool descriptor classification: 1000 iterations within 2000 ms total
- tool-call evaluation: 1000 iterations within 2000 ms total
- redaction summary generation: 1000 iterations within 2000 ms total
- audit event formatting: 1000 iterations within 2000 ms total

These budgets are intentionally loose. They are meant to catch accidental repeated IO,
unbounded payload retention, or expensive work in core policy paths before public release.

## Engineering Rules

- Do not perform filesystem, subprocess, network, or SDK IO inside the core evaluator.
- Do not store unbounded raw MCP payloads for later audit processing.
- Reject frames that exceed configured size or parsed-depth limits before forwarding.
- Do not introduce repeated policy parsing on every tool call.
- Cache only deterministic derived policy structures, and document invalidation before reload support.
- Treat slow audit sinks as a fail-closed or explicitly warn-and-continue policy decision.

## Review Blockers

- The change adds repeated IO to the tool-call hot path.
- The change stores raw payloads to achieve delayed redaction.
- The change claims performance compatibility without fixtures or measurement.
- `pnpm run performance-smoke` fails for changed hot-path behavior.
- The change weakens validation or hides skipped checks.

## Hosted baseline

[Run 48999037331](https://github.com/0disoft/mcp-security-proxy/actions/runs/48999037331),
PR #18 head c0f7a56, Node 24.11.1. Values below are p50 ms / p95 ms / ops per second.
These are independent observations, not a universal hardware guarantee.

| Scenario | Ubuntu | Windows |
| --- | ---: | ---: |
| startup | 0.02561 / 0.04840 / 26975 | 0.04080 / 0.09230 / 18608 |
| redact | 0.00128 / 0.00227 / 502989 | 0.00220 / 0.00560 / 309167 |
| reload | 0.02109 / 0.04583 / 35007 | 0.04790 / 0.11330 / 16784 |
| discovery | 0.02591 / 0.05735 / 29288 | 0.08250 / 0.18680 / 9209 |
| append | 0.00571 / 0.01028 / 134501 | 0.17670 / 0.23570 / 5300 |
| deniedCall | 0.03872 / 0.06477 / 23445 | 0.08140 / 0.14760 / 10470 |
| Peak RSS (KiB) | 73544 | 59392 |
| Heap growth (bytes) | 294152 | 302248 |
