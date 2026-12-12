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

## Draft Budgets

Implemented live stdio frame guards:

- default maximum JSON-RPC line size: 1048576 UTF-8 bytes
- CLI-supported maximum JSON-RPC line size: 16777216 UTF-8 bytes
- default parsed JSON depth: 64
- CLI-supported maximum parsed JSON depth: 256

Other exact latency and memory numbers are UNDECIDED until broader compatibility fixtures exist, but
the implementation must measure:

- policy parse time at startup
- per-tool descriptor classification time during discovery
- per-call evaluation latency
- redaction latency for bounded summaries
- audit write latency and failure behavior
- memory growth while proxying long sessions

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

## Session measurements

After building, run `node scripts/benchmark-sessions.mjs` to report warm p50 and p95
milliseconds for 10, 100, 1,000 and 10,000 rules, discovery with 10, 100 and 1,000 tools,
and batches of 1, 8, 32 and 128 requests with reverse-order replies. These tests use the
in-memory runtime. They exclude startup compilation, transport and disk. The rule fixture
has unrelated exact names and a matching final rule. General selectors and many rules
for one name can still require a linear scan.

The smoke budget guards against extreme stalls at 500 ms p95 per sample. The indexed
10,000-rule evaluator must stay below half of linear p95 or 0.2 ms, whichever is larger.
For release comparisons target a 50% reduction in large-session p95 and at most a 5%
regression on small sessions across repeated runs on the same idle machine. Compare
session results between revisions separately from evaluator-only timings.

Use `node scripts/benchmark-sessions.mjs --soak` for a one-hour loop. Compare heap
samples across runs because GC timing affects individual deltas. The default loop lasts
250 ms. A separate stdio smoke delays each audit by 2 ms and checks that none of 16
replies precedes its audit. The bridge tests gate an approval audit write to check slow-sink ordering and
fail-closed behavior independently of filesystem speed.

The 1.1 smoke also times 500 warm evaluations of the v2 copy capture with 3,000
unrelated tool rules. It checks both matched rule IDs and the aggregate approval
decision before measuring. The reported p50 and p95 exclude compilation, discovery,
host approval and transport. They describe the exact-name selector workload only.

## Discovery binding regression check

`scripts/benchmark-sessions.mjs` compares 500 tools with zero and 3,000 unrelated
bindings after compilation. Each sample uses 20 warmups and 30 timed list exchanges.
The script reports p50 and p95 in milliseconds. The larger profile must stay below
the greater of 20 ms and four times the control p95. This measures in-process
discovery and excludes child startup and policy compilation.

## Result serialization measurement in 1.6

Measure `handleToolResult` with one text block containing repetitions of
`sample . ` truncated to the target byte length. Use ID 1, a 2 MiB result and
frame limit, and text redaction enabled with no matches. Warm up eight calls
and time 31 calls per size. Check the returned frame against the expected
compact JSON outside the timed region. Local median times on Node 24 follow.

| Text size | Before | After |
| --- | ---: | ---: |
| 64 KiB | 0.529 ms | 0.418 ms |
| 256 KiB | 3.179 ms | 1.831 ms |
| 1 MiB | 10.691 ms | 7.288 ms |

This measures the in-process result handler only. It excludes parsing, transport,
audit writes and downstream consumption. The observations are machine-dependent
and do not predict performance for masked or structured payloads.

## Local audit pairing experiment for 1.7

Two local runs timed 400 sequential JSONL records with 750-byte payloads using a temporary
unrotated CLI LogWriter through close. Individual appends took 18.53 and 14.77 ms. Joining
adjacent pairs took 9.12 and 7.53 ms with identical file bytes. This measures local append
cost only. The runtime never waits for a later frame to fill a batch.

## Mixed Fleet budget in 1.9

Run `pnpm run performance-smoke` for four rounds of 20 calls per server. For the extended
check, build first and run `node --expose-gc scripts/benchmark-fleet.mjs --soak`. It runs
1,200 rounds of 100 calls per server. Each round replaces both policies through verified
stages, then runs both sessions concurrently with one outstanding call per session.
Each server uses 1,000 unrelated rules plus two role rules and two discovery pages.
Calls wait for a synthetic 1 ms approval hook and return a masked text result.

The call p95 must stay below 250 ms. A fixed histogram rounds observations up to 0.1 ms.
It includes the in-memory exchange, approval and inspection. Reload and discovery time
count only toward elapsed time. The extended check samples used heap after garbage
collection at round one and every ten rounds. Growth from sample ten to the final sample
must stay below 32 MiB. These are regression thresholds for a local synthetic workload.
They exclude disk persistence, network delays, interactive review and production traffic.

On Linux x64 with Node 24.24.0, one extended run completed 240,000 calls and 2,400
verified server reloads in 238.38 seconds. Call p95 was 1.8 ms. Across 121 samples the
highest observed post-GC heap was 11,567,920 bytes and the measured delta was +155,224
bytes. Other validation jobs ran concurrently. This four-minute run does not establish
multi-day stability or a maximum sustainable throughput.
