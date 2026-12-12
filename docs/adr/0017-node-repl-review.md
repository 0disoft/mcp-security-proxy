# ADR 0017 — Local Node REPL review session (#6)

Select Node.js 24.11.1 REPLServer.defineCommand in a dedicated, trusted local operator
session. This fixture is separate from the CLI. Only the operator controls REPL input.
Never attach a remote stream or upstream stdout to this input. The OS account supplies
session identity. No cloud login or remembered decisions. No external tools are executed.

Run pnpm build then node scripts/check-repl-review.mjs --interactive for a synthetic
request. A screen reader can read the single plain-text line in order, including scope,
profile, tool, capability, rule, evidence code and opaque identity. No color, focus,
pointer or time-sensitive shortcut carries meaning. Type the full .review command and
press Enter. Only the exact approve choice grants once. Reject by typing deny instead.
Blank input grants nothing. Exit with .exit or EOF. Approval expires after 60 seconds.
The scripted transcript checks this keyboard path, not a particular assistive device.

Each request owns one pending entry. Discard unknown or replayed IDs. Closing the REPL,
leaving the review session or reloading the host discards all pending requests. A policy
reload or deadline aborts the associated hook. Record only decision codes before
dispatch and stop on audit failure. The example accepts only its fixed synthetic tool
and no argument facts. Extending to arbitrary tools requires a separate context review.
