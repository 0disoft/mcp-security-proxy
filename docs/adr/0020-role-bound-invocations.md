# 0020 Role-bound invocations

Status: Implemented for development

## Decision

A v2 profile identifies a server separately from the policy profile. Discovery publishes
explicit names subject to tool trust. A tool call must use the visible descriptor in the
current session. The runtime binds its hash and discovery generation to a fresh invocation
ID and the digest of the validated policy. Each located fact is evaluated under its own
role and capability. Inferred capabilities still require coverage.

The host must settle every approval requirement for the same invocation and revision.
A decision retains per-role results even after the final action changes. Audit records
carry identifiers and evidence without copying argument values. Protocol events without
an invocation can retain a v1 decision in a v2 envelope.

## Consequences

A normalized v1 call cannot reconstruct argument positions or a discovery snapshot.
Keep the v1 path separate and require captures for v2 replay. Migration drafts publish
nothing by default. Reject schema or server identity changes during hot reload. Drain and
restart to switch contracts. Preserve the previous files and use separate audit streams.
