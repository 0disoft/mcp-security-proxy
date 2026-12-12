# ADR 0016 — Defer HTTP transport (#11)

Decision: retain local stdio only. Review of issues #3–#13, the
[transport gate](../architecture/07-http-transport-plan.md) and the
[external matrix](../ops/external-mcp-compatibility-evidence.md) found no named consumer
blocked by stdio. Codex and Gemini registration fixtures exercise local commands. The fetch
fixture's upstream web access is distinct from the client's connection to the proxy.

| Required evidence | Result and reopening condition |
| --- | --- |
| Consumer | Missing. Supply a reproducible workflow that cannot use a local descriptor. |
| Protocol | No MCP revision or HTTP transport selected. Specify both and streaming boundaries. |
| Deployment | No endpoint operator or TLS owner. Identify both and define resource limits. |
| Identity | No authentication owner or session model. Define authorization, isolation, origin checks and private header handling. |
| Compatibility | No independent HTTP pair selected. Pin client and server and a bounded credential-free exchange. |
| Operations | No threat-model reviewer or on-call owner nominated. Assign both, including audit privacy and incident response. |

A subsequent ADR must cover cancellation, timeouts, retry and idempotency, duplicate
delivery, reconnects, backpressure, body and decompression limits, and log redaction.
Protocol parity alone cannot justify a listener. Exclude HTTP from releases until separate
implementation, compatibility and security review. This decision authorizes no network endpoint.
