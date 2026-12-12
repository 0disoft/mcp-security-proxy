# 0016 Local fleet and message transport

Status: Implemented for development

## Decision

A trusted local manifest binds each server ID to one effective policy, one command,
one audit path and bounded session resources. CLI hosts launch one proxy per registration.
Embedding applications can start all sessions with `startFleet` and provide one client
transport and upstream factory per ID. Discovery, approval, correlation, pending IDs and
audit decisions stay inside each runner. Tool names remain local to their own connection.
There is no shared tool registry, name rewriting or combined MCP endpoint.

The transport boundary carries complete messages with an ordered asynchronous consumer,
a backpressured sender, half-close, destruction and upstream exit/termination callbacks.
The stdio adapter owns UTF-8 decoding, line boundaries and stream errors. The memory
adapter is for tests. Both enter the same policy engine and serialized audit-before-send
queue. The host is trusted to bind distinct underlying transports and sinks and to honor
close, cancellation and error reporting.

## Consequences

A failed server can terminate independently. Review each effective policy before deployment.
Changing the manifest requires restart. Restore the previous trusted file and restart to roll
back. Use separate protected logs and monitor every session result. Resource limits bound
protocol state and do not provide OS resource isolation.

The HTTP demand gate remains open for evidence. No concrete integration, authentication
owner or independent HTTP fixture pair was supplied. No HTTP listener, remote transport or
credentials are introduced. See docs/architecture/07-http-transport-plan.md.
