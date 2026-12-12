import type {
  AuditEvent,
  AuditEventKind,
  CallCompletion,
  InvocationDecision,
  DecisionEvidence,
  DecisionReasonCode,
  PolicyDecision,
  RedactionSummary
} from "@0disoft/mcp-security-proxy-contracts";
import { createAuditEvent } from "@0disoft/mcp-security-proxy-core";
import type { AuditCorrelator } from "./audit-correlation.js";
import { noRedaction } from "./envelope.js";

export class SessionAudit {
  constructor(
    private readonly profileId: string,
    private readonly auditCorrelator: AuditCorrelator,
    private readonly stamp: (event: AuditEvent) => AuditEvent
  ) {}

  event(
    kind: AuditEventKind,
    decision: PolicyDecision,
    toolName?: string,
    method?: string,
    redaction: RedactionSummary = noRedaction()
  ): AuditEvent {
    return this.stamp(
      createAuditEvent({
        kind,
        profileId: this.profileId,
        decision,
        redaction,
        correlation: this.auditCorrelator.createCorrelation(method),
        ...(toolName ? { toolName } : {}),
        ...(method ? { method } : {})
      })
    );
  }

  completion(decision: InvocationDecision, completion: CallCompletion): AuditEvent {
    const event = this.event("call-decision", decision, undefined, "tools/call");
    if (event.schemaVersion !== "msp.audit-event.v2") throw new TypeError("completion requires a v2 invocation");
    return { ...event, kind: "call-completed", decision, completion };
  }
  discovery(filteredCount: number, sanitizedMalformedResult: boolean): readonly AuditEvent[] {
    const events: AuditEvent[] = [];
    if (sanitizedMalformedResult) {
      events.push(
        this.event(
          "discovery-filtered",
          denyDecision("malformed tool discovery result sanitized to an empty tool list", {
            code: "discovery.filtered"
          })
        )
      );
    }
    if (filteredCount > 0) {
      events.push(
        this.event(
          "discovery-filtered",
          denyDecision(`${filteredCount} tool(s) hidden by discovery policy`, { code: "discovery.filtered" })
        )
      );
    }
    return events;
  }

  upstreamError(redaction: RedactionSummary): readonly AuditEvent[] {
    if (!redaction.applied) {
      return [];
    }
    return [
      this.event(
        "error",
        denyDecision(upstreamErrorRedactionReason(redaction), { code: upstreamErrorRedactionCode(redaction) }),
        undefined,
        undefined,
        redaction
      )
    ];
  }

  responseRedaction(direction: "client" | "upstream", redaction: RedactionSummary): readonly AuditEvent[] {
    if (!redaction.applied) {
      return [];
    }
    return [
      this.event(
        "error",
        denyDecision(`${direction} JSON-RPC response extra fields removed before forwarding`, {
          code: "jsonrpc.response_extra_fields_redacted"
        }),
        undefined,
        undefined,
        redaction
      )
    ];
  }

  requestRedaction(direction: "client" | "upstream", redaction: RedactionSummary): readonly AuditEvent[] {
    if (!redaction.applied) {
      return [];
    }
    return [
      this.event(
        "error",
        denyDecision(`${direction} JSON-RPC request extra fields removed before forwarding`, {
          code: "jsonrpc.request_extra_fields_redacted"
        }),
        undefined,
        undefined,
        redaction
      )
    ];
  }
}

function upstreamErrorRedactionReason(redaction: RedactionSummary): string {
  const removedData = redaction.counts["jsonrpc_error_data"] !== undefined;
  const removedExtraFields = redaction.counts["jsonrpc_error_extra_fields"] !== undefined;
  const redactedMessage = redaction.counts["jsonrpc_error_message"] !== undefined;
  if (removedData && removedExtraFields && redactedMessage) {
    return "upstream JSON-RPC error data and extra fields removed and message redacted before forwarding";
  }

  if (removedData && redactedMessage) {
    return "upstream JSON-RPC error data removed and message redacted before forwarding";
  }

  if (removedExtraFields && redactedMessage) {
    return "upstream JSON-RPC error extra fields removed and message redacted before forwarding";
  }

  if (redactedMessage) {
    return "upstream JSON-RPC error message redacted before forwarding";
  }

  if (removedData && removedExtraFields) {
    return "upstream JSON-RPC error data and extra fields removed before forwarding";
  }

  if (removedExtraFields) {
    return "upstream JSON-RPC error extra fields removed before forwarding";
  }

  return "upstream JSON-RPC error data removed before forwarding";
}

function upstreamErrorRedactionCode(redaction: RedactionSummary): DecisionReasonCode {
  const removedData = redaction.counts["jsonrpc_error_data"] !== undefined;
  const removedExtraFields = redaction.counts["jsonrpc_error_extra_fields"] !== undefined;
  const redactedMessage = redaction.counts["jsonrpc_error_message"] !== undefined;
  if ((removedData || removedExtraFields) && redactedMessage) {
    return "jsonrpc.upstream_error_redacted";
  }

  if (removedExtraFields) {
    return "jsonrpc.upstream_error_redacted";
  }

  if (redactedMessage) {
    return "jsonrpc.upstream_error_message_redacted";
  }

  return "jsonrpc.upstream_error_data_redacted";
}

export function denyDecision(
  reason: string,
  evidence: Omit<DecisionEvidence, "reason"> & { readonly code: NonNullable<DecisionEvidence["code"]> }
): PolicyDecision {
  return {
    schemaVersion: "msp.decision.v1",
    action: "deny",
    evidence: [{ ...evidence, reason }]
  };
}
