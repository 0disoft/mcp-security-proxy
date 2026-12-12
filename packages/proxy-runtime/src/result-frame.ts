import type {
  AuditEvent,
  PolicyDecision,
  InvocationIdentity,
  ResultOutcome,
  ResultPolicy
} from "@0disoft/mcp-security-proxy-contracts";
import type { JsonRpcResponse } from "@0disoft/mcp-security-proxy-mcp-adapter";
import { encodeJsonRpcError, policyDeniedErrorCode } from "./envelope.js";
import type { ProxyFrameResult } from "./session.js";
import type { SessionAudit } from "./session-audit.js";
import { inspectResult } from "./result-policy.js";

export function handleToolResult(
  envelope: JsonRpcResponse,
  policy: ResultPolicy,
  origin: InvocationIdentity | undefined,
  maxFrameBytes: number,
  audit: SessionAudit,
  sanitizeAuditEvents: AuditEvent[],
  replay?: { result?: ResultOutcome }
): ProxyFrameResult {
  const resultIdentity = origin
    ? { ...origin, schemaVersion: "msp.decision.v2" as const, evaluations: [] }
    : { schemaVersion: "msp.decision.v1" as const };
  const checked = inspectResult(envelope.result, policy);
  const prefix = '{"jsonrpc":"2.0","id":' + JSON.stringify(envelope.id) + ',"result":';
  if (!checked.ok || Buffer.byteLength(prefix) + checked.bytes + 1 > maxFrameBytes) {
    if (replay) replay.result = { status: checked.ok ? "denied" : checked.status, masked: 0 };
    const decision: PolicyDecision = {
      ...resultIdentity,
      action: "deny",
      evidence: [{ code: "tool.result_denied", reason: "tool result rejected by policy" }]
    };
    return {
      forwardLine: encodeJsonRpcError(envelope.id, policyDeniedErrorCode, "MCP tool result denied", decision),
      auditEvents: [...sanitizeAuditEvents, audit.event("error", decision)]
    };
  }
  if (replay) replay.result = { status: checked.redaction.applied ? "redacted" : "forwarded", masked: checked.masked };
  if (checked.redaction.applied)
    sanitizeAuditEvents.push(
      audit.event(
        "call-decision",
        {
          ...resultIdentity,
          action: "allow",
          evidence: [
            {
              code: "tool.result_redacted",
              reason:
                policy.format === "text" ? "sensitive tool result text removed" : "structured tool result filtered"
            }
          ]
        },
        undefined,
        "tools/call",
        checked.redaction
      )
    );
  return { forwardLine: prefix + checked.serialized + "}", auditEvents: sanitizeAuditEvents };
}
