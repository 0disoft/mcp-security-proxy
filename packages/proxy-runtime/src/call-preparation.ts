import { randomUUID } from "node:crypto";
import type { NormalizedToolCall, PolicyDecision } from "@0disoft/mcp-security-proxy-contracts";
import type { CompiledPolicy } from "@0disoft/mcp-security-proxy-core";
import { normalizeToolCallEnvelope } from "@0disoft/mcp-security-proxy-mcp-adapter";
import { isRecord, type JsonRpcRequestEnvelope } from "./envelope.js";
import type { ToolMetadata } from "./discovery-state.js";

export function prepareToolCall(
  envelope: JsonRpcRequestEnvelope,
  visibleTool: ToolMetadata,
  compiled: CompiledPolicy,
  profileId: string,
  serverId: string | undefined,
  discoveryGeneration: number,
  available: boolean
) {
  const args = isRecord(envelope.params) && isRecord(envelope.params.arguments) ? envelope.params.arguments : {};

  let normalized: NormalizedToolCall;
  let decision: PolicyDecision;
  if (compiled.policy.schemaVersion === "msp.policy.v2") {
    if (!serverId || !visibleTool.descriptorHash) throw new TypeError("missing discovery identity");
    const invocation = compiled.evaluateInvocation({
      serverId,
      profileId: profileId,
      invocationId: randomUUID(),
      descriptorHash: visibleTool.descriptorHash,
      discoveryGeneration: discoveryGeneration,
      policyRevision: compiled.revision,
      toolName: visibleTool.name,
      capabilities: visibleTool.capabilities,
      toolArguments: args,
      approvalMode: available ? "available" : "unavailable"
    });
    normalized = invocation.call;
    decision = invocation.decision;
  } else {
    normalized = normalizeToolCallEnvelope(envelope, visibleTool);
    decision = compiled.evaluate({
      profileId: profileId,
      call: normalized,
      toolArguments: args,
      ...(visibleTool.descriptorHash ? { descriptorHash: visibleTool.descriptorHash } : {}),
      approvalHookAvailable: available
    });
  }

  return { normalized, decision };
}
