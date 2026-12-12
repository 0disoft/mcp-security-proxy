import { extractLocatedArgumentFacts } from "@0disoft/mcp-security-proxy-core";
import type { Capability, NormalizedToolCall } from "@0disoft/mcp-security-proxy-contracts";
import type { JsonRpcNotification, JsonRpcRequest } from "./jsonrpc.js";

/** @public */
export interface ToolCallMetadata {
  readonly name: string;
  readonly capabilities: readonly Capability[];
}

/** @public */
export function normalizeToolCallEnvelope(
  envelope: JsonRpcRequest | JsonRpcNotification,
  visibleTool: ToolCallMetadata
): NormalizedToolCall {
  const params = isRecord(envelope.params) ? envelope.params : {};
  return {
    method: "tools/call",
    toolName: visibleTool.name,
    capabilities: visibleTool.capabilities,
    argumentFacts: extractArgumentFacts(params["arguments"])
  };
}

/** @public */
export function extractArgumentFacts(value: unknown): NormalizedToolCall["argumentFacts"] {
  return extractLocatedArgumentFacts(value).map(({ pointer: _pointer, ...fact }) => fact);
}
function isRecord(value: unknown): value is Readonly<Record<string, unknown>> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}
