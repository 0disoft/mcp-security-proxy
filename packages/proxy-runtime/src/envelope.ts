import type {
  PolicyDecision,
  DecisionReasonCode,
  PolicyDocument,
  RedactionSummary
} from "@0disoft/mcp-security-proxy-contracts";
import { redactText } from "@0disoft/mcp-security-proxy-core";
import {
  isJsonRpcErrorResponse,
  type JsonRpcEnvelope,
  type JsonRpcErrorObject,
  type JsonRpcId,
  type JsonRpcNotification,
  type JsonRpcRequest,
  type JsonRpcResponse
} from "@0disoft/mcp-security-proxy-mcp-adapter";
export type JsonRpcRequestEnvelope = JsonRpcRequest | JsonRpcNotification;
export const invalidRequestErrorCode = -32600;
const redactedUpstreamErrorMessage = "upstream error message redacted";
const jsonRpcRequestEnvelopeKeys = new Set(["jsonrpc", "id", "method", "params"]);
const jsonRpcResponseEnvelopeKeys = new Set(["jsonrpc", "id", "result", "error"]);
const toolCallParamKeys = new Set(["name", "arguments"]);
export function parseJsonLine(
  line: string,
  maxFrameBytes: number,
  maxJsonDepth: number
):
  | { readonly ok: true; readonly value: JsonRpcEnvelope }
  | { readonly ok: false; readonly reason: string; readonly code: DecisionReasonCode } {
  if (Buffer.byteLength(line, "utf8") > maxFrameBytes) {
    return {
      ok: false,
      reason: `JSON-RPC frame exceeds maximum size of ${maxFrameBytes} bytes`,
      code: "jsonrpc.frame_too_large"
    };
  }

  if (line.includes("\n") || line.includes("\r")) {
    return {
      ok: false,
      reason: "stdio MCP messages must be newline-delimited without embedded newlines",
      code: "jsonrpc.invalid"
    };
  }

  try {
    const parsed = JSON.parse(line) as unknown;
    if (jsonDepthExceeds(parsed, maxJsonDepth)) {
      return {
        ok: false,
        reason: `JSON-RPC message exceeds maximum depth of ${maxJsonDepth}`,
        code: "jsonrpc.too_deep"
      };
    }
    if (!isRecord(parsed) || parsed["jsonrpc"] !== "2.0") {
      return { ok: false, reason: "message is not a JSON-RPC 2.0 object", code: "jsonrpc.invalid" };
    }
    if ("id" in parsed && !isJsonRpcId(parsed["id"])) {
      return {
        ok: false,
        reason: "JSON-RPC id must be a string, safe integer number, null, or absent",
        code: "jsonrpc.invalid"
      };
    }
    if ("method" in parsed && typeof parsed["method"] !== "string") {
      return { ok: false, reason: "JSON-RPC method must be a string when present", code: "jsonrpc.invalid" };
    }
    const hasMethod = "method" in parsed;
    const hasResult = "result" in parsed;
    const hasError = "error" in parsed;
    if (hasMethod && (hasResult || hasError)) {
      return {
        ok: false,
        reason: "JSON-RPC request or notification must not include result or error",
        code: "jsonrpc.invalid"
      };
    }
    if (!hasMethod) {
      if (!("id" in parsed)) {
        return { ok: false, reason: "JSON-RPC response must include an id", code: "jsonrpc.invalid" };
      }
      if (hasResult === hasError) {
        return {
          ok: false,
          reason: "JSON-RPC response must include exactly one of result or error",
          code: "jsonrpc.invalid"
        };
      }
      if (hasError && !isJsonRpcErrorObject(parsed["error"])) {
        return {
          ok: false,
          reason: "JSON-RPC error must include numeric code and string message",
          code: "jsonrpc.invalid"
        };
      }
    }
    return { ok: true, value: buildJsonRpcEnvelope(parsed) };
  } catch {
    return { ok: false, reason: "message is not valid JSON", code: "jsonrpc.invalid" };
  }
}

function buildJsonRpcEnvelope(parsed: Readonly<Record<string, unknown>>): JsonRpcEnvelope {
  if (typeof parsed["method"] === "string") {
    const extraFields = copyExtraFields(parsed, jsonRpcRequestEnvelopeKeys);
    if ("id" in parsed) {
      const request: JsonRpcRequest = {
        jsonrpc: "2.0",
        id: readJsonRpcId(parsed["id"]),
        method: parsed["method"]
      };
      return withExtraFields("params" in parsed ? { ...request, params: parsed["params"] } : request, extraFields);
    }
    const notification: JsonRpcNotification = {
      jsonrpc: "2.0",
      method: parsed["method"]
    };
    return withExtraFields(
      "params" in parsed ? { ...notification, params: parsed["params"] } : notification,
      extraFields
    );
  }

  const extraFields = copyExtraFields(parsed, jsonRpcResponseEnvelopeKeys);
  if ("result" in parsed) {
    const response: JsonRpcResponse = {
      jsonrpc: "2.0",
      id: readJsonRpcId(parsed["id"]),
      result: parsed["result"]
    };
    return withExtraFields(response, extraFields);
  }

  const response: JsonRpcResponse = {
    jsonrpc: "2.0",
    id: readJsonRpcId(parsed["id"]),
    error: readJsonRpcErrorObject(parsed["error"])
  };
  return withExtraFields(response, extraFields);
}

function copyExtraFields(
  value: Readonly<Record<string, unknown>>,
  allowedKeys: ReadonlySet<string>
): Readonly<Record<string, unknown>> {
  const extra: Record<string, unknown> = {};
  for (const [key, entry] of Object.entries(value)) {
    if (!allowedKeys.has(key)) {
      extra[key] = entry;
    }
  }

  return extra;
}

function withExtraFields<T extends JsonRpcEnvelope>(envelope: T, extraFields: Readonly<Record<string, unknown>>): T {
  return Object.assign({}, extraFields, envelope);
}

function jsonDepthExceeds(value: unknown, maxDepth: number): boolean {
  const stack: { readonly value: unknown; readonly depth: number }[] = [{ value, depth: 1 }];
  while (stack.length > 0) {
    const current = stack.pop();
    if (!current) {
      continue;
    }
    if (current.depth > maxDepth) {
      return true;
    }
    if (!isRecord(current.value) && !Array.isArray(current.value)) {
      continue;
    }
    for (const child of Array.isArray(current.value) ? current.value : Object.values(current.value)) {
      stack.push({ value: child, depth: current.depth + 1 });
    }
  }

  return false;
}

function isJsonRpcId(value: unknown): value is string | number | null {
  return value === null || typeof value === "string" || (typeof value === "number" && Number.isSafeInteger(value));
}

function readJsonRpcId(value: unknown): JsonRpcId {
  return isJsonRpcId(value) ? value : null;
}

export function hasJsonRpcRequestId(envelope: JsonRpcRequestEnvelope): envelope is JsonRpcRequest {
  return "id" in envelope && isJsonRpcId(envelope.id);
}

function isJsonRpcErrorObject(
  value: unknown
): value is { readonly code: number; readonly message: string; readonly data?: unknown } {
  return isRecord(value) && typeof value["code"] === "number" && typeof value["message"] === "string";
}

function readJsonRpcErrorObject(value: unknown): JsonRpcErrorObject {
  if (!isJsonRpcErrorObject(value)) {
    return { code: invalidRequestErrorCode, message: "invalid JSON-RPC error object" };
  }

  return {
    ...value,
    code: value["code"],
    message: value["message"],
    ...("data" in value ? { data: value["data"] } : {})
  };
}

export function sanitizeUpstreamError(
  envelope: JsonRpcResponse,
  redactionPolicy: PolicyDocument["redaction"]
): { readonly envelope: JsonRpcResponse; readonly redaction: RedactionSummary } {
  if (!isJsonRpcErrorResponse(envelope)) {
    return { envelope, redaction: noRedaction() };
  }

  const originalError = envelope.error;

  const error: Record<string, unknown> = {
    code: originalError.code,
    message: originalError.message
  };
  const counts: Record<string, number> = {};
  if ("data" in originalError) {
    counts["jsonrpc_error_data"] = 1;
  }

  const extraFieldCount = Object.keys(originalError).filter(
    (key) => key !== "code" && key !== "message" && key !== "data"
  ).length;
  if (extraFieldCount > 0) {
    counts["jsonrpc_error_extra_fields"] = extraFieldCount;
  }

  if (typeof error["message"] === "string") {
    const redacted = redactText(error["message"], redactionPolicy);
    if (redacted.summary.applied) {
      error["message"] = redactedUpstreamErrorMessage;
      counts["jsonrpc_error_message"] = 1;
    }
  }

  if (Object.keys(counts).length === 0) {
    return { envelope, redaction: noRedaction() };
  }

  return {
    envelope: {
      ...envelope,
      error: {
        code: typeof error["code"] === "number" ? error["code"] : invalidRequestErrorCode,
        message: typeof error["message"] === "string" ? error["message"] : "upstream error redacted"
      }
    },
    redaction: {
      applied: true,
      counts
    }
  };
}

export function sanitizeJsonRpcRequestEnvelope(envelope: JsonRpcRequestEnvelope): {
  readonly envelope: JsonRpcRequestEnvelope;
  readonly redaction: RedactionSummary;
} {
  const extraFieldCount = Object.keys(envelope).filter((key) => !jsonRpcRequestEnvelopeKeys.has(key)).length;
  if (extraFieldCount === 0) {
    return { envelope, redaction: noRedaction() };
  }

  const sanitized = {
    jsonrpc: "2.0",
    method: envelope.method
  } as const;
  if (hasJsonRpcRequestId(envelope)) {
    const request: JsonRpcRequest = {
      ...sanitized,
      id: envelope.id,
      ...("params" in envelope ? { params: envelope.params } : {})
    };
    return {
      envelope: request,
      redaction: {
        applied: true,
        counts: {
          jsonrpc_request_extra_fields: extraFieldCount
        }
      }
    };
  }

  return {
    envelope: {
      ...sanitized,
      ...("params" in envelope ? { params: envelope.params } : {})
    },
    redaction: {
      applied: true,
      counts: {
        jsonrpc_request_extra_fields: extraFieldCount
      }
    }
  };
}

export function sanitizeToolCallRequestEnvelope(
  envelope: JsonRpcRequestEnvelope
): { readonly ok: true; readonly envelope: JsonRpcRequestEnvelope } | { readonly ok: false; readonly reason: string } {
  const params = isRecord(envelope.params) ? envelope.params : undefined;
  if (!params) {
    return { ok: false, reason: "tools/call params must be an object" };
  }

  const extraParamCount = Object.keys(params).filter((key) => !toolCallParamKeys.has(key)).length;
  if (extraParamCount > 0) {
    return { ok: false, reason: "tools/call params must include only name and arguments" };
  }

  if (typeof params["name"] !== "string" || params["name"].trim().length === 0) {
    return { ok: false, reason: "tools/call params.name must be a non-empty string" };
  }

  const sanitizedParams: Record<string, unknown> = {
    name: params["name"]
  };
  if ("arguments" in params) {
    sanitizedParams["arguments"] = params["arguments"];
  }

  if ("id" in envelope) {
    return {
      ok: true,
      envelope: {
        jsonrpc: "2.0",
        id: envelope.id,
        method: "tools/call",
        params: sanitizedParams
      }
    };
  }

  return {
    ok: true,
    envelope: {
      jsonrpc: "2.0",
      method: "tools/call",
      params: sanitizedParams
    }
  };
}

export function sanitizeJsonRpcResponseEnvelope(envelope: JsonRpcResponse): {
  readonly envelope: JsonRpcResponse;
  readonly redaction: RedactionSummary;
} {
  const extraFieldCount = Object.keys(envelope).filter((key) => !jsonRpcResponseEnvelopeKeys.has(key)).length;
  if (extraFieldCount === 0) {
    return { envelope, redaction: noRedaction() };
  }

  return {
    envelope:
      "result" in envelope
        ? {
            jsonrpc: "2.0",
            id: envelope.id,
            result: envelope.result
          }
        : {
            jsonrpc: "2.0",
            id: envelope.id,
            error: envelope.error
          },
    redaction: {
      applied: true,
      counts: {
        jsonrpc_response_extra_fields: extraFieldCount
      }
    }
  };
}

export function noRedaction(): RedactionSummary {
  return {
    applied: false,
    counts: {}
  };
}

export function isRecord(value: unknown): value is Readonly<Record<string, unknown>> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

export const policyDeniedErrorCode = -32001;
export function encodeJsonRpcError(
  id: string | number | null,
  code: number,
  message: string,
  decision: PolicyDecision
): string {
  return JSON.stringify({
    jsonrpc: "2.0",
    id,
    error: {
      code,
      message,
      data: {
        decision
      }
    }
  });
}
