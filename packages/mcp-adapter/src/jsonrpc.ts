/** @public */
export type JsonRpcId = string | number | null;

/** @public */
export interface JsonRpcRequest {
  readonly [key: string]: unknown;
  readonly jsonrpc: "2.0";
  readonly id: JsonRpcId;
  readonly method: string;
  readonly params?: unknown;
}

/** @public */
export interface JsonRpcNotification {
  readonly [key: string]: unknown;
  readonly jsonrpc: "2.0";
  readonly method: string;
  readonly params?: unknown;
}

/** @public */
export interface JsonRpcErrorObject {
  readonly [key: string]: unknown;
  readonly code: number;
  readonly message: string;
  readonly data?: unknown;
}

/** @public */
export type JsonRpcResponse =
  | {
      readonly [key: string]: unknown;
      readonly jsonrpc: "2.0";
      readonly id: JsonRpcId;
      readonly result: unknown;
    }
  | {
      readonly [key: string]: unknown;
      readonly jsonrpc: "2.0";
      readonly id: JsonRpcId;
      readonly error: JsonRpcErrorObject;
    };

/** @public */
export type JsonRpcEnvelope = JsonRpcRequest | JsonRpcNotification | JsonRpcResponse;

/** @public */
export function isJsonRpcRequest(value: unknown): value is JsonRpcRequest | JsonRpcNotification {
  if (!isRecord(value)) {
    return false;
  }

  return (
    value["jsonrpc"] === "2.0" &&
    typeof value["method"] === "string" &&
    (!("id" in value) || isJsonRpcId(value["id"])) &&
    !("result" in value) &&
    !("error" in value)
  );
}

/** @public */
export function isJsonRpcResponse(value: unknown): value is JsonRpcResponse {
  if (!isRecord(value) || value["jsonrpc"] !== "2.0" || "method" in value || !isJsonRpcId(value["id"])) {
    return false;
  }

  if ("result" in value) {
    return !("error" in value);
  }

  const error = value["error"];
  return isRecord(error) && typeof error["code"] === "number" && typeof error["message"] === "string";
}

/** @public */
export function isJsonRpcErrorResponse(
  value: JsonRpcEnvelope
): value is Extract<JsonRpcResponse, { readonly error: JsonRpcErrorObject }> {
  return isJsonRpcResponse(value) && "error" in value;
}

/** @public */
export function getRequestMethod(value: unknown): string | undefined {
  return isJsonRpcRequest(value) ? value.method : undefined;
}

function isJsonRpcId(value: unknown): value is JsonRpcId {
  return value === null || typeof value === "string" || Number.isSafeInteger(value);
}

function isRecord(value: unknown): value is Readonly<Record<string, unknown>> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}
