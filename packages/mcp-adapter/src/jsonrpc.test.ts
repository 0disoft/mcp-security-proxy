import { expect, it } from "vitest";
import { createDenyByDefaultPolicy } from "@0disoft/mcp-security-proxy-contracts";
import { evaluateEnvelopeMethod, isJsonRpcRequest, isJsonRpcResponse, isJsonRpcErrorResponse } from "./index.js";

const error = { code: -1, message: "failed" };
const base = { jsonrpc: "2.0", id: 1 } as const;
it.each([
  { error: null },
  { error: { code: "-1", message: "failed" } },
  { error: { code: -1 } },
  { result: null, error },
  { id: {}, result: 1 },
  { id: 1.5, error }
])("rejects invalid response %j", (fields) => {
  expect(isJsonRpcResponse({ ...base, ...fields })).toBe(false);
});

it("rejects mixed envelopes before evaluating the method", () => {
  const mixed = { ...base, method: "ping", error };
  expect(isJsonRpcErrorResponse(mixed)).toBe(false);
  for (const value of [mixed, { ...base, method: "ping", result: 1 }, { ...base, method: "ping", id: false }]) {
    expect(isJsonRpcRequest(value)).toBe(false);
    expect(evaluateEnvelopeMethod(value, createDenyByDefaultPolicy()).evidence[0]?.code).toBe("jsonrpc.invalid");
  }
});

it("preserves notifications, requests and valid responses with extra fields", () => {
  expect(isJsonRpcRequest({ jsonrpc: "2.0", method: "notify" })).toBe(true);
  expect(isJsonRpcRequest({ ...base, method: "ping", extra: true })).toBe(true);
  expect(isJsonRpcResponse({ ...base, id: "id", result: null })).toBe(true);
  expect(isJsonRpcErrorResponse({ ...base, id: null, error, extra: true })).toBe(true);
});
