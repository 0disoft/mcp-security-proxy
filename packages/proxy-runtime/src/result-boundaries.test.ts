import { createDenyByDefaultPolicy } from "@0disoft/mcp-security-proxy-contracts";
import { expect, it } from "vitest";
import { createProxySession } from "./session.js";

function result(marker: string) {
  return {
    content: [
      { type: "text", text: "가".repeat(40) + " " + marker },
      { type: "text", text: marker }
    ],
    isError: false
  };
}
const frame = (marker: string) => JSON.stringify({ jsonrpc: "2.0", id: 2, result: result(marker) });
const bytes = (marker: string) => Buffer.byteLength(JSON.stringify(result(marker)));
const replacement = "[REDACTED]";
const resultLimit = bytes(replacement);
const frameLimit = Buffer.byteLength(frame(replacement));

function inspect(marker: string, maxBytes: number, maxFrameBytes: number) {
  const base = createDenyByDefaultPolicy("local");
  const session = createProxySession({
    policy: {
      ...base,
      profiles: base.profiles.map((profile) => ({
        ...profile,
        rules: [{ id: "db", action: "allow", capabilities: ["database"] }],
        toolPolicies: [
          { name: "query", capabilities: ["database"], result: { format: "text", sensitive: "redact", maxBytes } }
        ]
      }))
    },
    profileId: "local",
    maxFrameBytes
  });
  const list = JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list" });
  expect(session.handleClientLine(list).forwardLine).toBe(list);
  expect(
    session.handleServerLine(JSON.stringify({ jsonrpc: "2.0", id: 1, result: { tools: [{ name: "query" }] } }))
      .forwardLine
  ).toContain("query");
  const call = JSON.stringify({
    jsonrpc: "2.0",
    id: 2,
    method: "tools/call",
    params: { name: "query", arguments: {} }
  });
  expect(session.handleClientLine(call).forwardLine).toBe(call);
  expect(Buffer.byteLength(frame(marker))).toBeLessThanOrEqual(maxFrameBytes);
  return session.handleServerLine(frame(marker));
}

it("accepts the exact UTF-8 result and frame limits after expanding both text items", () => {
  const outcome = inspect("REDACT_ME", resultLimit, frameLimit);
  expect(JSON.parse(outcome.forwardLine ?? "null")).toEqual(JSON.parse(frame(replacement)));
  expect(outcome.auditEvents).toMatchObject([
    {
      decision: { action: "allow", evidence: [{ code: "tool.result_redacted" }] },
      redaction: { applied: true, counts: { secret_like: 2 } }
    }
  ]);
});

it.each([
  { boundary: "expanded result", marker: "REDACT_ME", maxBytes: resultLimit - 1, maxFrameBytes: frameLimit },
  { boundary: "expanded frame", marker: "REDACT_ME", maxBytes: resultLimit, maxFrameBytes: frameLimit - 1 },
  {
    boundary: "original result",
    marker: "REDACT_ME_RESULT",
    maxBytes: bytes("REDACT_ME_RESULT") - 1,
    maxFrameBytes: 1024
  }
])("rejects one byte over the $boundary limit", ({ marker, maxBytes, maxFrameBytes }) => {
  const outcome = inspect(marker, maxBytes, maxFrameBytes);
  const response = JSON.parse(outcome.forwardLine ?? "null");
  expect(response).toMatchObject({
    jsonrpc: "2.0",
    id: 2,
    error: { data: { decision: { action: "deny", evidence: [{ code: "tool.result_denied" }] } } }
  });
  expect(response).not.toHaveProperty("result");
  expect(outcome.auditEvents).toMatchObject([
    { kind: "error", decision: { action: "deny", evidence: [{ code: "tool.result_denied" }] } }
  ]);
});
