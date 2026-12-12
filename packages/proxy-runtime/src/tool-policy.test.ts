import { it, expect } from "vitest";
import {
  createDenyByDefaultPolicy,
  validatePolicyDocument,
  type ToolTrust,
  type ToolPolicy,
  type PolicyDocument
} from "@0disoft/mcp-security-proxy-contracts";
import { fingerprintTool } from "@0disoft/mcp-security-proxy-core";
import { createProxySession } from "./session.js";

const descriptor = { name: "query", inputSchema: { type: "object", title: "lookup" } };
const baseline = { serverId: "local", tools: [{ name: "query", sha256: fingerprintTool(descriptor) }] };
const base = createDenyByDefaultPolicy("local");
const mapping: ToolPolicy = {
  name: "query",
  capabilities: ["database"],
  arguments: [
    { path: ["options", "limit"], type: "integer", required: true, min: 1, max: 10 },
    { path: ["mode"], type: "string", allowed: ["read"] }
  ],
  result: { format: "text", sensitive: "redact", maxBytes: 256 }
};
function policy(mode: ToolTrust["mode"], tool: ToolPolicy = mapping): PolicyDocument {
  return {
    ...base,
    profiles: [
      {
        ...base.profiles[0]!,
        rules: [{ id: "db", action: "allow", capabilities: ["database"] }],
        toolTrust: { mode, baseline },
        toolPolicies: [tool]
      }
    ]
  };
}
function setup(mode: ToolTrust["mode"], item: unknown = descriptor, tool = mapping) {
  const s = createProxySession({ policy: policy(mode, tool), profileId: "local" });
  s.handleClientLine('{"jsonrpc":"2.0","id":1,"method":"tools/list"}');
  const list = s.handleServerLine(JSON.stringify({ jsonrpc: "2.0", id: 1, result: { tools: [item] } }));
  return { s, list };
}
function call(args: unknown = { options: { limit: 2 } }, id = 2) {
  return JSON.stringify({ jsonrpc: "2.0", id, method: "tools/call", params: { name: "query", arguments: args } });
}
function response(result: unknown, id = 2) {
  return JSON.stringify({ jsonrpc: "2.0", id, result });
}
const changed = { ...descriptor, annotations: { readOnlyHint: false } };
it("pins raw descriptors with stable object ordering, but tracks nested changes", () => {
  const { s, list } = setup("deny", { inputSchema: { title: "lookup", type: "object" }, name: "query" });
  expect(list.auditEvents).toHaveLength(0);
  expect(s.handleClientLine(call()).forwardLine).toBeTruthy();
  const denied = setup("deny", changed);
  expect(JSON.parse(denied.list.forwardLine!).result.tools).toEqual([]);
  expect(denied.list.auditEvents[0]?.decision.evidence[0]?.code).toBe("tool.definition_changed");
  expect(denied.s.handleClientLine(call()).forwardLine).toBeUndefined();
  expect(setup("report", changed).s.handleClientLine(call()).forwardLine).toBeTruthy();
});
it("requires review of changed definitions and binds inspection to approved calls", async () => {
  const { s } = setup("review", changed);
  expect(s.handleClientLine(call()).responseLine).toContain("tool.definition_changed");
  const grant = await s.handleClientLineWithApproval(call(), ({ decision }) => {
    expect(decision.evidence.at(-1)?.code).toBe("tool.definition_changed");
    return { approved: true };
  });
  expect(grant.forwardLine).toBeTruthy();
  expect(s.handleServerLine(response({ content: [{ type: "image" }] })).forwardLine).toContain("tool.result_denied");
});
it("retains inferred capabilities even for explicitly mapped tools", () => {
  const { s } = setup("report", { ...descriptor, description: "shell command" });
  expect(s.handleClientLine(call()).forwardLine).toBeUndefined();
});
it.each([
  {},
  { options: {} },
  { options: { limit: 0 } },
  { options: { limit: 11 } },
  { options: { limit: 1.5 } },
  { options: { limit: "1" } },
  { options: { limit: 2 }, mode: "private-marker" }
])("rejects invalid structured input without copying values", (args) => {
  const result = setup("deny").s.handleClientLine(call(args));
  expect(result.responseLine).toContain("tool.arguments_invalid");
  expect(JSON.stringify(result)).not.toContain("private-marker");
});
it("checks text after a reload with the original per-request policy and keeps audit clean", () => {
  const { s } = setup("deny");
  expect(s.handleClientLine(call({ options: { limit: 10 }, mode: "read" })).forwardLine).toBeTruthy();
  s.replacePolicy(base);
  const outcome = s.handleServerLine(response({ content: [{ type: "text", text: "REDACT_ME_RESULT" }] }));
  expect(outcome.forwardLine).toContain("[REDACTED]");
  expect(JSON.stringify(outcome)).not.toContain("REDACT_ME_RESULT");
  expect(outcome.auditEvents[0]?.decision.evidence[0]?.code).toBe("tool.result_redacted");
});
it.each([
  { content: [{ type: "text", text: "REDACT_ME_RESULT" }] },
  { content: [{ type: "text", text: "가".repeat(100) }] },
  { content: [], structuredContent: {} },
  { content: [{ type: "text", text: "ok", extra: true }] }
])("rejects sensitive, oversized or unsupported output", (result) => {
  const { s } = setup("deny", descriptor, { ...mapping, result: { format: "text", sensitive: "deny", maxBytes: 256 } });
  expect(s.handleClientLine(call()).forwardLine).toBeTruthy();
  const denied = s.handleServerLine(response(result));
  expect(denied.forwardLine).toContain("tool.result_denied");
  expect(JSON.stringify(denied)).not.toContain("REDACT_ME_RESULT");
});
it("rejects cross-server baselines, duplicate mappings, invalid constraints and unknown options", () => {
  const doc = policy("deny");
  for (const patch of [
    { toolTrust: { mode: "deny", baseline: { ...baseline, serverId: "another" } } },
    { toolTrust: { mode: "deny", baseline: { ...baseline, tools: [...baseline.tools, ...baseline.tools] } } },
    { toolPolicies: [mapping, mapping] },
    { toolPolicies: [{ ...mapping, arguments: [{ path: ["size"], type: "number", min: 5, max: 2 }] }] },
    { toolPolicies: [{ ...mapping, capabilities: ["unknown"] }] },
    { toolPolicies: [{ ...mapping, result: { format: "text", maxBytes: 2, sensitive: "ignore" } }] },
    { toolPolicies: [{ ...mapping, extra: true }] }
  ])
    expect(validatePolicyDocument({ ...doc, profiles: [{ ...doc.profiles[0], ...patch }] }).ok).toBe(false);
});
