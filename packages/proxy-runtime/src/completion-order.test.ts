import { readFileSync } from "node:fs";
import { it, expect } from "vitest";
import { parsePolicyDocumentJson, type PolicyDocument } from "@0disoft/mcp-security-proxy-contracts";
import { fingerprintPolicy } from "@0disoft/mcp-security-proxy-core";
import { createProxySession, resolveRequirements } from "./session.js";

function fixture(name: string) {
  return readFileSync(new URL("../../../fixtures/" + name, import.meta.url), "utf8");
}
function policyFor(sensitive: "deny" | "redact"): PolicyDocument {
  const parsed = parsePolicyDocumentJson(fixture("policies/roles-v2.json"));
  if (!parsed.ok) throw Error(parsed.errors.join(","));
  return {
    ...parsed.value,
    profiles: parsed.value.profiles.map((profile) => ({
      ...profile,
      toolPolicies: [{ name: "copy_file", result: { format: "text", sensitive, maxBytes: 256 } }]
    }))
  };
}
function response(id: number | string) {
  return JSON.stringify({ jsonrpc: "2.0", id, result: { content: [{ type: "text", text: "REDACT_ME" }] } });
}

it("correlates reversed responses and completion records across revisions for numeric and string IDs", async () => {
  const before = policyFor("deny"),
    after = policyFor("redact");
  const session = createProxySession({ policy: before, profileId: "local", auditCompletion: true });
  const sample = JSON.parse(fixture("mcp/copy-case-v2.json"));
  async function send(id: number | string, policy: PolicyDocument) {
    const list = JSON.stringify({ jsonrpc: "2.0", method: "tools/list", id: 1 });
    expect(session.handleClientLine(list).forwardLine).toBe(list);
    const discovery = session.handleServerLine(JSON.stringify({ jsonrpc: "2.0", id: 1, result: sample.tools }));
    expect(JSON.parse(discovery.forwardLine ?? "null").result.tools).toEqual([{ name: "copy_file" }]);
    const line = JSON.stringify({ ...sample.request, id });
    const frame = await session.handleClientLineWithApproval(line, (r) => resolveRequirements(r, true));
    expect(frame.forwardLine).toBe(line);
    const decision = frame.auditEvents.at(-1)?.decision;
    if (decision?.schemaVersion !== "msp.decision.v2") throw Error("missing invocation");
    expect(decision.policyRevision).toBe(fingerprintPolicy(policy));
    return { invocationId: decision.invocationId, policyRevision: decision.policyRevision };
  }
  const old = await send(2, before);
  session.replacePolicy(after);
  const current = await send("2", after);
  expect(current.invocationId).not.toBe(old.invocationId);
  expect(current.policyRevision).not.toBe(old.policyRevision);
  const masked = session.handleServerLine(response("2"));
  expect(JSON.parse(masked.forwardLine ?? "null")).toEqual({
    jsonrpc: "2.0",
    id: "2",
    result: { content: [{ type: "text", text: "[REDACTED]" }] }
  });
  expect(masked.auditEvents).toMatchObject([
    { kind: "call-decision", decision: { ...current, evidence: [{ code: "tool.result_redacted" }] } },
    {
      kind: "call-completed",
      policyRevision: current.policyRevision,
      decision: current,
      completion: { status: "redacted" }
    }
  ]);
  const blocked = session.handleServerLine(response(2));
  expect(JSON.parse(blocked.forwardLine ?? "null")).toMatchObject({
    id: 2,
    error: { data: { decision: { ...old, action: "deny" } } }
  });
  expect(blocked.auditEvents).toMatchObject([
    { kind: "error", decision: { ...old, evidence: [{ code: "tool.result_denied" }] } },
    { kind: "call-completed", policyRevision: old.policyRevision, decision: old, completion: { status: "denied" } }
  ]);
});
