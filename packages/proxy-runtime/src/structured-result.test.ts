import { readFileSync } from "node:fs";
import { expect, it } from "vitest";
import {
  validatePolicyDocument,
  validateVerificationSuite,
  createDenyByDefaultPolicy,
  type JsonResultPolicy,
  type PolicyDocument
} from "@0disoft/mcp-security-proxy-contracts";
import { createProxySession, resolveRequirements } from "./session.js";
import { createPolicyReplay } from "./replay.js";
import { verifyPolicyStream, verifyPolicySuite, VerificationError } from "./verification.js";
import { inspectResult } from "./result-policy.js";

function fixture(name: string): unknown {
  return JSON.parse(readFileSync(new URL("../../../fixtures/" + name + ".json", import.meta.url), "utf8"));
}
const parsed = validatePolicyDocument(fixture("policies/results-v2"));
const input = fixture("mcp/verify-results");
const cases = validateVerificationSuite(input);
if (!parsed.ok || !cases.ok) throw Error("invalid fixtures");
const policy = parsed.value;
const suite = cases.value;
const profile = policy.profiles[0]!;
const options = { targets: [{ policy, profileId: "local" }], requireCoverage: true };
const base: JsonResultPolicy = {
  format: "json",
  maxDepth: 4,
  maxItems: 16,
  maxBytes: 1024,
  allow: ["/rows/1", "/a~1b/~0key"],
  exclude: ["/rows/1/omit"],
  mask: ["/rows/1/name"]
};
const body = (structuredContent: unknown) => ({ content: [], structuredContent });

it("enforces the structured policy contract on v2 only", () => {
  for (const change of [
    { allow: [] },
    { mask: [""] },
    { allow: ["bare"] },
    { exclude: ["/invalid~2"] },
    { mask: ["/same", "/same"] },
    { maxDepth: 257 },
    { maxItems: 0 },
    { maxBytes: 1.1 },
    { sensitive: "redact" },
    { format: "xml" }
  ]) {
    const toolPolicies = [{ name: "copy_file", result: { ...base, ...change } }];
    expect(validatePolicyDocument({ ...policy, profiles: [{ ...profile, toolPolicies }] }).ok).toBe(false);
  }
  const legacy = createDenyByDefaultPolicy("local");
  expect(
    validatePolicyDocument({ ...legacy, profiles: [{ ...legacy.profiles[0], toolPolicies: profile.toolPolicies }] }).ok
  ).toBe(false);
});

it("projects allowed fields by escaped pointer, preserves array indices and counts masks without values", () => {
  const data = {
    rows: [{ name: "hidden" }, { name: "private-marker", omit: 42, keep: true }],
    "a/b": { "~key": "kept", other: "hidden" },
    other: "hidden"
  };
  const inspected = inspectResult(body(data), base);
  if (!inspected.ok) throw Error("expected projection");
  expect(JSON.parse(inspected.serialized)).toEqual(
    body({ rows: [null, { name: "[REDACTED]", keep: true }], "a/b": { "~key": "kept" } })
  );
  expect(inspected.bytes).toBe(Buffer.byteLength(inspected.serialized));
  expect(inspected.masked).toBe(1);
  expect(inspected.redaction.counts).toEqual({ json_masked: 1, json_removed: 4 });
  expect(data.rows[1]?.name).toBe("private-marker");
});
it("applies exclusion before masking and treats special keys as ordinary data", () => {
  const result = inspectResult(body(JSON.parse('{"__proto__":{"keep":true},"constructor":"omit","keep":"ok"}')), {
    ...base,
    allow: [""],
    exclude: ["/constructor"],
    mask: ["/constructor"]
  });
  if (!result.ok) throw Error("expected projection");
  expect(result.masked).toBe(0);
  expect(Object.keys(JSON.parse(result.serialized).structuredContent)).toEqual(["__proto__", "keep"]);
});
it("counts depth and items even in omitted branches and checks both UTF-8 byte limits", () => {
  const data = body({ other: { key: 1 }, rows: ["가"] });
  const limit = Buffer.byteLength(JSON.stringify(data));
  const exact = { ...base, allow: ["/rows"], maxDepth: 2, maxItems: 4, maxBytes: limit };
  expect(inspectResult(data, exact).ok).toBe(true);
  for (const change of [{ maxDepth: 1 }, { maxItems: 3 }, { maxBytes: limit - 1 }]) {
    expect(inspectResult(data, { ...exact, ...change })).toEqual({ ok: false, status: "denied" });
  }
  const short = body({ name: "x" });
  const bytes = Buffer.byteLength(JSON.stringify(body({ name: "[REDACTED]" })));
  expect(inspectResult(short, { ...base, allow: [""], mask: ["/name"], maxBytes: bytes }).ok).toBe(true);
  expect(inspectResult(short, { ...base, allow: [""], mask: ["/name"], maxBytes: bytes - 1 }).ok).toBe(false);
});
it("rejects uninspected content, metadata and unsupported shapes", () => {
  for (const result of [
    { structuredContent: {} },
    body([]),
    body(null),
    { ...body({}), _meta: {} },
    { ...body({}), isError: 0 },
    { ...body({}), content: [{ type: "text", text: "hidden" }] }
  ]) {
    expect(inspectResult(result, base)).toEqual({ ok: false, status: "invalid_format" });
  }
});
it("binds the response to the live approved invocation and retains its policy after reload", async () => {
  const session = createProxySession({ policy, profileId: "local" });
  const sample = suite[1]!;
  const id = 'a"\\b';
  const list = JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list" });
  expect(session.handleClientLine(list).forwardLine).toBe(list);
  session.handleServerLine(JSON.stringify({ jsonrpc: "2.0", id: 1, result: sample.tools }));
  const call = JSON.stringify({ ...sample.request, id });
  const sent = await session.handleClientLineWithApproval(call, (req) => resolveRequirements(req, true));
  expect(sent.forwardLine).toBe(call);
  const original = sent.auditEvents.at(-1)?.decision;
  if (original?.schemaVersion !== "msp.decision.v2") throw Error("missing decision");
  session.replacePolicy({ ...policy, profiles: [{ ...profile, toolPolicies: [] }] });
  const line = JSON.stringify({ ...sample.response, id });
  const frame = session.handleServerLine(line);
  expect(JSON.parse(frame.forwardLine ?? "null")).toEqual({
    jsonrpc: "2.0",
    id,
    result: body({ summary: { owner: "[REDACTED]" } })
  });
  expect(frame.auditEvents.at(-1)).toMatchObject({
    decision: { invocationId: original.invocationId, policyRevision: original.policyRevision },
    redaction: { counts: { json_masked: 1, json_removed: 2 } }
  });
  expect(JSON.stringify(frame.auditEvents)).not.toContain("example");
  expect(session.handleServerLine(line).forwardLine).toBeUndefined();
});

it("verifies synthetic results without returning payloads in suite or streaming reports", () => {
  const report = verifyPolicySuite(input, options);
  expect(report.ok).toBe(true);
  expect(report.rows.map((r) => r.actual.result)).toEqual(suite.map((c) => c.expect.result));
  expect(verifyPolicyStream(suite, options)).toEqual(report);
  expect(JSON.stringify(report)).not.toContain("example");
  const sample = suite[1]!;
  const wrong = { ...sample, expect: { ...sample.expect, result: { status: "forwarded", masked: 0 } } };
  expect(verifyPolicySuite([wrong], options)).toMatchObject({
    ok: false,
    failed: 1,
    rows: [{ mismatches: ["result.status", "result.masked"] }]
  });
});
it("requires explicit simulated approval and a matching response ID", () => {
  const sample = suite[1]!;
  if (!sample.response) throw Error("missing response");
  const replay = createPolicyReplay({ ...options.targets[0]!, approvalHookAvailable: true });
  expect(replay.evaluate(sample.tools, sample.request, { response: sample.response })).not.toHaveProperty("result");
  expect(
    replay.evaluate(sample.tools, sample.request, { response: sample.response, approval: "approve" }).result
  ).toEqual(sample.expect.result);
  for (const change of [
    { approval: undefined },
    { approval: "reject" },
    { response: undefined },
    { response: { ...sample.response, id: "2" } },
    { response: { ...sample.response, error: {} } },
    { expect: { ...sample.expect, result: undefined } }
  ]) {
    expect(() => verifyPolicySuite([{ ...sample, ...change }], options)).toThrow(VerificationError);
  }
});
it("checks allowed text responses and does not count a denied call as a blocked result", () => {
  const sample = suite[0]!;
  const textPolicy: PolicyDocument = {
    ...policy,
    profiles: [
      {
        ...profile,
        rules: profile.rules.map((rule) => ({ ...rule, action: "allow" })),
        toolPolicies: [{ name: "copy_file", result: { format: "text", maxBytes: 256, sensitive: "redact" } }]
      }
    ]
  };
  const response = { jsonrpc: "2.0", id: 2, result: { content: [{ type: "text", text: "REDACT_ME" }] } };
  const test = {
    id: "text",
    serverId: "files",
    tools: sample.tools,
    request: sample.request,
    response,
    expect: { visible: true, action: "allow", result: { status: "redacted", masked: 1 } }
  };
  expect(verifyPolicySuite([test], { targets: [{ policy: textPolicy, profileId: "local" }] }).ok).toBe(true);
  const blocked = { ...policy, profiles: [{ ...profile, rules: [] }] };
  const report = verifyPolicySuite([test], { targets: [{ policy: blocked, profileId: "local" }] });
  expect(report.ok).toBe(false);
  expect(report.rows[0]?.actual).not.toHaveProperty("result");
});
