import { createPolicyReplay } from "./replay.js";
import { readFileSync } from "node:fs";
import { expect, it } from "vitest";
import { validatePolicyDocument, type PolicyDocument } from "@0disoft/mcp-security-proxy-contracts";
import { compilePolicy, extractLocatedArgumentFacts, fingerprintTool } from "@0disoft/mcp-security-proxy-core";
import {
  createApprovalDisplay,
  adaptSingleApproval,
  createProxySession,
  resolveRequirements,
  type ApprovalRequest,
  type ApprovalResultV2
} from "./session.js";
import { createFleetPlan } from "./fleet.js";

function fixture(name: string): unknown {
  return JSON.parse(readFileSync(new URL("../../../fixtures/" + name, import.meta.url), "utf8"));
}
const parsed = validatePolicyDocument(fixture("policies/roles-v2.json"));
if (!parsed.ok) throw Error(parsed.errors.join(","));
const policy = parsed.value;
const profile = policy.profiles[0]!;
const args = { source: "workspace/input/a.txt", destination: "workspace/output/b.txt" };
function request(values: unknown = args) {
  return JSON.stringify({
    jsonrpc: "2.0",
    id: 2,
    method: "tools/call",
    params: { name: "copy_file", arguments: values }
  });
}
function open(document: PolicyDocument = policy, auditCompletion = false) {
  const session = createProxySession({ policy: document, profileId: "local", auditCompletion });
  const list = '{"jsonrpc":"2.0","method":"tools/list","id":1}';
  expect(session.handleClientLine(list).forwardLine).toBe(list);
  const discovery = session.handleServerLine(
    JSON.stringify({ jsonrpc: "2.0", id: 1, result: { tools: [{ name: "copy_file" }, { name: "read_file" }] } })
  );
  expect(JSON.parse(discovery.forwardLine ?? "null").result.tools).toEqual([{ name: "copy_file" }]);
  expect(discovery.auditEvents[0]).toMatchObject({ schemaVersion: "msp.audit-event.v2", serverId: "files" });
  return session;
}
const both = {
  ...policy,
  profiles: [{ ...profile, rules: profile.rules.map((r) => ({ ...r, action: "approval_required" as const })) }]
};
function approval(r: ApprovalRequest): ApprovalResultV2 {
  const result = resolveRequirements(r, true);
  if (!("resolutions" in result)) throw Error("expected v2");
  return result;
}
it("retains RFC 6901 positions including array indices", () => {
  expect(extractLocatedArgumentFacts({ "a/b~c": ["docs/a.md", "docs/b.md"] }).map((f) => f.pointer)).toEqual([
    "/a~1b~0c/0",
    "/a~1b~0c/1"
  ]);
});
it("binds approval to the invocation and preserves the original request", async () => {
  const session = open();
  const result = await session.handleClientLineWithApproval(request(), (r) => {
    expect(approval(r).resolutions).toEqual([{ requirementId: "destination", outcome: "approve" }]);
    return approval(r);
  });
  expect(result.forwardLine).toBe(request());
  expect(result.auditEvents.at(-1)).toMatchObject({
    schemaVersion: "msp.audit-event.v2",
    decision: {
      schemaVersion: "msp.decision.v2",
      action: "allow",
      discoveryGeneration: 1,
      serverId: "files",
      profileId: "local",
      evaluations: [
        { bindingId: "source", ruleId: "read-input" },
        { bindingId: "destination", ruleId: "write-output" }
      ]
    }
  });
  expect(JSON.stringify(result.auditEvents)).not.toContain("workspace/");
});
it.each([
  { destination: args.source, source: args.destination },
  { source: args.source },
  { ...args, other: "workspace/input/c.txt" }
])("denies reversed, absent and unbound paths", async (values) => {
  let prompts = 0;
  const result = await open().handleClientLineWithApproval(request(values), (r) => {
    prompts++;
    return approval(r);
  });
  expect(prompts).toBe(0);
  expect(result.forwardLine).toBeUndefined();
  expect(result.auditEvents.at(-1)?.decision.action).toBe("deny");
});
it.each(["partial", "duplicate", "stale", "wrong-id", "wrong-call", "reject", "legacy"])(
  "never forwards %s multi-role grants",
  async (mode) => {
    const result = await open(both).handleClientLineWithApproval(request(), (r) => {
      const a = approval(r);
      const first = a.resolutions[0]!;
      switch (mode) {
        case "partial":
          return { ...a, resolutions: [first] };
        case "duplicate":
          return { ...a, resolutions: [first, first] };
        case "stale":
          return { ...a, policyRevision: "old" };
        case "wrong-id":
          return { ...a, approvalId: "other" };
        case "wrong-call":
          return { ...a, invocationId: "other" };
        case "reject":
          return { ...a, resolutions: [first, { requirementId: "destination", outcome: "reject" }] };
        default:
          return { approved: true };
      }
    });
    expect(result.forwardLine).toBeUndefined();
    expect(result.auditEvents.at(-1)?.decision).toMatchObject({
      schemaVersion: "msp.decision.v2",
      action: "deny",
      evidence: [{ code: mode === "reject" ? "policy.approval_denied" : "policy.approval_hook_failed" }]
    });
  }
);
it("adapts one requirement only, and accepts complete multi-role resolutions", async () => {
  const hook = adaptSingleApproval(() => ({ approved: true }));
  expect((await open().handleClientLineWithApproval(request(), hook)).forwardLine).toBe(request());
  expect((await open(both).handleClientLineWithApproval(request(), hook)).forwardLine).toBeUndefined();
  expect((await open(both).handleClientLineWithApproval(request(), approval)).forwardLine).toBe(request());
});
it("separates publication from evaluation and rejects stale contexts", () => {
  const compiled = compilePolicy(policy);
  expect(compiled.evaluateDiscovery("local", "read_file", ["file-read"]).visible).toBe(false);
  const input = {
    profileId: "local",
    serverId: "files",
    invocationId: "sample",
    discoveryGeneration: 1,
    toolArguments: args,
    toolName: "copy_file",
    capabilities: ["file-read"] as const,
    approvalMode: "available" as const,
    descriptorHash: fingerprintTool({ name: "copy_file" }),
    policyRevision: compiled.revision
  };
  expect(compiled.evaluateInvocation(input).decision.action).toBe("approval_required");
  expect(() => compiled.evaluateInvocation({ ...input, policyRevision: "old" })).toThrow("stale");
  expect(() => compiled.evaluateInvocation({ ...input, serverId: "other" })).toThrow("stale");
  expect(() => compiled.covers("local", "copy_file", ["file-read"])).toThrow("evaluateDiscovery");
  expect(() => open().replacePolicy({ ...policy, profiles: [{ ...profile, serverId: "other" }] })).toThrow("server");
});
it("validates explicit publication, unique bindings and references", () => {
  for (const patch of [
    { bindings: [] },
    { bindings: [...(profile.bindings ?? []), profile.bindings?.[0]] },
    { discovery: ["a", "a"] },
    { serverId: "" },
    { bindings: [{ ...profile.bindings?.[0], pointer: "/bad~3" }] }
  ]) {
    expect(validatePolicyDocument({ ...policy, profiles: [{ ...profile, ...patch }] }).ok).toBe(false);
  }
});
it("keeps independent fleet identities and v2 roles", () => {
  const plan = createFleetPlan({
    schemaVersion: "msp.fleet.v2",
    common: {
      methodPolicy: policy.methodPolicy,
      rules: [],
      audit: { onFailure: "fail_closed", includeRawArguments: false, includeFullPaths: false }
    },
    servers: [
      {
        id: "files",
        profileId: "local",
        command: "node",
        args: [],
        auditLog: "files.jsonl",
        rules: profile.rules,
        bindings: profile.bindings,
        discovery: profile.discovery
      }
    ]
  });
  expect(plan[0]?.policy.profiles[0]).toMatchObject({ id: "local", serverId: "files", bindings: profile.bindings });
});

it("retains the original invocation and result policy after reload", async () => {
  const original: PolicyDocument = {
    ...policy,
    profiles: [
      {
        ...profile,
        toolPolicies: [{ name: "copy_file", result: { format: "text", sensitive: "deny", maxBytes: 256 } }]
      }
    ]
  };
  const session = open(original);
  const frame = await session.handleClientLineWithApproval(request(), approval);
  expect(frame.forwardLine).toBe(request());
  const before = frame.auditEvents.at(-1)?.decision;
  if (before?.schemaVersion !== "msp.decision.v2") throw Error("expected invocation");
  session.replacePolicy(policy);
  const result = session.handleServerLine(
    JSON.stringify({ jsonrpc: "2.0", id: 2, result: { content: [{ type: "text", text: "a".repeat(300) }] } })
  );
  expect(result.auditEvents.at(-1)).toMatchObject({
    policyRevision: before.policyRevision,
    decision: {
      action: "deny",
      invocationId: before.invocationId,
      policyRevision: before.policyRevision,
      evidence: [{ code: "tool.result_denied" }]
    }
  });
});
it("returns a denial when a live session has no hook", () => {
  const result = open().handleClientLine(request());
  expect(result.forwardLine).toBeUndefined();
  expect(result.responseLine).toBeDefined();
  expect(result.auditEvents.at(-1)?.decision.evidence.at(-1)?.code).toBe("policy.approval_hook_missing");
});

it("denies excessive roles and reports the omitted count without partial evaluation", () => {
  const bindings = Array.from({ length: 63 }, (_, i) => ({
    id: "input" + i,
    tool: "copy_file",
    pointer: "/paths/" + i,
    kind: "path" as const,
    capability: "file-read" as const
  }));
  const session = open({ ...policy, profiles: [{ ...profile, bindings, rules: [] }] });
  const result = session.handleClientLine(request({ paths: bindings.map(() => args.source) }));
  expect(result.forwardLine).toBeUndefined();
  expect(result.auditEvents.at(-1)?.decision).toMatchObject({
    action: "deny",
    evaluations: [],
    omittedEvaluations: 63
  });
});

it("merges global, tool and role indexes in document order without leaking grants across roles", async () => {
  const global = {
    id: "global",
    action: "allow" as const,
    paths: { allowedRoots: ["workspace"] },
    tools: ["copy_file"]
  };
  for (const [rules, first] of [
    [...profile.rules, global],
    [global, ...profile.rules]
  ].map((rules) => [rules, rules[0]!.id] as const)) {
    const session = open({ ...policy, profiles: [{ ...profile, rules }] });
    const result = await session.handleClientLineWithApproval(request(), approval);
    expect(result.auditEvents.at(-1)?.decision).toMatchObject({
      action: "allow",
      evaluations: [{ ruleId: first }, { ruleId: "write-output", action: "approval_required" }]
    });
  }
  const scoped = open({
    ...policy,
    profiles: [
      {
        ...profile,
        rules: [{ id: "only", bindingId: "source", action: "allow", paths: { allowedRoots: ["workspace"] } }]
      }
    ]
  });
  expect(scoped.handleClientLine(request()).auditEvents.at(-1)?.decision).toMatchObject({
    action: "deny",
    evaluations: [{ action: "allow" }, { action: "deny" }]
  });
  const denied = open({
    ...policy,
    profiles: [{ ...profile, rules: [...profile.rules, { id: "deny", action: "deny", capabilities: ["file-read"] }] }]
  });
  expect(denied.handleClientLine(request()).auditEvents.at(-1)?.decision).toMatchObject({
    action: "deny",
    evaluations: [{ ruleId: "deny" }, { ruleId: "write-output" }]
  });
});

it("reuses a frozen policy but isolates discovery, invocation IDs and pending requests for each replay", () => {
  const input = structuredClone(policy);
  const replay = createPolicyReplay({ policy: input, profileId: "local", approvalHookAvailable: true });
  const tools = { tools: [{ name: "copy_file" }] };
  const call = JSON.parse(request());
  const first = replay.evaluate(tools, call);
  expect(first.decision.action).toBe("approval_required");
  expect(replay.evaluate({ tools: [] }, call)).toMatchObject({ visible: false, decision: { action: "deny" } });
  const second = replay.evaluate(tools, call);
  if (first.decision.schemaVersion !== "msp.decision.v2" || second.decision.schemaVersion !== "msp.decision.v2")
    throw Error("expected v2");
  expect(first.decision.invocationId).not.toBe(second.decision.invocationId);
  expect(second.decision).toMatchObject({
    policyRevision: replay.revision,
    discoveryGeneration: 1,
    action: "approval_required"
  });
  expect(createPolicyReplay({ policy, profileId: "local" }).evaluate(tools, call).decision.action).toBe("deny");
  expect(() => replay.evaluate({ ...tools, nextCursor: "more" }, call)).toThrow("single-page");
});

it("projects safe approval context and reports changed definitions without exposing facts", async () => {
  const document: PolicyDocument = {
    ...policy,
    profiles: [{ ...profile, toolTrust: { mode: "review", baseline: { serverId: "files", tools: [] } } }]
  };
  let display: ReturnType<typeof createApprovalDisplay> | undefined;
  await open(document).handleClientLineWithApproval(request(), (r) => {
    display = createApprovalDisplay(r);
    return approval(r);
  });
  expect(display).toMatchObject({
    profileId: "local",
    serverId: "files",
    tool: "copy_file",
    revision: compilePolicy(document).revision.slice(0, 12),
    definitionChanged: true,
    facts: [{ kind: "path", count: 2 }],
    reasons: [
      { bindingId: "destination", code: "policy.rule_approval_required", ruleId: "write-output" },
      { bindingId: "@definition", code: "tool.definition_changed" }
    ]
  });
  expect(JSON.stringify(display)).not.toContain("workspace/");
});
it("emits a single opt-in completion bound to the original invocation after reload", async () => {
  const session = open(policy, true);
  const call = await session.handleClientLineWithApproval(request(), approval);
  const decision = call.auditEvents.at(-1)?.decision;
  session.replacePolicy(both);
  const response = JSON.stringify({
    jsonrpc: "2.0",
    id: 2,
    result: { content: [{ type: "text", text: "private-marker" }] }
  });
  const done = session.handleServerLine(response);
  expect(done.auditEvents).toMatchObject([
    {
      kind: "call-completed",
      decision,
      completion: { status: "forwarded", durationMs: expect.any(Number), approvalWaitMs: expect.any(Number) }
    }
  ]);
  expect(JSON.stringify(done.auditEvents)).not.toContain("private-marker");
  expect(session.handleServerLine(response).auditEvents.some((e) => e.kind === "call-completed")).toBe(false);
  const legacy = open();
  await legacy.handleClientLineWithApproval(request(), approval);
  expect(legacy.handleServerLine(response).auditEvents).toHaveLength(0);
});
it("distinguishes local refusal, upstream errors and tool failures", async () => {
  const session = open(policy, true);
  const refused = await session.handleClientLineWithApproval(request(), (r) => resolveRequirements(r, false));
  expect(refused.auditEvents.map((e) => e.kind)).toEqual(["call-decision", "call-completed"]);
  expect(refused.auditEvents[1]).toMatchObject({ completion: { status: "call_denied" } });
  for (const [status, reply] of [
    ["upstream_error", { error: { code: -32001, message: "failed" } }],
    ["tool_error", { result: { isError: true, content: [] } }]
  ] as const) {
    await session.handleClientLineWithApproval(request(), approval);
    expect(
      session.handleServerLine(JSON.stringify({ jsonrpc: "2.0", id: 2, ...reply })).auditEvents.at(-1)
    ).toMatchObject({ kind: "call-completed", completion: { status } });
  }
});
