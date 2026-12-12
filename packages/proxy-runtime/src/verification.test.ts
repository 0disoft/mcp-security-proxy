import { readFileSync } from "node:fs";
import { AuditCorrelator } from "./audit-correlation.js";
import { expect, it, vi } from "vitest";
import {
  validateVerificationSuite,
  validatePolicyDocument,
  validateReplayCase
} from "@0disoft/mcp-security-proxy-contracts";
import { compilePolicy, fingerprintPolicy } from "@0disoft/mcp-security-proxy-core";
import { createPolicyReplay } from "./replay.js";
import { validateDiscoveryCapture } from "@0disoft/mcp-security-proxy-contracts";
import { verifyPolicyStream, verifyPolicySuite, VerificationError } from "./verification.js";
import { createFleetPlan } from "./fleet.js";

function fixture(name: string): unknown {
  return JSON.parse(readFileSync(new URL("../../../fixtures/" + name + ".json", import.meta.url), "utf8"));
}
const cases = validateVerificationSuite(fixture("mcp/verify-copy"));
const policy = validatePolicyDocument(fixture("policies/roles-v2"));
if (!cases.ok || !policy.ok) throw Error("invalid verification fixtures");
const suite = cases.value;
const target = { policy: policy.value, profileId: "local" };
const first = suite[0]!;

it.each([
  ["policies/roles-v2", "6482e346eebbd2012dc38ee52100bbb702462d5a3ac659d94d508fdab09b655b"],
  ["policies/local-dev", "3390c71db6c24386f2f46231575bb7e2cdf82455eec65ebada7089e3b18ad109"]
])("keeps the v1.2 policy revision for %s", (path, hash) => {
  const parsed = validatePolicyDocument(fixture(path));
  if (!parsed.ok) throw Error("invalid policy");
  expect(fingerprintPolicy(parsed.value)).toBe(hash);
  expect(compilePolicy(parsed.value).revision).toBe(hash);
  const { profiles, ...rest } = parsed.value;
  expect(fingerprintPolicy({ profiles, ...rest })).toBe(hash);
  expect(
    fingerprintPolicy({ ...rest, profiles: profiles.map((p) => ({ ...p, rules: p.rules.toReversed() })) })
  ).not.toBe(hash);
});

it("preserves descriptors and rejects incomplete or ambiguous captures and invalid suites", () => {
  const tools = { jsonrpc: "2.0", id: 1, result: { tools: [{ name: "copy_file", inputSchema: { type: "object" } }] } };
  const wrapped = { ...first, tools };
  expect(validateReplayCase(wrapped)).toMatchObject({ ok: true, value: { tools } });
  for (const bad of [
    [first, first],
    [{ ...first, tools: { ...tools, jsonrpc: "1.0" } }],
    [{ ...first, tools: { ...tools.result, nextCursor: "more" } }],
    [{ ...first, tools: { tools: [...tools.result.tools, ...tools.result.tools] } }],
    [{ ...first, expect: { ...first.expect, approvals: [] } }]
  ]) {
    const result = validateVerificationSuite(bad);
    expect(result.ok).toBe(false);
    expect(JSON.stringify(result.errors)).not.toContain("workspace/");
    expect(() => verifyPolicySuite(bad, { targets: [target] })).toThrow(VerificationError);
  }
});

it("distinguishes failures, incomplete coverage and invalid target configurations", () => {
  const options = { targets: [target], requireCoverage: true };
  expect(verifyPolicySuite(suite, options)).toMatchObject({ ok: true, complete: true, failed: 0 });
  const mismatch = verifyPolicySuite([{ ...first, expect: { ...first.expect, approvals: ["source"] } }], options);
  expect(mismatch).toMatchObject({ ok: false, complete: true, failed: 1, rows: [{ mismatches: ["approvals"] }] });
  expect(JSON.stringify(mismatch)).not.toContain("workspace/");
  expect(() => verifyPolicySuite(suite, { targets: [target, target] })).toThrow("duplicate server");
  expect(() => verifyPolicySuite(suite, { targets: [] })).toThrow("at least one");
  expect(() => verifyPolicySuite(suite, { ...options, failOnExpansion: true })).toThrow("baseline");
  const plan = createFleetPlan(fixture("fleet/verify-v2"));
  const targets = plan.map((s) => ({ policy: s.policy, profileId: "local", limits: s.limits }));
  const fleet = validateVerificationSuite(fixture("mcp/verify-fleet"));
  if (!fleet.ok) throw Error("invalid fleet");
  const partial = verifyPolicySuite(fleet.value.slice(0, 2), { targets, requireCoverage: true });
  expect(partial).toMatchObject({ ok: false, complete: false, failed: 0 });
  expect(
    verifyPolicySuite(fleet.value, { targets, baseline: targets.toReversed(), failOnExpansion: true })
  ).toMatchObject({ ok: true, complete: true, expanded: 0 });
});

it("keeps immutable indexed capabilities per tool in policy then binding order", () => {
  const profile = target.policy.profiles[0]!;
  const compiled = compilePolicy({
    ...target.policy,
    profiles: [{ ...profile, toolPolicies: [{ name: "copy_file", capabilities: ["workflow"] }] }]
  });
  const declared = compiled.toolSettings("local", "copy_file")?.explicitCapabilities;
  expect(declared).toEqual(["workflow", "file-read", "file-write"]);
  expect(Object.isFrozen(declared)).toBe(true);
  expect(compiled.toolSettings("local", "copy_file")?.explicitCapabilities).toBe(declared);
  expect(compiled.toolSettings("local", "read_file")?.explicitCapabilities).toBeUndefined();
});

it("replays ordered pages and shares metadata without carrying pending calls or approvals", () => {
  const input = fixture("mcp/verify-pages");
  const parsed = validateVerificationSuite(input);
  if (!parsed.ok) throw Error("expected named captures");
  const [a, b] = parsed.value;
  if (!a || !b) throw Error("expected two cases");
  expect(a.tools).toBe(b.tools);
  const replay = createPolicyReplay({ ...target, approvalHookAvailable: true });
  const one = replay.evaluate(a.tools, a.request),
    two = replay.evaluate(b.tools, b.request);
  expect(one.decision).toMatchObject({ action: "approval_required", discoveryGeneration: 2 });
  expect(two.decision).toMatchObject({ action: "deny", discoveryGeneration: 2 });
  if (one.decision.schemaVersion !== "msp.decision.v2" || two.decision.schemaVersion !== "msp.decision.v2")
    throw Error();
  expect(one.decision.invocationId).not.toBe(two.decision.invocationId);
  const options = { targets: [target], baseline: [target], requireCoverage: true };
  expect(verifyPolicySuite(input, options)).toEqual(verifyPolicySuite(suite, options));
  expect(() =>
    verifyPolicySuite(input, { ...options, targets: [{ ...target, limits: { maxFrameBytes: 48, maxJsonDepth: 32 } }] })
  ).toThrow(VerificationError);
  expect(validateVerificationSuite({ captures: {}, cases: [{ ...a, tools: { capture: "missing" } }] }).ok).toBe(false);
});
it("preserves first-page visibility and invalidates the cached discovery on mutation", () => {
  const capture = {
    pages: [{ result: { tools: [{ name: "copy_file" }], nextCursor: "n" } }, { cursor: "n", result: { tools: [] } }]
  };
  const replay = createPolicyReplay({ ...target, approvalHookAvailable: true });
  expect(replay.evaluate(capture, first.request).visible).toBe(true);
  expect(replay.evaluate(capture, first.request).visible).toBe(true);
  capture.pages[0]!.result.tools[0]!.name = "other";
  expect(replay.evaluate(capture, first.request).visible).toBe(false);
});
it("bounds discovery and rejects broken or ambiguous chains", () => {
  const start = { result: { tools: [{ name: "a" }], nextCursor: "n" } },
    end = { cursor: "n", result: { tools: [] } };
  for (const pages of [
    [],
    [start],
    [end, start],
    [start, { ...end, cursor: "x" }],
    [start, { cursor: "n", result: start.result }, end],
    [start, { cursor: "n", result: { tools: [], nextCursor: "n" } }, end],
    [start, { cursor: "n", result: { tools: [{ name: "a" }] } }],
    [{ result: { tools: [] } }, end]
  ]) {
    expect(validateDiscoveryCapture({ pages }).ok).toBe(false);
  }
  const pages = Array.from({ length: 256 }, (_, i) => ({
    ...(i ? { cursor: String(i) } : {}),
    result: { tools: [], ...(i === 255 ? {} : { nextCursor: String(i + 1) }) }
  }));
  expect(validateDiscoveryCapture({ pages }).ok).toBe(true);
  expect(validateDiscoveryCapture({ pages: [...pages, end] }).ok).toBe(false);
  const tools = Array.from({ length: 4096 }, (_, i) => ({ name: String(i) }));
  expect(validateDiscoveryCapture({ tools }).ok).toBe(true);
  expect(validateDiscoveryCapture({ tools: [...tools, { name: "extra" }] }).ok).toBe(false);
  expect(validateDiscoveryCapture({ tools: [], padding: "x".repeat(16777216) }).ok).toBe(false);
});
it("streams more than 256 cases, retains failure counts and stops consuming invalid input", () => {
  const options = { targets: [target], summary: true };
  const records = Array.from({ length: 300 }, (_, i) => ({ ...first, id: "c" + i }));
  expect(
    verifyPolicyStream([...records, { ...first, expect: { visible: true, action: "deny" } }], options)
  ).toMatchObject({ ok: false, rows: [], failed: 1, coverage: [{ cases: 301 }] });
  expect(() => verifyPolicyStream([], options)).toThrow("empty");
  function* repeated() {
    yield first;
    yield first;
    throw Error("read beyond failure");
  }
  expect(() => verifyPolicyStream(repeated(), options)).toThrow("duplicate");
});

it("releases the isolated audit context on cache hits, misses and replay errors", () => {
  const release = vi.spyOn(AuditCorrelator.prototype, "dispose");
  try {
    const replay = createPolicyReplay(target);
    replay.evaluate(first.tools, first.request);
    replay.evaluate(first.tools, first.request);
    expect(() => replay.evaluate({ pages: [] }, first.request)).toThrow("ordered discovery pages");
    expect(release).toHaveBeenCalledTimes(3);
  } finally {
    release.mockRestore();
  }
});
