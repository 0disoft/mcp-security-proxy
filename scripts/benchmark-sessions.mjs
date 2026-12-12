import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { setTimeout as delay } from "node:timers/promises";
import { compilePolicy, evaluateToolCall, fingerprintTool } from "../packages/core/dist/index.js";
import { PassThrough, Readable } from "node:stream";
import { createProxySession, runStdioProxy } from "../packages/proxy-runtime/dist/index.js";

const fixture = JSON.parse(readFileSync("fixtures/policies/local-dev.json", "utf8"));
const call = JSON.parse(readFileSync("fixtures/mcp/call-file-read-allowed.json", "utf8"));
const profileId = "local";
function sample(label, fn, n = 200) {
  for (let i = 0; i < 20; i++) fn();
  const times = [];
  for (let i = 0; i < n; i++) {
    const start = performance.now();
    fn();
    times.push(performance.now() - start);
  }
  times.sort((a, b) => a - b);
  const p95 = times[Math.ceil(n * 0.95) - 1];
  console.log(label, "p50", times[Math.floor(n / 2)].toFixed(4), "p95", p95.toFixed(4), "ms");
  assert.ok(p95 < 500, label + " exceeded 500ms p95");
  return p95;
}
function list(session, count) {
  const request = '{"jsonrpc":"2.0","method":"tools/list","id":"list"}';
  const tools = Array.from({ length: count }, (_, i) => ({
    name: i ? "read_file_" + i : "read_file",
    description: "Read a caller-provided file path."
  }));
  const response = JSON.stringify({ jsonrpc: "2.0", id: "list", result: { tools } });
  return () => {
    assert.ok(session.handleClientLine(request).forwardLine);
    assert.equal(JSON.parse(session.handleServerLine(response).forwardLine).result.tools.length, count);
  };
}
function burst(session, count) {
  const frames = Array.from({ length: count }, (_, id) => [
    JSON.stringify({
      jsonrpc: "2.0",
      id,
      method: "tools/call",
      params: { name: "read_file", arguments: { path: "workspace/public/file.md" } }
    }),
    JSON.stringify({ jsonrpc: "2.0", id, result: {} })
  ]);
  return () => {
    for (const [req] of frames) assert.ok(session.handleClientLine(req).forwardLine);
    for (let i = count - 1; i >= 0; i--) assert.ok(session.handleServerLine(frames[i][1]).forwardLine);
  };
}
for (const count of [10, 100, 1000, 10000]) {
  const policy = structuredClone(fixture);
  policy.profiles[0].rules = [
    ...Array.from({ length: count - 1 }, (_, i) => ({ id: "r" + i, action: "allow", tools: ["file_" + i] })),
    fixture.profiles[0].rules[1]
  ];
  const input = { profileId, call, policy };
  const compiled = compilePolicy(policy);
  assert.deepEqual(compiled.evaluate(input), evaluateToolCall(input));
  const linear = sample("linear " + count, () => evaluateToolCall(input));
  const indexed = sample("indexed " + count, () => compiled.evaluate(input));
  if (count === 10000) assert.ok(indexed < Math.max(0.2, linear / 2), "large indexed regression");
  const session = createProxySession({ profileId, policy });
  list(session, 1)();
  sample("session rules " + count, burst(session, 1));
}
function benchmarkRoles() {
  const policy = JSON.parse(readFileSync("fixtures/policies/roles-v2.json", "utf8"));
  const capture = JSON.parse(readFileSync("fixtures/mcp/copy-case-v2.json", "utf8"));
  const profile = policy.profiles[0];
  profile.rules.unshift(
    ...Array.from({ length: 3000 }, (_, i) => ({
      id: "other" + i,
      action: "allow",
      tools: ["other" + i],
      capabilities: ["file-read"]
    }))
  );
  const compiled = compilePolicy(policy);
  const input = {
    profileId,
    serverId: profile.serverId,
    invocationId: "benchmark",
    discoveryGeneration: 1,
    toolArguments: capture.request.params.arguments,
    toolName: capture.request.params.name,
    capabilities: ["file-read"],
    approvalMode: "available",
    descriptorHash: fingerprintTool(capture.tools.tools[0]),
    policyRevision: compiled.revision
  };
  const result = compiled.evaluateInvocation(input).decision;
  assert.equal(result.action, "approval_required");
  assert.deepEqual(
    result.evaluations.map((role) => role.ruleId),
    ["read-input", "write-output"]
  );
  sample("v2 copy with 3000 unrelated rules", () => compiled.evaluateInvocation(input), 500);
}
benchmarkRoles();
function benchmarkDiscoveryBindings(count) {
  const policy = JSON.parse(readFileSync("fixtures/policies/roles-v2.json", "utf8"));
  const p = policy.profiles[0];
  p.rules = [];
  p.discovery = Array.from({ length: 500 }, (_, i) => (i ? "read_file_" + i : "read_file"));
  p.bindings = Array.from({ length: count }, (_, i) => ({
    id: "role" + i,
    tool: "unrelated_" + i,
    pointer: "/path",
    kind: "path",
    capability: "file-read"
  }));
  const session = createProxySession({ policy, profileId });
  return sample("v2 discovery 500 tools " + count + " unrelated bindings", list(session, 500), 30);
}
const baseDiscovery = benchmarkDiscoveryBindings(0);
const indexedDiscovery = benchmarkDiscoveryBindings(3000);
assert.ok(indexedDiscovery < Math.max(20, baseDiscovery * 4), "unrelated binding scan regression");
const session = createProxySession({ profileId, policy: fixture });
for (const count of [10, 100, 1000]) sample("discovery " + count, list(session, count), 30);
for (const count of [1, 8, 32, 128]) sample("in flight " + count, burst(session, count), 40);
// Keep the slow sink on the real bridge path so a reply that bypasses audit fails the smoke.
async function slowAudit() {
  const stdin = new PassThrough();
  const stdout = new PassThrough();
  const output = new PassThrough();
  const frames = Array.from(
    { length: 16 },
    (_, id) => JSON.stringify({ jsonrpc: "2.0", id, method: "resources/list" }) + "\n"
  );
  let written = 0;
  let replies = 0;
  let early = false;
  output.on("data", () => {
    if (++replies > written) early = true;
  });
  const exit = new Promise((resolve) =>
    stdin.once("finish", () => {
      stdout.end();
      resolve(0);
    })
  );
  const started = performance.now();
  const result = await runStdioProxy({
    policy: fixture,
    profileId,
    clientInput: Readable.from(frames),
    clientOutput: output,
    upstreamCommand: { executable: "fixture", argv: [] },
    spawnUpstream: () => ({ stdin, stdout, exit, kill: () => stdout.end() }),
    writeAuditEvent: async () => {
      await delay(2);
      written++;
    }
  });
  assert.equal(result.exitCode, 0);
  assert.equal(replies, frames.length);
  assert.equal(written, frames.length);
  assert.equal(early, false);
  console.log("slow audit", written, "replies in", (performance.now() - started).toFixed(2), "ms");
}
await slowAudit();
const batch = burst(session, 32);
const start = performance.now();
const initial = process.memoryUsage().heapUsed;
const duration = process.argv.includes("--soak") ? 3600000 : 250;
let calls = 0;
do {
  batch();
  calls += 32;
  await delay(1);
} while (performance.now() - start < duration);
console.log("sustained calls", calls, "heap delta bytes", process.memoryUsage().heapUsed - initial);
