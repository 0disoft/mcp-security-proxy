import assert from "node:assert/strict";
import { appendFileSync, mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createProxySession } from "../packages/proxy-runtime/dist/index.js";

import { redactText } from "../packages/core/dist/index.js";
import { validatePolicyDocument } from "../packages/contracts/dist/index.js";
const text = readFileSync("fixtures/policies/local-dev.json", "utf8");
const policy = JSON.parse(text);
const session = createProxySession({ policy, profileId: "local" });
const tools = JSON.parse(readFileSync("fixtures/mcp/tools-list-basic.json", "utf8"));
const dir = mkdtempSync(join(tmpdir(), "msp-budget-"));
const samples = {};
let id = 0;

function measure(name, count, operation) {
  const run = () => {
    const start = performance.now();
    operation();
    return performance.now() - start;
  };
  for (let i = 0; i < 20; i++) run();
  const times = Array.from({ length: count }, run).sort((a, b) => a - b);
  samples[name] = {
    p50: times[Math.ceil(count * 0.5) - 1],
    p95: times[Math.ceil(count * 0.95) - 1],
    perSecond: (count * 1000) / times.reduce((a, b) => a + b, 0)
  };
}

function discover() {
  const request = session.handleClientLine(JSON.stringify({ jsonrpc: "2.0", id: ++id, method: "tools/list" }));
  assert.ok(request.forwardLine);
  const response = session.handleServerLine(JSON.stringify({ jsonrpc: "2.0", id, result: tools }));
  assert.ok(JSON.parse(response.forwardLine).result.tools.some((tool) => tool.name === "read_file"));
}
function call() {
  const result = session.handleClientLine(
    JSON.stringify({
      jsonrpc: "2.0",
      id: ++id,
      method: "tools/call",
      params: { name: "read_file", arguments: { path: "workspace/private/" + id + "x".repeat(8192) } }
    })
  );
  assert.ok(result.responseLine && !result.forwardLine);
  assert.ok(
    result.auditEvents.some(
      (event) =>
        event.decision.action === "deny" && event.decision.evidence.some((item) => item.ruleId === "deny-private-files")
    )
  );
  return result.auditEvents;
}
try {
  measure("startup", 100, () => assert.ok(validatePolicyDocument(JSON.parse(text)).ok));
  measure("redact", 1000, () => assert.ok(redactText("prefix REDACT_ME_VALUE_123 suffix").summary.applied));
  measure("reload", 100, () => session.replacePolicy(policy));
  measure("discovery", 100, discover);
  const record = JSON.stringify(call()) + "\n";
  measure("append", 200, () => appendFileSync(join(dir, "audit.jsonl"), record));
  global.gc();
  const start = process.memoryUsage().heapUsed;
  measure("deniedCall", 5000, call);
  global.gc();
  const growth = process.memoryUsage().heapUsed - start;
  console.log(
    "Session budget",
    JSON.stringify({
      os: process.platform,
      node: process.version,
      samples,
      growth,
      peakKiB: process.resourceUsage().maxRSS
    })
  );
  assert.ok(growth < 16 * 1024 * 1024, "Retained heap grew by at least 16 MiB");
} finally {
  rmSync(dir, { recursive: true, force: true });
}
