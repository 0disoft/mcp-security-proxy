import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { setTimeout as delay } from "node:timers/promises";
import { createMemoryTransportPair, startFleet, resolveRequirements } from "../packages/proxy-runtime/dist/index.js";

const read = (path) => JSON.parse(readFileSync("fixtures/" + path, "utf8"));
const manifest = read("fleet/verify-v2.json");
const profile = read("policies/roles-v2.json").profiles[0];
const sample = read("mcp/copy-case-v2.json");
const cases = read("mcp/verify-copy.json");
const soak = process.argv.includes("--soak");
if (soak && !global.gc) throw Error("use node --expose-gc for the soak run");
const rounds = soak ? 1200 : 4;
const calls = soak ? 100 : 20;
const heap = [],
  bins = new Uint32Array(50001);
let total = 0;
manifest.common.rules = Array.from({ length: 1000 }, (_, i) => ({
  id: "other" + i,
  action: "allow",
  tools: ["other" + i],
  capabilities: ["file-read"]
}));
const stages = manifest.servers.map((server) => {
  Object.assign(server, {
    rules: profile.rules,
    bindings: profile.bindings,
    discovery: profile.discovery,
    toolPolicies: [{ name: "copy_file", result: { format: "text", sensitive: "redact", maxBytes: 256 } }]
  });
  return { id: server.id, cases: cases.map((c) => ({ ...c, serverId: server.id })) };
});
function endpoint(id) {
  const [client, host] = createMemoryTransportPair(),
    [upstream, server] = createMemoryTransportPair();
  let pending,
    approved = 0,
    redacted = 0,
    completed = 0,
    reloads = 0;
  const exit = Promise.withResolvers();
  const input = host.input.consume(1048576, async (line) => pending.resolve(JSON.parse(line)));
  const serving = server.input
    .consume(1048576, async (line) => {
      const req = JSON.parse(line);
      const result =
        req.method === "tools/list"
          ? req.params?.cursor
            ? { tools: [{ name: "copy_file" }] }
            : { tools: [{ name: "read_file" }], nextCursor: "page2" }
          : { content: [{ type: "text", text: "REDACT_ME" }] };
      await server.output.send(JSON.stringify({ jsonrpc: "2.0", id: req.id, result }));
    })
    .finally(() => {
      server.output.end();
      exit.resolve(0);
    });
  async function rpc(request) {
    pending = Promise.withResolvers();
    const alarm = setTimeout(() => pending.reject(new Error("fleet benchmark timeout")), 5000);
    try {
      await host.output.send(JSON.stringify(request));
      const reply = await pending.promise;
      assert.equal(reply.id, request.id);
      assert.ok(reply.result, JSON.stringify(reply.error));
      return reply.result;
    } finally {
      clearTimeout(alarm);
    }
  }
  const binding = {
    client,
    connect: () => ({ ...upstream, exit: exit.promise, kill: () => exit.resolve(1) }),
    auditCompletion: true,
    measureLatency: true,
    async approveToolCall(request) {
      await delay(1);
      approved++;
      return resolveRequirements(request, true);
    },
    writeAuditEvent(event) {
      if (event.kind === "call-completed") {
        assert.equal(event.serverId, id);
        assert.equal(event.completion.status, "redacted");
        redacted++;
      }
    },
    writeOpsEvent(event) {
      if (event.event === "policy.reload_applied") reloads++;
    }
  };
  return {
    binding,
    async exercise() {
      const list = { jsonrpc: "2.0", id: 0, method: "tools/list" };
      const first = await rpc(list);
      assert.equal(first.nextCursor, "page2");
      const second = await rpc({ ...list, id: 1, params: { cursor: first.nextCursor } });
      assert.equal(second.tools[0].name, "copy_file");
      for (let i = 0; i < calls; i++) {
        const start = performance.now();
        const reply = await rpc(sample.request);
        bins[Math.min(50000, Math.ceil((performance.now() - start) * 10))]++;
        total++;
        assert.ok(!reply.content[0].text.includes("REDACT_ME"));
        completed++;
      }
    },
    async finish() {
      await Promise.all([input, serving]);
      assert.equal(completed, rounds * calls);
      assert.equal(approved, completed);
      assert.equal(redacted, completed);
      assert.equal(reloads, rounds);
    }
  };
}
const ports = new Map(stages.map(({ id }) => [id, endpoint(id)]));
const fleet = startFleet(manifest, new Map([...ports].map(([id, p]) => [id, p.binding])));
const start = performance.now();
try {
  for (let i = 0; i < rounds; i++) {
    manifest.common.rules[0].id = "generation" + i;
    const results = await fleet.applyPolicies(manifest, stages);
    assert.deepEqual(
      results.map((r) => r.status),
      ["applied", "applied"]
    );
    await Promise.all([...ports.values()].map((p) => p.exercise()));
    if ((soak && (i + 1) % 10 === 0) || i === 0 || i === rounds - 1) {
      global.gc?.();
      heap.push(process.memoryUsage().heapUsed);
    }
  }
} finally {
  await fleet.stop();
}
await Promise.all([...ports.values()].map((p) => p.finish()));
let seen = 0;
const p95 = bins.findIndex((count) => (seen += count) >= Math.ceil(total * 0.95)) / 10;
const delta = heap.at(-1) - heap[soak ? 9 : 0];
console.log(
  JSON.stringify({
    servers: ports.size,
    calls: total,
    reloads: rounds * ports.size,
    p95Ms: p95,
    elapsedMs: performance.now() - start,
    heapSamples: heap.length,
    heapDeltaBytes: delta,
    peakSampleBytes: Math.max(...heap)
  })
);
assert.ok(p95 < 250, "mixed workload exceeded 250 ms p95");
if (soak) assert.ok(delta < 32 * 1024 * 1024, "retained heap grew by 32 MiB or more");
