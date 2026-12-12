import { readFileSync } from "node:fs";
import { it, expect, vi } from "vitest";
import { createFleetPlan, startFleet, type FleetBinding } from "./fleet.js";
import { createMemoryTransportPair } from "./memory-transport.js";
const fixture = () => JSON.parse(readFileSync(new URL("../../../fixtures/fleet/local.json", import.meta.url), "utf8"));
function endpoint() {
  const [client, host] = createMemoryTransportPair();
  const [upstream, server] = createMemoryTransportPair();
  const exit = Promise.withResolvers<number>();
  const kill = vi.fn(() => {
    server.output.end();
    exit.resolve(1);
  });
  const writeAuditEvent = vi.fn<FleetBinding["writeAuditEvent"]>();
  const binding: FleetBinding = { client, connect: () => ({ ...upstream, exit: exit.promise, kill }), writeAuditEvent };
  const replies: string[] = [],
    requests: string[] = [];
  const reading = host.input.consume(1048576, async (line) => {
    replies.push(line);
  });
  const serving = server.input
    .consume(1048576, async (line) => {
      requests.push(line);
      const { id, method } = JSON.parse(line);
      if (id !== "hold")
        await server.output.send(
          JSON.stringify({
            jsonrpc: "2.0",
            id,
            result: method === "tools/list" ? { tools: [{ name: "read_file" }] } : {}
          })
        );
    })
    .then(() => {
      server.output.end();
      exit.resolve(0);
    });
  async function send(id: string, method: string) {
    const before = replies.length;
    await host.output.send(
      JSON.stringify({
        jsonrpc: "2.0",
        id,
        method,
        ...(method === "tools/call"
          ? { params: { name: "read_file", arguments: { path: "workspace/public/a.md" } } }
          : {})
      })
    );
    if (id !== "hold") await vi.waitFor(() => expect(replies.length).toBe(before + 1), { interval: 2 });
  }
  return { binding, kill, send, replies, requests, host, writeAuditEvent, reading, serving };
}
it("composes once without mutating the input and rejects ambiguous plans", () => {
  const input = fixture();
  const plan = createFleetPlan(input);
  expect(plan[0]?.policy.profiles[0]?.rules.map((r) => r.id)).toEqual(["block-shell", "block-private", "read-public"]);
  input.common.rules.length = 0;
  expect(plan[1]?.policy.profiles[0]?.rules).toHaveLength(3);
  expect(Object.isFrozen(plan[0]?.limits)).toBe(true);
  for (const patch of [
    { id: "public" },
    { auditLog: "./public.audit.jsonl" },
    { limits: { maxPendingRequests: 0 } },
    { limits: { unknown: 1 } },
    { rules: [{ id: "block-shell", action: "allow", capabilities: ["shell"] }] },
    { include: "other" }
  ]) {
    const value = fixture();
    Object.assign(value.servers[1], patch);
    expect(() => createFleetPlan(value)).toThrow("invalid fleet");
  }
});
it("isolates colliding tool names, request ids, pending budgets and audit identities", async () => {
  const a = endpoint(),
    b = endpoint();
  const fleet = startFleet(
    fixture(),
    new Map([
      ["public", a.binding],
      ["docs", b.binding]
    ])
  );
  await Promise.all([a.send("1", "tools/list"), b.send("1", "tools/list")]);
  await Promise.all([a.send("2", "tools/call"), b.send("2", "tools/call")]);
  expect(a.requests).toHaveLength(2);
  expect(b.requests).toHaveLength(1);
  expect(b.replies[1]).toContain("error");
  expect(a.writeAuditEvent.mock.calls[0]?.[0].profileId).toBe("public");
  expect(b.writeAuditEvent.mock.calls[0]?.[0].profileId).toBe("docs");
  await a.send("hold", "ping");
  await a.send("3", "ping");
  expect(a.replies.at(-1)).toContain("error");
  await fleet.stop("public");
  expect(a.kill).toHaveBeenCalledOnce();
  await b.send("3", "ping");
  expect(b.replies.at(-1)).toContain("result");
  b.host.output.end();
  expect((await fleet.sessions.get("docs"))?.exitCode).toBe(0);
  expect(b.kill).not.toHaveBeenCalled();
});
it("rejects shared client ports before spawning", () => {
  const a = endpoint();
  const connect = vi.fn(a.binding.connect);
  const binding = { ...a.binding, connect };
  expect(() =>
    startFleet(
      fixture(),
      new Map([
        ["public", binding],
        ["docs", binding]
      ])
    )
  ).toThrow("invalid fleet");
  expect(connect).not.toHaveBeenCalled();
});
it("keeps a failed audit sink local and never forwards the unaudited call", async () => {
  const a = endpoint(),
    b = endpoint();
  a.writeAuditEvent.mockImplementation(() => {
    throw new Error("sink unavailable");
  });
  const fleet = startFleet(
    fixture(),
    new Map([
      ["public", a.binding],
      ["docs", b.binding]
    ])
  );
  await a.send("1", "tools/list");
  await a.host.output.send(
    JSON.stringify({
      jsonrpc: "2.0",
      id: 2,
      method: "tools/call",
      params: { name: "read_file", arguments: { path: "workspace/public/a.md" } }
    })
  );
  expect((await fleet.sessions.get("public"))?.exitCode).toBe(5);
  expect(a.requests).toHaveLength(1);
  await b.send("2", "ping");
  expect(b.replies[0]).toContain("result");
  await fleet.stop();
});

it("interrupts shutdown after client EOF even if the upstream exit never settles", async () => {
  const manifest = fixture();
  manifest.servers[0].limits.shutdownGraceMs = 60000;
  const [client, host] = createMemoryTransportPair();
  const [upstream] = createMemoryTransportPair();
  const kill = vi.fn();
  const b = endpoint();
  const binding: FleetBinding = {
    client,
    connect: () => ({ ...upstream, exit: new Promise<number>(() => {}), kill }),
    writeAuditEvent: () => {}
  };
  const fleet = startFleet(
    manifest,
    new Map([
      ["public", binding],
      ["docs", b.binding]
    ])
  );
  host.output.end();
  await vi.waitFor(() => expect(upstream.output.closed).toBe(true), { interval: 2 });
  await fleet.stop("public");
  expect(kill).toHaveBeenCalledWith(true);
  expect((await fleet.sessions.get("public"))?.exitCode).toBe(1);
  await b.send("after", "ping");
  expect(b.replies.at(-1)).toContain("result");
  await fleet.stop();
});

const read = (path: string) => JSON.parse(readFileSync(new URL("../../../fixtures/" + path, import.meta.url), "utf8"));
it("stages verified snapshots, stops on expansion, and compares retries against the committed revision", async () => {
  const manifest = read("fleet/verify-v2.json"),
    candidate = structuredClone(manifest);
  const samples = read("mcp/verify-fleet.json");
  const stages = ["public", "docs"].map((id) => ({
    id,
    cases: samples.filter((s: { serverId: string }) => s.serverId === id)
  }));
  candidate.servers[0].rules[0].paths.allowedRoots = ["workspace/public/narrow"];
  stages[0]!.cases[0].expect = { visible: true, action: "deny", rules: [] };
  candidate.servers[1].rules[0].paths.allowedRoots.push("workspace/public");
  const a = endpoint(),
    b = endpoint();
  const fleet = startFleet(
    manifest,
    new Map([
      ["public", a.binding],
      ["docs", b.binding]
    ])
  );
  try {
    const rollout = fleet.applyPolicies(candidate, stages);
    candidate.servers[0].rules[0].paths.allowedRoots = ["workspace/public"];
    await expect(fleet.applyPolicies(candidate, stages)).rejects.toThrow("progress");
    const events = await rollout;
    expect(events).toMatchObject([
      { id: "public", status: "applied", outcome: { change: { verification: "passed" } } },
      { id: "docs", status: "rejected", outcome: { reasonCode: "access_expanded" } }
    ]);
    expect(JSON.stringify(events)).not.toContain("workspace/");
    await a.send("list", "tools/list");
    await a.send("call", "tools/call");
    expect(a.requests).toHaveLength(1);
    expect(JSON.parse(a.replies.at(-1)!)).toHaveProperty("error");
    const retry = await fleet.applyPolicies(manifest, stages);
    expect(retry).toMatchObject([
      {
        id: "public",
        status: "rejected",
        outcome: {
          reasonCode: "access_expanded",
          change: { previousRevision: events[0]?.outcome?.change?.candidateRevision }
        }
      }
    ]);
    candidate.servers[0].rules[0].paths.allowedRoots = ["workspace/public/narrow"];
    expect(await fleet.applyPolicies(candidate, stages.slice(0, 1))).toEqual([{ id: "public", status: "unchanged" }]);
    candidate.servers[1].args.push("restart");
    await expect(fleet.applyPolicies(candidate, stages)).rejects.toThrow("reloadable");
    await fleet.stop("public");
    expect(await fleet.applyPolicies(candidate, stages.slice(0, 1))).toEqual([{ id: "public", status: "stopped" }]);
  } finally {
    await fleet.stop();
  }
});
