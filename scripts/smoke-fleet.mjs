import assert from "node:assert/strict";
import { spawn, spawnSync } from "node:child_process";
import { once } from "node:events";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createInterface } from "node:readline";

const root = mkdtempSync(join(tmpdir(), "msp-fleet-"));
const path = join(root, "fleet.json");
const cli = "packages/cli/dist/main.js";
const fixture = JSON.parse(readFileSync("fixtures/fleet/local.json", "utf8"));
function run(status, ...args) {
  const child = spawnSync(process.execPath, [cli, ...args], { encoding: "utf8", timeout: 10000 });
  assert.equal(child.status, status, child.stderr);
  return child.stdout;
}
async function session(server, args) {
  const child = spawn(process.execPath, [cli, ...args], { stdio: ["pipe", "pipe", "inherit"], windowsHide: true });
  const done = once(child, "exit");
  const timeout = setTimeout(() => child.kill(), 15000);
  const lines = createInterface({ input: child.stdout })[Symbol.asyncIterator]();
  async function request(id, method, params) {
    child.stdin.write(JSON.stringify({ jsonrpc: "2.0", id, method, params }) + "\n");
    const reply = JSON.parse((await lines.next()).value);
    assert.equal(reply.id, id);
    return reply;
  }
  try {
    const list = await request(1, "tools/list");
    assert.deepEqual(
      list.result.tools.map((t) => t.name),
      ["read_file"]
    );
    const call = await request(2, "tools/call", {
      name: "read_file",
      arguments: { path: "workspace/public/report.md" }
    });
    assert.equal("result" in call, server.id === "public");
    child.stdin.end();
    assert.equal((await done)[0], 0);
    const events = readFileSync(server.auditLog, "utf8")
      .trim()
      .split("\n")
      .map((s) => JSON.parse(s));
    assert.ok(events.every((e) => e.profileId === server.id));
    assert.equal(
      events.find((e) => e.kind === "call-decision").decision.action,
      server.id === "public" ? "allow" : "deny"
    );
  } finally {
    clearTimeout(timeout);
    if (child.exitCode === null) child.kill();
  }
}
try {
  for (const server of fixture.servers) {
    server.auditLog = join(root, server.auditLog);
    server.command = process.execPath;
  }
  writeFileSync(path, JSON.stringify(fixture));
  const flags = ["--fleet", path];
  const report = JSON.parse(run(0, "fleet", "check", ...flags, "--json"));
  assert.equal(report.servers.length, 2);
  const registrations = JSON.parse(run(0, "fleet", "registrations", ...flags));
  const output = join(root, "policy.json");
  const effective = ["fleet", "effective", ...flags, "--server", "docs", "--output", output];
  run(0, ...effective);
  run(2, ...effective);
  const doc = JSON.parse(readFileSync(output, "utf8"));
  assert.deepEqual(
    doc.profiles[0].rules.map((r) => r.id),
    ["block-shell", "block-private", "read-docs"]
  );
  run(0, "check-policy", "--policy", output);
  run(2, "run", ...flags, "--server", "docs", "--", "unexpected");
  run(3, "run", ...flags, "--server", "missing");
  run(3, "run", ...flags, "--server", "docs", "--ops-log", fixture.servers[0].auditLog);
  const results = await Promise.allSettled(fixture.servers.map((s) => session(s, registrations[s.id].args)));
  for (const result of results) if (result.status === "rejected") throw result.reason;
  console.log("Fleet CLI isolation and policy export passed");
} finally {
  rmSync(root, { recursive: true, force: true });
}
