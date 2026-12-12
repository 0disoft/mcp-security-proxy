import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { once } from "node:events";
import { createInterface } from "node:readline";
import { join } from "node:path";
import { readFileSync, writeFileSync } from "node:fs";
import { runCommand } from "./package-consumer-smoke.mjs";

export async function exerciseRegistration({ cwd, root, target, serverName, register, remove }) {
  const cli = join(root, "packages/cli/dist/main.js");
  const path = join(cwd, "review policy.json");
  const policy = JSON.parse(readFileSync(join(root, "fixtures/policies/local-dev.json"), "utf8"));
  const fixture = join(root, "scripts/fixture-mcp-server.mjs");
  const call = JSON.parse(readFileSync(join(root, "fixtures/mcp/request-read-file.json"), "utf8"));
  writeFileSync(path, JSON.stringify(policy));
  const descriptor = JSON.parse(
    runCommand(
      process.execPath,
      [
        cli,
        "config-snippet",
        "--target",
        target,
        "--name",
        serverName,
        "--policy",
        path,
        "--profile",
        "local",
        "--",
        process.execPath,
        fixture
      ],
      cwd
    ).stdout
  );
  remove();
  const transport = register(descriptor.args);
  assert.equal(transport.command, "mcp-security-proxy");
  assert.deepEqual(transport.args, ["run", "--policy", path, "--profile", "local", "--", process.execPath, fixture]);
  for (const action of ["allow", "approval_required"]) {
    policy.profiles[0].rules[1].action = action;
    writeFileSync(path, JSON.stringify(policy));
    const child = spawn(process.execPath, [cli, ...transport.args], {
      cwd,
      stdio: ["pipe", "pipe", "inherit"],
      // Windows starts the Job Object guardian before serving the first request.
      timeout: process.platform === "win32" ? 70_000 : 10_000
    });
    const exit = once(child, "close");
    const reader = createInterface({ input: child.stdout })[Symbol.asyncIterator]();
    async function rpc(request) {
      child.stdin.write(JSON.stringify(request) + "\n");
      const { value } = await reader.next();
      const reply = JSON.parse(value);
      assert.equal(reply.id, request.id);
      return reply;
    }
    try {
      const list = await rpc({ jsonrpc: "2.0", id: 1, method: "tools/list" });
      assert.ok(list.result.tools.some((t) => t.name === "read_file"));
      const reply = await rpc(call);
      if (action === "allow") assert.ok(reply.result);
      else assert.ok(reply.error.data.decision.evidence.some((e) => e.code === "policy.approval_hook_missing"));
      child.stdin.end();
      assert.equal((await exit)[0], 0);
    } finally {
      if (child.exitCode === null && child.signalCode === null) child.kill();
      await exit;
    }
  }
  remove();
  console.log(
    target +
      " registration, restart, policy replacement, missing-hook refusal and removal passed on " +
      process.platform
  );
}
