import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { start } from "node:repl";
import { PassThrough } from "node:stream";
import { createProxySession } from "../packages/proxy-runtime/dist/index.js";

const registry = JSON.parse(readFileSync("fixtures/compatibility/manifest.json", "utf8"));
assert.deepEqual(registry.approvalHost, {
  id: "node-repl-local",
  node: "24.11.1",
  harness: "scripts/check-repl-review.mjs",
  scope: "synthetic-one-shot"
});
const policy = JSON.parse(readFileSync("fixtures/policies/local-dev.json", "utf8"));
policy.profiles[0].rules = [{ id: "review", capabilities: ["shell"], action: "approval_required" }];
const interactive = process.argv.includes("--interactive");
if (interactive && !process.stdin.isTTY) throw Error("Local terminal required");
const input = interactive ? process.stdin : new PassThrough();
const output = interactive ? process.stdout : new PassThrough();
let transcript = "";
if (!interactive)
  output.on("data", (chunk) => {
    transcript += chunk;
  });
const host = start({ input, output, prompt: "", terminal: false });
const pending = new Map();
let closed = false;
function leave() {
  closed = true;
  for (const finish of pending.values()) finish(false);
}
host.on("exit", leave);
host.defineCommand("review", {
  help: "approve or deny a single pending ID",
  action(line) {
    const [choice, id, ...extra] = line.split(" ");
    pending.get(id)?.(choice === "approve" && !extra.length);
  }
});
function review({ approvalId, call, decision, signal, profileId }) {
  const evidence = decision.evidence[0];
  if (
    closed ||
    signal.aborted ||
    call.toolName !== "run_command" ||
    call.argumentFacts.length ||
    profileId !== "local" ||
    evidence.ruleId !== "review" ||
    evidence.code !== "policy.rule_approval_required" ||
    call.capabilities.join() !== "shell"
  )
    return { approved: false };
  return new Promise((resolve) => {
    const abort = () => finish(false);
    function finish(approved) {
      signal.removeEventListener("abort", abort);
      pending.delete(approvalId);
      resolve({ approved });
    }
    pending.set(approvalId, finish);
    signal.addEventListener("abort", abort, { once: true });
    output.write(
      "Once " +
        profileId +
        " " +
        call.toolName +
        " " +
        call.capabilities.join() +
        " " +
        evidence.ruleId +
        " " +
        evidence.code +
        " | .review deny " +
        approvalId +
        " or .review approve " +
        approvalId +
        "\n"
    );
  });
}
function prepare(timeout) {
  const session = createProxySession({ policy, profileId: "local", approvalTimeoutMs: timeout });
  session.handleClientLine(JSON.stringify({ jsonrpc: "2.0", method: "tools/list", id: 0 }));
  session.handleServerLine(
    JSON.stringify({
      jsonrpc: "2.0",
      id: 0,
      result: { tools: [{ name: "run_command", description: "Run a shell command." }] }
    })
  );
  return session;
}
const session = prepare(60000);
const forwarded = [];
const audit = [];
const request = (id) =>
  JSON.stringify({ jsonrpc: "2.0", id, method: "tools/call", params: { name: "run_command", arguments: {} } });
async function submit(id, target = session, hook = review, sink = (code) => audit.push(code)) {
  const result = await target.handleClientLineWithApproval(request(id), hook);
  const code = result.auditEvents.find((event) => event.kind === "call-decision").decision.evidence[0].code;
  await sink(code);
  if (result.forwardLine) forwarded.push(JSON.parse(result.forwardLine).id);
  return code;
}
const tick = () => new Promise((resolve) => setImmediate(resolve));
try {
  if (interactive) {
    console.log(await submit(1));
  } else {
    const missing = prepare(2000).handleClientLine(request(8));
    assert.equal(missing.forwardLine, undefined);
    assert.ok(
      missing.auditEvents.some((event) =>
        event.decision.evidence.some((item) => item.code === "policy.approval_hook_missing")
      )
    );
    const first = submit(1),
      second = submit(2);
    await tick();
    const [a, b] = pending.keys();
    assert.equal(pending.size, 2);
    assert.match(transcript, /Once local run_command shell review policy.rule_approval_required/);
    assert.ok(transcript.includes(".review deny " + a));
    input.write(
      "\n.review approve stale\n.review approve " + b + "\n.review approve " + b + "\n.review deny " + a + "\n"
    );
    assert.deepEqual(await Promise.all([first, second]), ["policy.approval_denied", "policy.approval_granted"]);
    assert.equal(
      await submit(3, session, () => {
        throw Error("private-reason");
      }),
      "policy.approval_hook_failed"
    );
    const waiting = submit(4);
    await tick();
    session.replacePolicy(policy);
    assert.equal(await waiting, "policy.reloaded");
    assert.equal(await submit(5, prepare(20)), "policy.approval_hook_failed");
    const failed = submit(6, prepare(2000), review, () => {
      throw Error("audit unavailable");
    });
    await tick();
    input.write(".review approve " + [...pending.keys()][0] + "\n");
    await assert.rejects(failed, /audit unavailable/);
    const dismissed = submit(7, prepare(2000));
    await tick();
    input.end(".exit\n");
    assert.equal(await dismissed, "policy.approval_denied");
    assert.equal(pending.size, 0);
    assert.deepEqual(forwarded, [2]);
    assert.ok(!transcript.includes("private-reason"));
    assert.ok(audit.every((code) => code.startsWith("policy.")));
    console.log("Node REPL one-shot approval transcript passed");
  }
} finally {
  leave();
  host.close();
}
