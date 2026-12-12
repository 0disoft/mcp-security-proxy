import { it, expect } from "vitest";
import { mkdtemp, readFile, readdir, writeFile, mkdir, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import type { ApprovalRequest } from "@0disoft/mcp-security-proxy-runtime";
import { createTerminalApproval, promptText } from "./terminal-approval.js";
import { listAuditArchives } from "./log-rotation.js";
import { LogWriter } from "./log-writer.js";
import { runCli } from "./commands.js";

function prompt(id: string, controller = new AbortController()): ApprovalRequest {
  return {
    approvalId: id,
    signal: controller.signal,
    profileId: "local",
    call: {
      toolName: "read_file",
      method: "tools/call",
      capabilities: ["file-read"],
      argumentFacts: [{ kind: "path", value: "private-marker" }]
    },
    decision: {
      schemaVersion: "msp.decision.v1",
      action: "approval_required",
      evidence: [{ code: "policy.rule_approval_required", ruleId: "review", reason: "private-marker" }]
    }
  };
}
it("shows bounded labels and fact counts without exposing raw values", () => {
  const text = promptText(prompt("request-id"), 5000);
  expect(text).toContain("path x 1");
  expect(text).toContain("review");
  expect(text).not.toContain("private-marker");
  expect(() => promptText({ ...prompt("request-id"), profileId: "bad\nlabel" }, 5000)).toThrow("unsafe approval label");
});
it("serializes prompts and drops queued or active decisions on abort", async () => {
  const gate = Promise.withResolvers<boolean>();
  const shown: string[] = [];
  const hook = createTerminalApproval(1000, async (request) => {
    shown.push(request.approvalId);
    return gate.promise;
  });
  const first = new AbortController(),
    second = new AbortController();
  const results = Promise.all([hook(prompt("one", first)), hook(prompt("two", second)), hook(prompt("three"))]);
  await Promise.resolve();
  expect(shown).toEqual(["one"]);
  first.abort();
  second.abort();
  gate.resolve(true);
  expect(await results).toEqual([{ approved: false }, { approved: false }, { approved: true }]);
  expect(shown).toEqual(["one", "three"]);
});
it("keeps the requested recent archives and ignores unrelated files", async () => {
  const dir = await mkdtemp(join(tmpdir(), "msp-rotate-"));
  const file = join(dir, "events");
  const archive = file + ".msp-archives";
  const log = new LogWriter(file, { bytes: 4, keep: 2 });
  try {
    await mkdir(archive, { mode: 0o700 });
    await writeFile(join(archive, "notes.jsonl"), "keep");
    await Promise.all(["가", "나", "다", "라"].map((s) => log.append(s + "\n")));
    await log.close();
    expect(await readFile(file, "utf8")).toBe("라\n");
    const names = (await readdir(archive)).sort();
    expect(listAuditArchives(file, 1)).toEqual([join(archive, names[1]!)]);
    expect(listAuditArchives(file, 32)).toEqual(names.slice(0, 2).map((n) => join(archive, n)));
    expect(await Promise.all(names.map((n) => readFile(join(archive, n), "utf8")))).toEqual(["나\n", "다\n", "keep"]);
  } finally {
    await log.close();
    await rm(dir, { recursive: true, force: true });
  }
});
const event = (action: string, code: string) =>
  JSON.stringify({
    schemaVersion: "msp.audit-event.v1",
    profileId: "local",
    toolName: "read_file",
    kind: "call-decision",
    decision: { action, evidence: [{ code, reason: "private-marker 한글", ruleId: "review" }] },
    correlation: { durationMs: 17 }
  });
const log = [
  event("allow", "policy.approval_granted"),
  event("deny", "policy.rule_deny"),
  event("allow", "tool.result_redacted")
].join("\r\n");
function query(args: string[], data = log) {
  let output = "";
  const result = runCli(["audit", ...args, "--input", "events", "--json"], {
    readTextFile: () => {
      throw new Error("whole file read");
    },
    *readLogChunks(path) {
      const bytes = Buffer.from(
        path === "ops" ? '{"schemaVersion":"msp.ops-event.v1","event":"policy.reload_applied"}' : data
      );
      const size = bytes.length > 10000 ? 65536 : 1;
      for (let i = 0; i < bytes.length; i += size) yield bytes.subarray(i, i + size);
    },
    stdout: (line) => {
      output += line;
    },
    stderr: () => {}
  });
  expect(output).not.toContain("private-marker");
  return { exit: result.exitCode, json: JSON.parse(output) };
}
it("streams split UTF-8 records and counts calls once, including reloads and approval delays", () => {
  expect(query(["summary", "--ops-log", "ops"]).json).toMatchObject({
    events: 3,
    calls: 2,
    allowed: 1,
    approved: 1,
    denied: 1,
    approvalLatency: { count: 1, averageMs: 17 },
    tools: { read_file: { allow: 1, deny: 1 } },
    reloads: { applied: 1, rejected: 0 }
  });
  expect(query(["tail", "--limit", "2"]).json.events.map((e: { line: number }) => e.line)).toEqual([2, 3]);
  expect(query(["explain", "--line", "2"]).json).toMatchObject({
    event: { action: "deny", rules: ["review"] },
    guidance: [expect.stringContaining("deny rule")]
  });
});
it("rejects malformed or oversized input and invalid selection without echoing lines", () => {
  for (const invalid of ["private-marker", event("allow", "private-marker"), "x".repeat(1048577)])
    expect(query(["summary"], invalid).exit).toBe(2);
  for (const args of [
    ["tail", "--limit", "1001"],
    ["explain", "--line", "4"],
    ["summary", "--limit", "1"]
  ])
    expect(query(args).exit).toBe(2);
});

it("traces one v2 invocation across interleaved and legacy records with projected roles only", () => {
  const identity = { profileId: "local", serverId: "files", policyRevision: "a".repeat(64) };
  const entry = (invocationId: string, result = false, descriptorHash = "b".repeat(64)) =>
    JSON.stringify({
      ...identity,
      kind: result ? "error" : "call-decision",
      ...(result ? {} : { toolName: "copy_file" }),
      schemaVersion: "msp.audit-event.v2",
      decision: {
        ...identity,
        schemaVersion: "msp.decision.v2",
        invocationId,
        descriptorHash,
        discoveryGeneration: 1,
        action: result ? "deny" : "allow",
        evaluations: result
          ? []
          : [
              {
                bindingId: "source",
                capability: "file-read",
                action: "allow",
                code: "policy.rule_allow",
                ruleId: "read",
                extra: "private-marker"
              }
            ],
        evidence: [{ code: result ? "tool.result_denied" : "policy.rule_allow", reason: "private-marker" }]
      }
    });
  const data = [entry("one"), log, entry("two"), entry("one", true)].join("\n");
  const args = ["trace", "--invocation", "one"];
  const result = query(args, data);
  expect(result.exit).toBe(0);
  expect(result.json.events).toMatchObject([
    { line: 1, invocationId: "one", roles: [{ bindingId: "source", ruleId: "read" }] },
    { line: 6, invocationId: "one", codes: ["tool.result_denied"] }
  ]);
  expect(query(["trace", "--invocation", "unknown"], data).exit).toBe(2);
  expect(query(args, data + "\n" + entry("one", true, "c".repeat(64))).exit).toBe(2);
  expect(query(args, data + "\n" + entry("one").replace("copy_file", "other_file")).exit).toBe(2);
  expect(query(["trace"], data).exit).toBe(2);
  expect(query(["tail", "--invocation", "one"], data).exit).toBe(2);
});

it("traces archived calls through sanitized completions and marks missing outcomes", () => {
  const identity = { serverId: "files", profileId: "local", policyRevision: "a".repeat(64) };
  const call = {
    ...identity,
    schemaVersion: "msp.audit-event.v2",
    kind: "call-decision",
    toolName: "read_file",
    decision: {
      ...identity,
      schemaVersion: "msp.decision.v2",
      invocationId: "one",
      descriptorHash: "b".repeat(64),
      discoveryGeneration: 1,
      evaluations: [],
      action: "allow",
      evidence: [{ code: "policy.rule_allow" }]
    }
  };
  const end = {
    ...call,
    kind: "call-completed",
    completion: { status: "forwarded", approvalWaitMs: 3, durationMs: 9, raw: "private-marker" }
  };
  const args = ["trace", "--invocation", "one"];
  expect(query(args, JSON.stringify(call)).json.status).toBe("incomplete");
  expect(query(["summary"], [call, end].map((e) => JSON.stringify(e)).join("\n")).json.calls).toBe(1);
  expect(
    query(args, JSON.stringify({ ...end, completion: { ...end.completion, status: "private-marker" } })).exit
  ).toBe(2);
  const outputs: string[] = [];
  const result = runCli(["audit", ...args, "--archives", "1", "--input", "active", "--json"], {
    listAuditArchives: () => ["previous"],
    *readLogChunks(path) {
      yield Buffer.from(JSON.stringify(path === "previous" ? call : end));
    },
    readTextFile: () => {
      throw Error("unexpected whole file read");
    },
    stdout: (l) => outputs.push(l),
    stderr: () => {}
  });
  expect(result.exitCode).toBe(0);
  expect(JSON.parse(outputs[0]!)).toMatchObject({
    status: "forwarded",
    events: [{ line: 1 }, { line: 2, completion: { durationMs: 9, approvalWaitMs: 3 } }]
  });
  expect(outputs[0]).not.toContain("private-marker");
});
