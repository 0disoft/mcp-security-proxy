import { readFileSync } from "node:fs";
import { PassThrough } from "node:stream";
import { createInterface } from "node:readline";
import { expect, it } from "vitest";
import { fingerprintPolicy } from "@0disoft/mcp-security-proxy-core";
import { parsePolicyDocumentJson, type PolicyDocument } from "@0disoft/mcp-security-proxy-contracts";
import { runCliAsync } from "./commands.js";

function fixture(path: string) {
  return readFileSync(new URL("../../../fixtures/" + path, import.meta.url), "utf8");
}

it("runs the pinned restored policy and records the direction of a real revision change", async () => {
  const parsed = parsePolicyDocumentJson(fixture("policies/roles-v2.json"));
  if (!parsed.ok) throw Error(parsed.errors.join(","));
  const previous = parsed.value;
  const active: PolicyDocument = {
    ...previous,
    profiles: previous.profiles.map((p) => ({ ...p, rules: p.rules.map((r) => ({ ...r, action: "allow" as const })) }))
  };
  const pin = fingerprintPolicy(previous);
  expect(pin).not.toBe(fingerprintPolicy(active));
  const inputs = new Map([
    ["active", JSON.stringify(active)],
    ["previous", JSON.stringify(previous)],
    ["suite", fixture("mcp/verify-copy.json")]
  ]);
  const clientInput = new PassThrough(),
    mcpOutput = new PassThrough(),
    stdin = new PassThrough(),
    stdout = new PassThrough();
  const ops: string[] = [];
  const requests: string[] = [];
  const replies = createInterface({ input: mcpOutput })[Symbol.asyncIterator]();
  const exit = Promise.withResolvers<number>();
  stdin.on("data", (chunk) => {
    const { id, method } = JSON.parse(chunk.toString());
    requests.push(method);
    const result = method === "tools/list" ? { tools: [{ name: "copy_file" }] } : { content: [] };
    stdout.write(JSON.stringify({ jsonrpc: "2.0", id, result }) + "\n");
  });
  stdin.on("end", () => {
    stdout.end();
    exit.resolve(0);
  });
  const run = runCliAsync(
    [
      "run",
      "--policy",
      "active",
      "--profile",
      "local",
      "--restore-policy",
      "previous",
      "--restore-revision",
      pin,
      "--reload-cases",
      "suite",
      "--ops-log",
      "ops",
      "--",
      "fixture"
    ],
    {
      clientInput,
      mcpOutput,
      readTextFile(path) {
        const text = inputs.get(path);
        if (!text) throw Error("unexpected file");
        return text;
      },
      stdout: () => {},
      stderr: () => {},
      appendTextFile(path, text) {
        if (path === "ops") ops.push(text);
      },
      spawnUpstream: () => ({ stdin, stdout, exit: exit.promise, kill: () => exit.resolve(1) })
    }
  );
  async function rpc(request: unknown) {
    clientInput.write(JSON.stringify(request) + "\n");
    const line = await Promise.race([
      replies.next(),
      run.then((r) => {
        throw Error("early exit " + r.exitCode);
      })
    ]);
    if (line.done) throw Error("missing proxy reply");
    return JSON.parse(line.value);
  }
  try {
    expect(await rpc({ jsonrpc: "2.0", id: 1, method: "tools/list" })).toMatchObject({
      result: { tools: [{ name: "copy_file" }] }
    });
    expect(await rpc(JSON.parse(fixture("mcp/copy-case-v2.json")).request)).toMatchObject({
      id: 2,
      error: {
        data: {
          decision: {
            action: "deny",
            evidence: expect.arrayContaining([expect.objectContaining({ code: "policy.approval_hook_missing" })])
          }
        }
      }
    });
    expect(requests).toEqual(["tools/list"]);
    expect(JSON.parse(ops[0]!)).toMatchObject({
      event: "proxy.start",
      change: { previousRevision: fingerprintPolicy(active), candidateRevision: pin, verification: "passed" }
    });
  } finally {
    clientInput.end();
    await run;
    mcpOutput.end();
  }
  expect(await run).toEqual({ exitCode: 0 });
});
