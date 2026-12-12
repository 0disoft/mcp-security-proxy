import { PassThrough, Writable } from "node:stream";
import { setImmediate } from "node:timers/promises";
import { expect, it, vi } from "vitest";
import { createDenyByDefaultPolicy } from "@0disoft/mcp-security-proxy-contracts";
import { runStdioProxy } from "./stdio-bridge.js";

it.each(["upstream", "client"])("handles a failed %s write without an uncaught stream error", async (side) => {
  const input = new PassThrough();
  const broken = new Writable({
    write(_chunk, _encoding, done) {
      done(new Error("output unavailable"));
    }
  });
  const kill = vi.fn();
  const run = runStdioProxy({
    policy: createDenyByDefaultPolicy("local"),
    profileId: "local",
    upstreamCommand: { executable: "fixture", argv: [] },
    clientInput: input,
    clientOutput: side === "client" ? broken : new PassThrough(),
    writeAuditEvent: () => undefined,
    spawnUpstream: () => ({
      stdin: side === "upstream" ? broken : new PassThrough(),
      stdout: new PassThrough(),
      exit: new Promise<number>(() => {}),
      kill
    })
  });
  const method = side === "client" ? "unsupported" : "ping";
  input.write(JSON.stringify({ jsonrpc: "2.0", id: 1, method }) + "\n");
  await expect(run).resolves.toEqual({ exitCode: 1 });
  await setImmediate();
  expect(kill).toHaveBeenCalledWith(true);
  expect(broken.listenerCount("error")).toBe(0);
  expect(broken.listenerCount("close")).toBe(0);
});
