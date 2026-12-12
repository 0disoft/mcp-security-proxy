import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { PassThrough } from "node:stream";
import { describe, expect, it, vi } from "vitest";
import type { AuditEvent, PolicyDocument, StdioProxyOpsEvent } from "@0disoft/mcp-security-proxy-contracts";
import {
  runStdioProxy,
  type PolicyReloadSource,
  type PolicyReloadUpdate,
  type UpstreamProcess
} from "./stdio-bridge.js";
import { resolveRequirements, type ApprovalHook } from "./session.js";

const repoRoot = resolve(import.meta.dirname, "../../..");

describe("stdio proxy bridge", () => {
  it("passes a normalized zero shutdown grace to the upstream spawner", async () => {
    const harness = createHarness();
    const onSpawn = vi.fn();
    const run = runHarness(harness, { shutdownGraceMs: 0, onSpawn });

    harness.upstream.stdout.end();
    harness.upstream.stderr.end();

    await expect(run).resolves.toEqual({ exitCode: 0 });
    expect(onSpawn).toHaveBeenCalledWith({ shutdownGraceMs: 0 });
  });

  it("keeps denied client calls off upstream stdin and writes an MCP error to client stdout", async () => {
    const harness = createHarness();
    const run = runHarness(harness);

    harness.clientInput.write(
      `${JSON.stringify({
        jsonrpc: "2.0",
        id: 1,
        method: "tools/call",
        params: {
          name: "read_file",
          arguments: {
            path: "workspace/private/secret.txt"
          }
        }
      })}\n`
    );
    harness.clientInput.end();
    harness.upstream.stdout.end();
    harness.upstream.stderr.end();

    const result = await run;
    expect(result.exitCode).toBe(0);
    expect(readLines(harness.upstreamInputCapture)).toEqual([]);

    const output = readLines(harness.clientOutputCapture).map((line) => JSON.parse(line) as any);
    expect(output[0]).toMatchObject({
      jsonrpc: "2.0",
      id: 1,
      error: {
        code: -32001,
        data: {
          decision: {
            action: "deny"
          }
        }
      }
    });
    expect(harness.auditEvents[0]).toMatchObject({
      kind: "call-decision",
      decision: { action: "deny" }
    });
  });

  it("writes structured lifecycle ops events with bounded counters", async () => {
    const harness = createHarness();
    const run = runHarness(harness);

    harness.clientInput.write(
      `${JSON.stringify({
        jsonrpc: "2.0",
        id: "ops-denied",
        method: "tools/call",
        params: {
          name: "read_file",
          arguments: {
            path: "workspace/private/secret.txt"
          }
        }
      })}\n`
    );
    harness.clientInput.end();
    harness.upstream.stdout.end();
    harness.upstream.stderr.end();

    const result = await run;
    expect(result.exitCode).toBe(0);
    expect(harness.opsEvents).toHaveLength(2);
    expect(harness.opsEvents[0]).toMatchObject({
      schemaVersion: "msp.ops-event.v1",
      kind: "lifecycle",
      event: "proxy.start",
      profileId: "local",
      metrics: {
        clientFrames: 0,
        auditEventsWritten: 0
      }
    });
    expect(harness.opsEvents[1]).toMatchObject({
      schemaVersion: "msp.ops-event.v1",
      kind: "lifecycle",
      event: "proxy.stop",
      profileId: "local",
      exitCode: 0,
      metrics: {
        clientFrames: 1,
        clientDenials: 1,
        protocolResponsesWritten: 1,
        auditEventsWritten: 1
      }
    });
    expect(JSON.stringify(harness.opsEvents)).not.toContain("workspace/private/secret.txt");
  });

  it("applies policy reloads atomically, clears discovery, and records ops evidence", async () => {
    const harness = createHarness();
    const policyReloadSource = new FakePolicyReloadSource();
    const run = runHarness(harness, { policyReloadSource });
    await waitForCondition(() => policyReloadSource.subscribed, 1_000);

    harness.clientInput.write(`${JSON.stringify({ jsonrpc: "2.0", id: "reload-tools", method: "tools/list" })}\n`);
    await nextTick();
    harness.upstream.stdout.write(
      `${JSON.stringify({
        jsonrpc: "2.0",
        id: "reload-tools",
        result: JSON.parse(readFileSync(resolve(repoRoot, "fixtures/mcp/tools-list-basic.json"), "utf8")) as unknown
      })}\n`
    );
    await nextTick();

    await policyReloadSource.emit({ status: "accepted", policy: readPolicy() });
    harness.clientInput.write(
      `${JSON.stringify({
        jsonrpc: "2.0",
        id: "reload-call",
        method: "tools/call",
        params: { name: "read_file", arguments: { path: "workspace/public/readme.md" } }
      })}\n`
    );
    harness.clientInput.end();
    harness.upstream.stdout.end();
    harness.upstream.stderr.end();

    expect((await run).exitCode).toBe(0);
    expect(readLines(harness.clientOutputCapture).map((line) => JSON.parse(line) as any)).toContainEqual(
      expect.objectContaining({
        id: "reload-call",
        error: expect.objectContaining({
          data: expect.objectContaining({
            decision: expect.objectContaining({ evidence: [expect.objectContaining({ code: "tool.not_visible" })] })
          })
        })
      })
    );
    expect(harness.opsEvents).toContainEqual(
      expect.objectContaining({
        kind: "policy",
        event: "policy.reload_applied",
        revision: 1,
        metrics: expect.objectContaining({ policyReloadsApplied: 1, policyReloadsRejected: 0 })
      })
    );
    expect(policyReloadSource.unsubscribed).toBe(true);
  });

  it("rejects invalid and audit-changing reload candidates without replacing policy", async () => {
    const harness = createHarness();
    const policyReloadSource = new FakePolicyReloadSource();
    const run = runHarness(harness, { policyReloadSource });
    await waitForCondition(() => policyReloadSource.subscribed, 1_000);

    await policyReloadSource.emit({ status: "rejected", reasonCode: "invalid_policy" });
    const changedAuditPolicy = readPolicy();
    await policyReloadSource.emit({
      status: "accepted",
      policy: {
        ...changedAuditPolicy,
        profiles: changedAuditPolicy.profiles.map((profile) =>
          profile.id === "local" ? { ...profile, audit: { ...profile.audit, onFailure: "warn_and_continue" } } : profile
        )
      }
    });
    harness.clientInput.end();
    harness.upstream.stdout.end();
    harness.upstream.stderr.end();

    expect((await run).exitCode).toBe(0);
    expect(harness.opsEvents).toContainEqual(
      expect.objectContaining({ event: "policy.reload_rejected", reasonCode: "invalid_policy" })
    );
    expect(harness.opsEvents).toContainEqual(
      expect.objectContaining({ event: "policy.reload_rejected", reasonCode: "audit_changed" })
    );
    expect(harness.opsEvents.at(-1)).toMatchObject({
      event: "proxy.stop",
      metrics: { policyReloadsApplied: 0, policyReloadsRejected: 2 }
    });
  });

  it("orders reload after an in-flight audited forward and before the next client frame", async () => {
    const harness = createHarness();
    const policyReloadSource = new FakePolicyReloadSource();
    let blockAllowedAudit = false;
    let releaseAudit: (() => void) | undefined;
    const auditReleased = new Promise<void>((resolve) => {
      releaseAudit = resolve;
    });
    let allowedAuditStarted: (() => void) | undefined;
    const allowedAuditObserved = new Promise<void>((resolve) => {
      allowedAuditStarted = resolve;
    });
    const run = runHarness(harness, {
      policyReloadSource,
      beforeAuditWrite: async (event) => {
        if (blockAllowedAudit && event.kind === "call-decision" && event.decision.action === "allow") {
          allowedAuditStarted?.();
          await auditReleased;
        }
      }
    });
    await waitForCondition(() => policyReloadSource.subscribed, 1_000);

    harness.clientInput.write(`${JSON.stringify({ jsonrpc: "2.0", id: "serial-tools", method: "tools/list" })}\n`);
    await nextTick();
    harness.upstream.stdout.write(
      `${JSON.stringify({
        jsonrpc: "2.0",
        id: "serial-tools",
        result: JSON.parse(readFileSync(resolve(repoRoot, "fixtures/mcp/tools-list-basic.json"), "utf8")) as unknown
      })}\n`
    );
    await waitForCondition(
      () => readLines(harness.clientOutputCapture).some((line) => JSON.parse(line).id === "serial-tools"),
      1_000
    );

    blockAllowedAudit = true;
    harness.clientInput.write(
      `${JSON.stringify({
        jsonrpc: "2.0",
        id: "serial-before-reload",
        method: "tools/call",
        params: { name: "read_file", arguments: { path: "workspace/public/readme.md" } }
      })}\n`
    );
    await allowedAuditObserved;
    const reload = policyReloadSource.emit({ status: "accepted", policy: readPolicy() });
    await nextTick();
    expect(harness.opsEvents.some((event) => event.event === "policy.reload_applied")).toBe(false);

    releaseAudit?.();
    await reload;
    expect(readLines(harness.upstreamInputCapture).map((line) => JSON.parse(line).id)).toContain(
      "serial-before-reload"
    );

    harness.clientInput.write(
      `${JSON.stringify({
        jsonrpc: "2.0",
        id: "serial-after-reload",
        method: "tools/call",
        params: { name: "read_file", arguments: { path: "workspace/public/readme.md" } }
      })}\n`
    );
    harness.clientInput.end();
    harness.upstream.stdout.end();
    harness.upstream.stderr.end();

    expect((await run).exitCode).toBe(0);
    expect(readLines(harness.upstreamInputCapture).map((line) => JSON.parse(line).id)).not.toContain(
      "serial-after-reload"
    );
    expect(readLines(harness.clientOutputCapture).map((line) => JSON.parse(line) as any)).toContainEqual(
      expect.objectContaining({
        id: "serial-after-reload",
        error: expect.objectContaining({
          data: expect.objectContaining({
            decision: expect.objectContaining({ evidence: [expect.objectContaining({ code: "tool.not_visible" })] })
          })
        })
      })
    );
    expect(harness.opsEvents.at(-1)?.event).toBe("proxy.stop");
  });

  it("routes independent requests and replies while reserving approval IDs and bounding prompts", async () => {
    const h = createHarness();
    const prompts = Array.from({ length: 16 }, () => Promise.withResolvers<{ approved: boolean }>());
    let count = 0;
    const run = runHarness(h, { policy: readApprovalPolicy(), approveToolCall: () => prompts[count++]!.promise });
    await discoverShell(h);
    for (let id = 0; id <= 16; id++) h.clientInput.write(shellCall(id));
    h.clientInput.write('{"jsonrpc":"2.0","id":0,"method":"ping"}\n{"jsonrpc":"2.0","id":99,"method":"ping"}\n');
    const ids = () => readLines(h.upstreamInputCapture).map((line) => JSON.parse(line).id);
    await waitForCondition(() => ids().includes(99), 1000);
    expect(count).toBe(16);
    expect(ids()).toEqual(["list", 99]);
    h.upstream.stdout.write('{"jsonrpc":"2.0","id":99,"result":{}}\n');
    await waitForCondition(() => readLines(h.clientOutputCapture).length === 4, 1000);
    expect(
      readLines(h.clientOutputCapture)
        .slice(1)
        .map((line) => JSON.parse(line).id)
    ).toEqual([16, 0, 99]);
    prompts[1]!.resolve({ approved: true });
    await waitForCondition(() => ids().includes(1), 1000);
    prompts[0]!.resolve({ approved: true });
    await waitForCondition(() => ids().includes(0), 1000);
    expect(ids()).toEqual(["list", 99, 1, 0]);
    h.clientInput.end();
    await waitForCondition(() => h.upstream.stdin.writableEnded, 1000);
    h.upstream.stdout.end();
    h.upstream.stderr.end();
    expect((await run).exitCode).toBe(0);
    expect(ids()).toEqual(["list", 99, 1, 0]);
  });

  it("keeps a granted call behind its audit write and stops on background audit failure", async () => {
    const h = createHarness();
    const gate = Promise.withResolvers<void>();
    const writing = Promise.withResolvers<void>();
    const run = runHarness(h, {
      policy: readApprovalPolicy(),
      approveToolCall: () => ({ approved: true }),
      beforeAuditWrite(event) {
        if (event.decision.evidence.some((e) => e.code === "policy.approval_granted")) {
          writing.resolve();
          return gate.promise;
        }
      }
    });
    await discoverShell(h);
    h.clientInput.write(shellCall(1));
    await writing.promise;
    expect(readLines(h.upstreamInputCapture)).toHaveLength(1);
    gate.reject(new Error("write failed"));
    expect((await run).exitCode).toBe(5);
    expect(readLines(h.upstreamInputCapture)).toHaveLength(1);
  });
  it("aborts a pending approval before queuing the validated policy swap", async () => {
    const harness = createHarness();
    const policyReloadSource = new FakePolicyReloadSource();
    let approvalStarted: (() => void) | undefined;
    const approvalObserved = new Promise<void>((resolve) => {
      approvalStarted = resolve;
    });
    const run = runHarness(harness, {
      policy: readApprovalPolicy(),
      policyReloadSource,
      approveToolCall: (request) =>
        new Promise((_resolve, reject) => {
          approvalStarted?.();
          request.signal.addEventListener("abort", () => reject(request.signal.reason), { once: true });
        })
    });
    await waitForCondition(() => policyReloadSource.subscribed, 1_000);

    harness.clientInput.write(`${JSON.stringify({ jsonrpc: "2.0", id: "approval-tools", method: "tools/list" })}\n`);
    await nextTick();
    harness.upstream.stdout.write(
      `${JSON.stringify({
        jsonrpc: "2.0",
        id: "approval-tools",
        result: JSON.parse(readFileSync(resolve(repoRoot, "fixtures/mcp/tools-list-basic.json"), "utf8")) as unknown
      })}\n`
    );
    await waitForCondition(
      () => readLines(harness.clientOutputCapture).some((line) => JSON.parse(line).id === "approval-tools"),
      1_000
    );

    harness.clientInput.write(
      `${JSON.stringify({
        jsonrpc: "2.0",
        id: "approval-during-reload",
        method: "tools/call",
        params: { name: "run_command", arguments: { command: "git", args: ["status"] } }
      })}\n`
    );
    await approvalObserved;
    await policyReloadSource.emit({ status: "accepted", policy: readApprovalPolicy() });
    harness.clientInput.end();
    harness.upstream.stdout.end();
    harness.upstream.stderr.end();

    expect((await run).exitCode).toBe(0);
    expect(readLines(harness.upstreamInputCapture).map((line) => JSON.parse(line).id)).not.toContain(
      "approval-during-reload"
    );
    expect(readLines(harness.clientOutputCapture).map((line) => JSON.parse(line) as any)).toContainEqual(
      expect.objectContaining({
        id: "approval-during-reload",
        error: expect.objectContaining({
          data: expect.objectContaining({
            decision: expect.objectContaining({ evidence: [expect.objectContaining({ code: "policy.reloaded" })] })
          })
        })
      })
    );
    expect(harness.opsEvents).toContainEqual(expect.objectContaining({ event: "policy.reload_applied", revision: 1 }));
  });

  it("forwards allowed client calls and upstream responses line by line", async () => {
    const harness = createHarness();
    const run = runHarness(harness);
    const toolsListRequest = JSON.stringify({
      jsonrpc: "2.0",
      id: "tools",
      method: "tools/list"
    });
    const request = JSON.stringify({
      jsonrpc: "2.0",
      id: 2,
      method: "tools/call",
      params: {
        name: "read_file",
        arguments: {
          path: "workspace/public/readme.md"
        }
      }
    });

    harness.clientInput.write(`${toolsListRequest}\n`);
    await nextTick();
    harness.upstream.stdout.write(
      `${JSON.stringify({
        jsonrpc: "2.0",
        id: "tools",
        result: JSON.parse(readFileSync(resolve(repoRoot, "fixtures/mcp/tools-list-basic.json"), "utf8")) as unknown
      })}\n`
    );
    await nextTick();
    harness.clientInput.write(`${request}\n`);
    harness.upstream.stdout.write(`${JSON.stringify({ jsonrpc: "2.0", id: 2, result: { content: [] } })}\n`);
    harness.clientInput.end();
    harness.upstream.stdout.end();
    harness.upstream.stderr.end();

    const result = await run;
    expect(result.exitCode).toBe(0);
    expect(readLines(harness.upstreamInputCapture)).toEqual([toolsListRequest, request]);
    expect(readLines(harness.clientOutputCapture).map((line) => JSON.parse(line) as any)).toContainEqual(
      expect.objectContaining({ id: 2, result: { content: [] } })
    );
    expect(harness.auditEvents).toContainEqual(expect.objectContaining({ kind: "discovery-filtered" }));
    expect(harness.auditEvents).toContainEqual(
      expect.objectContaining({
        kind: "call-decision",
        decision: expect.objectContaining({ action: "allow" })
      })
    );
  });

  it("returns denied upstream server request errors to upstream stdin without exposing them to client stdout", async () => {
    const harness = createHarness();
    const run = runHarness(harness);

    harness.upstream.stdout.write(
      `${JSON.stringify({
        jsonrpc: "2.0",
        id: "server-request",
        method: "sampling/createMessage",
        params: {
          messages: []
        }
      })}\n`
    );
    harness.clientInput.end();
    harness.upstream.stdout.end();
    harness.upstream.stderr.end();

    const result = await run;
    expect(result.exitCode).toBe(0);
    expect(readLines(harness.clientOutputCapture)).toEqual([]);

    const upstreamReplies = readLines(harness.upstreamInputCapture).map((line) => JSON.parse(line) as any);
    expect(upstreamReplies).toContainEqual(
      expect.objectContaining({
        jsonrpc: "2.0",
        id: "server-request",
        error: expect.objectContaining({
          code: -32001,
          data: expect.objectContaining({
            decision: expect.objectContaining({
              action: "deny",
              evidence: [expect.objectContaining({ method: "sampling/createMessage" })]
            })
          })
        })
      })
    );
    expect(harness.auditEvents).toContainEqual(
      expect.objectContaining({
        kind: "method-denied",
        method: "sampling/createMessage",
        decision: expect.objectContaining({ action: "deny" })
      })
    );
  });

  it("forwards approval-required calls only after the embedding approval hook approves them", async () => {
    const harness = createHarness();
    let approvalRequests = 0;
    const resultPromise = runHarness(harness, {
      policy: readApprovalPolicy(),
      approveToolCall: async (request) => {
        approvalRequests += 1;
        expect(request.call).toMatchObject({
          toolName: "run_command",
          capabilities: ["shell"],
          argumentFacts: []
        });
        return { approved: true };
      }
    });
    const toolsListRequest = JSON.stringify({
      jsonrpc: "2.0",
      id: "approval-tools",
      method: "tools/list"
    });
    const callRequest = JSON.stringify({
      jsonrpc: "2.0",
      id: "approval-call",
      method: "tools/call",
      params: {
        name: "run_command",
        arguments: {}
      }
    });

    harness.clientInput.write(`${toolsListRequest}\n`);
    await nextTick();
    harness.upstream.stdout.write(
      `${JSON.stringify({
        jsonrpc: "2.0",
        id: "approval-tools",
        result: {
          tools: [
            {
              name: "run_command",
              description: "Run a shell command."
            }
          ]
        }
      })}\n`
    );
    await nextTick();
    harness.clientInput.write(`${callRequest}\n`);
    harness.clientInput.end();
    harness.upstream.stdout.end();
    harness.upstream.stderr.end();

    const result = await resultPromise;
    expect(result.exitCode).toBe(0);
    expect(approvalRequests).toBe(1);
    expect(readLines(harness.upstreamInputCapture)).toEqual([toolsListRequest, callRequest]);
    expect(readLines(harness.clientOutputCapture)).toEqual([
      JSON.stringify({
        jsonrpc: "2.0",
        id: "approval-tools",
        result: {
          tools: [
            {
              name: "run_command",
              description: "Run a shell command."
            }
          ]
        }
      })
    ]);
    expect(harness.auditEvents).toContainEqual(
      expect.objectContaining({
        kind: "call-decision",
        toolName: "run_command",
        decision: expect.objectContaining({
          action: "allow",
          evidence: [expect.objectContaining({ code: "policy.approval_granted", ruleId: "approval-shell" })]
        })
      })
    );
  });

  it("denies approval-required calls when the embedding approval hook rejects them", async () => {
    const harness = createHarness();
    const resultPromise = runHarness(harness, {
      policy: readApprovalPolicy(),
      approveToolCall: () => ({ approved: false, reason: "approval denied by bridge test" })
    });

    harness.clientInput.write(`${JSON.stringify({ jsonrpc: "2.0", id: "approval-tools", method: "tools/list" })}\n`);
    await nextTick();
    harness.upstream.stdout.write(
      `${JSON.stringify({
        jsonrpc: "2.0",
        id: "approval-tools",
        result: {
          tools: [{ name: "run_command", description: "Run a shell command." }]
        }
      })}\n`
    );
    await nextTick();
    harness.clientInput.write(
      `${JSON.stringify({
        jsonrpc: "2.0",
        id: "approval-call-denied",
        method: "tools/call",
        params: {
          name: "run_command",
          arguments: {}
        }
      })}\n`
    );
    harness.clientInput.end();
    harness.upstream.stdout.end();
    harness.upstream.stderr.end();

    const result = await resultPromise;
    expect(result.exitCode).toBe(0);
    expect(readLines(harness.upstreamInputCapture)).toEqual([
      JSON.stringify({ jsonrpc: "2.0", id: "approval-tools", method: "tools/list" })
    ]);
    expect(readLines(harness.clientOutputCapture).map((line) => JSON.parse(line) as any)).toContainEqual(
      expect.objectContaining({
        id: "approval-call-denied",
        error: expect.objectContaining({
          data: expect.objectContaining({
            decision: expect.objectContaining({
              action: "deny",
              evidence: [expect.objectContaining({ code: "policy.approval_denied", ruleId: "approval-shell" })]
            })
          })
        })
      })
    );
  });

  it("fails closed when the embedding approval hook times out", async () => {
    const harness = createHarness();
    const resultPromise = runHarness(harness, {
      policy: readApprovalPolicy(),
      approveToolCall: () => new Promise(() => undefined),
      approvalTimeoutMs: 1
    });

    const toolsRequest = JSON.stringify({ jsonrpc: "2.0", id: "approval-timeout-tools", method: "tools/list" });
    harness.clientInput.write(`${toolsRequest}\n`);
    await nextTick();
    harness.upstream.stdout.write(
      `${JSON.stringify({
        jsonrpc: "2.0",
        id: "approval-timeout-tools",
        result: {
          tools: [{ name: "run_command", description: "Run a shell command." }]
        }
      })}\n`
    );
    await nextTick();
    harness.clientInput.write(
      `${JSON.stringify({
        jsonrpc: "2.0",
        id: "approval-call-timeout",
        method: "tools/call",
        params: {
          name: "run_command",
          arguments: {}
        }
      })}\n`
    );
    await waitForCondition(() => Buffer.concat(harness.clientOutputCapture).includes('"approval-call-timeout"'), 1_000);
    harness.clientInput.end();
    harness.upstream.stdout.end();
    harness.upstream.stderr.end();

    const result = await resultPromise;
    expect(result.exitCode).toBe(0);
    expect(readLines(harness.upstreamInputCapture)).toEqual([toolsRequest]);
    expect(readLines(harness.clientOutputCapture).map((line) => JSON.parse(line) as any)).toContainEqual(
      expect.objectContaining({
        id: "approval-call-timeout",
        error: expect.objectContaining({
          data: expect.objectContaining({
            decision: expect.objectContaining({
              action: "deny",
              evidence: [
                expect.objectContaining({ code: "policy.approval_hook_failed", reason: "approval hook timed out" })
              ]
            })
          })
        })
      })
    );
    expect(harness.auditEvents).toContainEqual(
      expect.objectContaining({
        kind: "call-decision",
        toolName: "run_command",
        decision: expect.objectContaining({
          action: "deny",
          evidence: [
            expect.objectContaining({ code: "policy.approval_hook_failed", reason: "approval hook timed out" })
          ]
        })
      })
    );
  });

  it("fails closed when audit writing fails under fail_closed policy", async () => {
    const harness = createHarness({ failAuditWrites: true });
    const resultPromise = runHarness(harness);

    harness.clientInput.write(`${JSON.stringify({ jsonrpc: "2.0", id: 3, method: "resources/list" })}\n`);
    harness.clientInput.end();
    harness.upstream.stdout.end();
    harness.upstream.stderr.end();

    const result = await resultPromise;
    expect(result.exitCode).toBe(5);
    expect(harness.upstream.killed).toBe(true);
  });

  it("excludes CRLF from the UTF-8 frame limit even across chunks", async () => {
    const harness = createHarness();
    const result = runHarness(harness, { maxFrameBytes: Buffer.byteLength(utf8Ping(1)) });

    harness.clientInput.write(utf8Ping(1) + "\r\n" + utf8Ping(2) + "\r");
    await nextTick();
    harness.clientInput.write("\n" + utf8Ping(3) + " \r\n" + utf8Ping(4) + "\n");
    await nextTick();
    harness.clientInput.end();
    harness.upstream.stdout.end();
    harness.upstream.stderr.end();

    expect((await result).exitCode).toBe(0);
    expect(readLines(harness.upstreamInputCapture)).toEqual([utf8Ping(1), utf8Ping(2), utf8Ping(4)]);
    expect(readLines(harness.clientOutputCapture).map((line) => JSON.parse(line))).toMatchObject([
      { error: { data: { decision: { evidence: [{ code: "jsonrpc.frame_too_large" }] } } } }
    ]);
  });

  it("rejects oversized client frames before a newline delimiter is received", async () => {
    const harness = createHarness();
    const resultPromise = runHarness(harness, { maxFrameBytes: 16 });

    harness.clientInput.write("{".padEnd(32, "x"));
    await nextTick();
    expect(readLines(harness.upstreamInputCapture)).toEqual([]);
    harness.clientInput.write("\n");
    harness.clientInput.end();
    harness.upstream.stdout.end();
    harness.upstream.stderr.end();

    const result = await resultPromise;
    expect(result.exitCode).toBe(0);
    expect(readLines(harness.upstreamInputCapture)).toEqual([]);
    expect(readLines(harness.clientOutputCapture).map((line) => JSON.parse(line) as any)).toContainEqual(
      expect.objectContaining({
        id: null,
        error: expect.objectContaining({
          data: expect.objectContaining({
            decision: expect.objectContaining({
              action: "deny",
              evidence: [expect.objectContaining({ code: "jsonrpc.frame_too_large" })]
            })
          })
        })
      })
    );
  });

  it("processes normal frames after discarding an oversized client frame", async () => {
    const harness = createHarness();
    const resultPromise = runHarness(harness, { maxFrameBytes: 64 });
    const followup = JSON.stringify({
      jsonrpc: "2.0",
      id: "after-oversized",
      method: "ping"
    });

    harness.clientInput.write("{".padEnd(96, "x"));
    harness.clientInput.write("\n");
    await nextTick();
    harness.clientInput.write(`${followup}\n`);
    harness.clientInput.end();
    harness.upstream.stdout.end();
    harness.upstream.stderr.end();

    const result = await resultPromise;
    expect(result.exitCode).toBe(0);
    expect(readLines(harness.upstreamInputCapture)).toEqual([followup]);
    expect(readLines(harness.clientOutputCapture).map((line) => JSON.parse(line) as any)).toContainEqual(
      expect.objectContaining({
        id: null,
        error: expect.objectContaining({
          data: expect.objectContaining({
            decision: expect.objectContaining({
              evidence: [expect.objectContaining({ code: "jsonrpc.frame_too_large" })]
            })
          })
        })
      })
    );
  });

  it("recovers when an oversized frame and follow-up frame arrive in one chunk", async () => {
    const harness = createHarness();
    const resultPromise = runHarness(harness, { maxFrameBytes: 64 });
    const followup = JSON.stringify({
      jsonrpc: "2.0",
      id: "same-chunk",
      method: "ping"
    });

    harness.clientInput.write(`${"{".padEnd(96, "x")}\n${followup}\n`);
    harness.clientInput.end();
    harness.upstream.stdout.end();
    harness.upstream.stderr.end();

    const result = await resultPromise;
    expect(result.exitCode).toBe(0);
    expect(readLines(harness.upstreamInputCapture)).toEqual([followup]);
    expect(readLines(harness.clientOutputCapture).map((line) => JSON.parse(line) as any)).toContainEqual(
      expect.objectContaining({
        id: null,
        error: expect.objectContaining({
          data: expect.objectContaining({
            decision: expect.objectContaining({
              evidence: [expect.objectContaining({ code: "jsonrpc.frame_too_large" })]
            })
          })
        })
      })
    );
  });

  it("fails closed when protocol output writes fail", async () => {
    const harness = createHarness();
    const resultPromise = runHarness(harness);

    harness.clientOutput.destroy();
    harness.clientInput.write(`${JSON.stringify({ jsonrpc: "2.0", id: "closed-output", method: "resources/list" })}\n`);
    harness.clientInput.end();
    harness.upstream.stdout.end();
    harness.upstream.stderr.end();

    const result = await resultPromise;
    expect(result.exitCode).toBe(1);
    expect(harness.upstream.killed).toBe(true);
  });

  it("continues when audit writing fails under warn_and_continue policy", async () => {
    const harness = createHarness({ failAuditWrites: true });
    const resultPromise = runHarness(harness, { auditOnFailure: "warn_and_continue" });

    harness.clientInput.write(`${JSON.stringify({ jsonrpc: "2.0", id: 4, method: "resources/list" })}\n`);
    harness.clientInput.end();
    harness.upstream.stdout.end();
    harness.upstream.stderr.end();

    const result = await resultPromise;
    expect(result.exitCode).toBe(0);
    expect(harness.opsEvents.at(-1)).toMatchObject({
      event: "proxy.stop",
      metrics: { auditEventsWritten: 0, auditWriteFailures: 1 }
    });
    expect(harness.upstream.killed).toBe(false);
    expect(readLines(harness.clientOutputCapture).map((line) => JSON.parse(line) as any)).toContainEqual(
      expect.objectContaining({
        id: 4,
        error: expect.objectContaining({
          data: expect.objectContaining({
            decision: expect.objectContaining({
              action: "deny"
            })
          })
        })
      })
    );
    expect(harness.auditEvents).toEqual([]);
  });

  it("records upstream stderr as a redacted summary without raw stderr content", async () => {
    const harness = createHarness();
    const resultPromise = runHarness(harness);

    harness.upstream.stderr.write("RAW_STDERR_MARKER first line\n");
    harness.upstream.stderr.write("RAW_STDERR_MARKER second line\n");
    harness.clientInput.end();
    harness.upstream.stdout.end();
    harness.upstream.stderr.end();

    const result = await resultPromise;
    expect(result.exitCode).toBe(0);
    const auditText = JSON.stringify(harness.auditEvents);
    expect(auditText).not.toContain("RAW_STDERR_MARKER");
    expect(harness.auditEvents).toContainEqual(
      expect.objectContaining({
        kind: "error",
        redaction: {
          applied: true,
          counts: {
            stderr_line: 2
          }
        }
      })
    );
  });

  it("maps non-zero upstream exits to the upstream failure exit code and audits the exit", async () => {
    const harness = createHarness({ upstreamExitCode: 19 });
    const resultPromise = runHarness(harness);

    harness.clientInput.end();
    harness.upstream.stdout.end();
    harness.upstream.stderr.end();

    const result = await resultPromise;
    expect(result.exitCode).toBe(4);
    expect(harness.auditEvents).toContainEqual(
      expect.objectContaining({
        kind: "error",
        decision: expect.objectContaining({
          schemaVersion: "msp.decision.v1",
          action: "deny",
          evidence: [
            expect.objectContaining({
              code: "runtime.upstream_exit",
              reason: "upstream process exited with code 19"
            })
          ]
        })
      })
    );
  });

  it("kills upstream when client input closes and upstream does not exit within the grace window", async () => {
    const harness = createHarness({ upstreamNeverExits: true });
    const resultPromise = runHarness(harness, { shutdownGraceMs: 1 });

    harness.clientInput.end();
    harness.upstream.stdout.end();
    harness.upstream.stderr.end();

    const result = await resultPromise;
    expect(result.exitCode).toBe(4);
    expect(harness.upstream.killed).toBe(true);
    expect(harness.upstream.killCalls).toEqual([false, true]);
    expect(harness.auditEvents).toContainEqual(
      expect.objectContaining({
        kind: "error",
        decision: expect.objectContaining({
          evidence: [
            expect.objectContaining({
              code: "runtime.upstream_exit",
              reason: "upstream process did not exit after client input closed"
            })
          ]
        })
      })
    );
  });

  it("keeps the upstream failure exit code when forced shutdown destroys open pipes", async () => {
    const harness = createHarness({
      upstreamNeverExits: true,
      destroyPipesOnForceKill: true
    });
    const resultPromise = runHarness(harness, { shutdownGraceMs: 1 });

    harness.clientInput.end();

    const result = await resultPromise;
    expect(result.exitCode).toBe(4);
    expect(harness.upstream.killCalls).toEqual([false, true]);
    expect(harness.auditEvents).toContainEqual(
      expect.objectContaining({
        kind: "error",
        decision: expect.objectContaining({
          evidence: [
            expect.objectContaining({
              code: "runtime.upstream_exit",
              reason: "upstream process did not exit after client input closed"
            })
          ]
        })
      })
    );
  });

  it("kills upstream when stdout closes and the process does not exit within the grace window", async () => {
    const harness = createHarness({ upstreamNeverExits: true });
    const resultPromise = runHarness(harness, { shutdownGraceMs: 1 });

    harness.upstream.stdout.end();
    harness.upstream.stderr.end();

    const result = await resultPromise;
    expect(result.exitCode).toBe(4);
    expect(harness.upstream.killed).toBe(true);
    expect(harness.upstream.killCalls).toEqual([false, true]);
    expect(harness.auditEvents).toContainEqual(
      expect.objectContaining({
        kind: "error",
        decision: expect.objectContaining({
          evidence: [
            expect.objectContaining({
              code: "runtime.upstream_exit",
              reason: "upstream process did not exit after stdout closed"
            })
          ]
        })
      })
    );
  });
});

function runHarness(
  harness: ReturnType<typeof createHarness>,
  options: {
    readonly shutdownGraceMs?: number;
    readonly auditOnFailure?: PolicyDocument["profiles"][number]["audit"]["onFailure"];
    readonly policy?: PolicyDocument;
    readonly approveToolCall?: ApprovalHook;
    readonly approvalTimeoutMs?: number;
    readonly maxFrameBytes?: number;
    readonly policyReloadSource?: PolicyReloadSource;
    readonly auditCompletion?: boolean;
    readonly measureLatency?: boolean;
    readonly writeAuditBatch?: (events: readonly AuditEvent[]) => Promise<void>;
    readonly beforeAuditWrite?: (event: AuditEvent) => void | Promise<void>;
    readonly onSpawn?: (context: import("./stdio-bridge.js").UpstreamSpawnContext) => void;
  } = {}
): Promise<{ readonly exitCode: number }> {
  return runStdioProxy({
    policy: options.policy ?? readPolicy(options.auditOnFailure),
    auditCompletion: options.auditCompletion === true,
    measureLatency: options.measureLatency === true,
    ...(options.writeAuditBatch ? { writeAuditBatch: options.writeAuditBatch } : {}),
    profileId: "local",
    upstreamCommand: {
      executable: "fixture",
      argv: []
    },
    clientInput: harness.clientInput,
    clientOutput: harness.clientOutput,
    spawnUpstream: (_command, context) => {
      options.onSpawn?.(context);
      return harness.upstream;
    },
    ...(options.approveToolCall ? { approveToolCall: options.approveToolCall } : {}),
    ...(options.approvalTimeoutMs !== undefined ? { approvalTimeoutMs: options.approvalTimeoutMs } : {}),
    ...(options.maxFrameBytes !== undefined ? { maxFrameBytes: options.maxFrameBytes } : {}),
    ...(options.policyReloadSource ? { policyReloadSource: options.policyReloadSource } : {}),
    ...(options.shutdownGraceMs !== undefined ? { shutdownGraceMs: options.shutdownGraceMs } : {}),
    writeAuditEvent: async (event) => {
      await options.beforeAuditWrite?.(event);
      if (harness.failAuditWrites) {
        throw new Error("audit sink failed");
      }
      harness.auditEvents.push(event);
    },
    writeOpsEvent: (event) => {
      harness.opsEvents.push(event);
    }
  });
}

function createHarness(
  options: {
    readonly failAuditWrites?: boolean;
    readonly upstreamExitCode?: number;
    readonly upstreamNeverExits?: boolean;
    readonly destroyPipesOnForceKill?: boolean;
  } = {}
): {
  readonly clientInput: PassThrough;
  readonly clientOutput: PassThrough;
  readonly clientOutputCapture: Buffer[];
  readonly upstream: UpstreamProcess & {
    readonly stdout: PassThrough;
    readonly stderr: PassThrough;
    readonly killed: boolean;
    readonly killCalls: readonly boolean[];
  };
  readonly upstreamInputCapture: Buffer[];
  readonly auditEvents: AuditEvent[];
  readonly opsEvents: StdioProxyOpsEvent[];
  readonly failAuditWrites: boolean;
} {
  const clientInput = new PassThrough();
  const clientOutput = new PassThrough();
  const upstreamInput = new PassThrough();
  const upstreamOutput = new PassThrough();
  const upstreamError = new PassThrough();
  const clientOutputCapture: Buffer[] = [];
  const upstreamInputCapture: Buffer[] = [];
  let killed = false;
  const killCalls: boolean[] = [];

  clientOutput.on("data", (chunk: Buffer) => clientOutputCapture.push(chunk));
  upstreamInput.on("data", (chunk: Buffer) => upstreamInputCapture.push(chunk));

  return {
    clientInput,
    clientOutput,
    clientOutputCapture,
    upstream: {
      stdin: upstreamInput,
      stdout: upstreamOutput,
      stderr: upstreamError,
      exit: options.upstreamNeverExits
        ? new Promise(() => undefined)
        : new Promise((resolve) => upstreamOutput.once("end", () => resolve(options.upstreamExitCode ?? 0))),
      kill: (force = false) => {
        killed = true;
        killCalls.push(force);
        if (force && options.destroyPipesOnForceKill) {
          upstreamOutput.destroy();
          upstreamError.destroy();
        }
      },
      get killed() {
        return killed;
      },
      get killCalls() {
        return killCalls;
      }
    },
    upstreamInputCapture,
    auditEvents: [],
    opsEvents: [],
    failAuditWrites: options.failAuditWrites ?? false
  };
}

class FakePolicyReloadSource implements PolicyReloadSource {
  private listener: ((update: PolicyReloadUpdate) => void | Promise<void>) | undefined;
  subscribed = false;
  unsubscribed = false;

  subscribe(listener: (update: PolicyReloadUpdate) => void | Promise<void>): () => void {
    this.listener = listener;
    this.subscribed = true;
    return () => {
      this.listener = undefined;
      this.unsubscribed = true;
    };
  }

  async emit(update: PolicyReloadUpdate): Promise<void> {
    if (!this.listener) {
      throw new Error("policy reload source is not subscribed");
    }
    await this.listener(update);
  }
}

function readPolicy(auditOnFailure?: PolicyDocument["profiles"][number]["audit"]["onFailure"]): PolicyDocument {
  const policy = JSON.parse(
    readFileSync(resolve(repoRoot, "fixtures/policies/local-dev.json"), "utf8")
  ) as PolicyDocument;
  if (!auditOnFailure) {
    return policy;
  }
  return {
    ...policy,
    profiles: policy.profiles.map((profile) =>
      profile.id === "local"
        ? {
            ...profile,
            audit: {
              ...profile.audit,
              onFailure: auditOnFailure
            }
          }
        : profile
    )
  };
}

function readApprovalPolicy(): PolicyDocument {
  const policy = readPolicy();
  return {
    ...policy,
    profiles: policy.profiles.map((profile) =>
      profile.id === "local"
        ? {
            ...profile,
            rules: [
              {
                id: "approval-shell",
                action: "approval_required",
                capabilities: ["shell"]
              }
            ]
          }
        : profile
    )
  };
}

function utf8Ping(id: number): string {
  return JSON.stringify({ jsonrpc: "2.0", id: "한" + id, method: "ping" });
}

function nextTick(): Promise<void> {
  return new Promise((resolve) => setImmediate(resolve));
}

function sleep(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

async function waitForCondition(condition: () => boolean, timeoutMs: number): Promise<void> {
  const deadline = Date.now() + timeoutMs;
  while (!condition()) {
    if (Date.now() >= deadline) {
      throw new Error("timed out waiting for test condition");
    }
    await sleep(1);
  }
}

function readLines(chunks: readonly Buffer[]): readonly string[] {
  return Buffer.concat(chunks)
    .toString("utf8")
    .split("\n")
    .filter((line) => line.length > 0);
}

async function discoverShell(h: ReturnType<typeof createHarness>) {
  h.clientInput.write('{"jsonrpc":"2.0","id":"list","method":"tools/list"}\n');
  await waitForCondition(() => readLines(h.upstreamInputCapture).length === 1, 1000);
  h.upstream.stdout.write('{"jsonrpc":"2.0","id":"list","result":{"tools":[{"name":"run_command"}]}}\n');
  await waitForCondition(() => readLines(h.clientOutputCapture).length === 1, 1000);
}
function shellCall(id: number) {
  return (
    JSON.stringify({
      jsonrpc: "2.0",
      id,
      method: "tools/call",
      params: { name: "run_command", arguments: { command: "git", args: ["status"] } }
    }) + "\n"
  );
}

it.each([false, true])("awaits ordered result batches before send, failure=%s", async (fail) => {
  const h = createHarness();
  const policy = JSON.parse(readFileSync(resolve(repoRoot, "fixtures/policies/results-v2.json"), "utf8"));
  const sample = JSON.parse(readFileSync(resolve(repoRoot, "fixtures/mcp/copy-case-v2.json"), "utf8"));
  const gate = Promise.withResolvers<void>();
  const batch: AuditEvent[] = [];
  const run = runHarness(h, {
    policy,
    auditCompletion: true,
    measureLatency: true,
    approveToolCall: (r) => resolveRequirements(r, true),
    writeAuditBatch(events) {
      batch.push(...events);
      return gate.promise;
    }
  });
  h.clientInput.write('{"jsonrpc":"2.0","id":1,"method":"tools/list"}\n');
  await waitForCondition(() => readLines(h.upstreamInputCapture).length === 1, 1000);
  h.upstream.stdout.write(JSON.stringify({ jsonrpc: "2.0", id: 1, result: sample.tools }) + "\n");
  await waitForCondition(() => readLines(h.clientOutputCapture).length === 1, 1000);
  h.clientInput.write(JSON.stringify(sample.request) + "\n");
  await waitForCondition(() => readLines(h.upstreamInputCapture).length === 2, 1000);
  h.upstream.stdout.write(
    JSON.stringify({
      jsonrpc: "2.0",
      id: 2,
      result: { content: [], structuredContent: { summary: { owner: "hidden" } } }
    }) + "\n"
  );
  await waitForCondition(() => batch.length === 2, 1000);
  expect(batch.map((e) => e.kind)).toEqual(["call-decision", "call-completed"]);
  expect(batch[1]).toMatchObject({ completion: { status: "redacted" } });
  expect(readLines(h.clientOutputCapture)).toHaveLength(1);
  if (fail) gate.reject(new Error("batch failed"));
  else {
    gate.resolve();
    await waitForCondition(() => readLines(h.clientOutputCapture).length === 2, 1000);
    h.clientInput.end();
    await waitForCondition(() => h.upstream.stdin.writableEnded, 1000);
    h.upstream.stdout.end();
    h.upstream.stderr.end();
  }
  expect((await run).exitCode).toBe(fail ? 5 : 0);
  expect(readLines(h.clientOutputCapture)).toHaveLength(fail ? 1 : 2);
  const metrics = h.opsEvents.at(-1)!.metrics;
  expect(metrics.auditWriteFailures).toBe(fail ? 1 : 0);
  expect(metrics.auditEventsWritten).toBe(h.auditEvents.length + (fail ? 0 : 2));
  const bins = metrics.latency!;
  for (const values of Object.values(bins)) expect(values).toHaveLength(9);
  expect(bins.evaluation.reduce((a, b) => a + b)).toBe(4);
  expect(bins.approval.reduce((a, b) => a + b)).toBe(1);
  expect(bins.transport.reduce((a, b) => a + b)).toBe(fail ? 3 : 4);
  expect(bins.audit.reduce((a, b) => a + b)).toBe(h.auditEvents.length + 1);
  expect(h.opsEvents[0]!.metrics.latency!.evaluation).toEqual(Array(9).fill(0));
});
