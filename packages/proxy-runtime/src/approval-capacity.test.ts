import { createDenyByDefaultPolicy } from "@0disoft/mcp-security-proxy-contracts";
import { expect, it, vi } from "vitest";
import { createProxySession, type ProxyFrameResult } from "./session.js";

const ping = (id: number) => JSON.stringify({ jsonrpc: "2.0", id, method: "ping" });
const reply = (id: number) => JSON.stringify({ jsonrpc: "2.0", id, result: {} });
const call = JSON.stringify({
  jsonrpc: "2.0",
  id: 2,
  method: "tools/call",
  params: { name: "run_command", arguments: {} }
});

function expectFull(frame: ProxyFrameResult) {
  expect(frame.forwardLine).toBeUndefined();
  expect(frame.responseLine).toContain("jsonrpc.invalid");
  expect(frame.auditEvents.at(-1)?.decision.evidence[0]?.reason).toBe("client pending request limit exceeded");
}

it.each(["grant", "deny", "timeout"])("accounts for reserved capacity through approval %s", async (outcome) => {
  vi.useFakeTimers();
  try {
    const base = createDenyByDefaultPolicy("local");
    const session = createProxySession({
      policy: {
        ...base,
        profiles: base.profiles.map((profile) => ({
          ...profile,
          rules: [{ id: "review", action: "approval_required", capabilities: ["shell"] }]
        }))
      },
      profileId: "local",
      maxPendingRequests: 2,
      approvalTimeoutMs: 50
    });
    const list = JSON.stringify({ jsonrpc: "2.0", id: 0, method: "tools/list" });
    expect(session.handleClientLine(list).forwardLine).toBe(list);
    expect(
      session.handleServerLine(JSON.stringify({ jsonrpc: "2.0", id: 0, result: { tools: [{ name: "run_command" }] } }))
        .forwardLine
    ).toContain("run_command");
    expect(session.handleClientLine(ping(1)).forwardLine).toBe(ping(1));
    const answer = Promise.withResolvers<{ approved: boolean }>();
    const hook = vi.fn(() => answer.promise);
    const pending = session.handleClientLineWithApproval(call, hook);
    await vi.advanceTimersByTimeAsync(0);
    expect(hook).toHaveBeenCalledTimes(1);
    expectFull(session.handleClientLine(ping(3)));
    const second = JSON.stringify({
      jsonrpc: "2.0",
      id: 4,
      method: "tools/call",
      params: { name: "run_command", arguments: {} }
    });
    expectFull(await session.handleClientLineWithApproval(second, hook));
    expect(hook).toHaveBeenCalledTimes(1);
    if (outcome === "timeout") await vi.advanceTimersByTimeAsync(50);
    else answer.resolve({ approved: outcome === "grant" });
    const result = await pending;
    if (outcome === "grant") {
      expect(result.forwardLine).toBe(call);
      expectFull(session.handleClientLine(ping(3)));
      expect(session.handleServerLine(reply(2)).forwardLine).toBe(reply(2));
    } else {
      expect(result.forwardLine).toBeUndefined();
      expect(result.auditEvents.at(-1)?.decision.evidence[0]?.code).toBe(
        outcome === "deny" ? "policy.approval_denied" : "policy.approval_hook_failed"
      );
      if (outcome === "timeout") answer.resolve({ approved: true });
      expect(session.handleServerLine(reply(2)).auditEvents.at(-1)?.decision.evidence[0]?.code).toBe(
        "jsonrpc.unmatched_response"
      );
    }
    expect(session.handleClientLine(ping(2)).forwardLine).toBe(ping(2));
    expectFull(session.handleClientLine(ping(3)));
    expect(session.handleServerLine(reply(1)).forwardLine).toBe(reply(1));
    expect(session.handleClientLine(ping(3)).forwardLine).toBe(ping(3));
  } finally {
    vi.useRealTimers();
  }
});
