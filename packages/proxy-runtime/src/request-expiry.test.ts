import { createDenyByDefaultPolicy } from "@0disoft/mcp-security-proxy-contracts";
import { expect, it, vi } from "vitest";
import { createProxySession, type ProxyFrameResult } from "./session.js";

const ping = (id: number) => JSON.stringify({ jsonrpc: "2.0", id, method: "ping" });
const reply = (id: number) => JSON.stringify({ jsonrpc: "2.0", id, result: {} });

function expectUnmatched(frame: ProxyFrameResult) {
  expect(frame.forwardLine).toBeUndefined();
  expect(frame.responseLine).toBeUndefined();
  expect(frame.auditEvents).toMatchObject([
    { kind: "error", decision: { action: "deny", evidence: [{ code: "jsonrpc.unmatched_response" }] } }
  ]);
}

it.each(["client", "upstream"])("expires only due %s requests and preserves independent responses", (direction) => {
  vi.useFakeTimers();
  try {
    const session = createProxySession({
      policy: createDenyByDefaultPolicy("local"),
      profileId: "local",
      pendingRequestTtlMs: 10,
      maxPendingRequests: 2
    });
    const client = session.handleClientLine.bind(session);
    const upstream = session.handleServerLine.bind(session);
    const [send, receive] = direction === "client" ? ([client, upstream] as const) : ([upstream, client] as const);
    expect(send(ping(1)).forwardLine).toBe(ping(1));
    vi.advanceTimersByTime(4);
    expect(send(ping(2)).forwardLine).toBe(ping(2));
    expect(receive(ping(1)).forwardLine).toBe(ping(1));

    // At 9 ms both slots are occupied. At 10 ms only the first request is due.
    vi.advanceTimersByTime(5);
    const full = send(ping(3));
    expect(full.forwardLine).toBeUndefined();
    expect(full.auditEvents[0]?.decision.evidence[0]?.reason).toBe(`${direction} pending request limit exceeded`);
    vi.advanceTimersByTime(1);
    expect(send(ping(3)).forwardLine).toBe(ping(3));
    expectUnmatched(receive(reply(1)));

    vi.advanceTimersByTime(3);
    expect(receive(reply(2)).forwardLine).toBe(reply(2));
    expect(send(reply(1)).forwardLine).toBe(reply(1));
    expect(send(ping(1)).forwardLine).toBe(ping(1));

    // The reused ID has its own deadline. A matched response is consumed once.
    vi.advanceTimersByTime(7);
    expectUnmatched(receive(reply(3)));
    expect(receive(reply(1)).forwardLine).toBe(reply(1));
    expectUnmatched(receive(reply(1)));
  } finally {
    vi.useRealTimers();
  }
});
