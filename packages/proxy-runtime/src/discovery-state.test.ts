import { compilePolicy } from "@0disoft/mcp-security-proxy-core";
import { describe, expect, it } from "vitest";
import { createDiscoveryPage, createSessionPolicy } from "@0disoft/mcp-security-proxy-testkit";
import { createProxySession } from "./session.js";
import { DiscoveryState } from "./discovery-state.js";

const policy = createSessionPolicy([
  { id: "read", capabilities: ["file-read"], action: "allow", paths: { allowedRoots: ["workspace/public"] } },
  { id: "review", capabilities: ["shell"], action: "approval_required" }
]);

const call = (id: number, name = "read_file") =>
  JSON.stringify({
    jsonrpc: "2.0",
    id,
    method: "tools/call",
    params: { name, arguments: name === "read_file" ? { path: "workspace/public/a.md" } : {} }
  });

function setup() {
  const session = createProxySession({ policy, profileId: "local" });
  const list = (id: number, cursor?: unknown) =>
    session.handleClientLine(JSON.stringify({ jsonrpc: "2.0", method: "tools/list", id, params: { cursor } }));
  const page = (id: number, names: string[], cursor?: string) =>
    session.handleServerLine(createDiscoveryPage(id, names, cursor));
  return { session, list, page, call };
}

describe("bounded discovery across policy revisions", () => {
  it("consumes only the cursor issued by the preceding page and never audits it", () => {
    const { session, list, page, call } = setup();
    expect(list(1, "orphan").forwardLine).toBeUndefined();
    list(2);
    page(2, ["read_file"], "next");
    for (const wrong of ["unissued-cursor", 42, null, {}]) {
      const denied = list(3, wrong);
      expect(denied.forwardLine).toBeUndefined();
      expect(denied.responseLine).toContain("jsonrpc.invalid");
      expect(JSON.stringify(denied)).not.toContain("unissued-cursor");
    }
    expect(list(4, "next").forwardLine).toBeDefined();
    page(4, ["read_text_file"]);
    expect(list(5, "next").forwardLine).toBeUndefined();
    expect(session.handleClientLine(call(6)).forwardLine).toBeDefined();
  });

  it("rejects a late pre-reload page without clearing the new revision", () => {
    const { session, list, page, call } = setup();
    list(1);
    page(1, ["read_text_file"], "old");
    list(2, "old");
    session.replacePolicy(policy);
    expect(list(3, "old").forwardLine).toBeUndefined();
    expect(list(4).forwardLine).toBeDefined();
    page(4, ["read_file"], "new");
    const stale = page(2, ["read_other_file"], "late");
    expect(JSON.parse(stale.forwardLine!)).toMatchObject({ id: 2, error: { code: -32600 } });
    expect(stale.auditEvents.at(-1)?.decision?.action).toBe("deny");
    expect(session.handleClientLine(call(5, "read_other_file")).forwardLine).toBeUndefined();
    expect(session.handleClientLine(call(6)).forwardLine).toBeDefined();
    expect(list(7, "new").forwardLine).toBeDefined();
  });

  it.each(["duplicate", "cycle", "limit"])("invalidates the whole chain on %s and allows restart", (reason) => {
    const { session, list, page, call } = setup();
    list(1);
    page(1, ["read_file"], "next");
    list(2, "next");
    const result = page(
      2,
      reason === "limit"
        ? Array.from({ length: 4096 }, (_, i) => "file" + i)
        : reason === "duplicate"
          ? ["read_file"]
          : [],
      reason === "cycle" ? "next" : undefined
    );
    expect(result.forwardLine).toContain("restart tool discovery");
    expect(session.handleClientLine(call(3)).forwardLine).toBeUndefined();
    list(4);
    page(4, ["read_file"]);
    expect(session.handleClientLine(call(5)).forwardLine).toBeDefined();
  });

  it("clears visibility when a continuation fails", () => {
    const { session, list, page, call } = setup();
    list(1);
    page(1, ["read_file"], "next");
    list(2, "next");
    session.handleServerLine(JSON.stringify({ jsonrpc: "2.0", id: 2, error: { code: -32603, message: "failure" } }));
    expect(session.handleClientLine(call(3)).forwardLine).toBeUndefined();
    expect(list(4, "next").forwardLine).toBeUndefined();
  });

  it("keeps the exact descriptor limit and rejects an extra page entry", () => {
    const { list, page, session, call } = setup();
    list(1);
    const names = ["read_file", ...Array.from({ length: 4095 }, (_, i) => String(i))];
    expect(page(1, names, "next").forwardLine).toContain("read_file");
    expect(session.handleClientLine(call(2)).forwardLine).toBeDefined();
    list(3, "next");
    expect(page(3, ["another"]).forwardLine).toContain("restart tool discovery");
    expect(session.handleClientLine(call(4)).forwardLine).toBeUndefined();
  });

  it("hides old tools immediately on fresh discovery and clears a malformed continuation", () => {
    const { list, page, session, call } = setup();
    list(1);
    page(1, ["read_file"]);
    list(2);
    expect(session.handleClientLine(call(3)).forwardLine).toBeUndefined();
    page(2, ["read_file"], "more");
    list(4, "more");
    const malformed = session.handleServerLine(JSON.stringify({ jsonrpc: "2.0", id: 4, result: { tools: null } }));
    expect(JSON.parse(malformed.forwardLine!).result).toEqual({ tools: [] });
    expect(session.handleClientLine(call(5)).forwardLine).toBeUndefined();
  });

  it("bounds page count even for empty pages", () => {
    const { list, page } = setup();
    for (let i = 1; i <= 256; i++) {
      expect(list(i, i === 1 ? undefined : String(i - 1)).forwardLine).toBeDefined();
      const response = page(i, [], String(i));
      expect(response.forwardLine?.includes("restart tool discovery")).toBe(i === 256);
    }
  });

  it("counts bytes across pages and resets the budget on restart", () => {
    const state = new DiscoveryState();
    const compiled = compilePolicy(policy);
    const response = { jsonrpc: "2.0", id: 1, result: { tools: [], nextCursor: "next" } } as const;
    expect(state.acceptPage(response, compiled, "local", 16 * 1024 * 1024)).toBeDefined();
    state.begin({ cursor: "next" });
    expect(state.acceptPage({ ...response, result: { tools: [] } }, compiled, "local", 1)).toBeUndefined();
    expect(state.acceptPage(response, compiled, "local", 1)).toBeDefined();
  });

  it("rejects stale approval when a fresh list replaces even an identically named tool", async () => {
    const { session, list, page, call } = setup();
    list(1);
    page(1, ["run_command"]);
    const result = await session.handleClientLineWithApproval(call(2, "run_command"), () => {
      list(3);
      page(3, ["run_command"]);
      return { approved: true };
    });
    expect(result.forwardLine).toBeUndefined();
    expect(result.responseLine).toContain("policy.approval_hook_failed");
  });
});
