import { readFileSync } from "node:fs";
import { it, expect, vi } from "vitest";
import { parsePolicyDocumentJson, type PolicyDocument } from "@0disoft/mcp-security-proxy-contracts";
import { fingerprintPolicy } from "@0disoft/mcp-security-proxy-core";
import { createMemoryTransportPair } from "./memory-transport.js";
import { resolveRequirements, type ApprovalRequest } from "./session.js";
import { runTransportProxy, type PolicyReloadSource } from "./transport-runner.js";

function fixture(name: string) {
  return readFileSync(new URL("../../../fixtures/" + name, import.meta.url), "utf8");
}

it("keeps a pending approval and discovery usable after a rejected verified replacement", async () => {
  const parsed = parsePolicyDocumentJson(fixture("policies/roles-v2.json"));
  if (!parsed.ok) throw Error(parsed.errors.join(","));
  const policy = parsed.value;
  const candidate: PolicyDocument = {
    ...policy,
    profiles: policy.profiles.map((p) => ({
      ...p,
      rules: p.rules.map((rule) => ({ ...rule, id: "renamed-" + rule.id }))
    }))
  };
  const [client, host] = createMemoryTransportPair(),
    [upstream, server] = createMemoryTransportPair();
  const subscribed = Promise.withResolvers<Parameters<PolicyReloadSource["subscribe"]>[0]>();
  const waiting = Promise.withResolvers<ApprovalRequest>();
  const grant = Promise.withResolvers<void>();
  const approvals: ApprovalRequest[] = [];
  const sent: string[] = [];
  const incoming = Array.from({ length: 3 }, () => Promise.withResolvers<unknown>());
  const reading = host.input.consume(1048576, async (line) => {
    const reply = JSON.parse(line);
    incoming[reply.id - 1]?.resolve(reply);
  });
  const serving = server.input
    .consume(1048576, async (line) => {
      sent.push(line);
      const { id, method } = JSON.parse(line);
      const result = method === "tools/list" ? { tools: [{ name: "copy_file" }] } : { content: [] };
      await server.output.send(JSON.stringify({ jsonrpc: "2.0", id, result }));
    })
    .finally(() => server.output.end());
  const run = runTransportProxy({
    client,
    policy,
    profileId: "local",
    connect: () => ({ ...upstream, exit: serving.then(() => 0), kill: () => server.input.destroy() }),
    writeAuditEvent: () => {},
    reloadVerification: { cases: JSON.parse(fixture("mcp/verify-copy.json")) },
    policyReloadSource: {
      subscribe(listener) {
        subscribed.resolve(listener);
        return () => {};
      }
    },
    async approveToolCall(request) {
      approvals.push(request);
      waiting.resolve(request);
      await grant.promise;
      return resolveRequirements(request, true);
    }
  });
  const list = JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list" });
  const call = JSON.parse(fixture("mcp/copy-case-v2.json")).request;
  const first = JSON.stringify(call),
    second = JSON.stringify({ ...call, id: 3 });
  try {
    const reload = await subscribed.promise;
    await host.output.send(list);
    expect(await incoming[0]!.promise).toMatchObject({ result: { tools: [{ name: "copy_file" }] } });
    await host.output.send(first);
    const pending = await waiting.promise;
    const outcome = vi.fn();
    await reload({ status: "accepted", policy: candidate, onOutcome: outcome });
    expect(outcome).toHaveBeenCalledWith(
      expect.objectContaining({ event: "policy.reload_rejected", reasonCode: "verification_failed" })
    );
    expect(pending.signal.aborted).toBe(false);
    expect(sent).toEqual([list]);
    grant.resolve();
    expect(await incoming[1]!.promise).toMatchObject({ id: 2, result: { content: [] } });
    await host.output.send(second);
    expect(await incoming[2]!.promise).toMatchObject({ id: 3, result: { content: [] } });
    expect(sent).toEqual([list, first, second]);
    expect(approvals).toHaveLength(2);
    for (const request of approvals)
      expect(request.decision).toMatchObject({ policyRevision: fingerprintPolicy(policy), discoveryGeneration: 1 });
  } finally {
    grant.resolve();
    host.output.end();
    await run;
    client.output.end();
    await Promise.all([reading, serving]);
  }
  expect(await run).toEqual({ exitCode: 0 });
});
