import { fingerprintPolicy } from "@0disoft/mcp-security-proxy-core";
import { isDeepStrictEqual } from "node:util";
import type { PolicyReloadSource } from "./transport-runner.js";
import { resolve } from "node:path";
import {
  validatePolicyDocument,
  type PolicyDocument,
  type AuditEvent,
  type StdioProxyOpsEvent
} from "@0disoft/mcp-security-proxy-contracts";
import type { ApprovalHook } from "./session.js";
import { deepFreeze } from "./snapshot.js";
import type { UpstreamCommand, UpstreamSpawnContext } from "./stdio-bridge.js";
import {
  runTransportProxy,
  type TransportProxyOptions,
  type MessageTransport,
  type UpstreamTransport,
  type StdioProxyResult
} from "./transport-runner.js";

/** @public */
export interface ServerLimits {
  readonly maxFrameBytes: number;
  readonly maxJsonDepth: number;
  readonly maxPendingRequests: number;
  readonly pendingRequestTtlMs: number;
  readonly shutdownGraceMs: number;
  readonly approvalTimeoutMs: number;
}
/** @public */
export interface FleetServer {
  readonly id: string;
  readonly policy: PolicyDocument;
  readonly command: UpstreamCommand;
  readonly limits: ServerLimits;
  readonly auditLog: string;
}
function invalid(): never {
  throw new TypeError("invalid fleet configuration");
}
function object(value: unknown, keys: string[]): Record<string, unknown> {
  if (
    !value ||
    typeof value !== "object" ||
    Array.isArray(value) ||
    Object.keys(value).some((key) => !keys.includes(key))
  )
    invalid();
  return value as Record<string, unknown>;
}
function limits(value: unknown): ServerLimits {
  const fields = object(value === undefined ? {} : value, [
    "maxFrameBytes",
    "maxJsonDepth",
    "maxPendingRequests",
    "pendingRequestTtlMs",
    "shutdownGraceMs",
    "approvalTimeoutMs"
  ]);
  function number(key: string, defaultValue: number, max = 2147483647, min = 1) {
    const n = fields[key];
    if (n === undefined) return defaultValue;
    if (typeof n !== "number" || !Number.isSafeInteger(n) || n < min || n > max) invalid();
    return n;
  }
  return {
    maxFrameBytes: number("maxFrameBytes", 1048576, 16777216),
    maxJsonDepth: number("maxJsonDepth", 64, 256),
    maxPendingRequests: number("maxPendingRequests", 1024, 4096),
    pendingRequestTtlMs: number("pendingRequestTtlMs", 300000),
    shutdownGraceMs: number("shutdownGraceMs", 1000, 2147483647, 0),
    approvalTimeoutMs: number("approvalTimeoutMs", 30000)
  };
}
function text(value: unknown): value is string {
  return typeof value === "string" && value.trim().length > 0 && !value.includes("\0");
}
/** @public */
export function createFleetPlan(input: unknown): readonly FleetServer[] {
  const root = object(input, ["schemaVersion", "common", "servers"]);
  const v2 = root.schemaVersion === "msp.fleet.v2";
  if (
    (!v2 && root.schemaVersion !== "msp.fleet.v1") ||
    !Array.isArray(root.servers) ||
    !root.servers.length ||
    root.servers.length > 32
  )
    invalid();
  const common = object(root.common, ["methodPolicy", "rules", "redaction", "audit"]);
  const audit = object(common.audit, ["onFailure", "includeRawArguments", "includeFullPaths"]);
  const rules = common.rules;
  if (!Array.isArray(rules) || audit.onFailure !== "fail_closed") invalid();
  const ids = new Set<string>(),
    logs = new Set<string>();
  const plan: FleetServer[] = [];
  for (const raw of root.servers) {
    const server = object(raw, [
      "id",
      "command",
      "args",
      "auditLog",
      "rules",
      "limits",
      "toolTrust",
      "toolPolicies",
      ...(v2 ? ["discovery", "bindings", "profileId"] : [])
    ]);
    const { id, command, args, auditLog, toolPolicies, toolTrust } = server;
    if (
      !text(id) ||
      !/^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$/u.test(id) ||
      ids.has(id) ||
      !text(command) ||
      !Array.isArray(args) ||
      !args.every((a) => typeof a === "string" && !a.includes("\0")) ||
      !text(auditLog) ||
      auditLog === "-" ||
      !Array.isArray(server.rules)
    )
      invalid();
    const path = process.platform === "win32" ? resolve(auditLog).toLowerCase() : resolve(auditLog);
    if (logs.has(path)) invalid();
    ids.add(id);
    logs.add(path);
    const parsed = validatePolicyDocument({
      schemaVersion: v2 ? "msp.policy.v2" : "msp.policy.v1",
      defaultAction: "deny",
      methodPolicy: common.methodPolicy,
      redaction: common.redaction,
      profiles: [
        {
          id: v2 && server.profileId !== undefined ? server.profileId : id,
          ...(v2 ? { serverId: id, discovery: server.discovery, bindings: server.bindings } : {}),
          defaultAction: "deny",
          rules: [...rules, ...server.rules],
          audit: { ...audit, destination: "file", path: auditLog },
          toolPolicies,
          toolTrust
        }
      ]
    });
    if (!parsed.ok) invalid();
    plan.push({
      id,
      command: { executable: command, argv: [...args] },
      policy: parsed.value,
      auditLog,
      limits: limits(server.limits)
    });
  }
  return deepFreeze(structuredClone(plan));
}

/** @public */
export interface FleetBinding extends Pick<
  TransportProxyOptions,
  "auditCompletion" | "measureLatency" | "writeAuditBatch"
> {
  readonly client: MessageTransport;
  readonly connect: (server: FleetServer, context: UpstreamSpawnContext) => UpstreamTransport;
  readonly writeAuditEvent: (event: AuditEvent) => void | Promise<void>;
  readonly writeOpsEvent?: (event: StdioProxyOpsEvent) => void | Promise<void>;
  readonly approveToolCall?: ApprovalHook;
}
/** @public */
export interface FleetChange {
  readonly id: string;
  readonly action: "add" | "remove" | "restart" | "reload" | "unchanged";
  readonly previousRevision?: string;
  readonly candidateRevision?: string;
}
/** @public */
export function compareFleetPlans(before: readonly FleetServer[], after: readonly FleetServer[]): FleetChange[] {
  const previous = new Map(before.map((s) => [s.id, s]));
  const next = new Map(after.map((s) => [s.id, s]));
  return [...new Set([...previous.keys(), ...next.keys()])].map((id) => {
    const a = previous.get(id),
      b = next.get(id);
    if (!a && b) return { id, action: "add", candidateRevision: fingerprintPolicy(b.policy) };
    if (!a) invalid();
    const previousRevision = fingerprintPolicy(a.policy);
    if (!b) return { id, action: "remove", previousRevision };
    const candidateRevision = fingerprintPolicy(b.policy);
    const restart =
      !isDeepStrictEqual(a.command, b.command) ||
      !isDeepStrictEqual(a.limits, b.limits) ||
      a.auditLog !== b.auditLog ||
      a.policy.schemaVersion !== b.policy.schemaVersion ||
      a.policy.profiles[0]!.id !== b.policy.profiles[0]!.id ||
      !isDeepStrictEqual(a.policy.profiles[0]!.audit, b.policy.profiles[0]!.audit);
    return {
      id,
      previousRevision,
      candidateRevision,
      action: restart
        ? "restart"
        : previousRevision === candidateRevision
          ? "unchanged"
          : a.policy.schemaVersion === "msp.policy.v2"
            ? "reload"
            : "restart"
    };
  });
}
/** @public */
export interface FleetStage {
  readonly id: string;
  readonly cases: unknown;
}
/** @public */
export interface FleetStageResult {
  readonly id: string;
  readonly status: "applied" | "rejected" | "unchanged" | "stopped";
  readonly outcome?: Extract<StdioProxyOpsEvent, { kind: "policy" }>;
}
type Listener = Parameters<PolicyReloadSource["subscribe"]>[0];
/** @public */
export interface FleetSupervisor {
  applyPolicies(input: unknown, stages: readonly FleetStage[]): Promise<readonly FleetStageResult[]>;
  readonly sessions: ReadonlyMap<string, Promise<StdioProxyResult>>;
  stop(id?: string): Promise<void>;
}
/** @public */
export function startFleet(input: unknown, bindings: ReadonlyMap<string, FleetBinding>): FleetSupervisor {
  const plan = createFleetPlan(input);
  if (bindings.size !== plan.length) invalid();
  const endpoints = new Set<object>();
  const entries = plan.map((server) => {
    const binding = bindings.get(server.id);
    if (!binding?.client || typeof binding.connect !== "function" || typeof binding.writeAuditEvent !== "function")
      invalid();
    for (const port of [binding.client.input, binding.client.output]) {
      if (!port || endpoints.has(port)) invalid();
      endpoints.add(port);
    }
    return { server, binding };
  });
  const active = new Map(plan.map((s) => [s.id, s]));
  const channels = new Map<string, ReturnType<typeof Promise.withResolvers<Listener | undefined>>>();
  let applying = false;
  const controllers = new Map<string, AbortController>();
  const sessions = new Map<string, Promise<StdioProxyResult>>();
  for (const { server, binding } of entries) {
    const controller = new AbortController();
    controllers.set(server.id, controller);
    const ready = Promise.withResolvers<Listener | undefined>();
    channels.set(server.id, ready);
    const task = runTransportProxy({
      policyReloadSource: {
        subscribe(listener) {
          ready.resolve(listener);
          return () => {
            channels.delete(server.id);
          };
        }
      },
      ...server.limits,
      policy: server.policy,
      profileId: server.policy.profiles[0]!.id,
      client: binding.client,
      signal: controller.signal,
      connect: (ctx) => {
        const upstream = binding.connect(server, ctx);
        if (endpoints.has(upstream.input) || endpoints.has(upstream.output)) invalid();
        endpoints.add(upstream.input);
        endpoints.add(upstream.output);
        return upstream;
      },
      auditCompletion: binding.auditCompletion === true,
      measureLatency: binding.measureLatency === true,
      ...(binding.writeAuditBatch ? { writeAuditBatch: binding.writeAuditBatch } : {}),
      writeAuditEvent: (e) => binding.writeAuditEvent(e),
      ...(binding.writeOpsEvent ? { writeOpsEvent: binding.writeOpsEvent } : {}),
      ...(binding.approveToolCall ? { approveToolCall: binding.approveToolCall } : {})
    }).finally(() => {
      ready.resolve(undefined);
      channels.delete(server.id);
      binding.client.input.destroy();
      binding.client.output.end();
    });
    sessions.set(server.id, task);
  }
  return {
    sessions: new Map(sessions),
    async applyPolicies(input, stages) {
      if (applying) throw new Error("fleet rollout already in progress");
      if (!stages.length || stages.length > plan.length || new Set(stages.map((s) => s.id)).size !== stages.length)
        invalid();
      const next = createFleetPlan(input);
      const changes = compareFleetPlans([...active.values()], next);
      const batch = stages.map(({ id, cases }) => {
        const action = changes.find((c) => c.id === id)?.action;
        const server = next.find((s) => s.id === id);
        if (!server || (action !== "reload" && action !== "unchanged"))
          throw new RangeError("stage requires an existing reloadable server");
        return { id, action, server, cases: structuredClone(cases) };
      });
      applying = true;
      try {
        const results: FleetStageResult[] = [];
        for (const { id, action, server, cases } of batch) {
          const listener = await channels.get(id)?.promise;
          if (!listener || !channels.has(id) || controllers.get(id)?.signal.aborted) {
            results.push({ id, status: "stopped" });
            break;
          }
          if (action === "unchanged") {
            results.push({ id, status: "unchanged" });
            continue;
          }
          let outcome: FleetStageResult["outcome"];
          try {
            await listener({
              status: "accepted",
              policy: server.policy,
              verification: { cases },
              onOutcome(event) {
                outcome = event;
              }
            });
          } catch {
            results.push({ id, status: "stopped" });
            break;
          }
          if (!outcome) throw new Error("missing fleet reload outcome");
          if (outcome.event === "policy.reload_rejected") {
            results.push({ id, status: "rejected", outcome });
            break;
          }
          active.set(id, server);
          results.push({ id, status: "applied", outcome });
        }
        return results;
      } finally {
        applying = false;
      }
    },
    async stop(id) {
      if (id !== undefined && !controllers.has(id)) throw new RangeError("unknown fleet server");
      const targets = id === undefined ? [...controllers.keys()] : [id];
      for (const key of targets) controllers.get(key)?.abort();
      await Promise.all(targets.map((key) => sessions.get(key)));
    }
  };
}
