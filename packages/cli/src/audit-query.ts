import { lines } from "./input.js";
import {
  CAPABILITIES,
  AUDIT_EVENT_KINDS,
  CALL_COMPLETION_STATUSES,
  type CallCompletion,
  AUDIT_EVENT_SCHEMA_VERSION,
  DECISION_REASON_CODES,
  OPS_EVENT_SCHEMA_VERSION,
  POLICY_ACTIONS
} from "@0disoft/mcp-security-proxy-contracts";
import { CliError, readRequiredStringFlag, writeJsonOrHuman, type Flags } from "./cli-io.js";
import type { CliIo, CliResult } from "./commands.js";

const codes = new Set<string>(DECISION_REASON_CODES);
const kinds = new Set<string>([...AUDIT_EVENT_KINDS, "call-completed"]);
const actions = new Set<string>(POLICY_ACTIONS);
function record(value: unknown): value is Record<string, unknown> {
  return !!value && typeof value === "object" && !Array.isArray(value);
}
function label(value: unknown) {
  return typeof value === "string" && /^[A-Za-z0-9_.:-]{1,128}$/u.test(value) ? value : "[hidden]";
}
const capabilities = new Set<string>(CAPABILITIES);
function projectInvocation(event: Record<string, unknown>, decision: Record<string, unknown>) {
  const { invocationId, descriptorHash, discoveryGeneration, evaluations } = decision;
  if (
    event.schemaVersion !== "msp.audit-event.v2" ||
    decision.serverId !== event.serverId ||
    decision.profileId !== event.profileId ||
    decision.policyRevision !== event.policyRevision ||
    typeof decision.policyRevision !== "string" ||
    !/^[a-f0-9]{64}$/u.test(decision.policyRevision) ||
    typeof descriptorHash !== "string" ||
    !/^[a-f0-9]{64}$/u.test(descriptorHash) ||
    typeof invocationId !== "string" ||
    typeof discoveryGeneration !== "number" ||
    !Number.isSafeInteger(discoveryGeneration) ||
    discoveryGeneration < 1 ||
    !Array.isArray(evaluations) ||
    evaluations.length > 64
  )
    return;
  const roles = [];
  for (const entry of evaluations) {
    if (
      !record(entry) ||
      typeof entry.bindingId !== "string" ||
      !/^@?[a-zA-Z0-9_.:-]{1,96}$/u.test(entry.bindingId) ||
      typeof entry.action !== "string" ||
      !actions.has(entry.action) ||
      typeof entry.code !== "string" ||
      !codes.has(entry.code) ||
      typeof entry.capability !== "string" ||
      !capabilities.has(entry.capability)
    )
      return;
    roles.push({
      bindingId: entry.bindingId,
      action: entry.action,
      capability: entry.capability,
      code: entry.code,
      ...(entry.ruleId !== undefined ? { ruleId: label(entry.ruleId) } : {})
    });
  }
  return { invocationId: label(invocationId), descriptorHash, discoveryGeneration, roles };
}
function milliseconds(v: unknown): v is number {
  return typeof v === "number" && Number.isSafeInteger(v) && v >= 0 && v <= 2147483647;
}
function readCompletion(v: unknown): CallCompletion | undefined {
  if (!record(v) || !milliseconds(v.durationMs) || !milliseconds(v.approvalWaitMs) || v.approvalWaitMs > v.durationMs)
    return;
  const status = CALL_COMPLETION_STATUSES.find((s) => s === v.status);
  if (status) return { status, durationMs: v.durationMs, approvalWaitMs: v.approvalWaitMs };
}
function project(value: unknown, line: number) {
  if (
    !record(value) ||
    (value.schemaVersion !== AUDIT_EVENT_SCHEMA_VERSION && value.schemaVersion !== "msp.audit-event.v2") ||
    typeof value.kind !== "string" ||
    !kinds.has(value.kind) ||
    !record(value.decision)
  )
    return;
  const { action, evidence } = value.decision;
  if (
    typeof action !== "string" ||
    !actions.has(action) ||
    !Array.isArray(evidence) ||
    !evidence.length ||
    evidence.length > 64
  )
    return;
  const reasons = new Set<string>(),
    rules = new Set<string>();
  for (const e of evidence) {
    if (!record(e) || typeof e.code !== "string" || !codes.has(e.code)) return;
    reasons.add(e.code);
    if (e.ruleId !== undefined) rules.add(label(e.ruleId));
  }
  const bound = value.decision.schemaVersion === "msp.decision.v2";
  const invocation = bound ? projectInvocation(value, value.decision) : undefined;
  if (bound && !invocation) return;
  const completion = readCompletion(value.completion);
  if (value.kind === "call-completed" ? !completion || !invocation : "completion" in value) return;
  const correlation = record(value.correlation) ? value.correlation : {};
  const ms = correlation.durationMs;
  return {
    line,
    ...invocation,
    ...(completion ? { completion } : {}),
    kind: value.kind,
    profile: label(value.profileId),
    ...(value.schemaVersion === "msp.audit-event.v2"
      ? { server: label(value.serverId), revision: label(value.policyRevision) }
      : {}),
    tool: label(value.toolName),
    action,
    codes: [...reasons],
    rules: [...rules],
    ...(typeof ms === "number" && Number.isSafeInteger(ms) && ms >= 0 && ms <= 2147483647 ? { durationMs: ms } : {})
  };
}
type Row = NonNullable<ReturnType<typeof project>>;

function count(map: Map<string, number>, key: string) {
  map.set(key, (map.get(key) ?? 0) + 1);
}
function advice(code: string) {
  switch (code) {
    case "tool.not_visible":
      return "Refresh discovery and check tool trust and capability coverage.";
    case "tool.definition_changed":
      return "Compare the capture with the reviewed baseline using tools diff.";
    case "tool.arguments_invalid":
      return "Check required argument paths, types and ranges.";
    case "tool.result_denied":
      return "Check the permitted result format, byte limit and sensitivity settings.";
    case "policy.approval_hook_missing":
      return "Configure a local terminal or embedding approval hook.";
    case "policy.approval_hook_failed":
      return "Check terminal availability, cancellation and timeout.";
    case "policy.rule_deny":
      return "Inspect the matched deny rule before changing permissions.";
    case "policy.default_deny":
      return "No matching grant. Simulate the call against the selected profile.";
    default:
      return code.split(".").at(-1)!.replaceAll("_", " ");
  }
}
function positive(value: string, max: number) {
  if (!/^[1-9]\d*$/u.test(value) || Number(value) > max) throw new CliError(2, "invalid line or limit");
  return Number(value);
}
export function auditCommand(args: readonly string[], flags: Flags, io: CliIo): CliResult {
  const [operation] = args;
  if (args.length !== 1 || !operation || !["summary", "tail", "explain", "trace"].includes(operation))
    throw new CliError(2, "expected audit summary, tail, explain or trace");
  if (
    (flags.archives !== undefined && operation !== "trace") ||
    (flags.invocation !== undefined && operation !== "trace") ||
    (flags.limit !== undefined && operation !== "tail") ||
    (flags.line !== undefined && operation !== "explain") ||
    (flags["ops-log"] !== undefined && operation !== "summary")
  )
    throw new CliError(2, "unexpected audit option");
  const limit = flags.limit === undefined ? 20 : positive(readRequiredStringFlag(flags, "limit"), 1000);
  const selected =
    operation === "explain" ? positive(readRequiredStringFlag(flags, "line"), Number.MAX_SAFE_INTEGER) : 0;
  const invocation = operation === "trace" ? readRequiredStringFlag(flags, "invocation") : undefined;
  if (invocation && label(invocation) !== invocation) throw new CliError(2, "invalid invocation identifier");
  let traceTool: string | undefined;
  let traceIdentity: string | undefined;
  const tail: Row[] = [];
  const tools = new Map<string, { allow: number; deny: number; approved: number }>();
  const denials = new Map<string, number>();
  let line = 0,
    calls = 0,
    allowed = 0,
    denied = 0,
    approved = 0,
    approvalCount = 0,
    totalMs = 0,
    maxMs = 0;
  const report = (data: object, human: string) => {
    writeJsonOrHuman(io, flags, { ok: true, command: "audit", operation, ...data }, human);
    return { exitCode: 0 };
  };
  const input = readRequiredStringFlag(flags, "input");
  let archives: readonly string[] = [];
  if (flags.archives !== undefined) {
    const count = positive(readRequiredStringFlag(flags, "archives"), 32);
    if (!io.listAuditArchives) throw new CliError(2, "archive input unavailable");
    try {
      archives = io.listAuditArchives(input, count).slice(-count);
    } catch {
      throw new CliError(2, "cannot read audit archives");
    }
  }
  for (const file of [...archives, input])
    for (const value of lines(io, file)) {
      const row = project(value, ++line);
      if (!row) throw new CliError(2, "invalid audit event at line " + line);
      if (operation === "trace") {
        if (row.invocationId !== invocation) continue;
        if (!record(value)) throw new CliError(2, "invalid invocation");
        const identity = JSON.stringify([
          value.serverId,
          value.profileId,
          row.revision,
          row.descriptorHash,
          row.discoveryGeneration,
          record(value.correlation) ? value.correlation.sessionId : undefined
        ]);
        if (traceIdentity !== undefined && traceIdentity !== identity)
          throw new CliError(2, "ambiguous invocation identity");
        if (value.toolName !== undefined) {
          if (typeof value.toolName !== "string" || (traceTool !== undefined && traceTool !== value.toolName))
            throw new CliError(2, "ambiguous invocation tool");
          traceTool = value.toolName;
        }
        traceIdentity = identity;
        if (tail.length >= 64) throw new CliError(2, "too many matching invocation events");
        tail.push(row);
        continue;
      }
      if (operation === "explain") {
        if (line === selected) {
          const guidance = row.codes.map(advice);
          return report({ event: row, guidance }, [describeRow(row), ...guidance].join("\n"));
        }
        continue;
      }
      if (operation === "tail") {
        tail[(line - 1) % limit] = row;
        continue;
      }
      if (row.kind !== "call-decision" || row.codes.includes("tool.result_redacted")) continue;
      calls++;
      const key = row.tool;
      const bucket = tools.has(key) || tools.size < 1024 ? key : "[other]";
      const entry = tools.get(bucket) ?? { allow: 0, deny: 0, approved: 0 };
      tools.set(bucket, entry);
      if (row.action === "deny") {
        denied++;
        entry.deny++;
        for (const code of row.codes) count(denials, code);
      } else if (row.action === "allow") {
        allowed++;
        entry.allow++;
        if (row.codes.includes("policy.approval_granted")) {
          approved++;
          entry.approved++;
        }
      }
      if (
        row.durationMs !== undefined &&
        row.codes.some((c) => c.startsWith("policy.approval_") || c === "policy.reloaded")
      ) {
        approvalCount++;
        totalMs += row.durationMs;
        maxMs = Math.max(maxMs, row.durationMs);
      }
    }
  if (operation === "trace") {
    if (!tail.length) throw new CliError(2, "invocation not found");
    const end = tail.find((r) => r.completion);
    const status =
      end?.completion?.status ??
      (tail.some((r) => r.codes.includes("tool.result_denied"))
        ? "denied"
        : tail.some((r) => r.codes.includes("tool.result_redacted"))
          ? "redacted"
          : tail.some((r) => r.kind === "call-decision" && r.action === "deny")
            ? "call_denied"
            : "incomplete");
    return report({ events: tail, status }, ["Status  " + status, ...tail.map(describeRow)].join("\n"));
  }
  if (operation === "explain") throw new CliError(2, "audit line not found");
  if (operation === "tail") {
    tail.sort((a, b) => a.line - b.line);
    return report({ events: tail }, tail.map(describeRow).join("\n") || "No events");
  }
  const reloads = { applied: 0, rejected: 0 };
  if (flags["ops-log"] !== undefined) {
    for (const value of lines(io, readRequiredStringFlag(flags, "ops-log"))) {
      if (!record(value) || value.schemaVersion !== OPS_EVENT_SCHEMA_VERSION)
        throw new CliError(2, "invalid ops event");
      if (value.event === "policy.reload_applied") reloads.applied++;
      else if (value.event === "policy.reload_rejected") reloads.rejected++;
      else if (value.event !== "proxy.start" && value.event !== "proxy.stop")
        throw new CliError(2, "invalid ops event");
    }
  }
  const frequent = [...denials].sort((a, b) => b[1] - a[1]);
  const averageMs = approvalCount ? Math.round(totalMs / approvalCount) : null;
  return report(
    {
      events: line,
      calls,
      allowed,
      denied,
      approved,
      approvalLatency: { count: approvalCount, averageMs, maxMs },
      tools: Object.fromEntries(tools),
      denials: Object.fromEntries(frequent),
      reloads: flags["ops-log"] ? reloads : null
    },
    [
      `Calls ${calls} | Allowed ${allowed} (approved ${approved}) | Denied ${denied}`,
      `Approval latency (ms)  mean ${averageMs ?? "-"}  max ${approvalCount ? maxMs : "-"}`,
      ...(flags["ops-log"] ? [`Policy reloads  applied ${reloads.applied}  rejected ${reloads.rejected}`] : []),
      ...[...tools].map(([name, t]) => `${name}  allow ${t.allow}  deny ${t.deny}  approved ${t.approved}`),
      ...frequent.map(([code, n]) => code + "  " + n)
    ].join("\n")
  );
}
function describeRow(row: Row) {
  return [
    row.line,
    row.profile,
    row.tool,
    row.action,
    row.codes.join(", "),
    row.rules.join(", "),
    ...(row.invocationId
      ? [
          row.server,
          row.revision,
          row.invocationId,
          ...(row.roles ?? []).map((r) => r.bindingId + " " + r.capability + " " + r.action)
        ]
      : []),
    ...(row.completion
      ? [row.completion.status, row.completion.durationMs + " ms", "approval " + row.completion.approvalWaitMs + " ms"]
      : []),
    row.durationMs === undefined ? "" : row.durationMs + " ms"
  ]
    .join("  ")
    .trim();
}
