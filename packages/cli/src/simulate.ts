import { validateReplayCase, type PolicyDocument } from "@0disoft/mcp-security-proxy-contracts";
import { createPolicyReplay, type ReplayResult } from "@0disoft/mcp-security-proxy-runtime";
import { CliError } from "./cli-io.js";

function record(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

export function simulate(
  policy: PolicyDocument,
  profileId: string,
  capture: unknown,
  request: unknown,
  approvalHookAvailable = false,
  explain = false
) {
  return prepareReplay(policy, profileId, approvalHookAvailable, explain)(capture, request);
}

export function prepareReplay(
  policy: PolicyDocument,
  profileId: string,
  approvalHookAvailable = true,
  explain = false
) {
  if (!policy.profiles.some((p) => p.id === profileId)) throw new CliError(3, "profile not found");
  const replay = createPolicyReplay({ policy, profileId, approvalHookAvailable, explain });
  return (capture: unknown, request: unknown) => {
    try {
      return replay.evaluate(capture, request);
    } catch {
      throw new CliError(2, "invalid discovery or tool call capture");
    }
  };
}
export function readCase(value: unknown) {
  if (
    !record(value) ||
    !record(value.tools) ||
    !record(value.request) ||
    value.request.jsonrpc !== "2.0" ||
    value.request.method !== "tools/call" ||
    !("id" in value.request) ||
    !record(value.request.params) ||
    typeof value.request.params.name !== "string"
  )
    throw new CliError(2, "expected {tools: tools/list capture, request: tools/call request}");
  return {
    tools: value.tools,
    request: value.request,
    name: value.request.params.name,
    args: value.request.params.arguments ?? {}
  };
}

export function readComparisonCase(value: unknown) {
  const checked = validateReplayCase(value);
  if (!checked.ok) throw new CliError(2, checked.errors.join("; "));
  return checked.value;
}

export function describeReplay(result: ReplayResult, explain: boolean) {
  const lines = ["decision: " + result.decision.action];
  if (!explain) return lines[0]!;
  lines.push(
    "stage: " + result.stage,
    "visible: " + result.visible,
    ...result.decision.evidence.map((e) =>
      [e.code, e.capability, e.ruleId && JSON.stringify(e.ruleId), e.reason].filter(Boolean).join(" ")
    )
  );
  const trace = result.explanation;
  if (trace) {
    lines.push("priority " + trace.precedence.join(" > ") + " (then document order)");
    for (const role of trace.roles) {
      lines.push([role.bindingId, role.capability, role.action, role.code].join(" "));
      for (const rule of role.rules)
        lines.push(
          ["  #" + rule.position, JSON.stringify(rule.ruleId), rule.action, rule.status, rule.mismatches.join(", ")]
            .filter(Boolean)
            .join(" ")
        );
      if (role.omitted) lines.push("  " + role.omitted + " more rules omitted");
    }
  }
  return lines.join("\n");
}
