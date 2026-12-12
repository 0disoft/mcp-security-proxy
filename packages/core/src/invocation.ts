import type {
  Capability,
  InvocationIdentity,
  InvocationDecision,
  NormalizedToolCall,
  LocatedArgumentFact,
  RoleBinding,
  ServerProfile,
  PolicyDecision,
  RoleEvaluation,
  DecisionEvidence
} from "@0disoft/mcp-security-proxy-contracts";
import { extractLocatedArgumentFacts } from "./located-facts.js";
import { matchesArgument, type ToolSettings } from "./tool-policy.js";

/** @public */
export interface InvocationContext extends InvocationIdentity {
  readonly toolName: string;
  readonly capabilities: readonly Capability[];
  readonly toolArguments: Readonly<Record<string, unknown>>;
  readonly approvalMode: "available" | "unavailable";
}
/** @public */
export interface NormalizedInvocation extends NormalizedToolCall {
  readonly argumentFacts: readonly LocatedArgumentFact[];
}
/** @public */
export interface InvocationResult {
  readonly call: NormalizedInvocation;
  readonly decision: InvocationDecision;
}
/** @public */
export interface DiscoveryDecision {
  readonly visible: boolean;
  readonly reason: "published" | "hidden" | "definition_changed" | "legacy_coverage";
}

export function assessInvocation(
  context: InvocationContext,
  profile: ServerProfile,
  revision: string,
  settings: ToolSettings,
  published: boolean,
  bindings: readonly RoleBinding[],
  evaluate: (call: NormalizedToolCall, bindingId: string) => PolicyDecision
): InvocationResult {
  const {
    profileId,
    serverId,
    descriptorHash,
    policyRevision,
    invocationId,
    discoveryGeneration,
    toolName,
    toolArguments,
    approvalMode
  } = context;
  if (
    !profile.serverId ||
    serverId !== profile.serverId ||
    revision !== policyRevision ||
    !Number.isSafeInteger(discoveryGeneration) ||
    discoveryGeneration < 1 ||
    !/^[a-f0-9]{64}$/u.test(descriptorHash) ||
    typeof invocationId !== "string" ||
    !invocationId.trim() ||
    typeof toolName !== "string" ||
    !toolName.trim() ||
    !toolArguments ||
    typeof toolArguments !== "object" ||
    Array.isArray(toolArguments) ||
    !["available", "unavailable"].includes(approvalMode)
  )
    throw new TypeError("invalid or stale invocation context");
  const facts = extractLocatedArgumentFacts(toolArguments, bindings);
  const capabilities = [
    ...new Set([
      ...context.capabilities,
      ...(settings.policy?.capabilities ?? []),
      ...bindings.map((b) => b.capability)
    ])
  ];
  const call: NormalizedInvocation = { method: "tools/call", toolName, capabilities, argumentFacts: facts };
  const evaluations: RoleEvaluation[] = [];
  const evidence: DecisionEvidence[] = [];
  let omittedEvaluations = 0;
  function finish(action: PolicyDecision["action"]): InvocationResult {
    return {
      call,
      decision: {
        schemaVersion: "msp.decision.v2",
        serverId,
        profileId,
        descriptorHash,
        policyRevision,
        invocationId,
        discoveryGeneration,
        action,
        ...(omittedEvaluations ? { omittedEvaluations } : {}),
        evidence,
        evaluations
      }
    };
  }
  function reject(code: DecisionEvidence["code"], reason: string) {
    evidence.push({ code, reason });
    return finish("deny");
  }
  if (!published) return reject("tool.not_visible", "tool is not published");
  const changed = settings.mode && settings.sha256 !== descriptorHash;
  if (changed && settings.mode === "deny") return reject("tool.definition_changed", "tool definition not trusted");
  if (settings.policy?.arguments?.some((rule) => !matchesArgument(toolArguments, rule)))
    return reject("tool.arguments_invalid", "tool argument constraint failed");
  if (!capabilities.length || capabilities.includes("unknown"))
    return reject("policy.unknown_capability", "unknown capability denied by default");
  const byLocation = new Map(facts.map((f) => [f.kind + ":" + f.pointer, f]));
  if (facts.length !== bindings.length || byLocation.size !== facts.length)
    return reject("tool.arguments_invalid", "missing or unbound argument role");
  const units: { id: string; capability: Capability; facts: LocatedArgumentFact[] }[] = [];
  for (const binding of bindings) {
    const fact = byLocation.get(binding.kind + ":" + binding.pointer);
    if (!fact) return reject("tool.arguments_invalid", "missing or unbound argument role");
    units.push({ id: binding.id, capability: binding.capability, facts: [fact] });
  }
  for (const capability of capabilities)
    if (!bindings.some((b) => b.capability === capability)) units.push({ id: "@" + capability, capability, facts: [] });
  if (units.length > 62) {
    omittedEvaluations = units.length;
    return reject("tool.arguments_invalid", "too many evaluation units");
  }
  for (const unit of units) {
    const result = evaluate({ ...call, capabilities: [unit.capability], argumentFacts: unit.facts }, unit.id);
    const entry = result.evidence[0];
    if (!entry) return reject("policy.default_deny", "missing evaluation evidence");
    evidence.push(entry);
    evaluations.push({
      bindingId: unit.id,
      capability: unit.capability,
      action: result.action,
      code: entry.code,
      ...(entry.ruleId ? { ruleId: entry.ruleId } : {})
    });
  }
  if (changed && settings.mode === "review") {
    evidence.push({ code: "tool.definition_changed", reason: "tool change requires review" });
    evaluations.push({
      bindingId: "@definition",
      capability: "unknown",
      action: "approval_required",
      code: "tool.definition_changed"
    });
  }
  if (evaluations.some((e) => e.action === "deny")) return finish("deny");
  if (evaluations.some((e) => e.action === "approval_required")) {
    if (approvalMode === "unavailable") return reject("policy.approval_hook_missing", "approval unavailable");
    return finish("approval_required");
  }
  return finish("allow");
}
