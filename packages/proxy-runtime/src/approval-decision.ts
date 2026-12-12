import type { PolicyDecision, DecisionEvidence } from "@0disoft/mcp-security-proxy-contracts";
import type { ApprovalResult } from "./session.js";
import { denyDecision } from "./session-audit.js";
import { ApprovalPolicyReloaded, ApprovalHookTimeout } from "./approval-coordinator.js";

export function finishApproval(
  decision: PolicyDecision,
  outcome: { approval: ApprovalResult } | { error: unknown },
  revisionMatches: boolean,
  toolMatches: boolean
): PolicyDecision {
  if ("error" in outcome || !revisionMatches || !toolMatches) {
    const error = "error" in outcome ? outcome.error : !revisionMatches ? new ApprovalPolicyReloaded() : undefined;
    const reason =
      error instanceof ApprovalHookTimeout
        ? "approval hook timed out"
        : error instanceof ApprovalPolicyReloaded
          ? "policy changed while approval was pending"
          : "approval hook failed closed";
    return approvalDenial(decision, reason, {
      code: error instanceof ApprovalPolicyReloaded ? "policy.reloaded" : "policy.approval_hook_failed",
      ...approvalEvidence(decision)
    });
  }
  if (!outcome.approval.approved)
    return approvalDenial(decision, "approval required call rejected by approval hook", {
      code: "policy.approval_denied",
      ...approvalEvidence(decision)
    });
  return {
    ...decision,
    action: "allow",
    evidence: decision.evidence.map((evidence, index) =>
      decision.schemaVersion === "msp.decision.v2" && decision.evaluations[index]?.action !== "approval_required"
        ? evidence
        : {
            ...evidence,
            code: "policy.approval_granted",
            reason: "approval required call approved by approval hook"
          }
    )
  };
}
export function approvalEvidence(decision: PolicyDecision): Omit<DecisionEvidence, "code" | "reason"> {
  const first = decision.evidence[0];
  if (!first) {
    return {};
  }

  return {
    ...(first.ruleId ? { ruleId: first.ruleId } : {}),
    ...(first.capability ? { capability: first.capability } : {}),
    ...(first.method ? { method: first.method } : {})
  };
}

export function approvalDenial(
  decision: PolicyDecision,
  reason: string,
  evidence: Omit<DecisionEvidence, "reason">
): PolicyDecision {
  const denied = denyDecision(reason, evidence);
  return decision.schemaVersion === "msp.decision.v2"
    ? { ...decision, action: "deny", evidence: denied.evidence }
    : denied;
}
