import {
  DECISION_SCHEMA_VERSION,
  type Capability,
  type DecisionEvidence,
  type NormalizedToolCall,
  type PolicyDecision,
  type PolicyDocument,
  type PolicyRule
} from "@0disoft/mcp-security-proxy-contracts";
import {
  commandRuleMatches,
  findBlockingArgumentIssue,
  hasFactKind,
  networkRuleMatches,
  pathRuleMatches,
  secretRuleMatches
} from "./matchers.js";

/** @public */
export interface EvaluateToolCallOptions {
  readonly policy: PolicyDocument;
  readonly profileId: string;
  readonly call: NormalizedToolCall;
  readonly approvalHookAvailable?: boolean;
}

/** @public */
export function evaluateToolCall(options: EvaluateToolCallOptions): PolicyDecision {
  const profile = options.policy.profiles.find((item) => item.id === options.profileId);
  if (!profile) {
    return deny("profile not found", undefined, "policy.profile_not_found");
  }

  const blockingIssue = findBlockingArgumentIssue(options.call.argumentFacts);
  if (blockingIssue) {
    return deny(blockingIssue.reason, capabilityForFactKind(blockingIssue.kind), blockingIssue.code);
  }

  if (hasFactKind(options.call.argumentFacts, "secret") && !options.call.capabilities.includes("secret")) {
    return deny(
      "secret-sensitive argument requires explicit secret capability",
      "secret",
      "policy.secret_capability_required"
    );
  }

  if (options.call.capabilities.includes("unknown")) {
    return deny("unknown capability denied by default", "unknown", "policy.unknown_capability");
  }

  const capabilities = [...new Set(options.call.capabilities)];
  if (capabilities.length === 0) {
    return deny("tool call has no classified capability", undefined, "policy.default_deny");
  }

  const decisions = capabilities.map((capability) =>
    evaluateCapability(profile.rules, options.call, capability, options.approvalHookAvailable)
  );
  const denied = decisions.find((decision) => decision.action === "deny");
  if (denied) {
    return denied;
  }
  const approvalEvidence = decisions
    .filter((decision) => decision.action === "approval_required")
    .flatMap((decision) => decision.evidence);
  if (approvalEvidence.length > 0) {
    return {
      schemaVersion: DECISION_SCHEMA_VERSION,
      action: "approval_required",
      evidence: approvalEvidence
    };
  }
  return {
    schemaVersion: DECISION_SCHEMA_VERSION,
    action: "allow",
    evidence: decisions.flatMap((decision) => decision.evidence)
  };
}

function evaluateCapability(
  rules: readonly PolicyRule[],
  call: NormalizedToolCall,
  capability: Capability,
  approvalHookAvailable: boolean | undefined
): PolicyDecision {
  const capabilityCall: NormalizedToolCall = { ...call, capabilities: [capability] };
  for (const action of ["deny", "approval_required", "allow"] as const) {
    const rule = rules.find((candidate) => candidate.action === action && ruleMatches(candidate, capabilityCall));
    if (rule) {
      const evidence: DecisionEvidence = {
        code: codeForRuleAction(action),
        ruleId: rule.id,
        capability,
        reason: `matched ${action} rule`
      };

      if (action === "approval_required" && !approvalHookAvailable) {
        return {
          schemaVersion: DECISION_SCHEMA_VERSION,
          action: "deny",
          evidence: [
            {
              ...evidence,
              code: "policy.approval_hook_missing",
              reason: "approval required but no approval hook is available"
            }
          ]
        };
      }

      return {
        schemaVersion: DECISION_SCHEMA_VERSION,
        action,
        evidence: [evidence]
      };
    }
  }

  return deny("default deny", capability, "policy.default_deny");
}

function ruleMatches(rule: PolicyRule, call: NormalizedToolCall): boolean {
  const toolMatches = !rule.tools || rule.tools.includes(call.toolName);
  const capabilityMatches =
    !rule.capabilities || call.capabilities.every((capability) => rule.capabilities?.includes(capability));
  const methodMatches = !rule.methods || rule.methods.includes(call.method);
  const pathMatches = matcherMatches("path", rule, call);
  const commandMatches = matcherMatches("command", rule, call);
  const networkMatches = matcherMatches("network", rule, call);
  const secretMatches = matcherMatches("secret", rule, call);

  return (
    toolMatches &&
    capabilityMatches &&
    methodMatches &&
    pathMatches &&
    commandMatches &&
    networkMatches &&
    secretMatches
  );
}

function withCapability(
  capability: Capability | undefined
): { readonly capability: Capability } | Record<string, never> {
  return capability ? { capability } : {};
}

function codeForRuleAction(action: PolicyRule["action"]): NonNullable<DecisionEvidence["code"]> {
  if (action === "allow") {
    return "policy.rule_allow";
  }
  if (action === "deny") {
    return "policy.rule_deny";
  }
  return "policy.rule_approval_required";
}

function matcherMatches(
  kind: "path" | "command" | "network" | "secret",
  rule: PolicyRule,
  call: NormalizedToolCall
): boolean {
  if (kind === "path") {
    return factMatcherMatches(rule.action, hasFactKind(call.argumentFacts, "path"), Boolean(rule.paths), () =>
      rule.paths ? pathRuleMatches(rule.paths, call.argumentFacts, rule.action === "deny" ? "deny" : "allow") : false
    );
  }

  if (kind === "command") {
    return factMatcherMatches(rule.action, hasFactKind(call.argumentFacts, "command"), Boolean(rule.commands), () =>
      rule.commands
        ? commandRuleMatches(rule.commands, call.argumentFacts, rule.action === "deny" ? "deny" : "allow")
        : false
    );
  }

  if (kind === "network") {
    return factMatcherMatches(rule.action, hasFactKind(call.argumentFacts, "network"), Boolean(rule.networks), () =>
      rule.networks
        ? networkRuleMatches(rule.networks, call.argumentFacts, rule.action === "deny" ? "deny" : "allow")
        : false
    );
  }

  return factMatcherMatches(rule.action, hasFactKind(call.argumentFacts, "secret"), Boolean(rule.secrets), () =>
    rule.secrets
      ? secretRuleMatches(rule.secrets, call.argumentFacts, rule.action === "deny" ? "deny" : "allow")
      : false
  );
}

function factMatcherMatches(
  action: PolicyRule["action"],
  hasFact: boolean,
  hasRuleMatcher: boolean,
  match: () => boolean
): boolean {
  if (!hasFact && !hasRuleMatcher) {
    return true;
  }

  if (action === "deny" && hasFact && !hasRuleMatcher) {
    return true;
  }

  if (hasFact !== hasRuleMatcher) {
    return false;
  }

  return match();
}

function capabilityForFactKind(kind: "path" | "command" | "network" | "secret"): Capability {
  if (kind === "path") {
    return "file-read";
  }
  if (kind === "command") {
    return "shell";
  }
  if (kind === "network") {
    return "network";
  }
  return "secret";
}

function deny(
  reason: string,
  capability: Capability | undefined,
  code: NonNullable<DecisionEvidence["code"]>
): PolicyDecision {
  return {
    schemaVersion: DECISION_SCHEMA_VERSION,
    action: "deny",
    evidence: [{ ...withCapability(capability), code, reason }]
  };
}
