import {
  assessInvocation,
  type InvocationContext,
  type InvocationResult,
  type DiscoveryDecision
} from "./invocation.js";
import { fingerprintTool, indexTools, matchesArgument, type ToolSettings } from "./tool-policy.js";
import { indexRules } from "./rule-index.js";
import {
  DECISION_SCHEMA_VERSION,
  validatePolicyDocument,
  type Capability,
  type DecisionEvidence,
  type NormalizedToolCall,
  type PolicyDecision,
  type PolicyDocument,
  type RoleBinding,
  type RoleEvaluation,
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
  readonly toolArguments?: unknown;
  readonly descriptorHash?: string;
}

/** @public */
export function evaluateToolCall(options: EvaluateToolCallOptions): PolicyDecision {
  if (options.policy.schemaVersion === "msp.policy.v2") throw new TypeError("v2 requires evaluateInvocation");
  const profile = options.policy.profiles.find((item) => item.id === options.profileId);
  if (!profile) {
    return deny("profile not found", undefined, "policy.profile_not_found");
  }

  return evaluateProfile(options, profile.rules, indexTools(profile)(options.call.toolName));
}

type CallInput = Omit<EvaluateToolCallOptions, "policy"> & { readonly bindingId?: string };

/** @public */
export interface CompiledPolicy {
  readonly revision: string;
  readonly evaluateDiscovery: (
    profileId: string,
    name: string,
    capabilities: readonly Capability[],
    descriptorHash?: string
  ) => DiscoveryDecision;
  readonly evaluateInvocation: (context: InvocationContext) => InvocationResult;
  readonly policy: PolicyDocument;
  readonly evaluate: (input: Omit<EvaluateToolCallOptions, "policy">) => PolicyDecision;
  readonly toolSettings: (profileId: string, name: string) => ToolSettings | undefined;
  readonly covers: (profileId: string, toolName: string, capabilities: readonly Capability[]) => boolean;
}

function freezeSnapshot<T>(value: T): T {
  if (value && typeof value === "object" && !Object.isFrozen(value)) {
    for (const child of Object.values(value)) freezeSnapshot(child);
    Object.freeze(value);
  }
  return value;
}

function indexRoles(bindings: readonly RoleBinding[] = []) {
  const byTool = new Map<string, RoleBinding[]>();
  for (const binding of bindings) {
    const group = byTool.get(binding.tool);
    if (group) group.push(binding);
    else byTool.set(binding.tool, [binding]);
  }
  return byTool;
}

function normalizedPolicy(document: PolicyDocument) {
  const validated = validatePolicyDocument(document);
  if (!validated.ok) throw new TypeError("policy failed validation");
  return validated.value;
}

function revisionOf(policy: PolicyDocument) {
  return fingerprintTool({ ...policy });
}
/** @public */
export function fingerprintPolicy(document: PolicyDocument): string {
  return revisionOf(normalizedPolicy(document));
}
/** @public */
export function compilePolicy(document: PolicyDocument): CompiledPolicy {
  const policy = freezeSnapshot(structuredClone(normalizedPolicy(document)));
  const profiles = new Map(
    policy.profiles.map((profile) => {
      const roles = indexRoles(profile.bindings);
      return [
        profile.id,
        {
          profile,
          published: new Set(profile.discovery),
          roles,
          tools: indexTools(profile, roles),
          rules: profile.rules,
          index: indexRules(profile.rules)
        }
      ] as const;
    })
  );
  const revision = revisionOf(policy);
  const v2 = policy.schemaVersion === "msp.policy.v2";
  const compiled: CompiledPolicy = {
    revision,
    evaluateDiscovery(profileId, name, capabilities, descriptorHash) {
      const entry = profiles.get(profileId);
      if (!entry) return { visible: false, reason: "hidden" };
      if (!v2) return { visible: entry.index.covers(name, capabilities), reason: "legacy_coverage" };
      if (!entry.published.has(name)) return { visible: false, reason: "hidden" };
      const settings = entry.tools(name);
      if (settings.mode === "deny" && (!descriptorHash || descriptorHash !== settings.sha256))
        return { visible: false, reason: "definition_changed" };
      return { visible: true, reason: "published" };
    },
    evaluateInvocation(context) {
      const entry = profiles.get(context.profileId);
      if (!v2 || !entry) throw new TypeError("v2 invocation requires a matching profile");
      return assessInvocation(
        context,
        entry.profile,
        revision,
        entry.tools(context.toolName),
        entry.published.has(context.toolName),
        entry.roles.get(context.toolName) ?? [],
        (call, bindingId) =>
          evaluateRules(
            { profileId: context.profileId, call, bindingId, approvalHookAvailable: true },
            entry.rules,
            entry.index
          )
      );
    },
    policy,
    evaluate(input) {
      if (v2) throw new TypeError("v2 requires evaluateInvocation");
      const profile = profiles.get(input.profileId);
      if (!profile) return deny("profile not found", undefined, "policy.profile_not_found");
      return evaluateProfile(input, profile.rules, profile.tools(input.call.toolName), profile.index);
    },
    toolSettings(profileId, name) {
      return profiles.get(profileId)?.tools(name);
    },
    covers(profileId, name, capabilities) {
      if (v2) throw new TypeError("v2 requires evaluateDiscovery");
      return profiles.get(profileId)?.index.covers(name, capabilities) ?? false;
    }
  };
  return Object.freeze(compiled);
}

function evaluateProfile(
  input: CallInput,
  rules: readonly PolicyRule[],
  settings: ToolSettings,
  index?: ReturnType<typeof indexRules>
): PolicyDecision {
  const { policy, mode, sha256 } = settings;
  const changed = mode && (!sha256 || sha256 !== input.descriptorHash);
  if (changed && mode === "deny") return deny("tool definition not trusted", undefined, "tool.definition_changed");
  if (policy?.arguments && !policy.arguments.every((rule) => matchesArgument(input.toolArguments, rule)))
    return deny("tool argument constraint failed", undefined, "tool.arguments_invalid");
  const mapped = policy?.capabilities;
  const decision = evaluateRules(
    mapped ? { ...input, call: { ...input.call, capabilities: [...input.call.capabilities, ...mapped] } } : input,
    rules,
    index
  );
  if (changed && mode === "review" && decision.action !== "deny") {
    if (!input.approvalHookAvailable) return deny("tool change requires review", undefined, "tool.definition_changed");
    return {
      ...decision,
      action: "approval_required",
      evidence: [...decision.evidence, { code: "tool.definition_changed", reason: "tool change requires review" }]
    };
  }
  return decision;
}

function evaluateRules(
  options: CallInput,
  rules: readonly PolicyRule[],
  index?: ReturnType<typeof indexRules>
): PolicyDecision {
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
    evaluateCapability(rules, options.call, capability, options.approvalHookAvailable, index, options.bindingId)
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

const precedence = Object.freeze(["deny", "approval_required", "allow"] as const);
function evaluateCapability(
  rules: readonly PolicyRule[],
  call: NormalizedToolCall,
  capability: Capability,
  approvalHookAvailable: boolean | undefined,
  index?: ReturnType<typeof indexRules>,
  bindingId?: string
): PolicyDecision {
  const capabilityCall: NormalizedToolCall = { ...call, capabilities: [capability] };
  for (const action of precedence) {
    const rule = index
      ? index.actions[action].find(
          call.toolName,
          capability,
          (candidate) => ruleMatches(candidate, capabilityCall),
          bindingId
        )
      : rules.find((candidate) => candidate.action === action && ruleMatches(candidate, capabilityCall));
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

function ruleMatches(rule: PolicyRule, call: NormalizedToolCall, misses?: RuleCondition[]): boolean {
  const toolMatches = !rule.tools || rule.tools.includes(call.toolName);
  const capabilityMatches =
    !rule.capabilities || call.capabilities.every((capability) => rule.capabilities?.includes(capability));
  const methodMatches = !rule.methods || rule.methods.includes(call.method);
  const pathMatches = matcherMatches("path", rule, call);
  const commandMatches = matcherMatches("command", rule, call);
  const networkMatches = matcherMatches("network", rule, call);
  const secretMatches = matcherMatches("secret", rule, call);
  if (misses) {
    if (!toolMatches) misses.push("tool");
    if (!capabilityMatches) misses.push("capability");
    if (!methodMatches) misses.push("method");
    if (!pathMatches) misses.push("path");
    if (!commandMatches) misses.push("command");
    if (!networkMatches) misses.push("network");
    if (!secretMatches) misses.push("secret");
  }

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

/** @public */
export type RuleCondition = "binding" | "tool" | "capability" | "method" | RoleBinding["kind"];
/** @public */
export interface RuleExplanation {
  readonly ruleId: string;
  readonly action: PolicyRule["action"];
  readonly position: number;
  readonly status: "selected" | "mismatch" | "lower_priority" | "later_rule";
  readonly mismatches: readonly RuleCondition[];
}
/** @public */
export interface InvocationExplanation {
  readonly precedence: readonly PolicyRule["action"][];
  readonly roles: readonly (RoleEvaluation & {
    readonly rules: readonly RuleExplanation[];
    readonly omitted: number;
  })[];
}

/** @public */
export function roleMatcherConflicts(rule: PolicyRule, kind: RoleBinding["kind"]): readonly RoleBinding["kind"][] {
  const fields = { path: rule.paths, command: rule.commands, network: rule.networks, secret: rule.secrets };
  return (["path", "command", "network", "secret"] as const).filter(
    (key) => !factMatcherMatches(rule.action, key === kind, Boolean(fields[key]), () => true)
  );
}

// Explain an already evaluated invocation without emitting its argument facts.
/** @public */
export function explainInvocation(compiled: CompiledPolicy, result: InvocationResult): InvocationExplanation {
  const { decision, call } = result;
  const profile = compiled.policy.profiles.find((p) => p.id === decision.profileId);
  if (
    compiled.policy.schemaVersion !== "msp.policy.v2" ||
    !profile ||
    profile.serverId !== decision.serverId ||
    decision.policyRevision !== compiled.revision
  )
    throw new TypeError("explanation requires the original policy revision");
  const roles = decision.evaluations.map((role) => {
    const rules: RuleExplanation[] = [];
    if (!role.ruleId && role.code !== "policy.default_deny") return { ...role, rules, omitted: 0 };
    const binding = profile.bindings?.find((b) => b.id === role.bindingId);
    const unit = {
      ...call,
      capabilities: [role.capability],
      argumentFacts: binding
        ? call.argumentFacts.filter((f) => f.pointer === binding.pointer && f.kind === binding.kind)
        : []
    };
    const relevant = (rule: PolicyRule) =>
      (!rule.bindingId || rule.bindingId === role.bindingId) &&
      (!rule.tools || rule.tools.includes(unit.toolName)) &&
      (!rule.capabilities || rule.capabilities.includes(role.capability));
    for (const preferred of [true, false]) {
      if (rules.length === 16) break;
      for (const [i, rule] of profile.rules.entries()) {
        if (relevant(rule) !== preferred) continue;
        if (rules.length === 16) break;
        const mismatches: RuleCondition[] = [];
        if (rule.bindingId && rule.bindingId !== role.bindingId) mismatches.push("binding");
        ruleMatches(rule, unit, mismatches);
        rules.push({
          ruleId: rule.id,
          action: rule.action,
          position: i + 1,
          mismatches,
          status:
            rule.id === role.ruleId
              ? "selected"
              : mismatches.length
                ? "mismatch"
                : rule.action === role.action
                  ? "later_rule"
                  : "lower_priority"
        });
      }
    }
    if (role.ruleId && !rules.some((r) => r.status === "selected")) {
      const i = profile.rules.findIndex((r) => r.id === role.ruleId);
      if (i >= 0)
        rules.splice(15, 1, {
          ruleId: role.ruleId,
          action: role.action,
          position: i + 1,
          mismatches: [],
          status: "selected"
        });
    }
    rules.sort((a, b) => a.position - b.position);
    return { ...role, rules, omitted: profile.rules.length - rules.length };
  });
  return { precedence, roles };
}
