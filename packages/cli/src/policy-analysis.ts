import { roleMatcherConflicts } from "@0disoft/mcp-security-proxy-core";
import type { RoleBinding, PolicyDocument, PolicyRule, ServerProfile } from "@0disoft/mcp-security-proxy-contracts";

export interface Finding {
  readonly code: string;
  readonly bindingId?: string;
  readonly beforeBindingId?: string;
  readonly afterBindingId?: string;
  readonly tool?: string;
  readonly fields?: readonly string[];
  readonly condition?: string;
  readonly addedCapabilities?: readonly string[];
  readonly removedCapabilities?: readonly string[];
  readonly beforeCapability?: RoleBinding["capability"];
  readonly afterCapability?: RoleBinding["capability"];
  readonly profile?: string;
  readonly ruleId?: string;
  readonly relatedRuleId?: string;
  readonly beforeAction?: PolicyRule["action"];
  readonly afterAction?: PolicyRule["action"];
  readonly method?: string;
  readonly risk?: "possible_expansion" | "review" | "restricted";
}

// The policy parser normalizes object keys. Selector ordering does not affect matching,
// but matcher arrays such as command argv must preserve their original ordering.
function selector(rule: PolicyRule) {
  return JSON.stringify({
    bindingId: rule.bindingId,
    tools: rule.tools?.toSorted(),
    capabilities: rule.capabilities?.toSorted(),
    methods: rule.methods?.toSorted(),
    paths: rule.paths,
    commands: rule.commands,
    networks: rule.networks,
    secrets: rule.secrets
  });
}

// A deny without argument matchers accepts any fact set. Only report full coverage
// when a single deny covers every selected tool and capability.
function coversAllCalls(deny: PolicyRule, rule: PolicyRule) {
  if (deny.bindingId && deny.bindingId !== rule.bindingId) return false;
  if (deny.methods && !deny.methods.includes("tools/call")) return false;
  if (deny.tools && !rule.tools?.every((tool) => deny.tools?.includes(tool))) return false;
  if (deny.capabilities && !rule.capabilities?.every((capability) => deny.capabilities?.includes(capability)))
    return false;
  return true;
}

function lintRoles(p: ServerProfile, approvalHook: boolean, methods: readonly string[], out: Finding[]) {
  const profile = p.id;
  const published = new Set(p.discovery);
  const bindings = byId(p.bindings ?? []);
  const roles = [...bindings.values()];
  const canCall = methods.includes("tools/list") && methods.includes("tools/call");
  const pinned = new Set(p.toolTrust?.baseline.tools.map((t) => t.name));
  const visible = (tool: string) => published.has(tool) && (p.toolTrust?.mode !== "deny" || pinned.has(tool));
  for (const b of bindings.values()) {
    if (!visible(b.tool)) out.push({ code: "unpublished_binding", profile, bindingId: b.id, tool: b.tool });
  }
  let needsApproval = p.toolTrust?.mode === "review" && published.size > 0;
  for (const rule of p.rules) {
    const binding = rule.bindingId ? bindings.get(rule.bindingId) : undefined;
    const base = { profile, ruleId: rule.id, ...(binding ? { bindingId: binding.id } : {}) };
    const conflicts = binding ? roleMatcherConflicts(rule, binding.kind) : [];
    if (conflicts.length) out.push({ ...base, code: "role_matcher_conflict", fields: conflicts });
    const hasMatchers = rule.paths || rule.commands || rule.networks || rule.secrets;
    let condition: string | undefined;
    if (!canCall) condition = "method_disabled";
    else if (!published.size || (binding ? !visible(binding.tool) : rule.tools && !rule.tools.some(visible)))
      condition = "not_published";
    else if (conflicts.length) condition = "role_matcher";
    else if (
      hasMatchers &&
      !binding &&
      !roles.some(
        (b) =>
          visible(b.tool) &&
          (!rule.tools || rule.tools.includes(b.tool)) &&
          (!rule.capabilities || rule.capabilities.includes(b.capability)) &&
          !roleMatcherConflicts(rule, b.kind).length
      )
    )
      condition = "no_matching_role";
    if (condition) out.push({ ...base, code: "unreachable_rule", condition });
    else if (rule.action === "approval_required") needsApproval = true;
  }
  if (needsApproval && !approvalHook) out.push({ profile, code: "approval_hook_unconfirmed", risk: "review" });
}
export function lintProfiles(
  profiles: readonly ServerProfile[],
  approvalHook: boolean,
  methods: readonly string[]
): Finding[] {
  const findings: Finding[] = [];
  for (const profile of profiles) {
    if (profile.discovery) lintRoles(profile, approvalHook, methods, findings);
    const denies = profile.rules.filter(
      (r) => r.action === "deny" && !r.paths && !r.commands && !r.networks && !r.secrets
    );
    const groups = new Map<string, Map<PolicyRule["action"], string>>();
    for (const rule of profile.rules) {
      const key = selector(rule);
      const actions = groups.get(key) ?? new Map<PolicyRule["action"], string>();
      groups.set(key, actions);
      const first = actions.get(rule.action);
      if (first !== undefined) {
        findings.push({ code: "duplicate_rule", profile: profile.id, ruleId: rule.id, relatedRuleId: first });
      } else actions.set(rule.action, rule.id);
      if (rule.capabilities?.length === 1 && rule.capabilities[0] === "unknown" && rule.action !== "deny") {
        findings.push({ code: "unknown_capability_denied", profile: profile.id, ruleId: rule.id });
      }
    }
    for (const rule of profile.rules) {
      if (rule.action === "deny" || groups.get(selector(rule))?.has("deny")) continue;
      const match = denies.find((deny) => coversAllCalls(deny, rule));
      if (match)
        findings.push({ profile: profile.id, ruleId: rule.id, relatedRuleId: match.id, code: "covered_by_deny" });
    }
    for (const actions of groups.values()) {
      const highest = actions.get("deny") ?? actions.get("approval_required");
      if (!highest) continue;
      for (const id of actions.values()) {
        if (id !== highest)
          findings.push({ code: "conflicting_actions", profile: profile.id, ruleId: id, relatedRuleId: highest });
      }
    }
  }
  return findings;
}

function byId<T extends { id: string }>(values: readonly T[]) {
  return new Map(values.map((value) => [value.id, value]));
}
const trust = (p: ServerProfile) =>
  p.toolTrust && {
    mode: p.toolTrust.mode,
    baseline: p.toolTrust.baseline.tools.toSorted((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0))
  };
const policies = (p: ServerProfile) =>
  new Map(p.toolPolicies?.map((t) => [t.name, { ...t, capabilities: t.capabilities?.toSorted() }]));
function compareProfile(before: ServerProfile, after: ServerProfile, changes: Finding[]) {
  const profile = before.id;
  if (before.serverId !== after.serverId) changes.push({ profile, code: "serverId_changed", risk: "review" });
  const previousTools = new Set(before.discovery),
    nextTools = new Set(after.discovery);
  for (const tool of previousTools)
    if (!nextTools.has(tool)) changes.push({ profile, tool, code: "tool_unpublished", risk: "restricted" });
  for (const tool of nextTools)
    if (!previousTools.has(tool)) changes.push({ profile, tool, code: "tool_published", risk: "possible_expansion" });
  const oldRoles = byId(before.bindings ?? []),
    newRoles = byId(after.bindings ?? []);
  for (const bindingId of new Set([...oldRoles.keys(), ...newRoles.keys()])) {
    const old = oldRoles.get(bindingId),
      current = newRoles.get(bindingId);
    if (old && current) {
      const fields = (["tool", "kind", "pointer", "capability"] as const).filter((k) => old[k] !== current[k]);
      if (fields.length)
        changes.push({
          profile,
          bindingId,
          tool: current.tool,
          code: "binding_changed",
          fields,
          beforeCapability: old.capability,
          afterCapability: current.capability,
          risk: "possible_expansion"
        });
    } else if (old)
      changes.push({
        profile,
        bindingId,
        tool: old.tool,
        code: "binding_removed",
        beforeCapability: old.capability,
        risk: "review"
      });
    else if (current)
      changes.push({
        profile,
        bindingId,
        tool: current.tool,
        code: "binding_added",
        afterCapability: current.capability,
        risk: "review"
      });
  }
  if (JSON.stringify(trust(before)) !== JSON.stringify(trust(after))) {
    changes.push({ profile, code: "trust_changed", risk: "possible_expansion" });
    if (
      before.toolTrust?.mode !== after.toolTrust?.mode &&
      (before.toolTrust?.mode === "review" || after.toolTrust?.mode === "review")
    )
      changes.push({
        profile,
        code: after.toolTrust?.mode === "review" ? "definition_approval_added" : "definition_approval_removed",
        risk: "review"
      });
  }
  const left = policies(before),
    right = policies(after);
  for (const tool of new Set([...left.keys(), ...right.keys()])) {
    const fields = (["capabilities", "arguments", "result"] as const).filter(
      (k) => JSON.stringify(left.get(tool)?.[k]) !== JSON.stringify(right.get(tool)?.[k])
    );
    if (fields.length) {
      const beforeCaps = new Set(left.get(tool)?.capabilities);
      const afterCaps = new Set(right.get(tool)?.capabilities);
      changes.push({
        profile,
        tool,
        fields,
        code: "tool_policy_changed",
        risk: "possible_expansion",
        ...(fields.includes("capabilities")
          ? {
              addedCapabilities: [...afterCaps].filter((c) => !beforeCaps.has(c)),
              removedCapabilities: [...beforeCaps].filter((c) => !afterCaps.has(c))
            }
          : {})
      });
    }
  }
  if (JSON.stringify(before.audit) !== JSON.stringify(after.audit)) {
    changes.push({
      profile,
      code:
        before.audit.onFailure === "fail_closed" && after.audit.onFailure === "warn_and_continue"
          ? "audit_weakened"
          : "audit_changed",
      risk: "review"
    });
  }
  const previous = byId(before.rules),
    next = byId(after.rules);
  const retainedBefore = before.rules.filter((r) => next.has(r.id)).map((r) => r.id);
  const retainedAfter = after.rules.filter((r) => previous.has(r.id)).map((r) => r.id);
  if (JSON.stringify(retainedBefore) !== JSON.stringify(retainedAfter))
    changes.push({ profile, code: "rule_order_changed", risk: "review" });
  for (const ruleId of new Set([...previous.keys(), ...next.keys()])) {
    const old = previous.get(ruleId),
      current = next.get(ruleId);
    const role = current?.bindingId ?? old?.bindingId;
    const identity = {
      profile,
      ruleId,
      ...(role ? { bindingId: role } : {}),
      ...(old && current && old.bindingId !== current.bindingId
        ? { beforeBindingId: old.bindingId ?? "*", afterBindingId: current.bindingId ?? "*" }
        : {})
    };
    if (!old && current) {
      changes.push({
        ...identity,
        code: current.action === "approval_required" ? "approval_added" : "rule_added",
        afterAction: current.action,
        risk: current.action === "deny" ? "restricted" : "possible_expansion"
      });
    } else if (old && !current) {
      changes.push({
        ...identity,
        beforeAction: old.action,
        code: old.action === "approval_required" ? "approval_removed" : "rule_removed",
        risk: old.action === "allow" ? "restricted" : "possible_expansion"
      });
    } else if (old && current) {
      const changed = selector(old) !== selector(current);
      if (changed || old.action !== current.action) {
        const approvalRemoved = old.action === "approval_required" && current.action !== "approval_required";
        const approvalAdded = old.action !== "approval_required" && current.action === "approval_required";
        const risk =
          changed || old.action === "deny" || (approvalRemoved && current.action === "allow")
            ? "possible_expansion"
            : "restricted";
        changes.push({
          ...identity,
          beforeAction: old.action,
          afterAction: current.action,
          code: approvalRemoved
            ? "approval_removed"
            : approvalAdded
              ? "approval_added"
              : changed
                ? "rule_scope_changed"
                : "rule_action_changed",
          risk
        });
      }
    }
  }
}

export function diffPolicies(before: PolicyDocument, after: PolicyDocument): Finding[] {
  const changes: Finding[] = [];
  const previous = byId(before.profiles),
    next = byId(after.profiles);
  for (const profile of new Set([...previous.keys(), ...next.keys()])) {
    const old = previous.get(profile),
      current = next.get(profile);
    if (old && current) compareProfile(old, current, changes);
    else
      changes.push({
        profile,
        code: old ? "profile_removed" : "profile_added",
        risk: old ? "restricted" : "possible_expansion"
      });
  }
  const oldMethods = before.methodPolicy.allowedMethods,
    newMethods = after.methodPolicy.allowedMethods;
  for (const method of newMethods) {
    if (!oldMethods.includes(method)) changes.push({ code: "method_added", method, risk: "possible_expansion" });
  }
  for (const method of oldMethods) {
    if (!newMethods.includes(method)) changes.push({ code: "method_removed", method, risk: "restricted" });
  }
  if (JSON.stringify(before.redaction) !== JSON.stringify(after.redaction))
    changes.push({ code: "redaction_changed", risk: "review" });
  return changes;
}
