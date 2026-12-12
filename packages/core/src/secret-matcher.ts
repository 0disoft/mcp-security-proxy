import type { ArgumentFact, SecretRule } from "@0disoft/mcp-security-proxy-contracts";

const labelsByPolicy = new WeakMap<readonly string[], ReadonlySet<string>>();

/** @public */
export function secretRuleMatches(rule: SecretRule, facts: readonly ArgumentFact[], mode: "allow" | "deny"): boolean {
  const secretFacts = facts.filter(
    (fact): fact is Extract<ArgumentFact, { readonly kind: "secret" }> => fact.kind === "secret"
  );
  let labels = labelsByPolicy.get(rule.labels);
  if (!labels) {
    labels = new Set(rule.labels.map(normalizeSecretLabel));
    if (Object.isFrozen(rule.labels)) labelsByPolicy.set(rule.labels, labels);
  }
  const factMatches = (fact: Extract<ArgumentFact, { readonly kind: "secret" }>): boolean =>
    labels.has(normalizeSecretLabel(fact.label));

  return mode === "deny" ? secretFacts.some(factMatches) : secretFacts.every(factMatches);
}

function normalizeSecretLabel(value: string): string {
  return value.trim().toLowerCase();
}
