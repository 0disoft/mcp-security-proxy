import type { ArgumentFact, SecretRule } from "@0disoft/mcp-security-proxy-contracts";

export function secretRuleMatches(rule: SecretRule, facts: readonly ArgumentFact[], mode: "allow" | "deny"): boolean {
  const secretFacts = facts.filter(
    (fact): fact is Extract<ArgumentFact, { readonly kind: "secret" }> => fact.kind === "secret"
  );
  const labels = new Set(rule.labels.map((label) => normalizeSecretLabel(label)));
  const factMatches = (fact: Extract<ArgumentFact, { readonly kind: "secret" }>): boolean =>
    labels.has(normalizeSecretLabel(fact.label));

  return mode === "deny" ? secretFacts.some(factMatches) : secretFacts.every(factMatches);
}

function normalizeSecretLabel(value: string): string {
  return value.trim().toLowerCase();
}
