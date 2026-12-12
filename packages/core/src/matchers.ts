import type { ArgumentFact, DecisionEvidence } from "@0disoft/mcp-security-proxy-contracts";
import { isDeniedShellCommand } from "./command-matcher.js";
import { normalizeNetworkValue } from "./network-matcher.js";
import { normalizePathValue } from "./path-matcher.js";

export { commandRuleMatches } from "./command-matcher.js";
export { networkRuleMatches } from "./network-matcher.js";
export { pathRuleMatches } from "./path-matcher.js";
export { secretRuleMatches } from "./secret-matcher.js";

/** @public */
export interface MatcherIssue {
  readonly kind: ArgumentFact["kind"];
  readonly code: NonNullable<DecisionEvidence["code"]>;
  readonly reason: string;
}

/** @public */
export function findBlockingArgumentIssue(facts: readonly ArgumentFact[]): MatcherIssue | undefined {
  for (const fact of facts) {
    if (fact.kind === "path" && !normalizePathValue(fact.value).ok) {
      return { kind: "path", code: "policy.ambiguous_path", reason: "ambiguous path denied by default" };
    }

    if (fact.kind === "command" && isDeniedShellCommand(fact)) {
      return { kind: "command", code: "policy.free_form_shell", reason: "free-form shell command denied by default" };
    }

    if (fact.kind === "network" && !normalizeNetworkValue(fact.value).ok) {
      return {
        kind: "network",
        code: "policy.ambiguous_network",
        reason: "ambiguous network target denied by default"
      };
    }
  }

  return undefined;
}

/** @public */
export function hasFactKind(facts: readonly ArgumentFact[], kind: ArgumentFact["kind"]): boolean {
  return facts.some((fact) => fact.kind === kind);
}
