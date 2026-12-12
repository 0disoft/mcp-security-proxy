import type {
  PolicyDecision,
  DecisionAction,
  DecisionReasonCode,
  RoleEvaluation
} from "@0disoft/mcp-security-proxy-contracts";

/** @public */
export interface ReplayOutcome {
  readonly visible: boolean;
  readonly decision: PolicyDecision;
}

/** @public */
export interface OutcomeSummary {
  readonly visible: boolean;
  readonly action: DecisionAction;
  readonly codes: readonly DecisionReasonCode[];
}

/** @public */
export interface InvocationImpact {
  readonly before: OutcomeSummary;
  readonly after: OutcomeSummary;
  readonly changed: boolean;
  readonly expanded: boolean;
  readonly roles: readonly {
    readonly bindingId: string;
    readonly before?: RoleEvaluation;
    readonly after?: RoleEvaluation;
  }[];
}

function summarize({ visible, decision }: ReplayOutcome): OutcomeSummary {
  return { visible, action: decision.action, codes: decision.evidence.map((e) => e.code) };
}
function roles({ decision }: ReplayOutcome) {
  return new Map(decision.schemaVersion === "msp.decision.v2" ? decision.evaluations.map((e) => [e.bindingId, e]) : []);
}
const level = { deny: 0, approval_required: 1, allow: 2 };

// Callers replay the same capture with the same approval mode on each side.
/** @public */
export function compareInvocationOutcomes(previous: ReplayOutcome, next: ReplayOutcome): InvocationImpact {
  const before = summarize(previous),
    after = summarize(next);
  const left = roles(previous),
    right = roles(next);
  const changes: InvocationImpact["roles"][number][] = [];
  let expanded = (!before.visible && after.visible) || level[after.action] > level[before.action];
  for (const bindingId of new Set([...left.keys(), ...right.keys()])) {
    const a = left.get(bindingId),
      b = right.get(bindingId);
    if (a && b && a.action === b.action && a.capability === b.capability && a.ruleId === b.ruleId && a.code === b.code)
      continue;
    changes.push({ bindingId, ...(a ? { before: a } : {}), ...(b ? { after: b } : {}) });
    if (after.action !== "deny" && a && (b ? level[b.action] > level[a.action] : a.action !== "allow")) expanded = true;
  }
  const changed =
    before.visible !== after.visible ||
    before.action !== after.action ||
    changes.length > 0 ||
    before.codes.length !== after.codes.length ||
    before.codes.some((code, i) => code !== after.codes[i]);
  return { before, after, changed, expanded, roles: changes };
}
