import {
  validateVerificationSuite,
  type VerificationCase,
  type PolicyChange,
  type ResultOutcome,
  type PolicyDocument,
  type PolicyAction,
  type DecisionReasonCode
} from "@0disoft/mcp-security-proxy-contracts";
import { fingerprintPolicy, compareInvocationOutcomes, type InvocationImpact } from "@0disoft/mcp-security-proxy-core";
import { createPolicyReplay, type PolicyReplay } from "./replay.js";
import type { ServerLimits } from "./fleet.js";

/** @public */
export class VerificationError extends Error {
  constructor(
    readonly kind: "input" | "policy",
    message: string
  ) {
    super(message);
    this.name = "VerificationError";
  }
}

/** @public */
export interface VerificationOptions {
  readonly summary?: boolean;
  readonly targets: readonly VerificationTarget[];
  readonly baseline?: readonly VerificationTarget[];
  readonly failOnExpansion?: boolean;
  readonly requireCoverage?: boolean;
}
/** @public */
export interface VerificationReport {
  readonly ok: boolean;
  readonly failed: number;
  readonly expanded: number;
  readonly complete: boolean;
  readonly coverage: readonly {
    readonly serverId: string;
    readonly profileId: string;
    readonly revision: string;
    readonly beforeRevision: string | undefined;
    readonly cases: number;
    readonly unseenTools: number;
    readonly unseenBindings: readonly string[];
  }[];
  readonly rows: readonly {
    readonly id: string;
    readonly serverId: string;
    readonly actual: {
      readonly result?: ResultOutcome;
      readonly visible: boolean;
      readonly action: PolicyAction;
      readonly approvals: readonly string[];
      readonly codes: readonly DecisionReasonCode[];
      readonly rules: readonly string[];
    };
    readonly mismatches: readonly string[];
    readonly impact?: InvocationImpact;
  }[];
}

/** @public */
export interface VerificationTarget {
  readonly policy: PolicyDocument;
  readonly profileId: string;
  readonly limits?: Pick<ServerLimits, "maxFrameBytes" | "maxJsonDepth">;
}
function prepare(target: VerificationTarget) {
  const { policy, profileId, limits } = target;
  const profile = policy.profiles.find((p) => p.id === profileId);
  if (policy.schemaVersion !== "msp.policy.v2" || !profile?.serverId)
    throw new VerificationError("policy", "verification requires a v2 profile");
  let replay: PolicyReplay;
  try {
    replay = createPolicyReplay({
      policy,
      profileId,
      approvalHookAvailable: true,
      ...(limits ? { maxFrameBytes: limits.maxFrameBytes, maxJsonDepth: limits.maxJsonDepth } : {})
    });
  } catch {
    throw new VerificationError("policy", "invalid verification target");
  }
  return {
    serverId: profile.serverId,
    profileId,
    replay,
    seen: 0,
    tools: new Set(profile.discovery),
    bindings: new Set(profile.bindings?.map((b) => b.id))
  };
}

function evaluate(replay: PolicyReplay, sample: VerificationCase, withResponse = false) {
  try {
    const outcome = replay.evaluate(
      sample.tools,
      sample.request,
      withResponse && sample.response
        ? { response: sample.response, ...(sample.approval ? { approval: sample.approval } : {}) }
        : undefined
    );
    if (outcome.decision.evidence.some((e) => e.code.startsWith("jsonrpc."))) throw new Error();
    return outcome;
  } catch {
    throw new VerificationError("input", "cannot replay case " + sample.id);
  }
}
function same(a: readonly string[], b: readonly string[]) {
  return a.length === b.length && a.every((v) => b.includes(v));
}

function prepareTargets(targets: readonly VerificationTarget[]) {
  if (!targets.length) throw new VerificationError("policy", "expected at least one target");
  const entries = targets.map(prepare);
  const byServer = new Map(entries.map((t) => [t.serverId, t]));
  if (byServer.size !== entries.length) throw new VerificationError("policy", "duplicate server identity");
  return byServer;
}
/** @public */
export function verifyPolicySuite(suite: unknown, options: VerificationOptions): VerificationReport {
  const parsed = validateVerificationSuite(suite);
  if (!parsed.ok) throw new VerificationError("input", parsed.errors.join("; "));
  const cases = parsed.value;
  return verifyCases(cases, options);
}
/** @public */
export function verifyPolicyChange(
  previous: PolicyDocument,
  candidate: VerificationTarget,
  cases: unknown
): PolicyChange {
  const previousRevision = fingerprintPolicy(previous);
  const candidateRevision = fingerprintPolicy(candidate.policy);
  let verification: PolicyChange["verification"] = "verification_failed";
  try {
    const report = verifyPolicySuite(cases, {
      targets: [candidate],
      baseline: [{ ...candidate, policy: previous }],
      summary: true,
      failOnExpansion: true
    });
    const target = report.coverage[0];
    if (target?.cases && target.revision === candidateRevision && target.beforeRevision === previousRevision) {
      if (report.expanded) verification = "access_expanded";
      else if (report.ok) verification = "passed";
    }
  } catch (error) {
    if (!(error instanceof VerificationError)) throw error;
  }
  return { previousRevision, candidateRevision, verification };
}
/** @public */
export const MAX_STREAM_CASES = 65536;
/** @public */
export function verifyPolicyStream(records: Iterable<unknown>, options: VerificationOptions): VerificationReport {
  function* validated() {
    const ids = new Set<string>();
    for (const record of records) {
      if (ids.size >= MAX_STREAM_CASES) throw new VerificationError("input", "too many verification records");
      const parsed = validateVerificationSuite([record]);
      if (!parsed.ok) throw new VerificationError("input", "invalid verification record " + (ids.size + 1));
      const sample = parsed.value[0]!;
      if (ids.has(sample.id)) throw new VerificationError("input", "duplicate verification case ID");
      ids.add(sample.id);
      yield sample;
    }
    if (!ids.size) throw new VerificationError("input", "empty verification stream");
  }
  return verifyCases(validated(), options);
}
function verifyCases(cases: Iterable<VerificationCase>, options: VerificationOptions): VerificationReport {
  const { targets, baseline, failOnExpansion = false, requireCoverage = false } = options;
  if (failOnExpansion && !baseline) throw new VerificationError("input", "expansion gate requires a baseline");
  const current = prepareTargets(targets);
  const previous = baseline ? prepareTargets(baseline) : undefined;
  if (
    previous &&
    (previous.size !== current.size ||
      [...current.values()].some((t) => previous.get(t.serverId)?.profileId !== t.profileId))
  )
    throw new VerificationError("policy", "expected matching server and profile identities");
  const rows: VerificationReport["rows"][number][] = [];
  let failed = 0,
    expanded = 0;
  for (const sample of cases) {
    const { id, serverId, expect } = sample;
    const target = current.get(serverId);
    if (!target) throw new VerificationError("policy", "unknown server for case " + id);
    const result = evaluate(target.replay, sample, true);
    const { decision, visible } = result;
    const roles = decision.schemaVersion === "msp.decision.v2" ? decision.evaluations : [];
    target.seen++;
    if (visible) target.tools.delete(sample.request.params.name);
    for (const role of roles) target.bindings.delete(role.bindingId);
    const actual = {
      ...(result.result ? { result: result.result } : {}),
      visible,
      action: decision.action,
      approvals:
        decision.action === "approval_required"
          ? roles.filter((r) => r.action === "approval_required").map((r) => r.bindingId)
          : [],
      codes: [...new Set(decision.evidence.map((e) => e.code))],
      rules: [...new Set(decision.evidence.flatMap((e) => (e.ruleId ? [e.ruleId] : [])))]
    };
    const mismatches: string[] = [];
    if (expect.result) {
      if (expect.result.status !== result.result?.status) mismatches.push("result.status");
      if (expect.result.masked !== result.result?.masked) mismatches.push("result.masked");
    }
    if (visible !== expect.visible) mismatches.push("visible");
    if (actual.action !== expect.action) mismatches.push("action");
    for (const key of ["approvals", "codes", "rules"] as const) {
      const expected = expect[key];
      if (expected && !same(expected, actual[key])) mismatches.push(key);
    }
    const old = previous?.get(serverId);
    const impact = old ? compareInvocationOutcomes(evaluate(old.replay, sample), result) : undefined;
    if (impact?.expanded && failOnExpansion) mismatches.push("expansion");
    if (mismatches.length) failed++;
    if (impact?.expanded) expanded++;
    if (!options.summary) rows.push({ id, serverId, actual, mismatches, ...(impact ? { impact } : {}) });
  }
  const coverage = [...current.values()].map((t) => ({
    serverId: t.serverId,
    profileId: t.profileId,
    revision: t.replay.revision,
    beforeRevision: previous?.get(t.serverId)?.replay.revision,
    cases: t.seen,
    unseenTools: t.tools.size,
    unseenBindings: [...t.bindings]
  }));
  const complete = coverage.every((c) => c.cases > 0 && !c.unseenTools && !c.unseenBindings.length);
  const ok = !failed && (!requireCoverage || complete);
  return { ok, failed, expanded, complete, coverage, rows };
}
