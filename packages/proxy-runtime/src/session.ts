import type {
  AuditEvent,
  NormalizedToolCall,
  PolicyDecision,
  PolicyDocument
} from "@0disoft/mcp-security-proxy-contracts";
import type { AuditCorrelator } from "./audit-correlation.js";
import { SessionEngine } from "./session-engine.js";

/** @public */
export interface ProxySessionOptions {
  readonly auditCompletion?: boolean;
  readonly policy: PolicyDocument;
  readonly profileId: string;
  /** Offline replay only. Report pending approval without forwarding or replying. */
  readonly previewApprovals?: boolean;
  readonly approvalHookAvailable?: boolean;
  readonly approvalTimeoutMs?: number;
  readonly maxFrameBytes?: number;
  readonly maxJsonDepth?: number;
  readonly maxPendingRequests?: number;
  readonly pendingRequestTtlMs?: number;
  readonly auditCorrelator?: AuditCorrelator;
}

/** @public */
export interface ApprovalRequest {
  readonly definitionChanged?: boolean;
  readonly approvalId: string;
  readonly profileId: string;
  readonly call: NormalizedToolCall;
  readonly decision: PolicyDecision;
  readonly signal: AbortSignal;
}

/** @public */
export interface ApprovalResult {
  readonly approved: boolean;
  readonly reason?: string;
}

/** @public */
export interface ApprovalResultV2 {
  readonly approvalId: string;
  readonly invocationId: string;
  readonly policyRevision: string;
  readonly resolutions: readonly { readonly requirementId: string; readonly outcome: "approve" | "reject" }[];
}
/** @public */
export type ApprovalResponse = ApprovalResult | ApprovalResultV2;
/** @public */
export type ApprovalHook = (request: ApprovalRequest) => ApprovalResponse | Promise<ApprovalResponse>;

/** @public */
export function resolveRequirements(request: ApprovalRequest, approved: boolean): ApprovalResponse {
  const { decision, approvalId } = request;
  if (decision.schemaVersion === "msp.decision.v1") return { approved };
  return {
    approvalId,
    invocationId: decision.invocationId,
    policyRevision: decision.policyRevision,
    resolutions: decision.evaluations
      .filter((e) => e.action === "approval_required")
      .map((e) => ({ requirementId: e.bindingId, outcome: approved ? "approve" : "reject" }))
  };
}
/** @public */
export function adaptSingleApproval(
  hook: (request: ApprovalRequest) => ApprovalResult | Promise<ApprovalResult>
): ApprovalHook {
  return async (request) => {
    if (
      request.decision.schemaVersion === "msp.decision.v2" &&
      request.decision.evaluations.filter((e) => e.action === "approval_required").length !== 1
    )
      throw new TypeError("single approval adapter requires one requirement");
    return resolveRequirements(request, (await hook(request)).approved === true);
  };
}

/** @public */
export interface ProxyFrameResult {
  readonly forwardLine?: string;
  readonly responseLine?: string;
  readonly auditEvents: readonly AuditEvent[];
}

/** @public */
export class ProxySession {
  private readonly engine: SessionEngine;

  constructor(options: ProxySessionOptions) {
    this.engine = new SessionEngine(options);
  }

  replacePolicy(policy: PolicyDocument): number {
    return this.preparePolicyReplacement(policy)();
  }

  preparePolicyReplacement(policy: PolicyDocument): () => number {
    return this.engine.preparePolicyReplacement(policy);
  }

  handleClientLine(line: string): ProxyFrameResult {
    return this.engine.handleClientLine(line);
  }

  async handleClientLineWithApproval(line: string, approvalHook: ApprovalHook): Promise<ProxyFrameResult> {
    const frame = this.engine.beginClientLine(line, approvalHook);
    if (!("ready" in frame)) return frame;
    const result = (await frame.ready)();
    return { ...result, auditEvents: [...frame.auditEvents, ...result.auditEvents] };
  }

  handleServerLine(line: string): ProxyFrameResult {
    return this.engine.handleServerLine(line);
  }
}

/** @public */
export function createProxySession(options: ProxySessionOptions): ProxySession {
  return new ProxySession(options);
}

/** @public */
export interface ApprovalDisplay {
  readonly approvalId: string;
  readonly profileId: string;
  readonly serverId?: string;
  readonly revision?: string;
  readonly tool: string;
  readonly definitionChanged: boolean | null;
  readonly capabilities: readonly string[];
  readonly facts: readonly { kind: string; count: number }[];
  readonly reasons: readonly { code: string; ruleId?: string; bindingId?: string; capability?: string }[];
}
function displayLabel(value: string) {
  if (!/^[a-zA-Z0-9_.:-]{1,128}$/u.test(value)) throw new Error("unsafe approval label");
  return value;
}
/** @public */
export function createApprovalDisplay(request: ApprovalRequest): ApprovalDisplay {
  const { call, decision } = request;
  const facts = new Map<string, number>();
  for (const fact of call.argumentFacts) facts.set(displayLabel(fact.kind), (facts.get(fact.kind) ?? 0) + 1);
  const identity =
    decision.schemaVersion === "msp.decision.v2"
      ? { serverId: displayLabel(decision.serverId), revision: displayLabel(decision.policyRevision).slice(0, 12) }
      : {};
  const reasons =
    decision.schemaVersion === "msp.decision.v2"
      ? decision.evaluations
          .filter((e) => e.action === "approval_required")
          .map((e) => ({
            bindingId: e.bindingId.startsWith("@")
              ? "@" + displayLabel(e.bindingId.slice(1))
              : displayLabel(e.bindingId),
            capability: displayLabel(e.capability),
            code: displayLabel(e.code),
            ...(e.ruleId ? { ruleId: displayLabel(e.ruleId) } : {})
          }))
      : decision.evidence.map((e) => ({
          code: displayLabel(e.code),
          ...(e.ruleId ? { ruleId: displayLabel(e.ruleId) } : {})
        }));
  return {
    approvalId: displayLabel(request.approvalId),
    profileId: displayLabel(request.profileId),
    ...identity,
    tool: displayLabel(call.toolName),
    definitionChanged: decision.evidence.some((e) => e.code === "tool.definition_changed")
      ? true
      : (request.definitionChanged ?? null),
    capabilities: call.capabilities.map(displayLabel),
    facts: [...facts].map(([kind, count]) => ({ kind, count })),
    reasons
  };
}
