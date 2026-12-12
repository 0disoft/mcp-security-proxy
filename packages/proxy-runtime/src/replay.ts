import { explainInvocation, type InvocationExplanation, type CompiledPolicy } from "@0disoft/mcp-security-proxy-core";
import { AuditCorrelator } from "./audit-correlation.js";
import { createHash } from "node:crypto";
import {
  validateDiscoveryCapture,
  isReplayResponse,
  type ReplayResponse,
  type ResultOutcome,
  type PolicyDocument,
  type PolicyDecision
} from "@0disoft/mcp-security-proxy-contracts";
import { createPolicySnapshot, SessionEngine } from "./session-engine.js";
import { isRecord as record } from "./envelope.js";

/** @public */
export interface PolicyReplayOptions {
  readonly explain?: boolean;
  readonly policy: PolicyDocument;
  readonly profileId: string;
  readonly approvalHookAvailable?: boolean;
  readonly maxFrameBytes?: number;
  readonly maxJsonDepth?: number;
}
/** @public */
export interface ReplayResult {
  readonly result?: ResultOutcome;
  readonly explanation?: InvocationExplanation;
  readonly stage: "discovery" | "call";
  readonly visible: boolean;
  readonly decision: PolicyDecision;
}
/** @public */
export interface PolicyReplay {
  readonly revision: string;
  readonly evaluate: (capture: unknown, request: unknown, scenario?: ReplayResponse) => ReplayResult;
}

/** @public */
export function createPolicyReplay(options: PolicyReplayOptions): PolicyReplay {
  const { profileId, approvalHookAvailable = false, maxFrameBytes, maxJsonDepth } = options;
  const compiled = createPolicySnapshot(options.policy, profileId);
  const settings = {
    policy: compiled.policy,
    profileId,
    approvalHookAvailable,
    previewApprovals: approvalHookAvailable,
    ...(maxFrameBytes === undefined ? {} : { maxFrameBytes }),
    ...(maxJsonDepth === undefined ? {} : { maxJsonDepth })
  };
  // A replay instance is scoped to one compiled revision, profile, server and frame budget.
  let last: { hash: string; snapshot: ReturnType<SessionEngine["replaySnapshot"]> } | undefined;
  return Object.freeze({
    revision: compiled.revision,
    evaluate(capture: unknown, request: unknown, scenario?: ReplayResponse): ReplayResult {
      if (!record(request) || request.method !== "tools/call")
        throw new TypeError("expected a tools/call JSON-RPC request");
      if (scenario !== undefined && !isReplayResponse(scenario, request.id))
        throw new TypeError("invalid synthetic response");
      const replay: { approve: boolean; result?: ResultOutcome } = { approve: scenario?.approval === "approve" };
      const name = record(request.params) ? request.params.name : undefined;
      const auditCorrelator = new AuditCorrelator();
      try {
        let explanation: InvocationExplanation | undefined;
        const evaluator: CompiledPolicy = options.explain
          ? {
              ...compiled,
              evaluateInvocation(context) {
                const result = compiled.evaluateInvocation(context);
                explanation = explainInvocation(compiled, result);
                return result;
              }
            }
          : compiled;
        const session = new SessionEngine({ ...settings, auditCorrelator }, evaluator, scenario ? replay : undefined);
        const hash = createHash("sha256")
          .update(JSON.stringify(capture) ?? "")
          .digest("hex");
        if (last?.hash === hash && typeof name === "string") {
          session.restoreReplayTool(last.snapshot, name);
        } else {
          const parsed = validateDiscoveryCapture(capture);
          if (!parsed.ok) throw new TypeError(parsed.errors.join(", "));
          for (const { cursor, response } of parsed.value) {
            const discovery = session.handleClientLine(
              JSON.stringify({
                jsonrpc: "2.0",
                method: "tools/list",
                id: response.id,
                ...(cursor === undefined ? {} : { params: { cursor } })
              })
            );
            if (!discovery.forwardLine) {
              const event = discovery.auditEvents.at(-1);
              if (event?.kind === "method-denied")
                return { stage: "discovery", visible: false, decision: event.decision };
              throw new TypeError("invalid discovery request");
            }
            const filtered = session.handleServerLine(JSON.stringify(response));
            if (!filtered.forwardLine || !Array.isArray(JSON.parse(filtered.forwardLine).result?.tools))
              throw new TypeError("discovery rejected the capture");
          }
          last = { hash, snapshot: session.replaySnapshot() };
        }
        const visible = typeof name === "string" && last.snapshot.tools.has(name);
        const evaluated = session.handleClientLine(JSON.stringify(request));
        const decision = evaluated.auditEvents.at(-1)?.decision;
        if (!decision) throw new TypeError("expected a tool call decision");
        if (scenario && (decision.action === "allow" || (decision.action === "approval_required" && replay.approve))) {
          const frame = session.handleServerLine(JSON.stringify(scenario.response));
          if (
            !frame.forwardLine ||
            frame.auditEvents.some((event) => event.decision.evidence.some((e) => e.code.startsWith("jsonrpc.")))
          )
            throw new TypeError("invalid response frame");
          replay.result ??= { status: "forwarded", masked: 0 };
        }
        return {
          stage: "call",
          visible,
          decision,
          ...(replay.result ? { result: replay.result } : {}),
          ...(explanation ? { explanation } : {})
        };
      } finally {
        auditCorrelator.dispose();
      }
    }
  });
}
