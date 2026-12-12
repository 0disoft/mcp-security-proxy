import { deepFreeze } from "./snapshot.js";
import { randomUUID } from "node:crypto";
import type { NormalizedToolCall, PolicyDecision } from "@0disoft/mcp-security-proxy-contracts";
import type { ApprovalHook, ApprovalRequest, ApprovalResult, ApprovalResponse } from "./session.js";
import { isRecord } from "./envelope.js";
export class ApprovalCoordinator {
  private readonly activeApprovalControllers = new Set<AbortController>();
  constructor(
    private readonly profileId: string,
    private readonly approvalTimeoutMs: number
  ) {}

  cancelAll(reason: Error = new ApprovalPolicyReloaded()) {
    for (const controller of this.activeApprovalControllers) {
      controller.abort(reason);
    }
  }

  async callApprovalHook(
    approvalHook: ApprovalHook,
    call: NormalizedToolCall,
    decision: PolicyDecision,
    definitionChanged?: boolean
  ): Promise<ApprovalResult> {
    const controller = new AbortController();
    const request: ApprovalRequest = Object.freeze({
      approvalId: randomUUID(),
      ...(definitionChanged === undefined ? {} : { definitionChanged }),
      profileId: this.profileId,
      call: deepFreeze(structuredClone(call)),
      decision: deepFreeze(structuredClone(decision)),
      signal: controller.signal
    });
    this.activeApprovalControllers.add(controller);
    try {
      const approval = Promise.resolve().then(() => {
        controller.signal.throwIfAborted();
        return approvalHook(request);
      });
      const result = await withApprovalTimeout(approval, this.approvalTimeoutMs, controller);
      return validateApprovalResponse(request, result);
    } finally {
      this.activeApprovalControllers.delete(controller);
    }
  }
}

async function withApprovalTimeout(
  approval: Promise<ApprovalResponse>,
  timeoutMs: number,
  controller: AbortController
): Promise<ApprovalResponse> {
  let timer: ReturnType<typeof setTimeout> | undefined;
  const approvalPromise = approval;
  approvalPromise.catch(() => undefined);
  let rejectOnAbort: ((error: unknown) => void) | undefined;
  const aborted = new Promise<ApprovalResult>((_resolve, reject) => {
    rejectOnAbort = reject;
  });
  const onAbort = (): void => {
    rejectOnAbort?.(
      controller.signal.reason instanceof Error ? controller.signal.reason : new ApprovalPolicyReloaded()
    );
  };
  controller.signal.addEventListener("abort", onAbort, { once: true });
  try {
    timer = setTimeout(() => controller.abort(new ApprovalHookTimeout()), timeoutMs);
    return await Promise.race([approvalPromise, aborted]);
  } finally {
    if (timer) {
      clearTimeout(timer);
    }
    controller.signal.removeEventListener("abort", onAbort);
    if (!controller.signal.aborted) {
      controller.abort();
    }
  }
}

export class ApprovalHookTimeout extends Error {}

export class ApprovalPolicyReloaded extends Error {}

function isApprovalResult(value: unknown): value is ApprovalResult {
  return (
    isRecord(value) &&
    typeof value.approved === "boolean" &&
    (value.reason === undefined || typeof value.reason === "string")
  );
}

export function validateApprovalResponse(request: ApprovalRequest, result: unknown): ApprovalResult {
  const { decision } = request;
  if (decision.schemaVersion === "msp.decision.v2") {
    const pending = new Set(
      decision.evaluations.filter((e) => e.action === "approval_required").map((e) => e.bindingId)
    );
    if (
      !isRecord(result) ||
      result.approvalId !== request.approvalId ||
      result.invocationId !== decision.invocationId ||
      result.policyRevision !== decision.policyRevision ||
      !Array.isArray(result.resolutions) ||
      !pending.size ||
      result.resolutions.length !== pending.size
    )
      throw new Error("approval context mismatch");
    let approved = true;
    for (const item of result.resolutions) {
      if (
        !isRecord(item) ||
        typeof item.requirementId !== "string" ||
        !pending.delete(item.requirementId) ||
        (item.outcome !== "approve" && item.outcome !== "reject")
      )
        throw new Error("invalid resolution");
      if (item.outcome === "reject") approved = false;
    }
    return { approved };
  }
  if (!isApprovalResult(result)) {
    throw new Error("approval hook returned an invalid result");
  }
  return { approved: result.approved === true };
}
