import { validateApprovalResponse } from "./approval-coordinator.js";
import { fingerprintTool } from "@0disoft/mcp-security-proxy-core";
import type { NormalizedToolCall, PolicyDecision } from "@0disoft/mcp-security-proxy-contracts";
import type { ApprovalHook, ApprovalRequest, ApprovalResult } from "./session.js";

/** @public */
export type ApprovalHookConformanceScenario = "approve" | "reject" | "error" | "abort" | "concurrent";

/** @public */
export type ApprovalHookConformanceCaseId =
  "explicit-approval" | "explicit-rejection" | "hook-error" | "abort-signal" | "concurrent-isolation";

/** @public */
export type ApprovalHookConformanceCode =
  | "approval_hook.approve_valid"
  | "approval_hook.reject_valid"
  | "approval_hook.error_rejected"
  | "approval_hook.abort_settled"
  | "approval_hook.concurrent_isolated"
  | "approval_hook.adapter_setup_failed"
  | "approval_hook.not_settled"
  | "approval_hook.unexpected_result"
  | "approval_hook.unexpected_error"
  | "approval_hook.abort_settled_early"
  | "approval_hook.abort_not_settled"
  | "approval_hook.abort_approved"
  | "approval_hook.concurrent_mismatch";

/** @public */
export interface ApprovalHookConformanceAdapter {
  readonly createHook: (scenario: ApprovalHookConformanceScenario) => ApprovalHook | Promise<ApprovalHook>;
}

/** @public */
export interface ApprovalHookConformanceOptions {
  readonly contract?: "v1" | "v2";
  readonly abortAfterMs?: number;
  readonly settleTimeoutMs?: number;
}

/** @public */
export interface ApprovalHookConformanceCaseResult {
  readonly id: ApprovalHookConformanceCaseId;
  readonly passed: boolean;
  readonly code: ApprovalHookConformanceCode;
}

/** @public */
export interface ApprovalHookConformanceReport {
  readonly schemaVersion: "msp.approval-hook-conformance.v1";
  readonly passed: boolean;
  readonly cases: readonly ApprovalHookConformanceCaseResult[];
}

interface ObservedHookResult {
  readonly status: "fulfilled" | "rejected" | "timed_out";
  readonly value?: unknown;
}

const defaultAbortAfterMs = 5;
const defaultSettleTimeoutMs = 1_000;
const maximumConformanceTimeoutMs = 30_000;

/** @public */
export async function runApprovalHookConformance(
  adapter: ApprovalHookConformanceAdapter,
  options: ApprovalHookConformanceOptions = {}
): Promise<ApprovalHookConformanceReport> {
  if (!adapter || typeof adapter.createHook !== "function") {
    throw new TypeError("approval hook conformance requires an adapter createHook function");
  }
  if (options.contract === "v2") adapter = boundAdapter(adapter);
  const abortAfterMs = resolveBoundedTimeout(options.abortAfterMs, defaultAbortAfterMs, "abortAfterMs");
  const settleTimeoutMs = resolveBoundedTimeout(options.settleTimeoutMs, defaultSettleTimeoutMs, "settleTimeoutMs");
  const cases = [
    await checkSingleRequest(adapter, "approve", settleTimeoutMs),
    await checkSingleRequest(adapter, "reject", settleTimeoutMs),
    await checkSingleRequest(adapter, "error", settleTimeoutMs),
    await checkAbort(adapter, abortAfterMs, settleTimeoutMs),
    await checkConcurrentIsolation(adapter, settleTimeoutMs)
  ];
  return deepFreeze({
    schemaVersion: "msp.approval-hook-conformance.v1",
    passed: cases.every((item) => item.passed),
    cases
  });
}

const singleRequestCases = {
  approve: { id: "explicit-approval", passCode: "approval_hook.approve_valid" },
  reject: { id: "explicit-rejection", passCode: "approval_hook.reject_valid" },
  error: { id: "hook-error", passCode: "approval_hook.error_rejected" }
} as const;

async function checkSingleRequest(
  adapter: ApprovalHookConformanceAdapter,
  scenario: keyof typeof singleRequestCases,
  settleTimeoutMs: number
): Promise<ApprovalHookConformanceCaseResult> {
  const { id, passCode } = singleRequestCases[scenario];
  const hook = await createScenarioHook(adapter, scenario, settleTimeoutMs);
  if (!hook) {
    return result(id, false, "approval_hook.adapter_setup_failed");
  }
  const controller = new AbortController();
  try {
    const observed = await observeHookWithin(
      hook,
      createRequest(`approval-conformance-${scenario}`, controller.signal),
      settleTimeoutMs
    );
    if (observed.status === "timed_out") {
      return result(id, false, "approval_hook.not_settled");
    }
    if (scenario === "error") {
      return observed.status === "rejected"
        ? result(id, true, passCode)
        : result(id, false, "approval_hook.unexpected_result");
    }
    if (observed.status !== "fulfilled") {
      return result(id, false, "approval_hook.unexpected_error");
    }
    if (!isApprovalResult(observed.value) || observed.value.approved !== (scenario === "approve")) {
      return result(id, false, "approval_hook.unexpected_result");
    }
    return result(id, true, passCode);
  } finally {
    controller.abort();
  }
}

async function checkAbort(
  adapter: ApprovalHookConformanceAdapter,
  abortAfterMs: number,
  settleTimeoutMs: number
): Promise<ApprovalHookConformanceCaseResult> {
  const id = "abort-signal";
  const hook = await createScenarioHook(adapter, "abort", settleTimeoutMs);
  if (!hook) {
    return result(id, false, "approval_hook.adapter_setup_failed");
  }
  const controller = new AbortController();
  let settled = false;
  const observedPromise = observeHook(hook, createRequest("approval-conformance-abort", controller.signal)).then(
    (observed) => {
      settled = true;
      return observed;
    }
  );
  await delay(abortAfterMs);
  if (settled) {
    controller.abort();
    return result(id, false, "approval_hook.abort_settled_early");
  }
  controller.abort();
  const observed = await settleWithin(observedPromise, settleTimeoutMs);
  if (!observed) {
    return result(id, false, "approval_hook.abort_not_settled");
  }
  if (observed.status === "fulfilled") {
    if (!isApprovalResult(observed.value) || observed.value.approved) {
      return result(id, false, "approval_hook.abort_approved");
    }
  }
  return result(id, true, "approval_hook.abort_settled");
}

async function checkConcurrentIsolation(
  adapter: ApprovalHookConformanceAdapter,
  settleTimeoutMs: number
): Promise<ApprovalHookConformanceCaseResult> {
  const id = "concurrent-isolation";
  const hook = await createScenarioHook(adapter, "concurrent", settleTimeoutMs);
  if (!hook) {
    return result(id, false, "approval_hook.adapter_setup_failed");
  }
  const approvedController = new AbortController();
  const rejectedController = new AbortController();
  try {
    const [approved, rejected] = await Promise.all([
      observeHookWithin(
        hook,
        createRequest("approval-conformance-concurrent-approve", approvedController.signal),
        settleTimeoutMs
      ),
      observeHookWithin(
        hook,
        createRequest("approval-conformance-concurrent-reject", rejectedController.signal),
        settleTimeoutMs
      )
    ]);
    if (approved.status === "timed_out" || rejected.status === "timed_out") {
      return result(id, false, "approval_hook.not_settled");
    }
    if (
      approved.status !== "fulfilled" ||
      rejected.status !== "fulfilled" ||
      !isApprovalResult(approved.value) ||
      !isApprovalResult(rejected.value) ||
      !approved.value.approved ||
      rejected.value.approved
    ) {
      return result(id, false, "approval_hook.concurrent_mismatch");
    }
    return result(id, true, "approval_hook.concurrent_isolated");
  } finally {
    approvedController.abort();
    rejectedController.abort();
  }
}

async function createScenarioHook(
  adapter: ApprovalHookConformanceAdapter,
  scenario: ApprovalHookConformanceScenario,
  settleTimeoutMs: number
): Promise<ApprovalHook | undefined> {
  try {
    const hook = await settleWithin(
      Promise.resolve().then(() => adapter.createHook(scenario)),
      settleTimeoutMs
    );
    return typeof hook === "function" ? hook : undefined;
  } catch {
    return undefined;
  }
}

async function observeHook(hook: ApprovalHook, request: ApprovalRequest): Promise<ObservedHookResult> {
  try {
    return { status: "fulfilled", value: await hook(request) };
  } catch {
    return { status: "rejected" };
  }
}

async function observeHookWithin(
  hook: ApprovalHook,
  request: ApprovalRequest,
  settleTimeoutMs: number
): Promise<ObservedHookResult> {
  return (await settleWithin(observeHook(hook, request), settleTimeoutMs)) ?? { status: "timed_out" };
}

function createRequest(approvalId: string, signal: AbortSignal): ApprovalRequest {
  const call: NormalizedToolCall = deepFreeze({
    toolName: "approval_conformance_tool",
    method: "tools/call",
    capabilities: ["workflow"],
    argumentFacts: []
  });
  const decision: PolicyDecision = deepFreeze({
    schemaVersion: "msp.decision.v1",
    action: "approval_required",
    evidence: [
      {
        code: "policy.rule_approval_required",
        ruleId: "approval-conformance-rule",
        capability: "workflow",
        reason: "matched approval-required conformance rule"
      }
    ]
  });
  return Object.freeze({
    approvalId,
    profileId: "approval-conformance-profile",
    call,
    decision,
    signal
  });
}

function isApprovalResult(value: unknown): value is ApprovalResult {
  return (
    typeof value === "object" &&
    value !== null &&
    !Array.isArray(value) &&
    typeof (value as Record<string, unknown>).approved === "boolean" &&
    ((value as Record<string, unknown>).reason === undefined ||
      typeof (value as Record<string, unknown>).reason === "string")
  );
}

function result(
  id: ApprovalHookConformanceCaseId,
  passed: boolean,
  code: ApprovalHookConformanceCode
): ApprovalHookConformanceCaseResult {
  return Object.freeze({ id, passed, code });
}

async function settleWithin<T>(promise: Promise<T>, timeoutMs: number): Promise<T | undefined> {
  let timer: ReturnType<typeof setTimeout> | undefined;
  try {
    return await Promise.race([
      promise,
      new Promise<undefined>((resolve) => {
        timer = setTimeout(() => resolve(undefined), timeoutMs);
      })
    ]);
  } finally {
    if (timer) {
      clearTimeout(timer);
    }
  }
}

function resolveBoundedTimeout(value: number | undefined, fallback: number, label: string): number {
  const resolved = value ?? fallback;
  if (!Number.isSafeInteger(resolved) || resolved < 1 || resolved > maximumConformanceTimeoutMs) {
    throw new RangeError(`${label} must be an integer from 1 to ${maximumConformanceTimeoutMs}`);
  }
  return resolved;
}

function deepFreeze<T>(value: T): T {
  if (typeof value !== "object" || value === null || Object.isFrozen(value)) {
    return value;
  }
  for (const nested of Object.values(value)) {
    deepFreeze(nested);
  }
  return Object.freeze(value);
}

function delay(milliseconds: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, milliseconds));
}

function boundAdapter(adapter: ApprovalHookConformanceAdapter): ApprovalHookConformanceAdapter {
  return {
    async createHook(scenario) {
      const hook = await adapter.createHook(scenario);
      if (typeof hook !== "function") throw new TypeError("invalid hook");
      return async (request) => {
        const decision: PolicyDecision = deepFreeze({
          ...request.decision,
          schemaVersion: "msp.decision.v2",
          serverId: "approval-conformance-server",
          profileId: request.profileId,
          invocationId: "invocation-" + request.approvalId,
          policyRevision: fingerprintTool({ name: "conformance-policy" }),
          descriptorHash: fingerprintTool({ name: request.call.toolName }),
          discoveryGeneration: 1,
          evaluations: [
            {
              bindingId: "@workflow",
              capability: "workflow",
              action: "approval_required",
              ruleId: "approval-conformance-rule",
              code: "policy.rule_approval_required"
            }
          ]
        });
        const bound = Object.freeze({ ...request, decision });
        return validateApprovalResponse(bound, await hook(bound));
      };
    }
  };
}
