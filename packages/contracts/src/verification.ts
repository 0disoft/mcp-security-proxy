import { POLICY_ACTIONS, type PolicyAction } from "./policy.js";
import { DECISION_REASON_CODES, type DecisionReasonCode } from "./decision.js";
import { isRecord, invalid, valid, type ValidationResult } from "./validation-common.js";
import { validateToolListCapture } from "./call-validation.js";

/** @public */
export interface ReplayCase {
  readonly tools: Readonly<Record<string, unknown>>;
  readonly request: Readonly<Record<string, unknown>> & {
    readonly params: Readonly<Record<string, unknown>> & { readonly name: string };
  };
}
/** @public */
export interface ResultOutcome {
  readonly status: "forwarded" | "redacted" | "denied" | "invalid_format";
  readonly masked: number;
}
/** @public */
export interface ReplayResponse {
  readonly response: { readonly jsonrpc: "2.0"; readonly id: string | number | null; readonly result: unknown };
  readonly approval?: "approve";
}
/** @public */
export interface VerificationExpectation {
  readonly result?: ResultOutcome;
  readonly visible: boolean;
  readonly action: PolicyAction;
  readonly approvals?: readonly string[];
  readonly codes?: readonly DecisionReasonCode[];
  readonly rules?: readonly string[];
}
/** @public */
export interface VerificationCase extends ReplayCase {
  readonly response?: ReplayResponse["response"];
  readonly approval?: "approve";
  readonly id: string;
  readonly serverId: string;
  readonly expect: VerificationExpectation;
}
/** @public */
export type VerificationSuite = readonly VerificationCase[];

function requestId(value: unknown) {
  return typeof value === "string" || (typeof value === "number" && Number.isFinite(value)) || value === null;
}

/** @public */
export const DISCOVERY_LIMITS = Object.freeze({ pages: 256, tools: 4096, bytes: 16777216 });
/** @public */
export interface DiscoveryPage {
  readonly cursor?: string;
  readonly response: Readonly<Record<string, unknown>> & {
    readonly id: string | number | null;
    readonly result: Readonly<Record<string, unknown>> & { readonly tools: readonly Record<string, unknown>[] };
  };
}

function isPageResponse(value: unknown): value is DiscoveryPage["response"] {
  return (
    isRecord(value) &&
    value.jsonrpc === "2.0" &&
    requestId(value.id) &&
    !("error" in value) &&
    isRecord(value.result) &&
    !("jsonrpc" in value.result) &&
    validateToolListCapture(value.result).ok
  );
}

const badCapture = () => invalid("expected a complete single-page result or ordered discovery pages");
/** @public */
export function validateDiscoveryCapture(input: unknown): ValidationResult<readonly DiscoveryPage[]> {
  if (!isRecord(input)) return badCapture();
  const multi = "pages" in input;
  if (multi && Object.keys(input).length !== 1) return badCapture();
  const pages = multi ? input.pages : [{ result: input }];
  if (!Array.isArray(pages) || !pages.length || pages.length > DISCOVERY_LIMITS.pages) return badCapture();
  const names = new Set<string>(),
    cursors = new Set<string>();
  const output: DiscoveryPage[] = [];
  let cursor: string | undefined,
    bytes = 0;
  for (const [index, raw] of pages.entries()) {
    const page: unknown = raw;
    if (
      !isRecord(page) ||
      page.cursor !== cursor ||
      ("cursor" in page && cursor === undefined) ||
      Object.keys(page).some((k) => k !== "cursor" && k !== "result")
    )
      return badCapture();
    const response: unknown =
      !multi && "jsonrpc" in input ? input : { jsonrpc: "2.0", id: index + 1, result: page.result };
    if (!isPageResponse(response)) return badCapture();
    try {
      bytes += Buffer.byteLength(JSON.stringify(response));
    } catch {
      return badCapture();
    }
    if (bytes > DISCOVERY_LIMITS.bytes) return badCapture();
    for (const tool of response.result.tools) {
      if (
        typeof tool.name !== "string" ||
        !tool.name.trim() ||
        names.has(tool.name) ||
        names.size >= DISCOVERY_LIMITS.tools
      )
        return badCapture();
      names.add(tool.name);
    }
    output.push(cursor === undefined ? { response } : { cursor, response });
    const next = response.result.nextCursor;
    if (index === pages.length - 1) {
      if ("nextCursor" in response.result) return badCapture();
    } else {
      if (typeof next !== "string" || cursors.has(next)) return badCapture();
      cursors.add(next);
      cursor = next;
    }
  }
  return valid(output);
}
function captureNames(tools: unknown) {
  const checked = validateDiscoveryCapture(tools);
  if (!checked.ok) return;
  const names = new Set<string>();
  for (const { response } of checked.value) for (const tool of response.result.tools) names.add(String(tool.name));
  return names;
}
function isReplayCase(value: unknown, names?: ReadonlySet<string>): value is ReplayCase {
  if (!isRecord(value) || !isRecord(value.tools) || !isRecord(value.request)) return false;
  const { request, tools } = value;
  const params = request.params;
  if (
    request.jsonrpc !== "2.0" ||
    request.method !== "tools/call" ||
    !requestId(request.id) ||
    !isRecord(params) ||
    typeof params.name !== "string" ||
    !params.name.trim() ||
    Object.keys(params).some((k) => k !== "name" && k !== "arguments") ||
    ("arguments" in params && !isRecord(params.arguments))
  )
    return false;
  return (names ?? captureNames(tools))?.has(params.name) === true;
}

/** @public */
export function validateReplayCase(value: unknown): ValidationResult<ReplayCase> {
  return isReplayCase(value)
    ? valid(value)
    : invalid("expected a valid request and exactly one matching captured tool");
}

const actions = new Set<string>(POLICY_ACTIONS),
  codes = new Set<string>(DECISION_REASON_CODES);
function labels(value: unknown): value is string[] {
  return (
    Array.isArray(value) &&
    value.length <= 64 &&
    value.every((s) => typeof s === "string" && s.trim()) &&
    new Set(value).size === value.length
  );
}
function resultExpectation(value: unknown): value is ResultOutcome {
  return (
    isRecord(value) &&
    Object.keys(value).length === 2 &&
    typeof value.status === "string" &&
    ["forwarded", "redacted", "denied", "invalid_format"].includes(value.status) &&
    typeof value.masked === "number" &&
    Number.isSafeInteger(value.masked) &&
    value.masked >= 0 &&
    (value.status === "redacted" || value.masked === 0)
  );
}
/** @public */
export function isReplayResponse(value: unknown, id: unknown): value is ReplayResponse {
  if (!isRecord(value) || !isRecord(value.response) || (value.approval !== undefined && value.approval !== "approve"))
    return false;
  const r = value.response;
  return (
    r.jsonrpc === "2.0" &&
    requestId(r.id) &&
    r.id === id &&
    "result" in r &&
    r.result !== undefined &&
    Object.keys(r).length === 3
  );
}
function expectation(value: unknown): value is VerificationExpectation {
  if (
    !isRecord(value) ||
    Object.keys(value).some((k) => !["visible", "action", "approvals", "codes", "rules", "result"].includes(k))
  )
    return false;
  const { visible, action, approvals, codes: reasons, rules } = value;
  return (
    (value.result === undefined || resultExpectation(value.result)) &&
    typeof visible === "boolean" &&
    typeof action === "string" &&
    actions.has(action) &&
    (approvals === undefined || labels(approvals)) &&
    (action === "approval_required" ? Boolean(approvals?.length) : !approvals?.length) &&
    (reasons === undefined || (labels(reasons) && reasons.every((c) => codes.has(c)))) &&
    (rules === undefined || labels(rules))
  );
}

/** @public */
export function validateVerificationSuite(value: unknown): ValidationResult<VerificationSuite> {
  const captures = new Map<string, { tools: Record<string, unknown>; names: ReadonlySet<string> }>();
  if (isRecord(value)) {
    if (
      !isRecord(value.captures) ||
      Object.keys(value).some((k) => k !== "cases" && k !== "captures") ||
      Object.keys(value.captures).length > 256
    )
      return invalid("invalid capture dictionary");
    for (const [key, tools] of Object.entries(value.captures)) {
      if (!/^[A-Za-z0-9_.:-]{1,96}$/u.test(key) || !isRecord(tools)) return invalid("invalid capture name or data");
      const names = captureNames(tools);
      if (!names) return invalid("invalid named capture");
      captures.set(key, { tools, names });
    }
    value = value.cases;
  }
  if (!Array.isArray(value) || !value.length || value.length > 256)
    return invalid("expected 1 to 256 verification cases");
  const ids = new Set<string>();
  const cases: VerificationCase[] = [];
  for (const [index, item] of value.entries()) {
    const sample: unknown = item;
    if (
      !isRecord(sample) ||
      Object.keys(sample).some(
        (k) => !["id", "serverId", "tools", "request", "expect", "response", "approval"].includes(k)
      ) ||
      typeof sample.id !== "string" ||
      !/^[A-Za-z0-9_.:-]{1,96}$/u.test(sample.id) ||
      typeof sample.serverId !== "string" ||
      !sample.serverId.trim()
    )
      return invalid("invalid verification case at index " + index);
    if (ids.has(sample.id)) return invalid("duplicate verification case ID");
    ids.add(sample.id);
    if (!expectation(sample.expect)) return invalid("invalid expectation at index " + index);
    const ref = isRecord(sample.tools) && "capture" in sample.tools ? sample.tools : undefined;
    const shared =
      ref && typeof ref.capture === "string" && Object.keys(ref).length === 1 ? captures.get(ref.capture) : undefined;
    if (ref && !shared) return invalid("invalid capture reference at index " + index);
    const replay = shared ? { ...sample, tools: shared.tools } : sample;
    if (!isReplayCase(replay, shared?.names)) return invalid("invalid capture at index " + index);
    let scenario: ReplayResponse | undefined;
    if ("response" in sample || "approval" in sample || sample.expect.result !== undefined) {
      if (
        !sample.expect.result ||
        !isReplayResponse(sample, replay.request.id) ||
        sample.expect.action === "deny" ||
        !sample.expect.visible ||
        (sample.expect.action === "approval_required") !== (sample.approval === "approve")
      )
        return invalid("invalid response scenario at index " + index);
      scenario = { response: sample.response, ...(sample.approval ? { approval: sample.approval } : {}) };
    }
    cases.push({
      ...scenario,
      id: sample.id,
      serverId: sample.serverId,
      expect: sample.expect,
      tools: replay.tools,
      request: replay.request
    });
  }
  return valid(cases);
}
