import type { ResultOutcome, CallCompletion } from "@0disoft/mcp-security-proxy-contracts";
import { prepareToolCall } from "./call-preparation.js";
import { handleToolResult } from "./result-frame.js";
import { approvalDenial, approvalEvidence, finishApproval } from "./approval-decision.js";
import { SessionAudit, denyDecision } from "./session-audit.js";
import { ApprovalCoordinator } from "./approval-coordinator.js";
import { DiscoveryState } from "./discovery-state.js";
import { RequestTracker } from "./request-tracker.js";
import {
  policyDeniedErrorCode,
  encodeJsonRpcError,
  type JsonRpcRequestEnvelope,
  hasJsonRpcRequestId,
  invalidRequestErrorCode,
  isRecord,
  parseJsonLine,
  sanitizeJsonRpcRequestEnvelope,
  sanitizeJsonRpcResponseEnvelope,
  sanitizeToolCallRequestEnvelope,
  sanitizeUpstreamError
} from "./envelope.js";
import {
  type AuditEvent,
  type NormalizedToolCall,
  type PolicyDecision,
  type PolicyDocument
} from "@0disoft/mcp-security-proxy-contracts";
import { compilePolicy, type CompiledPolicy } from "@0disoft/mcp-security-proxy-core";
import {
  evaluateEnvelopeMethod,
  isJsonRpcRequest,
  type JsonRpcEnvelope,
  type JsonRpcRequest,
  type JsonRpcResponse
} from "@0disoft/mcp-security-proxy-mcp-adapter";
import { AuditCorrelator } from "./audit-correlation.js";

import type { ApprovalHook, ProxyFrameResult, ProxySessionOptions } from "./session.js";
import { AsyncLocalStorage } from "node:async_hooks";

interface DeferredApproval {
  readonly auditEvents: readonly AuditEvent[];
  readonly ready: Promise<() => ProxyFrameResult>;
}
const maxApprovalBytes = 16 * 1024 * 1024;
const maxConcurrentApprovals = 16;
const upstreamServerOriginAllowedMethods = new Set(["ping"]);
const requestMethodIdsRequired = new Set(["initialize", "ping", "tools/list", "tools/call"]);
const notificationMethods = new Set(["notifications/initialized"]);
const defaultMaxFrameBytes = 1_048_576;
const defaultMaxJsonDepth = 64;
const defaultMaxPendingRequests = 1_024;
const defaultPendingRequestTtlMs = 300_000;
const defaultApprovalTimeoutMs = 30_000;

export class SessionEngine {
  private approvalBytes = 0;
  private readonly reservations = new Set<JsonRpcResponse["id"]>();
  private readonly pendingRequestMethods: RequestTracker;
  private readonly pendingServerOriginMethods: RequestTracker;
  private readonly discovery = new DiscoveryState();
  private readonly approvals: ApprovalCoordinator;
  private readonly maxFrameBytes: number;
  private readonly maxJsonDepth: number;
  private readonly maxPendingRequests: number;
  private readonly audit: SessionAudit;
  private readonly auditCorrelator: AuditCorrelator;
  private compiled: CompiledPolicy;
  private get policy() {
    return this.compiled.policy;
  }
  private policyRevision = 0;
  private discoveryGeneration = 0;
  replaySnapshot() {
    return { tools: this.discovery.snapshot(), generation: this.discoveryGeneration };
  }
  restoreReplayTool(snapshot: ReturnType<SessionEngine["replaySnapshot"]>, name: string) {
    const tool = snapshot.tools.get(name);
    if (tool) this.discovery.restoreTool(tool);
    this.discoveryGeneration = snapshot.generation;
  }
  private get activeServer() {
    return this.compiled.policy.profiles.find((p) => p.id === this.options.profileId)?.serverId;
  }

  constructor(
    private readonly options: ProxySessionOptions,
    compiled?: CompiledPolicy,
    private readonly replay?: { approve: boolean; result?: ResultOutcome }
  ) {
    this.compiled = compiled ?? createPolicySnapshot(options.policy, options.profileId);
    this.maxFrameBytes = resolvePositiveInteger(options.maxFrameBytes, defaultMaxFrameBytes);
    this.maxJsonDepth = resolvePositiveInteger(options.maxJsonDepth, defaultMaxJsonDepth);
    this.maxPendingRequests = resolvePositiveInteger(options.maxPendingRequests, defaultMaxPendingRequests);
    this.auditCorrelator = options.auditCorrelator ?? new AuditCorrelator();
    this.audit = new SessionAudit(options.profileId, this.auditCorrelator, (event) => this.stampAudit(event));

    const ttl = resolvePositiveInteger(options.pendingRequestTtlMs, defaultPendingRequestTtlMs);
    this.pendingRequestMethods = new RequestTracker(this.auditCorrelator, ttl);
    this.pendingServerOriginMethods = new RequestTracker(this.auditCorrelator, ttl, true);
    this.approvals = new ApprovalCoordinator(
      options.profileId,
      resolvePositiveInteger(options.approvalTimeoutMs, defaultApprovalTimeoutMs)
    );
  }

  stampAudit(event: AuditEvent): AuditEvent {
    if (event.schemaVersion === "msp.audit-event.v2" || this.policy.schemaVersion !== "msp.policy.v2") return event;
    const serverId = this.activeServer;
    if (!serverId) throw new TypeError("missing server identity");
    return { ...event, schemaVersion: "msp.audit-event.v2", serverId, policyRevision: this.compiled.revision };
  }

  cancelApprovals() {
    this.approvals.cancelAll(new Error("session closed"));
  }

  preparePolicyReplacement(policy: PolicyDocument): () => number {
    const nextPolicy = createPolicySnapshot(policy, this.options.profileId);
    if (
      nextPolicy.policy.schemaVersion !== this.policy.schemaVersion ||
      nextPolicy.policy.profiles.find((p) => p.id === this.options.profileId)?.serverId !== this.activeServer
    )
      throw new TypeError("policy version and server must remain stable during reload");
    this.approvals.cancelAll();
    let committed = false;
    return () => {
      if (committed) {
        throw new TypeError("prepared policy replacement was already committed");
      }
      committed = true;
      this.compiled = nextPolicy;
      this.policyRevision += 1;
      this.discovery.clear();
      this.approvals.cancelAll();
      return this.policyRevision;
    };
  }

  handleClientLine(line: string): ProxyFrameResult {
    return this.auditCorrelator.runFrame("client_to_upstream", () => {
      const prepared = this.prepareClientLine(line);
      if (prepared.kind === "result") {
        return prepared.result;
      }
      return this.handlePreparedClientRequest(prepared.line, prepared.envelope, prepared.auditEvents);
    });
  }

  beginClientLine(line: string, approvalHook: ApprovalHook): ProxyFrameResult | DeferredApproval {
    return this.auditCorrelator.runFrame("client_to_upstream", () => {
      const prepared = this.prepareClientLine(line);
      if (prepared.kind === "result") {
        return prepared.result;
      }
      return this.handlePreparedClientRequest(prepared.line, prepared.envelope, prepared.auditEvents, approvalHook);
    });
  }

  private prepareClientLine(line: string):
    | { readonly kind: "result"; readonly result: ProxyFrameResult }
    | {
        readonly kind: "request";
        readonly line: string;
        readonly envelope: JsonRpcRequestEnvelope;
        readonly auditEvents: readonly AuditEvent[];
      } {
    const parsed = parseJsonLine(line, this.maxFrameBytes, this.maxJsonDepth);
    if (!parsed.ok) {
      const decision = denyDecision(parsed.reason, { code: parsed.code });
      return {
        kind: "result",
        result: {
          responseLine: encodeJsonRpcError(null, invalidRequestErrorCode, "invalid MCP JSON-RPC message", decision),
          auditEvents: [this.audit.event("error", decision)]
        }
      };
    }

    const envelope = parsed.value;
    this.auditCorrelator.attachEnvelope(envelope);
    if (!isJsonRpcRequest(envelope)) {
      const serverOriginPending = this.pendingServerOriginMethods.take(envelope);
      if (!serverOriginPending) {
        return {
          kind: "result",
          result: {
            auditEvents: [
              this.audit.event(
                "error",
                denyDecision("client JSON-RPC response did not match a pending upstream server request", {
                  code: "jsonrpc.unmatched_response"
                })
              )
            ]
          }
        };
      }
      if (serverOriginPending.method === "ping" && !isEmptyPingResponse(envelope)) {
        return {
          kind: "result",
          result: {
            auditEvents: [
              this.audit.event(
                "error",
                denyDecision("client response to server-origin ping must be an empty result", {
                  code: "jsonrpc.invalid",
                  method: serverOriginPending.method
                })
              )
            ]
          }
        };
      }

      const sanitized = sanitizeJsonRpcResponseEnvelope(envelope);
      return {
        kind: "result",
        result: {
          forwardLine: sanitized.redaction.applied ? JSON.stringify(sanitized.envelope) : line,
          auditEvents: this.audit.responseRedaction("client", sanitized.redaction)
        }
      };
    }

    const requestSanitized = sanitizeJsonRpcRequestEnvelope(envelope);
    const requestSanitizeAuditEvents = this.audit.requestRedaction("client", requestSanitized.redaction);
    const methodDecision = evaluateEnvelopeMethod(requestSanitized.envelope, this.policy);
    if (methodDecision.action !== "allow") {
      return {
        kind: "result",
        result: this.withPrependedAuditEvents(
          requestSanitizeAuditEvents,
          this.denyEnvelope(requestSanitized.envelope, methodDecision, "MCP method denied by policy", "method-denied")
        )
      };
    }

    const shapeDenied = this.denyInvalidMethodShape(requestSanitized.envelope);
    if (shapeDenied) {
      return {
        kind: "result",
        result: this.withPrependedAuditEvents(requestSanitizeAuditEvents, shapeDenied)
      };
    }

    const duplicatePending = this.denyDuplicatePendingRequest(
      requestSanitized.envelope,
      this.pendingRequestMethods,
      "client JSON-RPC request id already has a pending upstream response"
    );
    if (duplicatePending) {
      return {
        kind: "result",
        result: this.withPrependedAuditEvents(requestSanitizeAuditEvents, duplicatePending)
      };
    }

    const forwardLine = requestSanitized.redaction.applied ? JSON.stringify(requestSanitized.envelope) : line;
    if (requestSanitized.envelope.method !== "tools/call") {
      const concurrentDiscoveryDenied = this.denyInvalidDiscoveryRequest(requestSanitized.envelope);
      if (concurrentDiscoveryDenied) {
        return {
          kind: "result",
          result: this.withPrependedAuditEvents(requestSanitizeAuditEvents, concurrentDiscoveryDenied)
        };
      }
      const pendingDenied = this.denyPendingCapacityExceeded(
        requestSanitized.envelope,
        this.pendingRequestMethods,
        "client"
      );
      if (pendingDenied) {
        return {
          kind: "result",
          result: this.withPrependedAuditEvents(requestSanitizeAuditEvents, pendingDenied)
        };
      }
      if (requestSanitized.envelope.method === "tools/list") {
        this.discovery.begin(requestSanitized.envelope.params);
      }
      this.pendingRequestMethods.remember(requestSanitized.envelope, this.policyRevision);
      return {
        kind: "result",
        result: {
          forwardLine,
          auditEvents: requestSanitizeAuditEvents
        }
      };
    }

    const toolCallParamsSanitized = sanitizeToolCallRequestEnvelope(requestSanitized.envelope);
    if (!toolCallParamsSanitized.ok) {
      return {
        kind: "result",
        result: this.withPrependedAuditEvents(
          requestSanitizeAuditEvents,
          this.denyEnvelope(
            requestSanitized.envelope,
            denyDecision(toolCallParamsSanitized.reason, { code: "jsonrpc.invalid", method: "tools/call" }),
            "MCP tool call denied by proxy protocol state",
            "error"
          )
        )
      };
    }

    return {
      kind: "request",
      line: JSON.stringify(toolCallParamsSanitized.envelope),
      envelope: toolCallParamsSanitized.envelope,
      auditEvents: requestSanitizeAuditEvents
    };
  }

  private handlePreparedClientRequest(
    line: string,
    envelope: JsonRpcRequestEnvelope,
    preparedAuditEvents: readonly AuditEvent[]
  ): ProxyFrameResult;
  private handlePreparedClientRequest(
    line: string,
    envelope: JsonRpcRequestEnvelope,
    preparedAuditEvents: readonly AuditEvent[],
    approvalHook: ApprovalHook
  ): ProxyFrameResult | DeferredApproval;
  private handlePreparedClientRequest(
    line: string,
    envelope: JsonRpcRequestEnvelope,
    preparedAuditEvents: readonly AuditEvent[],
    approvalHook?: ApprovalHook
  ): ProxyFrameResult | DeferredApproval {
    const toolName = readToolCallName(envelope);
    const visibleTool = this.discovery.get(toolName);
    if (!visibleTool) {
      return this.withPrependedAuditEvents(
        preparedAuditEvents,
        this.denyEnvelope(
          envelope,
          denyDecision("tool was not visible in filtered discovery", { code: "tool.not_visible" }),
          "MCP tool call denied by policy",
          "call-decision",
          toolName || undefined
        )
      );
    }

    const { normalized, decision } = prepareToolCall(
      envelope,
      visibleTool,
      this.compiled,
      this.options.profileId,
      this.activeServer,
      this.discoveryGeneration,
      approvalHook !== undefined || this.options.approvalHookAvailable === true
    );
    if (decision.action === "allow") {
      const pendingDenied = this.denyPendingCapacityExceeded(envelope, this.pendingRequestMethods, "client");
      if (pendingDenied) {
        return this.withPrependedAuditEvents(preparedAuditEvents, pendingDenied);
      }
      this.pendingRequestMethods.remember(
        envelope,
        this.policyRevision,
        this.compiled.toolSettings(this.options.profileId, normalized.toolName)?.policy?.result,
        decision,
        this.options.auditCompletion ? 0 : undefined
      );
      return {
        forwardLine: line,
        auditEvents: [...preparedAuditEvents, this.audit.event("call-decision", decision, normalized.toolName)]
      };
    }

    if (decision.action === "approval_required") {
      if (approvalHook) {
        const bytes = Buffer.byteLength(line);
        if (
          !hasJsonRpcRequestId(envelope) ||
          this.reservations.size >= maxConcurrentApprovals ||
          this.approvalBytes + bytes > maxApprovalBytes
        ) {
          return this.withPrependedAuditEvents(
            preparedAuditEvents,
            this.denyInvalidClientMessage(
              envelope,
              "approval capacity exceeded",
              "MCP request denied by proxy protocol state"
            )
          );
        }
        const denied = this.denyPendingCapacityExceeded(envelope, this.pendingRequestMethods, "client");
        if (denied) return this.withPrependedAuditEvents(preparedAuditEvents, denied);
        this.reservations.add(envelope.id);
        this.approvalBytes += bytes;
        return {
          auditEvents: preparedAuditEvents,
          ready: this.resolveApproval(line, envelope, approvalHook, bytes, normalized, decision)
        };
      }
      if (this.options.previewApprovals && this.options.approvalHookAvailable) {
        // An offline scenario can correlate a synthetic response but never forwards this call.
        if (this.replay?.approve)
          this.pendingRequestMethods.remember(
            envelope,
            this.policyRevision,
            this.compiled.toolSettings(this.options.profileId, normalized.toolName)?.policy?.result,
            decision
          );
        return {
          auditEvents: [...preparedAuditEvents, this.audit.event("call-decision", decision, normalized.toolName)]
        };
      }
      return this.withPrependedAuditEvents(
        preparedAuditEvents,
        this.denyEnvelope(
          envelope,
          approvalDenial(decision, "approval required but no approval hook is available in this runtime path", {
            code: "policy.approval_hook_missing",
            ...approvalEvidence(decision)
          }),
          "MCP tool call denied by policy",
          "call-decision",
          normalized.toolName
        )
      );
    }

    return this.withPrependedAuditEvents(
      preparedAuditEvents,
      this.denyEnvelope(envelope, decision, "MCP tool call denied by policy", "call-decision", normalized.toolName)
    );
  }

  private async resolveApproval(
    line: string,
    envelope: JsonRpcRequest,
    hook: ApprovalHook,
    bytes: number,
    normalized: NormalizedToolCall,
    decision: PolicyDecision
  ): Promise<() => ProxyFrameResult> {
    const revision = this.policyRevision;
    const tool = this.discovery.get(normalized.toolName);
    const approvalStartedAt = Date.now();
    const waitStart = performance.now();
    const settings = this.compiled.toolSettings(this.options.profileId, normalized.toolName);
    const changed = settings?.mode ? !settings.sha256 || settings.sha256 !== tool?.descriptorHash : undefined;
    const outcome = await this.approvals.callApprovalHook(hook, normalized, decision, changed).then(
      (approval) => ({ approval }),
      (error: unknown) => ({ error })
    );
    const wait = Math.min(2147483647, Math.floor(performance.now() - waitStart));
    // The bridge invokes this continuation in its serialized commit queue. Restore
    // the original frame's correlation even if other frames completed meanwhile.
    return AsyncLocalStorage.bind(() => {
      this.reservations.delete(envelope.id);
      this.approvalBytes -= bytes;
      const finalDecision = finishApproval(
        decision,
        outcome,
        revision === this.policyRevision,
        !!tool && this.discovery.get(normalized.toolName) === tool
      );
      this.auditCorrelator.setDuration(approvalStartedAt);
      if (finalDecision.action === "allow") {
        const duplicate = this.denyDuplicatePendingRequest(
          envelope,
          this.pendingRequestMethods,
          "client JSON-RPC request id already has a pending upstream response"
        );
        if (duplicate) {
          return duplicate;
        }
        const pendingDenied = this.denyPendingCapacityExceeded(envelope, this.pendingRequestMethods, "client");
        if (pendingDenied) {
          return pendingDenied;
        }
        this.pendingRequestMethods.remember(
          envelope,
          this.policyRevision,
          this.compiled.toolSettings(this.options.profileId, normalized.toolName)?.policy?.result,
          finalDecision,
          this.options.auditCompletion ? wait : undefined
        );
        return {
          forwardLine: line,
          auditEvents: [this.audit.event("call-decision", finalDecision, normalized.toolName)]
        };
      }

      return this.denyEnvelope(
        envelope,
        finalDecision,
        "MCP tool call denied by policy",
        "call-decision",
        normalized.toolName,
        wait
      );
    });
  }

  handleServerLine(line: string): ProxyFrameResult {
    return this.auditCorrelator.runFrame("upstream_to_client", () => this.handleServerFrame(line));
  }

  private handleServerFrame(line: string): ProxyFrameResult {
    const parsed = parseJsonLine(line, this.maxFrameBytes, this.maxJsonDepth);
    if (!parsed.ok) {
      const decision = denyDecision(parsed.reason, { code: parsed.code });
      return {
        auditEvents: [this.audit.event("error", decision)]
      };
    }

    const envelope = parsed.value;
    this.auditCorrelator.attachEnvelope(envelope);
    if (isJsonRpcRequest(envelope)) {
      this.auditCorrelator.setDirection("server_origin");
      const methodDecision = evaluateServerOriginMethod(envelope, this.policy);
      if (methodDecision.action !== "allow") {
        return this.denyEnvelope(envelope, methodDecision, "MCP method denied by policy", "method-denied");
      }

      const shapeDenied = this.denyInvalidServerOriginMethodShape(envelope);
      if (shapeDenied) {
        return shapeDenied;
      }

      const duplicatePending = this.denyDuplicatePendingRequest(
        envelope,
        this.pendingServerOriginMethods,
        "upstream server JSON-RPC request id already has a pending client response"
      );
      if (duplicatePending) {
        return duplicatePending;
      }

      const requestSanitized = sanitizeJsonRpcRequestEnvelope(envelope);
      const requestSanitizeAuditEvents = this.audit.requestRedaction("upstream", requestSanitized.redaction);
      const pendingDenied = this.denyPendingCapacityExceeded(
        requestSanitized.envelope,
        this.pendingServerOriginMethods,
        "upstream"
      );
      if (pendingDenied) {
        return this.withPrependedAuditEvents(requestSanitizeAuditEvents, pendingDenied);
      }
      this.pendingServerOriginMethods.remember(requestSanitized.envelope, this.policyRevision);
      return {
        forwardLine: requestSanitized.redaction.applied ? JSON.stringify(requestSanitized.envelope) : line,
        auditEvents: requestSanitizeAuditEvents
      };
    }

    const errorSanitized = sanitizeUpstreamError(envelope, this.policy.redaction);
    const envelopeSanitized = sanitizeJsonRpcResponseEnvelope(errorSanitized.envelope);
    const sanitized = {
      envelope: envelopeSanitized.envelope,
      redactionApplied: errorSanitized.redaction.applied || envelopeSanitized.redaction.applied
    };

    const pendingRequest = this.pendingRequestMethods.take(sanitized.envelope);
    const sanitizeAuditEvents = [
      ...this.audit.upstreamError(errorSanitized.redaction),
      ...this.audit.responseRedaction("upstream", envelopeSanitized.redaction)
    ];
    if (!pendingRequest) {
      return {
        auditEvents: [
          ...sanitizeAuditEvents,
          this.audit.event(
            "error",
            denyDecision("upstream JSON-RPC response did not match a pending client request", {
              code: "jsonrpc.unmatched_response"
            })
          )
        ]
      };
    }

    if (pendingRequest.method !== "tools/list") {
      const { timing } = pendingRequest;
      const inspection: { result?: ResultOutcome } | undefined = this.replay ?? (timing ? {} : undefined);
      const frame =
        pendingRequest.resultPolicy && "result" in sanitized.envelope
          ? handleToolResult(
              sanitized.envelope,
              pendingRequest.resultPolicy,
              pendingRequest.origin,
              this.maxFrameBytes,
              this.audit,
              sanitizeAuditEvents,
              inspection
            )
          : {
              forwardLine: sanitized.redactionApplied ? JSON.stringify(sanitized.envelope) : line,
              auditEvents: sanitizeAuditEvents
            };
      if (!timing) return frame;
      const result = sanitized.envelope.result;
      const outcome = inspection?.result?.status;
      const status: CallCompletion["status"] =
        "error" in sanitized.envelope
          ? "upstream_error"
          : outcome === "denied" || outcome === "invalid_format"
            ? outcome
            : isRecord(result) && result.isError === true
              ? "tool_error"
              : (outcome ?? "forwarded");
      const completion = this.audit.completion(timing.decision, {
        status,
        approvalWaitMs: timing.approvalWaitMs,
        durationMs: Math.min(2147483647, timing.approvalWaitMs + Math.floor(performance.now() - timing.start))
      });
      return { ...frame, auditEvents: [...frame.auditEvents, completion] };
    }
    const responseLine = sanitized.redactionApplied ? JSON.stringify(sanitized.envelope) : line;
    if (pendingRequest.policyRevision !== this.policyRevision) {
      return this.rejectDiscovery(sanitized.envelope, sanitizeAuditEvents, "policy changed during discovery");
    }
    if ("error" in sanitized.envelope) {
      this.discovery.clear();
      return { forwardLine: responseLine, auditEvents: sanitizeAuditEvents };
    }
    const result = this.discovery.acceptPage(
      sanitized.envelope,
      this.compiled,
      this.options.profileId,
      Buffer.byteLength(line, "utf8")
    );
    if (!result) {
      return this.rejectDiscovery(sanitized.envelope, sanitizeAuditEvents, "invalid or oversized discovery chain");
    }
    this.discoveryGeneration++;
    this.auditCorrelator.markDiscoveryAccepted();
    if (result.changes) {
      const mode = this.policy.profiles.find((p) => p.id === this.options.profileId)?.toolTrust?.mode;
      sanitizeAuditEvents.push(
        this.audit.event("discovery-filtered", {
          schemaVersion: "msp.decision.v1",
          action: mode === "report" ? "allow" : mode === "review" ? "approval_required" : "deny",
          evidence: [{ code: "tool.definition_changed", reason: result.changes + " tool definition difference(s)" }]
        })
      );
    }

    return {
      forwardLine: JSON.stringify(result.envelope),
      auditEvents: [
        ...sanitizeAuditEvents,
        ...this.audit.discovery(result.filteredCount, result.sanitizedMalformedResult)
      ]
    };
  }

  private rejectDiscovery(envelope: JsonRpcResponse, events: readonly AuditEvent[], reason: string): ProxyFrameResult {
    const decision = denyDecision(reason, { code: "jsonrpc.invalid", method: "tools/list" });
    return {
      forwardLine: encodeJsonRpcError(envelope.id, invalidRequestErrorCode, "restart tool discovery", decision),
      auditEvents: [...events, this.audit.event("error", decision)]
    };
  }

  private denyDuplicatePendingRequest(
    envelope: JsonRpcRequestEnvelope,
    pending: RequestTracker,
    reason: string
  ): ProxyFrameResult | undefined {
    if (
      !hasJsonRpcRequestId(envelope) ||
      (!pending.has(envelope.id) && !(pending === this.pendingRequestMethods && this.reservations.has(envelope.id)))
    ) {
      return undefined;
    }
    return this.denyEnvelope(
      envelope,
      denyDecision(reason, {
        code: "jsonrpc.invalid",
        method: envelope.method
      }),
      "MCP request denied by proxy protocol state",
      "error"
    );
  }

  private denyPendingCapacityExceeded(
    envelope: JsonRpcRequestEnvelope,
    pending: RequestTracker,
    direction: "client" | "upstream"
  ): ProxyFrameResult | undefined {
    if (
      !hasJsonRpcRequestId(envelope) ||
      pending.size + (direction === "client" ? this.reservations.size : 0) < this.maxPendingRequests
    ) {
      return undefined;
    }
    return this.denyEnvelope(
      envelope,
      denyDecision(`${direction} pending request limit exceeded`, {
        code: "jsonrpc.invalid",
        method: envelope.method
      }),
      "MCP request denied by proxy protocol state",
      "error"
    );
  }

  private denyInvalidDiscoveryRequest(envelope: JsonRpcRequestEnvelope): ProxyFrameResult | undefined {
    if (envelope.method !== "tools/list") {
      return undefined;
    }

    if (!this.discovery.accepts(envelope.params)) {
      return this.denyInvalidClientMessage(
        envelope,
        "unexpected tools/list cursor",
        "MCP request denied by proxy protocol state"
      );
    }
    if (this.pendingRequestMethods.hasDiscovery(this.policyRevision)) {
      return this.denyEnvelope(
        envelope,
        denyDecision("tools/list discovery request already has a pending upstream response", {
          code: "jsonrpc.invalid",
          method: "tools/list"
        }),
        "MCP request denied by proxy protocol state",
        "error"
      );
    }
    return undefined;
  }

  private denyInvalidMethodShape(envelope: JsonRpcRequestEnvelope): ProxyFrameResult | undefined {
    if (requestMethodIdsRequired.has(envelope.method) && !hasJsonRpcRequestId(envelope)) {
      return this.denyInvalidClientMessage(
        envelope,
        "MCP request method must include a JSON-RPC id",
        "MCP request denied by proxy protocol state"
      );
    }
    if (notificationMethods.has(envelope.method) && hasJsonRpcRequestId(envelope)) {
      return this.denyInvalidClientMessage(
        envelope,
        "MCP notification method must not include a JSON-RPC id",
        "MCP notification denied by proxy protocol state"
      );
    }
    return undefined;
  }

  private denyInvalidServerOriginMethodShape(envelope: JsonRpcRequestEnvelope): ProxyFrameResult | undefined {
    if (envelope.method === "ping" && !hasJsonRpcRequestId(envelope)) {
      return this.denyEnvelope(
        envelope,
        denyDecision("server-origin ping must include a JSON-RPC id", {
          code: "jsonrpc.invalid",
          method: envelope.method
        }),
        "MCP method denied by policy",
        "method-denied"
      );
    }
    return undefined;
  }

  private denyInvalidClientMessage(
    envelope: JsonRpcRequestEnvelope,
    reason: string,
    message: string
  ): ProxyFrameResult {
    const decision = denyDecision(reason, {
      code: "jsonrpc.invalid",
      method: envelope.method
    });
    return {
      responseLine: encodeJsonRpcError(
        hasJsonRpcRequestId(envelope) ? envelope.id : null,
        invalidRequestErrorCode,
        message,
        decision
      ),
      auditEvents: [this.audit.event("error", decision, undefined, envelope.method)]
    };
  }

  private denyEnvelope(
    envelope: JsonRpcRequestEnvelope,
    decision: PolicyDecision,
    message: string,
    kind: "method-denied" | "call-decision" | "error",
    toolName?: string,
    approvalWaitMs = 0
  ): ProxyFrameResult {
    const auditEvent = this.audit.event(kind, decision, toolName, envelope.method);
    const auditEvents = [auditEvent];
    if (
      this.options.auditCompletion &&
      kind === "call-decision" &&
      decision.schemaVersion === "msp.decision.v2" &&
      decision.action === "deny"
    ) {
      auditEvents.push(
        this.audit.completion(decision, { status: "call_denied", durationMs: approvalWaitMs, approvalWaitMs })
      );
    }
    if (!hasJsonRpcRequestId(envelope)) {
      return {
        auditEvents
      };
    }

    return {
      responseLine: encodeJsonRpcError(envelope.id, policyDeniedErrorCode, message, decision),
      auditEvents
    };
  }

  private withPrependedAuditEvents(auditEvents: readonly AuditEvent[], result: ProxyFrameResult): ProxyFrameResult {
    if (auditEvents.length === 0) {
      return result;
    }
    return {
      ...result,
      auditEvents: [...auditEvents, ...result.auditEvents]
    };
  }
}

function readToolCallName(envelope: JsonRpcEnvelope): string {
  const params = isRecord(envelope.params) ? envelope.params : {};
  return typeof params["name"] === "string" ? params["name"] : "";
}

function evaluateServerOriginMethod(
  envelope: JsonRpcEnvelope & { readonly method: string },
  policy: PolicyDocument
): PolicyDecision {
  const policyDecision = evaluateEnvelopeMethod(envelope, policy);
  if (policyDecision.action !== "allow") {
    return policyDecision;
  }

  if (!upstreamServerOriginAllowedMethods.has(envelope.method)) {
    return denyDecision("MCP method is not allowed from upstream server", {
      code: "method.server_origin_disallowed",
      method: envelope.method
    });
  }

  if (envelope.method === "ping" && !hasNoParamsOrEmptyObjectParams(envelope)) {
    return denyDecision("server-origin ping must not carry params", {
      code: "method.server_origin_ping_params",
      method: envelope.method
    });
  }

  return policyDecision;
}

function hasNoParamsOrEmptyObjectParams(envelope: JsonRpcEnvelope): boolean {
  if (envelope.params === undefined) {
    return true;
  }

  return isRecord(envelope.params) && Object.keys(envelope.params).length === 0;
}

function isEmptyPingResponse(envelope: JsonRpcEnvelope): boolean {
  return isRecord(envelope.result) && Object.keys(envelope.result).length === 0 && envelope.error === undefined;
}

function resolvePositiveInteger(value: number | undefined, fallback: number): number {
  if (value === undefined || !Number.isSafeInteger(value) || value < 1) {
    return fallback;
  }

  return value;
}

export function createPolicySnapshot(policy: PolicyDocument, profileId: string) {
  const compiled = compilePolicy(policy);
  if (!compiled.policy.profiles.some((profile) => profile.id === profileId))
    throw new TypeError("replacement policy does not contain the active profile");
  return compiled;
}
