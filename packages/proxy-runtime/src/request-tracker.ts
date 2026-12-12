import type {
  InvocationDecision,
  ResultPolicy,
  InvocationIdentity,
  PolicyDecision
} from "@0disoft/mcp-security-proxy-contracts";
import type { JsonRpcId, JsonRpcResponse } from "@0disoft/mcp-security-proxy-mcp-adapter";
import type { AuditCorrelator, PendingAuditCorrelation } from "./audit-correlation.js";
import { hasJsonRpcRequestId, type JsonRpcRequestEnvelope } from "./envelope.js";

interface PendingRequest {
  readonly timing?: { decision: InvocationDecision; start: number; approvalWaitMs: number };
  readonly origin: InvocationIdentity | undefined;
  readonly resultPolicy: ResultPolicy | undefined;
  readonly method: string;
  readonly expiresAt: number;
  readonly correlation: PendingAuditCorrelation;
  readonly policyRevision: number;
}

export class RequestTracker {
  private readonly pending = new Map<JsonRpcId, PendingRequest>();
  constructor(
    private readonly audit: AuditCorrelator,
    private readonly ttlMs: number,
    private readonly serverOrigin = false
  ) {}

  remember(
    envelope: JsonRpcRequestEnvelope,
    policyRevision: number,
    resultPolicy?: ResultPolicy,
    decision?: PolicyDecision,
    approvalWaitMs?: number
  ) {
    if (!hasJsonRpcRequestId(envelope)) {
      return;
    }
    this.pending.set(envelope.id, {
      ...(approvalWaitMs !== undefined && decision?.schemaVersion === "msp.decision.v2"
        ? { timing: { decision, start: performance.now(), approvalWaitMs } }
        : {}),
      origin:
        decision?.schemaVersion === "msp.decision.v2"
          ? {
              serverId: decision.serverId,
              profileId: decision.profileId,
              policyRevision: decision.policyRevision,
              descriptorHash: decision.descriptorHash,
              invocationId: decision.invocationId,
              discoveryGeneration: decision.discoveryGeneration
            }
          : undefined,
      resultPolicy,
      method: envelope.method,
      expiresAt: performance.now() + this.ttlMs,
      correlation: this.audit.snapshotPending(envelope.method),
      policyRevision
    });
  }

  take(envelope: JsonRpcResponse) {
    this.evictExpired();
    const entry = this.pending.get(envelope.id);
    if (entry) {
      this.pending.delete(envelope.id);
      this.audit.matchPending(entry.correlation, this.serverOrigin ? "server_origin" : undefined);
    }
    return entry;
  }

  has(id: JsonRpcId) {
    this.evictExpired();
    return this.pending.has(id);
  }

  get size() {
    this.evictExpired();
    return this.pending.size;
  }

  hasDiscovery(revision: number) {
    this.evictExpired();
    for (const entry of this.pending.values()) {
      if (entry.policyRevision === revision && entry.method === "tools/list") {
        return true;
      }
    }
    return false;
  }

  private evictExpired() {
    // A fixed TTL and a monotonic clock keep Map insertion order equal to expiry order.
    const now = performance.now();
    for (const [key, value] of this.pending) {
      if (value.expiresAt > now) break;
      this.pending.delete(key);
    }
  }
}
