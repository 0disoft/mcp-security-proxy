import type { PolicyDecision, InvocationDecision } from "./decision.js";

/** @public */
export const AUDIT_EVENT_SCHEMA_VERSION = "msp.audit-event.v1" as const;
/** @public */
export const AUDIT_EVENT_KINDS = ["method-denied", "discovery-filtered", "call-decision", "error"] as const;

/** @public */
export const AUDIT_EVENT_V2 = "msp.audit-event.v2" as const;
/** @public */
export type AuditEventSchemaVersion = typeof AUDIT_EVENT_SCHEMA_VERSION | typeof AUDIT_EVENT_V2;
/** @public */
export type AuditEventKind = (typeof AUDIT_EVENT_KINDS)[number];
/** @public */
export const AUDIT_CORRELATION_VERSION = "msp.audit-correlation.v2" as const;
/** @public */
export const AUDIT_DIRECTIONS = ["client_to_upstream", "upstream_to_client", "server_origin", "runtime"] as const;
/** @public */
export const JSON_RPC_ID_TYPES = ["string", "number", "null", "absent"] as const;

/** @public */
export interface AuditCorrelation {
  readonly correlationVersion: typeof AUDIT_CORRELATION_VERSION;
  readonly sessionId: string;
  readonly sequence: number;
  readonly direction: (typeof AUDIT_DIRECTIONS)[number];
  readonly transport: "stdio";
  readonly transportEventId: string;
  readonly jsonRpcIdHash?: string;
  readonly jsonRpcIdType: (typeof JSON_RPC_ID_TYPES)[number];
  readonly method?: string;
  readonly matchedRequestMethod?: string;
  readonly discoveryGeneration: number;
  readonly pendingAgeMs?: number;
  readonly durationMs?: number;
}

/** @public */
export interface RedactionSummary {
  readonly applied: boolean;
  readonly counts: Readonly<Record<string, number>>;
}

/** @public */
export const CALL_COMPLETION_STATUSES = [
  "forwarded",
  "redacted",
  "denied",
  "invalid_format",
  "call_denied",
  "upstream_error",
  "tool_error"
] as const;
/** @public */
export interface CallCompletion {
  readonly status: (typeof CALL_COMPLETION_STATUSES)[number];
  readonly durationMs: number;
  readonly approvalWaitMs: number;
}
/** @public */
export type AuditEvent =
  | (Omit<AuditFields, "kind" | "decision"> & {
      readonly kind: "call-completed";
      readonly completion: CallCompletion;
      readonly schemaVersion: typeof AUDIT_EVENT_V2;
      readonly serverId: string;
      readonly policyRevision: string;
      readonly decision: InvocationDecision;
    })
  | (AuditFields &
      (
        | { readonly schemaVersion: typeof AUDIT_EVENT_SCHEMA_VERSION }
        | { readonly schemaVersion: typeof AUDIT_EVENT_V2; readonly serverId: string; readonly policyRevision: string }
      ));
/** @public */
export interface AuditFields {
  readonly kind: AuditEventKind;
  readonly profileId: string;
  readonly toolName?: string;
  readonly method?: string;
  readonly decision: PolicyDecision;
  readonly redaction: RedactionSummary;
  readonly correlation?: AuditCorrelation;
}
