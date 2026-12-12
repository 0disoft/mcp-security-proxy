import {
  AUDIT_EVENT_SCHEMA_VERSION,
  type AuditEvent,
  type AuditCorrelation,
  type AuditEventKind,
  type PolicyDecision,
  type RedactionSummary
} from "@0disoft/mcp-security-proxy-contracts";

/** @public */
export interface CreateAuditEventOptions {
  readonly kind: AuditEventKind;
  readonly profileId: string;
  readonly decision: PolicyDecision;
  readonly redaction: RedactionSummary;
  readonly toolName?: string;
  readonly method?: string;
  readonly correlation?: AuditCorrelation;
}

/** @public */
export function createAuditEvent(options: CreateAuditEventOptions): AuditEvent {
  return {
    ...(options.decision.schemaVersion === "msp.decision.v2"
      ? {
          schemaVersion: "msp.audit-event.v2" as const,
          serverId: options.decision.serverId,
          policyRevision: options.decision.policyRevision
        }
      : { schemaVersion: AUDIT_EVENT_SCHEMA_VERSION }),
    kind: options.kind,
    profileId: options.profileId,
    ...(options.toolName ? { toolName: options.toolName } : {}),
    ...(options.method ? { method: options.method } : {}),
    decision: options.decision,
    redaction: options.redaction,
    ...(options.correlation ? { correlation: options.correlation } : {})
  };
}

/** @public */
export function formatAuditEventJsonLine(event: AuditEvent): string {
  return `${JSON.stringify(event)}\n`;
}
