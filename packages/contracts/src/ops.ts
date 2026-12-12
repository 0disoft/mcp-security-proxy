/** @public */
export const OPS_EVENT_SCHEMA_VERSION = "msp.ops-event.v1" as const;
/** @public */
export const OPS_EVENT_KINDS = ["lifecycle", "policy"] as const;
/** @public */
export const OPS_LIFECYCLE_EVENTS = ["proxy.start", "proxy.stop"] as const;
/** @public */
export const OPS_POLICY_EVENTS = ["policy.reload_applied", "policy.reload_rejected"] as const;
/** @public */
export const POLICY_RELOAD_REJECTION_CODES = [
  "read_failed",
  "invalid_policy",
  "profile_missing",
  "audit_changed",
  "watch_failed",
  "verification_failed",
  "access_expanded",
  "runtime_validation_failed"
] as const;

/** @public */
export type OpsEventSchemaVersion = typeof OPS_EVENT_SCHEMA_VERSION;
/** @public */
export type OpsEventKind = (typeof OPS_EVENT_KINDS)[number];
/** @public */
export type OpsLifecycleEvent = (typeof OPS_LIFECYCLE_EVENTS)[number];
/** @public */
export type OpsPolicyEvent = (typeof OPS_POLICY_EVENTS)[number];
/** @public */
export type PolicyReloadRejectionCode = (typeof POLICY_RELOAD_REJECTION_CODES)[number];

/** @public */
export const LATENCY_BOUNDS_MS = Object.freeze([1, 5, 10, 50, 100, 500, 1000, 5000] as const);
/** @public */
export type LatencyHistograms = Readonly<Record<"evaluation" | "approval" | "audit" | "transport", readonly number[]>>;
/** @public */
export interface StdioProxyMetrics {
  readonly latency?: LatencyHistograms;
  readonly clientFrames: number;
  readonly upstreamFrames: number;
  readonly clientFramesForwarded: number;
  readonly upstreamFramesForwarded: number;
  readonly clientDenials: number;
  readonly upstreamDenials: number;
  readonly protocolResponsesWritten: number;
  readonly auditEventsWritten: number;
  readonly auditWriteFailures: number;
  readonly policyReloadsApplied: number;
  readonly policyReloadsRejected: number;
}

/** @public */
export interface PolicyChange {
  readonly previousRevision: string;
  readonly candidateRevision: string;
  readonly verification: "passed" | "verification_failed" | "access_expanded";
}
/** @public */
export type StdioProxyOpsEvent =
  | {
      readonly schemaVersion: OpsEventSchemaVersion;
      readonly timestamp: string;
      readonly kind: "lifecycle";
      readonly event: "proxy.start";
      readonly change?: PolicyChange;
      readonly profileId: string;
      readonly maxFrameBytes: number;
      readonly maxJsonDepth?: number;
      readonly metrics: StdioProxyMetrics;
    }
  | {
      readonly schemaVersion: OpsEventSchemaVersion;
      readonly timestamp: string;
      readonly kind: "lifecycle";
      readonly event: "proxy.stop";
      readonly profileId: string;
      readonly exitCode: number;
      readonly elapsedMs: number;
      readonly metrics: StdioProxyMetrics;
    }
  | {
      readonly schemaVersion: OpsEventSchemaVersion;
      readonly timestamp: string;
      readonly kind: "policy";
      readonly event: "policy.reload_applied";
      readonly change?: PolicyChange;
      readonly profileId: string;
      readonly revision: number;
      readonly metrics: StdioProxyMetrics;
    }
  | {
      readonly schemaVersion: OpsEventSchemaVersion;
      readonly timestamp: string;
      readonly kind: "policy";
      readonly event: "policy.reload_rejected";
      readonly change?: PolicyChange;
      readonly profileId: string;
      readonly reasonCode: PolicyReloadRejectionCode;
      readonly metrics: StdioProxyMetrics;
    };
