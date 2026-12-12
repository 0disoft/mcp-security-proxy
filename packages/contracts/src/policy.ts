/** @public */
export const POLICY_SCHEMA_VERSION = "msp.policy.v1" as const;

/** @public */
export const POLICY_ACTIONS = ["allow", "deny", "approval_required"] as const;
/** @public */
export const CAPABILITIES = [
  "file-read",
  "file-write",
  "shell",
  "network",
  "secret",
  "database",
  "browser",
  "workflow",
  "unknown"
] as const;
/** @public */
export const AUDIT_DESTINATIONS = ["file", "stdout"] as const;
/** @public */
export const AUDIT_FAILURE_ACTIONS = ["fail_closed", "warn_and_continue"] as const;
/** @public */
export const REDACTION_DETECTOR_KINDS = ["secret_like", "environment_value", "path", "prompt"] as const;

/** @public */
export const MVP_ALLOWED_METHODS = [
  "initialize",
  "notifications/initialized",
  "ping",
  "tools/list",
  "tools/call"
] as const;

/** @public */
export type PolicySchemaVersion = typeof POLICY_SCHEMA_VERSION;
/** @public */
export type MvpAllowedMethod = (typeof MVP_ALLOWED_METHODS)[number];
/** @public */
export type PolicyAction = (typeof POLICY_ACTIONS)[number];
/** @public */
export type DefaultAction = "deny";

/** @public */
export type Capability = (typeof CAPABILITIES)[number];

/** @public */
export interface MethodPolicy {
  readonly allowedMethods: readonly string[];
  readonly denyUnsupported: boolean;
}

/** @public */
export interface PathRule {
  readonly allowedRoots?: readonly string[];
  readonly deniedRoots?: readonly string[];
}

/** @public */
export interface CommandRule {
  readonly executable: string;
  readonly argv?: readonly string[];
}

/** @public */
export interface NetworkRule {
  readonly domains?: readonly string[];
  readonly ips?: readonly string[];
}

/** @public */
export interface SecretRule {
  readonly labels: readonly string[];
}

/** @public */
export interface PolicyRule {
  readonly id: string;
  readonly action: PolicyAction;
  readonly tools?: readonly string[];
  readonly capabilities?: readonly Capability[];
  readonly methods?: readonly string[];
  readonly paths?: PathRule;
  readonly commands?: readonly CommandRule[];
  readonly networks?: readonly NetworkRule[];
  readonly secrets?: SecretRule;
}

/** @public */
export interface AuditPolicy {
  readonly destination: (typeof AUDIT_DESTINATIONS)[number];
  readonly path?: string;
  readonly onFailure: (typeof AUDIT_FAILURE_ACTIONS)[number];
  readonly includeRawArguments: false;
  readonly includeFullPaths: false;
}

/** @public */
export interface RedactionDetector {
  readonly id: string;
  readonly kind: (typeof REDACTION_DETECTOR_KINDS)[number];
  readonly replacement: string;
}

/** @public */
export interface RedactionPolicy {
  readonly detectors: readonly RedactionDetector[];
}

/** @public */
export interface ServerProfile {
  readonly id: string;
  readonly defaultAction: DefaultAction;
  readonly rules: readonly PolicyRule[];
  readonly audit: AuditPolicy;
}

/** @public */
export interface PolicyDocument {
  readonly schemaVersion: PolicySchemaVersion;
  readonly defaultAction: DefaultAction;
  readonly methodPolicy: MethodPolicy;
  readonly profiles: readonly ServerProfile[];
  readonly redaction?: RedactionPolicy;
}

/** @public */
export function createDenyByDefaultPolicy(profileId = "default"): PolicyDocument {
  return {
    schemaVersion: POLICY_SCHEMA_VERSION,
    defaultAction: "deny",
    methodPolicy: {
      allowedMethods: MVP_ALLOWED_METHODS,
      denyUnsupported: true
    },
    profiles: [
      {
        id: profileId,
        defaultAction: "deny",
        rules: [],
        audit: {
          destination: "stdout",
          onFailure: "fail_closed",
          includeRawArguments: false,
          includeFullPaths: false
        }
      }
    ]
  };
}
