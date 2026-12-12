export const POLICY_SCHEMA_VERSION = "msp.policy.v1" as const;

export const POLICY_ACTIONS = ["allow", "deny", "approval_required"] as const;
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
export const AUDIT_DESTINATIONS = ["file", "stdout"] as const;
export const AUDIT_FAILURE_ACTIONS = ["fail_closed", "warn_and_continue"] as const;
export const REDACTION_DETECTOR_KINDS = ["secret_like", "environment_value", "path", "prompt"] as const;

export const MVP_ALLOWED_METHODS = [
  "initialize",
  "notifications/initialized",
  "ping",
  "tools/list",
  "tools/call"
] as const;

export const POLICY_V2 = "msp.policy.v2" as const;
export type PolicySchemaVersion = typeof POLICY_SCHEMA_VERSION | typeof POLICY_V2;
export interface RoleBinding {
  readonly id: string;
  readonly tool: string;
  readonly pointer: string;
  readonly kind: "path" | "network" | "command" | "secret";
  readonly capability: Capability;
}
export type MvpAllowedMethod = (typeof MVP_ALLOWED_METHODS)[number];
export type PolicyAction = (typeof POLICY_ACTIONS)[number];
export type DefaultAction = "deny";

export type Capability = (typeof CAPABILITIES)[number];

export interface MethodPolicy {
  readonly allowedMethods: readonly string[];
  readonly denyUnsupported: boolean;
}

export interface PathRule {
  readonly allowedRoots?: readonly string[];
  readonly deniedRoots?: readonly string[];
}

export interface CommandRule {
  readonly executable: string;
  readonly argv?: readonly string[];
}

export interface NetworkRule {
  readonly domains?: readonly string[];
  readonly ips?: readonly string[];
}

export interface SecretRule {
  readonly labels: readonly string[];
}

export interface PolicyRule {
  readonly bindingId?: string;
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

export interface AuditPolicy {
  readonly destination: (typeof AUDIT_DESTINATIONS)[number];
  readonly path?: string;
  readonly onFailure: (typeof AUDIT_FAILURE_ACTIONS)[number];
  readonly includeRawArguments: false;
  readonly includeFullPaths: false;
}

export interface RedactionDetector {
  readonly id: string;
  readonly kind: (typeof REDACTION_DETECTOR_KINDS)[number];
  readonly replacement: string;
}

export interface RedactionPolicy {
  readonly detectors: readonly RedactionDetector[];
}

export interface ServerProfile {
  readonly serverId?: string;
  readonly discovery?: readonly string[];
  readonly bindings?: readonly RoleBinding[];
  readonly toolTrust?: ToolTrust;
  readonly toolPolicies?: readonly ToolPolicy[];
  readonly id: string;
  readonly defaultAction: DefaultAction;
  readonly rules: readonly PolicyRule[];
  readonly audit: AuditPolicy;
}

export interface PolicyDocument {
  readonly schemaVersion: PolicySchemaVersion;
  readonly defaultAction: DefaultAction;
  readonly methodPolicy: MethodPolicy;
  readonly profiles: readonly ServerProfile[];
  readonly redaction?: RedactionPolicy;
}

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

export interface ToolBaseline {
  readonly serverId: string;
  readonly tools: readonly { readonly name: string; readonly sha256: string }[];
}
export interface ToolTrust {
  readonly mode: "report" | "deny" | "review";
  readonly baseline: ToolBaseline;
}
export interface ArgumentConstraint {
  readonly path: readonly string[];
  readonly type: "string" | "boolean" | "number" | "integer";
  readonly required?: boolean;
  readonly allowed?: readonly (string | boolean | number)[];
  readonly min?: number;
  readonly max?: number;
}
export interface ToolResultPolicy {
  readonly format: "text";
  readonly maxBytes: number;
  readonly sensitive: "deny" | "redact";
}
export interface JsonResultPolicy {
  readonly format: "json";
  readonly maxBytes: number;
  readonly maxDepth: number;
  readonly maxItems: number;
  readonly allow: readonly string[];
  readonly exclude?: readonly string[];
  readonly mask?: readonly string[];
}
export type ResultPolicy = ToolResultPolicy | JsonResultPolicy;
export interface ToolPolicy {
  readonly name: string;
  readonly capabilities?: readonly Capability[];
  readonly arguments?: readonly ArgumentConstraint[];
  readonly result?: ResultPolicy;
}

export interface ServerProfileV2 extends ServerProfile {
  readonly serverId: string;
  readonly discovery: readonly string[];
  readonly bindings: readonly RoleBinding[];
}
export interface PolicyDocumentV2 extends PolicyDocument {
  readonly schemaVersion: typeof POLICY_V2;
  readonly profiles: readonly ServerProfileV2[];
}
export function createDenyByDefaultPolicyV2(profileId = "default", serverId = profileId): PolicyDocumentV2 {
  const base = createDenyByDefaultPolicy(profileId);
  return {
    ...base,
    schemaVersion: POLICY_V2,
    profiles: base.profiles.map((p) => ({ ...p, serverId, discovery: [], bindings: [] }))
  };
}
