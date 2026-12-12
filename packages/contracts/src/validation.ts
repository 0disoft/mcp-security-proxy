import { isToolPolicies, isToolTrust } from "./tool-validation.js";
export { isToolBaseline } from "./tool-validation.js";
import {
  AUDIT_DESTINATIONS,
  AUDIT_FAILURE_ACTIONS,
  MVP_ALLOWED_METHODS,
  POLICY_ACTIONS,
  POLICY_SCHEMA_VERSION,
  POLICY_V2,
  type RoleBinding,
  REDACTION_DETECTOR_KINDS,
  type AuditPolicy,
  type CommandRule,
  type MethodPolicy,
  type NetworkRule,
  type PathRule,
  type PolicyDocument,
  type PolicyRule,
  type RedactionDetector,
  type RedactionPolicy,
  type SecretRule,
  type ServerProfile
} from "./policy.js";
import { DECISION_SCHEMA_VERSION } from "./decision.js";
import { AUDIT_EVENT_SCHEMA_VERSION } from "./audit.js";
import { OPS_EVENT_SCHEMA_VERSION } from "./ops.js";

import {
  invalid,
  isNonEmptyString,
  isRecord,
  parseCapabilityArray,
  parseStringArray,
  valid,
  type ValidationResult
} from "./validation-common.js";
export type { ValidationResult } from "./validation-common.js";
export { validateNormalizedToolCall, validateToolListCapture } from "./call-validation.js";
/** @public */
export function parsePolicyDocumentJson(text: string): ValidationResult<PolicyDocument> {
  let parsed: unknown;
  try {
    parsed = JSON.parse(text) as unknown;
  } catch {
    return invalid("policy JSON is invalid");
  }
  return validatePolicyDocument(parsed);
}

const policyActions = new Set<string>(POLICY_ACTIONS);
const allowedMcpMethods = new Set<string>(MVP_ALLOWED_METHODS);
const auditDestinations = new Set<string>(AUDIT_DESTINATIONS);
const auditFailureActions = new Set<string>(AUDIT_FAILURE_ACTIONS);
const redactionDetectorKinds = new Set<string>(REDACTION_DETECTOR_KINDS);

/** @public */
export function validatePolicyDocument(value: unknown): ValidationResult<PolicyDocument> {
  const errors: string[] = [];
  if (!isRecord(value)) {
    return invalid("policy must be an object");
  }

  validateKnownProperties(
    value,
    "policy",
    ["schemaVersion", "defaultAction", "methodPolicy", "profiles", "redaction"],
    errors
  );
  const v2 = value.schemaVersion === POLICY_V2;
  if (!v2 && value["schemaVersion"] !== POLICY_SCHEMA_VERSION) {
    errors.push(`schemaVersion must be ${POLICY_SCHEMA_VERSION}`);
  }
  if (value["defaultAction"] !== "deny") {
    errors.push("defaultAction must be deny");
  }

  const methodPolicy = parseMethodPolicy(value["methodPolicy"], errors);

  const profiles = parseProfiles(value["profiles"], errors, v2);
  const redaction = parseRedaction(value["redaction"], "redaction", errors);

  if (errors.length > 0 || !methodPolicy || !profiles) {
    return invalid(...errors);
  }
  const document: PolicyDocument = {
    schemaVersion: v2 ? POLICY_V2 : POLICY_SCHEMA_VERSION,
    defaultAction: "deny",
    methodPolicy,
    profiles,
    ...(redaction ? { redaction } : {})
  };
  return valid(document);
}

/** @public */
export function knownSchemaVersions(
  version: PolicyDocument["schemaVersion"] = POLICY_SCHEMA_VERSION
): readonly string[] {
  if (version === POLICY_V2)
    return [POLICY_V2, "msp.decision.v2", "msp.audit-event.v2", OPS_EVENT_SCHEMA_VERSION, "msp.fleet.v2"];
  return [POLICY_SCHEMA_VERSION, DECISION_SCHEMA_VERSION, AUDIT_EVENT_SCHEMA_VERSION, OPS_EVENT_SCHEMA_VERSION];
}

function parseMethodPolicy(value: unknown, errors: string[]): MethodPolicy | undefined {
  if (!isRecord(value)) {
    errors.push("methodPolicy must be an object");
    return undefined;
  }

  validateKnownProperties(value, "methodPolicy", ["allowedMethods", "denyUnsupported"], errors);
  const allowedMethods = value["allowedMethods"];
  let parsedAllowedMethods: string[] | undefined;
  if (!Array.isArray(allowedMethods) || allowedMethods.length === 0) {
    errors.push("methodPolicy.allowedMethods must be a non-empty array");
  } else {
    parsedAllowedMethods = [];
    const seenMethods = new Set<string>();
    for (const method of allowedMethods) {
      if (typeof method !== "string" || !allowedMcpMethods.has(method)) {
        errors.push(`unsupported method in methodPolicy.allowedMethods: ${String(method)}`);
        continue;
      }
      if (seenMethods.has(method)) {
        errors.push(`duplicate method in methodPolicy.allowedMethods: ${method}`);
      }
      seenMethods.add(method);
      parsedAllowedMethods.push(method);
    }
  }
  if (value["denyUnsupported"] !== true) {
    errors.push("methodPolicy.denyUnsupported must be true");
  }

  return parsedAllowedMethods
    ? {
        allowedMethods: parsedAllowedMethods,
        denyUnsupported: true
      }
    : undefined;
}

function parseProfiles(value: unknown, errors: string[], v2: boolean): readonly ServerProfile[] | undefined {
  if (!Array.isArray(value) || value.length === 0) {
    errors.push("profiles must be a non-empty array");
    return undefined;
  }

  const profiles: ServerProfile[] = [];
  const seenProfileIds = new Set<string>();
  for (const [profileIndex, profile] of value.entries()) {
    const parsed = parseProfile(profile, profileIndex, seenProfileIds, errors, v2);
    if (parsed) {
      profiles.push(parsed);
    }
  }
  return profiles;
}

function parseProfile(
  value: unknown,
  profileIndex: number,
  seenProfileIds: Set<string>,
  errors: string[],
  v2: boolean
): ServerProfile | undefined {
  const path = `profiles[${profileIndex}]`;
  if (!isRecord(value)) {
    errors.push(`${path} must be an object`);
    return undefined;
  }

  validateKnownProperties(
    value,
    path,
    [
      "id",
      "defaultAction",
      "rules",
      "audit",
      "toolTrust",
      "toolPolicies",
      ...(v2 ? ["serverId", "discovery", "bindings"] : [])
    ],
    errors
  );
  const id = value["id"];
  if (!isNonEmptyString(id)) {
    errors.push(`${path}.id must be a non-empty string`);
  } else if (seenProfileIds.has(id)) {
    errors.push(`duplicate profile id: ${id}`);
  } else {
    seenProfileIds.add(id);
  }
  if (value["defaultAction"] !== "deny") {
    errors.push(`${path}.defaultAction must be deny`);
  }
  const roles = v2 ? parseRoles(value, path, errors) : undefined;
  const rules = parseRules(value["rules"], `${path}.rules`, errors, v2);
  for (const rule of rules ?? [])
    if (
      rule.bindingId !== undefined &&
      !roles?.bindings.some(
        (b) =>
          b.id === rule.bindingId &&
          (!rule.tools || rule.tools.includes(b.tool)) &&
          (!rule.capabilities || rule.capabilities.includes(b.capability))
      )
    )
      errors.push(path + ".rules contains an incompatible bindingId");
  const audit = parseAudit(value["audit"], `${path}.audit`, errors);

  const { toolTrust, toolPolicies } = value;
  if (toolTrust !== undefined && !isToolTrust(toolTrust, roles?.serverId ?? id)) {
    errors.push(path + ".toolTrust is invalid or belongs to another server");
    return undefined;
  }
  if (toolPolicies !== undefined && !isToolPolicies(toolPolicies, v2)) {
    errors.push(path + ".toolPolicies is invalid");
    return undefined;
  }
  return isNonEmptyString(id) && rules && audit
    ? {
        id,
        defaultAction: "deny",
        rules,
        ...roles,
        ...(toolTrust ? { toolTrust } : {}),
        ...(toolPolicies ? { toolPolicies } : {}),
        audit
      }
    : undefined;
}

function parseRules(value: unknown, path: string, errors: string[], v2: boolean): readonly PolicyRule[] | undefined {
  if (!Array.isArray(value)) {
    errors.push(`${path} must be an array`);
    return undefined;
  }

  const rules: PolicyRule[] = [];
  const seenRuleIds = new Set<string>();
  for (const [index, rule] of value.entries()) {
    const parsed = parsePolicyRule(rule, `${path}[${index}]`, seenRuleIds, errors, v2);
    if (parsed) {
      rules.push(parsed);
    }
  }
  return rules;
}

function parsePolicyRule(
  value: unknown,
  path: string,
  seenRuleIds: Set<string>,
  errors: string[],
  v2: boolean
): PolicyRule | undefined {
  if (!isRecord(value)) {
    errors.push(`${path} must be an object`);
    return undefined;
  }
  validateKnownProperties(
    value,
    path,
    [
      "id",
      "action",
      "tools",
      "capabilities",
      "methods",
      "paths",
      "commands",
      "networks",
      "secrets",
      ...(v2 ? ["bindingId"] : [])
    ],
    errors
  );

  const id = value["id"];
  if (!isNonEmptyString(id)) {
    errors.push(`${path}.id must be a non-empty string`);
  } else if (seenRuleIds.has(id)) {
    errors.push(`${path}.id must be unique within the profile`);
  } else {
    seenRuleIds.add(id);
  }

  const { bindingId } = value;
  if (bindingId !== undefined && !isNonEmptyString(bindingId)) errors.push(path + ".bindingId is invalid");
  const action = value["action"];
  if (!isPolicyAction(action)) {
    errors.push(`${path}.action must be allow, deny, or approval_required`);
  }

  const tools = parseNonEmptyStringArray(value["tools"], `${path}.tools`, errors, false);
  const ruleCapabilities = parseCapabilityArray(value["capabilities"], `${path}.capabilities`, errors, false);
  const methods = parseRuleMethodArray(value["methods"], `${path}.methods`, errors);
  const paths = parsePathRule(value["paths"], `${path}.paths`, errors);
  const commands = parseCommandRules(value["commands"], `${path}.commands`, errors);
  const networks = parseNetworkRules(value["networks"], `${path}.networks`, errors);
  const secrets = parseSecretRule(value["secrets"], `${path}.secrets`, errors);
  validateRuleHasSelector(value, path, errors);

  return isNonEmptyString(id) && isPolicyAction(action)
    ? {
        id,
        action,
        ...(isNonEmptyString(bindingId) ? { bindingId } : {}),
        ...(tools ? { tools } : {}),
        ...(ruleCapabilities ? { capabilities: ruleCapabilities } : {}),
        ...(methods ? { methods } : {}),
        ...(paths ? { paths } : {}),
        ...(commands ? { commands } : {}),
        ...(networks ? { networks } : {}),
        ...(secrets ? { secrets } : {})
      }
    : undefined;
}

function parsePathRule(value: unknown, path: string, errors: string[]): PathRule | undefined {
  if (value === undefined) {
    return undefined;
  }
  if (!isRecord(value)) {
    errors.push(`${path} must be an object`);
    return undefined;
  }

  validateKnownProperties(value, path, ["allowedRoots", "deniedRoots"], errors);
  const allowedRoots = parseNonEmptyStringArray(value["allowedRoots"], `${path}.allowedRoots`, errors, false);
  const deniedRoots = parseNonEmptyStringArray(value["deniedRoots"], `${path}.deniedRoots`, errors, false);
  validateCanonicalPathRootArray(value["allowedRoots"], `${path}.allowedRoots`, errors);
  validateCanonicalPathRootArray(value["deniedRoots"], `${path}.deniedRoots`, errors);
  if (value["allowedRoots"] === undefined && value["deniedRoots"] === undefined) {
    errors.push(`${path} must include allowedRoots or deniedRoots`);
  }

  return {
    ...(allowedRoots ? { allowedRoots } : {}),
    ...(deniedRoots ? { deniedRoots } : {})
  };
}

function parseCommandRules(value: unknown, path: string, errors: string[]): readonly CommandRule[] | undefined {
  if (value === undefined) {
    return undefined;
  }
  if (!Array.isArray(value)) {
    errors.push(`${path} must be an array`);
    return undefined;
  }
  if (value.length === 0) {
    errors.push(`${path} must be a non-empty array`);
  }

  const commands: CommandRule[] = [];
  for (const [index, command] of value.entries()) {
    const parsed = parseCommandRule(command, `${path}[${index}]`, errors);
    if (parsed) {
      commands.push(parsed);
    }
  }
  return commands;
}

function parseCommandRule(value: unknown, path: string, errors: string[]): CommandRule | undefined {
  if (!isRecord(value)) {
    errors.push(`${path} must be an object`);
    return undefined;
  }
  validateKnownProperties(value, path, ["executable", "argv"], errors);
  if (!isNonEmptyString(value["executable"])) {
    errors.push(`${path}.executable must be a non-empty string`);
  }
  const argv = parseStringArray(value["argv"], `${path}.argv`, errors, false);
  return isNonEmptyString(value["executable"])
    ? {
        executable: value["executable"],
        ...(argv ? { argv } : {})
      }
    : undefined;
}

function parseNetworkRules(value: unknown, path: string, errors: string[]): readonly NetworkRule[] | undefined {
  if (value === undefined) {
    return undefined;
  }
  if (!Array.isArray(value)) {
    errors.push(`${path} must be an array`);
    return undefined;
  }
  if (value.length === 0) {
    errors.push(`${path} must be a non-empty array`);
  }

  const networks: NetworkRule[] = [];
  for (const [index, network] of value.entries()) {
    const parsed = parseNetworkRule(network, `${path}[${index}]`, errors);
    if (parsed) {
      networks.push(parsed);
    }
  }
  return networks;
}

function parseNetworkRule(value: unknown, path: string, errors: string[]): NetworkRule | undefined {
  if (!isRecord(value)) {
    errors.push(`${path} must be an object`);
    return undefined;
  }
  validateKnownProperties(value, path, ["domains", "ips"], errors);
  const domains = parseNonEmptyStringArray(value["domains"], `${path}.domains`, errors, false);
  const ips = parseNonEmptyStringArray(value["ips"], `${path}.ips`, errors, false);
  validateCanonicalDomainArray(value["domains"], `${path}.domains`, errors);
  validateCanonicalIpArray(value["ips"], `${path}.ips`, errors);
  if (value["domains"] === undefined && value["ips"] === undefined) {
    errors.push(`${path} must include domains or ips`);
  }

  return {
    ...(domains ? { domains } : {}),
    ...(ips ? { ips } : {})
  };
}

function parseSecretRule(value: unknown, path: string, errors: string[]): SecretRule | undefined {
  if (value === undefined) {
    return undefined;
  }
  if (!isRecord(value)) {
    errors.push(`${path} must be an object`);
    return undefined;
  }
  validateKnownProperties(value, path, ["labels"], errors);
  const labels = parseNonEmptyStringArray(value["labels"], `${path}.labels`, errors, true);
  return labels ? { labels } : undefined;
}

function parseAudit(value: unknown, path: string, errors: string[]): AuditPolicy | undefined {
  if (!isRecord(value)) {
    errors.push(`${path} must be an object`);
    return undefined;
  }
  validateKnownProperties(
    value,
    path,
    ["destination", "path", "onFailure", "includeRawArguments", "includeFullPaths"],
    errors
  );
  if (!isAuditDestination(value["destination"])) {
    errors.push(`${path}.destination must be file or stdout`);
  }
  if (!isAuditFailureAction(value["onFailure"])) {
    errors.push(`${path}.onFailure must be fail_closed or warn_and_continue`);
  }
  if (value["includeRawArguments"] !== false) {
    errors.push(`${path}.includeRawArguments must be false`);
  }
  if (value["includeFullPaths"] !== false) {
    errors.push(`${path}.includeFullPaths must be false`);
  }
  if (value["destination"] === "file" && !isNonEmptyString(value["path"])) {
    errors.push(`${path}.path must be a non-empty string when destination is file`);
  }
  if (value["destination"] === "stdout" && value["path"] !== undefined) {
    errors.push(`${path}.path must be absent when destination is stdout`);
  }

  return isAuditDestination(value["destination"]) &&
    isAuditFailureAction(value["onFailure"]) &&
    value["includeRawArguments"] === false &&
    value["includeFullPaths"] === false
    ? {
        destination: value["destination"],
        ...(isNonEmptyString(value["path"]) ? { path: value["path"] } : {}),
        onFailure: value["onFailure"],
        includeRawArguments: false,
        includeFullPaths: false
      }
    : undefined;
}

function parseRedaction(value: unknown, path: string, errors: string[]): RedactionPolicy | undefined {
  if (value === undefined) {
    return undefined;
  }
  if (!isRecord(value)) {
    errors.push(`${path} must be an object`);
    return undefined;
  }
  validateKnownProperties(value, path, ["detectors"], errors);
  const detectors = value["detectors"];
  if (!Array.isArray(detectors)) {
    errors.push(`${path}.detectors must be an array`);
    return undefined;
  }
  const parsedDetectors: RedactionDetector[] = [];
  const seenDetectorIds = new Set<string>();
  for (const [index, detector] of detectors.entries()) {
    const parsed = parseRedactionDetector(detector, `${path}.detectors[${index}]`, seenDetectorIds, errors);
    if (parsed) {
      parsedDetectors.push(parsed);
    }
  }
  return { detectors: parsedDetectors };
}

function parseRedactionDetector(
  value: unknown,
  path: string,
  seenDetectorIds: Set<string>,
  errors: string[]
): RedactionDetector | undefined {
  if (!isRecord(value)) {
    errors.push(`${path} must be an object`);
    return undefined;
  }
  validateKnownProperties(value, path, ["id", "kind", "replacement"], errors);
  if (!isNonEmptyString(value["id"])) {
    errors.push(`${path}.id must be a non-empty string`);
  } else if (seenDetectorIds.has(value["id"])) {
    errors.push(`${path}.id must be unique`);
  } else {
    seenDetectorIds.add(value["id"]);
  }
  if (!isRedactionDetectorKind(value["kind"])) {
    errors.push(`${path}.kind is unsupported`);
  }
  if (typeof value["replacement"] !== "string") {
    errors.push(`${path}.replacement must be a string`);
  }

  return isNonEmptyString(value["id"]) &&
    isRedactionDetectorKind(value["kind"]) &&
    typeof value["replacement"] === "string"
    ? {
        id: value["id"],
        kind: value["kind"],
        replacement: value["replacement"]
      }
    : undefined;
}

function validateRuleHasSelector(rule: Readonly<Record<string, unknown>>, path: string, errors: string[]): void {
  if (
    rule["tools"] === undefined &&
    rule["capabilities"] === undefined &&
    rule["methods"] === undefined &&
    rule["paths"] === undefined &&
    rule["commands"] === undefined &&
    rule["networks"] === undefined &&
    rule["secrets"] === undefined
  ) {
    errors.push(`${path} must include at least one selector or matcher`);
  }
}

function parseRuleMethodArray(value: unknown, path: string, errors: string[]): readonly string[] | undefined {
  if (value === undefined) {
    return undefined;
  }
  if (!Array.isArray(value) || !value.every((item) => typeof item === "string")) {
    errors.push(`${path} must be an array of strings`);
    return undefined;
  }
  if (value.length === 0) {
    errors.push(`${path} must be a non-empty array`);
  }
  for (const method of value) {
    if (method !== "tools/call") {
      errors.push(`${path} contains unsupported method: ${method}`);
    }
  }
  return value;
}

function validateCanonicalPathRootArray(value: unknown, path: string, errors: string[]): void {
  if (!Array.isArray(value)) {
    return;
  }
  for (const [index, item] of value.entries()) {
    if (typeof item === "string" && !isCanonicalPathRoot(item)) {
      errors.push(`${path}[${index}] must be a canonical path root`);
    }
  }
}

function validateCanonicalDomainArray(value: unknown, path: string, errors: string[]): void {
  if (!Array.isArray(value)) {
    return;
  }
  for (const [index, item] of value.entries()) {
    if (typeof item === "string" && !isCanonicalDomain(item)) {
      errors.push(`${path}[${index}] must be a canonical network domain`);
    }
  }
}

function validateCanonicalIpArray(value: unknown, path: string, errors: string[]): void {
  if (!Array.isArray(value)) {
    return;
  }
  for (const [index, item] of value.entries()) {
    if (typeof item === "string" && !isCanonicalIp(item)) {
      errors.push(`${path}[${index}] must be a canonical network ip`);
    }
  }
}

function isCanonicalPathRoot(value: string): boolean {
  const trimmed = value.trim();
  return (
    trimmed.length > 0 &&
    !trimmed.includes("\0") &&
    trimmed === trimmed.normalize("NFC") &&
    !/^[/\\]{2}/u.test(trimmed) &&
    !/^~(?:$|[/\\])/u.test(trimmed) &&
    !/%2f|%5c/i.test(trimmed) &&
    !trimmed.split(/[\\/]+/u).includes("..")
  );
}

function isCanonicalDomain(value: string): boolean {
  if (value.length === 0 || value !== value.trim() || /\s/u.test(value) || value.includes("://")) {
    return false;
  }

  try {
    const parsed = new URL(`msp://${value}`);
    const host = parsed.hostname.toLowerCase();
    return (
      parsed.username.length === 0 &&
      parsed.password.length === 0 &&
      parsed.port.length === 0 &&
      (parsed.pathname === "" || parsed.pathname === "/") &&
      parsed.search.length === 0 &&
      parsed.hash.length === 0 &&
      host.length > 0 &&
      host === value.toLowerCase() &&
      !isCanonicalIp(host)
    );
  } catch {
    return false;
  }
}

function isCanonicalIp(value: string): boolean {
  if (value.length === 0 || value !== value.trim() || /\s/u.test(value) || /[@/\\?#]/u.test(value)) {
    return false;
  }
  if (/^\d{1,3}(?:\.\d{1,3}){3}$/u.test(value)) {
    return value.split(".").every((octet) => Number(octet) <= 255);
  }
  if (!value.includes(":")) {
    return false;
  }

  try {
    const parsed = new URL(`msp://[${value}]`);
    return parsed.hostname.toLowerCase() === `[${value.toLowerCase()}]`;
  } catch {
    return false;
  }
}

function parseNonEmptyStringArray(
  value: unknown,
  path: string,
  errors: string[],
  required: boolean
): readonly string[] | undefined {
  if (value === undefined && !required) {
    return undefined;
  }
  const parsed = parseStringArray(value, path, errors, required);
  if (parsed && parsed.length === 0) {
    errors.push(`${path} must be a non-empty array`);
  }
  return parsed;
}

function validateKnownProperties(
  value: Readonly<Record<string, unknown>>,
  path: string,
  allowedKeys: readonly string[],
  errors: string[]
): void {
  const allowed = new Set(allowedKeys);
  for (const key of Object.keys(value)) {
    if (!allowed.has(key)) {
      errors.push(`${path} includes unsupported property: ${key}`);
    }
  }
}

function isPolicyAction(value: unknown): value is PolicyRule["action"] {
  return typeof value === "string" && policyActions.has(value);
}

function isAuditDestination(value: unknown): value is AuditPolicy["destination"] {
  return typeof value === "string" && auditDestinations.has(value);
}

function isAuditFailureAction(value: unknown): value is AuditPolicy["onFailure"] {
  return typeof value === "string" && auditFailureActions.has(value);
}

function isRedactionDetectorKind(value: unknown): value is RedactionDetector["kind"] {
  return typeof value === "string" && redactionDetectorKinds.has(value);
}

function parseRoles(value: Record<string, unknown>, path: string, errors: string[]) {
  const { serverId, discovery, bindings } = value;
  if (
    !isNonEmptyString(serverId) ||
    !Array.isArray(discovery) ||
    !discovery.every(isNonEmptyString) ||
    new Set(discovery).size !== discovery.length ||
    !Array.isArray(bindings) ||
    bindings.length > 4096
  ) {
    errors.push(path + " requires serverId, unique discovery names and bindings");
    return;
  }
  const result: RoleBinding[] = [];
  const ids = new Set<string>(),
    locations = new Set<string>();
  for (const item of bindings) {
    if (!isRecord(item)) {
      errors.push(path + ".bindings requires objects");
      continue;
    }
    validateKnownProperties(item, path + ".bindings", ["id", "tool", "kind", "pointer", "capability"], errors);
    const { id, tool, kind, pointer, capability } = item;
    const location = JSON.stringify([tool, pointer, kind === "secret" ? "secret" : "value"]);
    if (
      typeof id !== "string" ||
      !/^[a-zA-Z0-9_.:-]{1,96}$/u.test(id) ||
      ids.has(id) ||
      locations.has(location) ||
      !isNonEmptyString(tool) ||
      typeof pointer !== "string" ||
      !/^(?:\/(?:[^~/]|~[01])*)*$/u.test(pointer) ||
      !(
        (kind === "path" && (capability === "file-read" || capability === "file-write")) ||
        (kind === "network" && capability === "network") ||
        (kind === "command" && capability === "shell") ||
        (kind === "secret" && capability === "secret")
      )
    ) {
      errors.push(path + ".bindings contains an invalid or duplicate role");
      continue;
    }
    ids.add(id);
    locations.add(location);
    result.push({ id, tool, pointer, kind, capability });
  }
  return { serverId, discovery, bindings: result };
}
