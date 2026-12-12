import { createHash } from "node:crypto";
import type {
  ArgumentConstraint,
  Capability,
  RoleBinding,
  ServerProfile,
  ToolPolicy,
  ToolTrust
} from "@0disoft/mcp-security-proxy-contracts";

function canonical(value: unknown, depth: number): string {
  if (depth > 256) throw new TypeError("descriptor depth exceeded");
  if (Array.isArray(value)) return "[" + value.map((x) => canonical(x, depth + 1)).join(",") + "]";
  if (value !== null && typeof value === "object") {
    const entries = Object.entries(value).sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0));
    return "{" + entries.map(([key, v]) => JSON.stringify(key) + ":" + canonical(v, depth + 1)).join(",") + "}";
  }
  if (typeof value === "number" && !Number.isFinite(value)) throw new TypeError("invalid descriptor number");
  return JSON.stringify(value);
}
/** @public */
export function fingerprintTool(descriptor: Readonly<Record<string, unknown>>): string {
  return createHash("sha256").update(canonical(descriptor, 0)).digest("hex");
}
/** @public */
export interface ToolSettings {
  readonly explicitCapabilities?: readonly Capability[];
  readonly policy: ToolPolicy | undefined;
  readonly mode: ToolTrust["mode"] | undefined;
  readonly sha256: string | undefined;
}
export function indexTools(profile: ServerProfile, roles?: ReadonlyMap<string, readonly RoleBinding[]>) {
  const policies = new Map(profile.toolPolicies?.map((p) => [p.name, p]));
  const pins = new Map(profile.toolTrust?.baseline.tools.map((t) => [t.name, t.sha256]));
  const explicit = new Map<string, readonly Capability[]>();
  if (roles)
    for (const [name, bindings] of roles) {
      explicit.set(
        name,
        Object.freeze([...(policies.get(name)?.capabilities ?? []), ...bindings.map((b) => b.capability)])
      );
    }
  return (name: string): ToolSettings => {
    const policy = policies.get(name);
    const capabilities = explicit.get(name) ?? policy?.capabilities;
    return {
      ...(capabilities ? { explicitCapabilities: capabilities } : {}),
      policy,
      mode: profile.toolTrust?.mode,
      sha256: pins.get(name)
    };
  };
}

export function matchesArgument(args: unknown, rule: ArgumentConstraint): boolean {
  let value = args;
  for (const key of rule.path) {
    if (!value || typeof value !== "object" || Array.isArray(value)) return false;
    if (!Object.hasOwn(value, key)) return !rule.required;
    value = (value as Record<string, unknown>)[key];
  }
  if (rule.type === "integer" ? !Number.isSafeInteger(value) : typeof value !== rule.type) return false;
  if (
    typeof value === "number" &&
    (!Number.isFinite(value) ||
      (rule.min !== undefined && value < rule.min) ||
      (rule.max !== undefined && value > rule.max))
  )
    return false;
  return !rule.allowed || rule.allowed.some((x) => x === value);
}
