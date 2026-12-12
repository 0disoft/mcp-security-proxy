import { CAPABILITIES, type ToolBaseline, type ToolPolicy, type ToolTrust, type ArgumentConstraint } from "./policy.js";
import { isNonEmptyString, isRecord } from "./validation-common.js";

function only(value: Readonly<Record<string, unknown>>, keys: string[]) {
  return Object.keys(value).every((k) => keys.includes(k));
}
function namedList(value: unknown, valid: (entry: unknown) => boolean) {
  if (!Array.isArray(value) || value.length > 4096) return false;
  const names = new Set<string>();
  for (const entry of value) {
    if (!isRecord(entry) || !isNonEmptyString(entry.name) || names.has(entry.name) || !valid(entry)) return false;
    names.add(entry.name);
  }
  return true;
}
/** @public */
export function isToolBaseline(value: unknown): value is ToolBaseline {
  return (
    isRecord(value) &&
    only(value, ["serverId", "tools"]) &&
    isNonEmptyString(value.serverId) &&
    namedList(
      value.tools,
      (e) =>
        isRecord(e) && only(e, ["name", "sha256"]) && typeof e.sha256 === "string" && /^[a-f0-9]{64}$/u.test(e.sha256)
    )
  );
}
export function isToolTrust(value: unknown, id: unknown): value is ToolTrust {
  return (
    isRecord(value) &&
    only(value, ["mode", "baseline"]) &&
    (value.mode === "report" || value.mode === "deny" || value.mode === "review") &&
    isToolBaseline(value.baseline) &&
    value.baseline.serverId === id
  );
}
function constraint(v: unknown): v is ArgumentConstraint {
  if (
    !isRecord(v) ||
    !only(v, ["path", "type", "required", "allowed", "min", "max"]) ||
    !Array.isArray(v.path) ||
    !v.path.length ||
    v.path.length > 32 ||
    !v.path.every(isNonEmptyString) ||
    (v.required !== undefined && typeof v.required !== "boolean")
  )
    return false;
  const numeric = v.type === "number" || v.type === "integer";
  if (!numeric && v.type !== "string" && v.type !== "boolean") return false;
  if (v.min !== undefined && (!numeric || !Number.isFinite(v.min))) return false;
  if (v.max !== undefined && (!numeric || !Number.isFinite(v.max))) return false;
  if (typeof v.min === "number" && typeof v.max === "number" && v.min > v.max) return false;
  return (
    v.allowed === undefined ||
    (Array.isArray(v.allowed) &&
      v.allowed.length > 0 &&
      v.allowed.length <= 256 &&
      v.allowed.every((x) =>
        numeric ? (v.type === "integer" ? Number.isSafeInteger(x) : Number.isFinite(x)) : typeof x === v.type
      ))
  );
}
function bounded(value: unknown, max: number) {
  return typeof value === "number" && Number.isInteger(value) && value >= 1 && value <= max;
}
function pointers(input: unknown, allowRoot = false) {
  return (
    Array.isArray(input) &&
    input.length <= 256 &&
    (!allowRoot || input.length > 0) &&
    new Set(input).size === input.length &&
    input.every(
      (p) =>
        typeof p === "string" && p.length <= 1024 && (allowRoot || p !== "") && /^(?:\/(?:[^~/]|~[01])*)*$/u.test(p)
    )
  );
}
function resultPolicy(r: unknown, v2: boolean) {
  if (!isRecord(r) || !bounded(r.maxBytes, 16777216)) return false;
  if (r.format === "text")
    return only(r, ["format", "maxBytes", "sensitive"]) && (r.sensitive === "deny" || r.sensitive === "redact");
  return (
    v2 &&
    r.format === "json" &&
    only(r, ["format", "maxBytes", "maxDepth", "maxItems", "allow", "exclude", "mask"]) &&
    bounded(r.maxDepth, 256) &&
    bounded(r.maxItems, 65536) &&
    pointers(r.allow, true) &&
    (r.exclude === undefined || pointers(r.exclude)) &&
    (r.mask === undefined || pointers(r.mask))
  );
}
function tool(value: unknown, v2: boolean) {
  if (!isRecord(value) || !only(value, ["name", "capabilities", "arguments", "result"])) return false;
  const { capabilities: c, arguments: a, result: r } = value;
  if (
    c !== undefined &&
    (!Array.isArray(c) || !c.length || !c.every((x) => CAPABILITIES.includes(x) && x !== "unknown"))
  )
    return false;
  if (a !== undefined && (!Array.isArray(a) || !a.length || a.length > 64 || !a.every(constraint))) return false;
  if (r !== undefined && !resultPolicy(r, v2)) return false;
  return c !== undefined || a !== undefined || r !== undefined;
}
export function isToolPolicies(value: unknown, v2: boolean): value is readonly ToolPolicy[] {
  return namedList(value, (item) => tool(item, v2));
}
