import type { JsonResultPolicy } from "@0disoft/mcp-security-proxy-contracts";
import { isRecord } from "./envelope.js";

interface Field {
  allow?: boolean;
  exclude?: boolean;
  mask?: boolean;
  children: Map<string, Field>;
}

function compileFields(policy: JsonResultPolicy) {
  const root: Field = { children: new Map() };
  for (const kind of ["allow", "exclude", "mask"] as const) {
    for (const pointer of policy[kind] ?? []) {
      let field = root;
      for (const token of pointer.split("/").slice(1)) {
        const key = token.replaceAll("~1", "/").replaceAll("~0", "~");
        let child = field.children.get(key);
        if (!child) {
          child = { children: new Map() };
          field.children.set(key, child);
        }
        field = child;
      }
      field[kind] = true;
    }
  }
  return root;
}

// Count the entire input, including branches omitted by the projection.
function withinBudget(root: unknown, policy: JsonResultPolicy) {
  let items = 0;
  function visit(value: unknown, depth: number): boolean {
    if (typeof value === "number") return Number.isFinite(value);
    if (value === null || typeof value !== "object") return true;
    if (depth > policy.maxDepth) return false;
    const children = Object.values(value);
    items += children.length;
    return items <= policy.maxItems && children.every((child) => visit(child, depth + 1));
  }
  return visit(root, 1);
}

export function projectJson(root: Readonly<Record<string, unknown>>, policy: JsonResultPolicy) {
  if (!withinBudget(root, policy)) return;
  let masked = 0,
    removed = 0;
  function project(value: unknown, field: Field | undefined, inherited: boolean): unknown {
    const allowed = inherited || !!field?.allow;
    if (field?.exclude || (!allowed && !field)) return undefined;
    if (field?.mask) {
      if (!allowed) return undefined;
      masked++;
      return "[REDACTED]";
    }
    if (!Array.isArray(value) && !isRecord(value)) return allowed ? value : undefined;
    const kept: Record<string, unknown> = Object.create(null);
    const array: unknown[] = [];
    let found = false;
    for (const [key, child] of Object.entries(value)) {
      const projected = project(child, field?.children.get(key), allowed);
      if (projected === undefined) {
        removed++;
        continue;
      }
      found = true;
      if (Array.isArray(value)) array[Number(key)] = projected;
      else kept[key] = projected;
    }
    if (!allowed && !found) return undefined;
    return Array.isArray(value) ? array : kept;
  }
  const data = project(root, compileFields(policy), false) ?? {};
  return { data, masked, removed };
}
