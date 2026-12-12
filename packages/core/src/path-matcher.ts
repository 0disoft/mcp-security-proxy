import type { ArgumentFact, PathRule } from "@0disoft/mcp-security-proxy-contracts";

/** @public */
export function pathRuleMatches(rule: PathRule, facts: readonly ArgumentFact[], mode: "allow" | "deny"): boolean {
  const pathFacts = facts.filter(
    (fact): fact is Extract<ArgumentFact, { readonly kind: "path" }> => fact.kind === "path"
  );
  if (pathFacts.length === 0) {
    return false;
  }

  const allowedRoots = normalizeRoots(rule.allowedRoots);
  const deniedRoots = normalizeRoots(rule.deniedRoots);

  const factMatches = (fact: Extract<ArgumentFact, { readonly kind: "path" }>): boolean => {
    const normalized = normalizePathValue(fact.value);
    if (!normalized.ok) {
      return mode === "deny";
    }

    const denied = matchesRoot(normalized.value, deniedRoots);
    const allowed = matchesRoot(normalized.value, allowedRoots);

    return mode === "deny" ? denied || (deniedRoots.values.length === 0 && allowed) : allowed && !denied;
  };

  return mode === "deny" ? pathFacts.some(factMatches) : pathFacts.every(factMatches);
}

interface Roots {
  readonly values: readonly string[];
  readonly index?: ReadonlySet<string>;
}

const emptyRoots: Roots = { values: [] };

// Compiled policies own frozen arrays. Reloads use new keys and old snapshots
// can be collected. Mutable inputs to the public matcher are always read afresh.
const rootsByPolicy = new WeakMap<readonly string[], Roots>();

function normalizeRoots(values: readonly string[] | undefined): Roots {
  if (!values) return emptyRoots;
  const cached = rootsByPolicy.get(values);
  if (cached) return cached;
  const roots = values
    .map((value) => normalizePathValue(value))
    .filter((value): value is { readonly ok: true; readonly value: string } => value.ok)
    .map((value) => value.value);
  if (!Object.isFrozen(values)) return { values: roots };
  const result: Roots = roots.length < 16 ? { values: roots } : { values: roots, index: new Set(roots) };
  rootsByPolicy.set(values, result);
  return result;
}

function matchesRoot(value: string, { values, index }: Roots): boolean {
  // Bound the cost of hashing successive prefixes on unusually deep paths.
  if (index && value.length <= 4096) {
    if (index.has("") && isWithinRoot(value, "")) return true;
    if (value.startsWith("/") && index.has("/")) return true;
    if (index.has(value)) return true;
    for (let slash = value.indexOf("/", 1); slash !== -1; slash = value.indexOf("/", slash + 1)) {
      if (index.has(value.slice(0, slash))) return true;
    }
    return false;
  }
  return values.some((root) => isWithinRoot(value, root));
}

export function normalizePathValue(
  value: string
): { readonly ok: true; readonly value: string } | { readonly ok: false } {
  const trimmed = value.trim();
  if (
    trimmed.length === 0 ||
    trimmed.includes("\0") ||
    trimmed !== trimmed.normalize("NFC") ||
    /^[/\\]{2}/u.test(trimmed) ||
    /^~(?:$|[/\\])/u.test(trimmed) ||
    /%2f|%5c/i.test(trimmed) ||
    trimmed.split(/[\\/]+/u).includes("..")
  ) {
    return { ok: false };
  }

  const slashNormalized = trimmed.replace(/\\/g, "/").replace(/\/+/g, "/");
  const segments = slashNormalized.split("/").filter((segment) => segment.length > 0 && segment !== ".");
  const prefix = slashNormalized.startsWith("/") ? "/" : "";
  const driveMatch = segments[0]?.match(/^[a-zA-Z]:$/u);
  const normalizedSegments = driveMatch ? [segments[0]?.toLowerCase() ?? "", ...segments.slice(1)] : segments;

  return { ok: true, value: `${prefix}${normalizedSegments.join("/")}` };
}

function isWithinRoot(value: string, root: string): boolean {
  // Removing dot segments leaves the current directory as an empty relative root.
  if (root === "") {
    return !value.startsWith("/") && !/^[a-z]:/iu.test(value);
  }
  return value === root || (value.startsWith(root) && (root === "/" || value[root.length] === "/"));
}
