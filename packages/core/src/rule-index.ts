import type { Capability, PolicyRule } from "@0disoft/mcp-security-proxy-contracts";

interface Entry {
  readonly order: number;
  readonly rule: PolicyRule;
}

function add(map: Map<string, Entry[]>, key: string, entry: Entry) {
  const bucket = map.get(key);
  if (bucket) bucket.push(entry);
  else map.set(key, [entry]);
}

class ActionIndex {
  private readonly byBinding = new Map<string, Entry[]>();
  private readonly byTool = new Map<string, Entry[]>();
  private readonly byCapability = new Map<string, Entry[]>();
  private readonly general: Entry[] = [];
  add(entry: Entry) {
    const { tools, capabilities } = entry.rule;
    // Index one dimension per rule. Avoid a tool × capability cross product.
    if (entry.rule.bindingId) add(this.byBinding, entry.rule.bindingId, entry);
    else if (tools) {
      for (const tool of new Set(tools)) add(this.byTool, tool, entry);
    } else if (capabilities) {
      for (const capability of new Set(capabilities)) add(this.byCapability, capability, entry);
    } else this.general.push(entry);
  }
  find(tool: string, capability: Capability, matches: (rule: PolicyRule) => boolean, bindingId?: string) {
    // Each bucket is in document order. Stop as soon as it cannot improve the first match.
    let best: Entry | undefined;
    for (const bucket of [
      bindingId ? this.byBinding.get(bindingId) : undefined,
      this.byTool.get(tool),
      this.byCapability.get(capability),
      this.general
    ]) {
      if (!bucket) continue;
      for (const entry of bucket) {
        if (best && entry.order >= best.order) break;
        if (matches(entry.rule)) {
          best = entry;
          break;
        }
      }
    }
    return best?.rule;
  }
}

export function indexRules(rules: readonly PolicyRule[]) {
  const actions = { deny: new ActionIndex(), approval_required: new ActionIndex(), allow: new ActionIndex() };
  const tools = new Set<string>();
  const capabilities = new Set<Capability>();
  rules.forEach((rule, order) => {
    actions[rule.action].add({ rule, order });
    if (rule.action !== "deny") {
      for (const tool of rule.tools ?? []) tools.add(tool);
      for (const capability of rule.capabilities ?? []) capabilities.add(capability);
    }
  });
  return {
    actions,
    covers: (name: string, requested: readonly Capability[]) =>
      requested.length > 0 &&
      !requested.includes("unknown") &&
      (tools.has(name) || requested.every((c) => capabilities.has(c)))
  };
}
