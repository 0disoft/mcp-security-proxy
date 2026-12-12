import type { ArgumentFact, CommandRule } from "@0disoft/mcp-security-proxy-contracts";

/** @public */
export function commandRuleMatches(
  rules: readonly CommandRule[],
  facts: readonly ArgumentFact[],
  mode: "allow" | "deny"
): boolean {
  const commandFacts = facts.filter(
    (fact): fact is Extract<ArgumentFact, { readonly kind: "command" }> => fact.kind === "command"
  );

  const index = commandFacts.length ? indexCommands(rules) : undefined;
  const factMatches = (fact: Extract<ArgumentFact, { readonly kind: "command" }>): boolean => {
    const { path, name } = executableKeys(fact.executable);
    const matches = (rule: CommandRule) => argvMatches(rule.argv, fact.argv);
    if (!index) {
      return rules.some((rule) => {
        const key = ruleKey(rule);
        return (key === path || key === name) && matches(rule);
      });
    }
    return (path !== undefined && index.get(path)?.some(matches)) || index.get(name)?.some(matches) || false;
  };

  return mode === "deny" ? commandFacts.some(factMatches) : commandFacts.every(factMatches);
}

const commandsByPolicy = new WeakMap<readonly CommandRule[], Map<string, CommandRule[]>>();

function indexCommands(rules: readonly CommandRule[]) {
  if (!Object.isFrozen(rules)) return undefined;
  const cached = commandsByPolicy.get(rules);
  if (cached) return cached;
  if (!rules.every(Object.isFrozen)) return undefined;
  const index = new Map<string, CommandRule[]>();
  for (const rule of rules) {
    const key = ruleKey(rule);
    const group = index.get(key);
    if (group) group.push(rule);
    else index.set(key, [rule]);
  }
  commandsByPolicy.set(rules, index);
  return index;
}

function executableKeys(value: string) {
  const normalized = value.replaceAll("\\", "/");
  const slash = normalized.lastIndexOf("/");
  return {
    path: slash < 0 ? undefined : normalized,
    name: normalized.slice(slash + 1).toLowerCase()
  };
}

function ruleKey(rule: CommandRule): string {
  const { path, name } = executableKeys(rule.executable);
  return path ?? name;
}

function argvMatches(ruleArgv: readonly string[] | undefined, factArgv: readonly string[]): boolean {
  if (!ruleArgv) {
    return factArgv.length === 0;
  }

  if (ruleArgv.length !== factArgv.length) {
    return false;
  }

  return ruleArgv.every((part, index) => part === "*" || part === factArgv[index]);
}

export function isDeniedShellCommand(fact: Extract<ArgumentFact, { readonly kind: "command" }>): boolean {
  const executable = executableKeys(fact.executable).name.replace(/\.exe$/u, "");
  const firstArg = fact.argv[0]?.toLowerCase();
  const secondArg = fact.argv[1]?.toLowerCase();

  if (["sh", "bash", "zsh"].includes(executable)) {
    return firstArg === "-c";
  }

  if (["powershell", "pwsh"].includes(executable)) {
    return firstArg === "-command" || firstArg === "-c";
  }

  if (executable === "cmd") {
    return firstArg === "/c";
  }

  if (/^python(?:\d+(?:\.\d+)?)?$/u.test(executable)) {
    return firstArg === "-c" || secondArg === "-c";
  }

  if (["node", "deno", "bun", "ruby", "perl", "lua"].includes(executable)) {
    return firstArg === "-e";
  }

  if (executable === "php") {
    return firstArg === "-r";
  }

  return false;
}
