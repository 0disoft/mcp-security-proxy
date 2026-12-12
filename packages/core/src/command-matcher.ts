import type { ArgumentFact, CommandRule } from "@0disoft/mcp-security-proxy-contracts";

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
    if (!index)
      return rules.some(
        (rule) => executableMatches(rule.executable, fact.executable) && argvMatches(rule.argv, fact.argv)
      );
    const path = fact.executable.replaceAll("\\", "/");
    const slash = path.lastIndexOf("/");
    const matches = (rule: CommandRule) => argvMatches(rule.argv, fact.argv);
    return (
      (slash >= 0 && index.get(path)?.some(matches)) ||
      index.get(path.slice(slash + 1).toLowerCase())?.some(matches) ||
      false
    );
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
    const path = rule.executable.replaceAll("\\", "/");
    const key = path.includes("/") ? path : path.toLowerCase();
    const group = index.get(key);
    if (group) group.push(rule);
    else index.set(key, [rule]);
  }
  commandsByPolicy.set(rules, index);
  return index;
}

function executableMatches(ruleExecutable: string, factExecutable: string): boolean {
  if (/[\\/]/u.test(ruleExecutable)) {
    return ruleExecutable.replaceAll("\\", "/") === factExecutable.replaceAll("\\", "/");
  }
  return basename(ruleExecutable).toLowerCase() === basename(factExecutable).toLowerCase();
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

function basename(value: string): string {
  return value.replace(/\\/g, "/").split("/").at(-1) ?? value;
}

export function isDeniedShellCommand(fact: Extract<ArgumentFact, { readonly kind: "command" }>): boolean {
  const executable = basename(fact.executable)
    .toLowerCase()
    .replace(/\.exe$/u, "");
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
