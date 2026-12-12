import type { ArgumentFact, CommandRule } from "@0disoft/mcp-security-proxy-contracts";

export function commandRuleMatches(
  rules: readonly CommandRule[],
  facts: readonly ArgumentFact[],
  mode: "allow" | "deny"
): boolean {
  const commandFacts = facts.filter(
    (fact): fact is Extract<ArgumentFact, { readonly kind: "command" }> => fact.kind === "command"
  );

  const factMatches = (fact: Extract<ArgumentFact, { readonly kind: "command" }>): boolean =>
    rules.some((rule) => executableMatches(rule.executable, fact.executable) && argvMatches(rule.argv, fact.argv));

  return mode === "deny" ? commandFacts.some(factMatches) : commandFacts.every(factMatches);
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
