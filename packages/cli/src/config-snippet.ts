import { buildConfigSnippetDescriptor, parseDescriptor, isTarget, validateServer } from "./host-adapters.js";
import type { CliIo, CliResult } from "./commands.js";
import { CliError, readOptionalStringFlag, readRequiredStringFlag, readRequiredPolicy } from "./cli-io.js";
export function configSnippet(
  flags: Readonly<Record<string, string | true>>,
  upstreamArgv: readonly string[],
  separatorSeen: boolean,
  io: CliIo
): CliResult {
  const target = readRequiredStringFlag(flags, "target");
  assertConfigSnippetValue("--target", target);
  if (!isTarget(target)) {
    throw new CliError(2, `unsupported config snippet target: ${target}`);
  }
  const policyPath = readRequiredStringFlag(flags, "policy");
  const profileId = readRequiredStringFlag(flags, "profile");
  const proxyCommand = readOptionalStringFlag(flags, "proxy-command") ?? "mcp-security-proxy";
  const serverName = readOptionalStringFlag(flags, "name");
  const codexCommand = readOptionalStringFlag(flags, "codex-command") ?? "codex";
  const geminiCommand = readOptionalStringFlag(flags, "gemini-command") ?? "gemini";
  validateServer(target, serverName);
  if (target !== "codex-cli-json" && flags["codex-command"] !== undefined) {
    throw new CliError(2, "--codex-command is only supported for --target codex-cli-json");
  }
  if (target !== "gemini-cli-json" && flags["gemini-command"] !== undefined) {
    throw new CliError(2, "--gemini-command is only supported for --target gemini-cli-json");
  }
  if (!separatorSeen) {
    throw new CliError(2, "config-snippet requires -- before the upstream command");
  }
  const [upstreamCommand, ...upstreamArgs] = upstreamArgv;
  if (!upstreamCommand) {
    throw new CliError(2, "missing upstream command after --");
  }

  for (const [label, generatedValue] of [
    ["--policy", policyPath],
    ["--profile", profileId],
    ["--proxy-command", proxyCommand],
    ["--codex-command", codexCommand],
    ["--gemini-command", geminiCommand],
    ["upstream command", upstreamCommand],
    ...upstreamArgs.map((value, index) => [`upstream argument ${index + 1}`, value])
  ] as const) {
    assertConfigSnippetValue(label, generatedValue);
  }

  const policy = readRequiredPolicy(io, policyPath);
  if (!policy.profiles.some((item) => item.id === profileId)) {
    throw new CliError(3, `profile not found: ${profileId}`);
  }

  const proxyDescriptor = {
    command: proxyCommand,
    args: ["run", "--policy", policyPath, "--profile", profileId, "--", upstreamCommand, ...upstreamArgs]
  };
  const descriptor = buildConfigSnippetDescriptor(target, serverName, proxyDescriptor, codexCommand, geminiCommand);
  if (flags.preview !== undefined) {
    const path = readRequiredStringFlag(flags, "preview");
    let existing;
    try {
      existing = parseDescriptor(JSON.parse(io.readTextFile(path)));
    } catch {
      throw new CliError(2, "invalid preview descriptor");
    }
    if (!existing) throw new CliError(2, "invalid preview descriptor");
    const changedArguments = [];
    for (let i = 0; i < Math.max(existing.args.length, descriptor.args.length); i++)
      if (existing.args[i] !== descriptor.args[i]) changedArguments.push(i);
    const commandChanged = existing.command !== descriptor.command;
    io.stdout(
      JSON.stringify({
        target,
        changed: commandChanged || changedArguments.length > 0,
        commandChanged,
        changedArguments
      })
    );
  } else io.stdout(JSON.stringify(descriptor));
  return { exitCode: 0 };
}

function assertConfigSnippetValue(label: string, value: string): void {
  for (const character of value) {
    const codePoint = character.codePointAt(0);
    if (codePoint !== undefined && (codePoint <= 0x1f || codePoint === 0x7f)) {
      throw new CliError(2, `${label} must not contain control characters`);
    }
  }
}
