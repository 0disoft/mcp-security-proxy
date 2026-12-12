import { CliError } from "./cli-io.js";
import type { CliIo, CommandContract, CommandName } from "./commands.js";
interface ParsedArgs {
  readonly command?: string;
  readonly flags: Readonly<Record<string, string | true>>;
  readonly positionals: readonly string[];
  readonly separatorSeen: boolean;
  readonly duplicate: boolean;
}

const options = {
  "audit-completion": ["", "record v2 invocation completion events"],
  "ops-latency": ["", "record bounded latency histograms with --ops-log"],
  archives: ["<1..32>", "trace recent rotated audit files before the active log"],
  jsonl: ["", "read one verification case per line"],
  summary: ["", "omit individual verification rows"],
  "require-coverage": ["", "require a case for every server, published tool and binding"],
  "fail-on-expansion": ["", "return 3 for observed increases in access"],
  invocation: ["<id>", "invocation ID from a v2 audit event"],
  from: ["<path>", "legacy policy or fleet manifest"],
  out: ["<path>", "new v2 file, never overwritten"],
  cases: ["<path>", "captured invocation cases"],
  "approval-ui": ["<terminal>", "prompt once on the separate controlling terminal"],
  "approval-timeout-ms": ["<ms>", "terminal deadline including queue time (default 30000)"],
  "rotate-bytes": ["<bytes>", "rotate before a record exceeds this size"],
  "keep-logs": ["<count>", "retain 1..100 rotated files per log"],
  limit: ["<count>", "last 1..1000 events (default 20)"],
  line: ["<number>", "one-based event line for explain"],
  fleet: ["<path>", "local multi-server manifest"],
  server: ["<id>", "one server in the manifest"],
  policy: ["<path>", "local policy file"],
  profile: ["<name>", "policy profile identifier"],
  "audit-log": ["<path>", "override the profile JSON Lines audit file"],
  "ops-log": ["<path>", "optional JSON Lines ops metrics output file"],
  "ops-feature-flags": ["<path>", "hot-reload mcp.ops.metrics.enabled for --ops-log only"],
  "reload-cases": ["<path>", "verify v2 replacements against a fixed JSON suite and reject observed expansions"],
  "restore-policy": ["<path>", "start with a verified previous policy instead of watching"],
  "restore-revision": ["<sha256>", "require the specified previous policy revision"],
  "watch-policy": ["", "atomically reload valid policy file replacements"],
  "shutdown-grace-ms": ["<0..2147483647>", "time to wait before forced shutdown"],
  "max-frame-bytes": ["<1..16777216>", "maximum UTF-8 bytes per line, default: 1048576"],
  "max-json-depth": ["<1..256>", "maximum parsed JSON nesting depth, default: 64"],
  help: ["", "show this help"],
  json: ["", "write a redacted machine-readable result"],
  preview: ["<path>", "compare an existing descriptor without printing values"],
  target: ["<target>", "stdio-json, codex-cli-json, or gemini-cli-json"],
  name: ["<server>", "MCP server name, required for host-specific targets"],
  "proxy-command": ["<path>", "proxy executable, default: mcp-security-proxy"],
  "codex-command": ["<path>", "Codex executable, default: codex"],
  "gemini-command": ["<path>", "Gemini executable, default: gemini"],
  input: ["<path>", "captured input JSON file"],
  "approval-hook": ["", "mark approval hook availability"],
  output: ["<path>", "new output file (init defaults to policy.json)"],
  baseline: ["<path>", "reviewed tool fingerprint file"],
  template: ["<name>", "deny-by-default local-dev template"],
  tools: ["<path>", "captured tools/list result or response"],
  request: ["<path>", "one tools/call JSON-RPC request"],
  explain: ["", "show visibility, rule and evidence details"],
  before: ["<path>", "original policy"],
  after: ["<path>", "replacement policy"],
  "host-config": ["<path>", "JSON descriptor emitted by config-snippet"]
} as const;
interface Definition {
  description: string;
  usage: string;
  flags: readonly (keyof typeof options)[];
  note?: string;
}
const definitions: Record<CommandName, Definition> = {
  run: {
    description: "run an MCP server behind the proxy",
    usage: "run --policy <path> --profile <name> [--audit-log <path>] [options] -- <upstream> [args...]",
    flags: [
      "fleet",
      "server",
      "policy",
      "profile",
      "audit-log",
      "approval-ui",
      "approval-timeout-ms",
      "audit-completion",
      "ops-latency",
      "rotate-bytes",
      "keep-logs",
      "ops-log",
      "ops-feature-flags",
      "watch-policy",
      "reload-cases",
      "restore-policy",
      "restore-revision",
      "shutdown-grace-ms",
      "max-frame-bytes",
      "max-json-depth",
      "help"
    ],
    note: "Stdout is reserved for MCP protocol messages after the live proxy starts. Fleet mode: run --fleet <path> --server <id>."
  },
  "config-snippet": {
    description: "print a read-only stdio host configuration snippet",
    usage:
      "config-snippet --target <stdio-json|codex-cli-json|gemini-cli-json> [--name <server>] --policy <path> --profile <name> [options] -- <upstream> [args...]",
    flags: [
      "target",
      "preview",
      "name",
      "policy",
      "profile",
      "proxy-command",
      "codex-command",
      "gemini-command",
      "help"
    ],
    note: "This command validates but never modifies the policy or host configuration files."
  },
  "check-policy": {
    description: "validate policy syntax and contract shape",
    usage:
      "check-policy --policy <path> [--cases <path> [--profile <name>] [--require-coverage] [--jsonl] [--summary]] [--json]",
    flags: ["policy", "cases", "profile", "require-coverage", "jsonl", "summary", "json", "help"]
  },
  "inspect-tools": {
    description: "classify tool descriptors without forwarding calls",
    usage: "inspect-tools --input <path> [--policy <path>] [--profile <name>] [--json]",
    flags: ["input", "policy", "profile", "json", "help"]
  },
  "eval-call": {
    description: "evaluate one captured tool call without forwarding it",
    usage: "eval-call --policy <path> --input <path> [--profile <name>] [--approval-hook] [--explain] [--json]",
    flags: ["policy", "input", "profile", "approval-hook", "explain", "json", "help"]
  },
  init: {
    description: "create a new deny-by-default policy without overwriting files",
    usage: "init [--output <path>] [--template local-dev] [--tools <path>] [--profile <name>] [--json]",
    flags: ["output", "template", "tools", "profile", "json", "help"]
  },
  doctor: {
    description: "diagnose Node, profile, audit and optional host configuration",
    usage: "doctor --policy <path> [--profile <name>] [--host-config <path>] [--json]",
    flags: ["policy", "profile", "ops-log", "host-config", "json", "help"]
  },
  simulate: {
    description: "simulate discovery and a raw MCP call offline",
    usage: "simulate --policy <path> --tools <path> --request <path> [--profile <name>] [--explain] [--json]",
    flags: ["policy", "tools", "request", "profile", "explain", "json", "help"]
  },
  "lint-policy": {
    description: "find duplicate rules and conflicting policy selectors",
    usage: "lint-policy --policy <path> [--profile <name>] [--approval-hook] [--json]",
    flags: ["policy", "profile", "approval-hook", "json", "help"]
  },
  "diff-policy": {
    description: "compare policy changes and flag possible permission increases",
    usage:
      "diff-policy --before <path> --after <path> [--cases <path> [--profile <name>] [--fail-on-expansion]] [--json]",
    flags: ["before", "after", "cases", "profile", "fail-on-expansion", "json", "help"]
  },
  tools: {
    description: "snapshot or compare a complete captured tool list",
    usage:
      "tools <snapshot|diff|verify> (--server <id> | --profile <name>) --input <path> (--output <path> | --baseline <path>) [--json]",
    flags: ["server", "profile", "input", "output", "baseline", "json", "help"]
  },
  audit: {
    description: "read projected audit events without displaying raw lines",
    usage:
      "audit <summary|tail|explain|trace> --input <path> [--ops-log <path> | --limit <count> | --line <number> | --invocation <id> [--archives <1..32>]] [--json]",
    flags: ["input", "ops-log", "limit", "line", "invocation", "archives", "json", "help"]
  },
  fleet: {
    description: "check, export effective policy or generate stdio registrations",
    usage:
      "fleet <check|effective|registrations|verify|plan> --fleet <path> [--before <path> | --server <id> --output <path> | --cases <path> [--before <path> [--fail-on-expansion]] [--require-coverage] [--jsonl] [--summary]] [--json]",
    flags: [
      "fleet",
      "server",
      "output",
      "cases",
      "before",
      "fail-on-expansion",
      "require-coverage",
      "jsonl",
      "summary",
      "json",
      "help"
    ]
  },
  migrate: {
    description: "convert or verify policy and fleet migrations",
    usage: "migrate <policy|fleet|verify> [options]",
    flags: ["from", "out", "cases", "before", "after", "profile", "help", "json"]
  }
};
export function isCommandName(value: string): value is CommandName {
  return Object.hasOwn(definitions, value);
}
/** @public */
export function createCommandRegistry(): readonly CommandContract[] {
  return Object.keys(definitions)
    .filter(isCommandName)
    .map((name) => ({ name, description: definitions[name].description, forwardsToolCalls: name === "run" }));
}
export function assertAllowedFlags(command: CommandName, { flags, duplicate }: ParsedArgs) {
  if (duplicate) throw new CliError(2, "duplicate option");
  const accepted = new Set<string>(definitions[command].flags);
  for (const [name, value] of Object.entries(flags)) {
    if (command === "run" && (name === "approval-hook" || name === "json") && value === true) continue;
    if (!accepted.has(name)) throw new CliError(2, `unknown flag for ${command}: --${name}`);
    const [argument] = options[name as keyof typeof options];
    if (!argument && value !== true) throw new CliError(2, `--${name} does not accept a value`);
    if (argument && value === true) throw new CliError(2, `missing required --${name} value`);
  }
}
function commandHelp(command: CommandName) {
  const spec = definitions[command];
  return [
    `Usage: mcp-security-proxy ${spec.usage}`,
    "",
    spec.description,
    "",
    "Options:",
    ...spec.flags.map((name) => {
      const [arg, help] = options[name];
      return "  " + [`--${name}`, arg].filter(Boolean).join(" ").padEnd(33) + " " + help;
    }),
    ...(spec.note ? ["", spec.note] : [])
  ].join("\n");
}
export function parseArgs(argv: readonly string[]): ParsedArgs {
  let command: string | undefined;
  const flags: Record<string, string | true> = Object.create(null);
  const positionals: string[] = [];
  let duplicate = false;
  let separatorSeen = false;
  let index = 0;

  while (index < argv.length) {
    const arg = argv[index];
    if (!arg) {
      index += 1;
      continue;
    }
    if (!arg.startsWith("--")) {
      command = arg;
      index += 1;
      break;
    }
    if (Object.hasOwn(flags, arg.slice(2))) duplicate = true;
    const nextIndex = readFlag(argv, index, flags);
    index = nextIndex;
  }

  for (; index < argv.length; index += 1) {
    const arg = argv[index];
    if (arg === "--") {
      separatorSeen = true;
      positionals.push(...argv.slice(index + 1));
      break;
    }
    if (!arg?.startsWith("--")) {
      if (arg) {
        positionals.push(arg);
      }
      continue;
    }
    if (Object.hasOwn(flags, arg.slice(2))) duplicate = true;
    index = readFlag(argv, index, flags) - 1;
  }

  return command
    ? { command, flags, positionals, separatorSeen, duplicate }
    : { flags, positionals, separatorSeen, duplicate };
}

function readFlag(argv: readonly string[], index: number, flags: Record<string, string | true>): number {
  const arg = argv[index];
  const name = arg?.slice(2);
  if (!name) {
    return index + 1;
  }
  const next = argv[index + 1];
  if (!next || next.startsWith("--")) {
    flags[name] = true;
    return index + 1;
  }
  flags[name] = next;
  return index + 2;
}

export function isHelpRequest(parsed: ParsedArgs): boolean {
  return parsed.flags["help"] === true || parsed.command === undefined || parsed.command === "help";
}

export function helpTopic(parsed: ParsedArgs): CommandName | undefined {
  const topic = parsed.command === "help" ? parsed.positionals[0] : parsed.command;
  return topic && isCommandName(topic) ? topic : undefined;
}

export function writeHelp(io: CliIo, command?: CommandName): void {
  if (command) {
    io.stdout(commandHelp(command));
    return;
  }
  io.stdout(
    [
      "Usage: mcp-security-proxy <command> [options]",
      "",
      "Use mcp-security-proxy --version [--json] for the build version and schema IDs.",
      "Commands:",
      ...createCommandRegistry().map((item) => `  ${item.name.padEnd(15)} ${item.description}`),
      "",
      "Use `mcp-security-proxy <command> --help` for command-specific options."
    ].join("\n")
  );
}
