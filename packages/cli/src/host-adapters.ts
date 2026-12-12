import { CliError } from "./cli-io.js";

interface Descriptor {
  readonly command: string;
  readonly args: readonly string[];
}
interface Adapter {
  readonly offset: number;
  readonly serverIndex?: number;
  readonly nestedSeparator?: boolean;
  readonly build: (proxy: Descriptor, server: string, command: string) => Descriptor;
}
const adapters: Record<"stdio-json" | "codex-cli-json" | "gemini-cli-json", Adapter> = {
  "stdio-json": { offset: 0, build: (proxy) => proxy },
  "codex-cli-json": {
    offset: 5,
    serverIndex: 2,
    build: (proxy, server, command) => ({ command, args: ["mcp", "add", server, "--", proxy.command, ...proxy.args] })
  },
  "gemini-cli-json": {
    offset: 8,
    serverIndex: 6,
    nestedSeparator: true,
    build(proxy, server, command) {
      const i = proxy.args.indexOf("--");
      if (i < 0) throw new CliError(2, "Gemini config generation requires an upstream separator");
      return {
        command,
        args: [
          "mcp",
          "add",
          "--scope",
          "project",
          "--transport",
          "stdio",
          server,
          proxy.command,
          ...proxy.args.slice(0, i),
          "--",
          ...proxy.args.slice(i)
        ]
      };
    }
  }
};
export type Target = keyof typeof adapters;
export function isTarget(name: string): name is Target {
  return Object.hasOwn(adapters, name);
}
export function validateServer(target: Target, server: string | undefined) {
  if (target === "stdio-json") {
    if (server !== undefined) throw new CliError(2, "--name is only supported for host-specific config targets");
    return "";
  }
  if (!server) throw new CliError(2, "missing required --name");
  if (!/^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$/u.test(server))
    throw new CliError(2, "--name must use 1..64 ASCII letters, numbers, hyphens, or underscores");
  if (target === "gemini-cli-json" && server.includes("_"))
    throw new CliError(2, "Gemini MCP server names must not contain underscores");
  return server;
}
export function buildConfigSnippetDescriptor(
  target: Target,
  server: string | undefined,
  proxy: Descriptor,
  codex: string,
  gemini: string
) {
  return adapters[target].build(proxy, validateServer(target, server), target === "gemini-cli-json" ? gemini : codex);
}
export function parseDescriptor(input: unknown): Descriptor | undefined {
  if (
    !input ||
    typeof input !== "object" ||
    !("args" in input) ||
    !("command" in input) ||
    Object.keys(input).length !== 2 ||
    typeof input.command !== "string" ||
    !input.command ||
    !Array.isArray(input.args) ||
    !input.args.every((s) => typeof s === "string")
  )
    return;
  if (
    [input.command, ...input.args].some((s) =>
      Array.from(String(s)).some((c) => c.charCodeAt(0) < 32 || c.charCodeAt(0) === 127)
    )
  )
    return;
  return { command: input.command, args: input.args };
}
export function matchesSnippet(input: unknown, path: string, profile: string) {
  const descriptor = parseDescriptor(input);
  if (!descriptor) return false;
  const { args, command } = descriptor;
  return Object.keys(adapters)
    .filter(isTarget)
    .some((target) => {
      const adapter = adapters[target];
      const server = adapter.serverIndex === undefined ? undefined : args[adapter.serverIndex];
      const proxy = adapter.offset ? args[adapter.offset - 1] : command;
      const upstream = args.slice(adapter.offset + (adapter.nestedSeparator ? 7 : 6));
      if (!proxy || !upstream[0]) return false;
      try {
        const expected = buildConfigSnippetDescriptor(
          target,
          server,
          { command: proxy, args: ["run", "--policy", path, "--profile", profile, "--", ...upstream] },
          command,
          command
        );
        return expected.command === command && JSON.stringify(expected.args) === JSON.stringify(args);
      } catch {
        return false;
      }
    });
}
