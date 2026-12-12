import { inputFile, inputBytes } from "./input.js";
import { isToolBaseline, validateDiscoveryCapture, type ToolBaseline } from "@0disoft/mcp-security-proxy-contracts";
import { fingerprintTool } from "@0disoft/mcp-security-proxy-core";
import { CliError, readRequiredStringFlag, writeJsonOrHuman, type Flags } from "./cli-io.js";
import type { CliIo, CliResult } from "./commands.js";

function read(io: CliIo, path: string) {
  return inputFile(io, path, "invalid, unreadable or oversized tools file");
}
export function snapshot(serverId: string, input: unknown): ToolBaseline {
  const parsed = validateDiscoveryCapture(input);
  if (!parsed.ok) throw new CliError(2, "expected a complete tools/list result");
  try {
    const tools = parsed.value
      .flatMap((page) => page.response.result.tools)
      .map((tool: Record<string, unknown>) => ({
        name: String(tool.name),
        sha256: fingerprintTool(tool)
      }));
    const baseline = { serverId, tools };
    if (isToolBaseline(baseline)) {
      tools.sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0));
      return baseline;
    }
  } catch {
    // Never echo descriptor data on failure.
  }
  throw new CliError(2, "invalid or duplicate tool definition");
}
export function toolsCommand(args: readonly string[], flags: Flags, io: CliIo): CliResult {
  const [operation] = args;
  if (args.length !== 1 || (operation !== "snapshot" && operation !== "diff" && operation !== "verify"))
    throw new CliError(2, "expected tools snapshot, diff or verify");
  if (flags.server !== undefined && flags.profile !== undefined) throw new CliError(2, "choose --server or --profile");
  const serverId = readRequiredStringFlag(flags, flags.server !== undefined ? "server" : "profile");
  const current = snapshot(serverId, read(io, readRequiredStringFlag(flags, "input")));
  if (operation === "snapshot") {
    if (flags.baseline !== undefined || !io.createTextFile) throw new CliError(2, "snapshot requires exclusive output");
    const output = readRequiredStringFlag(flags, "output");
    const serialized = JSON.stringify(current, null, 2) + "\n";
    if (Buffer.byteLength(serialized) > inputBytes) throw new CliError(2, "baseline too large");
    try {
      io.createTextFile(output, serialized);
    } catch {
      throw new CliError(2, "cannot create new baseline");
    }
    writeJsonOrHuman(
      io,
      flags,
      { ok: true, command: "tools", operation, count: current.tools.length },
      `Saved ${current.tools.length} tool fingerprints`
    );
    return { exitCode: 0 };
  }
  if (flags.output !== undefined) throw new CliError(2, "unexpected --output");
  const old = read(io, readRequiredStringFlag(flags, "baseline"));
  if (!isToolBaseline(old) || old.serverId !== serverId) throw new CliError(3, "invalid baseline or server mismatch");
  const before = new Map(old.tools.map((t) => [t.name, t.sha256]));
  const after = new Map(current.tools.map((t) => [t.name, t.sha256]));
  const changes = [];
  for (const name of [...new Set([...before.keys(), ...after.keys()])].sort()) {
    if (before.get(name) !== after.get(name))
      changes.push({ name, change: !before.has(name) ? "added" : !after.has(name) ? "removed" : "changed" });
  }
  const ok = operation === "diff" || changes.length === 0;
  writeJsonOrHuman(
    io,
    flags,
    { ok, command: "tools", operation, changes },
    changes.length ? changes.map((c) => c.change + " " + JSON.stringify(c.name)).join("\n") : "No tool changes"
  );
  return { exitCode: ok ? 0 : 3 };
}
