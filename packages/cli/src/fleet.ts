import { inputFile } from "./input.js";
import { verifyCases } from "./verify-cases.js";
import { resolve } from "node:path";
import { compareFleetPlans, createFleetPlan, type FleetServer } from "@0disoft/mcp-security-proxy-runtime";
import type { CliIo, CliResult } from "./commands.js";
import { CliError, readRequiredStringFlag, writeJsonOrHuman, type Flags } from "./cli-io.js";

function plan(path: string, io: CliIo, extra: readonly string[] = []) {
  try {
    const servers = createFleetPlan(inputFile(io, path));
    const paths = [path, ...extra];
    for (const server of servers) {
      if (paths.some((p) => resolve(p) === resolve(server.auditLog) || io.sameFile?.(p, server.auditLog)))
        throw new Error();
      paths.push(server.auditLog);
    }
    return servers;
  } catch {
    throw new CliError(3, "invalid or unreadable fleet, policy or audit destination");
  }
}
function select(servers: readonly FleetServer[], flags: Flags) {
  const id = readRequiredStringFlag(flags, "server");
  const selected = servers.find((s) => s.id === id);
  if (!selected) throw new CliError(3, "unknown fleet server");
  return selected;
}
const target = (s: FleetServer) => ({ policy: s.policy, profileId: s.policy.profiles[0]!.id, limits: s.limits });
export function fleetCommand(args: readonly string[], flags: Flags, io: CliIo): CliResult {
  const [operation] = args;
  if (args.length !== 1 || !operation || !["check", "effective", "registrations", "plan", "verify"].includes(operation))
    throw new CliError(2, "expected fleet check, effective, registrations, plan or verify");
  const path = readRequiredStringFlag(flags, "fleet");
  const servers = plan(path, io);
  if (operation === "plan") {
    if (Object.keys(flags).some((key) => !["fleet", "before", "json"].includes(key)))
      throw new CliError(2, "unexpected fleet plan option");
    const changes = compareFleetPlans(plan(readRequiredStringFlag(flags, "before"), io), servers);
    writeJsonOrHuman(
      io,
      flags,
      { ok: true, command: "fleet", operation, changes },
      changes.map((c) => c.id + "  " + c.action).join("\n")
    );
    return { exitCode: 0 };
  }
  if (operation === "verify") {
    if (flags.server !== undefined || flags.output !== undefined)
      throw new CliError(2, "unexpected fleet verification option");
    const baseline =
      flags.before === undefined ? undefined : plan(readRequiredStringFlag(flags, "before"), io).map(target);
    return verifyCases("fleet", flags, io, servers.map(target), baseline);
  }
  if (
    ["cases", "before", "fail-on-expansion", "require-coverage", "jsonl", "summary"].some(
      (key) => flags[key] !== undefined
    )
  )
    throw new CliError(2, "verification options require fleet verify");
  if (operation === "effective") {
    const selected = select(servers, flags);
    const output = readRequiredStringFlag(flags, "output");
    if (
      !io.createTextFile ||
      output === "-" ||
      [path, ...servers.map((s) => s.auditLog)].some((p) => resolve(p) === resolve(output) || io.sameFile?.(p, output))
    )
      throw new CliError(2, "choose a separate new policy file");
    try {
      io.createTextFile(output, JSON.stringify(selected.policy, null, 2) + "\n");
    } catch {
      throw new CliError(2, "cannot create effective policy file");
    }
    writeJsonOrHuman(
      io,
      flags,
      { ok: true, command: "fleet", operation, server: selected.id },
      "Created effective policy for " + selected.id
    );
  } else {
    if (flags.server !== undefined || flags.output !== undefined)
      throw new CliError(2, "--server and --output require fleet effective");
    if (operation === "registrations") {
      io.stdout(
        JSON.stringify(
          Object.fromEntries(
            servers.map((s) => [
              s.id,
              { command: "mcp-security-proxy", args: ["run", "--fleet", resolve(path), "--server", s.id] }
            ])
          )
        )
      );
    } else {
      const rows = servers.map((s) => ({ id: s.id, rules: s.policy.profiles[0]!.rules.length, limits: s.limits }));
      writeJsonOrHuman(
        io,
        flags,
        { ok: true, command: "fleet", operation, servers: rows },
        rows.map((s) => s.id + "  " + s.rules + " rules").join("\n")
      );
    }
  }
  return { exitCode: 0 };
}

export function selectFleetRun(flags: Flags, argv: readonly string[], separator: boolean, io: CliIo) {
  if (flags.fleet === undefined && flags.server === undefined) return;
  if (
    separator ||
    argv.length ||
    Object.keys(flags).some(
      (k) =>
        ![
          "fleet",
          "server",
          "approval-ui",
          "rotate-bytes",
          "keep-logs",
          "ops-log",
          "audit-completion",
          "ops-latency"
        ].includes(k)
    )
  )
    throw new CliError(2, "fleet runs cannot override policy, upstream or limits");
  const path = readRequiredStringFlag(flags, "fleet");
  const ops = flags["ops-log"];
  return select(plan(path, io, typeof ops === "string" ? [ops] : []), flags);
}
