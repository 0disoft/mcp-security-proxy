import { validatePolicyDocument, type PolicyDocument, type RoleBinding } from "@0disoft/mcp-security-proxy-contracts";
import { extractLocatedArgumentFacts } from "@0disoft/mcp-security-proxy-core";
import { createFleetPlan } from "@0disoft/mcp-security-proxy-runtime";
import type { CliIo, CliResult } from "./commands.js";
import {
  CliError,
  readJson,
  readRequiredPolicy,
  readRequiredStringFlag,
  writeJsonOrHuman,
  type Flags
} from "./cli-io.js";
import { prepareReplay, readCase } from "./simulate.js";

function record(x: unknown): x is Record<string, unknown> {
  return !!x && typeof x === "object" && !Array.isArray(x);
}
function samples(flags: Flags, io: CliIo) {
  const result = readJson(io, readRequiredStringFlag(flags, "cases"), 2);
  if (!Array.isArray(result) || !result.length) throw new CliError(2, "expected a non-empty array of cases");
  return result.map(readCase);
}
function upgrade(policy: PolicyDocument, profileId: string, cases: ReturnType<typeof samples>) {
  if (policy.schemaVersion !== "msp.policy.v1") throw new CliError(3, "expected v1 policy");
  if (cases.length && !policy.profiles.some((p) => p.id === profileId)) throw new CliError(3, "profile not found");
  const profiles = policy.profiles.map((profile) => {
    const bindings: RoleBinding[] = [];
    const ambiguous = new Set<string>();
    if (profile.id === profileId) {
      const replay = prepareReplay(policy, profile.id, false);
      for (const sample of cases) {
        const legacy = replay(sample.tools, sample.request);
        if (!legacy.visible || legacy.decision.action !== "allow") continue;
        const facts = extractLocatedArgumentFacts(sample.args);
        const capability = legacy.decision.evidence[0]?.capability;
        const fact = facts[0];
        if (facts.length !== 1 || !fact || !capability || legacy.decision.evidence.length !== 1) {
          ambiguous.add(sample.name);
          continue;
        }
        const old = bindings.find((b) => b.tool === sample.name);
        if (old) {
          if (old.kind !== fact.kind || old.pointer !== fact.pointer || old.capability !== capability)
            ambiguous.add(sample.name);
          continue;
        }
        if (
          (fact.kind === "path" && (capability === "file-read" || capability === "file-write")) ||
          (fact.kind === "network" && capability === "network") ||
          (fact.kind === "command" && capability === "shell") ||
          (fact.kind === "secret" && capability === "secret")
        ) {
          bindings.push({
            id: "role-" + (bindings.length + 1),
            tool: sample.name,
            kind: fact.kind,
            pointer: fact.pointer,
            capability
          });
        } else ambiguous.add(sample.name);
      }
    }
    const proposed = bindings.filter((b) => !ambiguous.has(b.tool));
    return { ...profile, serverId: profile.id, discovery: proposed.map((b) => b.tool), bindings: proposed };
  });
  const parsed = validatePolicyDocument({ ...policy, schemaVersion: "msp.policy.v2", profiles });
  if (!parsed.ok) throw new CliError(3, "converted policy requires manual review");
  return parsed.value;
}
export function migrateCommand(args: readonly string[], flags: Flags, io: CliIo): CliResult {
  const [operation] = args;
  if (args.length !== 1 || !operation || !["policy", "fleet", "verify"].includes(operation))
    throw new CliError(2, "expected migrate policy, fleet or verify");
  const profile = readRequiredStringFlag.bind(null, flags);
  const id = flags.profile === undefined ? "default" : profile("profile");
  const allowed =
    operation === "verify"
      ? ["before", "after", "cases", "profile"]
      : operation === "policy"
        ? ["from", "out", "cases", "profile"]
        : ["from", "out"];
  if (Object.keys(flags).some((k) => k !== "json" && !allowed.includes(k)))
    throw new CliError(2, "unexpected migration option");
  if (operation === "verify") {
    const before = readRequiredPolicy(io, profile("before")),
      after = readRequiredPolicy(io, profile("after"));
    if (
      before.schemaVersion !== "msp.policy.v1" ||
      after.schemaVersion !== "msp.policy.v2" ||
      ![before, after].every((p) => p.profiles.some((s) => s.id === id))
    )
      throw new CliError(3, "expected v1 and v2 policies with the selected profile");
    const left = prepareReplay(before, id),
      right = prepareReplay(after, id);
    const rows = samples(flags, io).map((c, index) => {
      const evaluate = (replay: ReturnType<typeof prepareReplay>) => {
        const { visible, decision } = replay(c.tools, c.request);
        return { visible, action: decision.action, codes: decision.evidence.map((e) => e.code) };
      };
      const old = evaluate(left),
        next = evaluate(right);
      return { index, before: old, after: next, changed: old.visible !== next.visible || old.action !== next.action };
    });
    const ok = rows.every((row) => !row.changed);
    writeJsonOrHuman(io, flags, { ok, command: "migrate", operation, rows }, JSON.stringify(rows, null, 2));
    return { exitCode: ok ? 0 : 3 };
  }
  const input = profile("from"),
    output = profile("out");
  if (!io.createTextFile || output === "-" || input === output || io.sameFile?.(input, output))
    throw new CliError(2, "choose a new output file");
  let draft: unknown;
  let review: unknown;
  if (operation === "policy") {
    const policy = upgrade(readRequiredPolicy(io, input), id, flags.cases === undefined ? [] : samples(flags, io));
    draft = policy;
    review = policy.profiles.map((p) => ({
      profile: p.id,
      proposed: p.discovery?.length,
      reviewRules: p.rules.map((r) => r.id)
    }));
  } else {
    const old = readJson(io, input, 3);
    if (!record(old) || old.schemaVersion !== "msp.fleet.v1" || !Array.isArray(old.servers))
      throw new CliError(3, "expected v1 fleet");
    try {
      const plan = createFleetPlan(old);
      draft = {
        ...old,
        schemaVersion: "msp.fleet.v2",
        servers: old.servers.map((s: unknown) => {
          if (!record(s)) throw new Error();
          return { ...s, discovery: [], bindings: [] };
        })
      };
      createFleetPlan(draft);
      review = plan.map((s) => ({ server: s.id, reviewRules: s.policy.profiles[0]?.rules.map((r) => r.id) }));
    } catch {
      throw new CliError(3, "invalid fleet");
    }
  }
  try {
    io.createTextFile(output, JSON.stringify(draft, null, 2) + "\n");
  } catch {
    throw new CliError(2, "cannot create migration draft");
  }
  writeJsonOrHuman(
    io,
    flags,
    { ok: true, command: "migrate", operation, reviewRequired: true, review },
    "Draft created. Review discovery, bindings and every rule before use.\n" + JSON.stringify(review)
  );
  return { exitCode: 0 };
}
