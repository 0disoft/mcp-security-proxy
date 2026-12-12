import { inputFile } from "./input.js";
import { resolve } from "node:path";
import {
  createDenyByDefaultPolicyV2,
  parsePolicyDocumentJson,
  type PolicyDocument
} from "@0disoft/mcp-security-proxy-contracts";
import type { CliIo, CliResult } from "./commands.js";
import { CliError, type Flags, readOptionalStringFlag, readRequiredStringFlag, writeJsonOrHuman } from "./cli-io.js";
import { diffPolicies, lintProfiles, type Finding } from "./policy-analysis.js";
import { compareInvocationOutcomes } from "@0disoft/mcp-security-proxy-core";
import { snapshot } from "./tools.js";
import { describeReplay, simulate, readComparisonCase, prepareReplay } from "./simulate.js";
import { matchesSnippet } from "./host-adapters.js";

type PolicyCommand = "init" | "doctor" | "simulate" | "lint-policy" | "diff-policy";

function policyFile(io: CliIo, path: string): PolicyDocument {
  try {
    const parsed = parsePolicyDocumentJson(io.readTextFile(path));
    if (parsed.ok) return parsed.value;
  } catch {
    // Parse errors and OS diagnostics can contain file contents and local paths.
  }
  throw new CliError(3, "invalid or unreadable policy file");
}

function init(flags: Flags, io: CliIo, profile: string) {
  const output = readOptionalStringFlag(flags, "output") ?? "policy.json";
  const template = readOptionalStringFlag(flags, "template") ?? "local-dev";
  if (template !== "local-dev") throw new CliError(2, "supported template: local-dev");
  if (!io.createTextFile) throw new CliError(2, "init requires exclusive file creation support");
  const base = createDenyByDefaultPolicyV2(profile);
  const tools = readOptionalStringFlag(flags, "tools");
  const baseline = tools === undefined ? undefined : snapshot(profile, inputFile(io, tools));
  const policy = {
    ...base,
    profiles: base.profiles.map((item) => ({
      ...item,
      ...(baseline ? { toolTrust: { mode: "deny", baseline } } : {}),
      audit: { ...item.audit, destination: "file", path: "audit.jsonl" }
    }))
  };
  const text = JSON.stringify(policy, null, 2) + "\n";
  if (
    !parsePolicyDocumentJson(text).ok ||
    !profile.trim() ||
    output === "-" ||
    resolve(output) === resolve("audit.jsonl")
  )
    throw new CliError(2, "invalid profile or output file");
  try {
    io.createTextFile(output, text);
  } catch {
    throw new Error("cannot create policy file; choose a new path with --output");
  }
  writeJsonOrHuman(
    io,
    flags,
    {
      ok: true,
      command: "init",
      template,
      profile,
      created: true,
      ...(baseline ? { reviewRequired: true, capturedTools: baseline.tools.length } : {})
    },
    "Created " +
      JSON.stringify(output) +
      " with all tools denied. Run doctor before enabling tools." +
      (baseline ? " Review the captured fingerprints before publishing any tools." : "")
  );
  return { exitCode: 0 };
}

function doctor(io: CliIo, flags: Flags, policy: PolicyDocument, path: string, profile: string) {
  const selected = policy.profiles.find((p) => p.id === profile);
  const audit = selected?.audit;
  const file = audit?.destination === "file" ? audit.path : undefined;
  const host = readOptionalStringFlag(flags, "host-config");
  const ops = readOptionalStringFlag(flags, "ops-log");
  const same = (a: string, b: string) => resolve(a) === resolve(b) || !!io.sameFile?.(a, b);
  const checks: Record<string, boolean | null> = {
    node24OrNewer: Number(process.versions.node.split(".")[0]) >= 24,
    profileFound: !!selected,
    auditFile: !!file && file !== "-" && !same(path, file),
    auditWritable: file && io.canAppendFile ? io.canAppendFile(file) : null
  };
  if (ops !== undefined) {
    checks.opsFile = !!ops && ops !== "-" && !same(ops, path) && !!file && !same(ops, file);
    checks.opsWritable = io.canAppendFile ? io.canAppendFile(ops) : null;
  }
  if (host) checks.hostConfig = matchesSnippet(inputFile(io, host), path, profile);
  const ok = !Object.values(checks).includes(false);
  const warnings: string[] = [];
  if (selected?.rules.length === 0) warnings.push("no_tools_allowed");
  if (selected?.rules.some((r) => r.action === "approval_required") || selected?.toolTrust?.mode === "review")
    warnings.push("approval_requires_ui_or_host_hook");
  if (audit?.onFailure === "warn_and_continue") warnings.push("audit_warn_and_continue");
  const advice: Record<string, string> = {
    node24OrNewer: "use Node 24 or newer",
    profileFound: "select an existing --profile",
    auditFile: "use a separate file audit destination",
    opsFile: "use a separate file for ops",
    opsWritable: "check ops directory permissions",
    auditWritable: "check permissions and the parent directory",
    hostConfig: "regenerate config-snippet with the same policy and profile"
  };
  const lines = Object.entries(checks).map(
    ([key, value]) =>
      (value === null ? "SKIP" : value ? "PASS" : "FAIL") + " " + key + (value === false ? " — " + advice[key] : "")
  );
  writeJsonOrHuman(
    io,
    flags,
    { ok, command: "doctor", profile, checks, warnings },
    [...lines, ...warnings.map((w) => "WARN " + w)].join("\n")
  );
  return { exitCode: ok ? 0 : !selected || !checks.auditFile ? 3 : 1 };
}

function summary(label: string, items: Finding[]) {
  return [
    items.length + " " + label,
    ...items.map((item) =>
      [
        item.risk,
        item.code,
        item.beforeBindingId ? item.beforeBindingId + " -> " + item.afterBindingId : item.bindingId,
        item.tool && JSON.stringify(item.tool),
        item.fields?.join(","),
        item.addedCapabilities?.map((c) => "+" + c).join(","),
        item.removedCapabilities?.map((c) => "-" + c).join(","),
        item.beforeCapability,
        item.afterCapability,
        item.condition,
        item.method,
        (item.beforeAction || item.afterAction) &&
          [item.beforeAction ?? "absent", "→", item.afterAction ?? "absent"].join(" "),
        item.profile && JSON.stringify(item.profile),
        item.ruleId && JSON.stringify(item.ruleId),
        item.relatedRuleId && "vs " + JSON.stringify(item.relatedRuleId)
      ]
        .filter(Boolean)
        .join(" ")
    )
  ].join("\n");
}

export function runPolicyCommand(command: PolicyCommand, flags: Flags, io: CliIo): CliResult {
  const selected = readOptionalStringFlag(flags, "profile");
  const profile = selected ?? "default";
  if (command === "init") return init(flags, io, profile);
  if (command === "diff-policy") {
    const before = readRequiredStringFlag(flags, "before"),
      after = readRequiredStringFlag(flags, "after");
    const previous = policyFile(io, before),
      candidate = policyFile(io, after);
    const changes = diffPolicies(previous, candidate);
    if (flags.cases !== undefined) {
      const servers = [previous, candidate].map(
        (p) => p.schemaVersion === "msp.policy.v2" && p.profiles.find((item) => item.id === profile)?.serverId
      );
      if (!servers[0] || servers[0] !== servers[1])
        throw new CliError(3, "expected matching v2 profile and server identities");
      const cases = inputFile(io, readRequiredStringFlag(flags, "cases"));
      if (!Array.isArray(cases) || !cases.length || cases.length > 256)
        throw new CliError(2, "expected 1 to 256 replay cases");
      const left = prepareReplay(previous, profile),
        right = prepareReplay(candidate, profile);
      const rows = cases.map((raw: unknown, index) => {
        const sample = readComparisonCase(raw);
        const impact = compareInvocationOutcomes(
          left(sample.tools, sample.request),
          right(sample.tools, sample.request)
        );
        if ([...impact.before.codes, ...impact.after.codes].some((code) => code.startsWith("jsonrpc.")))
          throw new CliError(2, "invalid replay at index " + index);
        return { index, ...impact };
      });
      const expanded = rows.filter((r) => r.expanded).length;
      const ok = !flags["fail-on-expansion"] || expanded === 0;
      const human = rows.map((row) =>
        [
          "case " + row.index,
          row.expanded ? "expanded" : row.changed ? "changed" : "unchanged",
          row.before.action + " -> " + row.after.action,
          ...row.roles.map(
            (r) => r.bindingId + " " + (r.before?.action ?? "absent") + " -> " + (r.after?.action ?? "absent")
          )
        ].join("  ")
      );
      writeJsonOrHuman(
        io,
        flags,
        { ok, command, profile, changes, expanded, rows },
        [summary("changes", changes), ...human].join("\n")
      );
      return { exitCode: ok ? 0 : 3 };
    }
    if (selected || flags["fail-on-expansion"])
      throw new CliError(2, "--profile and --fail-on-expansion require --cases");
    writeJsonOrHuman(io, flags, { ok: true, command, changes }, summary("changes", changes));
    return { exitCode: 0 };
  }
  const path = readRequiredStringFlag(flags, "policy");
  const policy = policyFile(io, path);
  if (command === "doctor") return doctor(io, flags, policy, path, profile);
  const profiles = policy.profiles.filter((item) => item.id === profile || (command === "lint-policy" && !selected));
  if (!profiles.length) throw new CliError(3, "profile not found");
  if (command === "lint-policy") {
    const warnings = lintProfiles(profiles, flags["approval-hook"] === true, policy.methodPolicy.allowedMethods);
    writeJsonOrHuman(io, flags, { ok: true, command, warnings }, summary("warnings", warnings));
    return { exitCode: 0 };
  }
  const tools = readRequiredStringFlag(flags, "tools"),
    request = readRequiredStringFlag(flags, "request");
  const result = simulate(policy, profile, inputFile(io, tools), inputFile(io, request), false, flags.explain === true);
  writeJsonOrHuman(
    io,
    flags,
    { ok: true, command, profile, ...result },
    describeReplay(result, flags.explain === true)
  );
  return { exitCode: 0 };
}
