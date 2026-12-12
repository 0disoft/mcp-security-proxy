import { describe, it, expect, vi } from "vitest";
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { parsePolicyDocumentJson, type PolicyDocument } from "@0disoft/mcp-security-proxy-contracts";
import { createProxySession, verifyPolicySuite, createFleetPlan } from "@0disoft/mcp-security-proxy-runtime";
import { runCli, createCommandRegistry, type CliIo } from "./commands.js";

const root = resolve(import.meta.dirname, "../../..");
const policy = JSON.parse(readFileSync(resolve(root, "fixtures/policies/local-dev.json"), "utf8")) as PolicyDocument;
const tools = JSON.parse(readFileSync(resolve(root, "fixtures/mcp/tools-list-basic.json"), "utf8"));
const selection = ["--policy", "p", "--profile", "local"];
const simulate = ["simulate", ...selection, "--tools", "list", "--request", "call"];
function invoke(args: string[], files: Record<string, unknown> = {}, overrides: Partial<CliIo> = {}) {
  const inputs: Record<string, unknown> = { p: policy, list: tools, ...files };
  const stdout: string[] = [],
    stderr: string[] = [];
  const result = runCli(args, {
    readTextFile: (path) => {
      if (!Object.hasOwn(inputs, path)) throw new Error("private-marker");
      return JSON.stringify(inputs[path]);
    },
    stdout: (s) => stdout.push(s),
    stderr: (s) => stderr.push(s),
    ...overrides
  });
  return {
    exit: result.exitCode,
    text: stdout.join("\n"),
    errors: stderr.join("\n"),
    json: () => JSON.parse(stdout.join(""))
  };
}
describe("policy authoring commands", () => {
  it("lists all commands with help and only runs the proxy on run", () => {
    const registry = createCommandRegistry();
    expect(registry).toHaveLength(14);
    expect(registry.map((c) => c.name)).toContain("migrate");
    expect(registry.filter((c) => c.forwardsToolCalls).map((c) => c.name)).toEqual(["run"]);
    for (const { name } of registry) {
      const help = invoke([name, "--help"]);
      expect(help.exit).toBe(0);
      expect(help.text).toContain("Usage: mcp-security-proxy " + name + " ");
    }
  });
  it("creates a valid file-backed default-deny policy without exposing the file", () => {
    const createTextFile = vi.fn<(path: string, text: string) => void>();
    const result = invoke(
      ["init", "--template", "local-dev", "--output", "demo.json", "--json"],
      {},
      { createTextFile }
    );
    expect(result.json()).toEqual({
      ok: true,
      command: "init",
      template: "local-dev",
      profile: "default",
      created: true
    });
    expect(createTextFile.mock.calls[0]?.[0]).toBe("demo.json");
    const parsed = parsePolicyDocumentJson(createTextFile.mock.calls[0]![1]);
    expect(parsed).toMatchObject({
      ok: true,
      value: { profiles: [{ rules: [], audit: { destination: "file", onFailure: "fail_closed" } }] }
    });
  });
  it("fails safely on a file collision or invalid flags", () => {
    const createTextFile = vi.fn(() => {
      throw new Error("private-marker");
    });
    const result = invoke(["init", "--json"], {}, { createTextFile });
    expect(result.exit).toBe(1);
    expect(result.text).not.toContain("private-marker");
    for (const args of [
      ["--output"],
      ["--output", "a", "--output", "b"],
      ["--template", "bad"],
      ["--output", "audit.jsonl"],
      ["--", "unexpected"],
      ["--profile", " "],
      ["--unknown"]
    ]) {
      expect(invoke(["init", ...args], {}, { createTextFile }).exit).toBe(2);
    }
    expect(createTextFile).toHaveBeenCalledOnce();
  });
  it.each(["stdio-json", "codex-cli-json", "gemini-cli-json"])("checks a %s registration offline", (target) => {
    const args = [
      "config-snippet",
      ...selection,
      "--target",
      target,
      ...(target === "stdio-json" ? [] : ["--name", "demo"]),
      "--",
      "node",
      "private-marker"
    ];
    const host = invoke(args).json();
    const preview = ["config-snippet", "--preview", "host", ...args.slice(1)];
    expect(invoke(preview, { host }).json().changed).toBe(false);
    const change = invoke([...preview.slice(0, -1), "replacement"], { host });
    expect(change.json().changedArguments).toEqual([host.args.length - 1]);
    expect(change.text).not.toContain("private-marker");
    const command = ["doctor", ...selection, "--host-config", "host", "--json"];
    const result = invoke(command, { host }, { canAppendFile: () => true });
    expect(result.exit).toBe(0);
    expect(result.json().checks).toMatchObject({ hostConfig: true, auditWritable: true });
    expect(result.text).not.toContain("private-marker");
    host.args[host.args.indexOf("--policy") + 1] = "wrong";
    expect(invoke(command, { host }).exit).toBe(1);
  });
  it("reports missing profiles and inaccessible logs", () => {
    expect(invoke(["doctor", "--policy", "p", "--json"]).exit).toBe(3);
    expect(invoke(["doctor", ...selection], {}, { canAppendFile: () => false }).text).toContain("FAIL auditWritable");
    expect(invoke(["doctor", ...selection, "--json"]).json().checks.auditWritable).toBeNull();
  });
  it.each([
    ["read_file", "workspace/public/a.md", "allow"],
    ["read_file", "workspace/private/a.md", "deny"],
    ["unknown_tool", "private-marker", "deny"]
  ])("matches runtime decisions for %s with %s", (name, path, action) => {
    const call = { jsonrpc: "2.0", id: "private-marker", method: "tools/call", params: { name, arguments: { path } } };
    const session = createProxySession({ policy, profileId: "local" });
    session.handleClientLine(JSON.stringify({ jsonrpc: "2.0", method: "tools/list", id: 1 }));
    const list = { jsonrpc: "2.0", id: 1, result: tools };
    session.handleServerLine(JSON.stringify(list));
    const expected = session.handleClientLine(JSON.stringify(call)).auditEvents.at(-1)?.decision;
    for (const capture of [tools, list]) {
      const output = invoke([...simulate, "--json"], { call, list: capture });
      expect(output.exit).toBe(0);
      expect(output.json().decision).toEqual(expected);
      expect(output.json().decision.action).toBe(action);
      expect(output.text).not.toContain(path);
      expect(output.text).not.toContain("private-marker");
    }
    expect(invoke([...simulate, "--explain"], { call }).text).toContain(expected!.evidence[0]!.code);
  });
  it("denies missing approval and policy-blocked discovery", () => {
    const call = { jsonrpc: "2.0", id: 1, method: "tools/call", params: { name: "run_command", arguments: {} } };
    const p = {
      ...policy,
      profiles: policy.profiles.map((item) => ({
        ...item,
        rules: [{ id: "review", action: "approval_required", capabilities: ["shell"] }]
      }))
    };
    expect(invoke([...simulate, "--json"], { p, call }).json().decision.evidence[0].code).toBe(
      "policy.approval_hook_missing"
    );
    const blocked = { ...policy, methodPolicy: { allowedMethods: ["ping"], denyUnsupported: true } };
    expect(invoke([...simulate, "--json"], { p: blocked, call }).json()).toMatchObject({
      stage: "discovery",
      decision: { action: "deny" }
    });
  });
  it("rejects incomplete captures and never repeats input diagnostics", () => {
    const call = { method: "tools/call" };
    expect(invoke(simulate, { call, list: { tools: [], nextCursor: "next" } }).exit).toBe(2);
    const invalid = invoke([...simulate, "--json"], { call: { method: "private-marker" } });
    expect(invalid.exit).toBe(2);
    expect(invalid.text).not.toContain("private-marker");
    const broken = invoke(["lint-policy", "--policy", "missing", "--json"]);
    expect(broken.exit).toBe(3);
    expect(broken.text).not.toContain("private-marker");
  });
  it("reports exact duplicates and conflicting selectors per profile", () => {
    const p = {
      ...policy,
      profiles: policy.profiles.map((item) => ({
        ...item,
        rules: ["allow", "deny", "allow"].map((action, id) => ({
          id: String(id),
          action,
          tools: id === 0 ? ["a", "b"] : ["b", "a"]
        }))
      }))
    };
    const result = invoke(["lint-policy", ...selection, "--json"], { p });
    expect(result.json().warnings).toMatchObject([
      { code: "duplicate_rule", ruleId: "2", relatedRuleId: "0" },
      { code: "conflicting_actions", ruleId: "0", relatedRuleId: "1" }
    ]);
  });
  it("reports a broad deny only when it covers every selected capability", () => {
    const p = {
      ...policy,
      profiles: policy.profiles.map((item) => ({
        ...item,
        rules: [
          { id: "narrow", action: "allow", tools: ["read_file"], capabilities: ["file-read"] },
          { id: "partial", action: "allow", capabilities: ["file-read", "shell"] },
          { id: "block", action: "deny", capabilities: ["file-read"] }
        ]
      }))
    };
    expect(invoke(["lint-policy", ...selection, "--json"], { p }).json().warnings).toEqual([
      { code: "covered_by_deny", ruleId: "narrow", relatedRuleId: "block", profile: "local" }
    ]);
  });

  it("flags approval removal, weakened audit and deleted deny rules without values", () => {
    const args = ["diff-policy", "--before", "p", "--after", "new", "--json"];
    expect(invoke(args, { new: policy }).json().changes).toEqual([]);
    const next = {
      ...policy,
      profiles: policy.profiles.map((item) => ({
        ...item,
        audit: { ...item.audit, onFailure: "warn_and_continue", path: "private-marker" },
        rules: item.rules.filter((r) => r.action !== "deny").map((r) => ({ ...r, action: "allow" }))
      }))
    };
    const out = invoke(args, { new: next });
    expect(out.json().changes).toEqual(
      expect.arrayContaining([
        expect.objectContaining({ code: "audit_weakened" }),
        expect.objectContaining({ code: "approval_removed", risk: "possible_expansion" }),
        expect.objectContaining({ code: "rule_removed", risk: "possible_expansion" })
      ])
    );
    expect(out.text).not.toContain("private-marker");
  });
});

it("snapshots reviewed tools and verifies profile-specific changes without printing descriptors", () => {
  const args = ["--profile", "local", "--input", "list", "--json"];
  const createTextFile = vi.fn<(path: string, text: string) => void>();
  const list = { tools: [{ name: "same", description: "private-marker" }, { name: "gone" }] };
  const snapshot = ["tools", "snapshot", ...args, "--output", "lock"];
  expect(invoke(snapshot, { list }, { createTextFile }).exit).toBe(0);
  const lock = JSON.parse(createTextFile.mock.calls[0]![1]);
  expect(JSON.stringify(lock)).not.toContain("private-marker");
  const verify = ["tools", "verify", ...args, "--baseline", "lock"];
  expect(invoke(verify, { list, lock }).exit).toBe(0);
  expect(invoke(verify, { list, lock: { ...lock, serverId: "different" } }).exit).toBe(3);
  const files = { list: { tools: [{ name: "same", description: "private-marker updated" }, { name: "added" }] }, lock };
  const diff = invoke(["tools", "diff", ...args, "--baseline", "lock"], files);
  expect(diff.exit).toBe(0);
  expect(diff.json().changes.map((c: { change: string }) => c.change)).toEqual(["added", "removed", "changed"]);
  expect(diff.text).not.toContain("private-marker");
  expect(invoke(verify, files).exit).toBe(3);
  for (const invalid of [{ ...list, nextCursor: "more" }, { tools: [...list.tools, ...list.tools] }])
    expect(invoke(snapshot, { list: invalid }, { createTextFile }).exit).toBe(2);
  expect(createTextFile).toHaveBeenCalledTimes(1);
});

function convert(cases: unknown[]) {
  let draft: unknown;
  const result = invoke(
    ["migrate", "policy", "--from", "p", "--out", "converted", "--profile", "local", "--cases", "cases", "--json"],
    { cases },
    {
      createTextFile: (path, data) => {
        expect(path).toBe("converted");
        draft = JSON.parse(data);
      }
    }
  );
  expect(result.exit).toBe(0);
  expect(result.json().reviewRequired).toBe(true);
  return draft;
}

describe("v2 migration and replay", () => {
  const sample = {
    tools,
    request: JSON.parse(readFileSync(resolve(root, "fixtures/mcp/request-read-file.json"), "utf8"))
  };
  it("proposes observed single-role bindings and compares both session decisions", () => {
    const draft = convert([sample]);
    expect(draft).toMatchObject({
      schemaVersion: "msp.policy.v2",
      profiles: [
        { serverId: "local", discovery: ["read_file"], bindings: [{ pointer: "/path", capability: "file-read" }] }
      ]
    });
    const check = invoke(
      ["migrate", "verify", "--profile", "local", "--before", "p", "--after", "new", "--cases", "cases", "--json"],
      { new: draft, cases: [sample] }
    );
    expect(check.exit).toBe(0);
    expect(check.json().rows[0]).toMatchObject({
      changed: false,
      before: { action: "allow" },
      after: { action: "allow" }
    });
    expect(check.text).not.toContain("report.md");
    const result = invoke(["eval-call", ...selection, "--input", "sample", "--json"], { p: draft, sample });
    expect(result.json().decision).toMatchObject({ action: "allow", schemaVersion: "msp.decision.v2" });
    const inspected = invoke(["inspect-tools", ...selection, "--input", "list", "--json"], { p: draft });
    expect(inspected.json().tools[0].discovery.visible).toBe(true);
    expect(inspected.json().tools[1].discovery.visible).toBe(false);
  });
  it("does not publish a role when allowed examples disagree on location", () => {
    const other = {
      ...sample,
      request: { ...sample.request, params: { name: "read_file", arguments: { input: "workspace/public/a.txt" } } }
    };
    for (const cases of [
      [sample, other],
      [other, sample]
    ])
      expect(convert(cases)).toMatchObject({ profiles: [{ discovery: [], bindings: [] }] });
  });
  it("leaves ambiguous samples unpublished and reports changed decisions", () => {
    const draft = convert([
      {
        ...sample,
        request: {
          ...sample.request,
          params: { name: "read_file", arguments: { path: "workspace/public/a.txt", other: "workspace/public/b.txt" } }
        }
      }
    ]);
    expect(draft).toMatchObject({ profiles: [{ discovery: [], bindings: [] }] });
    const result = invoke(
      ["migrate", "verify", "--profile", "local", "--before", "p", "--after", "new", "--cases", "cases", "--json"],
      { new: draft, cases: [sample] }
    );
    expect(result.exit).toBe(3);
    expect(result.json().rows[0].changed).toBe(true);
  });
  it("converts a fleet into a closed draft and keeps server identities", () => {
    let draft: unknown;
    const fleet = JSON.parse(readFileSync(resolve(root, "fixtures/fleet/local.json"), "utf8"));
    const result = invoke(
      ["migrate", "fleet", "--from", "fleet", "--out", "new", "--json"],
      { fleet },
      {
        createTextFile: (_, s) => {
          draft = JSON.parse(s);
        }
      }
    );
    expect(result.exit).toBe(0);
    expect(draft).toMatchObject({
      schemaVersion: "msp.fleet.v2",
      servers: fleet.servers.map((s: { id: string }) => ({ id: s.id, bindings: [], discovery: [] }))
    });
    expect(invoke(["fleet", "check", "--fleet", "new", "--json"], { new: draft }).exit).toBe(0);
  });
});

it("uses the v2 server identity when creating tool baselines", () => {
  const createTextFile = vi.fn<(path: string, text: string) => void>();
  const args = ["tools", "snapshot", "--server", "files", "--input", "list", "--output", "lock"];
  expect(invoke(args, {}, { createTextFile }).exit).toBe(0);
  expect(JSON.parse(createTextFile.mock.calls[0]![1]).serverId).toBe("files");
  expect(invoke([...args, "--profile", "local"], {}, { createTextFile }).exit).toBe(2);
  expect(createTextFile).toHaveBeenCalledTimes(1);
});

describe("v2 policy impact", () => {
  const current = JSON.parse(readFileSync(resolve(root, "fixtures/policies/roles-v2.json"), "utf8")) as PolicyDocument;
  const sample = JSON.parse(readFileSync(resolve(root, "fixtures/mcp/copy-case-v2.json"), "utf8"));
  const profile = current.profiles[0]!;
  const args = [
    "diff-policy",
    "--before",
    "old",
    "--after",
    "next",
    "--profile",
    "local",
    "--cases",
    "cases",
    "--json"
  ];
  const gate = [...args, "--fail-on-expansion"];
  const files = { old: current, next: current, cases: [sample] };
  it("ignores ephemeral IDs but detects a removed role approval even with unchanged final action", () => {
    const unchanged = invoke(gate, files);
    expect(unchanged.exit).toBe(0);
    expect(unchanged.json().rows[0]).toMatchObject({ changed: false, expanded: false, roles: [] });
    const old = {
      ...current,
      profiles: [{ ...profile, rules: profile.rules.map((r) => ({ ...r, action: "approval_required" })) }]
    };
    const result = invoke(gate, { ...files, old });
    expect(result.exit).toBe(3);
    expect(result.json()).toMatchObject({
      expanded: 1,
      rows: [
        {
          before: { action: "approval_required" },
          after: { action: "approval_required" },
          roles: [{ bindingId: "source", before: { action: "approval_required" }, after: { action: "allow" } }]
        }
      ]
    });
    expect(result.text).not.toContain("workspace/");
    expect(invoke(args, { ...files, old }).exit).toBe(0);
    expect(invoke(gate, { ...files, next: old }).exit).toBe(0);
  });
  it("flags publication even when the call remains denied", () => {
    const old = { ...current, profiles: [{ ...profile, discovery: [] }] };
    const next = { ...current, profiles: [{ ...profile, rules: [] }] };
    expect(invoke(gate, { ...files, old, next }).json().rows[0]).toMatchObject({
      expanded: true,
      before: { visible: false, action: "deny" },
      after: { visible: true, action: "deny" }
    });
  });
  it("rejects missing cases, invalid captures and cross-server comparisons", () => {
    expect(invoke(gate, { ...files, cases: [] }).exit).toBe(2);
    expect(invoke(gate, { ...files, cases: [{ ...sample, request: {} }] }).exit).toBe(2);
    expect(invoke(gate, { ...files, next: { ...current, profiles: [{ ...profile, serverId: "other" }] } }).exit).toBe(
      3
    );
    expect(invoke(gate, { ...files, old: policy }).exit).toBe(3);
  });
  it("reports version and supported schemas in JSON", () =>
    expect(invoke(["--version", "--json"]).json()).toMatchObject({
      version: "1.9.1",
      schemas: expect.arrayContaining(["msp.policy.v2"])
    }));
  it("reports the development version", () => expect(invoke(["--version"]).text).toBe("1.9.1"));
});

function suiteFixture(file: string) {
  return JSON.parse(readFileSync(resolve(root, "fixtures", file), "utf8"));
}
describe("verified invocation suites", () => {
  const p = suiteFixture("policies/roles-v2.json");
  const cases = suiteFixture("mcp/verify-copy.json");
  const check = ["check-policy", ...selection, "--cases", "cases", "--require-coverage", "--json"];
  const fleet = suiteFixture("fleet/verify-v2.json");
  const suite = suiteFixture("mcp/verify-fleet.json");
  const verify = ["fleet", "verify", "--fleet", "fleet", "--cases", "suite", "--json"];
  it("checks approval IDs, exact rule and reason sets without exposing capture data", () => {
    const result = invoke(check, { p, cases });
    expect(result.exit).toBe(0);
    expect(result.json()).toMatchObject({
      complete: true,
      failed: 0,
      rows: [{ actual: { approvals: ["destination"] } }, { actual: { action: "deny" } }]
    });
    expect(result.text).not.toContain("workspace/");
    const wrong = {
      ...cases[0],
      expect: { ...cases[0].expect, approvals: ["source"], rules: [], codes: ["policy.default_deny"] }
    };
    const bad = invoke(check, { p, cases: [wrong] });
    expect(bad.exit).toBe(3);
    expect(bad.json().rows[0].mismatches).toEqual(["approvals", "codes", "rules"]);
  });
  it("requires actual role evaluations to count coverage", () => {
    const test = structuredClone(cases[0]);
    delete test.request.params.arguments.destination;
    test.expect = { visible: true, action: "deny" };
    const result = invoke(check, { p, cases: [test] });
    expect(result.exit).toBe(3);
    expect(result.json()).toMatchObject({
      complete: false,
      failed: 0,
      coverage: [{ unseenBindings: ["source", "destination"] }]
    });
  });
  it("rejects malformed assertions, unknown servers and incompatible option combinations", () => {
    for (const invalid of [
      [],
      [cases[0], cases[0]],
      [{ ...cases[0], expect: { ...cases[0].expect, approvals: [] } }],
      [{ ...cases[0], expect: { ...cases[0].expect, typo: true } }],
      Array(257).fill(cases[0])
    ]) {
      expect(invoke(check, { p, cases: invalid }).exit).toBe(2);
    }
    expect(invoke(check, { p, cases: [{ ...cases[0], serverId: "unknown" }] }).exit).toBe(3);
    expect(invoke([...verify, "--fail-on-expansion"], { fleet, suite }).exit).toBe(2);
    expect(invoke(["fleet", "check", "--fleet", "fleet", "--cases", "suite"], { fleet, suite }).exit).toBe(2);
  });
  it("isolates identically named tools and profiles, compares by server ID and gates expansions", () => {
    const old = structuredClone(fleet);
    old.servers.reverse();
    old.servers[0].rules = [];
    const args = [...verify, "--before", "old", "--require-coverage"];
    const result = invoke(args, { old, fleet, suite });
    expect(result.exit).toBe(0);
    expect(result.json()).toMatchObject({ complete: true, expanded: 1, failed: 0 });
    expect(result.json().rows[3]).toMatchObject({
      serverId: "docs",
      impact: { expanded: true, before: { action: "deny" }, after: { action: "allow" } }
    });
    expect(result.text).not.toContain("workspace/");
    expect(result.text).not.toContain("fixture-mcp-server");
    expect(invoke([...args, "--fail-on-expansion"], { old, fleet, suite }).exit).toBe(3);
    old.servers[0].profileId = "different";
    expect(invoke(args, { old, fleet, suite }).exit).toBe(3);
  });
  it("detects omitted servers, and respects frame limits for each fleet member", () => {
    const partial = { fleet, suite: suite.slice(0, 2) };
    expect(invoke(verify, partial).exit).toBe(0);
    expect(invoke([...verify, "--require-coverage"], partial).exit).toBe(3);
    const limited = structuredClone(fleet);
    limited.servers[1].limits = { maxFrameBytes: 20 };
    expect(invoke(verify, { fleet: limited, suite }).exit).toBe(2);
  });
});

const targets = (manifest: unknown) =>
  createFleetPlan(manifest).map((s) => ({ policy: s.policy, profileId: s.policy.profiles[0]!.id, limits: s.limits }));

it("returns the same fleet report via CLI and SDK including baseline impacts", () => {
  const fleet = suiteFixture("fleet/verify-v2.json"),
    suite = suiteFixture("mcp/verify-fleet.json");
  const old = structuredClone(fleet);
  old.servers[0].rules = [];
  const report = verifyPolicySuite(suite, {
    targets: targets(fleet),
    baseline: targets(old),
    failOnExpansion: true,
    requireCoverage: true
  });
  const result = invoke(
    [
      "fleet",
      "verify",
      "--fleet",
      "fleet",
      "--before",
      "old",
      "--cases",
      "suite",
      "--fail-on-expansion",
      "--require-coverage",
      "--json"
    ],
    { fleet, old, suite }
  );
  expect(result.exit).toBe(3);
  expect(report.expanded).toBe(1);
  expect(result.json()).toEqual({ ...report, command: "fleet", operation: "verify" });
});

const stream = (text: string) => ({
  *readInputChunks() {
    const bytes = Buffer.from(text);
    const split = bytes.indexOf("한") + 1;
    yield bytes.subarray(0, split);
    yield bytes.subarray(split);
  }
});
it("streams split UTF-8 JSONL records, preserves gates and rejects a corrupt tail", () => {
  const p = suiteFixture("policies/roles-v2.json"),
    cases = suiteFixture("mcp/verify-copy.json");
  const args = ["check-policy", ...selection, "--cases", "data", "--jsonl", "--json", "--require-coverage"];
  cases[0].tools.tools[0].description = "한글";
  const data = JSON.stringify(cases[0]) + "\r\n" + JSON.stringify(cases[1]);
  const result = invoke(args, { p }, stream(data));
  expect(result.exit).toBe(0);
  expect(result.json().rows).toHaveLength(2);
  const summary = invoke([...args, "--summary"], { p }, stream(data + "\n"));
  expect(summary.json()).toMatchObject({ cases: 2, failed: 0, complete: true });
  expect(summary.json()).not.toHaveProperty("rows");
  expect(invoke(args, { p }, stream(data + "\n{")).exit).toBe(2);
  expect(invoke(args, { p }, stream(data + "\n" + data)).exit).toBe(2);
  expect(invoke(["check-policy", "--policy", "p", "--summary"], { p }).exit).toBe(2);
});
it("creates the same baseline across page boundaries and rejects incomplete chains before writing", () => {
  const list = suiteFixture("mcp/verify-pages.json").captures.files;
  const args = ["tools", "snapshot", "--server", "files", "--input", "list", "--output", "lock"];
  const createTextFile = vi.fn();
  expect(invoke(args, { list }, { createTextFile }).exit).toBe(0);
  const lock = JSON.parse(createTextFile.mock.calls[0]![1]);
  expect(lock.tools.map((t: { name: string }) => t.name)).toEqual(["copy_file", "read_file"]);
  expect(
    invoke(["tools", "verify", "--server", "files", "--input", "list", "--baseline", "lock"], {
      list: suiteFixture("mcp/verify-copy.json")[0].tools,
      lock
    }).exit
  ).toBe(0);
  list.pages.pop();
  expect(invoke(args, { list }, { createTextFile }).exit).toBe(2);
  expect(createTextFile).toHaveBeenCalledTimes(1);
});

describe("offline v2 authoring", () => {
  const p = suiteFixture("policies/roles-v2.json");
  const sample = suiteFixture("mcp/copy-case-v2.json");
  const args = ["eval-call", ...selection, "--input", "sample"];
  const lint = ["lint-policy", ...selection, "--json"];
  const diff = ["diff-policy", "--before", "p", "--after", "next", "--json"];
  it("explains default denials, selected rules and approval dependencies without argument data", () => {
    const normal = invoke([...args, "--json"], { p, sample }).json();
    expect(normal).not.toHaveProperty("explanation");
    const result = invoke([...args, "--explain", "--json"], { p, sample });
    expect(result.json().decision.action).toBe(normal.decision.action);
    expect(result.json().decision.evidence).toEqual(normal.decision.evidence);
    expect(result.json().explanation).toMatchObject({
      precedence: ["deny", "approval_required", "allow"],
      roles: [
        { bindingId: "source", ruleId: "read-input" },
        { bindingId: "destination", action: "approval_required" }
      ]
    });
    const wrong = structuredClone(sample);
    wrong.request.params.arguments.destination = "workspace/private-marker/hidden.txt";
    const denied = invoke([...args, "--json", "--explain"], { p, sample: wrong });
    expect(denied.json().explanation.roles[1]).toMatchObject({
      code: "policy.default_deny",
      rules: expect.arrayContaining([expect.objectContaining({ ruleId: "write-output", mismatches: ["path"] })])
    });
    expect(denied.text).not.toContain("workspace/");
    const human = invoke([...simulate, "--explain"], { p, list: wrong.tools, call: wrong.request }).text;
    expect(human).toContain("destination file-write deny");
    expect(human).toContain("mismatch path");
    expect(human).not.toContain("private-marker");
    expect(invoke([...args, "--explain"], { sample }).exit).toBe(2);
  });
  it("keeps the winning rule when bounded and distinguishes priority and document order", () => {
    const doc = structuredClone(p),
      profile = doc.profiles[0];
    const [allow] = profile.rules;
    profile.rules.push(
      { ...allow, id: "second" },
      { ...allow, id: "block", action: "deny" },
      { ...allow, id: "later", action: "deny" }
    );
    const run = () =>
      invoke([...args, "--explain", "--approval-hook", "--json"], { p: doc, sample }).json().explanation.roles[0];
    expect(run().rules).toEqual(
      expect.arrayContaining([
        expect.objectContaining({ ruleId: "block", status: "selected" }),
        expect.objectContaining({ ruleId: "later", status: "later_rule" }),
        expect.objectContaining({ ruleId: "read-input", status: "lower_priority" })
      ])
    );
    profile.rules.unshift(...Array.from({ length: 20 }, (_, i) => ({ ...allow, id: "other-" + i })));
    expect(run().rules).toHaveLength(16);
    expect(run().omitted).toBe(9);
    expect(run().rules).toContainEqual(expect.objectContaining({ ruleId: "block", position: 24, status: "selected" }));
  });
  it("distinguishes review-only lint from unreachable and mismatched role rules", () => {
    expect(invoke(lint, { p }).json().warnings).toEqual([
      { profile: "local", code: "approval_hook_unconfirmed", risk: "review" }
    ]);
    expect(invoke([...lint, "--approval-hook"], { p }).json().warnings).toEqual([]);
    const doc = structuredClone(p),
      profile = doc.profiles[0];
    profile.rules.push(
      { id: "missing-path", bindingId: "source", action: "allow", tools: ["copy_file"] },
      { id: "other", action: "allow", tools: ["private_tool"] }
    );
    profile.bindings.push({
      id: "private",
      tool: "private_tool",
      kind: "path",
      pointer: "/secret-marker",
      capability: "file-read"
    });
    const out = invoke(lint, { p: doc });
    expect(out.exit).toBe(0);
    expect(out.json().warnings).toEqual(
      expect.arrayContaining([
        expect.objectContaining({ code: "unpublished_binding", bindingId: "private" }),
        expect.objectContaining({ code: "role_matcher_conflict", fields: ["path"] }),
        expect.objectContaining({ code: "unreachable_rule", ruleId: "other", condition: "not_published" })
      ])
    );
    expect(out.text).not.toContain("secret-marker");
    profile.rules[2].action = "deny";
    expect(invoke(lint, { p: doc }).text).not.toContain("role_matcher_conflict");
  });
  it("diffs publication, roles, capabilities and approval changes independently of list order", () => {
    const prior = structuredClone(p),
      a = prior.profiles[0];
    a.discovery.push("old");
    a.toolPolicies = [{ name: "copy_file", capabilities: ["file-write", "file-read"] }];
    const next = structuredClone(prior),
      b = next.profiles[0];
    b.bindings = b.bindings.toReversed();
    b.discovery = b.discovery.toReversed();
    b.toolPolicies[0].capabilities = b.toolPolicies[0].capabilities.toReversed();
    expect(invoke(diff, { p: prior, next }).json().changes).toEqual([]);
    b.discovery[0] = "new";
    b.bindings[0].pointer = "/private-marker";
    b.bindings[0].capability = "file-read";
    b.toolPolicies[0].capabilities = ["file-read"];
    b.rules[0].action = "approval_required";
    b.rules[1].action = "allow";
    const result = invoke(diff, { p: prior, next });
    expect(result.json().changes).toEqual(
      expect.arrayContaining([
        expect.objectContaining({
          code: "binding_changed",
          bindingId: "destination",
          fields: ["pointer", "capability"],
          beforeCapability: "file-write",
          afterCapability: "file-read"
        }),
        expect.objectContaining({ code: "tool_published", tool: "new" }),
        expect.objectContaining({ code: "tool_unpublished", tool: "old" }),
        expect.objectContaining({ code: "approval_added", bindingId: "source" }),
        expect.objectContaining({ code: "approval_removed", bindingId: "destination" }),
        expect.objectContaining({ code: "tool_policy_changed", removedCapabilities: ["file-write"] })
      ])
    );
    expect(result.text).not.toContain("private-marker");
  });
  it("drafts a hidden policy with only reviewed names and fingerprints from complete pages", () => {
    const list = suiteFixture("mcp/verify-pages.json").captures.files;
    list.pages[0].result.tools[0].description = "private-marker";
    const createTextFile = vi.fn<(path: string, text: string) => void>();
    const init = ["init", "--profile", "local", "--tools", "list", "--json"];
    const result = invoke(init, { list }, { createTextFile });
    expect(result.json()).toMatchObject({ reviewRequired: true, capturedTools: 2 });
    const text = createTextFile.mock.calls[0]![1];
    expect(text).not.toContain("private-marker");
    const draft = JSON.parse(text);
    expect(draft.profiles[0]).toMatchObject({
      discovery: [],
      rules: [],
      bindings: [],
      toolTrust: {
        mode: "deny",
        baseline: { serverId: "local", tools: [{ name: "copy_file" }, { name: "read_file" }] }
      }
    });
    expect(invoke([...args, "--json"], { p: draft, sample }).json()).toMatchObject({
      visible: false,
      decision: { action: "deny" }
    });
    list.pages.pop();
    expect(invoke(init, { list }, { createTextFile }).exit).toBe(2);
    expect(createTextFile).toHaveBeenCalledTimes(1);
  });
});

it("plans fleet changes without emitting commands, paths or policy bodies", () => {
  const old = JSON.parse(readFileSync(resolve(root, "fixtures/fleet/verify-v2.json"), "utf8"));
  const next = structuredClone(old);
  next.servers[0].rules[0].id = "read-renamed";
  next.servers[1].args.push("private-marker");
  const run = () => invoke(["fleet", "plan", "--before", "old", "--fleet", "next", "--json"], { old, next });
  expect(run().json().changes).toMatchObject([
    { id: "public", action: "reload" },
    { id: "docs", action: "restart" }
  ]);
  expect(run().text).not.toMatch(/private-marker|workspace|read-renamed/);
  next.servers[0].id = "replacement";
  expect(run().json().changes).toMatchObject([
    { id: "public", action: "remove" },
    { id: "docs", action: "restart" },
    { id: "replacement", action: "add" }
  ]);
});
