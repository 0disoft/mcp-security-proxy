import { inputFile } from "./input.js";
import { verifyCases } from "./verify-cases.js";
import { migrateCommand } from "./migrate.js";
import { simulate, readCase, describeReplay } from "./simulate.js";
import { fleetCommand, selectFleetRun } from "./fleet.js";
import { isDeepStrictEqual } from "node:util";
import { resolve } from "node:path";
import type { ApprovalHook } from "@0disoft/mcp-security-proxy-runtime";
import { auditCommand } from "./audit-query.js";
import { toolsCommand } from "./tools.js";
import {
  MSP_VERSION,
  knownSchemaVersions,
  parsePolicyDocumentJson,
  validateVerificationSuite,
  type PolicyChange,
  validateNormalizedToolCall,
  validateToolListCapture,
  validateDiscoveryCapture,
  type PolicyDocument
} from "@0disoft/mcp-security-proxy-contracts";
import {
  compilePolicy,
  fingerprintTool,
  classifyToolDescriptor,
  evaluateToolCall,
  formatAuditEventJsonLine,
  toolHasNonDenyPolicyCoverage
} from "@0disoft/mcp-security-proxy-core";
import {
  verifyPolicyChange,
  formatStdioOpsEventJsonLine,
  runStdioProxy,
  type UpstreamCommand,
  type UpstreamProcess,
  type UpstreamSpawnContext
} from "@0disoft/mcp-security-proxy-runtime";
import type { Readable, Writable } from "node:stream";
import type { OpsFeatureFlagController, OpsFeatureFlagControllerOptions } from "./ops-feature-flags.js";
import type { PolicyFileReloadOptions } from "./policy-file-reloader.js";

import {
  CliError,
  readOptionalStringFlag,
  readRequiredStringFlag,
  readRequiredPolicy,
  readTextFile,
  readJson,
  writeError,
  writeJsonOrHuman
} from "./cli-io.js";
import { configSnippet } from "./config-snippet.js";
import { runPolicyCommand } from "./policy-commands.js";
import {
  assertAllowedFlags,
  createCommandRegistry,
  helpTopic,
  isCommandName,
  isHelpRequest,
  parseArgs,
  writeHelp
} from "./command-registry.js";

/** @public */
export type CommandName =
  | "run"
  | "config-snippet"
  | "check-policy"
  | "inspect-tools"
  | "eval-call"
  | "init"
  | "doctor"
  | "simulate"
  | "lint-policy"
  | "diff-policy"
  | "tools"
  | "audit"
  | "fleet"
  | "migrate";

/** @public */
export interface CommandContract {
  readonly name: CommandName;
  readonly description: string;
  readonly forwardsToolCalls: boolean;
}

/** @public */
export interface CliIo {
  readonly readInputChunks?: (path: string) => Iterable<Uint8Array>;
  readonly listAuditArchives?: (path: string, count: number) => readonly string[];
  readonly readLogChunks?: (path: string) => Iterable<Uint8Array>;
  readonly sameFile?: (a: string, b: string) => boolean;
  readonly createTextFile?: (path: string, text: string) => void;
  readonly canAppendFile?: (path: string) => boolean;
  readonly readTextFile: (path: string) => string;
  readonly stdout: (line: string) => void;
  readonly stderr: (line: string) => void;
}

/** @public */
export interface CliRunIo extends CliIo {
  readonly createTerminalApproval?: (timeoutMs: number) => ApprovalHook;
  readonly configureLogRotation?: (bytes: number, keep: number) => void;
  readonly clientInput: Readable;
  readonly mcpOutput: Writable;
  readonly appendTextFile: (path: string, text: string) => void | Promise<void>;
  readonly spawnUpstream: (command: UpstreamCommand, context: UpstreamSpawnContext) => UpstreamProcess;
  readonly createPolicyReloadSource?: (
    options: PolicyFileReloadOptions
  ) => import("@0disoft/mcp-security-proxy-runtime").PolicyReloadSource;
  readonly createOpsFeatureFlagController?: (
    options: OpsFeatureFlagControllerOptions
  ) => Promise<OpsFeatureFlagController>;
}

/** @public */
export interface CliResult {
  readonly exitCode: number;
}

export { createCommandRegistry };
const maximumShutdownGraceMs = 2_147_483_647;
const maximumFrameBytes = 16_777_216;
const maximumJsonDepth = 256;
function isVersionRequest(argv: readonly string[]) {
  return argv[0] === "--version" && (argv.length === 1 || (argv.length === 2 && argv[1] === "--json"));
}
/** @public */
export function runCli(argv: readonly string[], io: CliIo): CliResult {
  if (isVersionRequest(argv)) {
    io.stdout(
      argv.length === 1
        ? MSP_VERSION
        : JSON.stringify({
            version: MSP_VERSION,
            schemas: [...new Set([...knownSchemaVersions(), ...knownSchemaVersions("msp.policy.v2"), "msp.fleet.v1"])]
          })
    );
    return { exitCode: 0 };
  }
  const parsed = parseArgs(argv);
  if (isHelpRequest(parsed)) {
    writeHelp(io, helpTopic(parsed));
    return { exitCode: 0 };
  }

  const command = parsed.command;
  if (!command || !isCommandName(command)) {
    writeError(io, 2, `unknown command: ${parsed.command}`, parsed.flags["json"] === true);
    return { exitCode: 2 };
  }

  try {
    assertAllowedFlags(command, parsed);
    if (command === "run") {
      writeError(
        io,
        2,
        "run requires async CLI IO; use runCliAsync for live proxy execution",
        parsed.flags["json"] === true
      );
      return { exitCode: 2 };
    }
    if (command === "migrate") {
      if (parsed.separatorSeen) throw new CliError(2, "unexpected separator");
      return migrateCommand(parsed.positionals, parsed.flags, io);
    }
    if (command === "fleet") {
      if (parsed.separatorSeen) throw new CliError(2, "unexpected separator");
      return fleetCommand(parsed.positionals, parsed.flags, io);
    }
    if (command === "audit") {
      if (parsed.separatorSeen) throw new CliError(2, "unexpected separator");
      return auditCommand(parsed.positionals, parsed.flags, io);
    }
    if (command === "tools" && !parsed.separatorSeen) return toolsCommand(parsed.positionals, parsed.flags, io);
    if (command === "tools") throw new CliError(2, "unexpected separator");
    if (command === "config-snippet") {
      return configSnippet(parsed.flags, parsed.positionals, parsed.separatorSeen, io);
    }
    if (command === "check-policy") {
      return checkPolicy(parsed.flags, io);
    }
    if (command === "inspect-tools") {
      return inspectTools(parsed.flags, io);
    }
    if (command === "eval-call") return evalCall(parsed.flags, io);
    if (parsed.positionals.length || parsed.separatorSeen) throw new CliError(2, "unexpected positional arguments");
    return runPolicyCommand(command, parsed.flags, io);
  } catch (error) {
    const errorAsJson = command !== "config-snippet" && parsed.flags["json"] === true;
    if (error instanceof CliError) {
      writeError(io, error.exitCode, error.message, errorAsJson);
      return { exitCode: error.exitCode };
    }
    writeError(io, 1, error instanceof Error ? error.message : "handled runtime failure", errorAsJson);
    return { exitCode: 1 };
  }
}

/** @public */
export async function runCliAsync(argv: readonly string[], io: CliRunIo): Promise<CliResult> {
  if (isVersionRequest(argv)) return runCli(argv, io);
  const parsed = parseArgs(argv);
  if (isHelpRequest(parsed)) {
    writeHelp(io, helpTopic(parsed));
    return { exitCode: 0 };
  }
  if (parsed.command !== "run") {
    return runCli(argv, io);
  }

  try {
    assertAllowedFlags("run", parsed);
    return await runProxy(parsed.flags, parsed.positionals, parsed.separatorSeen, io);
  } catch (error) {
    if (error instanceof CliError) {
      writeError(io, error.exitCode, error.message, false);
      return { exitCode: error.exitCode };
    }
    writeError(io, 1, error instanceof Error ? error.message : "handled runtime failure", false);
    return { exitCode: 1 };
  }
}

function checkPolicy(flags: Readonly<Record<string, string | true>>, io: CliIo): CliResult {
  const policyPath = readRequiredStringFlag(flags, "policy");
  const validation = parsePolicyDocumentJson(readTextFile(io, policyPath, 3));
  if (!validation.ok) {
    writeJsonOrHuman(
      io,
      flags,
      {
        ok: false,
        command: "check-policy",
        errors: validation.errors
      },
      `policy invalid: ${validation.errors.join("; ")}`
    );
    return { exitCode: 3 };
  }

  const policy = validation.value;
  if (flags.cases !== undefined)
    return verifyCases("check-policy", flags, io, [
      { policy, profileId: readOptionalStringFlag(flags, "profile") ?? "default" }
    ]);
  if (flags.profile !== undefined || flags["require-coverage"] || flags.jsonl || flags.summary)
    throw new CliError(2, "verification options require --cases");
  writeJsonOrHuman(
    io,
    flags,
    {
      ok: true,
      command: "check-policy",
      policy: {
        path: policyPath,
        profiles: policy.profiles.map((profile) => ({
          id: profile.id,
          rules: profile.rules.length,
          auditFailure: profile.audit.onFailure
        })),
        schemas: knownSchemaVersions(policy.schemaVersion)
      }
    },
    `policy ok: ${policy.profiles.length} profile(s), ${policy.profiles.reduce((sum, item) => sum + item.rules.length, 0)} rule(s)`
  );
  return { exitCode: 0 };
}

function inspectTools(flags: Readonly<Record<string, string | true>>, io: CliIo): CliResult {
  const inputPath = readRequiredStringFlag(flags, "input");
  let capture = inputFile(io, inputPath);
  if (capture && typeof capture === "object" && ("pages" in capture || "jsonrpc" in capture)) {
    const parsed = validateDiscoveryCapture(capture);
    if (!parsed.ok) throw new CliError(2, parsed.errors.join(", "));
    capture = { tools: parsed.value.flatMap((p) => p.response.result.tools) };
  }
  const captureValidation = validateToolListCapture(capture);
  if (!captureValidation.ok) {
    writeJsonOrHuman(
      io,
      flags,
      {
        ok: false,
        command: "inspect-tools",
        errors: captureValidation.errors
      },
      `tool list invalid: ${captureValidation.errors.join("; ")}`
    );
    return { exitCode: 2 };
  }

  const policy = readOptionalPolicy(flags, io);
  const profileId = readOptionalStringFlag(flags, "profile") ?? "default";
  const profile = policy?.profiles.find((item) => item.id === profileId);
  const indexed = policy ? compilePolicy(policy) : undefined;
  const compiled = policy?.schemaVersion === "msp.policy.v2" ? indexed : undefined;
  if (compiled && !profile) throw new CliError(3, "profile not found");
  const descriptors =
    capture && typeof capture === "object" && "tools" in capture && Array.isArray(capture.tools) ? capture.tools : [];
  const names = new Set<string>(),
    duplicates = new Set<string>();
  for (const { name } of captureValidation.value.tools) {
    if (names.has(name)) duplicates.add(name);
    names.add(name);
  }
  const tools = captureValidation.value.tools.map((tool, index) => {
    const explicitCapabilities = indexed?.toolSettings(profileId, tool.name)?.explicitCapabilities ?? [];
    const classified = classifyToolDescriptor({ ...tool, explicitCapabilities });
    return {
      name: classified.descriptor.name,
      capabilities: classified.descriptor.capabilities,
      evidence: classified.evidence.map((item) => ({
        capability: item.capability,
        source: item.source,
        reason: item.reason
      })),
      ...(compiled
        ? {
            discovery: duplicates.has(tool.name)
              ? { visible: false, reason: "duplicate" }
              : compiled.evaluateDiscovery(
                  profileId,
                  tool.name,
                  classified.descriptor.capabilities,
                  fingerprintTool(descriptors[index])
                )
          }
        : {
            policyCovered: profile
              ? toolHasNonDenyPolicyCoverage(
                  profile.rules,
                  classified.descriptor.name,
                  classified.descriptor.capabilities
                )
              : false
          })
    };
  });

  writeJsonOrHuman(
    io,
    flags,
    {
      ok: true,
      command: "inspect-tools",
      input: inputPath,
      profile: profile ? profile.id : undefined,
      tools
    },
    `inspected ${tools.length} tool(s)`
  );
  return { exitCode: 0 };
}

function evalCall(flags: Readonly<Record<string, string | true>>, io: CliIo): CliResult {
  const policyPath = readRequiredStringFlag(flags, "policy");
  const inputPath = readRequiredStringFlag(flags, "input");
  const profileId = readOptionalStringFlag(flags, "profile") ?? "default";
  const approvalHookAvailable = flags["approval-hook"] === true;

  const policy = readRequiredPolicy(io, policyPath);

  if (policy.schemaVersion === "msp.policy.v2") {
    const sample = readCase(inputFile(io, inputPath));
    const result = simulate(
      policy,
      profileId,
      sample.tools,
      sample.request,
      approvalHookAvailable,
      flags.explain === true
    );
    writeJsonOrHuman(
      io,
      flags,
      { ok: true, command: "eval-call", profile: profileId, ...result },
      describeReplay(result, flags.explain === true)
    );
    return { exitCode: 0 };
  }
  if (flags.explain) throw new CliError(2, "eval-call --explain requires a v2 policy");
  const callValidation = validateNormalizedToolCall(readJson(io, inputPath, 2));
  if (!callValidation.ok) {
    writeJsonOrHuman(
      io,
      flags,
      {
        ok: false,
        command: "eval-call",
        errors: callValidation.errors
      },
      `tool call invalid: ${callValidation.errors.join("; ")}`
    );
    return { exitCode: 2 };
  }

  const decision = evaluateToolCall({
    policy,
    profileId,
    call: callValidation.value,
    approvalHookAvailable
  });

  writeJsonOrHuman(
    io,
    flags,
    {
      ok: true,
      command: "eval-call",
      profile: profileId,
      decision
    },
    `decision: ${decision.action} (${decision.evidence.map((item) => item.reason).join("; ")})`
  );
  return { exitCode: 0 };
}

function readOptionalPolicy(flags: Readonly<Record<string, string | true>>, io: CliIo): PolicyDocument | undefined {
  const policyPath = readOptionalStringFlag(flags, "policy");
  if (!policyPath) {
    return undefined;
  }
  return readRequiredPolicy(io, policyPath);
}

function readOptionalShutdownGraceMsFlag(flags: Readonly<Record<string, string | true>>): number | undefined {
  return readOptionalIntegerFlag(flags, "shutdown-grace-ms", 0, maximumShutdownGraceMs);
}

function readOptionalFrameBytesFlag(flags: Readonly<Record<string, string | true>>): number | undefined {
  return readOptionalIntegerFlag(flags, "max-frame-bytes", 1, maximumFrameBytes);
}

function readOptionalJsonDepthFlag(flags: Readonly<Record<string, string | true>>): number | undefined {
  return readOptionalIntegerFlag(flags, "max-json-depth", 1, maximumJsonDepth);
}

function readOptionalIntegerFlag(
  flags: Readonly<Record<string, string | true>>,
  name: string,
  minimum: number,
  maximum: number
): number | undefined {
  const value = flags[name];
  if (value === undefined) {
    return undefined;
  }
  if (value === true) {
    throw new CliError(2, `missing required --${name} value`);
  }
  if (!/^\d+$/.test(value)) {
    throw new CliError(2, `--${name} must be an integer between ${minimum} and ${maximum}`);
  }
  const parsed = Number(value);
  if (!Number.isSafeInteger(parsed) || parsed < minimum || parsed > maximum) {
    throw new CliError(2, `--${name} must be an integer between ${minimum} and ${maximum}`);
  }
  return parsed;
}

async function runProxy(
  flags: Readonly<Record<string, string | true>>,
  upstreamArgv: readonly string[],
  separatorSeen: boolean,
  io: CliRunIo
): Promise<CliResult> {
  if (flags["json"] === true) {
    throw new CliError(2, "run does not support --json because stdout is reserved for MCP messages");
  }
  const fleet = selectFleetRun(flags, upstreamArgv, separatorSeen, io);
  const policyPath = readRequiredStringFlag(flags, fleet ? "fleet" : "policy");
  const profileId = fleet?.policy.profiles[0]?.id ?? readRequiredStringFlag(flags, "profile");
  const auditLogOverride = readOptionalStringFlag(flags, "audit-log");
  const opsLogPath = readOptionalStringFlag(flags, "ops-log");
  const opsFeatureFlagsPath = readOptionalStringFlag(flags, "ops-feature-flags");
  const shutdownGraceMs = readOptionalShutdownGraceMsFlag(flags);
  const maxFrameBytes = readOptionalFrameBytesFlag(flags);
  const maxJsonDepth = readOptionalJsonDepthFlag(flags);
  const watchPolicy = flags["watch-policy"] === true;
  if (flags["watch-policy"] !== undefined && !watchPolicy) {
    throw new CliError(2, "--watch-policy does not accept a value");
  }
  if (flags["approval-hook"] === true) {
    throw new CliError(2, "run does not support --approval-hook; approval hooks must be provided by an embedding host");
  }
  if (auditLogOverride === "-") {
    throw new CliError(2, "run requires --audit-log to be a file path; stdout is reserved for MCP messages");
  }
  if (opsLogPath === "-") {
    throw new CliError(2, "run requires --ops-log to be a file path; stdout is reserved for MCP messages");
  }
  if (opsFeatureFlagsPath === "-") {
    throw new CliError(2, "run requires --ops-feature-flags to be a file path");
  }
  if (opsFeatureFlagsPath && !opsLogPath) {
    throw new CliError(2, "--ops-feature-flags requires --ops-log and never controls policy decisions");
  }
  if (!fleet && !separatorSeen) {
    throw new CliError(2, "run requires -- before the upstream command");
  }
  const [executable, ...argv] = fleet ? [fleet.command.executable, ...fleet.command.argv] : upstreamArgv;
  if (!executable) {
    throw new CliError(2, "missing upstream command after --");
  }

  let policy = fleet?.policy ?? readRequiredPolicy(io, policyPath);
  const casesPath = flags["reload-cases"] === undefined ? undefined : readRequiredStringFlag(flags, "reload-cases");
  const restorePath =
    flags["restore-policy"] === undefined ? undefined : readRequiredStringFlag(flags, "restore-policy");
  const pin = flags["restore-revision"] === undefined ? undefined : readRequiredStringFlag(flags, "restore-revision");
  if (
    Boolean(restorePath) !== Boolean(pin) ||
    (restorePath && (!casesPath || watchPolicy)) ||
    (casesPath && !watchPolicy && !restorePath)
  )
    throw new CliError(2, "use --reload-cases with --watch-policy or with --restore-policy and --restore-revision");
  let restoration: PolicyChange | undefined;
  let reloadVerification: { cases: unknown } | undefined;
  if (casesPath) {
    if (policy.schemaVersion !== "msp.policy.v2") throw new CliError(3, "verified changes require v2");
    const cases = inputFile(io, casesPath);
    if (!validateVerificationSuite(cases).ok) throw new CliError(2, "invalid reload suite");
    if (restorePath) {
      const previous = readRequiredPolicy(io, restorePath);
      const audit = policy.profiles.find((p) => p.id === profileId)?.audit;
      const next = previous.profiles.find((p) => p.id === profileId)?.audit;
      if (!audit || !next || !isDeepStrictEqual(audit, next))
        throw new CliError(3, "restore requires the same profile and audit settings");
      restoration = verifyPolicyChange(
        policy,
        {
          policy: previous,
          profileId,
          limits: { maxFrameBytes: maxFrameBytes ?? 1048576, maxJsonDepth: maxJsonDepth ?? 64 }
        },
        cases
      );
      if (restoration.candidateRevision !== pin) throw new CliError(3, "restore revision mismatch");
      if (restoration.verification !== "passed") throw new CliError(3, "restore rejected: " + restoration.verification);
      policy = previous;
    } else reloadVerification = { cases };
  }
  const auditCompletion = flags["audit-completion"] === true;
  const measureLatency = flags["ops-latency"] === true;
  if (auditCompletion && policy.schemaVersion !== "msp.policy.v2")
    throw new CliError(2, "--audit-completion requires v2");
  if (measureLatency && !opsLogPath) throw new CliError(2, "--ops-latency requires --ops-log");
  const profile = policy.profiles.find((item) => item.id === profileId);
  if (!profile) {
    throw new CliError(3, `profile not found: ${profileId}`);
  }
  if (profile.audit.destination !== "file" || !profile.audit.path) {
    throw new CliError(
      3,
      `profile ${profileId} audit.destination must be file for CLI run; stdout is reserved for MCP messages`
    );
  }
  const auditLogPath = auditLogOverride ?? profile.audit.path;
  const protectedFiles = [
    policyPath,
    ...(casesPath ? [casesPath] : []),
    ...(restorePath ? [restorePath] : []),
    ...(opsFeatureFlagsPath ? [opsFeatureFlagsPath] : [])
  ];
  const overlaps = (a: string, b: string) => resolve(a) === resolve(b) || io.sameFile?.(a, b);
  if (
    (opsLogPath && overlaps(opsLogPath, auditLogPath)) ||
    protectedFiles.some((file) => overlaps(file, auditLogPath) || (opsLogPath && overlaps(file, opsLogPath)))
  )
    throw new CliError(2, "audit, ops and configuration files must be separate");
  const rotateBytes = readOptionalIntegerFlag(flags, "rotate-bytes", 1, Number.MAX_SAFE_INTEGER);
  const keep = readOptionalIntegerFlag(flags, "keep-logs", 1, 100);
  if (rotateBytes !== undefined || keep !== undefined) {
    if (!rotateBytes || !keep || !io.configureLogRotation)
      throw new CliError(2, "rotation requires --rotate-bytes and --keep-logs with a supported writer");
    io.configureLogRotation(rotateBytes, keep);
  }
  const approvalTimeoutMs =
    fleet?.limits.approvalTimeoutMs ?? readOptionalIntegerFlag(flags, "approval-timeout-ms", 1, 2147483647) ?? 30000;
  const ui = flags["approval-ui"];
  if (ui !== undefined || flags["approval-timeout-ms"] !== undefined) {
    if (ui !== "terminal" || !io.createTerminalApproval)
      throw new CliError(2, "requires --approval-ui terminal with a supported host");
  }
  const approveToolCall = ui ? io.createTerminalApproval?.(approvalTimeoutMs) : undefined;
  const policyReloadSource = watchPolicy
    ? io.createPolicyReloadSource?.({
        policyPath,
        profileId,
        initialPolicy: policy,
        readTextFile: io.readTextFile,
        onResult: (update) =>
          io.stderr(
            update.status === "accepted" ? "policy reload applied" : `policy reload rejected: ${update.reasonCode}`
          )
      })
    : undefined;
  if (watchPolicy && !policyReloadSource) {
    throw new CliError(2, "--watch-policy is unavailable in this embedding runtime");
  }

  let opsFeatureFlagController: OpsFeatureFlagController | undefined;
  if (opsFeatureFlagsPath) {
    if (!io.createOpsFeatureFlagController) {
      throw new CliError(2, "--ops-feature-flags is unavailable in this embedding runtime");
    }
    try {
      opsFeatureFlagController = await io.createOpsFeatureFlagController({
        path: opsFeatureFlagsPath,
        onConfigurationChanged: (enabled) =>
          io.stderr(`ops metrics feature flag applied: ${enabled ? "enabled" : "disabled"}`),
        onReloadFailure: (reason) =>
          io.stderr(`ops feature flag reload rejected: ${reason}; keeping last valid snapshot`)
      });
    } catch {
      throw new CliError(3, "ops feature flag snapshot is invalid or unreadable");
    }
  }

  try {
    return await runStdioProxy({
      ...fleet?.limits,
      policy,
      profileId,
      upstreamCommand: {
        executable,
        argv
      },
      clientInput: io.clientInput,
      clientOutput: io.mcpOutput,
      spawnUpstream: io.spawnUpstream,
      ...(approveToolCall ? { approveToolCall, approvalTimeoutMs } : {}),
      auditCompletion,
      measureLatency,
      ...(auditCompletion && rotateBytes === undefined
        ? {
            writeAuditBatch: (events) => io.appendTextFile(auditLogPath, events.map(formatAuditEventJsonLine).join(""))
          }
        : {}),
      writeAuditEvent: (event) => io.appendTextFile(auditLogPath, formatAuditEventJsonLine(event)),
      ...(opsLogPath
        ? {
            writeOpsEvent: (event) => {
              if (opsFeatureFlagController?.isOpsMetricsEnabled() ?? true) {
                return io.appendTextFile(
                  opsLogPath,
                  formatStdioOpsEventJsonLine(
                    restoration && event.event === "proxy.start" ? { ...event, change: restoration } : event
                  )
                );
              }
            }
          }
        : {}),
      ...(shutdownGraceMs !== undefined ? { shutdownGraceMs } : {}),
      ...(maxFrameBytes !== undefined ? { maxFrameBytes } : {}),
      ...(maxJsonDepth !== undefined ? { maxJsonDepth } : {}),
      ...(reloadVerification ? { reloadVerification } : {}),
      ...(policyReloadSource ? { policyReloadSource } : {})
    });
  } finally {
    await opsFeatureFlagController?.close();
  }
}
