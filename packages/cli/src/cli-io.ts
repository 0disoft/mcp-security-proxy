import { parsePolicyDocumentJson, type PolicyDocument } from "@0disoft/mcp-security-proxy-contracts";
import type { CliIo } from "./commands.js";
export type Flags = Readonly<Record<string, string | true>>;
export function writeError(io: CliIo, code: number, message: string, asJson: boolean): void {
  if (asJson) {
    io.stdout(JSON.stringify({ ok: false, error: { code, message } }));
    return;
  }
  io.stderr(message);
}

export function writeJsonOrHuman(
  io: CliIo,
  flags: Readonly<Record<string, string | true>>,
  value: unknown,
  human: string
): void {
  if (flags["json"] === true) {
    io.stdout(JSON.stringify(stripUndefined(value)));
    return;
  }
  io.stdout(human);
}

export function readJson(io: CliIo, path: string, failureExitCode: 2 | 3): unknown {
  try {
    return JSON.parse(readTextFile(io, path, failureExitCode)) as unknown;
  } catch (error) {
    const message = error instanceof Error ? error.message : "unknown JSON read failure";
    throw new CliError(failureExitCode, `failed to read JSON file ${path}: ${message}`);
  }
}

export function readTextFile(io: CliIo, path: string, failureExitCode: 2 | 3): string {
  try {
    return io.readTextFile(path);
  } catch (error) {
    const message = error instanceof Error ? error.message : "unknown file read failure";
    throw new CliError(failureExitCode, `failed to read file ${path}: ${message}`);
  }
}

export function readRequiredPolicy(io: CliIo, policyPath: string): PolicyDocument {
  const validation = parsePolicyDocumentJson(readTextFile(io, policyPath, 3));
  if (!validation.ok) {
    throw new CliError(3, `policy invalid: ${validation.errors.join("; ")}`);
  }
  return validation.value;
}

export function readRequiredStringFlag(flags: Readonly<Record<string, string | true>>, name: string): string {
  const value = readOptionalStringFlag(flags, name);
  if (!value) {
    throw new CliError(2, `missing required --${name}`);
  }
  return value;
}

export function readOptionalStringFlag(
  flags: Readonly<Record<string, string | true>>,
  name: string
): string | undefined {
  const value = flags[name];
  return typeof value === "string" ? value : undefined;
}

function stripUndefined(value: unknown): unknown {
  if (Array.isArray(value)) {
    return value.map(stripUndefined);
  }
  if (typeof value === "object" && value !== null) {
    return Object.fromEntries(
      Object.entries(value)
        .filter(([, entryValue]) => entryValue !== undefined)
        .map(([key, entryValue]) => [key, stripUndefined(entryValue)])
    );
  }
  return value;
}

export class CliError extends Error {
  readonly exitCode: 2 | 3;

  constructor(exitCode: 2 | 3, message: string) {
    super(message);
    this.exitCode = exitCode;
  }
}
