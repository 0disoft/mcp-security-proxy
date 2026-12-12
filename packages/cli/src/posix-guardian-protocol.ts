import type { UpstreamCommand } from "@0disoft/mcp-security-proxy-runtime";

const controlSchemaVersion = "msp.posix-process-guardian.v1";
const maximumControlFrameBytes = 65_536;

interface PosixGuardianControlFrame {
  readonly schemaVersion: typeof controlSchemaVersion;
  readonly executable: string;
  readonly argv: readonly string[];
  readonly environment: Readonly<Record<string, string>>;
  readonly shutdownGraceMs: number;
}

export interface GuardianStartup {
  readonly control: PosixGuardianControlFrame;
  readonly remainingInput: Buffer;
  readonly iterator: AsyncIterator<Buffer | string>;
}

export async function readControlFrame(input: NodeJS.ReadStream): Promise<GuardianStartup> {
  const iterator = input[Symbol.asyncIterator]() as AsyncIterator<Buffer | string>;
  let buffered = Buffer.alloc(0);

  while (true) {
    const next = await iterator.next();
    if (next.done) {
      throw new Error("control frame ended before delimiter");
    }
    const chunk = Buffer.isBuffer(next.value) ? next.value : Buffer.from(next.value);
    buffered = Buffer.concat([buffered, chunk]);
    const delimiter = buffered.indexOf(0x0a);
    if (delimiter < 0) {
      if (buffered.byteLength > maximumControlFrameBytes) {
        throw new Error("control frame exceeds limit");
      }
      continue;
    }
    if (delimiter > maximumControlFrameBytes) {
      throw new Error("control frame exceeds limit");
    }

    const line = new TextDecoder("utf-8", { fatal: true }).decode(buffered.subarray(0, delimiter)).replace(/\r$/u, "");
    return {
      control: parseControlFrame(line),
      remainingInput: buffered.subarray(delimiter + 1),
      iterator
    };
  }
}

export function serializeControlFrame(
  command: UpstreamCommand,
  environment: NodeJS.ProcessEnv,
  shutdownGraceMs: number
): string {
  const normalizedEnvironment = Object.fromEntries(
    Object.entries(environment).filter((entry): entry is [string, string] => entry[1] !== undefined)
  );
  const frame = `${JSON.stringify({
    schemaVersion: controlSchemaVersion,
    executable: command.executable,
    argv: [...command.argv],
    environment: normalizedEnvironment,
    shutdownGraceMs
  } satisfies PosixGuardianControlFrame)}\n`;
  if (Buffer.byteLength(frame, "utf8") > maximumControlFrameBytes) {
    throw new Error("POSIX process guardian control frame exceeds limit");
  }
  return frame;
}

function parseControlFrame(line: string): PosixGuardianControlFrame {
  const value: unknown = JSON.parse(line);
  if (!isRecord(value) || value.schemaVersion !== controlSchemaVersion) {
    throw new Error("invalid control schema");
  }
  if (typeof value.executable !== "string" || value.executable.length === 0) {
    throw new Error("invalid executable");
  }
  if (!Array.isArray(value.argv) || !value.argv.every((item) => typeof item === "string")) {
    throw new Error("invalid argv");
  }
  if (!isRecord(value.environment) || !Object.values(value.environment).every((item) => typeof item === "string")) {
    throw new Error("invalid environment");
  }
  if (!Number.isSafeInteger(value.shutdownGraceMs) || Number(value.shutdownGraceMs) < 0) {
    throw new Error("invalid shutdown grace");
  }
  return {
    schemaVersion: controlSchemaVersion,
    executable: value.executable,
    argv: value.argv as string[],
    environment: value.environment as Record<string, string>,
    shutdownGraceMs: Number(value.shutdownGraceMs)
  };
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}
