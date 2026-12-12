import { spawn, type ChildProcess } from "node:child_process";
import { fileURLToPath } from "node:url";
import type { UpstreamCommand, UpstreamProcess, UpstreamSpawnContext } from "@0disoft/mcp-security-proxy-runtime";
import { createProcessTreeTerminator } from "./process-tree.js";

const controlSchemaVersion = "msp.posix-process-guardian.v1";
const maximumControlFrameBytes = 65_536;
const forceTerminationDelayMs = 250;

interface PosixGuardianControlFrame {
  readonly schemaVersion: typeof controlSchemaVersion;
  readonly executable: string;
  readonly argv: readonly string[];
  readonly environment: Readonly<Record<string, string>>;
  readonly shutdownGraceMs: number;
}

interface PosixGuardianDependencies {
  readonly platform?: NodeJS.Platform;
  readonly spawnGuardian?: typeof spawn;
  readonly guardianEntryPath?: string;
  readonly nodeExecutable?: string;
}

export function spawnPosixGuardedUpstream(
  command: UpstreamCommand,
  environment: NodeJS.ProcessEnv,
  context: UpstreamSpawnContext,
  dependencies: PosixGuardianDependencies = {}
): UpstreamProcess {
  const platform = dependencies.platform ?? process.platform;
  if (platform === "win32") {
    throw new Error("POSIX process guardian is unavailable on Windows");
  }

  const controlFrame = serializeControlFrame(command, environment, context.shutdownGraceMs);
  const spawnGuardian = dependencies.spawnGuardian ?? spawn;
  const guardian = spawnGuardian(
    dependencies.nodeExecutable ?? process.execPath,
    [dependencies.guardianEntryPath ?? fileURLToPath(import.meta.url)],
    {
      detached: true,
      env: {},
      stdio: ["pipe", "pipe", "pipe"],
      windowsHide: true
    }
  );

  if (!guardian.stdin || !guardian.stdout || !guardian.stderr) {
    guardian.kill("SIGKILL");
    throw new Error("failed to create POSIX process guardian pipes");
  }

  guardian.stdin.on("error", () => undefined);
  guardian.stdin.write(controlFrame);

  const exit = waitForChildExit(guardian);
  const terminate = createProcessTreeTerminator(guardian, { platform });
  return {
    stdin: guardian.stdin,
    stdout: guardian.stdout,
    stderr: guardian.stderr,
    exit,
    async kill(force) {
      // Only the guardian can signal the detached upstream group. Give it time
      // to escalate before falling back to killing an unresponsive guardian.
      if (guardian.signalCode != null) return;
      await terminate(false);
      if (!force) return;
      let timer: ReturnType<typeof setTimeout> | undefined;
      try {
        const timedOut = await Promise.race([
          exit.then(
            () => false,
            () => false
          ),
          new Promise<boolean>((resolve) => {
            timer = setTimeout(() => resolve(true), forceTerminationDelayMs * 2);
          })
        ]);
        if (timedOut) await terminate(true);
      } finally {
        clearTimeout(timer);
      }
    }
  };
}

export async function runPosixProcessGuardian(): Promise<number> {
  if (process.platform === "win32") {
    return 1;
  }

  let startup: GuardianStartup;
  try {
    startup = await readControlFrame(process.stdin);
  } catch {
    writeGuardianDiagnostic("invalid control frame");
    return 1;
  }

  let upstream: ChildProcess;
  try {
    upstream = spawn(startup.control.executable, [...startup.control.argv], {
      detached: true,
      env: startup.control.environment,
      stdio: ["pipe", "pipe", "pipe"],
      windowsHide: true
    });
  } catch {
    writeGuardianDiagnostic("upstream startup failed");
    return 1;
  }

  if (!upstream.stdin || !upstream.stdout || !upstream.stderr) {
    upstream.kill("SIGKILL");
    writeGuardianDiagnostic("upstream pipes unavailable");
    return 1;
  }
  const upstreamInput = upstream.stdin;

  const shutdown = createGuardianShutdown(upstream, startup.control.shutdownGraceMs);
  process.on("SIGTERM", shutdown.terminate);
  process.stdout.on("error", shutdown.schedule);
  process.stderr.on("error", shutdown.schedule);
  // The proxy sees the guardian's stdout, so it cannot detect the server's EOF itself.
  upstream.stdout.once("end", shutdown.closeOutput);
  upstream.stdout.pipe(process.stdout, { end: false });
  upstream.stderr.pipe(process.stderr, { end: false });

  upstreamInput.on("error", shutdown.failInput);
  const inputForwarding = forwardClientInput(startup, upstreamInput, shutdown.closeInput)
    .catch(shutdown.failInput)
    .finally(() => {
      if (!upstreamInput.destroyed && !upstreamInput.writableEnded) {
        upstreamInput.end();
      }
    });

  const exitCode = await waitForChildExit(upstream).catch(() => 1);
  shutdown.markExited();
  process.stdin.destroy();
  await inputForwarding;
  const result = await shutdown.finish(exitCode);
  process.off("SIGTERM", shutdown.terminate);
  process.stdin.destroy();
  return result;
}

function createGuardianShutdown(upstream: ChildProcess, graceMs: number) {
  let shutdownTimer: ReturnType<typeof setTimeout> | undefined;
  let outputTimer: ReturnType<typeof setTimeout> | undefined;
  let outputTimedOut = false;
  let forceCleanup: Promise<void> | undefined;
  let upstreamExited = false;
  let parentInputClosed = false;
  let inputFailed = false;

  const signalUpstreamProcessGroup = (signal: NodeJS.Signals): void => {
    const pid = upstream.pid;
    if (!pid) {
      if (!upstreamExited) {
        upstream.kill(signal);
      }
      return;
    }
    try {
      process.kill(-pid, signal);
    } catch {
      if (!upstreamExited) {
        upstream.kill(signal);
      }
    }
  };

  const terminate = (): void => {
    if (forceCleanup) return;
    signalUpstreamProcessGroup("SIGTERM");
    forceCleanup = new Promise<void>((resolve) => {
      setTimeout(() => {
        signalUpstreamProcessGroup("SIGKILL");
        resolve();
      }, forceTerminationDelayMs);
    });
  };
  const schedule = (): void => {
    if (shutdownTimer || forceCleanup || upstreamExited) return;
    shutdownTimer = setTimeout(terminate, graceMs);
  };

  return {
    terminate,
    schedule,
    closeOutput() {
      if (upstreamExited || forceCleanup) return;
      outputTimer = setTimeout(() => {
        outputTimedOut = true;
        terminate();
      }, graceMs);
    },
    closeInput() {
      parentInputClosed = true;
      schedule();
    },
    failInput() {
      // Destroying parent stdin after a normal child exit also stops its iterator.
      if (upstreamExited || inputFailed) return;
      inputFailed = true;
      terminate();
    },
    markExited() {
      upstreamExited = true;
      clearTimeout(outputTimer);
      // A surviving group can keep the pipes open even after its leader exits.
      if (!upstream.pid || forceCleanup) return;
      try {
        process.kill(-upstream.pid, 0);
      } catch {
        return;
      }
      terminate();
    },
    async finish(exitCode: number) {
      if (parentInputClosed || forceCleanup || shutdownTimer) {
        terminate();
        await forceCleanup;
      }
      clearTimeout(shutdownTimer);
      return (inputFailed || outputTimedOut) && exitCode === 0 ? 1 : exitCode;
    }
  };
}

interface GuardianStartup {
  readonly control: PosixGuardianControlFrame;
  readonly remainingInput: Buffer;
  readonly iterator: AsyncIterator<Buffer | string>;
}

async function readControlFrame(input: NodeJS.ReadStream): Promise<GuardianStartup> {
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

async function forwardClientInput(
  startup: GuardianStartup,
  destination: NodeJS.WritableStream,
  onInputClosed: () => void
): Promise<void> {
  if (startup.remainingInput.byteLength > 0) {
    await writeChunk(destination, startup.remainingInput);
  }
  while (true) {
    const next = await startup.iterator.next();
    if (next.done) {
      onInputClosed();
      return;
    }
    await writeChunk(destination, next.value);
  }
}

function writeChunk(destination: NodeJS.WritableStream, chunk: Buffer | string): Promise<void> {
  return new Promise((resolve, reject) => {
    destination.write(chunk, (error?: Error | null) => {
      if (error) {
        reject(error);
      } else {
        resolve();
      }
    });
  });
}

function serializeControlFrame(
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

function waitForChildExit(child: ChildProcess): Promise<number> {
  return new Promise((resolve, reject) => {
    child.once("error", reject);
    child.once("exit", (code) => resolve(code ?? 1));
  });
}

function writeGuardianDiagnostic(reason: string): void {
  process.stderr.write(`POSIX process guardian ${reason}\n`);
}

if (process.argv[1] && fileURLToPath(import.meta.url) === process.argv[1]) {
  runPosixProcessGuardian()
    .then((exitCode) => {
      process.exitCode = exitCode;
    })
    .catch(() => {
      writeGuardianDiagnostic("failed");
      process.exitCode = 1;
    });
}
