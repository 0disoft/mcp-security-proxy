#!/usr/bin/env node
import { basename, join, dirname } from "node:path";
import {
  openSync,
  closeSync,
  readSync,
  fstatSync,
  realpathSync,
  accessSync,
  constants,
  lstatSync,
  readFileSync,
  writeFileSync
} from "node:fs";
import { createTerminalApproval } from "./terminal-approval.js";
import { listAuditArchives, type Rotation } from "./log-rotation.js";
import { LogWriter } from "./log-writer.js";
import { spawn } from "node:child_process";
import { fileURLToPath } from "node:url";
import { runCliAsync } from "./commands.js";
import type { UpstreamCommand, UpstreamProcess } from "@0disoft/mcp-security-proxy-runtime";
import { createUpstreamEnvironment } from "./upstream-environment.js";
import { createProcessTreeTerminator } from "./process-tree.js";
import { establishWindowsKillOnCloseGuardian, WindowsProcessContainmentError } from "./windows-job-guardian.js";
import { spawnPosixGuardedUpstream } from "./posix-process-guardian.js";
import { createPolicyFileReloadSource } from "./policy-file-reloader.js";
import { createOpsFeatureFlagController } from "./ops-feature-flags.js";

function* readLogChunks(path: string, regularOnly = true) {
  if (regularOnly && !lstatSync(path).isFile()) throw new Error("invalid log file");
  const fd = openSync(path, "r");
  try {
    if (!fstatSync(fd).isFile()) throw new Error("invalid log file");
    const buffer = Buffer.alloc(65536);
    for (;;) {
      const n = readSync(fd, buffer);
      if (!n) return;
      yield buffer.subarray(0, n);
    }
  } finally {
    closeSync(fd);
  }
}

function identify(path: string) {
  try {
    return realpathSync(path);
  } catch {
    try {
      return join(realpathSync(dirname(path)), basename(path));
    } catch {
      return path;
    }
  }
}

function sameFile(a: string, b: string) {
  const left = identify(a),
    right = identify(b);
  if (left === right || (process.platform === "win32" && left.toLowerCase() === right.toLowerCase())) return true;
  try {
    const x = lstatSync(left),
      y = lstatSync(right);
    return x.dev === y.dev && x.ino === y.ino;
  } catch {
    return false;
  }
}

function canAppendFile(path: string): boolean {
  try {
    if (!lstatSync(path).isFile()) return false;
    accessSync(path, constants.W_OK);
    return true;
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code !== "ENOENT") return false;
    try {
      accessSync(dirname(path), constants.W_OK | constants.X_OK);
      return true;
    } catch {
      return false;
    }
  }
}

export async function main(argv = process.argv.slice(2)): Promise<number> {
  let rotation: Rotation | undefined;
  const logs = new Map<string, LogWriter>();
  try {
    const result = await runCliAsync(argv, {
      createTextFile: (path, text) => writeFileSync(path, text, { encoding: "utf8", flag: "wx", mode: 0o600 }),
      canAppendFile,
      sameFile,
      readLogChunks,
      listAuditArchives,
      readInputChunks: (path) => readLogChunks(path, false),
      createTerminalApproval,
      configureLogRotation: (bytes, keep) => {
        rotation = { bytes, keep };
      },
      readTextFile: (path) => readFileSync(path, "utf8"),
      stdout: (line) => console.log(line),
      stderr: (line) => console.error(line),
      clientInput: process.stdin,
      mcpOutput: process.stdout,
      appendTextFile: (path, text) => {
        let log = logs.get(path);
        if (!log) {
          log = new LogWriter(path, rotation);
          logs.set(path, log);
        }
        return log.append(text);
      },
      spawnUpstream,
      createPolicyReloadSource: (options) => createPolicyFileReloadSource(options),
      createOpsFeatureFlagController: (options) => createOpsFeatureFlagController(options)
    });
    return result.exitCode;
  } finally {
    await Promise.all([...logs.values()].map((log) => log.close()));
  }
}

if (import.meta.main ?? (process.argv[1] && sameFile(fileURLToPath(import.meta.url), process.argv[1]))) {
  runEntrypoint(process.argv.slice(2))
    .then((exitCode) => {
      // Preserve bounded live shutdown. Offline reports must drain stdout before exit.
      if (process.argv[2] === "run") process.exit(exitCode);
      process.exitCode = exitCode;
    })
    .catch((error: unknown) => {
      console.error(error instanceof Error ? error.message : "unhandled CLI failure");
      process.exit(1);
    });
}

interface EntrypointDependencies {
  readonly establishWindowsContainment?: () => Promise<void>;
  readonly runMain?: (argv: string[]) => Promise<number>;
  readonly stderr?: (line: string) => void;
}

export async function runEntrypoint(
  argv: readonly string[],
  dependencies: EntrypointDependencies = {}
): Promise<number> {
  if (argv[0] === "run") {
    try {
      await (dependencies.establishWindowsContainment ?? establishWindowsKillOnCloseGuardian)();
    } catch (error) {
      if (!(error instanceof WindowsProcessContainmentError)) {
        throw error;
      }
      (dependencies.stderr ?? console.error)(error.message);
      return 4;
    }
  }
  return (dependencies.runMain ?? main)([...argv]);
}

function spawnUpstream(
  command: UpstreamCommand,
  context: import("@0disoft/mcp-security-proxy-runtime").UpstreamSpawnContext
): UpstreamProcess {
  const environment = createUpstreamEnvironment(process.env);
  if (process.platform !== "win32") {
    return spawnPosixGuardedUpstream(command, environment, context);
  }

  const child = spawn(command.executable, command.argv, {
    env: environment,
    stdio: ["pipe", "pipe", "pipe"],
    windowsHide: true
  });

  if (!child.stdin || !child.stdout || !child.stderr) {
    child.kill();
    throw new Error("failed to create upstream stdio pipes");
  }

  const terminateProcessTree = createProcessTreeTerminator(child);
  return {
    stdin: child.stdin,
    stdout: child.stdout,
    stderr: child.stderr,
    exit: new Promise((resolve, reject) => {
      child.once("error", reject);
      child.once("exit", (code) => resolve(code ?? 1));
    }),
    kill: terminateProcessTree
  };
}
