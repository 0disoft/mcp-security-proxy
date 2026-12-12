import { fileURLToPath } from "node:url";
import { EventEmitter, once } from "node:events";
import { PassThrough } from "node:stream";
import { describe, expect, it, vi } from "vitest";
import { spawnPosixGuardedUpstream } from "./posix-process-guardian.js";

describe("POSIX process guardian", () => {
  it("keeps startup data out of guardian argv and environment", async () => {
    const guardian = new FakeGuardian();
    const spawnGuardian = vi.fn(() => guardian);

    const upstream = spawnPosixGuardedUpstream(
      {
        executable: "/safe/bin/server",
        argv: ["--label", "private-marker"]
      },
      {
        PATH: "/safe/bin",
        TMPDIR: "/safe/tmp"
      },
      { shutdownGraceMs: 17 },
      {
        platform: "linux",
        spawnGuardian: spawnGuardian as unknown as typeof import("node:child_process").spawn,
        guardianEntryPath: "/package/dist/posix-process-guardian.js",
        nodeExecutable: "/runtime/node"
      }
    );

    const invocation = (
      spawnGuardian.mock.calls as unknown as Array<
        [
          string,
          string[],
          {
            detached: boolean;
            env: NodeJS.ProcessEnv;
            stdio: string[];
            windowsHide: boolean;
          }
        ]
      >
    )[0];
    expect(invocation).toEqual([
      "/runtime/node",
      ["/package/dist/posix-process-guardian.js"],
      {
        detached: true,
        env: {},
        stdio: ["pipe", "pipe", "pipe"],
        windowsHide: true
      }
    ]);

    const controlLine = guardian.stdin.read()?.toString("utf8");
    expect(JSON.parse(controlLine ?? "{}")).toEqual({
      schemaVersion: "msp.posix-process-guardian.v1",
      executable: "/safe/bin/server",
      argv: ["--label", "private-marker"],
      environment: {
        PATH: "/safe/bin",
        TMPDIR: "/safe/tmp"
      },
      shutdownGraceMs: 17
    });
    expect(invocation?.[1].join(" ")).not.toContain("private-marker");
    expect(invocation?.[2].env).not.toHaveProperty("PATH");

    guardian.exitCode = 0;
    guardian.emit("exit", 0, null);
    await expect(upstream.exit).resolves.toBe(0);
  });

  it.skipIf(process.platform === "win32")(
    "reaps a detached server that ignores SIGTERM on forced shutdown",
    async () => {
      const upstream = spawnPosixGuardedUpstream(
        {
          executable: process.execPath,
          argv: [
            "-e",
            "process.on('SIGTERM', () => {}); console.log(process.pid); setTimeout(() => process.exit(1), 4000)"
          ]
        },
        {},
        { shutdownGraceMs: 10 },
        { guardianEntryPath: fileURLToPath(new URL("../dist/posix-process-guardian.js", import.meta.url)) }
      );
      const [line] = await once(upstream.stdout, "data");
      const pid = Number(line);
      expect(Number.isSafeInteger(pid) && pid > 1).toBe(true);
      try {
        await upstream.kill(true);
        await upstream.exit;
        expect(() => process.kill(pid, 0)).toThrow(expect.objectContaining({ code: "ESRCH" }));
      } finally {
        cleanupServer(pid);
      }
    }
  );

  it.skipIf(process.platform === "win32")(
    "reports a broken input pipe and reaps the server even if it exits cleanly on SIGTERM",
    async () => {
      const upstream = spawnPosixGuardedUpstream(
        {
          executable: process.execPath,
          argv: [
            "-e",
            "process.on('SIGTERM', () => process.exit(0)); require('node:fs').closeSync(0); console.log(process.pid); setTimeout(() => process.exit(0), 4000)"
          ]
        },
        {},
        { shutdownGraceMs: 10 },
        { guardianEntryPath: fileURLToPath(new URL("../dist/posix-process-guardian.js", import.meta.url)) }
      );
      let diagnostics = "";
      upstream.stderr?.on("data", (chunk: Buffer) => {
        diagnostics += chunk.toString();
      });
      const [line] = await once(upstream.stdout, "data");
      const pid = Number(line);
      expect(Number.isSafeInteger(pid) && pid > 1).toBe(true);
      try {
        upstream.stdin.write("frame\n");
        await expect(upstream.exit).resolves.toBe(1);
        expect(diagnostics).not.toContain("Unhandled");
        expect(() => process.kill(pid, 0)).toThrow(expect.objectContaining({ code: "ESRCH" }));
      } finally {
        cleanupServer(pid);
      }
    }
  );

  it.skipIf(process.platform === "win32")(
    "cleans up inherited pipes after a server crash while the client remains connected",
    async () => {
      const worker = `
        process.on("SIGTERM", () => console.error("terminating"));
        process.send("ready");
        setTimeout(() => { console.error("survived"); process.exit(0); }, 3500);
      `;
      const server = `
        const child = require("node:child_process").spawn(process.execPath, ["-e", ${JSON.stringify(worker)}], {
          stdio: ["ignore", "inherit", "inherit", "ipc"]
        });
        child.once("message", () => {
          console.log(child.pid);
          process.exit(19);
        });
      `;
      const upstream = spawnPosixGuardedUpstream(
        { executable: process.execPath, argv: ["-e", server] },
        {},
        { shutdownGraceMs: 40 },
        { guardianEntryPath: fileURLToPath(new URL("../dist/posix-process-guardian.js", import.meta.url)) }
      );
      let diagnostics = "";
      const drained = once(upstream.stderr!, "end");
      upstream.stderr!.on("data", (chunk: Buffer) => {
        diagnostics += chunk.toString();
      });
      await expect(upstream.exit).resolves.toBe(19);
      await drained;
      expect(diagnostics.trim()).toBe("terminating");
    }
  );

  it.skipIf(process.platform === "win32")(
    "bounds shutdown after server stdout EOF and reports a timeout even on a clean SIGTERM exit",
    async () => {
      const upstream = spawnPosixGuardedUpstream(
        {
          executable: process.execPath,
          argv: [
            "-e",
            "process.on('SIGTERM', () => process.exit(0)); require('node:fs').closeSync(1); setTimeout(() => process.exit(7), 3500)"
          ]
        },
        {},
        { shutdownGraceMs: 40 },
        { guardianEntryPath: fileURLToPath(new URL("../dist/posix-process-guardian.js", import.meta.url)) }
      );
      await expect(upstream.exit).resolves.toBe(1);
    }
  );

  it.skipIf(process.platform === "win32")(
    "allows the server to exit normally during the stdout EOF grace period",
    async () => {
      const upstream = spawnPosixGuardedUpstream(
        {
          executable: process.execPath,
          argv: ["-e", "require('node:fs').closeSync(1); setTimeout(() => process.exit(0), 30)"]
        },
        {},
        { shutdownGraceMs: 1000 },
        { guardianEntryPath: fileURLToPath(new URL("../dist/posix-process-guardian.js", import.meta.url)) }
      );
      await expect(upstream.exit).resolves.toBe(0);
    }
  );

  it("refuses to create the POSIX guardian on Windows", () => {
    const spawnGuardian = vi.fn();

    expect(() =>
      spawnPosixGuardedUpstream(
        { executable: "server", argv: [] },
        {},
        { shutdownGraceMs: 1_000 },
        { platform: "win32", spawnGuardian }
      )
    ).toThrow("unavailable on Windows");
    expect(spawnGuardian).not.toHaveBeenCalled();
  });

  it("rejects oversized startup data before starting a guardian", () => {
    const spawnGuardian = vi.fn();

    expect(() =>
      spawnPosixGuardedUpstream(
        { executable: "server", argv: ["x".repeat(70_000)] },
        {},
        { shutdownGraceMs: 1_000 },
        { platform: "linux", spawnGuardian }
      )
    ).toThrow("control frame exceeds limit");
    expect(spawnGuardian).not.toHaveBeenCalled();
  });
});

class FakeGuardian extends EventEmitter {
  readonly stdin = new PassThrough();
  readonly stdout = new PassThrough();
  readonly stderr = new PassThrough();
  readonly pid = 4312;
  exitCode: number | null = null;
  readonly kill = vi.fn(() => true);
}

function cleanupServer(pid: number): void {
  try {
    process.kill(pid, "SIGKILL");
  } catch (error) {
    if (!(error instanceof Error && "code" in error && error.code === "ESRCH")) throw error;
  }
}
