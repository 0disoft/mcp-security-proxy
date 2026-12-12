import { rotate, type Rotation } from "./log-rotation.js";
import { lstat, open, type FileHandle } from "node:fs/promises";
import type { Stats } from "node:fs";

function sameTarget(a: Stats, b: Stats) {
  return a.dev === b.dev && a.ino === b.ino && a.uid === b.uid && a.gid === b.gid && a.mode === b.mode;
}

// One ordered writer per configured file. A failed append may be partial, so never replay it.
export class LogWriter {
  private current?: { handle: FileHandle; target: Stats } | undefined;
  private tail = Promise.resolve();
  private pending = 0;
  private closed = false;
  constructor(
    private readonly path: string,
    private readonly rotation?: Rotation
  ) {}

  append(text: string) {
    if (this.closed || this.pending >= 64) return Promise.reject(new Error("log writer unavailable"));
    this.pending++;
    const write = this.tail.then(async () => {
      try {
        const handle = await this.acquire(Buffer.byteLength(text));
        await handle.appendFile(text, "utf8");
      } catch (error) {
        await this.release();
        throw error;
      } finally {
        this.pending--;
      }
    });
    this.tail = write.catch(() => undefined);
    return write;
  }

  async close() {
    this.closed = true;
    await this.tail;
    await this.release();
  }

  private async release() {
    const current = this.current;
    this.current = undefined;
    await current?.handle.close();
  }

  private async acquire(bytes: number) {
    let target = await lstat(this.path).catch((error: NodeJS.ErrnoException) => {
      if (error.code !== "ENOENT") throw error;
      return undefined;
    });
    if (target && !target.isFile()) throw new Error("invalid log destination");
    if (this.rotation && target && target.size > 0 && target.size + bytes > this.rotation.bytes) {
      await this.release();
      await rotate(this.path, this.rotation.keep);
      target = undefined;
    }
    if (this.current && target && sameTarget(this.current.target, target)) return this.current.handle;
    await this.release();
    const handle = await open(this.path, target ? "a" : "ax", 0o600);
    try {
      const actual = await handle.stat();
      if (!actual.isFile() || (target && !sameTarget(target, actual))) throw new Error("log destination changed");
      this.current = { handle, target: actual };
      return handle;
    } catch (error) {
      await handle.close();
      throw error;
    }
  }
}
