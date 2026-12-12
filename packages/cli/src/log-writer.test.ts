import { mkdtemp, readFile, rename, rm, mkdir, rmdir } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { expect, it } from "vitest";
import { LogWriter } from "./log-writer.js";

it("orders appends, follows rotation, rejects invalid destinations and drains on close", async () => {
  const dir = await mkdtemp(join(tmpdir(), "msp-log-"));
  const path = join(dir, "audit");
  const writer = new LogWriter(path);
  try {
    await Promise.all([writer.append("1\n"), writer.append("2\n")]);
    await rename(path, path + ".old");
    await writer.append("3\n");
    expect(await readFile(path + ".old", "utf8")).toBe("1\n2\n");
    expect(await readFile(path, "utf8")).toBe("3\n");
    await rm(path);
    await mkdir(path);
    await expect(writer.append("4\n")).rejects.toThrow("invalid log destination");
    await rmdir(path);
    await Promise.all([writer.append("5\n"), writer.close()]);
    await expect(writer.append("6\n")).rejects.toThrow("log writer unavailable");
    expect(await readFile(path, "utf8")).toBe("5\n");
  } finally {
    await writer.close();
    await rm(dir, { recursive: true, force: true });
  }
});
