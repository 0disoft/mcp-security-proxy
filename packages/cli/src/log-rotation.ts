import { lstatSync, opendirSync } from "node:fs";
import { randomUUID } from "node:crypto";
import { lstat, mkdir, opendir, rename, unlink } from "node:fs/promises";
import { join } from "node:path";

export interface Rotation {
  readonly bytes: number;
  readonly keep: number;
}
const archiveName = /^\d{16}-[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}\.jsonl$/u;

export async function rotate(path: string, keep: number) {
  const directory = path + ".msp-archives";
  await mkdir(directory, { mode: 0o700, recursive: true });
  const stat = await lstat(directory);
  if (!stat.isDirectory() || (process.getuid && (stat.uid !== process.getuid() || (stat.mode & 0o077) !== 0)))
    throw new Error("unsafe archive directory");
  let sequence = Date.now();
  for await (const entry of await opendir(directory)) {
    if (entry.isFile() && archiveName.test(entry.name))
      sequence = Math.max(sequence, Number(entry.name.slice(0, 16)) + 1);
  }
  if (!Number.isSafeInteger(sequence)) throw new Error("invalid archive sequence");
  const name = String(sequence).padStart(16, "0") + "-" + randomUUID() + ".jsonl";
  await rename(path, join(directory, name));
  // Never prune until the active file is safely archived.
  const retained: string[] = [];
  for await (const entry of await opendir(directory)) {
    if (!entry.isFile() || entry.name === name || !archiveName.test(entry.name)) continue;
    retained.push(entry.name);
    retained.sort();
    if (retained.length >= keep) await unlink(join(directory, retained.shift()!));
  }
}

export function listAuditArchives(path: string, count: number): string[] {
  if (!Number.isInteger(count) || count < 1 || count > 32) throw new Error("invalid archive limit");
  const directory = path + ".msp-archives";
  const stat = lstatSync(directory, { throwIfNoEntry: false });
  if (!stat) return [];
  if (!stat.isDirectory() || (process.getuid && (stat.uid !== process.getuid() || (stat.mode & 0o077) !== 0)))
    throw new Error("unsafe archive directory");
  const files: string[] = [];
  const dir = opendirSync(directory);
  try {
    for (let entry = dir.readSync(); entry; entry = dir.readSync()) {
      if (!entry.isFile() || !archiveName.test(entry.name)) continue;
      files.push(entry.name);
      files.sort();
      if (files.length > count) files.shift();
    }
  } finally {
    dir.closeSync();
  }
  return files.map((name) => join(directory, name));
}
