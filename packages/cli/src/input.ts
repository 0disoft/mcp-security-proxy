import { DISCOVERY_LIMITS } from "@0disoft/mcp-security-proxy-contracts";
import { CliError } from "./cli-io.js";
import type { CliIo } from "./commands.js";
export const inputBytes = DISCOVERY_LIMITS.bytes;
export function inputFile(io: CliIo, path: string, message = "invalid or unreadable JSON input"): unknown {
  try {
    let text = "";
    if (io.readInputChunks) {
      const decoder = new TextDecoder("utf-8", { fatal: true });
      let bytes = 0;
      for (const chunk of io.readInputChunks(path)) {
        bytes += chunk.length;
        if (bytes > inputBytes) throw new Error();
        text += decoder.decode(chunk, { stream: true });
      }
      text += decoder.decode();
    } else {
      text = io.readTextFile(path);
      if (Buffer.byteLength(text) > inputBytes) throw new Error();
    }
    return JSON.parse(text);
  } catch {
    throw new CliError(2, message);
  }
}
export function* lines(io: CliIo, path: string, kind: "audit" | "cases" = "audit") {
  const maxBytes = kind === "cases" ? inputBytes : 1048576;
  const read = kind === "cases" ? (io.readInputChunks ?? io.readLogChunks) : io.readLogChunks;
  if (!read) throw new CliError(2, "streaming input unavailable");
  let buffer = "",
    size = 0;
  const decoder = new TextDecoder("utf-8", { fatal: true });
  try {
    for (const chunk of read(path)) {
      let start = 0;
      while (start < chunk.length) {
        const end = chunk.indexOf(10, start);
        const part = chunk.subarray(start, end === -1 ? chunk.length : end);
        size += part.length;
        if (size > maxBytes) throw new Error("oversized");
        buffer += decoder.decode(part, { stream: end === -1 });
        if (end === -1) break;
        yield JSON.parse(buffer) as unknown;
        start = end + 1;
        size = 0;
        buffer = "";
      }
    }
    if (size) yield JSON.parse(buffer + decoder.decode()) as unknown;
  } catch {
    throw new CliError(2, "unreadable, malformed or oversized JSONL record");
  }
}
