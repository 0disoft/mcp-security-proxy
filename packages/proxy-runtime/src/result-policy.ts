import {
  REDACTION_DETECTOR_KINDS,
  type ResultPolicy,
  type RedactionSummary
} from "@0disoft/mcp-security-proxy-contracts";
import { redactText } from "@0disoft/mcp-security-proxy-core";
import { isRecord } from "./envelope.js";
import { projectJson } from "./json-result.js";

const resultRedaction = {
  detectors: REDACTION_DETECTOR_KINDS.map((kind) => ({ id: kind, kind, replacement: "[REDACTED]" }))
};

type CheckedResult =
  | { ok: true; serialized: string; bytes: number; masked: number; redaction: RedactionSummary }
  | { ok: false; status: "denied" | "invalid_format" };
const invalid = { ok: false, status: "invalid_format" } as const;
const denied = { ok: false, status: "denied" } as const;
export function inspectResult(result: unknown, policy: ResultPolicy): CheckedResult {
  if (
    !isRecord(result) ||
    ("isError" in result && typeof result.isError !== "boolean") ||
    !Array.isArray(result.content)
  )
    return invalid;
  const original = JSON.stringify(result);
  const size = Buffer.byteLength(original);
  if (size > policy.maxBytes) return denied;
  const counts: Record<string, number> = {};
  let masked = 0;
  let clean: unknown = result;
  if (policy.format === "json") {
    if (
      result.content.length ||
      !isRecord(result.structuredContent) ||
      Object.keys(result).some((k) => k !== "content" && k !== "structuredContent" && k !== "isError")
    )
      return invalid;
    const projected = projectJson(result.structuredContent, policy);
    if (!projected) return denied;
    masked = projected.masked;
    if (masked) counts.json_masked = masked;
    if (projected.removed) counts.json_removed = projected.removed;
    if (masked || projected.removed) clean = { ...result, structuredContent: projected.data };
  } else {
    if (Object.keys(result).some((k) => k !== "content" && k !== "isError")) return invalid;
    const content = [];
    for (const item of result.content) {
      if (!isRecord(item) || item.type !== "text" || typeof item.text !== "string" || Object.keys(item).length !== 2)
        return invalid;
      const checked = redactText(item.text, resultRedaction);
      if (checked.summary.applied && policy.sensitive === "deny") return denied;
      for (const [key, count] of Object.entries(checked.summary.counts)) {
        counts[key] = (counts[key] ?? 0) + count;
        masked += count;
      }
      content.push({ type: "text", text: checked.value });
    }
    if (masked) clean = { ...result, content };
  }
  const serialized = clean === result ? original : JSON.stringify(clean);
  const bytes = clean === result ? size : Buffer.byteLength(serialized);
  if (bytes > policy.maxBytes) return denied;
  return { ok: true, serialized, bytes, masked, redaction: { applied: Object.keys(counts).length > 0, counts } };
}
