import { createHash } from "node:crypto";
import { DISCOVERY_LIMITS, type Capability } from "@0disoft/mcp-security-proxy-contracts";
import { fingerprintTool, classifyToolDescriptor, type CompiledPolicy } from "@0disoft/mcp-security-proxy-core";
import type { JsonRpcEnvelope, JsonRpcResponse } from "@0disoft/mcp-security-proxy-mcp-adapter";
import { isRecord } from "./envelope.js";

export interface ToolMetadata {
  readonly descriptorHash?: string;
  readonly name: string;
  readonly title?: string;
  readonly description?: string;
  readonly capabilities: readonly Capability[];
}

const discoveryMetadataRedactionKeys = new Set(["default", "example", "examples", "$comment", "_meta"]);

// Limit retained names, descriptors and opaque cursor history across the whole chain.
const { tools: maxTools, pages: maxPages, bytes: maxDiscoveryBytes } = DISCOVERY_LIMITS;

export class DiscoveryState {
  private readonly visible = new Map<string, ToolMetadata>();
  private readonly names = new Set<string>();
  private count = 0;
  private readonly cursors = new Set<string>();
  private nextCursor: string | undefined;
  private bytes = 0;

  snapshot() {
    return new Map(
      [...this.visible].map(([key, tool]) => [
        key,
        Object.freeze({ ...tool, capabilities: Object.freeze([...tool.capabilities]) })
      ])
    );
  }
  restoreTool(tool: ToolMetadata) {
    this.visible.set(tool.name, tool);
  }
  get(name: string) {
    return this.visible.get(name);
  }

  clear() {
    this.visible.clear();
    this.names.clear();
    this.count = 0;
    this.cursors.clear();
    this.nextCursor = undefined;
    this.bytes = 0;
  }

  accepts(params: unknown) {
    if (params === undefined) {
      return true;
    }
    if (!isRecord(params)) {
      return false;
    }
    return !("cursor" in params) || (typeof params.cursor === "string" && params.cursor === this.nextCursor);
  }

  begin(params: unknown) {
    if (!isRecord(params) || !("cursor" in params)) {
      this.clear();
    }
    this.nextCursor = undefined;
  }

  acceptPage(envelope: JsonRpcResponse, policy: CompiledPolicy, profileId: string, bytes: number) {
    const result = envelope.result;
    const tools = isRecord(result) ? result.tools : undefined;
    if (!isRecord(result) || !Array.isArray(tools)) {
      this.clear();
      return filterToolListResult(envelope, policy, profileId);
    }
    this.bytes += bytes;
    this.count += tools.length;
    if (this.bytes > maxDiscoveryBytes || this.count > maxTools) {
      return this.reject();
    }
    const pageNames = new Set<string>();
    const duplicates = new Set<string>();
    for (const tool of tools) {
      if (!isRecord(tool) || typeof tool.name !== "string") {
        continue;
      }
      if (this.names.has(tool.name)) {
        return this.reject();
      }
      if (pageNames.has(tool.name)) {
        duplicates.add(tool.name);
      }
      pageNames.add(tool.name);
    }
    for (const name of pageNames) {
      this.names.add(name);
    }
    if (typeof result.nextCursor === "string") {
      const hash = createHash("sha256").update(result.nextCursor).digest("hex");
      if (this.cursors.size >= maxPages - 1 || this.cursors.has(hash)) {
        return this.reject();
      }
      this.cursors.add(hash);
      this.nextCursor = result.nextCursor;
    }
    const page = filterToolListResult(envelope, policy, profileId, duplicates);
    for (const tool of page.visibleTools) {
      this.visible.set(tool.name, tool);
    }
    const missing =
      result.nextCursor === undefined
        ? (policy.policy.profiles
            .find((p) => p.id === profileId)
            ?.toolTrust?.baseline.tools.filter((t) => !this.names.has(t.name)).length ?? 0)
        : 0;
    return { ...page, changes: page.changes + missing };
  }

  private reject() {
    this.clear();
    return undefined;
  }
}

function filterToolListResult(
  envelope: JsonRpcEnvelope,
  policy: CompiledPolicy,
  profileId: string,
  duplicateToolNames: ReadonlySet<string> = new Set()
): {
  readonly envelope: JsonRpcEnvelope;
  readonly visibleTools: readonly ToolMetadata[];
  readonly changes: number;
  readonly filteredCount: number;
  readonly sanitizedMalformedResult: boolean;
} {
  const result = isRecord(envelope.result) ? envelope.result : undefined;
  const tools = Array.isArray(result?.["tools"]) ? result["tools"] : undefined;
  if (!result || !tools) {
    return {
      envelope: {
        ...envelope,
        result: {
          tools: []
        }
      },
      visibleTools: [],
      changes: 0,
      filteredCount: 0,
      sanitizedMalformedResult: true
    };
  }

  let changes = 0;
  const visibleTools: ToolMetadata[] = [];
  const filteredTools: unknown[] = [];
  for (const item of tools) {
    if (!isRecord(item) || typeof item["name"] !== "string") {
      continue;
    }
    const settings = policy.toolSettings(profileId, item.name);
    let descriptorHash: string | undefined;
    if (settings?.mode || policy.policy.schemaVersion === "msp.policy.v2") {
      try {
        descriptorHash = fingerprintTool(item);
      } catch {
        changes++;
        continue;
      }
      if (settings?.mode && (descriptorHash !== settings.sha256 || duplicateToolNames.has(item.name))) {
        changes++;
        if (settings.mode === "deny") continue;
      }
    }
    if (duplicateToolNames.has(item["name"])) {
      continue;
    }
    const description = typeof item["description"] === "string" ? item["description"] : undefined;
    const title = typeof item["title"] === "string" ? item["title"] : undefined;
    const classified = classifyToolDescriptor({
      name: item["name"],
      explicitCapabilities: settings?.explicitCapabilities ?? [],
      ...(description ? { description } : {})
    }).descriptor;
    const metadata: ToolMetadata = {
      name: classified.name,
      ...(descriptorHash ? { descriptorHash } : {}),
      ...(title ? { title } : {}),
      ...(classified.description ? { description: classified.description } : {}),
      capabilities: classified.capabilities
    };

    if (policy.evaluateDiscovery(profileId, metadata.name, metadata.capabilities, descriptorHash).visible) {
      visibleTools.push(metadata);
      filteredTools.push(sanitizeVisibleToolDescriptor(item, metadata));
    }
  }

  return {
    envelope: {
      ...envelope,
      result: sanitizeToolListResult(result, filteredTools)
    },
    visibleTools,
    changes,
    filteredCount: tools.length - filteredTools.length,
    sanitizedMalformedResult: false
  };
}

function sanitizeVisibleToolDescriptor(
  item: Readonly<Record<string, unknown>>,
  metadata: ToolMetadata
): Readonly<Record<string, unknown>> {
  const descriptor: Record<string, unknown> = {
    name: metadata.name
  };

  if (metadata.description) {
    descriptor["description"] = metadata.description;
  }

  if (metadata.title) {
    descriptor["title"] = metadata.title;
  }

  copyRecordField(item, descriptor, "inputSchema");
  copyRecordField(item, descriptor, "outputSchema");
  copyRecordField(item, descriptor, "annotations");

  return descriptor;
}

function sanitizeToolListResult(
  result: Readonly<Record<string, unknown>>,
  tools: readonly unknown[]
): Readonly<Record<string, unknown>> {
  const sanitized: Record<string, unknown> = {
    tools
  };
  if (typeof result["nextCursor"] === "string") {
    sanitized["nextCursor"] = result["nextCursor"];
  }

  return sanitized;
}

function copyRecordField(
  source: Readonly<Record<string, unknown>>,
  target: Record<string, unknown>,
  field: string
): void {
  const value = source[field];
  if (isRecord(value)) {
    target[field] = sanitizeDiscoveryMetadata(value);
  }
}

function sanitizeDiscoveryMetadata(value: Readonly<Record<string, unknown>>): Readonly<Record<string, unknown>> {
  const sanitized = sanitizeDiscoveryMetadataValue(value);
  return isRecord(sanitized) ? sanitized : {};
}

function sanitizeDiscoveryMetadataValue(value: unknown): unknown {
  if (Array.isArray(value)) {
    return value.map((item) => sanitizeDiscoveryMetadataValue(item));
  }

  if (!isRecord(value)) {
    return value;
  }

  const sanitized: Record<string, unknown> = {};
  for (const [key, item] of Object.entries(value)) {
    if (discoveryMetadataRedactionKeys.has(key)) {
      continue;
    }
    sanitized[key] = sanitizeDiscoveryMetadataValue(item);
  }

  return sanitized;
}
