import type { Capability, NormalizedToolDescriptor } from "@0disoft/mcp-security-proxy-contracts";

/** @public */
export interface ClassifierEvidence {
  readonly capability: Capability;
  readonly source: "explicit" | "name" | "description" | "fallback";
  readonly reason: string;
}

/** @public */
export interface ToolDescriptorInput {
  readonly name: string;
  readonly description?: string;
  readonly explicitCapabilities?: readonly Capability[];
}

/** @public */
export function classifyToolDescriptor(input: ToolDescriptorInput): {
  readonly descriptor: NormalizedToolDescriptor;
  readonly evidence: readonly ClassifierEvidence[];
} {
  const explicit = input.explicitCapabilities ?? [];
  const inferred = inferCapabilities(input);
  const capabilities = uniqueCapabilities([...explicit, ...inferred.map((item) => item.capability)]);

  return {
    descriptor: {
      name: input.name,
      ...(input.description ? { description: input.description } : {}),
      capabilities: capabilities.length > 0 ? capabilities : ["unknown"]
    },
    evidence: [
      ...explicit.map((capability): ClassifierEvidence => ({
        capability,
        source: "explicit",
        reason: "capability supplied by policy or fixture"
      })),
      ...inferred,
      ...(capabilities.length === 0
        ? [
            {
              capability: "unknown" as const,
              source: "fallback" as const,
              reason: "no safe capability could be inferred"
            }
          ]
        : [])
    ]
  };
}

function inferCapabilities(input: ToolDescriptorInput): readonly ClassifierEvidence[] {
  const text = { name: input.name.toLowerCase(), description: input.description?.toLowerCase() ?? "" };
  const evidence: ClassifierEvidence[] = [];

  function infer(capability: Capability, keywords: readonly string[], reason: string) {
    // Preserve the existing source when both fields match.
    const order = capability === "file-read" ? (["name", "description"] as const) : (["description", "name"] as const);
    const source = order.find((field) => keywords.some((keyword) => text[field].includes(keyword)));
    if (source) {
      evidence.push({ capability, source, reason });
    }
  }

  infer("file-read", ["file", "path"], "tool text mentions file or path");
  infer("file-write", ["write"], "tool text mentions write");
  infer("shell", ["shell", "command"], "tool text mentions shell or command");
  infer("network", ["http", "url", "network"], "tool text mentions network access");
  const secretSource = secretKeywordSource(input);
  if (secretSource) {
    evidence.push({ capability: "secret", source: secretSource, reason: "tool text mentions secret-like material" });
  }

  return evidence;
}

function secretKeywordSource(input: ToolDescriptorInput): ClassifierEvidence["source"] | undefined {
  if (containsSecretKeyword(input.name)) {
    return "name";
  }
  if (input.description && containsSecretKeyword(input.description)) {
    return "description";
  }
  return undefined;
}

function containsSecretKeyword(value: string): boolean {
  const normalized = value.toLowerCase().replace(/[_-]+/gu, " ");
  return /\b(?:secret|token|password|credentials?|api\s*key|apikey)\b/u.test(normalized);
}

function uniqueCapabilities(capabilities: readonly Capability[]): readonly Capability[] {
  return [...new Set(capabilities)];
}
