import {
  createDenyByDefaultPolicy,
  type PolicyRule,
  type NormalizedToolCall,
  type NormalizedToolDescriptor
} from "@0disoft/mcp-security-proxy-contracts";

export function createFileReadToolDescriptor(): NormalizedToolDescriptor {
  return {
    name: "read_file",
    description: "Read a file path provided by the caller.",
    capabilities: ["file-read"]
  };
}

export function createDeniedFileReadCall(): NormalizedToolCall {
  return {
    method: "tools/call",
    toolName: "read_file",
    capabilities: ["file-read"],
    argumentFacts: [{ kind: "path", value: "workspace/private-notes.md" }]
  };
}

export function createSessionPolicy(rules: readonly PolicyRule[], profileId = "local") {
  const policy = createDenyByDefaultPolicy(profileId);
  return { ...policy, profiles: policy.profiles.map((profile) => ({ ...profile, rules })) };
}

export function createDiscoveryPage(id: string | number, names: readonly string[], nextCursor?: string) {
  return JSON.stringify({ jsonrpc: "2.0", id, result: { tools: names.map((name) => ({ name })), nextCursor } });
}
