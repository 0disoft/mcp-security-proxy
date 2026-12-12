import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { validatePolicyDocument } from "@0disoft/mcp-security-proxy-contracts";
import { evaluateToolCall } from "@0disoft/mcp-security-proxy-core";

const original = JSON.parse(readFileSync("migration-alpha-1-local.json", "utf8"));
assert.equal(original.profiles[0].audit.destination, "stdout");
const migrated = structuredClone(original);
Object.assign(migrated.profiles[0].audit, { destination: "file", path: "audit.jsonl" });
assert.deepEqual(migrated, JSON.parse(readFileSync("expected.json", "utf8")));
for (const policy of [original, migrated]) {
  assert.ok(validatePolicyDocument(policy).ok);
  for (const [directory, action] of [
    ["private", "deny"],
    ["public", "allow"]
  ]) {
    const call = {
      method: "tools/call",
      toolName: "read_file",
      capabilities: ["file-read"],
      argumentFacts: [{ kind: "path", value: "workspace/" + directory + "/example" }]
    };
    assert.equal(evaluateToolCall({ policy, profileId: "local", call }).action, action);
  }
}
const incompatible = structuredClone(migrated);
delete incompatible.defaultAction;
assert.equal(validatePolicyDocument(incompatible).ok, false);
