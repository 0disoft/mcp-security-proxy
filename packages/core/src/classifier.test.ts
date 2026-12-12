import { expect, it } from "vitest";
import { classifyToolDescriptor } from "./classifier.js";

it.each([
  ["open", "Read a PATH", "file-read", "description"],
  ["WRITE_file", undefined, "file-write", "name"],
  ["run_command", undefined, "shell", "name"],
  ["fetch_URL", undefined, "network", "name"],
  ["run_command", "Run a shell command", "shell", "description"],
  ["read_file", "Read a path", "file-read", "name"]
] as const)("reports the matching field for %s (%s)", (name, description, capability, source) => {
  const result = classifyToolDescriptor({ name, ...(description ? { description } : {}) });
  expect(result.evidence).toContainEqual(expect.objectContaining({ capability, source }));
});
