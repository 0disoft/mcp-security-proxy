import { expect, it } from "vitest";
import {
  createDenyByDefaultPolicy,
  validatePolicyDocument,
  type PolicyDocument
} from "@0disoft/mcp-security-proxy-contracts";
import { evaluateToolCall } from "./evaluator.js";

it.each([".", "./", ".\\"])("matches only relative paths under %s", (root) => {
  const base = createDenyByDefaultPolicy("local");
  const policy: PolicyDocument = {
    ...base,
    profiles: base.profiles.map((profile) => ({
      ...profile,
      rules: [{ id: "relative", action: "allow", capabilities: ["file-read"], paths: { allowedRoots: [root] } }]
    }))
  };
  expect(validatePolicyDocument(policy).ok).toBe(true);
  function action(value: string) {
    return evaluateToolCall({
      policy,
      profileId: "local",
      call: {
        method: "tools/call",
        toolName: "read_file",
        capabilities: ["file-read"],
        argumentFacts: [{ kind: "path", value }]
      }
    }).action;
  }
  expect(action(".")).toBe("allow");
  expect(action("./hello")).toBe("allow");
  expect(action("docs\\hello")).toBe("allow");
  expect(action("/hello")).toBe("deny");
  expect(action("C:\\hello")).toBe("deny");
  expect(action("../hello")).toBe("deny");
});
