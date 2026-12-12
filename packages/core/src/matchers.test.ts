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

it.each(["2001:DB8::1", "::ffff:c000:201"])("normalizes the IP rule and host consistently for %s", (ip) => {
  const base = createDenyByDefaultPolicy("local");
  const policy: PolicyDocument = {
    ...base,
    profiles: base.profiles.map((profile) => ({
      ...profile,
      rules: [{ id: "fetch", action: "allow", capabilities: ["network"], networks: [{ ips: [ip] }] }]
    }))
  };
  expect(validatePolicyDocument(policy).ok).toBe(true);
  function action(value: string) {
    return evaluateToolCall({
      policy,
      profileId: "local",
      call: {
        method: "tools/call",
        toolName: "fetch",
        capabilities: ["network"],
        argumentFacts: [{ kind: "network", value }]
      }
    }).action;
  }
  expect(action(`https://[${ip}]/`)).toBe("allow");
  expect(action(`https://[${ip.toLowerCase()}]/`)).toBe("allow");
  expect(action("https://[2001:db8::2]/")).toBe("deny");
  expect(action(ip)).toBe("allow");
  expect(action("2001:db8::2")).toBe("deny");
  expect(action("2001:db8:::1")).toBe("deny");
});
