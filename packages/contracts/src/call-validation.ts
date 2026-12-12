import type { ArgumentFact, NormalizedToolCall } from "./decision.js";
import {
  invalid,
  isNonEmptyString,
  isRecord,
  parseCapabilityArray,
  parseStringArray,
  valid,
  type ValidationResult
} from "./validation-common.js";
/** @public */
export function validateNormalizedToolCall(value: unknown): ValidationResult<NormalizedToolCall> {
  const errors: string[] = [];
  if (!isRecord(value)) {
    return invalid("tool call must be an object");
  }

  if (value["method"] !== "tools/call") {
    errors.push("tool call method must be tools/call");
  }
  if (!isNonEmptyString(value["toolName"])) {
    errors.push("toolName must be a non-empty string");
  }

  const valueCapabilities = parseCapabilityArray(value["capabilities"], "capabilities", errors, true);

  const argumentFacts = parseArgumentFacts(value["argumentFacts"], errors);

  if (errors.length > 0 || !isNonEmptyString(value["toolName"]) || !valueCapabilities || !argumentFacts) {
    return invalid(...errors);
  }
  return valid({
    method: "tools/call",
    toolName: value["toolName"],
    capabilities: valueCapabilities,
    argumentFacts
  });
}

/** @public */
export function validateToolListCapture(value: unknown): ValidationResult<{
  readonly tools: readonly { readonly name: string; readonly description?: string }[];
}> {
  const errors: string[] = [];
  if (!isRecord(value)) {
    return invalid("tool list capture must be an object");
  }

  const tools = value["tools"];
  if (!Array.isArray(tools)) {
    errors.push("tools must be an array");
  } else {
    for (const [index, tool] of tools.entries()) {
      if (!isRecord(tool)) {
        errors.push(`tools[${index}] must be an object`);
        continue;
      }
      if (!isNonEmptyString(tool["name"])) {
        errors.push(`tools[${index}].name must be a non-empty string`);
      }
      if (tool["description"] !== undefined && typeof tool["description"] !== "string") {
        errors.push(`tools[${index}].description must be a string when present`);
      }
    }
  }

  if (errors.length > 0 || !Array.isArray(tools)) {
    return invalid(...errors);
  }
  return valid({
    tools: tools.map((tool) => ({
      name: isRecord(tool) && isNonEmptyString(tool["name"]) ? tool["name"] : "",
      ...(isRecord(tool) && typeof tool["description"] === "string" ? { description: tool["description"] } : {})
    }))
  });
}

function parseArgumentFacts(value: unknown, errors: string[]): readonly ArgumentFact[] | undefined {
  if (!Array.isArray(value)) {
    errors.push("argumentFacts must be an array");
    return undefined;
  }

  const facts: ArgumentFact[] = [];
  for (const [index, fact] of value.entries()) {
    const parsed = parseArgumentFact(fact, `argumentFacts[${index}]`, errors);
    if (parsed) {
      facts.push(parsed);
    }
  }
  return facts;
}

function parseArgumentFact(value: unknown, path: string, errors: string[]): ArgumentFact | undefined {
  if (!isRecord(value)) {
    errors.push(`${path} must be an object`);
    return undefined;
  }

  const kind = value["kind"];
  if (!["path", "command", "network", "secret"].includes(String(kind))) {
    errors.push(`${path}.kind is unsupported`);
    return undefined;
  }

  if (kind === "path" || kind === "network") {
    if (!isNonEmptyString(value["value"])) {
      errors.push(`${path}.value must be a non-empty string`);
      return undefined;
    }
    return { kind, value: value["value"] };
  }

  if (kind === "command") {
    if (!isNonEmptyString(value["executable"])) {
      errors.push(`${path}.executable must be a non-empty string`);
    }
    const argv = parseStringArray(value["argv"], `${path}.argv`, errors, true);
    return isNonEmptyString(value["executable"]) && argv ? { kind, executable: value["executable"], argv } : undefined;
  }

  if (kind === "secret") {
    if (!isNonEmptyString(value["label"])) {
      errors.push(`${path}.label must be a non-empty string`);
      return undefined;
    }
    return { kind, label: value["label"] };
  }
  return undefined;
}
