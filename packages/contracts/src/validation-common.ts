import { CAPABILITIES, type Capability } from "./policy.js";
/** @public */
export type ValidationResult<T> =
  | {
      readonly ok: true;
      readonly value: T;
      readonly errors: readonly [];
    }
  | {
      readonly ok: false;
      readonly errors: readonly string[];
    };

const capabilities = new Set<string>(CAPABILITIES);
export function parseCapabilityArray(
  value: unknown,
  path: string,
  errors: string[],
  required: boolean
): readonly Capability[] | undefined {
  if (value === undefined && !required) {
    return undefined;
  }
  if (!Array.isArray(value)) {
    errors.push(required ? `${path} must be a non-empty array` : `${path} must be an array`);
    return undefined;
  }
  if (value.length === 0) {
    errors.push(
      path === "capabilities" ? "capabilities must be a non-empty array" : `${path} must be a non-empty array`
    );
  }

  const parsed: Capability[] = [];
  for (const item of value) {
    if (!isCapability(item)) {
      errors.push(
        path === "capabilities"
          ? `unsupported capability: ${String(item)}`
          : `${path} contains unsupported capability: ${String(item)}`
      );
      continue;
    }
    parsed.push(item);
  }
  return parsed;
}

export function parseStringArray(
  value: unknown,
  path: string,
  errors: string[],
  required: boolean
): readonly string[] | undefined {
  if (value === undefined && !required) {
    return undefined;
  }
  if (!Array.isArray(value) || !value.every((item) => typeof item === "string")) {
    errors.push(`${path} must be an array of strings`);
    return undefined;
  }
  return value;
}

export function isRecord(value: unknown): value is Readonly<Record<string, unknown>> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

export function isNonEmptyString(value: unknown): value is string {
  return typeof value === "string" && value.length > 0;
}

export function valid<T>(value: T): ValidationResult<T> {
  return { ok: true, value, errors: [] };
}

export function invalid<T = never>(...errors: readonly string[]): ValidationResult<T> {
  return { ok: false, errors };
}
function isCapability(value: unknown): value is Capability {
  return typeof value === "string" && capabilities.has(value);
}
