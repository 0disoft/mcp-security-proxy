import type { LocatedArgumentFact, RoleBinding } from "@0disoft/mcp-security-proxy-contracts";
/** @public */
export function extractLocatedArgumentFacts(
  value: unknown,
  bindings: readonly RoleBinding[] = []
): readonly LocatedArgumentFact[] {
  const facts: LocatedArgumentFact[] = [];
  collectArgumentFacts(
    value,
    facts,
    "",
    new Map(bindings.filter((b) => b.kind !== "secret").map((b) => [b.pointer, b.kind]))
  );
  return facts;
}

function collectArgumentFacts(
  value: unknown,
  facts: LocatedArgumentFact[],
  pointer: string,
  roles: ReadonlyMap<string, string>
): void {
  if (typeof value === "string") {
    const fileUrlPath = pathFromFileUrl(value);
    if (fileUrlPath) {
      facts.push({ pointer, kind: "path", value: fileUrlPath });
      return;
    }
    if (looksLikeUrl(value)) {
      facts.push({ pointer, kind: "network", value });
      return;
    }
    if (roles.get(pointer) === "network") {
      facts.push({ pointer, kind: "network", value });
      return;
    }
    if (looksLikePath(value) || roles.get(pointer) === "path") {
      facts.push({ pointer, kind: "path", value });
    }
    return;
  }

  if (Array.isArray(value)) {
    for (const [index, item] of value.entries()) {
      collectArgumentFacts(item, facts, pointer + "/" + index, roles);
    }
    return;
  }

  if (!isRecord(value)) {
    return;
  }

  const executable = value["executable"];
  const argv = value["argv"];
  if (typeof executable === "string" && Array.isArray(argv) && argv.every((item) => typeof item === "string")) {
    facts.push({ pointer, kind: "command", executable, argv });
  }

  for (const [key, entry] of Object.entries(value)) {
    const child = pointer + "/" + key.replaceAll("~", "~0").replaceAll("/", "~1");
    const secretLabel = secretLabelForKey(key);
    if (secretLabel) {
      facts.push({ pointer: child, kind: "secret", label: secretLabel });
    }
    collectArgumentFacts(entry, facts, child, roles);
  }
}

function secretLabelForKey(key: string): string | undefined {
  const normalized = key
    .replace(/([a-z0-9])([A-Z])/gu, "$1 $2")
    .toLowerCase()
    .replace(/[_-]+/gu, " ");
  if (/\bapi\s*key\b|\bapikey\b/u.test(normalized)) {
    return "api-key";
  }
  if (/\btoken\b/u.test(normalized)) {
    return "token";
  }
  if (/\bpassword\b/u.test(normalized)) {
    return "password";
  }
  if (/\bcredentials?\b/u.test(normalized)) {
    return "credential";
  }
  if (/\bsecret\b/u.test(normalized)) {
    return "secret";
  }
  return undefined;
}

function looksLikePath(value: string): boolean {
  return (
    value.includes("/") ||
    value.includes("\\") ||
    /^\.{1,2}(?:$|[/\\])/u.test(value) ||
    /^\.[A-Za-z0-9_-]+$/u.test(value) ||
    /\.(?:bat|cert|cmd|conf|config|crt|csv|db|env|go|ini|java|js|json|jsx|key|log|md|pem|ps1|py|rb|rs|sh|sqlite|sql|toml|ts|tsx|txt|ya?ml)$/iu.test(
      value
    )
  );
}

function looksLikeUrl(value: string): boolean {
  return /^[A-Za-z][A-Za-z0-9+.-]*:\/\//u.test(value);
}

function pathFromFileUrl(value: string): string | undefined {
  if (!/^file:\/\//iu.test(value)) {
    return undefined;
  }
  try {
    const parsed = new URL(value);
    return parsed.protocol === "file:" && parsed.pathname.length > 0 ? parsed.pathname : undefined;
  } catch {
    return undefined;
  }
}

function isRecord(value: unknown): value is Readonly<Record<string, unknown>> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}
