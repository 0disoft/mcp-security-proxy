import { isIPv6 } from "node:net";
import type { ArgumentFact, NetworkRule } from "@0disoft/mcp-security-proxy-contracts";

/** @public */
export function networkRuleMatches(
  rules: readonly NetworkRule[],
  facts: readonly ArgumentFact[],
  mode: "allow" | "deny"
): boolean {
  const networkFacts = facts.filter(
    (fact): fact is Extract<ArgumentFact, { readonly kind: "network" }> => fact.kind === "network"
  );

  const factMatches = (fact: Extract<ArgumentFact, { readonly kind: "network" }>): boolean => {
    const normalized = normalizeNetworkValue(fact.value);
    if (!normalized.ok) {
      return false;
    }

    return rules.some((rule) => {
      const domainMatches = matchesDomain(rule.domains, normalized.host);
      return domainMatches || (normalized.ip !== undefined && matchesIp(rule.ips, normalized.ip));
    });
  };

  return mode === "deny" ? networkFacts.some(factMatches) : networkFacts.every(factMatches);
}

export function normalizeNetworkValue(
  value: string
): { readonly ok: true; readonly host: string; readonly ip?: string } | { readonly ok: false } {
  const trimmed = value.trim();
  if (trimmed.length === 0 || /\s/u.test(trimmed)) {
    return { ok: false };
  }

  try {
    const authority = isIPv6(trimmed) ? `[${trimmed}]` : trimmed;
    const parsed = trimmed.includes("://") ? new URL(trimmed) : new URL(`msp://${authority}`);
    if (parsed.username || parsed.password || !parsed.hostname) {
      return { ok: false };
    }

    const host = normalizeHost(parsed.hostname);
    const ip = normalizeIpAddress(host);
    return ip ? { ok: true, host: ip, ip } : { ok: true, host };
  } catch {
    return { ok: false };
  }
}

const domainsByPolicy = new WeakMap<readonly string[], ReadonlySet<string>>();

function matchesDomain(values: readonly string[] | undefined, host: string): boolean {
  if (!values?.length) return false;
  // Bound suffix slicing for unusually long hosts accepted by the URL parser.
  if (host.length > 255 || !Object.isFrozen(values)) {
    return values.some((domain) => hostMatchesDomain(host, domain));
  }
  let domains = domainsByPolicy.get(values);
  if (!domains) {
    domains = new Set(values.map((domain) => domain.trim().toLowerCase()).filter(Boolean));
    domainsByPolicy.set(values, domains);
  }
  if (domains.has(host)) return true;
  for (let dot = host.indexOf("."); dot !== -1; dot = host.indexOf(".", dot + 1)) {
    if (domains.has(host.slice(dot + 1))) return true;
  }
  return false;
}

function hostMatchesDomain(host: string, domain: string): boolean {
  const normalizedDomain = domain.trim().toLowerCase();
  if (normalizedDomain.length === 0) {
    return false;
  }

  return host === normalizedDomain || host.endsWith(`.${normalizedDomain}`);
}

function normalizeHost(value: string): string {
  const host = value.toLowerCase();
  return host.startsWith("[") && host.endsWith("]") ? host.slice(1, -1) : host;
}

// Like path roots, an IP index belongs only to its frozen policy snapshot.
const ipsByPolicy = new WeakMap<readonly string[], ReadonlySet<string>>();

function matchesIp(values: readonly string[] | undefined, target: string): boolean {
  if (!values) return false;
  const cached = ipsByPolicy.get(values);
  if (cached) return cached.has(target);
  if (!Object.isFrozen(values)) {
    return values.some((ip) => normalizeIpAddress(ip.toLowerCase()) === target);
  }

  const addresses = new Set<string>();
  for (const ip of values) {
    const address = normalizeIpAddress(ip.toLowerCase());
    if (address !== undefined) addresses.add(address);
  }
  ipsByPolicy.set(values, addresses);
  return addresses.has(target);
}

function normalizeIpAddress(value: string): string | undefined {
  if (/^\d{1,3}(?:\.\d{1,3}){3}$/u.test(value)) {
    const octets = value.split(".").map((part) => Number(part));
    return octets.every((part) => Number.isInteger(part) && part >= 0 && part <= 255) ? octets.join(".") : undefined;
  }

  const mapped = value.match(/^::ffff:([0-9a-f]{1,4}):([0-9a-f]{1,4})$/iu);
  if (mapped) {
    const high = Number.parseInt(mapped[1] ?? "", 16);
    const low = Number.parseInt(mapped[2] ?? "", 16);
    if (Number.isInteger(high) && Number.isInteger(low)) {
      return `${(high >> 8) & 0xff}.${high & 0xff}.${(low >> 8) & 0xff}.${low & 0xff}`;
    }
  }

  return value.includes(":") ? value : undefined;
}
