import { inputFile, lines } from "./input.js";
import {
  verifyPolicyStream,
  verifyPolicySuite,
  VerificationError,
  type VerificationTarget
} from "@0disoft/mcp-security-proxy-runtime";
import { CliError, readRequiredStringFlag, writeJsonOrHuman, type Flags } from "./cli-io.js";
import type { CliIo, CliResult } from "./commands.js";
export function verifyCases(
  command: "check-policy" | "fleet",
  flags: Flags,
  io: CliIo,
  targets: VerificationTarget[],
  baseline?: VerificationTarget[]
): CliResult {
  if (flags["fail-on-expansion"] && !baseline) throw new CliError(2, "--fail-on-expansion requires --before");
  const path = readRequiredStringFlag(flags, "cases");
  let report;
  try {
    const options = {
      summary: flags.summary === true,
      targets,
      ...(baseline ? { baseline } : {}),
      failOnExpansion: flags["fail-on-expansion"] === true,
      requireCoverage: flags["require-coverage"] === true
    };
    report = flags.jsonl
      ? verifyPolicyStream(lines(io, path, "cases"), options)
      : verifyPolicySuite(inputFile(io, path, "invalid, unreadable or oversized verification suite"), options);
  } catch (error) {
    if (error instanceof VerificationError) throw new CliError(error.kind === "input" ? 2 : 3, error.message);
    throw error;
  }
  const { ok, failed, expanded, complete, coverage, rows } = report;
  const count = coverage.reduce((n, c) => n + c.cases, 0);
  writeJsonOrHuman(
    io,
    flags,
    {
      ok,
      command,
      ...(command === "fleet" ? { operation: "verify" } : {}),
      failed,
      expanded,
      complete,
      coverage,
      ...(flags.summary ? { cases: count } : { rows })
    },
    [
      count + " cases, " + failed + " failed, " + expanded + " expanded",
      ...rows.map(
        (r) =>
          r.id +
          "  " +
          (r.mismatches.join(", ") || "pass") +
          "  " +
          r.actual.action +
          (r.actual.result ? "  result " + r.actual.result.status + "  masked " + r.actual.result.masked : "") +
          (r.impact?.expanded ? " (expanded)" : "")
      ),
      ...coverage.map(
        (c) =>
          JSON.stringify(c.serverId) +
          "  cases " +
          c.cases +
          "  unseen tools " +
          c.unseenTools +
          "  unseen roles " +
          (c.unseenBindings.join(", ") || "none")
      )
    ].join("\n")
  );
  return { exitCode: ok ? 0 : 3 };
}
