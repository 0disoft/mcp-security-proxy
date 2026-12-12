import assert from "node:assert/strict";
import test from "node:test";
import { readFileSync } from "node:fs";
import { review } from "./check-stable-review.mjs";

test("stable review binds the checklist, candidate and two published beta milestones", () => {
  const keys = Array.from(
    readFileSync("docs/ops/stable-review.md", "utf8").matchAll(/^\| (\w+) \|/gm),
    (m) => m[1]
  ).filter((k) => k !== "Key");
  const head = "a".repeat(40);
  const cycle = {
    deprecatedIn: "0.3.0-beta.1",
    migratedIn: "0.3.0-beta.2",
    migrationNote: "docs/library/migration-guide.md"
  };
  const packet = {
    targetCommit: head,
    cycle,
    priorVersion: cycle.migratedIn,
    evidence: Object.fromEntries(keys.map((k) => [k, "https://github.com/0disoft/mcp-security-proxy/actions/runs/1"]))
  };
  const receipt = (version) => ({
    status: "completed",
    releaseVersion: version,
    releaseCommit: (version === cycle.deprecatedIn ? "b" : "c").repeat(40),
    publishedAt: version === cycle.deprecatedIn ? "2026-01-01" : "2026-02-01"
  });
  review(packet, head, receipt);
  assert.throws(() => review(packet, "d".repeat(40), receipt));
  assert.throws(() => review({ ...packet, cycle: { ...cycle, deprecatedIn: cycle.migratedIn } }, head, receipt));
  assert.throws(() => review(packet, head, (v) => ({ ...receipt(v), status: "pending" })));
  for (const key of keys)
    assert.throws(() => review({ ...packet, evidence: { ...packet.evidence, [key]: "skipped" } }, head, receipt));
});
