import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { fileURLToPath } from "node:url";

const git = (...args) => execFileSync("git", args, { encoding: "utf8" }).trim();
const required = [
  "packages",
  "decisions",
  "cli",
  "migration",
  "approval",
  "reload",
  "platforms",
  "external",
  "security",
  "rollback",
  "check"
];
export function review(packet, head, load) {
  assert.match(head, /^[a-f0-9]{40}$/u);
  assert.equal(packet.targetCommit, head);
  const { deprecatedIn, migratedIn, migrationNote } = packet.cycle;
  assert.equal(migrationNote, "docs/library/migration-guide.md");
  assert.equal(packet.priorVersion, migratedIn);
  const receipts = [deprecatedIn, migratedIn].map((version) => {
    assert.match(version, /^0\.3\.0-beta(?:\.\d+)?$/u);
    const receipt = load(version);
    assert.equal(receipt.releaseVersion, version);
    assert.equal(receipt.status, "completed");
    assert.match(receipt.releaseCommit, /^[a-f0-9]{40}$/u);
    return receipt;
  });
  assert.notEqual(deprecatedIn, migratedIn);
  assert.notEqual(receipts[0].releaseCommit, receipts[1].releaseCommit);
  assert.ok(Date.parse(receipts[0].publishedAt) < Date.parse(receipts[1].publishedAt));
  for (const key of required)
    assert.match(
      packet.evidence[key],
      /^https:\/\/github\.com\/0disoft\/mcp-security-proxy\/actions\/runs\/[1-9]\d*$/u,
      key
    );
  return receipts;
}
if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  assert.equal(git("status", "--porcelain"), "", "Use a clean checkout and an external review packet");
  const head = git("rev-parse", "HEAD");
  const packet = JSON.parse(readFileSync(process.argv[2], "utf8"));
  const [before, after] = review(packet, head, (version) =>
    JSON.parse(git("show", "HEAD:docs/ops/publications/" + version + ".publication.json"))
  );
  git("merge-base", "--is-ancestor", before.releaseCommit, after.releaseCommit);
  git("merge-base", "--is-ancestor", after.releaseCommit, head);
  console.log("Packet structure verified. Maintainer evidence review required.");
}
