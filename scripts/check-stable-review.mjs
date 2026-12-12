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
  if (packet.releaseVersion === "1.9.0" && packet.betaHistoryException === "owner-approved-1.9.0") {
    assert.equal(packet.priorVersion, "0.2.0-alpha.5");
    const prior = load(packet.priorVersion);
    assert.equal(prior.status, "completed");
    assert.equal(prior.releaseVersion, packet.priorVersion);
    assert.match(prior.releaseCommit, /^[a-f0-9]{40}$/u);
    checkEvidence(packet);
    return [prior];
  }
  if (packet.releaseVersion === "1.9.1" && packet.betaHistoryException === "owner-approved-1.9.1") {
    assert.equal(packet.priorVersion, "1.9.0");
    const prior = load(packet.priorVersion);
    assert.equal(prior.releaseVersion, packet.priorVersion);
    assert.equal(prior.tag, "v1.9.0");
    assert.equal(prior.recovery.exitCode, 0);
    assert.equal(prior.packages.length, 5);
    assert.match(prior.releaseCommit, /^[a-f0-9]{40}$/u);
    checkEvidence(packet);
    return [prior];
  }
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
  checkEvidence(packet);
  return receipts;
}
function checkEvidence(packet) {
  for (const key of required)
    assert.match(
      packet.evidence[key],
      /^https:\/\/github\.com\/0disoft\/mcp-security-proxy\/actions\/runs\/[1-9]\d*$/u,
      key
    );
}
if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  assert.equal(git("status", "--porcelain"), "", "Use a clean checkout and an external review packet");
  const head = git("rev-parse", "HEAD");
  const packet = JSON.parse(readFileSync(process.argv[2], "utf8"));
  const [before, after] = review(packet, head, (version) =>
    JSON.parse(
      git(
        "show",
        "HEAD:docs/ops/publications/" + version + (version === "1.9.0" ? ".recovery.json" : ".publication.json")
      )
    )
  );
  if (after) {
    git("merge-base", "--is-ancestor", before.releaseCommit, after.releaseCommit);
    git("merge-base", "--is-ancestor", after.releaseCommit, head);
  } else {
    assert.equal(JSON.parse(git("show", "HEAD:packages/cli/package.json")).version, packet.releaseVersion);
    assert.ok(
      git("show", "HEAD:docs/ops/stable-review.md").includes("Single release exception for " + packet.releaseVersion)
    );
    git("merge-base", "--is-ancestor", before.releaseCommit, head);
  }
  console.log("Packet structure verified. Maintainer evidence review required.");
}
