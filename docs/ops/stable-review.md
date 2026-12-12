# 1.0.0 review gate

The default verdict is blocked. For the exact clean candidate commit run
`pnpm check`, then `node scripts/check-stable-review.mjs <evidence.json>` with
a separate review packet. Neither command may tag or publish. A passing packet
opens maintainer review only. 0disoft verifies every link and owns the final decision.
Retain immutable run IDs, commit, five tarball digests, rollback package set,
reviewer and signed publication provenance with the release record. Never attach
private reports, raw payloads or credentials.

## Single release exception for 1.9.0

The owner explicitly approved 1.9.0 as a stable release without two previously
published betas. The only exception is the beta history requirement. Use the
completed 0.2.0-alpha.5 receipt for the rollback baseline. Require the installed
consumer replay and v1 to v2 migration, full candidate checks and hosted platform
evidence. No beta history is claimed. This exception expires with the first
publication of 1.9.0 and does not change the normal review for later versions.

## Single release exception for 1.9.1

The owner separately approved waiving only the two-beta history for 1.9.1.
Use the verified 1.9.0 recovery record and tag for rollback and installed replay.
All other checks remain required. This exception expires at publication of 1.9.1.

## Packet

Supply targetCommit (full HEAD SHA), priorVersion (published beta), and evidence
(an object mapping each key below to a successful GitHub Actions run URL for
this repository on that SHA). Record cycle with deprecatedIn and migratedIn
(distinct published beta versions in that order), plus migrationNote (tracked
guide path). Both must have completed receipts. Attach a consumer replay using
both published versions to the migration run. Alpha-only replay does not qualify.

| Key | Compatibility, migration and review requirements |
| --- | --- |
| packages | All five root exports and four v1 schemas from public-api.md. Require api-report, schema-contract, package-surface and no unreviewed major differences. |
| decisions | Decision codes, default denials, redaction and audit schemas. Replay old and new policy fixtures. Any weaker result blocks review. |
| cli | Replay command, JSON stdout, stderr and exit-code fixtures against installed tarballs. Preserve stdout framing. |
| migration | Prove at least one actual deprecated beta interface still works through one subsequent beta. Exercise its replacement and rollback. Retain old fixtures through 1.x. |
| approval | Test the public one-shot hook, identity isolation, timeouts and aborts. No bundled host UX. |
| reload | Retain the previous valid snapshot, abort stale approvals and preserve the audit destination. Verify optional ops flags independently. |
| platforms | CI Node 24.11.1 on ubuntu-latest and windows-latest. Require managed and abrupt tree cleanup. Deliberate process escape requires separate supervision. |
| external | Reproduce exactly the three client/server/version rows in fixtures/compatibility/manifest.json over stdio. No extra SDK or remote claims. |
| security | Require private intake drill, named triage owner, clean secret and artifact checks, and zero unresolved critical/high boundary findings. Only publish an aggregate verdict. |
| rollback | Reinstall the verified prior package set and policy, then repeat onboarding. Verify registry integrity and provenance against the receipt. |
| check | Full validation including compatibility, external-compatibility, migration-check, release-readiness and repository-hygiene. Skips block approval. |

For any failure keep the prior version available and stop promotion. The maintainer
checks the producer, exact SHA, job results and artifacts behind each URL. The local
checker validates packet structure, ancestry and the recorded release sequence,
not external attestations. Record review outside the candidate tree. Host-specific
examples, Agent Plugin, direct config writes, HTTP, marketplaces, hosted services
and OS sandboxing are excluded. For 1.x keep deprecated APIs through the major
line, publish migration instructions before removal, and repeat this review after
any candidate change.
