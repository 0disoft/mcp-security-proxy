# ADR 0015 — Keep registration host-owned (#8)

Decision: defer direct writes. The concrete task is repeatable registration of a local stdio
server with nested proxy arguments and removal without disturbing other servers. The isolated
[Codex](../ops/codex-config-compatibility-evidence.md) and [Gemini](../ops/gemini-config-compatibility-evidence.md)
runs already prove the add path. Neither establishes a need for a second writer.

| Surface | Owner and verified version | What the proxy may produce |
| --- | --- | --- |
| Codex user config.toml | Codex CLI 0.144.4 | codex-cli-json argv for native registration |
| Gemini project .gemini/settings.json | Gemini CLI 0.50.0 | gemini-cli-json argv for project registration |
| Other stdio clients | Host or user, version unknown | portable stdio-json descriptor only |

The proxy does not open, parse, lock, create or replace these files. Missing, malformed,
read-only or concurrently modified files therefore stay untouched, including comments and
credentials. Before running generated argv, use the native client to check its version and
existing names. Leave an identical entry alone. Stop on a conflict or an unknown version.
Use host-native review, backup, removal and restore. There is no proxy uninstall receipt
or claim that host commands preserve formatting or implement atomic rollback.

Reopen for one identified host/version only if a reproducible registration need survives
the descriptor and native command routes. Require a synthetic round trip preserving unrelated
entries and formatting, an exact-path preview, ownership receipts, concurrency checks under
a host-supported lock, atomic replacement and backup restore. Exercise duplicate apply,
interrupted writes, external edits and removal of unchanged owned entries only.
