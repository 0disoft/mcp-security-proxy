# 0018 Local operator workflows

Status: Implemented for development

The CLI may opt into a local POSIX terminal helper. Each prompt runs in a separate
Node process with a private IPC channel, an empty environment and the controlling
terminal as stdio. MCP input and output must be pipes. Only a projected prompt and
request identity cross IPC. The operator must trust and control this terminal. Do
not enable it where other processes can inject keystrokes or impersonate prompts.

Prompts serialize and share the runtime's per-call deadline including queue time.
Keyboard input requires an explicit one-shot phrase with the displayed request prefix.
The parent requires a successful exit and matching full approvalId. Enter, dismissal,
missing terminal, abort, timeout and stale identity fail closed. No decision is saved.
Keyboard-only text includes labels and a time estimate. Screen reader, native host
and Windows acceptance remain unverified. The library still owns the final checks
for policy revision, discovery identity and audit-before-forward.

Audit queries project known fields from bounded JSONL records. Rotation requires
explicit size and retention settings. Operators own trusted directories, one writer
per file, backup and restoration. Keep audit, operations and configuration separate.
Disable the new options to roll back. Archives remain on disk. See the CLI contract
and observability guide for recovery.

After building, run `python3 scripts/smoke-terminal-approval.py` from the checkout on Linux.
It uses a temporary pseudo-terminal and fixture upstream to exercise allow once, stale input,
cancel, default denial and timeout, then reads the audit summary.
