# Agent Plugins installable demo

Status: installable self-contained demo, not a general production proxy preset.

This directory implements the Agent Plugins 1.0.0 `plugin.json` and `mcp.json` shape. It packages a
deny-by-default policy and a fixed, side-effect-free MCP server so the compatibility artifact can be
installed and run without an MCP Security Proxy repository checkout.

## Install

Copy this directory to the location accepted by an Agent Plugins-compatible host, then install the
pinned runtime dependency inside the copied directory:

```sh
npm ci --omit=dev --ignore-scripts
```

The host expands `${PLUGIN_ROOT}` to this directory and `${PLUGIN_DATA}` to its writable per-plugin
data directory. The proxy code, policy, and demo upstream resolve under `${PLUGIN_ROOT}`; the
redacted audit log is written only under `${PLUGIN_DATA}`.

## Boundary

The included `demo_status` tool returns a fixed string and does not read arguments, files,
environment variables, or the network. The policy denies every other tool by default. This proves
portable packaging and proxy mediation; it is not a production policy for an arbitrary upstream MCP
server.

Agent Plugins 1.0.0 standardizes packaging and discovery. It does not define marketplace
acceptance, host permissions, dependency installation, or runtime lifecycle. A real deployment must
choose its upstream server and policy, then validate those choices independently.

`pnpm run compatibility` checks the tracked package shape. The repository's
`external-compatibility` validation retrieves the official schemas, validates both manifests live,
installs a clean copy from its lock file, and exercises MCP initialization, tool discovery, the
allowed call, and the `${PLUGIN_DATA}` audit destination.

## Lifecycle and host responsibilities

Demo version: `0.2.0-alpha.5`. This is the canonical lifecycle policy for this directory.
0disoft maintains a demo-only fixture for Agent Plugins schemas 1.0.0, Node.js 24 and
the exact published CLI pinned here. No specific host, marketplace or production deployment
is supported. The demo is excluded from the five-package release set. Do not use
an unpublished CLI, a workspace link or a floating version.

For each refresh, review the published receipt and dependency changes, synchronize both
manifests, this version line, CLI dependency and lockfile together. Run compatibility
and external-compatibility from a clean copy before advertising it. If the CLI is
withdrawn, schema support ends or a required check fails, stop distributing the demo
until revalidated. Retire it by removing registration through the host, stopping the
child and retaining or deleting the audit directory according to local policy.

The host must resolve both placeholders to absolute paths before launch. Refuse missing
or unexpanded values, a missing runtime or policy, and an absent or unwritable data
directory. Never substitute the current directory. If an offline clean install cannot
verify all locked packages, stop before launch. Never start the bundled server directly
as a fallback. On audit failure stop the session. Report only the failure category,
without payloads, environment values or paths. Close stdin on shutdown and wait for
exit before removing the copy. The host owns these preconditions and process supervision.
The compatibility run exercises clean installation, the live exchange, audit destination
and normal shutdown. It does not certify host permission enforcement.
