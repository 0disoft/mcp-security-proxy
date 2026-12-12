# MCP Security Proxy

Control which tools an AI agent can discover and call on local MCP servers. The proxy filters
`tools/list`, checks each `tools/call` against your policy, and writes redacted decisions to a
local JSON Lines audit log.

**[v1.9.0](https://github.com/0disoft/mcp-security-proxy/releases/tag/v1.9.0)** ·
[CLI reference](docs/cli/command-contract.md) · [Migration guide](docs/library/migration-guide.md) ·
[Library API](docs/library/public-api.md) · [Apache-2.0](LICENSE)

```text
MCP host  <-- stdio -->  MCP Security Proxy  <-- stdio -->  local MCP server
                          | reads policy
                          | writes audit.jsonl
```

A file copy illustrates why the arguments matter. A policy can allow reading the source,
require approval to write the destination, and deny the entire call if approval is unavailable.
[Try this decision offline](#replay-a-file-copy).

## Quick Start

Use **Node.js 24 or newer**. These shell examples use a POSIX shell. For Windows, see the
[PowerShell instructions](packages/cli/README.md#quick-start).

### 1. Install and verify

```sh
npm install --global @0disoft/mcp-security-proxy-cli@1.9.0
cli="$(npm root --global)/@0disoft/mcp-security-proxy-cli/dist/main.js"
node "$cli" --version --json
```

The CLI reports `1.9.0` and lists the supported schemas. Keep the same shell for the examples.
On systems where npm links the executable with a symlink, the 1.9.0 command can exit silently.
Calling the JavaScript entry point directly also works in host registrations.

### 2. Start with all tools denied

Run in a writable directory with an unused `policy.json` path.

```sh
node "$cli" init --output policy.json --profile local
node "$cli" check-policy --policy policy.json --json
node "$cli" doctor --policy policy.json --profile local
```

Expect `"ok":true` from validation and `WARN no_tools_allowed` from diagnostics. The new v2
profile has no discovery entries or permission rules. No upstream server has started.

### 3. Connect a filesystem server

For a reproducible read-only demo, follow the
[filesystem setup](packages/cli/README.md#quick-start). Save its **separate v1 policy** with
the `secured-filesystem` profile. Replace the sample paths with absolute paths on your machine.

> npm marks the date-based filesystem server below as deprecated. This pin reproduces the
> tested demo. For ongoing use, choose a maintained server version and verify its tool
> descriptors against your policy before connecting it.

```sh
npm install --global @0disoft/mcp-security-proxy-cli@1.9.0 @modelcontextprotocol/server-filesystem@2026.7.4
```

The example allows only `read_text_file` under the configured root. Preview the registration
with `config-snippet` before changing Codex or Gemini settings. Where the guide uses
`mcp-security-proxy`, substitute `node "$cli"` on POSIX. For a host that accepts a command and
arguments separately, use `node` as the command and the **absolute path** to `main.js` as the
first argument. Register the proxy in place of the direct server connection.

## Replay a file copy

From the root of a checkout of this repository, use the installed CLI with the
[example policy](fixtures/policies/roles-v2.json) and [captured request](fixtures/mcp/copy-case-v2.json).
This evaluates the request without starting a server or copying files.

```sh
node "$cli" eval-call --policy fixtures/policies/roles-v2.json \
  --profile local --input fixtures/mcp/copy-case-v2.json --approval-hook --json
```

| Run | Source read | Destination write | Overall `decision.action` |
| --- | --- | --- | --- |
| With `--approval-hook` | Allowed | Requires approval | `approval_required` |
| Without `--approval-hook` | Allowed | Requires approval | `deny` |

The flag simulates an available reviewer. It does not grant approval. Both runs can return
`"ok":true` because the evaluation succeeded. Use `decision.action` to check the outcome.

## Common workflows

| Goal | Where to start |
| --- | --- |
| Review tool changes before trusting a new server version | [Snapshot, diff and verify tool descriptors](docs/cli/README.md#review-a-servers-tools) |
| Catch broader permissions before deploying a policy | [Compare v2 policies with replay cases](docs/cli/README.md#compare-v2-policies-offline) |
| Check expected decisions in CI | [Verify a policy or fleet offline](docs/cli/README.md#verify-a-policy-or-fleet-offline) |
| Apply policy changes during a session | [Gate reloads with verification cases](docs/cli/command-contract.md#verified-policy-changes-in-18) |
| Investigate a call across rotated logs | [Trace an invocation and its completion](docs/cli/command-contract.md#invocation-trace-17) |
| Share rules across independent server connections | [Configure a local fleet](docs/cli/README.md#manage-independent-local-servers) |

## Security boundary

- **Local stdio only.** Only messages routed through the proxy are checked. A host with a
  second, direct connection can still call the server independently.
- **Process isolation is separate.** The proxy is not an OS sandbox. Network checks inspect
  arguments. [Lexical path checks](docs/adr/0006-lexical-path-policy-boundary.md) cannot
  prevent symlink or junction escapes. Use OS controls to restrict the server process.
- **Tool classification is heuristic.** Review descriptors and grant explicit permissions.
  A tool schema cannot prove what the server will do.
- **Audit data stays local.** The generated profile excludes raw arguments and full paths.
  See [data flow and privacy](docs/architecture/06-data-flow-and-privacy.md) and
  [private vulnerability reporting](SECURITY.md).

## Embed or contribute

All five packages were published to npm with provenance. See the
[1.9.0 verification record](docs/ops/publications/1.9.0.recovery.json).

| Package | Use it for |
| --- | --- |
| [cli](packages/cli/README.md) | Run the proxy and inspect policies from a terminal |
| [contracts](packages/contracts/README.md) | Share policy, decision and audit types |
| [core](packages/core/README.md) | Evaluate policies and redact data without I/O |
| [mcp-adapter](packages/mcp-adapter/README.md) | Interpret MCP calls and JSON-RPC envelopes |
| [runtime](packages/proxy-runtime/README.md) | Embed stdio sessions and manage upstream processes |

See [development setup](DEVELOPMENT.md), [architecture](ARCHITECTURE.md),
[host compatibility](docs/ops/ci.md#host-lifecycle-evidence) and [contributing](CONTRIBUTING.md).
