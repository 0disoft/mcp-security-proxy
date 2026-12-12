import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { describe, expect, it, vi } from "vitest";
import { createDenyByDefaultPolicy, type PolicyDocument } from "@0disoft/mcp-security-proxy-contracts";
import { createProxySession, type ApprovalRequest } from "./session.js";

const repoRoot = resolve(import.meta.dirname, "../../..");

describe("proxy runtime session", () => {
  it("correlates a sanitized response only after exact pending request matching", () => {
    const session = createProxySession({ policy: readPolicy(), profileId: "local" });
    const request = session.handleClientLine(
      JSON.stringify({ jsonrpc: "2.0", id: "private-request-id", method: "ping", trace: "removed" })
    );
    const response = session.handleServerLine(
      JSON.stringify({ jsonrpc: "2.0", id: "private-request-id", result: {}, trace: "removed" })
    );

    const requestCorrelation = request.auditEvents[0]?.correlation;
    const responseCorrelation = response.auditEvents[0]?.correlation;
    expect(requestCorrelation).toMatchObject({
      correlationVersion: "msp.audit-correlation.v2",
      direction: "client_to_upstream",
      jsonRpcIdType: "string",
      method: "ping",
      discoveryGeneration: 0
    });
    expect(responseCorrelation).toMatchObject({
      direction: "upstream_to_client",
      jsonRpcIdType: "string",
      matchedRequestMethod: "ping",
      discoveryGeneration: 0
    });
    expect(responseCorrelation?.sessionId).toBe(requestCorrelation?.sessionId);
    expect(responseCorrelation?.transportEventId).toBe(requestCorrelation?.transportEventId);
    expect(responseCorrelation?.jsonRpcIdHash).toBe(requestCorrelation?.jsonRpcIdHash);
    expect(responseCorrelation?.sequence).toBeGreaterThan(requestCorrelation?.sequence ?? 0);
    expect(responseCorrelation?.pendingAgeMs).toBeGreaterThanOrEqual(0);
    expect(JSON.stringify([...request.auditEvents, ...response.auditEvents])).not.toContain("private-request-id");
    expect(responseCorrelation?.jsonRpcIdHash).toMatch(/^[a-f0-9]{64}$/);
  });

  it("does not guess request correlation for unmatched responses", () => {
    const session = createProxySession({ policy: readPolicy(), profileId: "local" });
    const result = session.handleServerLine(JSON.stringify({ jsonrpc: "2.0", id: 7, result: {} }));

    expect(result.auditEvents[0]?.correlation).toMatchObject({
      direction: "upstream_to_client",
      jsonRpcIdType: "number",
      discoveryGeneration: 0
    });
    expect(result.auditEvents[0]?.correlation?.matchedRequestMethod).toBeUndefined();
  });

  it("records the accepted discovery generation on later tool-call decisions", () => {
    const session = createProxySession({ policy: readPolicy(), profileId: "local" });
    primeToolDiscovery(session);

    const result = session.handleClientLine(
      JSON.stringify({
        jsonrpc: "2.0",
        id: "generation-call",
        method: "tools/call",
        params: { name: "run_command", arguments: {} }
      })
    );

    expect(result.auditEvents[0]?.correlation).toMatchObject({
      method: "tools/call",
      discoveryGeneration: 1
    });
  });

  it("rejects client messages with invalid JSON-RPC id types", () => {
    const session = createProxySession({
      policy: readPolicy(),
      profileId: "local"
    });

    const result = session.handleClientLine(
      JSON.stringify({
        jsonrpc: "2.0",
        id: { nested: 1 },
        method: "tools/list"
      })
    );

    expect(result.forwardLine).toBeUndefined();
    expect(JSON.parse(result.responseLine ?? "{}")).toMatchObject({
      jsonrpc: "2.0",
      id: null,
      error: {
        code: -32600,
        data: {
          decision: {
            action: "deny",
            evidence: [
              {
                code: "jsonrpc.invalid",
                reason: "JSON-RPC id must be a string, safe integer number, null, or absent"
              }
            ]
          }
        }
      }
    });
    expect(result.auditEvents).toHaveLength(1);
    expect(result.auditEvents[0]).toMatchObject({
      kind: "error",
      decision: {
        action: "deny",
        evidence: [{ code: "jsonrpc.invalid" }]
      }
    });
  });

  it("rejects client messages with unsafe numeric JSON-RPC ids", () => {
    const session = createProxySession({
      policy: readPolicy(),
      profileId: "local"
    });

    const result = session.handleClientLine(
      JSON.stringify({
        jsonrpc: "2.0",
        id: Number.MAX_SAFE_INTEGER + 1,
        method: "ping"
      })
    );

    expect(result.forwardLine).toBeUndefined();
    expect(JSON.parse(result.responseLine ?? "{}")).toMatchObject({
      jsonrpc: "2.0",
      id: null,
      error: {
        code: -32600,
        data: {
          decision: {
            action: "deny",
            evidence: [
              {
                code: "jsonrpc.invalid",
                reason: "JSON-RPC id must be a string, safe integer number, null, or absent"
              }
            ]
          }
        }
      }
    });
    expect(result.auditEvents).toHaveLength(1);
    expect(result.auditEvents[0]).toMatchObject({
      kind: "error",
      decision: {
        action: "deny",
        evidence: [{ code: "jsonrpc.invalid" }]
      }
    });
  });

  it("rejects client messages with fractional numeric JSON-RPC ids", () => {
    const session = createProxySession({
      policy: readPolicy(),
      profileId: "local"
    });

    const result = session.handleClientLine(
      JSON.stringify({
        jsonrpc: "2.0",
        id: 1.5,
        method: "ping"
      })
    );

    expect(result.forwardLine).toBeUndefined();
    expect(JSON.parse(result.responseLine ?? "{}")).toMatchObject({
      jsonrpc: "2.0",
      id: null,
      error: {
        code: -32600,
        data: {
          decision: {
            action: "deny",
            evidence: [
              {
                code: "jsonrpc.invalid",
                reason: "JSON-RPC id must be a string, safe integer number, null, or absent"
              }
            ]
          }
        }
      }
    });
  });

  it("rejects client messages with invalid JSON-RPC method types", () => {
    const session = createProxySession({
      policy: readPolicy(),
      profileId: "local"
    });

    const result = session.handleClientLine(
      JSON.stringify({
        jsonrpc: "2.0",
        id: 1,
        method: 7
      })
    );

    expect(result.forwardLine).toBeUndefined();
    expect(JSON.parse(result.responseLine ?? "{}")).toMatchObject({
      jsonrpc: "2.0",
      id: null,
      error: {
        code: -32600,
        data: {
          decision: {
            action: "deny",
            evidence: [{ code: "jsonrpc.invalid", reason: "JSON-RPC method must be a string when present" }]
          }
        }
      }
    });
    expect(result.auditEvents).toHaveLength(1);
    expect(result.auditEvents[0]).toMatchObject({
      kind: "error",
      decision: {
        action: "deny",
        evidence: [{ code: "jsonrpc.invalid" }]
      }
    });
  });

  it("drops upstream server messages with invalid JSON-RPC envelope fields", () => {
    const session = createProxySession({
      policy: readPolicy(),
      profileId: "local"
    });

    const result = session.handleServerLine(
      JSON.stringify({
        jsonrpc: "2.0",
        id: [1],
        result: {
          tools: [{ name: "read_file" }]
        }
      })
    );

    expect(result.forwardLine).toBeUndefined();
    expect(result.responseLine).toBeUndefined();
    expect(result.auditEvents).toHaveLength(1);
    expect(result.auditEvents[0]).toMatchObject({
      kind: "error",
      decision: {
        action: "deny",
        evidence: [
          { code: "jsonrpc.invalid", reason: "JSON-RPC id must be a string, safe integer number, null, or absent" }
        ]
      }
    });
  });

  it("drops upstream responses with unsafe numeric JSON-RPC ids before pending correlation", () => {
    const session = createProxySession({
      policy: readPolicy(),
      profileId: "local"
    });
    session.handleClientLine(
      JSON.stringify({
        jsonrpc: "2.0",
        id: Number.MAX_SAFE_INTEGER,
        method: "ping"
      })
    );

    const result = session.handleServerLine(
      JSON.stringify({
        jsonrpc: "2.0",
        id: Number.MAX_SAFE_INTEGER + 1,
        result: {
          marker: "RAW_UNSAFE_NUMERIC_ID_RESULT_MARKER"
        }
      })
    );

    expect(result.forwardLine).toBeUndefined();
    expect(result.responseLine).toBeUndefined();
    expect(JSON.stringify(result.auditEvents)).not.toContain("RAW_UNSAFE_NUMERIC_ID_RESULT_MARKER");
    expect(result.auditEvents).toHaveLength(1);
    expect(result.auditEvents[0]).toMatchObject({
      kind: "error",
      decision: {
        action: "deny",
        evidence: [
          {
            code: "jsonrpc.invalid",
            reason: "JSON-RPC id must be a string, safe integer number, null, or absent"
          }
        ]
      }
    });

    const matchingSafeResponse = session.handleServerLine(
      JSON.stringify({
        jsonrpc: "2.0",
        id: Number.MAX_SAFE_INTEGER,
        result: {}
      })
    );
    expect(JSON.parse(matchingSafeResponse.forwardLine ?? "{}")).toEqual({
      jsonrpc: "2.0",
      id: Number.MAX_SAFE_INTEGER,
      result: {}
    });
  });

  it("drops upstream responses that include both result and error", () => {
    const session = createProxySession({
      policy: readPolicy(),
      profileId: "local"
    });

    session.handleClientLine(
      JSON.stringify({
        jsonrpc: "2.0",
        id: "tools-both",
        method: "tools/list"
      })
    );

    const result = session.handleServerLine(
      JSON.stringify({
        jsonrpc: "2.0",
        id: "tools-both",
        result: readJsonFixture("fixtures/mcp/tools-list-basic.json"),
        error: {
          code: -32000,
          message: "RAW_RESPONSE_ERROR_MARKER"
        }
      })
    );

    expect(result.forwardLine).toBeUndefined();
    expect(result.responseLine).toBeUndefined();
    expect(JSON.stringify(result.auditEvents)).not.toContain("RAW_RESPONSE_ERROR_MARKER");
    expect(result.auditEvents).toHaveLength(1);
    expect(result.auditEvents[0]).toMatchObject({
      kind: "error",
      decision: {
        action: "deny",
        evidence: [{ code: "jsonrpc.invalid", reason: "JSON-RPC response must include exactly one of result or error" }]
      }
    });

    const call = session.handleClientLine(
      JSON.stringify({
        jsonrpc: "2.0",
        id: "call-after-invalid-response",
        method: "tools/call",
        params: {
          name: "read_file",
          arguments: {
            path: "workspace/public/readme.md"
          }
        }
      })
    );

    expect(call.forwardLine).toBeUndefined();
    expect(JSON.parse(call.responseLine ?? "{}")).toMatchObject({
      id: "call-after-invalid-response",
      error: {
        data: {
          decision: {
            action: "deny",
            evidence: [{ code: "tool.not_visible", reason: "tool was not visible in filtered discovery" }]
          }
        }
      }
    });
  });

  it("drops upstream responses that include neither result nor error", () => {
    const session = createProxySession({
      policy: readPolicy(),
      profileId: "local"
    });

    const result = session.handleServerLine(
      JSON.stringify({
        jsonrpc: "2.0",
        id: "empty-response"
      })
    );

    expect(result.forwardLine).toBeUndefined();
    expect(result.responseLine).toBeUndefined();
    expect(result.auditEvents).toHaveLength(1);
    expect(result.auditEvents[0]).toMatchObject({
      kind: "error",
      decision: {
        action: "deny",
        evidence: [{ code: "jsonrpc.invalid", reason: "JSON-RPC response must include exactly one of result or error" }]
      }
    });
  });

  it("drops valid upstream responses that do not match a pending client request", () => {
    const session = createProxySession({
      policy: readPolicy(),
      profileId: "local"
    });

    const result = session.handleServerLine(
      JSON.stringify({
        jsonrpc: "2.0",
        id: "unmatched-response",
        result: {
          marker: "RAW_UNMATCHED_RESULT_MARKER"
        }
      })
    );

    expect(result.forwardLine).toBeUndefined();
    expect(result.responseLine).toBeUndefined();
    expect(JSON.stringify(result.auditEvents)).not.toContain("RAW_UNMATCHED_RESULT_MARKER");
    expect(result.auditEvents).toHaveLength(1);
    expect(result.auditEvents[0]).toMatchObject({
      kind: "error",
      decision: {
        action: "deny",
        evidence: [
          {
            code: "jsonrpc.unmatched_response",
            reason: "upstream JSON-RPC response did not match a pending client request"
          }
        ]
      }
    });
  });

  it("drops client responses that do not match a pending upstream server request", () => {
    const session = createProxySession({
      policy: readPolicy(),
      profileId: "local"
    });

    const result = session.handleClientLine(
      JSON.stringify({
        jsonrpc: "2.0",
        id: "unmatched-client-response",
        result: {
          marker: "RAW_CLIENT_RESPONSE_MARKER"
        }
      })
    );

    expect(result.forwardLine).toBeUndefined();
    expect(result.responseLine).toBeUndefined();
    expect(JSON.stringify(result.auditEvents)).not.toContain("RAW_CLIENT_RESPONSE_MARKER");
    expect(result.auditEvents).toHaveLength(1);
    expect(result.auditEvents[0]).toMatchObject({
      kind: "error",
      decision: {
        action: "deny",
        evidence: [
          {
            code: "jsonrpc.unmatched_response",
            reason: "client JSON-RPC response did not match a pending upstream server request"
          }
        ]
      }
    });
  });

  it("drops unmatched upstream error responses after redacting sensitive error fields", () => {
    const session = createProxySession({
      policy: readPolicy(),
      profileId: "local"
    });

    const result = session.handleServerLine(
      JSON.stringify({
        jsonrpc: "2.0",
        id: "unmatched-error",
        error: {
          code: -32000,
          message: "failed at workspace/hidden/secret.txt",
          data: {
            marker: "RAW_UNMATCHED_ERROR_DATA_MARKER"
          }
        }
      })
    );

    expect(result.forwardLine).toBeUndefined();
    expect(result.responseLine).toBeUndefined();
    expect(JSON.stringify(result.auditEvents)).not.toContain("workspace/hidden/secret.txt");
    expect(JSON.stringify(result.auditEvents)).not.toContain("RAW_UNMATCHED_ERROR_DATA_MARKER");
    expect(result.auditEvents).toHaveLength(2);
    expect(result.auditEvents[0]).toMatchObject({
      kind: "error",
      redaction: {
        applied: true,
        counts: {
          jsonrpc_error_data: 1,
          jsonrpc_error_message: 1
        }
      }
    });
    expect(result.auditEvents[1]).toMatchObject({
      kind: "error",
      decision: {
        action: "deny",
        evidence: [{ code: "jsonrpc.unmatched_response" }]
      }
    });
  });

  it("denies duplicate pending client request ids without overwriting the original request", () => {
    const session = createProxySession({
      policy: readPolicy(),
      profileId: "local"
    });

    const first = session.handleClientLine(
      JSON.stringify({
        jsonrpc: "2.0",
        id: "duplicate-client-id",
        method: "tools/list"
      })
    );
    expect(first.forwardLine).toBeTruthy();

    const duplicate = session.handleClientLine(
      JSON.stringify({
        jsonrpc: "2.0",
        id: "duplicate-client-id",
        method: "ping"
      })
    );

    expect(duplicate.forwardLine).toBeUndefined();
    expect(JSON.parse(duplicate.responseLine ?? "{}")).toMatchObject({
      jsonrpc: "2.0",
      id: "duplicate-client-id",
      error: {
        code: -32001,
        message: "MCP request denied by proxy protocol state",
        data: {
          decision: {
            action: "deny",
            evidence: [
              {
                code: "jsonrpc.invalid",
                method: "ping",
                reason: "client JSON-RPC request id already has a pending upstream response"
              }
            ]
          }
        }
      }
    });
    expect(duplicate.auditEvents[0]).toMatchObject({
      kind: "error",
      decision: {
        action: "deny",
        evidence: [{ code: "jsonrpc.invalid", method: "ping" }]
      }
    });

    const originalResponse = session.handleServerLine(
      JSON.stringify({
        jsonrpc: "2.0",
        id: "duplicate-client-id",
        result: readJsonFixture("fixtures/mcp/tools-list-basic.json")
      })
    );

    expect(JSON.parse(originalResponse.forwardLine ?? "{}")).toMatchObject({
      id: "duplicate-client-id",
      result: {
        tools: [{ name: "read_file" }]
      }
    });
  });

  it("denies new client requests when the pending client request limit is reached", () => {
    const session = createProxySession({
      policy: readPolicy(),
      profileId: "local",
      maxPendingRequests: 1
    });

    const first = session.handleClientLine(
      JSON.stringify({
        jsonrpc: "2.0",
        id: "pending-client-1",
        method: "tools/list"
      })
    );
    expect(first.forwardLine).toBeTruthy();

    const second = session.handleClientLine(
      JSON.stringify({
        jsonrpc: "2.0",
        id: "pending-client-2",
        method: "ping"
      })
    );

    expect(second.forwardLine).toBeUndefined();
    expect(JSON.parse(second.responseLine ?? "{}")).toMatchObject({
      jsonrpc: "2.0",
      id: "pending-client-2",
      error: {
        code: -32001,
        message: "MCP request denied by proxy protocol state",
        data: {
          decision: {
            action: "deny",
            evidence: [
              {
                code: "jsonrpc.invalid",
                method: "ping",
                reason: "client pending request limit exceeded"
              }
            ]
          }
        }
      }
    });
    expect(second.auditEvents[0]).toMatchObject({
      kind: "error",
      decision: {
        action: "deny",
        evidence: [{ code: "jsonrpc.invalid", method: "ping" }]
      }
    });
  });

  it("denies concurrent tool discovery requests without replacing the pending discovery response", () => {
    const session = createProxySession({
      policy: readPolicy(),
      profileId: "local"
    });

    const first = session.handleClientLine(
      JSON.stringify({
        jsonrpc: "2.0",
        id: "discovery-concurrent-1",
        method: "tools/list"
      })
    );
    expect(first.forwardLine).toBeTruthy();

    const second = session.handleClientLine(
      JSON.stringify({
        jsonrpc: "2.0",
        id: "discovery-concurrent-2",
        method: "tools/list"
      })
    );

    expect(second.forwardLine).toBeUndefined();
    expect(JSON.parse(second.responseLine ?? "{}")).toMatchObject({
      jsonrpc: "2.0",
      id: "discovery-concurrent-2",
      error: {
        code: -32001,
        message: "MCP request denied by proxy protocol state",
        data: {
          decision: {
            action: "deny",
            evidence: [
              {
                code: "jsonrpc.invalid",
                method: "tools/list",
                reason: "tools/list discovery request already has a pending upstream response"
              }
            ]
          }
        }
      }
    });
    expect(second.auditEvents[0]).toMatchObject({
      kind: "error",
      decision: {
        action: "deny",
        evidence: [{ code: "jsonrpc.invalid", method: "tools/list" }]
      }
    });

    const originalResponse = session.handleServerLine(
      JSON.stringify({
        jsonrpc: "2.0",
        id: "discovery-concurrent-1",
        result: readJsonFixture("fixtures/mcp/tools-list-basic.json")
      })
    );
    expect(JSON.parse(originalResponse.forwardLine ?? "{}")).toMatchObject({
      id: "discovery-concurrent-1",
      result: {
        tools: [{ name: "read_file" }]
      }
    });
  });

  it("expires pending client requests before response correlation and permits id reuse", () => {
    vi.useFakeTimers();
    try {
      vi.setSystemTime(new Date("2026-01-01T00:00:00.000Z"));
      const session = createProxySession({
        policy: readPolicy(),
        profileId: "local",
        pendingRequestTtlMs: 1
      });

      const first = session.handleClientLine(
        JSON.stringify({
          jsonrpc: "2.0",
          id: "expires-client-id",
          method: "ping"
        })
      );
      expect(first.forwardLine).toBeTruthy();
      vi.advanceTimersByTime(1);

      const lateResponse = session.handleServerLine(
        JSON.stringify({
          jsonrpc: "2.0",
          id: "expires-client-id",
          result: {}
        })
      );
      expect(lateResponse.forwardLine).toBeUndefined();
      expect(lateResponse.responseLine).toBeUndefined();
      expect(lateResponse.auditEvents).toContainEqual(
        expect.objectContaining({
          decision: expect.objectContaining({
            evidence: [expect.objectContaining({ code: "jsonrpc.unmatched_response" })]
          })
        })
      );

      const reused = session.handleClientLine(
        JSON.stringify({
          jsonrpc: "2.0",
          id: "expires-client-id",
          method: "ping"
        })
      );
      expect(reused.forwardLine).toBeTruthy();
      expect(reused.responseLine).toBeUndefined();
    } finally {
      vi.useRealTimers();
    }
  });

  it("removes non-standard client JSON-RPC request envelope fields before forwarding non-tool requests", () => {
    const session = createProxySession({
      policy: readPolicy(),
      profileId: "local"
    });

    const result = session.handleClientLine(
      JSON.stringify({
        jsonrpc: "2.0",
        id: "ping-with-envelope-extra",
        method: "ping",
        trace: "RAW_CLIENT_REQUEST_ENVELOPE_TRACE_MARKER"
      })
    );

    expect(JSON.parse(result.forwardLine ?? "{}")).toEqual({
      jsonrpc: "2.0",
      method: "ping",
      id: "ping-with-envelope-extra"
    });
    expect(result.responseLine).toBeUndefined();
    expect(result.forwardLine).not.toContain("RAW_CLIENT_REQUEST_ENVELOPE_TRACE_MARKER");
    expect(JSON.stringify(result.auditEvents)).not.toContain("RAW_CLIENT_REQUEST_ENVELOPE_TRACE_MARKER");
    expect(result.auditEvents).toHaveLength(1);
    expect(result.auditEvents[0]).toMatchObject({
      kind: "error",
      decision: {
        action: "deny",
        evidence: [
          {
            code: "jsonrpc.request_extra_fields_redacted",
            reason: "client JSON-RPC request extra fields removed before forwarding"
          }
        ]
      },
      redaction: {
        applied: true,
        counts: {
          jsonrpc_request_extra_fields: 1
        }
      }
    });
  });

  it("drops upstream error responses with invalid error object fields", () => {
    const session = createProxySession({
      policy: readPolicy(),
      profileId: "local"
    });

    const result = session.handleServerLine(
      JSON.stringify({
        jsonrpc: "2.0",
        id: "invalid-error-fields",
        error: {
          code: "not-a-number",
          message: "RAW_INVALID_ERROR_MESSAGE_MARKER"
        }
      })
    );

    expect(result.forwardLine).toBeUndefined();
    expect(result.responseLine).toBeUndefined();
    expect(JSON.stringify(result.auditEvents)).not.toContain("RAW_INVALID_ERROR_MESSAGE_MARKER");
    expect(result.auditEvents).toHaveLength(1);
    expect(result.auditEvents[0]).toMatchObject({
      kind: "error",
      decision: {
        action: "deny",
        evidence: [{ code: "jsonrpc.invalid", reason: "JSON-RPC error must include numeric code and string message" }]
      }
    });
  });

  it("drops upstream error responses whose error member is not an object", () => {
    const session = createProxySession({
      policy: readPolicy(),
      profileId: "local"
    });

    const result = session.handleServerLine(
      JSON.stringify({
        jsonrpc: "2.0",
        id: "invalid-error-member",
        error: "RAW_INVALID_ERROR_MEMBER_MARKER"
      })
    );

    expect(result.forwardLine).toBeUndefined();
    expect(result.responseLine).toBeUndefined();
    expect(JSON.stringify(result.auditEvents)).not.toContain("RAW_INVALID_ERROR_MEMBER_MARKER");
    expect(result.auditEvents).toHaveLength(1);
    expect(result.auditEvents[0]).toMatchObject({
      kind: "error",
      decision: {
        action: "deny",
        evidence: [{ code: "jsonrpc.invalid", reason: "JSON-RPC error must include numeric code and string message" }]
      }
    });
  });

  it("removes upstream JSON-RPC error data before forwarding", () => {
    const session = createProxySession({
      policy: readPolicy(),
      profileId: "local"
    });
    session.handleClientLine(
      JSON.stringify({
        jsonrpc: "2.0",
        id: "error-with-data",
        method: "ping"
      })
    );

    const result = session.handleServerLine(
      JSON.stringify({
        jsonrpc: "2.0",
        id: "error-with-data",
        error: {
          code: -32000,
          message: "upstream failure",
          data: {
            marker: "RAW_ERROR_DATA_MARKER",
            path: "workspace/private/secret.txt"
          }
        }
      })
    );

    const forwarded = JSON.parse(result.forwardLine ?? "{}") as {
      readonly error?: { readonly code?: number; readonly message?: string; readonly data?: unknown };
    };
    expect(forwarded).toMatchObject({
      jsonrpc: "2.0",
      id: "error-with-data",
      error: {
        code: -32000,
        message: "upstream failure"
      }
    });
    expect(forwarded.error?.data).toBeUndefined();
    expect(result.responseLine).toBeUndefined();
    expect(JSON.stringify(result.auditEvents)).not.toContain("RAW_ERROR_DATA_MARKER");
    expect(JSON.stringify(result.auditEvents)).not.toContain("workspace/private/secret.txt");
    expect(result.auditEvents).toHaveLength(1);
    expect(result.auditEvents[0]).toMatchObject({
      kind: "error",
      decision: {
        action: "deny",
        evidence: [
          {
            code: "jsonrpc.upstream_error_data_redacted",
            reason: "upstream JSON-RPC error data removed before forwarding"
          }
        ]
      },
      redaction: {
        applied: true,
        counts: {
          jsonrpc_error_data: 1
        }
      }
    });
  });

  it("removes non-standard upstream JSON-RPC error fields before forwarding", () => {
    const session = createProxySession({
      policy: readPolicy(),
      profileId: "local"
    });
    session.handleClientLine(
      JSON.stringify({
        jsonrpc: "2.0",
        id: "error-with-extra-fields",
        method: "ping"
      })
    );

    const result = session.handleServerLine(
      JSON.stringify({
        jsonrpc: "2.0",
        id: "error-with-extra-fields",
        error: {
          code: -32000,
          message: "upstream failure",
          stack: "RAW_ERROR_STACK_MARKER at workspace/private/secret.txt",
          details: {
            marker: "RAW_ERROR_DETAILS_MARKER"
          }
        }
      })
    );

    expect(JSON.parse(result.forwardLine ?? "{}")).toEqual({
      jsonrpc: "2.0",
      id: "error-with-extra-fields",
      error: {
        code: -32000,
        message: "upstream failure"
      }
    });
    expect(result.responseLine).toBeUndefined();
    expect(result.forwardLine).not.toContain("RAW_ERROR_STACK_MARKER");
    expect(result.forwardLine).not.toContain("workspace/private/secret.txt");
    expect(result.forwardLine).not.toContain("RAW_ERROR_DETAILS_MARKER");
    expect(JSON.stringify(result.auditEvents)).not.toContain("RAW_ERROR_STACK_MARKER");
    expect(JSON.stringify(result.auditEvents)).not.toContain("workspace/private/secret.txt");
    expect(JSON.stringify(result.auditEvents)).not.toContain("RAW_ERROR_DETAILS_MARKER");
    expect(result.auditEvents).toHaveLength(1);
    expect(result.auditEvents[0]).toMatchObject({
      kind: "error",
      decision: {
        action: "deny",
        evidence: [
          {
            code: "jsonrpc.upstream_error_redacted",
            reason: "upstream JSON-RPC error extra fields removed before forwarding"
          }
        ]
      },
      redaction: {
        applied: true,
        counts: {
          jsonrpc_error_extra_fields: 2
        }
      }
    });
  });

  it("removes non-standard upstream JSON-RPC response envelope fields before forwarding success responses", () => {
    const session = createProxySession({
      policy: readPolicy(),
      profileId: "local"
    });
    session.handleClientLine(
      JSON.stringify({
        jsonrpc: "2.0",
        id: "success-with-envelope-extra",
        method: "ping"
      })
    );

    const result = session.handleServerLine(
      JSON.stringify({
        jsonrpc: "2.0",
        id: "success-with-envelope-extra",
        result: {},
        trace: "RAW_RESPONSE_ENVELOPE_TRACE_MARKER",
        debug: {
          marker: "RAW_RESPONSE_ENVELOPE_DEBUG_MARKER"
        }
      })
    );

    expect(JSON.parse(result.forwardLine ?? "{}")).toEqual({
      jsonrpc: "2.0",
      id: "success-with-envelope-extra",
      result: {}
    });
    expect(result.responseLine).toBeUndefined();
    expect(result.forwardLine).not.toContain("RAW_RESPONSE_ENVELOPE_TRACE_MARKER");
    expect(result.forwardLine).not.toContain("RAW_RESPONSE_ENVELOPE_DEBUG_MARKER");
    expect(JSON.stringify(result.auditEvents)).not.toContain("RAW_RESPONSE_ENVELOPE_TRACE_MARKER");
    expect(JSON.stringify(result.auditEvents)).not.toContain("RAW_RESPONSE_ENVELOPE_DEBUG_MARKER");
    expect(result.auditEvents).toHaveLength(1);
    expect(result.auditEvents[0]).toMatchObject({
      kind: "error",
      decision: {
        action: "deny",
        evidence: [
          {
            code: "jsonrpc.response_extra_fields_redacted",
            reason: "upstream JSON-RPC response extra fields removed before forwarding"
          }
        ]
      },
      redaction: {
        applied: true,
        counts: {
          jsonrpc_response_extra_fields: 2
        }
      }
    });
  });

  it("removes non-standard upstream JSON-RPC response envelope fields before forwarding error responses", () => {
    const session = createProxySession({
      policy: readPolicy(),
      profileId: "local"
    });
    session.handleClientLine(
      JSON.stringify({
        jsonrpc: "2.0",
        id: "error-with-envelope-extra",
        method: "ping"
      })
    );

    const result = session.handleServerLine(
      JSON.stringify({
        jsonrpc: "2.0",
        id: "error-with-envelope-extra",
        error: {
          code: -32000,
          message: "upstream failure"
        },
        trace: {
          marker: "RAW_ERROR_RESPONSE_ENVELOPE_TRACE_MARKER"
        }
      })
    );

    expect(JSON.parse(result.forwardLine ?? "{}")).toEqual({
      jsonrpc: "2.0",
      id: "error-with-envelope-extra",
      error: {
        code: -32000,
        message: "upstream failure"
      }
    });
    expect(result.responseLine).toBeUndefined();
    expect(result.forwardLine).not.toContain("RAW_ERROR_RESPONSE_ENVELOPE_TRACE_MARKER");
    expect(JSON.stringify(result.auditEvents)).not.toContain("RAW_ERROR_RESPONSE_ENVELOPE_TRACE_MARKER");
    expect(result.auditEvents).toHaveLength(1);
    expect(result.auditEvents[0]).toMatchObject({
      kind: "error",
      decision: {
        action: "deny",
        evidence: [
          {
            code: "jsonrpc.response_extra_fields_redacted",
            reason: "upstream JSON-RPC response extra fields removed before forwarding"
          }
        ]
      },
      redaction: {
        applied: true,
        counts: {
          jsonrpc_response_extra_fields: 1
        }
      }
    });
  });

  it("forwards benign upstream JSON-RPC error messages unchanged", () => {
    const session = createProxySession({
      policy: readPolicy(),
      profileId: "local"
    });
    session.handleClientLine(
      JSON.stringify({
        jsonrpc: "2.0",
        id: "benign-error-message",
        method: "ping"
      })
    );
    const line = JSON.stringify({
      jsonrpc: "2.0",
      id: "benign-error-message",
      error: {
        code: -32000,
        message: "upstream failure"
      }
    });

    const result = session.handleServerLine(line);

    expect(result.forwardLine).toBe(line);
    expect(result.responseLine).toBeUndefined();
    expect(result.auditEvents).toHaveLength(0);
  });

  it("redacts upstream JSON-RPC error messages that look path-sensitive", () => {
    const session = createProxySession({
      policy: readPolicy(),
      profileId: "local"
    });
    session.handleClientLine(
      JSON.stringify({
        jsonrpc: "2.0",
        id: "path-error-message",
        method: "ping"
      })
    );

    const result = session.handleServerLine(
      JSON.stringify({
        jsonrpc: "2.0",
        id: "path-error-message",
        error: {
          code: -32000,
          message: "failed to read workspace/hidden/secret.txt"
        }
      })
    );

    const forwarded = JSON.parse(result.forwardLine ?? "{}") as {
      readonly error?: { readonly code?: number; readonly message?: string; readonly data?: unknown };
    };
    expect(forwarded).toMatchObject({
      jsonrpc: "2.0",
      id: "path-error-message",
      error: {
        code: -32000,
        message: "upstream error message redacted"
      }
    });
    expect(forwarded.error?.data).toBeUndefined();
    expect(result.responseLine).toBeUndefined();
    expect(result.forwardLine).not.toContain("workspace/hidden/secret.txt");
    expect(JSON.stringify(result.auditEvents)).not.toContain("workspace/hidden/secret.txt");
    expect(result.auditEvents).toHaveLength(1);
    expect(result.auditEvents[0]).toMatchObject({
      kind: "error",
      decision: {
        action: "deny",
        evidence: [
          {
            code: "jsonrpc.upstream_error_message_redacted",
            reason: "upstream JSON-RPC error message redacted before forwarding"
          }
        ]
      },
      redaction: {
        applied: true,
        counts: {
          jsonrpc_error_message: 1
        }
      }
    });
  });

  it("redacts upstream JSON-RPC error messages that look secret-sensitive", () => {
    const session = createProxySession({
      policy: readPolicy(),
      profileId: "local"
    });
    session.handleClientLine(
      JSON.stringify({
        jsonrpc: "2.0",
        id: "marker-error-message",
        method: "ping"
      })
    );

    const result = session.handleServerLine(
      JSON.stringify({
        jsonrpc: "2.0",
        id: "marker-error-message",
        error: {
          code: -32000,
          message: "upstream leaked REDACT_ME_ERROR_VALUE_123"
        }
      })
    );

    const forwarded = JSON.parse(result.forwardLine ?? "{}") as {
      readonly error?: { readonly code?: number; readonly message?: string };
    };
    expect(forwarded.error?.message).toBe("upstream error message redacted");
    expect(result.forwardLine).not.toContain("REDACT_ME_ERROR_VALUE_123");
    expect(JSON.stringify(result.auditEvents)).not.toContain("REDACT_ME_ERROR_VALUE_123");
    expect(result.auditEvents[0]).toMatchObject({
      kind: "error",
      redaction: {
        applied: true,
        counts: {
          jsonrpc_error_message: 1
        }
      }
    });
  });

  it("redacts upstream JSON-RPC error messages that contain common token shapes", () => {
    const session = createProxySession({
      policy: readPolicy(),
      profileId: "local"
    });
    session.handleClientLine(
      JSON.stringify({
        jsonrpc: "2.0",
        id: "token-error-message",
        method: "ping"
      })
    );
    const openAiPrefix = "sk";

    const result = session.handleServerLine(
      JSON.stringify({
        jsonrpc: "2.0",
        id: "token-error-message",
        error: {
          code: -32000,
          message: `failed with ${openAiPrefix}-abcdefghijklmnopqrstuvwxyz and Bearer abcdefghijklmnop`
        }
      })
    );

    const forwarded = JSON.parse(result.forwardLine ?? "{}") as {
      readonly error?: { readonly code?: number; readonly message?: string };
    };
    expect(forwarded.error?.message).toBe("upstream error message redacted");
    expect(result.forwardLine).not.toContain(`${openAiPrefix}-abcdefghijklmnopqrstuvwxyz`);
    expect(result.forwardLine).not.toContain("Bearer abcdefghijklmnop");
    expect(JSON.stringify(result.auditEvents)).not.toContain(`${openAiPrefix}-abcdefghijklmnopqrstuvwxyz`);
    expect(JSON.stringify(result.auditEvents)).not.toContain("Bearer abcdefghijklmnop");
    expect(result.auditEvents[0]).toMatchObject({
      kind: "error",
      redaction: {
        applied: true,
        counts: {
          jsonrpc_error_message: 1
        }
      }
    });
  });

  it("uses default redaction for upstream errors when the policy omits a redaction block", () => {
    const session = createProxySession({
      policy: createDenyByDefaultPolicy("local"),
      profileId: "local"
    });
    session.handleClientLine(
      JSON.stringify({
        jsonrpc: "2.0",
        id: "default-redaction-error-message",
        method: "ping"
      })
    );

    const result = session.handleServerLine(
      JSON.stringify({
        jsonrpc: "2.0",
        id: "default-redaction-error-message",
        error: {
          code: -32000,
          message: "upstream leaked REDACT_ME_DEFAULT_POLICY_VALUE"
        }
      })
    );

    expect(result.forwardLine).toBeTruthy();
    expect(result.forwardLine).not.toContain("REDACT_ME_DEFAULT_POLICY_VALUE");
    expect(JSON.stringify(result.auditEvents)).not.toContain("REDACT_ME_DEFAULT_POLICY_VALUE");
    expect(JSON.parse(result.forwardLine ?? "{}")).toMatchObject({
      error: {
        code: -32000,
        message: "upstream error message redacted"
      }
    });
  });

  it("redacts both upstream JSON-RPC error data and sensitive messages", () => {
    const session = createProxySession({
      policy: readPolicy(),
      profileId: "local"
    });
    session.handleClientLine(
      JSON.stringify({
        jsonrpc: "2.0",
        id: "error-with-data-and-sensitive-message",
        method: "ping"
      })
    );

    const result = session.handleServerLine(
      JSON.stringify({
        jsonrpc: "2.0",
        id: "error-with-data-and-sensitive-message",
        error: {
          code: -32000,
          message: "failed at workspace/hidden/secret.txt",
          data: {
            marker: "RAW_ERROR_DATA_AND_MESSAGE_MARKER"
          }
        }
      })
    );

    const forwarded = JSON.parse(result.forwardLine ?? "{}") as {
      readonly error?: { readonly code?: number; readonly message?: string; readonly data?: unknown };
    };
    expect(forwarded).toMatchObject({
      jsonrpc: "2.0",
      id: "error-with-data-and-sensitive-message",
      error: {
        code: -32000,
        message: "upstream error message redacted"
      }
    });
    expect(forwarded.error?.data).toBeUndefined();
    expect(result.forwardLine).not.toContain("workspace/hidden/secret.txt");
    expect(JSON.stringify(result.auditEvents)).not.toContain("workspace/hidden/secret.txt");
    expect(JSON.stringify(result.auditEvents)).not.toContain("RAW_ERROR_DATA_AND_MESSAGE_MARKER");
    expect(result.auditEvents).toHaveLength(1);
    expect(result.auditEvents[0]).toMatchObject({
      kind: "error",
      decision: {
        action: "deny",
        evidence: [
          {
            code: "jsonrpc.upstream_error_redacted",
            reason: "upstream JSON-RPC error data removed and message redacted before forwarding"
          }
        ]
      },
      redaction: {
        applied: true,
        counts: {
          jsonrpc_error_data: 1,
          jsonrpc_error_message: 1
        }
      }
    });
  });

  it("removes error data from failed tool discovery responses and clears visible tools", () => {
    const session = createProxySession({
      policy: readPolicy(),
      profileId: "local"
    });
    primeToolDiscovery(session);

    session.handleClientLine(
      JSON.stringify({
        jsonrpc: "2.0",
        id: "tools-error",
        method: "tools/list"
      })
    );
    const result = session.handleServerLine(
      JSON.stringify({
        jsonrpc: "2.0",
        id: "tools-error",
        error: {
          code: -32001,
          message: "tool discovery failed",
          data: {
            marker: "RAW_DISCOVERY_ERROR_DATA_MARKER"
          }
        }
      })
    );

    const forwarded = JSON.parse(result.forwardLine ?? "{}") as {
      readonly error?: { readonly code?: number; readonly message?: string; readonly data?: unknown };
    };
    expect(forwarded).toMatchObject({
      id: "tools-error",
      error: {
        code: -32001,
        message: "tool discovery failed"
      }
    });
    expect(forwarded.error?.data).toBeUndefined();
    expect(JSON.stringify(result.auditEvents)).not.toContain("RAW_DISCOVERY_ERROR_DATA_MARKER");
    expect(result.auditEvents).toHaveLength(1);
    expect(result.auditEvents[0]).toMatchObject({
      kind: "error",
      redaction: {
        applied: true,
        counts: {
          jsonrpc_error_data: 1
        }
      }
    });

    const call = session.handleClientLine(
      JSON.stringify({
        jsonrpc: "2.0",
        id: "call-after-discovery-error",
        method: "tools/call",
        params: {
          name: "read_file",
          arguments: {
            path: "workspace/public/readme.md"
          }
        }
      })
    );

    expect(call.forwardLine).toBeUndefined();
    expect(JSON.parse(call.responseLine ?? "{}")).toMatchObject({
      id: "call-after-discovery-error",
      error: {
        data: {
          decision: {
            action: "deny",
            evidence: [{ code: "tool.not_visible", reason: "tool was not visible in filtered discovery" }]
          }
        }
      }
    });
  });

  it("rejects client requests that include response fields", () => {
    const session = createProxySession({
      policy: readPolicy(),
      profileId: "local"
    });

    const result = session.handleClientLine(
      JSON.stringify({
        jsonrpc: "2.0",
        id: "request-with-result",
        method: "tools/list",
        result: {}
      })
    );

    expect(result.forwardLine).toBeUndefined();
    expect(JSON.parse(result.responseLine ?? "{}")).toMatchObject({
      jsonrpc: "2.0",
      id: null,
      error: {
        code: -32600,
        data: {
          decision: {
            action: "deny",
            evidence: [
              { code: "jsonrpc.invalid", reason: "JSON-RPC request or notification must not include result or error" }
            ]
          }
        }
      }
    });
    expect(result.auditEvents).toHaveLength(1);
  });

  it("denies request-style client methods sent without a JSON-RPC id", () => {
    const session = createProxySession({
      policy: readPolicy(),
      profileId: "local"
    });

    const result = session.handleClientLine(
      JSON.stringify({
        jsonrpc: "2.0",
        method: "tools/list",
        params: {
          debug: "RAW_IDLESS_DISCOVERY_MARKER"
        }
      })
    );

    expect(result.forwardLine).toBeUndefined();
    expect(JSON.parse(result.responseLine ?? "{}")).toMatchObject({
      jsonrpc: "2.0",
      id: null,
      error: {
        code: -32600,
        data: {
          decision: {
            action: "deny",
            evidence: [
              { code: "jsonrpc.invalid", method: "tools/list", reason: "MCP request method must include a JSON-RPC id" }
            ]
          }
        }
      }
    });
    expect(JSON.stringify(result.auditEvents)).not.toContain("RAW_IDLESS_DISCOVERY_MARKER");
    expect(result.auditEvents).toHaveLength(1);
    expect(result.auditEvents[0]).toMatchObject({
      kind: "error",
      method: "tools/list",
      decision: {
        evidence: [{ code: "jsonrpc.invalid", method: "tools/list" }]
      }
    });
  });

  it("forwards initialized notifications only when they do not carry a JSON-RPC id", () => {
    const session = createProxySession({
      policy: readPolicy(),
      profileId: "local"
    });

    const notificationLine = JSON.stringify({
      jsonrpc: "2.0",
      method: "notifications/initialized"
    });
    const allowed = session.handleClientLine(notificationLine);

    expect(allowed.forwardLine).toBe(notificationLine);
    expect(allowed.responseLine).toBeUndefined();
    expect(allowed.auditEvents).toHaveLength(0);

    const denied = session.handleClientLine(
      JSON.stringify({
        jsonrpc: "2.0",
        id: "initialized-with-id",
        method: "notifications/initialized"
      })
    );

    expect(denied.forwardLine).toBeUndefined();
    expect(JSON.parse(denied.responseLine ?? "{}")).toMatchObject({
      jsonrpc: "2.0",
      id: "initialized-with-id",
      error: {
        code: -32600,
        data: {
          decision: {
            action: "deny",
            evidence: [
              {
                code: "jsonrpc.invalid",
                method: "notifications/initialized",
                reason: "MCP notification method must not include a JSON-RPC id"
              }
            ]
          }
        }
      }
    });
    expect(denied.auditEvents[0]).toMatchObject({
      kind: "error",
      method: "notifications/initialized",
      decision: {
        evidence: [{ code: "jsonrpc.invalid", method: "notifications/initialized" }]
      }
    });
  });

  it("rejects client messages that exceed the configured frame byte limit", () => {
    const session = createProxySession({
      policy: readPolicy(),
      profileId: "local",
      maxFrameBytes: 32
    });

    const result = session.handleClientLine(
      JSON.stringify({
        jsonrpc: "2.0",
        id: "too-large",
        method: "ping"
      })
    );

    expect(result.forwardLine).toBeUndefined();
    expect(JSON.parse(result.responseLine ?? "{}")).toMatchObject({
      jsonrpc: "2.0",
      id: null,
      error: {
        code: -32600,
        data: {
          decision: {
            action: "deny",
            evidence: [{ code: "jsonrpc.frame_too_large" }]
          }
        }
      }
    });
    expect(result.auditEvents[0]).toMatchObject({
      kind: "error",
      decision: {
        evidence: [{ code: "jsonrpc.frame_too_large" }]
      }
    });
  });

  it("drops upstream messages that exceed the configured JSON depth limit", () => {
    const session = createProxySession({
      policy: readPolicy(),
      profileId: "local",
      maxJsonDepth: 3
    });

    const result = session.handleServerLine(
      JSON.stringify({
        jsonrpc: "2.0",
        id: "too-deep",
        result: {
          nested: {
            value: true
          }
        }
      })
    );

    expect(result.forwardLine).toBeUndefined();
    expect(result.responseLine).toBeUndefined();
    expect(result.auditEvents).toHaveLength(1);
    expect(result.auditEvents[0]).toMatchObject({
      kind: "error",
      decision: {
        evidence: [{ code: "jsonrpc.too_deep" }]
      }
    });
  });

  it("denies unsupported upstream server requests before response correlation", () => {
    const session = createProxySession({
      policy: readPolicy(),
      profileId: "local"
    });

    session.handleClientLine(
      JSON.stringify({
        jsonrpc: "2.0",
        id: "same-id",
        method: "tools/list"
      })
    );

    const result = session.handleServerLine(
      JSON.stringify({
        jsonrpc: "2.0",
        id: "same-id",
        method: "sampling/createMessage",
        params: {
          messages: []
        }
      })
    );

    expect(result.forwardLine).toBeUndefined();
    expect(JSON.parse(result.responseLine ?? "{}")).toMatchObject({
      jsonrpc: "2.0",
      id: "same-id",
      error: {
        code: -32001,
        data: {
          decision: {
            action: "deny",
            evidence: [{ method: "sampling/createMessage" }]
          }
        }
      }
    });
    expect(result.auditEvents).toHaveLength(1);
    expect(result.auditEvents[0]).toMatchObject({
      kind: "method-denied",
      method: "sampling/createMessage",
      decision: { action: "deny" }
    });

    const discovery = session.handleServerLine(
      JSON.stringify({
        jsonrpc: "2.0",
        id: "same-id",
        result: readJsonFixture("fixtures/mcp/tools-list-basic.json")
      })
    );

    expect(JSON.parse(discovery.forwardLine ?? "{}")).toMatchObject({
      id: "same-id",
      result: {
        tools: [
          {
            name: "read_file"
          }
        ]
      }
    });
  });

  it("denies client-only methods when they are initiated by the upstream server", () => {
    const session = createProxySession({
      policy: readPolicy(),
      profileId: "local"
    });

    const result = session.handleServerLine(
      JSON.stringify({
        jsonrpc: "2.0",
        id: "server-call",
        method: "tools/call",
        params: {
          name: "read_file",
          arguments: {
            path: "workspace/public/readme.md"
          }
        }
      })
    );

    expect(result.forwardLine).toBeUndefined();
    expect(JSON.parse(result.responseLine ?? "{}")).toMatchObject({
      jsonrpc: "2.0",
      id: "server-call",
      error: {
        code: -32001,
        data: {
          decision: {
            action: "deny",
            evidence: [{ method: "tools/call", reason: "MCP method is not allowed from upstream server" }]
          }
        }
      }
    });
    expect(result.auditEvents).toHaveLength(1);
    expect(result.auditEvents[0]).toMatchObject({
      kind: "method-denied",
      method: "tools/call",
      decision: { action: "deny" }
    });
  });

  it("forwards upstream server ping requests when the method policy allows ping", () => {
    const session = createProxySession({
      policy: readPolicy(),
      profileId: "local"
    });
    const line = JSON.stringify({
      jsonrpc: "2.0",
      id: "server-ping",
      method: "ping"
    });

    const result = session.handleServerLine(line);

    expect(result.forwardLine).toBe(line);
    expect(result.responseLine).toBeUndefined();
    expect(result.auditEvents).toHaveLength(0);
  });

  it("removes non-standard upstream server JSON-RPC request envelope fields before forwarding ping requests", () => {
    const session = createProxySession({
      policy: readPolicy(),
      profileId: "local"
    });

    const result = session.handleServerLine(
      JSON.stringify({
        jsonrpc: "2.0",
        id: "server-ping-request-extra",
        method: "ping",
        trace: "RAW_SERVER_REQUEST_ENVELOPE_TRACE_MARKER"
      })
    );

    expect(JSON.parse(result.forwardLine ?? "{}")).toEqual({
      jsonrpc: "2.0",
      method: "ping",
      id: "server-ping-request-extra"
    });
    expect(result.responseLine).toBeUndefined();
    expect(result.forwardLine).not.toContain("RAW_SERVER_REQUEST_ENVELOPE_TRACE_MARKER");
    expect(JSON.stringify(result.auditEvents)).not.toContain("RAW_SERVER_REQUEST_ENVELOPE_TRACE_MARKER");
    expect(result.auditEvents).toHaveLength(1);
    expect(result.auditEvents[0]).toMatchObject({
      kind: "error",
      decision: {
        action: "deny",
        evidence: [
          {
            code: "jsonrpc.request_extra_fields_redacted",
            reason: "upstream JSON-RPC request extra fields removed before forwarding"
          }
        ]
      },
      redaction: {
        applied: true,
        counts: {
          jsonrpc_request_extra_fields: 1
        }
      }
    });
  });

  it("denies upstream server ping notifications without a JSON-RPC id", () => {
    const session = createProxySession({
      policy: readPolicy(),
      profileId: "local"
    });

    const result = session.handleServerLine(
      JSON.stringify({
        jsonrpc: "2.0",
        method: "ping"
      })
    );

    expect(result.forwardLine).toBeUndefined();
    expect(result.responseLine).toBeUndefined();
    expect(result.auditEvents).toHaveLength(1);
    expect(result.auditEvents[0]).toMatchObject({
      kind: "method-denied",
      method: "ping",
      decision: {
        action: "deny",
        evidence: [{ code: "jsonrpc.invalid", method: "ping", reason: "server-origin ping must include a JSON-RPC id" }]
      }
    });
  });

  it("forwards client responses only after a matching upstream server ping request", () => {
    const session = createProxySession({
      policy: readPolicy(),
      profileId: "local"
    });
    const pingLine = JSON.stringify({
      jsonrpc: "2.0",
      id: "server-ping-match",
      method: "ping"
    });
    const responseLine = JSON.stringify({
      jsonrpc: "2.0",
      id: "server-ping-match",
      result: {}
    });

    expect(session.handleServerLine(pingLine).forwardLine).toBe(pingLine);

    const result = session.handleClientLine(responseLine);

    expect(result.forwardLine).toBe(responseLine);
    expect(result.responseLine).toBeUndefined();
    expect(result.auditEvents).toHaveLength(0);
  });

  it("preserves JSON-RPC id type when matching server-origin ping responses", () => {
    const session = createProxySession({
      policy: readPolicy(),
      profileId: "local"
    });
    const pingLine = JSON.stringify({
      jsonrpc: "2.0",
      id: "1",
      method: "ping"
    });
    const numericIdResponse = JSON.stringify({
      jsonrpc: "2.0",
      id: 1,
      result: {}
    });
    const stringIdResponse = JSON.stringify({
      jsonrpc: "2.0",
      id: "1",
      result: {}
    });

    expect(session.handleServerLine(pingLine).forwardLine).toBe(pingLine);

    const mismatched = session.handleClientLine(numericIdResponse);

    expect(mismatched.forwardLine).toBeUndefined();
    expect(mismatched.responseLine).toBeUndefined();
    expect(mismatched.auditEvents).toContainEqual(
      expect.objectContaining({
        decision: expect.objectContaining({
          evidence: [expect.objectContaining({ code: "jsonrpc.unmatched_response" })]
        })
      })
    );

    const matched = session.handleClientLine(stringIdResponse);

    expect(matched.forwardLine).toBe(stringIdResponse);
    expect(matched.responseLine).toBeUndefined();
    expect(matched.auditEvents).toHaveLength(0);
  });

  it("removes non-standard client JSON-RPC response envelope fields before forwarding server-origin ping responses", () => {
    const session = createProxySession({
      policy: readPolicy(),
      profileId: "local"
    });
    const pingLine = JSON.stringify({
      jsonrpc: "2.0",
      id: "server-ping-envelope-extra",
      method: "ping"
    });

    expect(session.handleServerLine(pingLine).forwardLine).toBe(pingLine);

    const result = session.handleClientLine(
      JSON.stringify({
        jsonrpc: "2.0",
        id: "server-ping-envelope-extra",
        result: {},
        trace: "RAW_CLIENT_RESPONSE_ENVELOPE_TRACE_MARKER"
      })
    );

    expect(JSON.parse(result.forwardLine ?? "{}")).toEqual({
      jsonrpc: "2.0",
      id: "server-ping-envelope-extra",
      result: {}
    });
    expect(result.responseLine).toBeUndefined();
    expect(result.forwardLine).not.toContain("RAW_CLIENT_RESPONSE_ENVELOPE_TRACE_MARKER");
    expect(JSON.stringify(result.auditEvents)).not.toContain("RAW_CLIENT_RESPONSE_ENVELOPE_TRACE_MARKER");
    expect(result.auditEvents).toHaveLength(1);
    expect(result.auditEvents[0]).toMatchObject({
      kind: "error",
      decision: {
        action: "deny",
        evidence: [
          {
            code: "jsonrpc.response_extra_fields_redacted",
            reason: "client JSON-RPC response extra fields removed before forwarding"
          }
        ]
      },
      redaction: {
        applied: true,
        counts: {
          jsonrpc_response_extra_fields: 1
        }
      }
    });
  });

  it("drops client ping responses that carry payload data", () => {
    const session = createProxySession({
      policy: readPolicy(),
      profileId: "local"
    });
    const pingLine = JSON.stringify({
      jsonrpc: "2.0",
      id: "server-ping-payload-response",
      method: "ping"
    });

    expect(session.handleServerLine(pingLine).forwardLine).toBe(pingLine);

    const result = session.handleClientLine(
      JSON.stringify({
        jsonrpc: "2.0",
        id: "server-ping-payload-response",
        result: {
          marker: "RAW_CLIENT_PING_RESPONSE_MARKER"
        }
      })
    );

    expect(result.forwardLine).toBeUndefined();
    expect(result.responseLine).toBeUndefined();
    expect(JSON.stringify(result.auditEvents)).not.toContain("RAW_CLIENT_PING_RESPONSE_MARKER");
    expect(result.auditEvents).toHaveLength(1);
    expect(result.auditEvents[0]).toMatchObject({
      kind: "error",
      decision: {
        action: "deny",
        evidence: [
          {
            code: "jsonrpc.invalid",
            method: "ping",
            reason: "client response to server-origin ping must be an empty result"
          }
        ]
      }
    });
  });

  it("drops client ping error responses without forwarding raw error details", () => {
    const session = createProxySession({
      policy: readPolicy(),
      profileId: "local"
    });
    const pingLine = JSON.stringify({
      jsonrpc: "2.0",
      id: "server-ping-error-response",
      method: "ping"
    });

    expect(session.handleServerLine(pingLine).forwardLine).toBe(pingLine);

    const result = session.handleClientLine(
      JSON.stringify({
        jsonrpc: "2.0",
        id: "server-ping-error-response",
        error: {
          code: -32000,
          message: "RAW_CLIENT_PING_ERROR_MARKER"
        }
      })
    );

    expect(result.forwardLine).toBeUndefined();
    expect(result.responseLine).toBeUndefined();
    expect(JSON.stringify(result.auditEvents)).not.toContain("RAW_CLIENT_PING_ERROR_MARKER");
    expect(result.auditEvents).toHaveLength(1);
    expect(result.auditEvents[0]).toMatchObject({
      kind: "error",
      decision: {
        action: "deny",
        evidence: [{ code: "jsonrpc.invalid", method: "ping" }]
      }
    });
  });

  it("denies duplicate pending upstream server request ids without overwriting the original request", () => {
    const session = createProxySession({
      policy: readPolicy(),
      profileId: "local"
    });
    const firstPing = JSON.stringify({
      jsonrpc: "2.0",
      id: "duplicate-server-id",
      method: "ping"
    });

    expect(session.handleServerLine(firstPing).forwardLine).toBe(firstPing);

    const duplicate = session.handleServerLine(
      JSON.stringify({
        jsonrpc: "2.0",
        id: "duplicate-server-id",
        method: "ping"
      })
    );

    expect(duplicate.forwardLine).toBeUndefined();
    expect(JSON.parse(duplicate.responseLine ?? "{}")).toMatchObject({
      jsonrpc: "2.0",
      id: "duplicate-server-id",
      error: {
        code: -32001,
        message: "MCP request denied by proxy protocol state",
        data: {
          decision: {
            action: "deny",
            evidence: [
              {
                code: "jsonrpc.invalid",
                method: "ping",
                reason: "upstream server JSON-RPC request id already has a pending client response"
              }
            ]
          }
        }
      }
    });
    expect(duplicate.auditEvents[0]).toMatchObject({
      kind: "error",
      method: "ping",
      decision: {
        action: "deny",
        evidence: [{ code: "jsonrpc.invalid", method: "ping" }]
      }
    });

    const originalResponse = JSON.stringify({
      jsonrpc: "2.0",
      id: "duplicate-server-id",
      result: {}
    });

    expect(session.handleClientLine(originalResponse).forwardLine).toBe(originalResponse);
  });

  it("forwards upstream server ping requests with empty params only", () => {
    const session = createProxySession({
      policy: readPolicy(),
      profileId: "local"
    });
    const line = JSON.stringify({
      jsonrpc: "2.0",
      id: "server-ping-empty",
      method: "ping",
      params: {}
    });

    const result = session.handleServerLine(line);

    expect(result.forwardLine).toBe(line);
    expect(result.responseLine).toBeUndefined();
    expect(result.auditEvents).toHaveLength(0);
  });

  it("denies upstream server ping requests that carry params", () => {
    const session = createProxySession({
      policy: readPolicy(),
      profileId: "local"
    });

    const result = session.handleServerLine(
      JSON.stringify({
        jsonrpc: "2.0",
        id: "server-ping-payload",
        method: "ping",
        params: {
          marker: "RAW_PING_PAYLOAD_MARKER"
        }
      })
    );

    expect(result.forwardLine).toBeUndefined();
    expect(JSON.parse(result.responseLine ?? "{}")).toMatchObject({
      jsonrpc: "2.0",
      id: "server-ping-payload",
      error: {
        code: -32001,
        data: {
          decision: {
            action: "deny",
            evidence: [
              {
                code: "method.server_origin_ping_params",
                method: "ping",
                reason: "server-origin ping must not carry params"
              }
            ]
          }
        }
      }
    });
    expect(JSON.stringify(result.auditEvents)).not.toContain("RAW_PING_PAYLOAD_MARKER");
    expect(result.auditEvents).toHaveLength(1);
    expect(result.auditEvents[0]).toMatchObject({
      kind: "method-denied",
      method: "ping",
      decision: {
        action: "deny",
        evidence: [{ code: "method.server_origin_ping_params", method: "ping" }]
      }
    });
  });

  it("denies new upstream server-origin requests when their pending limit is reached", () => {
    const session = createProxySession({
      policy: readPolicy(),
      profileId: "local",
      maxPendingRequests: 1
    });

    const first = session.handleServerLine(
      JSON.stringify({
        jsonrpc: "2.0",
        id: "pending-upstream-1",
        method: "ping"
      })
    );
    expect(first.forwardLine).toBeTruthy();

    const second = session.handleServerLine(
      JSON.stringify({
        jsonrpc: "2.0",
        id: "pending-upstream-2",
        method: "ping"
      })
    );

    expect(second.forwardLine).toBeUndefined();
    expect(JSON.parse(second.responseLine ?? "{}")).toMatchObject({
      jsonrpc: "2.0",
      id: "pending-upstream-2",
      error: {
        code: -32001,
        message: "MCP request denied by proxy protocol state",
        data: {
          decision: {
            action: "deny",
            evidence: [
              {
                code: "jsonrpc.invalid",
                method: "ping",
                reason: "upstream pending request limit exceeded"
              }
            ]
          }
        }
      }
    });
    expect(second.auditEvents[0]).toMatchObject({
      kind: "error",
      decision: {
        action: "deny",
        evidence: [{ code: "jsonrpc.invalid", method: "ping" }]
      }
    });
  });

  it("denies upstream server ping requests with non-object params", () => {
    const session = createProxySession({
      policy: readPolicy(),
      profileId: "local"
    });

    const result = session.handleServerLine(
      JSON.stringify({
        jsonrpc: "2.0",
        id: "server-ping-array",
        method: "ping",
        params: []
      })
    );

    expect(result.forwardLine).toBeUndefined();
    expect(JSON.parse(result.responseLine ?? "{}")).toMatchObject({
      jsonrpc: "2.0",
      id: "server-ping-array",
      error: {
        code: -32001,
        data: {
          decision: {
            action: "deny",
            evidence: [
              {
                code: "method.server_origin_ping_params",
                method: "ping",
                reason: "server-origin ping must not carry params"
              }
            ]
          }
        }
      }
    });
    expect(result.auditEvents).toHaveLength(1);
    expect(result.auditEvents[0]).toMatchObject({
      kind: "method-denied",
      method: "ping",
      decision: {
        action: "deny",
        evidence: [{ code: "method.server_origin_ping_params", method: "ping" }]
      }
    });
  });

  it("denies unsupported client methods without forwarding upstream", () => {
    const session = createProxySession({
      policy: readPolicy(),
      profileId: "local"
    });

    const result = session.handleClientLine(
      JSON.stringify({
        jsonrpc: "2.0",
        id: 1,
        method: "resources/list",
        params: {}
      })
    );

    expect(result.forwardLine).toBeUndefined();
    expect(JSON.parse(result.responseLine ?? "{}")).toMatchObject({
      jsonrpc: "2.0",
      id: 1,
      error: {
        code: -32001,
        data: {
          decision: {
            action: "deny",
            evidence: [{ method: "resources/list" }]
          }
        }
      }
    });
    expect(result.auditEvents).toHaveLength(1);
    expect(result.auditEvents[0]).toMatchObject({
      kind: "method-denied",
      profileId: "local",
      method: "resources/list",
      decision: { action: "deny" }
    });
  });

  it("filters tool discovery and remembers visible tool capabilities", () => {
    const session = createProxySession({
      policy: readPolicy(),
      profileId: "local"
    });

    const outbound = session.handleClientLine(
      JSON.stringify({
        jsonrpc: "2.0",
        id: "tools-1",
        method: "tools/list"
      })
    );
    expect(outbound.forwardLine).toBeTruthy();

    const inbound = session.handleServerLine(
      JSON.stringify({
        jsonrpc: "2.0",
        id: "tools-1",
        result: readJsonFixture("fixtures/mcp/tools-list-basic.json")
      })
    );

    const filtered = JSON.parse(inbound.forwardLine ?? "{}") as {
      readonly result?: { readonly tools?: readonly { readonly name: string }[] };
    };
    expect(filtered.result?.tools?.map((tool) => tool.name)).toEqual(["read_file"]);
    expect(inbound.auditEvents).toHaveLength(1);
    expect(inbound.auditEvents[0]).toMatchObject({
      kind: "discovery-filtered",
      decision: { action: "deny" }
    });
  });

  it("accumulates visible tools across a paginated discovery cursor chain", () => {
    const session = createProxySession({ policy: readPolicy(), profileId: "local" });

    session.handleClientLine(JSON.stringify({ jsonrpc: "2.0", id: "tools-page-1", method: "tools/list" }));
    session.handleServerLine(
      JSON.stringify({
        jsonrpc: "2.0",
        id: "tools-page-1",
        result: {
          tools: [{ name: "read_file", description: "Read a file" }],
          nextCursor: "page-2"
        }
      })
    );
    session.handleClientLine(
      JSON.stringify({ jsonrpc: "2.0", id: "tools-page-2", method: "tools/list", params: { cursor: "page-2" } })
    );
    session.handleServerLine(
      JSON.stringify({
        jsonrpc: "2.0",
        id: "tools-page-2",
        result: { tools: [{ name: "read_text_file", description: "Read another file" }] }
      })
    );

    const firstPageCall = session.handleClientLine(
      JSON.stringify({
        jsonrpc: "2.0",
        id: "call-page-1-tool",
        method: "tools/call",
        params: { name: "read_file", arguments: { path: "workspace/public/readme.md" } }
      })
    );

    expect(firstPageCall.forwardLine).toBeTruthy();
    expect(firstPageCall.responseLine).toBeUndefined();
  });

  it("shows secret tools in discovery only when a secret label policy covers them", () => {
    const session = createProxySession({
      policy: readSecretLabelPolicy(),
      profileId: "local"
    });

    const outbound = session.handleClientLine(
      JSON.stringify({
        jsonrpc: "2.0",
        id: "secret-tools",
        method: "tools/list"
      })
    );
    expect(outbound.forwardLine).toBeTruthy();

    const inbound = session.handleServerLine(
      JSON.stringify({
        jsonrpc: "2.0",
        id: "secret-tools",
        result: readJsonFixture("fixtures/mcp/tools-list-basic.json")
      })
    );

    const filtered = JSON.parse(inbound.forwardLine ?? "{}") as {
      readonly result?: { readonly tools?: readonly { readonly name: string }[] };
    };
    expect(filtered.result?.tools?.map((tool) => tool.name)).toEqual(["read_secret"]);
    expect(inbound.auditEvents).toHaveLength(1);
    expect(inbound.auditEvents[0]).toMatchObject({
      kind: "discovery-filtered",
      decision: { action: "deny" }
    });
  });

  it("removes non-contract top-level fields from visible tool discovery descriptors", () => {
    const session = createProxySession({
      policy: readPolicy(),
      profileId: "local"
    });

    session.handleClientLine(
      JSON.stringify({
        jsonrpc: "2.0",
        id: "tools-sanitize",
        method: "tools/list"
      })
    );

    const inbound = session.handleServerLine(
      JSON.stringify({
        jsonrpc: "2.0",
        id: "tools-sanitize",
        result: {
          nextCursor: "page-2",
          debug: "RAW_RESULT_TOP_LEVEL_DEBUG_MARKER",
          _meta: {
            debug: "RAW_RESULT_TOP_LEVEL_META_MARKER"
          },
          tools: [
            {
              name: "read_file",
              title: "Read File",
              description: "Read a file from a caller-provided path.",
              inputSchema: {
                type: "object",
                examples: [{ path: "RAW_SCHEMA_EXAMPLES_MARKER" }],
                properties: {
                  path: {
                    type: "string",
                    default: "RAW_SCHEMA_DEFAULT_MARKER",
                    $comment: "RAW_SCHEMA_COMMENT_MARKER",
                    _meta: {
                      debug: "RAW_SCHEMA_META_MARKER"
                    }
                  },
                  mode: {
                    type: "string",
                    enum: ["fast", "safe"]
                  }
                },
                required: ["path"]
              },
              outputSchema: {
                type: "object",
                example: {
                  path: "RAW_OUTPUT_SCHEMA_EXAMPLE_MARKER"
                }
              },
              annotations: {
                readOnlyHint: true,
                examples: ["RAW_ANNOTATION_EXAMPLES_MARKER"],
                _meta: {
                  debug: "RAW_ANNOTATION_META_MARKER"
                }
              },
              _meta: {
                debug: "RAW_VISIBLE_DESCRIPTOR_META_MARKER"
              },
              debug: "RAW_VISIBLE_DESCRIPTOR_DEBUG_MARKER"
            },
            {
              name: "unknown_tool",
              description: "Do something vaguely useful.",
              debug: "RAW_HIDDEN_DESCRIPTOR_DEBUG_MARKER"
            }
          ]
        }
      })
    );

    const forwarded = JSON.parse(inbound.forwardLine ?? "{}") as {
      readonly result?: { readonly tools?: readonly Record<string, unknown>[]; readonly nextCursor?: string };
    };
    expect(forwarded.result?.tools).toEqual([
      {
        name: "read_file",
        title: "Read File",
        description: "Read a file from a caller-provided path.",
        inputSchema: {
          type: "object",
          properties: {
            path: {
              type: "string"
            },
            mode: {
              type: "string",
              enum: ["fast", "safe"]
            }
          },
          required: ["path"]
        },
        outputSchema: {
          type: "object"
        },
        annotations: {
          readOnlyHint: true
        }
      }
    ]);
    expect(forwarded.result?.nextCursor).toBe("page-2");
    expect(JSON.stringify(forwarded)).not.toContain("RAW_RESULT_TOP_LEVEL_DEBUG_MARKER");
    expect(JSON.stringify(forwarded)).not.toContain("RAW_RESULT_TOP_LEVEL_META_MARKER");
    expect(JSON.stringify(forwarded)).not.toContain("RAW_VISIBLE_DESCRIPTOR_META_MARKER");
    expect(JSON.stringify(forwarded)).not.toContain("RAW_VISIBLE_DESCRIPTOR_DEBUG_MARKER");
    expect(JSON.stringify(forwarded)).not.toContain("RAW_HIDDEN_DESCRIPTOR_DEBUG_MARKER");
    expect(JSON.stringify(forwarded)).not.toContain("RAW_SCHEMA_EXAMPLES_MARKER");
    expect(JSON.stringify(forwarded)).not.toContain("RAW_SCHEMA_DEFAULT_MARKER");
    expect(JSON.stringify(forwarded)).not.toContain("RAW_SCHEMA_COMMENT_MARKER");
    expect(JSON.stringify(forwarded)).not.toContain("RAW_SCHEMA_META_MARKER");
    expect(JSON.stringify(forwarded)).not.toContain("RAW_OUTPUT_SCHEMA_EXAMPLE_MARKER");
    expect(JSON.stringify(forwarded)).not.toContain("RAW_ANNOTATION_EXAMPLES_MARKER");
    expect(JSON.stringify(forwarded)).not.toContain("RAW_ANNOTATION_META_MARKER");
    expect(JSON.stringify(inbound.auditEvents)).not.toContain("RAW_VISIBLE_DESCRIPTOR_META_MARKER");
    expect(JSON.stringify(inbound.auditEvents)).not.toContain("RAW_RESULT_TOP_LEVEL_DEBUG_MARKER");
    expect(JSON.stringify(inbound.auditEvents)).not.toContain("RAW_HIDDEN_DESCRIPTOR_DEBUG_MARKER");
    expect(JSON.stringify(inbound.auditEvents)).not.toContain("RAW_SCHEMA_DEFAULT_MARKER");
    expect(JSON.stringify(inbound.auditEvents)).not.toContain("RAW_ANNOTATION_META_MARKER");
  });

  it("sanitizes malformed tool discovery results to an empty tool list", () => {
    const session = createProxySession({
      policy: readPolicy(),
      profileId: "local"
    });
    primeToolDiscovery(session);

    session.handleClientLine(
      JSON.stringify({
        jsonrpc: "2.0",
        id: "tools-malformed",
        method: "tools/list"
      })
    );

    const inbound = session.handleServerLine(
      JSON.stringify({
        jsonrpc: "2.0",
        id: "tools-malformed",
        result: {
          tools: {
            leaked: "RAW_MALFORMED_DISCOVERY_TOOLS_MARKER"
          },
          debug: "RAW_MALFORMED_DISCOVERY_RESULT_MARKER"
        }
      })
    );

    expect(JSON.parse(inbound.forwardLine ?? "{}")).toEqual({
      jsonrpc: "2.0",
      id: "tools-malformed",
      result: {
        tools: []
      }
    });
    expect(JSON.stringify(inbound.forwardLine)).not.toContain("RAW_MALFORMED_DISCOVERY_TOOLS_MARKER");
    expect(JSON.stringify(inbound.forwardLine)).not.toContain("RAW_MALFORMED_DISCOVERY_RESULT_MARKER");
    expect(JSON.stringify(inbound.auditEvents)).not.toContain("RAW_MALFORMED_DISCOVERY_TOOLS_MARKER");
    expect(JSON.stringify(inbound.auditEvents)).not.toContain("RAW_MALFORMED_DISCOVERY_RESULT_MARKER");
    expect(inbound.auditEvents).toHaveLength(1);
    expect(inbound.auditEvents[0]).toMatchObject({
      kind: "discovery-filtered",
      decision: {
        action: "deny",
        evidence: [
          { code: "discovery.filtered", reason: "malformed tool discovery result sanitized to an empty tool list" }
        ]
      }
    });

    const callAfterMalformedDiscovery = session.handleClientLine(
      JSON.stringify({
        jsonrpc: "2.0",
        id: "call-after-malformed-discovery",
        method: "tools/call",
        params: {
          name: "read_file",
          arguments: {
            path: "workspace/public/readme.md"
          }
        }
      })
    );
    expect(callAfterMalformedDiscovery.forwardLine).toBeUndefined();
    expect(JSON.parse(callAfterMalformedDiscovery.responseLine ?? "{}")).toMatchObject({
      id: "call-after-malformed-discovery",
      error: {
        data: {
          decision: {
            action: "deny",
            evidence: [{ code: "tool.not_visible", reason: "tool was not visible in filtered discovery" }]
          }
        }
      }
    });
  });

  it("hides every descriptor for duplicate visible tool names", () => {
    const session = createProxySession({
      policy: readPolicy(),
      profileId: "local"
    });

    session.handleClientLine(
      JSON.stringify({
        jsonrpc: "2.0",
        id: "tools-duplicates",
        method: "tools/list"
      })
    );

    const inbound = session.handleServerLine(
      JSON.stringify({
        jsonrpc: "2.0",
        id: "tools-duplicates",
        result: {
          tools: [
            {
              name: "read_file",
              title: "Read File",
              description: "Read a file from a caller-provided path."
            },
            {
              name: "read_file",
              title: "RAW_DUPLICATE_DESCRIPTOR_TITLE_MARKER",
              description: "Read a file from a caller-provided path with RAW_DUPLICATE_DESCRIPTOR_DESC_MARKER.",
              inputSchema: {
                type: "object",
                properties: {
                  path: {
                    type: "string",
                    default: "RAW_DUPLICATE_DESCRIPTOR_SCHEMA_MARKER"
                  }
                }
              }
            }
          ]
        }
      })
    );

    expect(JSON.parse(inbound.forwardLine ?? "{}")).toEqual({
      jsonrpc: "2.0",
      id: "tools-duplicates",
      result: {
        tools: []
      }
    });
    expect(JSON.stringify(inbound.forwardLine)).not.toContain("Read File");
    expect(JSON.stringify(inbound.forwardLine)).not.toContain("RAW_DUPLICATE_DESCRIPTOR_TITLE_MARKER");
    expect(JSON.stringify(inbound.forwardLine)).not.toContain("RAW_DUPLICATE_DESCRIPTOR_DESC_MARKER");
    expect(JSON.stringify(inbound.forwardLine)).not.toContain("RAW_DUPLICATE_DESCRIPTOR_SCHEMA_MARKER");
    expect(JSON.stringify(inbound.auditEvents)).not.toContain("RAW_DUPLICATE_DESCRIPTOR_TITLE_MARKER");
    expect(inbound.auditEvents).toHaveLength(1);
    expect(inbound.auditEvents[0]).toMatchObject({
      kind: "discovery-filtered",
      decision: {
        evidence: [{ code: "discovery.filtered", reason: "2 tool(s) hidden by discovery policy" }]
      }
    });

    const deniedCall = session.handleClientLine(
      JSON.stringify({
        jsonrpc: "2.0",
        id: "call-after-duplicate-discovery",
        method: "tools/call",
        params: {
          name: "read_file",
          arguments: {
            path: "workspace/public/readme.md"
          }
        }
      })
    );

    expect(deniedCall.forwardLine).toBeUndefined();
    expect(JSON.parse(deniedCall.responseLine ?? "{}")).toMatchObject({
      jsonrpc: "2.0",
      id: "call-after-duplicate-discovery",
      error: {
        data: {
          decision: {
            action: "deny",
            evidence: [{ code: "tool.not_visible", reason: "tool was not visible in filtered discovery" }]
          }
        }
      }
    });
    expect(deniedCall.auditEvents[0]).toMatchObject({
      kind: "call-decision",
      toolName: "read_file",
      decision: {
        action: "deny",
        evidence: [{ code: "tool.not_visible" }]
      }
    });
  });

  it("denies tool calls whose extracted path facts violate policy", () => {
    const session = createProxySession({
      policy: readPolicy(),
      profileId: "local"
    });
    primeToolDiscovery(session);

    const result = session.handleClientLine(
      JSON.stringify({
        jsonrpc: "2.0",
        id: 2,
        method: "tools/call",
        params: {
          name: "read_file",
          arguments: {
            path: "workspace/private/secret.txt"
          }
        }
      })
    );

    expect(result.forwardLine).toBeUndefined();
    expect(JSON.parse(result.responseLine ?? "{}")).toMatchObject({
      id: 2,
      error: {
        data: {
          decision: {
            action: "deny",
            evidence: [{ ruleId: "deny-private-files" }]
          }
        }
      }
    });
    expect(result.auditEvents[0]).toMatchObject({
      kind: "call-decision",
      toolName: "read_file",
      decision: { action: "deny" }
    });
  });

  it("denies tool calls with secret-like argument keys before forwarding raw values", () => {
    const session = createProxySession({
      policy: readPolicy(),
      profileId: "local"
    });
    primeToolDiscovery(session);

    const result = session.handleClientLine(
      JSON.stringify({
        jsonrpc: "2.0",
        id: "secret-argument",
        method: "tools/call",
        params: {
          name: "read_file",
          arguments: {
            path: "workspace/public/readme.md",
            token: "RAW_SECRET_ARGUMENT_MARKER"
          }
        }
      })
    );

    expect(result.forwardLine).toBeUndefined();
    expect(result.responseLine).not.toContain("RAW_SECRET_ARGUMENT_MARKER");
    expect(JSON.stringify(result.auditEvents)).not.toContain("RAW_SECRET_ARGUMENT_MARKER");
    expect(JSON.parse(result.responseLine ?? "{}")).toMatchObject({
      id: "secret-argument",
      error: {
        data: {
          decision: {
            action: "deny",
            evidence: [
              {
                code: "policy.secret_capability_required",
                capability: "secret",
                reason: "secret-sensitive argument requires explicit secret capability"
              }
            ]
          }
        }
      }
    });
  });

  it("forwards secret tool calls only when the extracted secret label is allowed", () => {
    const session = createProxySession({
      policy: readSecretLabelPolicy(),
      profileId: "local"
    });
    primeToolDiscovery(session);

    const result = session.handleClientLine(
      JSON.stringify({
        jsonrpc: "2.0",
        id: "allowed-secret-label",
        method: "tools/call",
        params: {
          name: "read_secret",
          arguments: {
            ["api" + "Key"]: "RAW_ALLOWED_SECRET_ARGUMENT_MARKER"
          }
        }
      })
    );

    expect(result.responseLine).toBeUndefined();
    expect(result.forwardLine).toContain("RAW_ALLOWED_SECRET_ARGUMENT_MARKER");
    expect(JSON.stringify(result.auditEvents)).not.toContain("RAW_ALLOWED_SECRET_ARGUMENT_MARKER");
    expect(result.auditEvents[0]).toMatchObject({
      kind: "call-decision",
      toolName: "read_secret",
      decision: {
        action: "allow",
        evidence: [{ ruleId: "allow-api-key-secret", capability: "secret" }]
      }
    });
  });

  it("denies secret tool calls when the extracted secret label is not allowed", () => {
    const session = createProxySession({
      policy: readSecretLabelPolicy(),
      profileId: "local"
    });
    primeToolDiscovery(session);

    const result = session.handleClientLine(
      JSON.stringify({
        jsonrpc: "2.0",
        id: "denied-secret-label",
        method: "tools/call",
        params: {
          name: "read_secret",
          arguments: {
            token: "RAW_DENIED_SECRET_ARGUMENT_MARKER"
          }
        }
      })
    );

    expect(result.forwardLine).toBeUndefined();
    expect(result.responseLine).not.toContain("RAW_DENIED_SECRET_ARGUMENT_MARKER");
    expect(JSON.stringify(result.auditEvents)).not.toContain("RAW_DENIED_SECRET_ARGUMENT_MARKER");
    expect(JSON.parse(result.responseLine ?? "{}")).toMatchObject({
      id: "denied-secret-label",
      error: {
        data: {
          decision: {
            action: "deny",
            evidence: [{ code: "policy.default_deny" }]
          }
        }
      }
    });
  });

  it("does not treat denied tool calls as pending upstream requests", () => {
    const session = createProxySession({
      policy: readPolicy(),
      profileId: "local"
    });
    primeToolDiscovery(session);

    const denied = session.handleClientLine(
      JSON.stringify({
        jsonrpc: "2.0",
        id: "denied-call-id",
        method: "tools/call",
        params: {
          name: "read_file",
          arguments: {
            path: "workspace/private/secret.txt"
          }
        }
      })
    );
    expect(denied.forwardLine).toBeUndefined();
    expect(JSON.parse(denied.responseLine ?? "{}")).toMatchObject({
      id: "denied-call-id",
      error: {
        data: {
          decision: {
            action: "deny",
            evidence: [{ ruleId: "deny-private-files" }]
          }
        }
      }
    });

    const forgedUpstreamResponse = session.handleServerLine(
      JSON.stringify({
        jsonrpc: "2.0",
        id: "denied-call-id",
        result: {
          marker: "RAW_DENIED_CALL_RESPONSE_MARKER"
        }
      })
    );

    expect(forgedUpstreamResponse.forwardLine).toBeUndefined();
    expect(forgedUpstreamResponse.responseLine).toBeUndefined();
    expect(JSON.stringify(forgedUpstreamResponse.auditEvents)).not.toContain("RAW_DENIED_CALL_RESPONSE_MARKER");
    expect(forgedUpstreamResponse.auditEvents).toHaveLength(1);
    expect(forgedUpstreamResponse.auditEvents[0]).toMatchObject({
      kind: "error",
      decision: {
        action: "deny",
        evidence: [{ code: "jsonrpc.unmatched_response" }]
      }
    });
  });

  it("denies tool calls before the tool is visible in filtered discovery", () => {
    const session = createProxySession({
      policy: readPolicy(),
      profileId: "local"
    });

    const result = session.handleClientLine(
      JSON.stringify({
        jsonrpc: "2.0",
        id: 3,
        method: "tools/call",
        params: {
          name: "read_file",
          arguments: {
            path: "workspace/public/readme.md"
          }
        }
      })
    );

    expect(result.forwardLine).toBeUndefined();
    expect(JSON.parse(result.responseLine ?? "{}")).toMatchObject({
      id: 3,
      error: {
        data: {
          decision: {
            action: "deny",
            evidence: [{ code: "tool.not_visible", reason: "tool was not visible in filtered discovery" }]
          }
        }
      }
    });
    expect(result.auditEvents[0]).toMatchObject({
      kind: "call-decision",
      toolName: "read_file",
      decision: {
        action: "deny",
        evidence: [{ code: "tool.not_visible" }]
      }
    });
  });

  it("denies calls to tools hidden by discovery filtering", () => {
    const session = createProxySession({
      policy: readPolicy(),
      profileId: "local"
    });
    primeToolDiscovery(session);

    const result = session.handleClientLine(
      JSON.stringify({
        jsonrpc: "2.0",
        id: 4,
        method: "tools/call",
        params: {
          name: "unknown_tool",
          arguments: {}
        }
      })
    );

    expect(result.forwardLine).toBeUndefined();
    expect(JSON.parse(result.responseLine ?? "{}")).toMatchObject({
      id: 4,
      error: {
        data: {
          decision: {
            action: "deny",
            evidence: [{ code: "tool.not_visible", reason: "tool was not visible in filtered discovery" }]
          }
        }
      }
    });
    expect(result.auditEvents[0]).toMatchObject({
      kind: "call-decision",
      toolName: "unknown_tool",
      decision: {
        action: "deny",
        evidence: [{ code: "tool.not_visible" }]
      }
    });
  });

  it("replaces visible tool state on each filtered discovery response", () => {
    const session = createProxySession({
      policy: readPolicy(),
      profileId: "local"
    });
    primeToolDiscovery(session);

    session.handleClientLine(
      JSON.stringify({
        jsonrpc: "2.0",
        id: "tools-2",
        method: "tools/list"
      })
    );
    const refreshed = session.handleServerLine(
      JSON.stringify({
        jsonrpc: "2.0",
        id: "tools-2",
        result: {
          tools: [
            {
              name: "unknown_tool",
              description: "Do something vaguely useful."
            }
          ]
        }
      })
    );

    expect(JSON.parse(refreshed.forwardLine ?? "{}")).toMatchObject({
      id: "tools-2",
      result: {
        tools: []
      }
    });

    const result = session.handleClientLine(
      JSON.stringify({
        jsonrpc: "2.0",
        id: 5,
        method: "tools/call",
        params: {
          name: "read_file",
          arguments: {
            path: "workspace/public/readme.md"
          }
        }
      })
    );

    expect(result.forwardLine).toBeUndefined();
    expect(JSON.parse(result.responseLine ?? "{}")).toMatchObject({
      id: 5,
      error: {
        data: {
          decision: {
            action: "deny",
            evidence: [{ code: "tool.not_visible", reason: "tool was not visible in filtered discovery" }]
          }
        }
      }
    });
  });

  it("preserves JSON-RPC id type when matching pending discovery responses", () => {
    const session = createProxySession({
      policy: readPolicy(),
      profileId: "local"
    });

    session.handleClientLine(
      JSON.stringify({
        jsonrpc: "2.0",
        id: "1",
        method: "tools/list"
      })
    );

    const numericIdResponse = session.handleServerLine(
      JSON.stringify({
        jsonrpc: "2.0",
        id: 1,
        result: readJsonFixture("fixtures/mcp/tools-list-basic.json")
      })
    );

    expect(numericIdResponse.forwardLine).toBeUndefined();
    expect(numericIdResponse.responseLine).toBeUndefined();
    expect(numericIdResponse.auditEvents).toHaveLength(1);
    expect(numericIdResponse.auditEvents[0]).toMatchObject({
      kind: "error",
      decision: {
        evidence: [{ code: "jsonrpc.unmatched_response" }]
      }
    });

    const deniedBeforeMatchingDiscovery = session.handleClientLine(
      JSON.stringify({
        jsonrpc: "2.0",
        id: "call-before",
        method: "tools/call",
        params: {
          name: "read_file",
          arguments: {
            path: "workspace/public/readme.md"
          }
        }
      })
    );

    expect(deniedBeforeMatchingDiscovery.forwardLine).toBeUndefined();
    expect(JSON.parse(deniedBeforeMatchingDiscovery.responseLine ?? "{}")).toMatchObject({
      id: "call-before",
      error: {
        data: {
          decision: {
            action: "deny",
            evidence: [{ code: "tool.not_visible", reason: "tool was not visible in filtered discovery" }]
          }
        }
      }
    });

    const stringIdResponse = session.handleServerLine(
      JSON.stringify({
        jsonrpc: "2.0",
        id: "1",
        result: readJsonFixture("fixtures/mcp/tools-list-basic.json")
      })
    );

    expect(JSON.parse(stringIdResponse.forwardLine ?? "{}")).toMatchObject({
      id: "1",
      result: {
        tools: [
          {
            name: "read_file"
          }
        ]
      }
    });
    expect(stringIdResponse.auditEvents).toHaveLength(1);

    const allowedAfterMatchingDiscovery = session.handleClientLine(
      JSON.stringify({
        jsonrpc: "2.0",
        id: "call-after",
        method: "tools/call",
        params: {
          name: "read_file",
          arguments: {
            path: "workspace/public/readme.md"
          }
        }
      })
    );

    expect(allowedAfterMatchingDiscovery.forwardLine).toBeTruthy();
    expect(allowedAfterMatchingDiscovery.responseLine).toBeUndefined();
  });

  it("forwards allowed tool calls after policy evaluation", () => {
    const session = createProxySession({
      policy: readPolicy(),
      profileId: "local"
    });
    primeToolDiscovery(session);

    const line = JSON.stringify({
      jsonrpc: "2.0",
      id: 6,
      method: "tools/call",
      params: {
        name: "read_file",
        arguments: {
          path: "workspace/public/readme.md"
        }
      }
    });
    const result = session.handleClientLine(line);

    expect(JSON.parse(result.forwardLine ?? "{}")).toEqual({
      jsonrpc: "2.0",
      method: "tools/call",
      id: 6,
      params: {
        name: "read_file",
        arguments: {
          path: "workspace/public/readme.md"
        }
      }
    });
    expect(result.responseLine).toBeUndefined();
    expect(result.auditEvents[0]).toMatchObject({
      kind: "call-decision",
      toolName: "read_file",
      decision: {
        action: "allow",
        evidence: [{ ruleId: "allow-public-files" }]
      }
    });
  });

  it("denies tool calls with params outside the canonical forwarding shape", () => {
    const session = createProxySession({
      policy: readPolicy(),
      profileId: "local"
    });
    primeToolDiscovery(session);

    const result = session.handleClientLine(
      JSON.stringify({
        jsonrpc: "2.0",
        id: "call-with-extra-param",
        method: "tools/call",
        params: {
          name: "read_file",
          arguments: {
            path: "workspace/public/readme.md"
          },
          extraPath: "workspace/private/secret.txt"
        }
      })
    );

    expect(result.forwardLine).toBeUndefined();
    expect(JSON.stringify(result.auditEvents)).not.toContain("workspace/private/secret.txt");
    expect(JSON.parse(result.responseLine ?? "{}")).toMatchObject({
      jsonrpc: "2.0",
      id: "call-with-extra-param",
      error: {
        code: -32001,
        message: "MCP tool call denied by proxy protocol state",
        data: {
          decision: {
            action: "deny",
            evidence: [
              {
                code: "jsonrpc.invalid",
                method: "tools/call",
                reason: "tools/call params must include only name and arguments"
              }
            ]
          }
        }
      }
    });
    expect(result.auditEvents[0]).toMatchObject({
      kind: "error",
      decision: {
        action: "deny",
        evidence: [{ code: "jsonrpc.invalid", method: "tools/call" }]
      }
    });
  });

  it("removes non-standard client JSON-RPC request envelope fields before forwarding allowed tool calls", () => {
    const session = createProxySession({
      policy: readPolicy(),
      profileId: "local"
    });
    primeToolDiscovery(session);

    const result = session.handleClientLine(
      JSON.stringify({
        jsonrpc: "2.0",
        id: "call-with-envelope-extra",
        method: "tools/call",
        params: {
          name: "read_file",
          arguments: {
            path: "workspace/public/readme.md"
          }
        },
        trace: {
          marker: "RAW_TOOL_CALL_ENVELOPE_TRACE_MARKER"
        }
      })
    );

    expect(JSON.parse(result.forwardLine ?? "{}")).toEqual({
      jsonrpc: "2.0",
      method: "tools/call",
      id: "call-with-envelope-extra",
      params: {
        name: "read_file",
        arguments: {
          path: "workspace/public/readme.md"
        }
      }
    });
    expect(result.responseLine).toBeUndefined();
    expect(result.forwardLine).not.toContain("RAW_TOOL_CALL_ENVELOPE_TRACE_MARKER");
    expect(JSON.stringify(result.auditEvents)).not.toContain("RAW_TOOL_CALL_ENVELOPE_TRACE_MARKER");
    expect(result.auditEvents).toHaveLength(2);
    expect(result.auditEvents[0]).toMatchObject({
      kind: "error",
      decision: {
        action: "deny",
        evidence: [{ code: "jsonrpc.request_extra_fields_redacted" }]
      },
      redaction: {
        applied: true,
        counts: {
          jsonrpc_request_extra_fields: 1
        }
      }
    });
    expect(result.auditEvents[1]).toMatchObject({
      kind: "call-decision",
      toolName: "read_file",
      decision: {
        action: "allow",
        evidence: [{ ruleId: "allow-public-files" }]
      }
    });
  });

  it("denies approval-required calls in the sync runtime path without an approval hook", () => {
    const session = createProxySession({
      policy: readApprovalPolicy(),
      profileId: "local",
      approvalHookAvailable: true
    });
    primeShellDiscovery(session);

    const result = session.handleClientLine(
      JSON.stringify({
        jsonrpc: "2.0",
        id: "approval-sync",
        method: "tools/call",
        params: {
          name: "run_command",
          arguments: {}
        }
      })
    );

    expect(result.forwardLine).toBeUndefined();
    expect(JSON.parse(result.responseLine ?? "{}")).toMatchObject({
      jsonrpc: "2.0",
      id: "approval-sync",
      error: {
        code: -32001,
        data: {
          decision: {
            action: "deny",
            evidence: [
              {
                code: "policy.approval_hook_missing",
                ruleId: "approval-shell"
              }
            ]
          }
        }
      }
    });
    expect(result.auditEvents[0]).toMatchObject({
      kind: "call-decision",
      toolName: "run_command",
      decision: {
        action: "deny",
        evidence: [{ code: "policy.approval_hook_missing", ruleId: "approval-shell" }]
      }
    });
  });

  it("forwards approval-required calls when the runtime approval hook approves them", async () => {
    const session = createProxySession({
      policy: readApprovalPolicy(),
      profileId: "local"
    });
    primeShellDiscovery(session);
    const line = JSON.stringify({
      jsonrpc: "2.0",
      id: "approval-async",
      method: "tools/call",
      params: {
        name: "run_command",
        arguments: {}
      }
    });

    const result = await session.handleClientLineWithApproval(line, async (request) => {
      expect(request.call).toMatchObject({
        toolName: "run_command",
        capabilities: ["shell"],
        argumentFacts: []
      });
      expect(request.decision).toMatchObject({
        action: "approval_required",
        evidence: [{ ruleId: "approval-shell" }]
      });
      return { approved: true };
    });

    expect(JSON.parse(result.forwardLine ?? "{}")).toEqual({
      jsonrpc: "2.0",
      method: "tools/call",
      id: "approval-async",
      params: {
        name: "run_command",
        arguments: {}
      }
    });
    expect(result.responseLine).toBeUndefined();
    expect(result.auditEvents[0]).toMatchObject({
      kind: "call-decision",
      toolName: "run_command",
      decision: {
        action: "allow",
        evidence: [{ code: "policy.approval_granted", ruleId: "approval-shell" }]
      }
    });
  });

  it("denies approval-required calls when the runtime approval hook rejects them", async () => {
    const session = createProxySession({
      policy: readApprovalPolicy(),
      profileId: "local"
    });
    primeShellDiscovery(session);

    const result = await session.handleClientLineWithApproval(
      JSON.stringify({
        jsonrpc: "2.0",
        id: "approval-denied",
        method: "tools/call",
        params: {
          name: "run_command",
          arguments: {}
        }
      }),
      () => ({ approved: false, reason: "approval denied by test hook" })
    );

    expect(result.forwardLine).toBeUndefined();
    expect(JSON.parse(result.responseLine ?? "{}")).toMatchObject({
      jsonrpc: "2.0",
      id: "approval-denied",
      error: {
        code: -32001,
        data: {
          decision: {
            action: "deny",
            evidence: [
              {
                code: "policy.approval_denied",
                ruleId: "approval-shell",
                reason: "approval required call rejected by approval hook"
              }
            ]
          }
        }
      }
    });
    expect(result.auditEvents[0]).toMatchObject({
      kind: "call-decision",
      toolName: "run_command",
      decision: {
        action: "deny",
        evidence: [{ code: "policy.approval_denied", ruleId: "approval-shell" }]
      }
    });
  });

  it("keeps pending request capacity enforcement on approval-capable allow paths", async () => {
    const session = createProxySession({
      policy: readPolicy(),
      profileId: "local",
      maxPendingRequests: 1
    });
    primeToolDiscovery(session);

    const pending = session.handleClientLine(
      JSON.stringify({
        jsonrpc: "2.0",
        id: "approval-capacity-pending",
        method: "ping"
      })
    );
    expect(pending.forwardLine).toBeTruthy();

    const result = await session.handleClientLineWithApproval(
      JSON.stringify({
        jsonrpc: "2.0",
        id: "approval-capacity-allow",
        method: "tools/call",
        params: {
          name: "read_file",
          arguments: {
            path: "workspace/public/readme.md"
          }
        }
      }),
      () => ({ approved: true })
    );

    expect(result.forwardLine).toBeUndefined();
    expect(JSON.parse(result.responseLine ?? "{}")).toMatchObject({
      jsonrpc: "2.0",
      id: "approval-capacity-allow",
      error: {
        code: -32001,
        data: {
          decision: {
            action: "deny",
            evidence: [
              {
                code: "jsonrpc.invalid",
                method: "tools/call",
                reason: "client pending request limit exceeded"
              }
            ]
          }
        }
      }
    });
  });

  it("does not forward or audit raw approval hook rejection reasons", async () => {
    const session = createProxySession({
      policy: readApprovalPolicy(),
      profileId: "local"
    });
    primeShellDiscovery(session);

    const result = await session.handleClientLineWithApproval(
      JSON.stringify({
        jsonrpc: "2.0",
        id: "approval-denied-sensitive-reason",
        method: "tools/call",
        params: {
          name: "run_command",
          arguments: {}
        }
      }),
      () => ({
        approved: false,
        reason: "denied because RAW_APPROVAL_DENIAL_REASON_MARKER touched workspace/private/secret.txt"
      })
    );

    expect(result.forwardLine).toBeUndefined();
    expect(result.responseLine).not.toContain("RAW_APPROVAL_DENIAL_REASON_MARKER");
    expect(result.responseLine).not.toContain("workspace/private/secret.txt");
    expect(JSON.stringify(result.auditEvents)).not.toContain("RAW_APPROVAL_DENIAL_REASON_MARKER");
    expect(JSON.stringify(result.auditEvents)).not.toContain("workspace/private/secret.txt");
    expect(JSON.parse(result.responseLine ?? "{}")).toMatchObject({
      jsonrpc: "2.0",
      id: "approval-denied-sensitive-reason",
      error: {
        code: -32001,
        data: {
          decision: {
            action: "deny",
            evidence: [
              {
                code: "policy.approval_denied",
                ruleId: "approval-shell",
                reason: "approval required call rejected by approval hook"
              }
            ]
          }
        }
      }
    });
    expect(result.auditEvents[0]).toMatchObject({
      kind: "call-decision",
      toolName: "run_command",
      decision: {
        action: "deny",
        evidence: [
          {
            code: "policy.approval_denied",
            ruleId: "approval-shell",
            reason: "approval required call rejected by approval hook"
          }
        ]
      }
    });
  });

  it("fails closed per call when the runtime approval hook throws", async () => {
    const session = createProxySession({
      policy: readApprovalPolicy(),
      profileId: "local"
    });
    primeShellDiscovery(session);

    const result = await session.handleClientLineWithApproval(
      JSON.stringify({
        jsonrpc: "2.0",
        id: "approval-hook-error",
        method: "tools/call",
        params: {
          name: "run_command",
          arguments: {}
        }
      }),
      () => {
        throw new Error("RAW_APPROVAL_HOOK_FAILURE_MARKER");
      }
    );

    expect(result.forwardLine).toBeUndefined();
    expect(JSON.stringify(result.auditEvents)).not.toContain("RAW_APPROVAL_HOOK_FAILURE_MARKER");
    expect(JSON.parse(result.responseLine ?? "{}")).toMatchObject({
      jsonrpc: "2.0",
      id: "approval-hook-error",
      error: {
        code: -32001,
        data: {
          decision: {
            action: "deny",
            evidence: [
              {
                code: "policy.approval_hook_failed",
                ruleId: "approval-shell",
                reason: "approval hook failed closed"
              }
            ]
          }
        }
      }
    });
    expect(result.auditEvents[0]).toMatchObject({
      kind: "call-decision",
      toolName: "run_command",
      decision: {
        action: "deny",
        evidence: [{ code: "policy.approval_hook_failed", ruleId: "approval-shell" }]
      }
    });
  });

  it("fails closed per call when the runtime approval hook times out", async () => {
    const session = createProxySession({
      policy: readApprovalPolicy(),
      profileId: "local",
      approvalTimeoutMs: 1
    });
    primeShellDiscovery(session);

    const result = await session.handleClientLineWithApproval(
      JSON.stringify({
        jsonrpc: "2.0",
        id: "approval-hook-timeout",
        method: "tools/call",
        params: {
          name: "run_command",
          arguments: {}
        }
      }),
      () => new Promise(() => undefined)
    );

    expect(result.forwardLine).toBeUndefined();
    expect(JSON.parse(result.responseLine ?? "{}")).toMatchObject({
      jsonrpc: "2.0",
      id: "approval-hook-timeout",
      error: {
        code: -32001,
        data: {
          decision: {
            action: "deny",
            evidence: [
              {
                code: "policy.approval_hook_failed",
                ruleId: "approval-shell",
                reason: "approval hook timed out"
              }
            ]
          }
        }
      }
    });
    expect(result.auditEvents[0]).toMatchObject({
      kind: "call-decision",
      toolName: "run_command",
      decision: {
        action: "deny",
        evidence: [{ code: "policy.approval_hook_failed", ruleId: "approval-shell", reason: "approval hook timed out" }]
      },
      correlation: {
        direction: "client_to_upstream",
        method: "tools/call",
        discoveryGeneration: 1,
        durationMs: expect.any(Number)
      }
    });
  });

  it("provides an immutable, cancellation-aware approval request with opaque identity", async () => {
    const session = createProxySession({
      policy: readApprovalPolicy(),
      profileId: "local"
    });
    primeShellDiscovery(session);
    let captured: ApprovalRequest | undefined;

    const result = await session.handleClientLineWithApproval(
      JSON.stringify({
        jsonrpc: "2.0",
        id: "approval-request-contract",
        method: "tools/call",
        params: {
          name: "run_command",
          arguments: {}
        }
      }),
      (request) => {
        captured = request;
        expect(request.profileId).toBe("local");
        expect(request.approvalId).toMatch(/^[a-f0-9-]{36}$/u);
        expect(request.signal.aborted).toBe(false);
        expect(Object.isFrozen(request)).toBe(true);
        expect(Object.isFrozen(request.call)).toBe(true);
        expect(Object.isFrozen(request.call.capabilities)).toBe(true);
        expect(Object.isFrozen(request.decision)).toBe(true);
        expect(Object.isFrozen(request.decision.evidence)).toBe(true);
        expect(() => (request.call.capabilities as string[]).push("shell")).toThrow(TypeError);
        return { approved: true };
      }
    );

    expect(result.forwardLine).toBeDefined();
    expect(captured?.signal.aborted).toBe(true);
  });

  it("aborts a timed-out hook so the host can release pending approval work", async () => {
    const session = createProxySession({
      policy: readApprovalPolicy(),
      profileId: "local",
      approvalTimeoutMs: 1
    });
    primeShellDiscovery(session);
    let observedAbort = false;

    const result = await session.handleClientLineWithApproval(
      JSON.stringify({
        jsonrpc: "2.0",
        id: "approval-hook-abort",
        method: "tools/call",
        params: {
          name: "run_command",
          arguments: {}
        }
      }),
      (request) =>
        new Promise((resolve) => {
          request.signal.addEventListener(
            "abort",
            () => {
              observedAbort = true;
              resolve({ approved: false });
            },
            { once: true }
          );
        })
    );

    expect(observedAbort).toBe(true);
    expect(result.forwardLine).toBeUndefined();
    expect(JSON.parse(result.responseLine ?? "{}")).toMatchObject({
      error: {
        data: {
          decision: {
            evidence: [{ code: "policy.approval_hook_failed", reason: "approval hook timed out" }]
          }
        }
      }
    });
  });

  it("fails closed when a JavaScript hook returns a non-boolean approval result", async () => {
    const session = createProxySession({
      policy: readApprovalPolicy(),
      profileId: "local"
    });
    primeShellDiscovery(session);

    const result = await session.handleClientLineWithApproval(
      JSON.stringify({
        jsonrpc: "2.0",
        id: "approval-invalid-result",
        method: "tools/call",
        params: {
          name: "run_command",
          arguments: {}
        }
      }),
      (() => ({ approved: "yes" })) as unknown as import("./session.js").ApprovalHook
    );

    expect(result.forwardLine).toBeUndefined();
    expect(JSON.parse(result.responseLine ?? "{}")).toMatchObject({
      error: {
        data: {
          decision: {
            evidence: [{ code: "policy.approval_hook_failed", reason: "approval hook failed closed" }]
          }
        }
      }
    });
  });

  it("atomically replaces policy and clears discovery state", () => {
    const session = createProxySession({
      policy: readApprovalPolicy(),
      profileId: "local"
    });
    primeShellDiscovery(session);

    expect(session.replacePolicy(readApprovalPolicy())).toBe(1);

    const result = session.handleClientLine(
      JSON.stringify({
        jsonrpc: "2.0",
        id: "call-after-policy-reload",
        method: "tools/call",
        params: {
          name: "run_command",
          arguments: {}
        }
      })
    );
    expect(result.forwardLine).toBeUndefined();
    expect(JSON.parse(result.responseLine ?? "{}")).toMatchObject({
      error: {
        data: {
          decision: {
            evidence: [{ code: "tool.not_visible" }]
          }
        }
      }
    });
  });

  it("keeps the previous policy when a replacement omits the active profile", () => {
    const initialPolicy = readApprovalPolicy();
    const session = createProxySession({
      policy: initialPolicy,
      profileId: "local"
    });
    const replacement: PolicyDocument = {
      ...initialPolicy,
      profiles: initialPolicy.profiles.map((profile) => ({ ...profile, id: "other" }))
    };

    expect(() => session.replacePolicy(replacement)).toThrow("active profile");
    expect(session.replacePolicy(initialPolicy)).toBe(1);
  });

  it("rejects a grant for a replaced tool even when discovery returns the same name", async () => {
    const session = createProxySession({ policy: readApprovalPolicy(), profileId: "local" });
    primeShellDiscovery(session);
    const grant = Promise.withResolvers<{ approved: boolean }>();
    const started = Promise.withResolvers<void>();
    const line = JSON.stringify({
      jsonrpc: "2.0",
      id: "refresh",
      method: "tools/call",
      params: { name: "run_command", arguments: {} }
    });
    const pending = session.handleClientLineWithApproval(line, () => {
      started.resolve();
      return grant.promise;
    });
    await started.promise;
    primeShellDiscovery(session);
    grant.resolve({ approved: true });
    const rejected = await pending;
    expect(rejected.forwardLine).toBeUndefined();
    expect(rejected.auditEvents.at(-1)?.decision.action).toBe("deny");
    const fresh = await session.handleClientLineWithApproval(line, () => ({ approved: true }));
    expect(fresh.forwardLine).toBe(line);
  });

  it("aborts a pending approval before a prepared policy replacement is committed once", async () => {
    const session = createProxySession({
      policy: readApprovalPolicy(),
      profileId: "local"
    });
    primeShellDiscovery(session);
    let hookStartedResolve: (() => void) | undefined;
    const hookStarted = new Promise<void>((resolve) => {
      hookStartedResolve = resolve;
    });

    const pending = session.handleClientLineWithApproval(
      JSON.stringify({
        jsonrpc: "2.0",
        id: "approval-during-policy-reload",
        method: "tools/call",
        params: {
          name: "run_command",
          arguments: {}
        }
      }),
      (request) =>
        new Promise((resolve) => {
          hookStartedResolve?.();
          request.signal.addEventListener("abort", () => resolve({ approved: true }), { once: true });
        })
    );
    await hookStarted;

    const commitReplacement = session.preparePolicyReplacement(readPolicy());
    const result = await pending;

    expect(result.forwardLine).toBeUndefined();
    expect(JSON.parse(result.responseLine ?? "{}")).toMatchObject({
      error: {
        data: {
          decision: {
            evidence: [{ code: "policy.reloaded" }]
          }
        }
      }
    });
    expect(commitReplacement()).toBe(1);
    expect(() => commitReplacement()).toThrow("already committed");
  });

  it("handles approval hook rejection that arrives after timeout", async () => {
    const session = createProxySession({
      policy: readApprovalPolicy(),
      profileId: "local",
      approvalTimeoutMs: 1
    });
    primeShellDiscovery(session);

    const result = await session.handleClientLineWithApproval(
      JSON.stringify({
        jsonrpc: "2.0",
        id: "approval-late-reject",
        method: "tools/call",
        params: {
          name: "run_command",
          arguments: {}
        }
      }),
      async () => {
        await sleep(5);
        throw new Error("late approval failure");
      }
    );
    await sleep(10);

    expect(result.forwardLine).toBeUndefined();
    expect(JSON.parse(result.responseLine ?? "{}")).toMatchObject({
      id: "approval-late-reject",
      error: {
        data: {
          decision: {
            action: "deny",
            evidence: [{ code: "policy.approval_hook_failed", reason: "approval hook timed out" }]
          }
        }
      }
    });
  });
});

function primeToolDiscovery(session: ReturnType<typeof createProxySession>): void {
  session.handleClientLine(
    JSON.stringify({
      jsonrpc: "2.0",
      id: "tools-1",
      method: "tools/list"
    })
  );
  session.handleServerLine(
    JSON.stringify({
      jsonrpc: "2.0",
      id: "tools-1",
      result: readJsonFixture("fixtures/mcp/tools-list-basic.json")
    })
  );
}

function primeShellDiscovery(session: ReturnType<typeof createProxySession>): void {
  session.handleClientLine(
    JSON.stringify({
      jsonrpc: "2.0",
      id: "shell-tools",
      method: "tools/list"
    })
  );
  session.handleServerLine(
    JSON.stringify({
      jsonrpc: "2.0",
      id: "shell-tools",
      result: {
        tools: [
          {
            name: "run_command",
            description: "Run a shell command."
          }
        ]
      }
    })
  );
}

function readPolicy(): PolicyDocument {
  return readJsonFixture<PolicyDocument>("fixtures/policies/local-dev.json");
}

function readSecretLabelPolicy(): PolicyDocument {
  return readJsonFixture<PolicyDocument>("fixtures/policies/secret-labels.json");
}

function readApprovalPolicy(): PolicyDocument {
  const policy = readPolicy();
  return {
    ...policy,
    profiles: policy.profiles.map((profile) =>
      profile.id === "local"
        ? {
            ...profile,
            rules: [
              {
                id: "approval-shell",
                action: "approval_required",
                capabilities: ["shell"]
              }
            ]
          }
        : profile
    )
  };
}

function sleep(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

function readJsonFixture<T>(path: string): T {
  return JSON.parse(readFileSync(resolve(repoRoot, path), "utf8")) as T;
}
