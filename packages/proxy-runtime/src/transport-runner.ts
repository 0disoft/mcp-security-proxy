import {
  LATENCY_BOUNDS_MS,
  type LatencyHistograms,
  type AuditPolicy,
  type AuditEvent,
  type PolicyDocument,
  type PolicyChange,
  type PolicyReloadRejectionCode,
  type StdioProxyMetrics,
  type StdioProxyOpsEvent
} from "@0disoft/mcp-security-proxy-contracts";
import { createAuditEvent } from "@0disoft/mcp-security-proxy-core";
import { verifyPolicyChange } from "./verification.js";
import { SessionEngine } from "./session-engine.js";
import type { ProxyFrameResult, ApprovalHook } from "./session.js";
import { AuditCorrelator } from "./audit-correlation.js";

/** @public */
export interface FrameSource {
  readonly destroyed: boolean;
  consume(maxBytes: number, onMessage: (line: string) => Promise<void>): Promise<void>;
  destroy(): void;
}
/** @public */
export interface FrameSink {
  readonly closed: boolean;
  send(line: string): Promise<void>;
  end(): void;
  destroy(): void;
}
/** @public */
export interface MessageTransport {
  readonly input: FrameSource;
  readonly output: FrameSink;
}
/** @public */
export interface UpstreamTransport extends MessageTransport {
  readonly stderr?: FrameSource;
  readonly exit: Promise<number>;
  readonly kill: (force?: boolean) => void | Promise<void>;
}
/** @public */
export interface TransportProxyOptions {
  readonly policy: PolicyDocument;
  readonly profileId: string;
  readonly client: MessageTransport;
  readonly connect: (context: { readonly shutdownGraceMs: number }) => UpstreamTransport;
  readonly maxPendingRequests?: number;
  readonly pendingRequestTtlMs?: number;
  readonly signal?: AbortSignal;
  readonly auditCompletion?: boolean;
  readonly measureLatency?: boolean;
  readonly writeAuditBatch?: (events: readonly AuditEvent[]) => void | Promise<void>;
  readonly writeAuditEvent: (event: AuditEvent) => void | Promise<void>;
  readonly writeOpsEvent?: (event: StdioProxyOpsEvent) => void | Promise<void>;
  readonly approvalHookAvailable?: boolean;
  readonly approveToolCall?: ApprovalHook;
  readonly approvalTimeoutMs?: number;
  readonly shutdownGraceMs?: number;
  readonly maxFrameBytes?: number;
  readonly maxJsonDepth?: number;
  readonly reloadVerification?: { readonly cases: unknown };
  readonly policyReloadSource?: PolicyReloadSource;
}

/** @public */
export type PolicyReloadUpdate =
  | {
      readonly status: "accepted";
      readonly verification?: { readonly cases: unknown };
      readonly onOutcome?: (event: Extract<StdioProxyOpsEvent, { kind: "policy" }>) => void;
      readonly policy: PolicyDocument;
    }
  | {
      readonly status: "rejected";
      readonly reasonCode: PolicyReloadRejectionCode;
    };

/** @public */
export interface PolicyReloadSource {
  readonly subscribe: (listener: (update: PolicyReloadUpdate) => void | Promise<void>) => () => void;
}

/** @public */
export interface StdioProxyResult {
  readonly exitCode: number;
}

class AuditFailure extends Error {}

const defaultShutdownGraceMs = 1_000;
const defaultMaxFrameBytes = 1_048_576;

function noop(): void {}

type MutableStdioProxyMetrics = {
  -readonly [Key in keyof StdioProxyMetrics]: StdioProxyMetrics[Key];
};

type StreamCompletion =
  | {
      readonly status: "completed";
    }
  | {
      readonly status: "failed";
      readonly error: unknown;
    };

interface UpstreamExitResult {
  readonly exitCode: number;
  readonly forcedStreamClosure: boolean;
}

/** @public */
export async function runTransportProxy(options: TransportProxyOptions): Promise<StdioProxyResult> {
  if (options.signal?.aborted) return { exitCode: 1 };
  let activePolicy = structuredClone(options.policy);
  const requiredVerification = structuredClone(options.reloadVerification);
  const startedAt = Date.now();
  const profile = activePolicy.profiles.find((item) => item.id === options.profileId);
  if (!profile) {
    return { exitCode: 3 };
  }

  const shutdownGraceMs = resolveNonNegativeInteger(options.shutdownGraceMs, defaultShutdownGraceMs);
  const maxFrameBytes = resolvePositiveInteger(options.maxFrameBytes, defaultMaxFrameBytes);
  const auditCorrelator = new AuditCorrelator();
  let session: SessionEngine;
  try {
    session = new SessionEngine({
      auditCompletion: options.auditCompletion === true,
      policy: activePolicy,
      profileId: options.profileId,
      approvalHookAvailable: Boolean(options.approveToolCall ?? options.approvalHookAvailable),
      ...(options.approvalTimeoutMs !== undefined ? { approvalTimeoutMs: options.approvalTimeoutMs } : {}),
      maxFrameBytes,
      ...(options.maxPendingRequests !== undefined ? { maxPendingRequests: options.maxPendingRequests } : {}),
      ...(options.pendingRequestTtlMs !== undefined ? { pendingRequestTtlMs: options.pendingRequestTtlMs } : {}),
      auditCorrelator,
      ...(options.maxJsonDepth !== undefined ? { maxJsonDepth: options.maxJsonDepth } : {})
    });
  } catch {
    return { exitCode: 3 };
  }
  let upstream: UpstreamTransport;
  try {
    upstream = options.connect({ shutdownGraceMs });
  } catch {
    return { exitCode: 4 };
  }

  let fatalExitCode: number | undefined;
  const latency = options.measureLatency
    ? { evaluation: bucket(), approval: bucket(), audit: bucket(), transport: bucket() }
    : undefined;
  function observe(key: keyof LatencyHistograms, start: number) {
    if (!latency) return;
    const ms = performance.now() - start;
    const i = LATENCY_BOUNDS_MS.findIndex((b) => ms <= b);
    const bins = latency[key],
      index = i < 0 ? LATENCY_BOUNDS_MS.length : i;
    bins[index] = (bins[index] ?? 0) + 1;
  }
  const metrics: MutableStdioProxyMetrics = {
    ...(latency ? { latency } : {}),
    clientFrames: 0,
    upstreamFrames: 0,
    clientFramesForwarded: 0,
    upstreamFramesForwarded: 0,
    clientDenials: 0,
    upstreamDenials: 0,
    protocolResponsesWritten: 0,
    auditEventsWritten: 0,
    auditWriteFailures: 0,
    policyReloadsApplied: 0,
    policyReloadsRejected: 0
  };

  const send = (sink: FrameSink, line: string) => {
    if (!latency) return sink.send(line);
    const start = performance.now();
    const pending = sink.send(line);
    const record = () => observe("transport", start);
    void pending.then(record, record);
    return pending;
  };
  const recordAudit = async (events: readonly AuditEvent[]): Promise<void> => {
    if (!events.length) return;
    const start = latency ? performance.now() : 0;
    try {
      if (events.length > 1 && options.writeAuditBatch && profile.audit.onFailure === "fail_closed") {
        try {
          await options.writeAuditBatch(events.map((e) => session.stampAudit(e)));
          metrics.auditEventsWritten += events.length;
        } catch {
          metrics.auditWriteFailures++;
          throw new AuditFailure("audit batch write failed");
        }
        return;
      }
      for (const event of events) {
        try {
          await options.writeAuditEvent(session.stampAudit(event));
          metrics.auditEventsWritten++;
        } catch {
          metrics.auditWriteFailures++;
          if (profile.audit.onFailure === "fail_closed") throw new AuditFailure("audit write failed");
        }
      }
    } finally {
      observe("audit", start);
    }
  };
  const recordOps = async (event: StdioProxyOpsEvent): Promise<void> => {
    try {
      await options.writeOpsEvent?.(event);
    } catch {
      // Ops telemetry is diagnostic only. Audit failure policy remains the security gate.
    }
  };
  const approvals = new Set<Promise<void>>();
  const backgroundFailure = Promise.withResolvers<never>();
  let stopped = false;
  let sessionOperationQueue = Promise.resolve();
  const runSessionOperation = <Result>(operation: () => Result | Promise<Result>): Promise<Result> => {
    const result = sessionOperationQueue.then(() => {
      if (stopped) throw new Error("session stopped");
      return operation();
    });
    sessionOperationQueue = result.then(
      () => undefined,
      (error: unknown) => {
        if (!stopped) {
          fatalExitCode = error instanceof AuditFailure ? 5 : 1;
        }
        stopped = true;
      }
    );
    return result;
  };
  let policyOpsQueue = Promise.resolve();
  let unsubscribePolicyReload = noop;
  let policyReloadClosed = false;
  const closePolicyReload = (): void => {
    if (policyReloadClosed) {
      return;
    }
    policyReloadClosed = true;
    unsubscribePolicyReload();
  };
  const finish = async (exitCode: number): Promise<StdioProxyResult> => {
    closePolicyReload();
    stopped = true;
    session.cancelApprovals();
    await Promise.all(approvals);
    await sessionOperationQueue;
    await policyOpsQueue;
    exitCode = fatalExitCode ?? exitCode;
    await recordOps(createStopOpsEvent(options.profileId, exitCode, startedAt, metrics));
    return { exitCode };
  };
  await recordOps(createStartOpsEvent(options.profileId, maxFrameBytes, options.maxJsonDepth, metrics));

  const recordPolicyUpdate = async (update: PolicyReloadUpdate): Promise<void> => {
    let rejectionCode: PolicyReloadRejectionCode | undefined;
    let commitPolicyReplacement: (() => number) | undefined;
    const candidate = update.status === "accepted" ? structuredClone(update.policy) : undefined;
    const verification =
      requiredVerification ?? (update.status === "accepted" ? structuredClone(update.verification) : undefined);
    let change: PolicyChange | undefined;
    const prepare = () => {
      if (update.status === "accepted" && candidate) {
        const nextProfile = candidate.profiles.find((item) => item.id === options.profileId);
        if (!nextProfile) {
          rejectionCode = "profile_missing";
        } else if (!auditPoliciesEqual(profile.audit, nextProfile.audit)) {
          rejectionCode = "audit_changed";
        } else {
          try {
            if (verification) {
              change = verifyPolicyChange(
                activePolicy,
                {
                  policy: candidate,
                  profileId: options.profileId,
                  limits: { maxFrameBytes, maxJsonDepth: options.maxJsonDepth ?? 64 }
                },
                verification.cases
              );
              if (change.verification !== "passed") {
                rejectionCode = change.verification;
                return;
              }
            }
            commitPolicyReplacement = session.preparePolicyReplacement(candidate);
          } catch {
            rejectionCode = "runtime_validation_failed";
          }
        }
      }
    };
    const gated = update.status === "accepted" && verification !== undefined;
    if (!gated) prepare();
    await runSessionOperation(() => {
      if (gated) prepare();
      let event: Extract<StdioProxyOpsEvent, { kind: "policy" }>;
      if (update.status === "rejected") {
        metrics.policyReloadsRejected += 1;
        event = createPolicyReloadRejectedOpsEvent(options.profileId, update.reasonCode, metrics);
      } else if (rejectionCode) {
        metrics.policyReloadsRejected += 1;
        event = createPolicyReloadRejectedOpsEvent(options.profileId, rejectionCode, metrics);
      } else {
        try {
          if (!commitPolicyReplacement || !candidate) {
            throw new TypeError("validated policy replacement was not prepared");
          }
          const revision = commitPolicyReplacement();
          activePolicy = candidate;
          metrics.policyReloadsApplied += 1;
          event = createPolicyReloadAppliedOpsEvent(options.profileId, revision, metrics);
        } catch {
          metrics.policyReloadsRejected += 1;
          event = createPolicyReloadRejectedOpsEvent(options.profileId, "runtime_validation_failed", metrics);
        }
      }
      if (change) event = { ...event, change };
      policyOpsQueue = policyOpsQueue.then(() => recordOps(event));
      if (update.status === "accepted" && update.onOutcome) {
        try {
          update.onOutcome(structuredClone(event));
        } catch {
          /* Observers cannot undo a committed reload. */
        }
      }
    });
  };
  try {
    unsubscribePolicyReload = options.policyReloadSource?.subscribe(recordPolicyUpdate) ?? unsubscribePolicyReload;
  } catch {
    await requestUpstreamTermination(upstream, true);
    return await finish(1);
  }
  const stderrDone = captureStreamCompletion(
    observeUpstreamStderr(upstream.stderr, options.profileId, recordAudit, maxFrameBytes, auditCorrelator)
  );

  const sendClientResult = async (result: ProxyFrameResult) => {
    await recordAudit(result.auditEvents);
    if (options.signal?.aborted) return;
    if (result.responseLine) {
      metrics.protocolResponsesWritten += 1;
      if (!result.forwardLine) {
        metrics.clientDenials += 1;
      }
      await send(options.client.output, result.responseLine);
    }
    if (result.forwardLine) {
      metrics.clientFramesForwarded += 1;
      await send(upstream.output, result.forwardLine);
    }
  };

  const clientDone = options.client.input.consume(maxFrameBytes, async (line) => {
    if (stopped) return;
    await runSessionOperation(() => {
      metrics.clientFrames += 1;
      const start = latency ? performance.now() : 0;
      const frame = options.approveToolCall
        ? session.beginClientLine(line, options.approveToolCall)
        : session.handleClientLine(line);
      observe("evaluation", start);
      if (!("ready" in frame)) return sendClientResult(frame);

      // Only hook latency leaves the queue. Revalidation, registration, audit and write
      // form one ordered operation, including when a policy replacement races the hook.
      const waitStart = latency ? performance.now() : 0;
      const task = frame.ready
        .then((commit) => {
          observe("approval", waitStart);
          if (stopped) return;
          return runSessionOperation(() => sendClientResult(commit()));
        })
        .catch(backgroundFailure.reject)
        .finally(() => approvals.delete(task));
      approvals.add(task);
      return recordAudit(frame.auditEvents);
    });
  });

  const upstreamDone = captureStreamCompletion(
    upstream.input.consume(maxFrameBytes, async (line) => {
      await runSessionOperation(async () => {
        metrics.upstreamFrames += 1;
        const start = latency ? performance.now() : 0;
        const result = session.handleServerLine(line);
        observe("evaluation", start);
        await recordAudit(result.auditEvents);
        if (options.signal?.aborted) return;
        if (result.responseLine) {
          metrics.protocolResponsesWritten += 1;
          if (!result.forwardLine) {
            metrics.upstreamDenials += 1;
          }
          if (!upstream.output.closed) await send(upstream.output, result.responseLine);
        }
        if (result.forwardLine) {
          metrics.upstreamFramesForwarded += 1;
          await send(options.client.output, result.forwardLine);
        }
      });
    })
  );

  // EOF can win the initial race while the child is still draining. Keep abort
  // observable through shutdown and release grace timers even if exit never settles.
  const cancelled = Promise.withResolvers<number>();
  const interruptible = <T>(work: Promise<T>) =>
    options.signal ? Promise.race([backgroundFailure.promise, work]) : work;
  const cancel = () => {
    stopped = true;
    session.cancelApprovals();
    backgroundFailure.reject(new Error("session stopped"));
    cancelled.resolve(-1);
  };
  options.signal?.addEventListener("abort", cancel, { once: true });
  if (options.signal?.aborted) cancel();
  try {
    const exit = upstream.exit.catch(() => -1);
    const upstreamExit = options.signal ? Promise.race([exit, cancelled.promise]) : exit;
    const first = await Promise.race([
      backgroundFailure.promise,
      clientDone.then(() => "client" as const),
      upstreamDone.then((completion) => {
        if (completion.status === "failed") {
          throw completion.error;
        }
        return "upstream-output" as const;
      }),
      upstreamExit
    ]);

    if (first === "client") {
      if (approvals.size) {
        await new Promise<void>((resolve) => setImmediate(resolve));
        session.cancelApprovals();
        await Promise.all(approvals);
        if (fatalExitCode) throw new Error("approval commit failed");
      }
      upstream.output.end();
      const shutdown = await interruptible(waitForUpstreamExitOrKill(upstream, upstreamExit, shutdownGraceMs, -2));
      await interruptible(requireStreamCompletion(upstreamDone, upstream.input, shutdown.forcedStreamClosure));
      await interruptible(requireStreamCompletion(stderrDone, upstream.stderr, shutdown.forcedStreamClosure));
      return await finish(
        await normalizeUpstreamExit(shutdown.exitCode, options.profileId, recordAudit, auditCorrelator)
      );
    }

    session.cancelApprovals();
    if (first === "upstream-output") {
      const shutdown = await interruptible(waitForUpstreamExitOrKill(upstream, upstreamExit, shutdownGraceMs, -3));
      await interruptible(requireStreamCompletion(stderrDone, upstream.stderr, shutdown.forcedStreamClosure));
      return await finish(
        await normalizeUpstreamExit(shutdown.exitCode, options.profileId, recordAudit, auditCorrelator)
      );
    }

    await interruptible(requireStreamCompletion(upstreamDone, upstream.input, false));
    await interruptible(requireStreamCompletion(stderrDone, upstream.stderr, false));
    return await finish(await normalizeUpstreamExit(first, options.profileId, recordAudit, auditCorrelator));
  } catch (error) {
    if (error instanceof AuditFailure) {
      fatalExitCode = 5;
    } else {
      fatalExitCode ??= 1;
    }
    stopped = true;
    session.cancelApprovals();
    await requestUpstreamTermination(upstream, true);
    upstream.output.destroy();
    upstream.stderr?.destroy();
    return await finish(fatalExitCode);
  } finally {
    options.signal?.removeEventListener("abort", cancel);
    closePolicyReload();
    await sessionOperationQueue;
    await policyOpsQueue;
    options.client.input.destroy();
    upstream.input.destroy();
  }
}

function captureStreamCompletion(operation: Promise<void>): Promise<StreamCompletion> {
  return operation.then(
    () => ({ status: "completed" }),
    (error: unknown) => ({ status: "failed", error })
  );
}

async function requireStreamCompletion(
  completionPromise: Promise<StreamCompletion>,
  stream: FrameSource | undefined,
  allowForcedPrematureClose: boolean
): Promise<void> {
  const completion = await completionPromise;
  if (completion.status === "completed") {
    return;
  }
  if (allowForcedPrematureClose && stream?.destroyed && isPrematureCloseError(completion.error)) {
    return;
  }
  throw completion.error;
}

function isPrematureCloseError(error: unknown): boolean {
  return (
    error instanceof Error &&
    "code" in error &&
    (error as Error & { readonly code?: string }).code === "ERR_STREAM_PREMATURE_CLOSE"
  );
}

/** @public */
export function formatStdioOpsEventJsonLine(event: StdioProxyOpsEvent): string {
  return `${JSON.stringify(event)}\n`;
}

function createStartOpsEvent(
  profileId: string,
  maxFrameBytes: number,
  maxJsonDepth: number | undefined,
  metrics: StdioProxyMetrics
): StdioProxyOpsEvent {
  return {
    schemaVersion: "msp.ops-event.v1",
    timestamp: new Date().toISOString(),
    kind: "lifecycle",
    event: "proxy.start",
    profileId,
    maxFrameBytes,
    ...(maxJsonDepth !== undefined ? { maxJsonDepth } : {}),
    metrics: snapshotMetrics(metrics)
  };
}

function createStopOpsEvent(
  profileId: string,
  exitCode: number,
  startedAt: number,
  metrics: StdioProxyMetrics
): StdioProxyOpsEvent {
  return {
    schemaVersion: "msp.ops-event.v1",
    timestamp: new Date().toISOString(),
    kind: "lifecycle",
    event: "proxy.stop",
    profileId,
    exitCode,
    elapsedMs: Math.max(0, Date.now() - startedAt),
    metrics: snapshotMetrics(metrics)
  };
}

function bucket() {
  return Array<number>(LATENCY_BOUNDS_MS.length + 1).fill(0);
}
function snapshotMetrics(metrics: StdioProxyMetrics): StdioProxyMetrics {
  return {
    ...(metrics.latency ? { latency: structuredClone(metrics.latency) } : {}),
    clientFrames: metrics.clientFrames,
    upstreamFrames: metrics.upstreamFrames,
    clientFramesForwarded: metrics.clientFramesForwarded,
    upstreamFramesForwarded: metrics.upstreamFramesForwarded,
    clientDenials: metrics.clientDenials,
    upstreamDenials: metrics.upstreamDenials,
    protocolResponsesWritten: metrics.protocolResponsesWritten,
    auditEventsWritten: metrics.auditEventsWritten,
    auditWriteFailures: metrics.auditWriteFailures,
    policyReloadsApplied: metrics.policyReloadsApplied,
    policyReloadsRejected: metrics.policyReloadsRejected
  };
}

function createPolicyReloadAppliedOpsEvent(
  profileId: string,
  revision: number,
  metrics: StdioProxyMetrics
): Extract<StdioProxyOpsEvent, { kind: "policy" }> {
  return {
    schemaVersion: "msp.ops-event.v1",
    timestamp: new Date().toISOString(),
    kind: "policy",
    event: "policy.reload_applied",
    profileId,
    revision,
    metrics: snapshotMetrics(metrics)
  };
}

function createPolicyReloadRejectedOpsEvent(
  profileId: string,
  reasonCode: PolicyReloadRejectionCode,
  metrics: StdioProxyMetrics
): Extract<StdioProxyOpsEvent, { kind: "policy" }> {
  return {
    schemaVersion: "msp.ops-event.v1",
    timestamp: new Date().toISOString(),
    kind: "policy",
    event: "policy.reload_rejected",
    profileId,
    reasonCode,
    metrics: snapshotMetrics(metrics)
  };
}

function auditPoliciesEqual(left: AuditPolicy, right: AuditPolicy): boolean {
  return (
    left.destination === right.destination &&
    left.path === right.path &&
    left.onFailure === right.onFailure &&
    left.includeRawArguments === right.includeRawArguments &&
    left.includeFullPaths === right.includeFullPaths
  );
}

async function waitForUpstreamExitOrKill(
  upstream: UpstreamTransport,
  upstreamExit: Promise<number>,
  shutdownGraceMs: number,
  timeoutExitCode: -2 | -3
): Promise<UpstreamExitResult> {
  const timeoutExit = new Promise<UpstreamExitResult>((resolve) => {
    const timer = setTimeout(
      () => {
        void requestUpstreamTermination(upstream, false);
        const forceTimer = setTimeout(async () => {
          await requestUpstreamTermination(upstream, true);
          upstream.output.destroy();
          upstream.input.destroy();
          upstream.stderr?.destroy();
          resolve({ exitCode: timeoutExitCode, forcedStreamClosure: true });
        }, 250);
        upstreamExit.finally(() => {
          clearTimeout(forceTimer);
          resolve({ exitCode: timeoutExitCode, forcedStreamClosure: false });
        });
      },
      Math.max(0, shutdownGraceMs)
    );
    upstreamExit.finally(() => clearTimeout(timer));
  });
  return Promise.race([upstreamExit.then((exitCode) => ({ exitCode, forcedStreamClosure: false })), timeoutExit]);
}

async function requestUpstreamTermination(upstream: UpstreamTransport, force: boolean): Promise<void> {
  const termination = Promise.resolve()
    .then(() => upstream.kill(force))
    .catch(() => undefined);
  let timeout: ReturnType<typeof setTimeout> | undefined;
  try {
    await Promise.race([
      termination,
      new Promise<void>((resolve) => {
        timeout = setTimeout(resolve, 1_000);
      })
    ]);
  } finally {
    if (timeout) {
      clearTimeout(timeout);
    }
  }
}

async function normalizeUpstreamExit(
  exitCode: number,
  profileId: string,
  recordAudit: (events: readonly AuditEvent[]) => Promise<void>,
  auditCorrelator: AuditCorrelator
): Promise<number> {
  if (exitCode === 0) {
    return 0;
  }

  await recordAudit([
    createAuditEvent({
      kind: "error",
      profileId,
      decision: {
        schemaVersion: "msp.decision.v1",
        action: "deny",
        evidence: [
          {
            code: "runtime.upstream_exit",
            reason:
              exitCode === -2
                ? "upstream process did not exit after client input closed"
                : exitCode === -3
                  ? "upstream process did not exit after stdout closed"
                  : exitCode === -1
                    ? "upstream process failed before reporting an exit code"
                    : `upstream process exited with code ${exitCode}`
          }
        ]
      },
      redaction: {
        applied: false,
        counts: {}
      },
      correlation: auditCorrelator.createCorrelation()
    })
  ]);
  return 4;
}

async function observeUpstreamStderr(
  stderr: FrameSource | undefined,
  profileId: string,
  recordAudit: (events: readonly AuditEvent[]) => Promise<void>,
  maxFrameBytes: number,
  auditCorrelator: AuditCorrelator
): Promise<void> {
  if (!stderr) {
    return;
  }

  let lineCount = 0;
  await stderr.consume(maxFrameBytes, async () => {
    lineCount += 1;
  });

  if (lineCount === 0) {
    return;
  }

  await recordAudit([
    createAuditEvent({
      kind: "error",
      profileId,
      decision: {
        schemaVersion: "msp.decision.v1",
        action: "deny",
        evidence: [
          {
            code: "runtime.upstream_stderr",
            reason: `upstream stderr produced ${lineCount} line(s); content redacted`
          }
        ]
      },
      redaction: {
        applied: true,
        counts: {
          stderr_line: lineCount
        }
      },
      correlation: auditCorrelator.createCorrelation()
    })
  ]);
}

function resolvePositiveInteger(value: number | undefined, fallback: number): number {
  if (value === undefined || !Number.isSafeInteger(value) || value < 1) {
    return fallback;
  }
  return value;
}

function resolveNonNegativeInteger(value: number | undefined, fallback: number): number {
  if (value === undefined || !Number.isSafeInteger(value) || value < 0) {
    return fallback;
  }
  return value;
}
