import type { Readable, Writable } from "node:stream";
import { StringDecoder } from "node:string_decoder";
import {
  runTransportProxy,
  type TransportProxyOptions,
  type FrameSource,
  type MessageTransport,
  type UpstreamTransport,
  type StdioProxyResult
} from "./transport-runner.js";
export * from "./transport-runner.js";
/** @public */
export interface UpstreamCommand {
  readonly executable: string;
  readonly argv: readonly string[];
}

/** @public */
export interface UpstreamProcess {
  readonly stdin: Writable;
  readonly stdout: Readable;
  readonly stderr?: Readable;
  readonly exit: Promise<number>;
  readonly kill: (force?: boolean) => void | Promise<void>;
}

/** @public */
export interface UpstreamSpawnContext {
  readonly shutdownGraceMs: number;
}

/** @public */
export interface StdioProxyOptions extends Omit<TransportProxyOptions, "client" | "connect"> {
  readonly upstreamCommand: UpstreamCommand;
  readonly clientInput: Readable;
  readonly clientOutput: Writable;
  readonly spawnUpstream: (command: UpstreamCommand, context: UpstreamSpawnContext) => UpstreamProcess;
}
function source(input: Readable): FrameSource {
  return {
    get destroyed() {
      return input.destroyed;
    },
    consume: (limit, handle) => consumeFrames(input, limit, handle),
    destroy() {
      input.destroy();
    }
  };
}
/** @public */
export function stdioTransport(input: Readable, output: Writable): MessageTransport {
  return {
    input: source(input),
    output: {
      get closed() {
        return output.writableEnded || output.destroyed;
      },
      send: (line) => writeLine(output, line),
      end() {
        output.end();
      },
      destroy() {
        output.destroy();
      }
    }
  };
}
/** @public */
export function stdioUpstream(child: UpstreamProcess): UpstreamTransport {
  return {
    ...stdioTransport(child.stdout, child.stdin),
    exit: child.exit,
    kill: (force) => child.kill(force),
    ...(child.stderr ? { stderr: source(child.stderr) } : {})
  };
}
/** @public */
export function runStdioProxy(options: StdioProxyOptions): Promise<StdioProxyResult> {
  return runTransportProxy({
    ...options,
    client: stdioTransport(options.clientInput, options.clientOutput),
    connect: (context) => stdioUpstream(options.spawnUpstream(options.upstreamCommand, context))
  });
}
async function consumeFrames(
  input: Readable,
  maxFrameBytes: number,
  onLine: (line: string) => Promise<void>
): Promise<void> {
  const decoder = new StringDecoder("utf8");
  let buffer = "";
  let bytes = 0;
  let discardingOversizedFrame = false;

  const consumeText = async (text: string): Promise<void> => {
    let start = 0;
    while (start <= text.length) {
      const newline = text.indexOf("\n", start);
      if (newline === -1) {
        await consumeFragment(text.slice(start), false);
        return;
      }
      await consumeFragment(text.slice(start, newline), true);
      start = newline + 1;
    }
  };

  const consumeFragment = async (fragment: string, hasDelimiter: boolean): Promise<void> => {
    if (discardingOversizedFrame) {
      if (hasDelimiter) {
        resetFrame();
      }
      return;
    }

    const nextBytes = bytes + Buffer.byteLength(fragment, "utf8");
    const trailingCR = fragment.length ? fragment.endsWith("\r") : buffer.endsWith("\r");
    if (nextBytes > maxFrameBytes && !(nextBytes === maxFrameBytes + 1 && trailingCR)) {
      await onLine("x".repeat(maxFrameBytes + 1));
      buffer = "";
      bytes = 0;
      discardingOversizedFrame = true;
      if (hasDelimiter) {
        resetFrame();
      }
      return;
    }

    buffer += fragment;
    bytes = nextBytes;
    if (hasDelimiter) {
      const line = buffer.endsWith("\r") ? buffer.slice(0, -1) : buffer;
      resetFrame();
      await onLine(line);
    }
  };

  const resetFrame = (): void => {
    buffer = "";
    bytes = 0;
    discardingOversizedFrame = false;
  };

  for await (const chunk of input) {
    await consumeText(
      typeof chunk === "string" ? chunk : decoder.write(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk))
    );
  }

  const remaining = decoder.end();
  if (remaining.length > 0) {
    await consumeText(remaining);
  }
  if (!discardingOversizedFrame && buffer.length > 0) {
    await onLine(buffer.endsWith("\r") ? buffer.slice(0, -1) : buffer);
  }
}

async function writeLine(stream: Writable, line: string): Promise<void> {
  if (stream.destroyed || stream.writableEnded) {
    throw new Error("output stream is closed");
  }

  await new Promise<void>((resolve, reject) => {
    let settled = false;
    const cleanup = (): void => {
      stream.off("error", onError);
      stream.off("close", onClose);
    };
    const settle = (callback: () => void): void => {
      if (settled) {
        return;
      }
      settled = true;
      cleanup();
      callback();
    };
    const onError = (error: Error): void => settle(() => reject(error));
    const onClose = (): void => settle(() => reject(new Error("output stream closed before write completed")));

    stream.once("error", onError);
    stream.once("close", onClose);
    stream.write(`${line}\n`, (error?: Error | null) => {
      if (error) {
        // Writable invokes the callback before emitting its error event.
        // Keep the listener through that event, with a fallback for callback-only failures.
        setImmediate(onError, error);
        return;
      }
      settle(resolve);
    });
  });
}
