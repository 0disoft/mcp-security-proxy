import type { FrameSource, FrameSink, MessageTransport } from "./transport-runner.js";

// A single consumer, ordered bounded messages, and separate half-close and abort semantics.
class Channel implements FrameSource, FrameSink {
  private queue: string[] = [];
  private bytes = 0;
  private wake = Promise.withResolvers<void>();
  private reading = false;
  destroyed = false;
  closed = false;
  async send(line: string) {
    const bytes = Buffer.byteLength(line);
    if (this.closed || this.queue.length >= 256 || this.bytes + bytes > 16777216)
      throw new Error("memory channel unavailable");
    this.bytes += bytes;
    this.queue.push(line);
    this.wake.resolve();
  }
  end() {
    this.closed = true;
    this.wake.resolve();
  }
  destroy() {
    this.destroyed = true;
    this.queue = [];
    this.bytes = 0;
    this.end();
  }
  async consume(maxBytes: number, handler: (line: string) => Promise<void>) {
    if (this.reading) throw new Error("channel already consumed");
    this.reading = true;
    try {
      while (!this.destroyed) {
        const line = this.queue.shift();
        if (line === undefined) {
          if (this.closed) return;
          this.wake = Promise.withResolvers<void>();
          await this.wake.promise;
          continue;
        }
        const bytes = Buffer.byteLength(line);
        this.bytes -= bytes;
        await handler(bytes > maxBytes ? "x".repeat(maxBytes + 1) : line);
      }
    } finally {
      this.destroy();
    }
  }
}
/** @public */
export function createMemoryTransportPair(): readonly [MessageTransport, MessageTransport] {
  const a = new Channel(),
    b = new Channel();
  return [
    { input: a, output: b },
    { input: b, output: a }
  ];
}
