// Only the forked helper has the controlling terminal as stdio. Never read MCP frames here.
import { createInterface } from "node:readline";
if (process.send && process.stdin.isTTY && process.stdout.isTTY) {
  process.once("disconnect", () => process.exit(1));
  process.once(
    "message",
    ({ approvalId, text, remaining }: { approvalId: string; text: string; remaining: number }) => {
      const timer = setTimeout(() => process.exit(1), remaining);
      const input = createInterface({ input: process.stdin, terminal: false });
      let answered = false;
      input.once("close", () => {
        if (!answered) process.exit(1);
      });
      input.once("line", (line) => {
        answered = true;
        input.close();
        if (line !== "allow " + approvalId.slice(0, 8)) process.exit(1);
        process.send?.(approvalId, (error: Error | null) => {
          clearTimeout(timer);
          process.exit(error ? 1 : 0);
        });
      });
      process.stdout.write("\n" + text);
    }
  );
}
