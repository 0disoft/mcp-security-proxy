import { createApprovalDisplay, resolveRequirements } from "@0disoft/mcp-security-proxy-runtime";
import { fork } from "node:child_process";
import { openSync, closeSync } from "node:fs";
import type { ApprovalRequest, ApprovalHook } from "@0disoft/mcp-security-proxy-runtime";

export function promptText(request: ApprovalRequest, remaining: number) {
  const model = createApprovalDisplay(request);
  const { approvalId } = model;
  const lines = [
    "MCP Security Proxy | One-time approval",
    "Profile  " + model.profileId,
    ...(model.serverId ? ["Server  " + model.serverId, "Revision  " + model.revision] : []),
    "Tool     " + model.tool,
    "Definition changed  " +
      (model.definitionChanged === null ? "not checked" : model.definitionChanged ? "yes" : "no"),
    "Capabilities  " + model.capabilities.join(", "),
    ...model.reasons.map((r) =>
      [r.bindingId ? "Approve  " + r.bindingId + " " + r.capability : "", "Rule  " + (r.ruleId ?? "(none)"), r.code]
        .filter(Boolean)
        .join("  ")
    ),
    "Redacted facts  " + (model.facts.map((f) => f.kind + " x " + f.count).join(", ") || "none"),
    "Request  " + approvalId,
    "Time left at dispatch  " + Math.ceil(remaining / 1000) + " seconds",
    "Enter denies. Type cancel to dismiss or allow " + approvalId.slice(0, 8) + " to allow once.",
    "> "
  ];
  return lines.join("\n");
}

export function terminalPrompt(request: ApprovalRequest, remaining: number): Promise<boolean> {
  const { signal, approvalId } = request;
  if (process.stdin.isTTY || process.stdout.isTTY || process.platform === "win32" || signal.aborted || remaining <= 0)
    return Promise.resolve(false);
  const text = promptText(request, remaining);
  const tty = openSync("/dev/tty", "r+");
  try {
    const child = fork(new URL("./approval-child.js", import.meta.url), [], {
      stdio: [tty, tty, tty, "ipc"],
      execArgv: [],
      env: {}
    });
    return new Promise((resolve) => {
      let approved = false;
      const stop = () => {
        approved = false;
        child.kill("SIGKILL");
      };
      signal.addEventListener("abort", stop, { once: true });
      child.once("error", stop);
      child.once("message", (response) => {
        approved = !signal.aborted && response === approvalId;
      });
      child.once("close", (code) => {
        signal.removeEventListener("abort", stop);
        resolve(code === 0 && !signal.aborted && approved);
      });
      child.send({ approvalId, text, remaining }, (error) => {
        if (error) stop();
      });
    });
  } finally {
    closeSync(tty);
  }
}

export function createTerminalApproval(timeoutMs: number, prompt = terminalPrompt): ApprovalHook {
  let queue = Promise.resolve();
  return (request) => {
    const deadline = performance.now() + timeoutMs;
    const result = queue.then(async () => {
      const remaining = Math.floor(deadline - performance.now());
      if (remaining <= 0 || request.signal.aborted) return resolveRequirements(request, false);
      const approved = await prompt(request, remaining);
      return resolveRequirements(request, !request.signal.aborted && approved === true);
    });
    queue = result.then(
      () => undefined,
      () => undefined
    );
    return result;
  };
}
