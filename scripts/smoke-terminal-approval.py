"""POSIX-only end-to-end approval smoke. Run from the repository root after building."""

import fcntl
import json
import os
from pathlib import Path
import pty
import re
import select
import subprocess
import tempfile
import termios


CLI = ["node", "packages/cli/dist/main.js"]
UPSTREAM = """
require("node:readline").createInterface({input: process.stdin}).on("line", line => {
  const {id, method} = JSON.parse(line);
  const result = method === "tools/list" ? {tools: [{name: "run_command"}]} : {content: []};
  console.log(JSON.stringify({jsonrpc: "2.0", id, result}));
});
"""


def run(root):
    policy = json.loads(Path("fixtures/policies/local-dev.json").read_text())
    policy["profiles"][0]["rules"] = [
        {"id": "review", "action": "approval_required", "capabilities": ["shell"]}
    ]
    path, audit, ops = root / "policy", root / "audit", root / "ops"
    path.write_text(json.dumps(policy))
    master, slave = pty.openpty()

    def start():
        os.setsid()
        fcntl.ioctl(slave, termios.TIOCSCTTY, 0)

    def reply():
        if not select.select([proxy.stdout], [], [], 8)[0]:
            raise TimeoutError("no MCP reply")
        return json.loads(proxy.stdout.readline())

    def send(number, method, **kwargs):
        frame = dict(jsonrpc="2.0", id=number, method=method, **kwargs)
        proxy.stdin.write((json.dumps(frame) + "\n").encode())
        proxy.stdin.flush()

    args = CLI + [
        "run", "--policy", path, "--profile", "local", "--audit-log", audit,
        "--ops-log", ops, "--approval-ui", "terminal", "--approval-timeout-ms", "2500",
        "--", "node", "-e", UPSTREAM,
    ]
    try:
        with subprocess.Popen(
            args, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
            preexec_fn=start, pass_fds=(slave,),
        ) as proxy:
            try:
                send(1, "tools/list")
                assert reply()["result"]["tools"]
                previous = b""
                for number, answer in enumerate(["allow", "stale", "cancel", "deny", "timeout"], 2):
                    send(number, "tools/call", params={
                        "name": "run_command",
                        "arguments": {"command": "git", "args": ["private-marker"]},
                    })
                    text = b""
                    while b"> " not in text:
                        if not select.select([master], [], [], 4)[0]:
                            raise TimeoutError("no terminal prompt")
                        text += os.read(master, 4096)
                    assert b"private-marker" not in text and b"review" in text
                    code = re.search(rb"allow ([a-f0-9]{8}) to allow", text)[1]
                    if answer == "allow":
                        previous = code
                    if answer != "timeout":
                        response = {
                            "allow": b"allow " + code, "stale": b"allow " + previous,
                            "cancel": b"cancel", "deny": b"",
                        }[answer]
                        os.write(master, response + b"\n")
                    result = reply()
                    assert result["id"] == number
                    assert ("result" in result) == (answer == "allow")
                proxy.stdin.close()
                assert proxy.wait(timeout=6) == 0
            finally:
                if proxy.poll() is None:
                    proxy.kill()
    finally:
        os.close(master)
        os.close(slave)
    assert "private-marker" not in audit.read_text()
    summary = json.loads(subprocess.check_output(
        CLI + ["audit", "summary", "--input", audit, "--ops-log", ops, "--json"]
    ))
    assert summary["approved"] == 1 and summary["denied"] == 4
    print("Terminal approval and audit smoke passed")


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("Run without Python optimization to enable assertions")
    with tempfile.TemporaryDirectory() as directory:
        run(Path(directory))
