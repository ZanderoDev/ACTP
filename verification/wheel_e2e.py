"""Exercise the installed ACTP wheel, independent of the source tree."""
import http.client
import time
from concurrent.futures import ThreadPoolExecutor
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
from contextlib import contextmanager

# Real stdio process, deterministic local side effects, no external credentials.
PEER = """
import json, sys
for line in sys.stdin:
    msg = json.loads(line)
    if "id" not in msg:
        continue
    result = {}
    if msg["method"] == "initialize":
        result = {"protocolVersion": msg["params"]["protocolVersion"], "capabilities":{"tools":{}},
                  "serverInfo":{"name":"fixture","version":"1"}}
    if msg["method"] == "tools/list":
        result = {"tools":[{"name":name,"inputSchema":{"type":"object","properties":{}}}
                           for name in ("getInfo","commit")]}
    if msg["method"] == "tools/call":
        if msg["params"]["name"] == "commit":
            with open(sys.argv[1], "a") as stream:
                print("write",file=stream)
            if sys.argv[2] == "interrupt":
                # Wait for EOF from the killed gateway before exiting.
                sys.stdin.read()
                break
        result = {"content":[{"type":"text","text":"sample"}]}
    print(json.dumps({"jsonrpc":"2.0","id":msg["id"],"result":result}),flush=True)
"""


def run(home, interrupt=False):
    cli = [str(Path(sys.executable).with_name("actp.exe" if os.name == "nt" else "actp")),
           "--home", str(home)]
    log = home / "effects"

    def command(*args):
        return json.loads(subprocess.check_output([*cli, *args], cwd=home, timeout=20))

    @contextmanager
    def gateway():
        with subprocess.Popen([*cli, "serve", "--port", "0"], cwd=home, stderr=subprocess.PIPE,
                              text=True) as proc:
            try:
                line = proc.stderr.readline()
                port = int(re.search(r"127\.0\.0\.1:(\d+)", line)[1])
                yield port, proc
            finally:
                proc.kill()
                proc.wait(timeout=5)

    def call(port, name, args, compat=False, expected=200):
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
        try:
            body = {"jsonrpc":"2.0", "id":1, "method":"tools/call",
                    "params":{"name":name, "arguments":args}}
            conn.request("POST", "/mcp/compat" if compat else "/mcp", json.dumps(body),
                         {"Content-Type":"application/json","MCP-Protocol-Version":"2026-07-28",
                          "Authorization":"Bearer " + token["bearer_token"]})
            reply = conn.getresponse()
            payload = json.loads(reply.read())
            assert reply.status == expected, reply.status
            if expected == 200:
                return payload["result"]["structuredContent"]
        finally:
            conn.close()

    token = command("tokens","create","--harness","test","--principal","qa:client")
    command("bind","--name","demo","--",sys.executable,"-c",PEER,str(log), "interrupt" if interrupt else "normal")
    plan = {"plan":"return demo.commit()"}
    with gateway() as (port, active):
        assert call(port,"actp.run",{"plan":"return demo.getInfo()"})["fp"]["content_withheld"]
        pending = call(port,"actp.run",plan)
        assert pending["code"] == "APPROVAL_REQUIRED" and not log.exists()
        aid = pending["approval_id"]
        command("approve",aid)
    with gateway() as (port, active):
        assert call(port,"demo.commit",{},True)["code"] == "APPROVAL_REQUIRED"
        assert not log.exists()
        retry = dict(plan, approval_id=aid)
        if interrupt:
            with ThreadPoolExecutor(1) as pool:
                pending_call = pool.submit(call, port, "actp.run", retry)
                deadline = time.monotonic() + 6
                while not log.exists() or not log.stat().st_size:
                    if time.monotonic() >= deadline:
                        raise TimeoutError("Missing upstream receipt")
                    time.sleep(0.01)
                active.kill()
                active.wait(timeout=5)
                try:
                    pending_call.result(timeout=5)
                except (ConnectionError, http.client.RemoteDisconnected):
                    pass
                else:
                    raise AssertionError("Unexpected acknowledgement")
            with gateway() as (restarted, _):
                assert any(a["approval_id"] == aid and a["status"] == "UNKNOWN"
                           for a in command("approvals","list")["approvals"])
                assert call(restarted,"actp.run",retry)["code"] == "INVALID_APPROVAL"
                assert log.read_text().splitlines() == ["write"]
            print("PASS interrupted write reconciled against receipt: UNKNOWN, no replay")
            return
        assert call(port,"actp.run",retry)["ok"]
        assert call(port,"actp.run",retry)["code"] == "INVALID_APPROVAL"
        assert log.read_text().splitlines() == ["write"]
        command("tokens","revoke",token["token_id"])
        call(port,"actp.run",plan,expected=401)
    with gateway() as (port, active):
        assert any(a["approval_id"] == aid and a["status"] == "CONSUMED"
                   for a in command("approvals","list")["approvals"])
        call(port,"actp.run",plan,expected=401)
        assert log.read_text().splitlines() == ["write"]
    print("PASS installed wheel: HTTP + stdio, native/compat, 2 restarts, 1 write, replay and revocation")


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("Assertions must be enabled")
    with tempfile.TemporaryDirectory() as root:
        run(Path(root))
    if os.name == "posix":
        with tempfile.TemporaryDirectory() as root:
            run(Path(root), interrupt=True)
