"""Linux installed-wheel HTTP soak. No external traffic or model charges."""
import argparse
import concurrent.futures
import http.client
import json
import math
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import time
import threading


def run(home, seconds):
    cli = [str(Path(sys.executable).with_name("actp")), "--home", str(home)]
    env = dict(os.environ, TMPDIR=str(home))
    token = json.loads(subprocess.check_output(
        [*cli, "tokens", "create", "--harness", "soak", "--principal", "load"],
        env=env, timeout=10))["bearer_token"]
    headers = {"Content-Type": "application/json", "Authorization": "Bearer " + token,
               "MCP-Protocol-Version": "2026-07-28"}
    with subprocess.Popen([*cli, "serve", "--port", "0"], env=env,
                          stderr=subprocess.PIPE, text=True) as proc:
        try:
            port = int(re.search(r"127\.0\.0\.1:(\d+)", proc.stderr.readline())[1])
            # Drain diagnostic output so it cannot throttle the gateway.
            def drain():
                for _ in proc.stderr:
                    pass
            reader = threading.Thread(target=drain, daemon=True)
            reader.start()

            def resources():
                return {"fds": len(list(Path(f"/proc/{proc.pid}/fd").iterdir())),
                        "spills": len(list(home.glob("actp_cas_*/*.json")))}

            def request(i):
                value = i * 100 + rounds % 100
                body = json.dumps({"jsonrpc":"2.0","id":i,"method":"tools/call",
                    "params":{"name":"actp.run","arguments":{"session_handle":f"user-{i}",
                    "plan":f"return [{value}, 2, 3] | slice(0, 1)"}}})
                start = time.monotonic()
                conn = http.client.HTTPConnection("127.0.0.1", port, timeout=8)
                try:
                    conn.request("POST", "/mcp", body, headers)
                    res = conn.getresponse()
                    payload = json.loads(res.read())
                    result = payload["result"]["structuredContent"]
                    if (res.status != 200 or payload["id"] != i or not result["ok"]
                            or result["val"] != [value] or result["session_handle"] != f"user-{i}"):
                        raise RuntimeError("wrong response")
                finally:
                    conn.close()
                return (time.monotonic()-start)*1000

            with concurrent.futures.ThreadPoolExecutor(20) as pool:
                rounds = 0
                list(pool.map(request, range(20)))
                time.sleep(1)
                before = resources()
                started = time.monotonic()
                times = []
                while time.monotonic()-started < seconds:
                    times.extend(pool.map(request, range(20)))
                    rounds += 1
                    time.sleep(max(0, started + rounds - time.monotonic()))
                    if rounds % 300 == 0:
                        print(rounds, resources(), flush=True)
                duration = time.monotonic() - started
                time.sleep(1)
                after = resources()
                print(json.dumps(dict(requests=len(times), seconds=duration,
                    p95_ms=sorted(times)[math.ceil(.95*len(times))-1], before=before, after=after)))
                if any(after[k] > before[k] for k in after):
                    raise RuntimeError("resource growth after cooldown")
        finally:
            proc.terminate()
            proc.wait(timeout=10)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--seconds", type=int, default=3600)
    args = parser.parse_args()
    if args.seconds < 1:
        parser.error("positive duration required")
    with tempfile.TemporaryDirectory() as tmp:
        run(Path(tmp), args.seconds)
