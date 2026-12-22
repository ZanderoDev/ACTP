"""Independent MCP SDK interoperability and repeatable loopback latency checks."""
import argparse
import asyncio
from contextlib import AsyncExitStack, ExitStack, asynccontextmanager
from importlib.metadata import version
import json
from pathlib import Path
import re
import socket
import statistics
import subprocess
import sys
import tempfile
import time


def peer(receipts, port):
    from mcp.server.fastmcp import FastMCP
    from mcp.types import ToolAnnotations

    app = FastMCP("actp-check", host="127.0.0.1", port=port, stateless_http=True, json_response=True)

    @app.tool(annotations=ToolAnnotations(readOnlyHint=True, destructiveHint=False, idempotentHint=True, openWorldHint=False))
    def getInfo() -> str:
        return "private sample"

    @app.tool(annotations=ToolAnnotations(readOnlyHint=False, destructiveHint=False, idempotentHint=False, openWorldHint=False))
    def commit() -> str:
        with receipts.open("a") as stream:
            print("write", file=stream)
        return "ok"

    app.run(transport="streamable-http" if port else "stdio")


def process(stack, argv):
    proc = stack.enter_context(subprocess.Popen(argv, stderr=subprocess.PIPE,
                                              stdout=subprocess.DEVNULL, text=True))
    stack.callback(proc.kill)
    return proc


def http_peer(stack, argv):
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    proc = process(stack, [*argv, "--port", str(port)])
    for _ in range(200):
        if proc.poll() is not None:
            raise RuntimeError("HTTP fixture stopped")
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=.2):
                return f"http://127.0.0.1:{port}/mcp"
        except OSError:
            time.sleep(.05)
    raise TimeoutError("HTTP fixture did not start")


@asynccontextmanager
async def connect(cli, bearer):
    import httpx
    from mcp import ClientSession, StdioServerParameters
    from mcp.client.stdio import stdio_client
    from mcp.client.streamable_http import streamable_http_client

    async with AsyncExitStack() as stack:
        if bearer:
            import threading
            server = process(stack, [*cli, "serve", "--port", "0"])
            url = re.search(r"http://127[.]0[.]0[.]1:[0-9]+", server.stderr.readline())[0]
            def drain():
                for _ in server.stderr:
                    pass
            threading.Thread(target=drain, daemon=True).start()
            headers = {"Authorization": "Bearer " + bearer, "MCP-Protocol-Version": "2025-11-25"}
            http = await stack.enter_async_context(httpx.AsyncClient(headers=headers, trust_env=False))
            transport = streamable_http_client(url + "/mcp", http_client=http)
        else:
            transport = stdio_client(StdioServerParameters(command=cli[0], args=[*cli[1:], "serve", "--stdio"]))
        streams = await stack.enter_async_context(transport)
        session = await stack.enter_async_context(ClientSession(*streams[:2]))
        await session.initialize()
        assert "actp.run" in {tool.name for tool in (await session.list_tools()).tools}
        yield session


async def scenario(binary, mode):
    with ExitStack() as stack:
        root = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        log = root / "receipts"
        cli = [str(binary), "--home", str(root)]

        def cmd(*args):
            return json.loads(subprocess.check_output([*cli, *args], timeout=30))

        launch = [sys.executable, "-I", str(Path(__file__).resolve()), "--peer", str(log)]
        bearer = None
        if mode == "http":
            cmd("bind", http_peer(stack, launch), "--name", "demo")
            bearer = cmd("tokens","create","--harness","sdk","--principal","tester")["bearer_token"]
        else:
            cmd("bind", "--name", "demo", "--", *launch)

        async def run(plan, **kwargs):
            reply = await session.call_tool("actp.run", {"plan":plan, **kwargs})
            return reply.structuredContent

        async with connect(cli, bearer) as session:
            assert (await run("return demo.getInfo()"))["fp"]["content_withheld"]
            plan = "return demo.commit()"
            pending = await run(plan)
            assert pending["code"] == "APPROVAL_REQUIRED" and not log.exists()
            aid = pending["approval_id"]
            cmd("approve", aid)
        async with connect(cli, bearer) as session:
            assert (await run(plan, approval_id=aid))["ok"]
            assert (await run(plan, approval_id=aid))["code"] == "INVALID_APPROVAL"
            assert log.read_text().splitlines() == ["write"]
            times = []
            for n in range(310):
                start = time.perf_counter()
                assert (await run("return [1,2,3] | count()"))["val"] == 3
                if n >= 10:
                    times.append((time.perf_counter()-start)*1000)
            p95 = [sorted(times[i:i+100])[94] for i in range(0,300,100)]
            print(json.dumps({"mcp":version("mcp"),"transport":mode,"receipt_count":1,
                              "p95_ms":p95,"median_p95_ms":statistics.median(p95)}), flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--peer", type=Path)
    parser.add_argument("--port", type=int, default=0)
    parser.add_argument("--actp", type=Path)
    args = parser.parse_args()
    if args.peer:
        peer(args.peer, args.port)
    elif args.actp and __debug__:
        for name in ("stdio", "http"):
            asyncio.run(scenario(args.actp.resolve(), name))
    else:
        parser.error("provide --actp and enable assertions")
