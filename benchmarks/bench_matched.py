"""Matched local MCP stdio workloads. No LLM, network calls or token estimates."""

import json
import math
import random
import statistics
import sys
import time
from pathlib import Path

ROWS = [
    {"id": i, "level": "ERROR" if i % 7 == 0 else "INFO", "latency_ms": i * 37 % 1000}
    for i in range(500)
]


def reduce_logs(rows):
    return sum(row["level"] == "ERROR" and row["latency_ms"] > 500 for row in rows)


def serve():
    try:
        from mcp.server.mcpserver import MCPServer
    except ModuleNotFoundError as exc:
        if exc.name != "mcp.server.mcpserver":
            raise
        from mcp.server.fastmcp import FastMCP as MCPServer
    from mcp.types import ToolAnnotations

    server = MCPServer("matched")

    @server.tool(annotations=ToolAnnotations(readOnlyHint=True, destructiveHint=False, idempotentHint=True, openWorldHint=False))
    def query() -> str:
        return json.dumps(ROWS)

    @server.tool(annotations=ToolAnnotations(readOnlyHint=True, destructiveHint=False, idempotentHint=True, openWorldHint=False))
    def aggregate() -> str:
        return str(reduce_logs(ROWS))

    server.run(transport="stdio")


def main():
    from contextlib import ExitStack
    from importlib.metadata import version

    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
    from src import ACTPBroker, IntegrityLevel, MCPStdioAdapter, PlanOptions, RiskLevel

    adapter = MCPStdioAdapter(
        [sys.executable, __file__, "--serve"],
        "logs",
        default_integrity=IntegrityLevel.TRUSTED,
        rpc_timeout_sec=15,
    )
    with ExitStack() as stack:
        adapter.start()
        stack.callback(adapter.close)
        tools = {
            t.name: t
            for t in adapter.discover_tools(
                use_autogate=False, default_risk=RiskLevel.READ_ONLY
            )
        }
        arms = {
            "mcp_raw": lambda: reduce_logs(tools["logs.query"].handler({})),
            "mcp_aggregate": lambda: tools["logs.aggregate"].handler({}),
        }

        def arm(plan, fused=False):
            broker = stack.enter_context(
                ACTPBroker(plan_options=PlanOptions(fuse_filter_count=fused))
            )
            for tool in tools.values():
                broker.register_tool(tool)

            def execute():
                result = broker.run(plan)
                if not result["ok"]:
                    raise RuntimeError(result)
                return result["val"]

            return execute

        raw = 'return logs.query() | filter(level == "ERROR" and latency_ms > 500) | count()'
        arms.update(
            actp_raw=arm(raw),
            actp_fused=arm(raw, True),
            actp_aggregate=arm("return logs.aggregate()"),
        )
        samples = {k: [] for k in arms}
        rng = random.Random(42)
        for i in range(-5, 100):
            for name in rng.sample(list(arms), len(arms)):
                previous = adapter._req_id
                start = time.perf_counter_ns()
                value = arms[name]()
                elapsed = (time.perf_counter_ns() - start) / 1e6
                if adapter._req_id != previous + 1:
                    raise RuntimeError(f"{name} must make exactly one upstream request")
                if type(value) is not int or value != 36:
                    raise ValueError((name, value))
                if i >= 0:
                    samples[name].append(elapsed)
    summary = {}
    for name, values in samples.items():
        summary[name] = {
            "p50": statistics.median(values),
            **{
                f"p{p}": sorted(values)[math.ceil(len(values) * p / 100) - 1]
                for p in (95, 99)
            },
        }
    print(
        json.dumps(
            dict(
                mcp=version("mcp"),
                python=sys.version.split()[0],
                rows=len(ROWS),
                expected=36,
                warmups=5,
                repeats=100,
                seed=42,
                summary_ms=summary,
                samples_ms=samples,
            ),
            indent=2,
        )
    )


if __name__ == "__main__":
    if sys.argv[1:] == ["--serve"]:
        serve()
    else:
        main()
