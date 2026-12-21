#!/usr/bin/env python3
"""
Live Head-to-Head Benchmark: Standard MCP (Tool-Calling) vs. ACTP (1-Shot ACTP-IR).

Reads API configuration exclusively from environment variables (zero hardcoded secrets):
  ACTP_LLM_URL     (e.g. https://<provider>/v1/chat/completions)
  ACTP_LLM_MODEL   (e.g. gpt-6.2-astra)
  ACTP_LLM_API_KEY (Bearer token — never logged or written to disk)

Workloads:
  W1: Live official `mcp-server-time` (stdio, 5 RPCs: Jakarta now + 4 city conversions)
  W2: 500-row production log triage (level == "ERROR" and latency_ms > 500, exact = 36)
"""

from __future__ import annotations

import json
import os
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from src.actp_core import (
    ACTPBroker,
    IntegrityLevel,
    MCPStdioAdapter,
    PUBLIC_READERS,
    RiskLevel,
    ToolSpec,
)

USER_AGENT = os.environ.get("ACTP_USER_AGENT", "ACTP-Benchmark/1.0")


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise RuntimeError("Unexpected provider redirect")


def call_chat(
    url: str,
    model: str,
    api_key: str,
    messages: List[Dict[str, Any]],
    tools: Optional[List[Dict[str, Any]]] = None,
    max_tokens: int = 1024,
) -> Tuple[Dict[str, Any], float]:
    endpoint = urllib.parse.urlsplit(url)
    if endpoint.scheme != "https" or not endpoint.hostname:
        raise ValueError("ACTP_LLM_URL must be an HTTPS URL")
    opener = urllib.request.build_opener(NoRedirect())
    payload: Dict[str, Any] = {
        "model": model,
        "messages": messages,
        "temperature": 0.0,
        "max_tokens": max_tokens,
    }
    if tools:
        payload["tools"] = tools
        payload["tool_choice"] = "auto"

    for attempt in range(4):
        if attempt > 0:
            time.sleep(3.0 * attempt)
        req = urllib.request.Request(
            url,
            data=json.dumps(payload).encode("utf-8"),
            headers={
                "Content-Type": "application/json",
                "Authorization": f"Bearer {api_key}",
                "User-Agent": USER_AGENT,
            },
            method="POST",
        )
        t0 = time.perf_counter()
        try:
            with opener.open(req, timeout=90) as resp:
                if resp.geturl() != url:
                    raise RuntimeError("Unexpected provider response URL")
                data = json.loads(resp.read().decode("utf-8"))
            return data, (time.perf_counter() - t0) * 1000.0
        except urllib.error.HTTPError as exc:
            if exc.code not in (429, 502, 503, 504) or attempt == 3:
                raise
    raise RuntimeError("Unreachable retry exhaustion")


def extract_code(text: str) -> str:
    m = re.search(r"```(?:actp|python)?\s*\n(.*?)```", text, re.DOTALL)
    return m.group(1).strip() if m else text.strip()


def run_benchmark(url: str, model: str, api_key: str, out_path: Path) -> Dict[str, Any]:
    # --- W1: Live mcp-server-time (stdio) ---
    cmd = [sys.executable, "-m", "mcp_server_time", "--local-timezone", "Asia/Jakarta"]
    ad = MCPStdioAdapter(cmd, namespace="time", default_integrity=IntegrityLevel.TRUSTED, rpc_timeout_sec=5.0)
    ad.start()
    mcp_tools_raw = ad._rpc("tools/list", {})["tools"]
    openai_tools_w1 = [
        {
            "type": "function",
            "function": {
                "name": t["name"],
                "description": t.get("description", ""),
                "parameters": t.get("inputSchema", {"type": "object", "properties": {}}),
            },
        }
        for t in mcp_tools_raw
    ]
    task_w1 = (
        'Using the time tools, get the current time in "Asia/Jakarta", then convert "14:00" from "Asia/Jakarta" '
        'to "UTC", "America/New_York", "Europe/London", and "Asia/Tokyo". '
        "Return ONLY a compact summary with the 4 converted datetimes."
    )

    msgs: List[Dict[str, Any]] = [{"role": "user", "content": task_w1}]
    w1_mcp = {"prompt_tokens": 0, "completion_tokens": 0, "total_tokens": 0, "turns": 0, "tool_calls": 0, "wall_ms": 0.0}
    t0 = time.perf_counter()
    for _ in range(8):
        data, _ = call_chat(url, model, api_key, msgs, tools=openai_tools_w1)
        u = data.get("usage", {})
        w1_mcp["prompt_tokens"] += u.get("prompt_tokens", 0)
        w1_mcp["completion_tokens"] += u.get("completion_tokens", 0)
        w1_mcp["total_tokens"] += u.get("total_tokens", 0)
        w1_mcp["turns"] += 1
        msg = data["choices"][0]["message"]
        msgs.append(msg)
        tcs = msg.get("tool_calls") or []
        if not tcs:
            break
        for tc in tcs:
            w1_mcp["tool_calls"] += 1
            fn = tc["function"]["name"]
            fargs = json.loads(tc["function"]["arguments"] or "{}")
            res = ad._rpc("tools/call", {"name": fn, "arguments": fargs})
            msgs.append({"role": "tool", "tool_call_id": tc["id"], "content": res["content"][0]["text"]})
    w1_mcp["wall_ms"] = round((time.perf_counter() - t0) * 1000.0, 1)

    actp_sys_w1 = (
        "You emit ONLY a raw ACTP-IR plan (no markdown explanation). Rules:\n"
        "- Statements: `var = expr` and final `return expr`.\n"
        '- Tools: `time.get_current_time(timezone="...")`, `time.convert_time(source_timezone="...", time="HH:MM", target_timezone="...")`.\n'
        '- Builtins: `get(obj, "key")` to read a dict field, `template("...", k=v, ...)` to format strings.\n'
        "- No imports, no loops, no subscripts `[]`."
    )
    t0 = time.perf_counter()
    data_a1, _ = call_chat(url, model, api_key, [{"role": "system", "content": actp_sys_w1}, {"role": "user", "content": task_w1}])
    u_a1 = data_a1.get("usage", {})
    plan_w1 = extract_code(data_a1["choices"][0]["message"].get("content", ""))
    b1 = ACTPBroker(caller_principal="internal_ops")
    for s in ad.discover_tools(use_autogate=False):
        b1.register_tool(s)
    t_ex = time.perf_counter()
    r_w1 = b1.run(plan_w1)
    w1_actp = {
        "prompt_tokens": u_a1.get("prompt_tokens", 0),
        "completion_tokens": u_a1.get("completion_tokens", 0),
        "total_tokens": u_a1.get("total_tokens", 0),
        "turns": 1,
        "ok": bool(r_w1["ok"]),
        "broker_exec_ms": round((time.perf_counter() - t_ex) * 1000.0, 2),
        "wall_ms": round((time.perf_counter() - t0) * 1000.0, 1),
        "plan": plan_w1,
        "output": r_w1.get("val"),
    }
    b1.close()
    ad.close()

    # --- W2: 500-Row Production Log Triage ---
    logs_500 = [
        {
            "id": i,
            "svc": ["auth", "pay", "checkout", "api"][i % 4],
            "level": "ERROR" if i % 7 == 0 else "INFO",
            "latency_ms": (i * 37) % 1000,
            "msg": f"request trace_id=tr_{i:05d} node=eu-west-{(i % 3) + 1}",
        }
        for i in range(500)
    ]
    expected = sum(1 for r in logs_500 if r["level"] == "ERROR" and r["latency_ms"] > 500)
    task_w2 = 'Query production logs (env="prod") and return ONLY the exact integer count of rows where level == "ERROR" and latency_ms > 500.'
    openai_tools_w2 = [{
        "type": "function",
        "function": {
            "name": "logs_query",
            "description": "Query production application logs by environment.",
            "parameters": {"type": "object", "properties": {"env": {"type": "string"}}, "required": ["env"]},
        },
    }]

    msgs2: List[Dict[str, Any]] = [{"role": "user", "content": task_w2}]
    w2_mcp = {"prompt_tokens": 0, "completion_tokens": 0, "total_tokens": 0, "turns": 0, "wall_ms": 0.0, "exact": False}
    t0 = time.perf_counter()
    final_w2 = ""
    for _ in range(4):
        data, _ = call_chat(url, model, api_key, msgs2, tools=openai_tools_w2, max_tokens=512)
        u = data.get("usage", {})
        w2_mcp["prompt_tokens"] += u.get("prompt_tokens", 0)
        w2_mcp["completion_tokens"] += u.get("completion_tokens", 0)
        w2_mcp["total_tokens"] += u.get("total_tokens", 0)
        w2_mcp["turns"] += 1
        msg = data["choices"][0]["message"]
        msgs2.append(msg)
        tcs = msg.get("tool_calls") or []
        if not tcs:
            final_w2 = msg.get("content", "")
            break
        for tc in tcs:
            msgs2.append({"role": "tool", "tool_call_id": tc["id"], "content": json.dumps(logs_500)})
    w2_mcp["wall_ms"] = round((time.perf_counter() - t0) * 1000.0, 1)
    w2_mcp["exact"] = str(expected) in final_w2

    actp_sys_w2 = (
        "You emit ONLY a raw ACTP-IR plan (no explanation). Rules:\n"
        '- Tool: `logs.query(env="prod")` returns a list of dicts with fields `id, svc, level, latency_ms, msg`.\n'
        '- Pipe ops: `| filter(cond)`, `| count()`, `| select(...)`, `| group_count("field")`.\n'
        "- End with `return var`."
    )
    t0 = time.perf_counter()
    data_a2, _ = call_chat(url, model, api_key, [{"role": "system", "content": actp_sys_w2}, {"role": "user", "content": task_w2}], max_tokens=512)
    u_a2 = data_a2.get("usage", {})
    plan_w2 = extract_code(data_a2["choices"][0]["message"].get("content", ""))
    b2 = ACTPBroker(caller_principal="internal_ops")
    b2.register_tool(ToolSpec("logs.query", "logs", "Query logs", {"type": "object", "properties": {"env": {"type": "string"}}, "required": ["env"]}, IntegrityLevel.TRUSTED, PUBLIC_READERS, RiskLevel.READ_ONLY, lambda a: logs_500))
    t_ex = time.perf_counter()
    r_w2 = b2.run(plan_w2)
    w2_actp = {
        "prompt_tokens": u_a2.get("prompt_tokens", 0),
        "completion_tokens": u_a2.get("completion_tokens", 0),
        "total_tokens": u_a2.get("total_tokens", 0),
        "turns": 1,
        "ok": bool(r_w2["ok"]),
        "exact": bool(r_w2["ok"] and r_w2.get("val") == expected),
        "broker_exec_ms": round((time.perf_counter() - t_ex) * 1000.0, 2),
        "wall_ms": round((time.perf_counter() - t0) * 1000.0, 1),
        "plan": plan_w2,
        "output": r_w2.get("val"),
    }
    b2.close()

    report = {
        "model": model,
        "temperature": 0.0,
        "cfg_decoding": False,
        "workload_1_live_mcp_server_time": {
            "mcp_server": "mcp-server-time v2026.11.27 (stdio)",
            "standard_mcp": w1_mcp,
            "actp_1shot": w1_actp,
            "token_reduction_factor": round(w1_mcp["total_tokens"] / max(1, w1_actp["total_tokens"]), 2),
            "wall_speedup_factor": round(w1_mcp["wall_ms"] / max(0.1, w1_actp["wall_ms"]), 2),
        },
        "workload_2_500_row_log_triage": {
            "ground_truth_count": expected,
            "standard_mcp": w2_mcp,
            "actp_1shot": w2_actp,
            "token_reduction_factor": round(w2_mcp["total_tokens"] / max(1, w2_actp["total_tokens"]), 2),
            "wall_speedup_factor": round(w2_mcp["wall_ms"] / max(0.1, w2_actp["wall_ms"]), 2),
        },
    }
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(report, indent=2), encoding="utf-8")
    return report


def main() -> None:
    url = os.environ.get("ACTP_LLM_URL")
    model = os.environ.get("ACTP_LLM_MODEL", "gpt-6.2-astra")
    key = os.environ.get("ACTP_LLM_API_KEY")
    if not url or not key:
        sys.exit("Set ACTP_LLM_URL, ACTP_LLM_MODEL, and ACTP_LLM_API_KEY to run live MCP vs ACTP benchmark.")
    out = ROOT / "results" / "live_mcp_vs_actp_gpt62.json"
    rep = run_benchmark(url, model, key, out)
    print(json.dumps(rep, indent=2))


if __name__ == "__main__":
    main()
