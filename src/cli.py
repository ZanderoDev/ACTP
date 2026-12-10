"""Command-line interface for ACTP (`actp --version`, `actp run`, `actp stdio`)."""

from __future__ import annotations

import argparse
import json
import sys
from typing import Any, Dict, List

from . import __version__
from .actp_core import ACTPBroker, RiskLevel


def _build_demo_broker(caller: str) -> ACTPBroker:
    broker = ACTPBroker(caller_principal=caller)

    @broker.tool("logs.query", summary="Query sample production logs")
    def _query_logs(_args: Dict[str, Any]) -> List[Dict[str, Any]]:
        return [
            {"id": 1, "svc": "auth", "level": "INFO", "latency_ms": 12},
            {"id": 2, "svc": "pay", "level": "ERROR", "latency_ms": 840},
            {"id": 3, "svc": "pay", "level": "ERROR", "latency_ms": 620},
            {"id": 4, "svc": "api", "level": "WARN", "latency_ms": 210},
        ]

    @broker.tool(
        "tickets.create",
        summary="Create a low-risk incident ticket",
        input_schema={"type": "object", "properties": {"summary": {"type": "string"}}, "required": ["summary"]},
        risk=RiskLevel.LOW_WRITE,
    )
    def _create_ticket(args: Dict[str, Any]) -> Dict[str, Any]:
        return {"ticket_id": "TCK-1001", "summary": args.get("summary", "")}

    return broker


def main(argv: List[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="actp", description="ACTP — Algebraic Capability Transport Protocol CLI")
    parser.add_argument("--version", action="version", version=f"actp {__version__}")
    sub = parser.add_subparsers(dest="cmd")

    p_run = sub.add_parser("run", help="Execute a single ACTP-IR plan against demo tools")
    p_run.add_argument("plan", help="ACTP-IR plan string")
    p_run.add_argument("--caller", default="internal_ops", help="Caller principal identity")

    p_stdio = sub.add_parser("stdio", help="Read JSON-lines {plan: ...} from stdin and write JSON results to stdout")
    p_stdio.add_argument("--caller", default="internal_ops", help="Caller principal identity")

    args = parser.parse_args(argv)
    if args.cmd == "run":
        with _build_demo_broker(args.caller) as broker:
            res = broker.run(args.plan)
        print(json.dumps(res, indent=2, ensure_ascii=False))
        return 0 if res.get("ok") else 1

    if args.cmd == "stdio":
        max_line_chars = 65536
        with _build_demo_broker(args.caller) as broker:
            while True:
                line = sys.stdin.readline(max_line_chars + 1)
                if not line:
                    break
                if len(line) > max_line_chars and not line.endswith("\n"):
                    while True:
                        rest = sys.stdin.readline(max_line_chars)
                        if not rest or rest.endswith("\n"):
                            break
                    print(json.dumps({"ok": False, "code": "BUDGET_EXCEEDED", "error": f"Input line exceeds {max_line_chars}-char limit."}), flush=True)
                    continue
                s = line.strip()
                if not s:
                    continue
                try:
                    req = json.loads(s)
                except json.JSONDecodeError as exc:
                    print(json.dumps({"ok": False, "code": "INVALID_JSON", "error": str(exc)}), flush=True)
                    continue
                if not isinstance(req, dict):
                    print(json.dumps({"ok": False, "code": "INVALID_REQUEST", "error": "Expected a JSON object with string 'plan' field."}), flush=True)
                    continue
                plan_val = req.get("plan")
                if not isinstance(plan_val, str):
                    print(json.dumps({"ok": False, "code": "INVALID_REQUEST", "error": "Field 'plan' must be a string."}), flush=True)
                    continue
                res = broker.run(plan_val)
                print(json.dumps(res, ensure_ascii=False), flush=True)
        return 0

    parser.print_help()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
