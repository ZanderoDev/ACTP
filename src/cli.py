"""Command-line interface for ACTP Gateway vNext and ACTP-IR runner."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional

from . import __version__
from .actp_core import ACTPBroker, RiskLevel
from .gateway import (
    ACTPGatewayEngine,
    ACTPHTTPGateway,
    GatewayRegistry,
    TokenManager,
    UpstreamBinder,
    generate_actp_md,
    install_client,
    load_policies,
    run_doctor,
    serve_stdio_mcp,
    sync_skills,
)
from .gateway.installers import SUPPORTED_CLIENTS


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


def _print_json(obj: Any) -> None:
    print(json.dumps(obj, indent=2, ensure_ascii=False))


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        prog="actp",
        description="ACTP — Universal Agent Execution Layer & Gateway CLI",
    )
    parser.add_argument("--version", action="version", version=f"actp {__version__}")
    parser.add_argument("--home", default=None, help="Override ACTP state directory (default: ~/.actp)")
    sub = parser.add_subparsers(dest="cmd")

    # Legacy core commands
    p_run = sub.add_parser("run", help="Execute a single ACTP-IR plan against demo tools")
    p_run.add_argument("plan", help="ACTP-IR plan string")
    p_run.add_argument("--caller", default="internal_ops", help="Caller principal identity")

    p_stdio = sub.add_parser("stdio", help="Read JSON-lines {plan: ...} from stdin and write JSON results to stdout")
    p_stdio.add_argument("--caller", default="internal_ops", help="Caller principal identity")

    # Universal Binding
    p_bind = sub.add_parser("bind", help="Bind an external HTTP or Stdio MCP server")
    p_bind.add_argument("target", nargs="?", default=None, help="HTTP MCP endpoint URL (omit when using -- <stdio cmd>)")
    p_bind.add_argument("--name", required=True, help="Namespace name for the bound MCP server")
    p_bind.add_argument("stdio_cmd", nargs=argparse.REMAINDER, help="Stdio server command after '--'")

    p_unbind = sub.add_parser("unbind", help="Unbind an MCP server namespace")
    p_unbind.add_argument("name", help="Namespace to unbind")

    p_list = sub.add_parser("list", help="List bound MCP sources and registered tools")
    p_list.add_argument("--namespace", default=None, help="Filter tools by namespace")

    p_sync = sub.add_parser("sync", help="Re-discover upstream MCP tools and bump registry revision")
    p_sync.add_argument("--name", default=None, help="Sync a specific namespace (default: all)")

    # Gateway Server
    p_serve = sub.add_parser("serve", help="Run ACTP Gateway (Streamable HTTP, UDS, or Stdio MCP)")
    p_serve.add_argument("--host", default=None, help="Bind host (default from policies.toml: 127.0.0.1)")
    p_serve.add_argument("--port", type=int, default=None, help="Bind port (default from policies.toml: 1400)")
    p_serve.add_argument("--uds", default=None, help="Bind to a Unix Domain Socket path instead of TCP")
    p_serve.add_argument("--stdio", action="store_true", help="Serve Dual-Era MCP over stdin/stdout")
    p_serve.add_argument("--mode", choices=["native", "compat"], default="native", help="Mode for --stdio server")
    p_serve.add_argument("--principal", default="stdio_local", help="Principal ID for --stdio server")

    # Tokens
    p_tok = sub.add_parser("tokens", help="Manage per-harness Gateway Bearer tokens")
    tok_sub = p_tok.add_subparsers(dest="tok_cmd")
    p_tok_create = tok_sub.add_parser("create", help="Mint a new per-harness Bearer token")
    p_tok_create.add_argument("--harness", required=True, help="Harness name (e.g. hermes, claude, codex)")
    p_tok_create.add_argument("--principal", required=True, help="Principal ID mapped to this token")
    p_tok_create.add_argument("--scopes", nargs="+", default=["mcp:native", "mcp:compat"], help="Allowed scopes")
    tok_sub.add_parser("list", help="List tokens (metadata only)")
    p_tok_rev = tok_sub.add_parser("revoke", help="Revoke a token by ID")
    p_tok_rev.add_argument("token_id", help="Token ID (tok_...)")

    # Approval Queue
    p_aprs = sub.add_parser("approvals", help="Inspect Gateway approval queue")
    aprs_sub = p_aprs.add_subparsers(dest="aprs_cmd")
    p_aprs_list = aprs_sub.add_parser("list", help="List approvals")
    p_aprs_list.add_argument("--status", default=None, help="Filter by status (PENDING, APPROVED, CONSUMED, UNKNOWN, ...)")

    p_approve = sub.add_parser("approve", help="Approve a pending HIGH_SINK action")
    p_approve.add_argument("approval_id", help="Approval ID (apr_...)")

    p_reject = sub.add_parser("reject", help="Reject a pending HIGH_SINK action")
    p_reject.add_argument("approval_id", help="Approval ID (apr_...)")

    # SkillForge
    p_sf = sub.add_parser("skillforge", help="Generate ACTP.md and per-namespace SKILL.md files safely")
    sf_sub = p_sf.add_subparsers(dest="sf_cmd")
    p_sf_gen = sf_sub.add_parser("generate", help="Generate/update per-namespace SKILL.md with diff & approval gate")
    p_sf_gen.add_argument("--namespace", default=None, help="Specific namespace (default: all)")
    p_sf_gen.add_argument("--output", default=".", help="Target skills directory")
    p_sf_gen.add_argument("--yes", action="store_true", help="Approve writing/updating SKILL.md files")
    p_sf_boot = sf_sub.add_parser("bootstrap", help="Print or write universal ACTP.md")
    p_sf_boot.add_argument("--output", default=None, help="Write ACTP.md to path (default: stdout)")

    # Client Installers
    p_inst = sub.add_parser("install", help="Generate/install MCP config with dedicated Bearer token for a harness")
    p_inst.add_argument("client", choices=list(SUPPORTED_CLIENTS), help="Target AI harness")
    p_inst.add_argument("--mode", choices=["native", "compat"], default="native", help="Gateway endpoint mode")
    p_inst.add_argument("--gateway-url", default="http://127.0.0.1:1400", help="Gateway base URL")
    p_inst.add_argument("--principal", default=None, help="Custom principal ID")
    p_inst.add_argument("--output", default=None, help="Custom output file path")
    p_inst.add_argument("--apply", action="store_true", help="Write config file to disk (default: preview only)")

    # Doctor
    sub.add_parser("doctor", help="Run ACTP Gateway security and storage diagnostics")

    args = parser.parse_args(argv)
    home_dir = Path(args.home) if args.home else None

    if args.cmd == "run":
        with _build_demo_broker(args.caller) as broker:
            res = broker.run(args.plan)
        _print_json(res)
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

    if args.cmd == "bind":
        reg = GatewayRegistry(home_dir)
        try:
            pol = load_policies(home_dir)
            binder = UpstreamBinder(reg, pol)
            stdio_cmd = [x for x in args.stdio_cmd if x != "--"] if args.stdio_cmd else []
            if args.target and (args.target.startswith("http://") or args.target.startswith("https://")):
                res = binder.bind_http(args.target, args.name)
            elif stdio_cmd:
                res = binder.bind_stdio(stdio_cmd, args.name)
            else:
                print("Error: Provide an http(s):// URL or `-- <stdio command>`.", file=sys.stderr)
                return 2
            _print_json(res)
            return 0
        finally:
            reg.close()

    if args.cmd == "unbind":
        reg = GatewayRegistry(home_dir)
        try:
            pol = load_policies(home_dir)
            res = UpstreamBinder(reg, pol).unbind(args.name)
            _print_json(res)
            return 0 if res.get("ok") else 1
        finally:
            reg.close()

    if args.cmd == "list":
        reg = GatewayRegistry(home_dir)
        try:
            _print_json(
                {
                    "revision": reg.current_revision(),
                    "sources": reg.list_sources(include_unbound=False),
                    "tools": reg.list_tools(namespace=args.namespace, include_deleted=False),
                }
            )
            return 0
        finally:
            reg.close()

    if args.cmd == "sync":
        reg = GatewayRegistry(home_dir)
        try:
            pol = load_policies(home_dir)
            res = UpstreamBinder(reg, pol).sync(name=args.name)
            _print_json({"revision": reg.current_revision(), "synced": res})
            return 0
        finally:
            reg.close()

    if args.cmd == "serve":
        engine = ACTPGatewayEngine(home_dir=home_dir)
        try:
            if args.stdio:
                return serve_stdio_mcp(engine, principal_id=args.principal, mode=args.mode)
            host = args.host or engine.policy.host
            port = args.port if args.port is not None else engine.policy.port
            gw = ACTPHTTPGateway(engine, host=host, port=port, uds_path=args.uds)
            bound_addr, bound_port = gw.start()
            if args.uds:
                sys.stderr.write(f"[actp-gateway] Listening on unix://{bound_addr} (/mcp, /mcp/compat)\n")
            else:
                sys.stderr.write(f"[actp-gateway] Listening on http://{bound_addr}:{bound_port} (/mcp, /mcp/compat)\n")
            try:
                gw.serve_forever()
            except KeyboardInterrupt:
                gw.shutdown()
            return 0
        finally:
            engine.close()

    if args.cmd == "tokens":
        tm = TokenManager(home_dir)
        if args.tok_cmd == "create":
            tid, raw = tm.create_token(args.harness, args.principal, scopes=args.scopes)
            _print_json({"token_id": tid, "harness": args.harness, "principal": args.principal, "bearer_token": raw})
            return 0
        if args.tok_cmd == "list":
            _print_json({"tokens": tm.list_tokens()})
            return 0
        if args.tok_cmd == "revoke":
            ok = tm.revoke_token(args.token_id)
            _print_json({"ok": ok, "token_id": args.token_id})
            return 0 if ok else 1
        p_tok.print_help()
        return 0

    if args.cmd == "approvals":
        reg = GatewayRegistry(home_dir)
        try:
            if args.aprs_cmd == "list":
                _print_json({"approvals": reg.list_approvals(status=args.status)})
                return 0
            p_aprs.print_help()
            return 0
        finally:
            reg.close()

    if args.cmd == "approve":
        reg = GatewayRegistry(home_dir)
        try:
            ok, msg = reg.approve(args.approval_id)
            _print_json({"ok": ok, "message": msg})
            return 0 if ok else 1
        finally:
            reg.close()

    if args.cmd == "reject":
        reg = GatewayRegistry(home_dir)
        try:
            ok, msg = reg.reject(args.approval_id)
            _print_json({"ok": ok, "message": msg})
            return 0 if ok else 1
        finally:
            reg.close()

    if args.cmd == "skillforge":
        if args.sf_cmd == "bootstrap":
            text = generate_actp_md()
            if args.output:
                Path(args.output).write_text(text, encoding="utf-8")
                _print_json({"ok": True, "path": args.output})
            else:
                print(text)
            return 0
        if args.sf_cmd == "generate":
            reg = GatewayRegistry(home_dir)
            try:
                res = sync_skills(reg, Path(args.output), namespace=args.namespace, auto_approve=args.yes)
                _print_json({"skills": res})
                return 0
            finally:
                reg.close()
        p_sf.print_help()
        return 0

    if args.cmd == "install":
        tm = TokenManager(home_dir)
        res = install_client(
            args.client,
            tm,
            gateway_url=args.gateway_url,
            mode=args.mode,
            principal_id=args.principal,
            output_path=Path(args.output) if args.output else None,
            apply=args.apply,
        )
        _print_json(res)
        return 0

    if args.cmd == "doctor":
        res = run_doctor(home_dir)
        _print_json(res)
        return 0 if res.get("ok") else 1

    parser.print_help()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
