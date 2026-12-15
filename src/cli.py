"""Command-line interface for ACTP Gateway vNext and ACTP-IR runner."""

from __future__ import annotations

import argparse
import json
import os
import re
import sqlite3
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, TextIO

from . import __version__
from .actp_core import ACTPError, ACTPBroker, RiskLevel
from .schema import _validate_tree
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
from .gateway.crypto import reject_symlinks
from .gateway.auth import LOOPBACK_HOSTS
from .gateway.installers import SUPPORTED_CLIENTS, _write_config

_RESET = "\033[0m"
_BOLD = "\033[1m"
_DIM = "\033[2m"
_RED = "\033[31m"
_GREEN = "\033[32m"
_YELLOW = "\033[33m"
_CYAN = "\033[36m"
_BRIGHT_GREEN = "\033[92m"
_BRIGHT_CYAN = "\033[96m"

_JSON_TOKEN_RE = re.compile(
    r'(?P<key>"(?:\\.|[^"\\])*"(?=\s*:))'
    r'|(?P<str>"(?:\\.|[^"\\])*")'
    r'|(?P<true>\btrue\b)'
    r'|(?P<false>\bfalse\b)'
    r'|(?P<null>\bnull\b)'
    r'|(?P<num>-?(?:0|[1-9]\d*)(?:\.\d+)?(?:[eE][+-]?\d+)?)'
)


def _color_enabled(stream: TextIO = sys.stdout, no_color_flag: bool = False) -> bool:
    if no_color_flag:
        return False
    if os.environ.get("NO_COLOR") is not None and os.environ.get("NO_COLOR") != "":
        return False
    if os.environ.get("FORCE_COLOR") not in (None, "", "0"):
        return True
    term = os.environ.get("TERM", "")
    if term.lower() == "dumb":
        return False
    try:
        return bool(stream.isatty())
    except Exception:
        return False


def _paint(text: str, code: str, enabled: bool) -> str:
    if not enabled:
        return text
    return f"{code}{text}{_RESET}"


def _colorize_json_text(raw: str) -> str:
    def _sub(match: re.Match[str]) -> str:
        kind = match.lastgroup
        val = match.group(0)
        if kind == "key":
            return f"{_CYAN}{val}{_RESET}"
        if kind == "str":
            return f"{_GREEN}{val}{_RESET}"
        if kind == "true":
            return f"{_BRIGHT_GREEN}{val}{_RESET}"
        if kind == "false":
            return f"{_RED}{val}{_RESET}"
        if kind == "null":
            return f"{_DIM}{val}{_RESET}"
        if kind == "num":
            return f"{_YELLOW}{val}{_RESET}"
        return val

    return _JSON_TOKEN_RE.sub(_sub, raw)


def _colorize_help_text(text: str) -> str:
    out_lines: List[str] = []
    for line in text.splitlines():
        if line.startswith("usage: "):
            rest = line[len("usage: "):]
            out_lines.append(f"{_BOLD}{_YELLOW}usage:{_RESET} {_BOLD}{_BRIGHT_CYAN}{rest}{_RESET}")
        elif line.startswith("ACTP ") or line.startswith("ACTP -"):
            out_lines.append(f"{_BOLD}{_CYAN}{line}{_RESET}")
        elif re.match(r"^[a-zA-Z][a-zA-Z0-9 _-]*:$", line):
            out_lines.append(f"{_BOLD}{_YELLOW}{line}{_RESET}")
        elif re.match(r"^  (-[a-zA-Z0-9].*?)(\s{2,})(.*)$", line):
            m = re.match(r"^(  )(-[a-zA-Z0-9].*?)(\s{2,})(.*)$", line)
            if m:
                out_lines.append(f"{m.group(1)}{_GREEN}{m.group(2)}{_RESET}{m.group(3)}{m.group(4)}")
            else:
                out_lines.append(line)
        elif re.match(r"^    ([a-z][a-z0-9_-]*)(\s{2,})(.*)$", line):
            m = re.match(r"^(    )([a-z][a-z0-9_-]*)(\s{2,})(.*)$", line)
            if m:
                out_lines.append(f"{m.group(1)}{_BOLD}{_CYAN}{m.group(2)}{_RESET}{m.group(3)}{m.group(4)}")
            else:
                out_lines.append(line)
        elif re.match(r"^  \{.*\}$", line):
            out_lines.append(f"{_DIM}{line}{_RESET}")
        else:
            out_lines.append(line)
    return "\n".join(out_lines) + ("\n" if text.endswith("\n") else "")


class _ColorArgumentParser(argparse.ArgumentParser):
    def __init__(self, *args: Any, no_color: bool = False, **kwargs: Any) -> None:
        self._no_color = no_color
        super().__init__(*args, **kwargs)

    def format_help(self) -> str:
        raw = super().format_help()
        if _color_enabled(sys.stdout, self._no_color):
            return _colorize_help_text(raw)
        return raw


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


def _print_json(obj: Any, *, no_color: bool = False) -> None:
    raw = json.dumps(obj, indent=2, ensure_ascii=False)
    if _color_enabled(sys.stdout, no_color):
        print(_colorize_json_text(raw))
    else:
        print(raw)


def _no_color(argv):
    return "--no-color" in (argv[:argv.index("--")] if "--" in argv else argv)


def main(argv: Optional[List[str]] = None) -> int:
    from http.client import HTTPException
    try:
        return _main(argv)
    except (OSError, ValueError, OverflowError, sqlite3.Error, HTTPException, ACTPError) as exc:
        _print_json({"ok": False, "error": str(exc)}, no_color=_no_color(sys.argv[1:] if argv is None else argv))
        return 1


def _main(argv: Optional[List[str]] = None) -> int:
    raw_argv = list(argv) if argv is not None else sys.argv[1:]
    pre_no_color = _no_color(raw_argv)

    parser = _ColorArgumentParser(
        prog="actp",
        description=f"ACTP v{__version__} - Universal Agent Execution Layer & Gateway CLI",
        no_color=pre_no_color,
    )
    parser.add_argument("--version", action="version", version=f"actp {__version__}")
    parser.add_argument("--home", default=None, help="Override ACTP state directory (default: ~/.actp)")
    parser.add_argument("--no-color", action="store_true", help="Disable ANSI colors in terminal output")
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
    p_sf_boot.add_argument("--gateway-url", default="http://127.0.0.1:1400")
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
    doctor = sub.add_parser("doctor", help="Inspect ACTP Gateway permissions and storage")
    doctor.add_argument("--init", action="store_true", help="Initialize gateway state before checking")

    bind_stdio_tail: List[str] = []
    parse_argv = list(raw_argv)
    if "--" in parse_argv:
        dash_idx = parse_argv.index("--")
        pos = 0
        while pos < dash_idx and parse_argv[pos].startswith("-"):
            pos += 2 if parse_argv[pos] == "--home" else 1
        if pos < dash_idx and parse_argv[pos] == "bind":
            bind_stdio_tail = parse_argv[dash_idx + 1 :]
            parse_argv = parse_argv[:dash_idx]

    args = parser.parse_args(parse_argv)
    home_dir = Path(args.home).expanduser() if args.home else None
    no_color = bool(args.no_color)

    if args.cmd == "run":
        with _build_demo_broker(args.caller) as broker:
            res = broker.run(args.plan)
        _print_json(res, no_color=no_color)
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
                    _validate_tree(req)
                except (ValueError, RecursionError, ACTPError) as exc:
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
            raw_rest = list(bind_stdio_tail)
            is_http = bool(args.target and args.target.lower().startswith(("http://", "https://")))
            try:
                if is_http and "--" in raw_argv:
                    raise ValueError("HTTP binding cannot include stdio arguments")
                if is_http:
                    res = binder.bind_http(args.target, args.name)
                else:
                    stdio_cmd: List[str] = []
                    if args.target and args.target != "--":
                        stdio_cmd.append(args.target)
                    stdio_cmd.extend(raw_rest)
                    if not stdio_cmd:
                        err_msg = _paint("Error:", f"{_BOLD}{_RED}", _color_enabled(sys.stderr, no_color))
                        print(f"{err_msg} Provide an http(s):// URL or `-- <stdio command>`.", file=sys.stderr)
                        return 2
                    res = binder.bind_stdio(stdio_cmd, args.name)
            except (OSError, ValueError, RuntimeError, ACTPError) as exc:
                _print_json({"ok": False, "code": "BIND_FAILED", "error": str(exc)}, no_color=no_color)
                return 1
            _print_json(res, no_color=no_color)
            return 0
        finally:
            reg.close()

    if args.cmd == "unbind":
        reg = GatewayRegistry(home_dir)
        try:
            # Offline removal must remain available for legacy namespaces
            # whose policies are no longer valid. No client session exists here.
            removed, rev = reg.remove_source(args.name)
            res = {"ok": removed, "namespace": args.name, "revision": rev}
            _print_json(res, no_color=no_color)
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
                },
                no_color=no_color,
            )
            return 0
        finally:
            reg.close()

    if args.cmd == "sync":
        reg = GatewayRegistry(home_dir)
        try:
            pol = load_policies(home_dir)
            try:
                res = UpstreamBinder(reg, pol).sync(name=args.name)
            except (OSError, ValueError, RuntimeError, ACTPError) as exc:
                _print_json({"ok": False, "code": "SYNC_FAILED", "error": str(exc)}, no_color=no_color)
                return 1
            if args.name and not res:
                _print_json({"ok": False, "code": "NAMESPACE_NOT_FOUND"}, no_color=no_color)
                return 1
            failed = [item for item in res if item.get("ok") is False]
            synced = [item for item in res if item.get("ok") is not False]
            _print_json({"revision": reg.current_revision(), "synced": synced, "failed": failed}, no_color=no_color)
            return 1 if failed else 0
        finally:
            reg.close()

    if args.cmd == "serve":
        engine = ACTPGatewayEngine(home_dir=home_dir)
        try:
            if args.stdio:
                return serve_stdio_mcp(engine, principal_id=args.principal, mode=args.mode)
            host = (args.host or engine.policy.host).lower()
            if not args.uds and host not in LOOPBACK_HOSTS:
                raise ValueError("serve requires localhost, 127.0.0.1 or ::1")
            if host == "[::1]":
                host = "::1"
            port = args.port if args.port is not None else engine.policy.port
            gw = ACTPHTTPGateway(engine, host=host, port=port, uds_path=os.path.expanduser(args.uds) if args.uds else None)
            bound_addr, bound_port = gw.start()
            err_color = _color_enabled(sys.stderr, no_color)
            tag = _paint("[actp-gateway]", f"{_BOLD}{_CYAN}", err_color)
            if args.uds:
                addr = _paint(f"unix://{bound_addr}", _BRIGHT_GREEN, err_color)
            else:
                authority = f"[{bound_addr}]" if ":" in bound_addr else bound_addr
                addr = _paint(f"http://{authority}:{bound_port}", _BRIGHT_GREEN, err_color)
            sys.stderr.write(f"{tag} Listening on {addr} (/mcp, /mcp/compat)\n")
            try:
                gw.serve_forever()
            except KeyboardInterrupt:
                pass
            finally:
                gw.shutdown()
            return 0
        finally:
            engine.close()

    if args.cmd == "tokens":
        if not args.tok_cmd:
            p_tok.print_help()
            return 0
        tm = TokenManager(home_dir)
        if args.tok_cmd == "create":
            tid, raw = tm.create_token(args.harness, args.principal, scopes=args.scopes)
            _print_json({"token_id": tid, "harness": args.harness, "principal": args.principal, "bearer_token": raw}, no_color=no_color)
            return 0
        if args.tok_cmd == "list":
            _print_json({"tokens": tm.list_tokens()}, no_color=no_color)
            return 0
        if args.tok_cmd == "revoke":
            ok = tm.revoke_token(args.token_id)
            _print_json({"ok": ok, "token_id": args.token_id}, no_color=no_color)
            return 0 if ok else 1
        p_tok.print_help()
        return 0

    if args.cmd == "approvals":
        if not args.aprs_cmd:
            p_aprs.print_help()
            return 0
        reg = GatewayRegistry(home_dir)
        try:
            if args.aprs_cmd == "list":
                _print_json({"approvals": reg.list_approvals(status=args.status)}, no_color=no_color)
                return 0
            p_aprs.print_help()
            return 0
        finally:
            reg.close()

    if args.cmd == "approve":
        reg = GatewayRegistry(home_dir)
        try:
            ok, msg = reg.approve(args.approval_id)
            _print_json({"ok": ok, "message": msg}, no_color=no_color)
            return 0 if ok else 1
        finally:
            reg.close()

    if args.cmd == "reject":
        reg = GatewayRegistry(home_dir)
        try:
            ok, msg = reg.reject(args.approval_id)
            _print_json({"ok": ok, "message": msg}, no_color=no_color)
            return 0 if ok else 1
        finally:
            reg.close()

    if args.cmd == "skillforge":
        if args.sf_cmd == "bootstrap":
            text = generate_actp_md(args.gateway_url)
            if args.output:
                target = Path(args.output).expanduser()
                reject_symlinks(target)
                target.parent.mkdir(parents=True, exist_ok=True)
                _write_config(target, text)
                _print_json({"ok": True, "path": args.output}, no_color=no_color)
            else:
                print(text)
            return 0
        if args.sf_cmd == "generate":
            reg = GatewayRegistry(home_dir)
            try:
                res = sync_skills(reg, Path(args.output).expanduser(), namespace=args.namespace, auto_approve=args.yes)
                if args.namespace and not res:
                    _print_json({"ok": False, "code": "NAMESPACE_NOT_FOUND"}, no_color=no_color)
                    return 1
                _print_json({"skills": res}, no_color=no_color)
                return 0
            finally:
                reg.close()
        p_sf.print_help()
        return 0

    if args.cmd == "install":
        tm = TokenManager(home_dir)
        try:
            res = install_client(
                args.client,
                tm,
                gateway_url=args.gateway_url,
                mode=args.mode,
                principal_id=args.principal,
                output_path=Path(args.output).expanduser() if args.output else None,
                apply=args.apply,
            )
        except (ValueError, OSError) as exc:
            _print_json({"ok": False, "code": "INSTALL_FAILED", "error": str(exc)}, no_color=no_color)
            return 1
        _print_json(res, no_color=no_color)
        return 0

    if args.cmd == "doctor":
        res = run_doctor(home_dir, initialize=args.init)
        _print_json(res, no_color=no_color)
        return 0 if res.get("ok") else 1

    parser.print_help()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
