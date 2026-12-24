"""Command-line interface for ACTP Gateway vNext and ACTP-IR runner."""

from __future__ import annotations

import argparse
import json
import os
import re
import sqlite3
import sys
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, TextIO, Tuple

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
from .gateway.crypto import (
    DEFAULT_HOME_DIR,
    atomic_write_secret,
    read_state_text,
    regular_state_file,
    reject_symlinks,
)
from .gateway.auth import LOOPBACK_HOSTS, escape_terminal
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

SUPPORTED_LANGUAGES: Tuple[str, ...] = ("en", "id")
DEFAULT_LANGUAGE = "en"
CLI_CONFIG_FILENAME = "cli_config.json"
_MAX_CLI_CONFIG_BYTES = 4096

_MESSAGES: Dict[str, Dict[str, str]] = {
    "en": {
        "desc": "ACTP v{version} - Universal Agent Execution Layer & Gateway CLI",
        "opt_home": "Override ACTP state directory (default: ~/.actp)",
        "opt_no_color": "Disable ANSI colors in terminal output",
        "opt_lang": "CLI language for this command (en or id; overrides saved config)",
        "cmd_run": "Execute a single ACTP-IR plan against demo tools",
        "arg_run_plan": "ACTP-IR plan string",
        "arg_caller": "Caller principal identity",
        "cmd_stdio": "Read JSON-lines {plan: ...} from stdin and write JSON results to stdout",
        "cmd_bind": "Bind an external HTTP or Stdio MCP server",
        "arg_bind_target": "HTTP MCP endpoint URL (omit when using -- <stdio cmd>)",
        "arg_bind_name": "Namespace name for the bound MCP server",
        "cmd_unbind": "Unbind an MCP server namespace",
        "arg_unbind_name": "Namespace to unbind",
        "cmd_list": "List bound MCP sources and registered tools",
        "arg_list_ns": "Filter tools by namespace",
        "cmd_sync": "Re-discover upstream MCP tools and bump registry revision",
        "arg_sync_name": "Sync a specific namespace (default: all)",
        "cmd_serve": "Run ACTP Gateway (Streamable HTTP, UDS, or Stdio MCP)",
        "arg_serve_host": "Bind host (default from policies.toml: 127.0.0.1)",
        "arg_serve_port": "Bind port (default from policies.toml: 1400)",
        "arg_serve_uds": "Bind to a Unix Domain Socket path instead of TCP",
        "arg_serve_stdio": "Serve Dual-Era MCP over stdin/stdout",
        "arg_serve_mode": "Mode for --stdio server",
        "arg_serve_principal": "Principal ID for --stdio server",
        "cmd_tokens": "Manage per-harness Gateway Bearer tokens",
        "cmd_tok_create": "Mint a new per-harness Bearer token",
        "arg_tok_harness": "Harness name (e.g. hermes, claude, codex)",
        "arg_tok_principal": "Principal ID mapped to this token",
        "arg_tok_scopes": "Allowed scopes",
        "cmd_tok_list": "List tokens (metadata only)",
        "cmd_tok_revoke": "Revoke a token by ID",
        "arg_tok_id": "Token ID (tok_...)",
        "cmd_approvals": "Inspect Gateway approval queue",
        "cmd_aprs_list": "List approvals",
        "cmd_aprs_show": "Show one request (tool and arguments) before deciding",
        "arg_aprs_status": "Filter by status (PENDING, APPROVED, CONSUMED, UNKNOWN, ...)",
        "cmd_approve": "Approve a pending HIGH_SINK action",
        "arg_approval_id": "Approval ID (apr_...)",
        "cmd_reject": "Reject a pending HIGH_SINK action",
        "cmd_sf": "Generate ACTP.md and per-namespace SKILL.md files safely",
        "cmd_sf_gen": "Generate/update per-namespace SKILL.md with diff & approval gate",
        "arg_sf_ns": "Specific namespace (default: all)",
        "arg_sf_out": "Target skills directory",
        "arg_sf_yes": "Approve writing/updating SKILL.md files",
        "cmd_sf_boot": "Print or write universal ACTP.md",
        "arg_sf_boot_out": "Write ACTP.md to path (default: stdout)",
        "cmd_install": "Generate/install MCP config with dedicated Bearer token for a harness",
        "arg_install_client": "Target AI harness",
        "arg_install_mode": "Gateway endpoint mode",
        "arg_install_url": "Gateway base URL",
        "arg_install_principal": "Custom principal ID",
        "arg_install_out": "Custom output file path",
        "arg_install_apply": "Write config file to disk (default: preview only)",
        "cmd_doctor": "Inspect ACTP Gateway permissions and storage",
        "arg_doctor_init": "Initialize gateway state before checking",
        "cmd_lang": "Show or permanently set CLI language (en or id)",
        "arg_lang_action": "Action (get, set) or language code directly (en, id)",
        "arg_lang_value": "Language code when using 'set' (en or id)",
        "err_label": "Error:",
        "err_bind_target": "Provide an http(s):// URL or `-- <stdio command>`.",
        "err_invalid_lang": "Unsupported language '{value}'. Use 'en' or 'id'.",
        "msg_lang_saved": "CLI language permanently set to 'en' (English).",
        "msg_gateway_listening": "{tag} Listening on {addr} (/mcp, /mcp/compat)\n",
    },
    "id": {
        "desc": "ACTP v{version} - CLI Gateway & eksekusi ACTP-IR",
        "opt_home": "Ubah direktori state ACTP (default: ~/.actp)",
        "opt_no_color": "Matikan warna ANSI pada output terminal",
        "opt_lang": "Bahasa CLI untuk perintah ini (en atau id; override config tersimpan)",
        "cmd_run": "Jalankan satu plan ACTP-IR terhadap tool demo",
        "arg_run_plan": "String plan ACTP-IR",
        "arg_caller": "Identitas principal pemanggil",
        "cmd_stdio": "Baca JSON-lines {plan: ...} dari stdin dan tulis hasil JSON ke stdout",
        "cmd_bind": "Hubungkan server MCP HTTP atau Stdio eksternal",
        "arg_bind_target": "URL endpoint MCP HTTP (kosongkan jika pakai -- <perintah stdio>)",
        "arg_bind_name": "Nama namespace untuk server MCP yang dihubungkan",
        "cmd_unbind": "Lepas namespace server MCP",
        "arg_unbind_name": "Namespace yang akan dilepas",
        "cmd_list": "Tampilkan sumber MCP terhubung dan daftar tool",
        "arg_list_ns": "Filter tool berdasarkan namespace",
        "cmd_sync": "Sinkronkan ulang tool MCP upstream dan naikkan revisi registry",
        "arg_sync_name": "Sinkronkan namespace tertentu (default: semua)",
        "cmd_serve": "Jalankan ACTP Gateway (Streamable HTTP, UDS, atau Stdio MCP)",
        "arg_serve_host": "Host bind (default dari policies.toml: 127.0.0.1)",
        "arg_serve_port": "Port bind (default dari policies.toml: 1400)",
        "arg_serve_uds": "Bind ke path Unix Domain Socket sebagai pengganti TCP",
        "arg_serve_stdio": "Jalankan Dual-Era MCP lewat stdin/stdout",
        "arg_serve_mode": "Mode untuk server --stdio",
        "arg_serve_principal": "ID principal untuk server --stdio",
        "cmd_tokens": "Kelola token Bearer Gateway per-harness",
        "cmd_tok_create": "Buat token Bearer baru per-harness",
        "arg_tok_harness": "Nama harness (mis. hermes, claude, codex)",
        "arg_tok_principal": "ID principal yang terikat ke token ini",
        "arg_tok_scopes": "Scope yang diizinkan",
        "cmd_tok_list": "Tampilkan daftar token (metadata saja)",
        "cmd_tok_revoke": "Cabut token berdasarkan ID",
        "arg_tok_id": "ID token (tok_...)",
        "cmd_approvals": "Periksa antrean persetujuan Gateway",
        "cmd_aprs_list": "Tampilkan daftar persetujuan",
        "cmd_aprs_show": "Tampilkan satu permintaan (tool dan argumen) sebelum memutuskan",
        "arg_aprs_status": "Filter status (PENDING, APPROVED, CONSUMED, UNKNOWN, ...)",
        "cmd_approve": "Setujui aksi HIGH_SINK yang tertunda",
        "arg_approval_id": "ID persetujuan (apr_...)",
        "cmd_reject": "Tolak aksi HIGH_SINK yang tertunda",
        "cmd_sf": "Buat file ACTP.md dan SKILL.md per-namespace secara aman",
        "cmd_sf_gen": "Buat/perbarui SKILL.md per-namespace dengan diff & konfirmasi",
        "arg_sf_ns": "Namespace tertentu (default: semua)",
        "arg_sf_out": "Direktori target skills",
        "arg_sf_yes": "Setujui penulisan/pembaruan file SKILL.md",
        "cmd_sf_boot": "Cetak atau tulis ACTP.md universal",
        "arg_sf_boot_out": "Tulis ACTP.md ke path (default: stdout)",
        "cmd_install": "Buat/pasang config MCP dengan token Bearer khusus untuk harness",
        "arg_install_client": "Harness AI target",
        "arg_install_mode": "Mode endpoint Gateway",
        "arg_install_url": "Base URL Gateway",
        "arg_install_principal": "ID principal kustom",
        "arg_install_out": "Path file output kustom",
        "arg_install_apply": "Tulis file config ke disk (default: preview saja)",
        "cmd_doctor": "Periksa izin file, penyimpanan, dan kesehatan ACTP Gateway",
        "arg_doctor_init": "Inisialisasi state gateway sebelum pemeriksaan",
        "cmd_lang": "Lihat atau atur bahasa CLI secara permanen (en atau id)",
        "arg_lang_action": "Aksi (get, set) atau kode bahasa langsung (en, id)",
        "arg_lang_value": "Kode bahasa saat memakai 'set' (en atau id)",
        "err_label": "Error:",
        "err_bind_target": "Berikan URL http(s):// atau `-- <perintah stdio>`.",
        "err_invalid_lang": "Bahasa '{value}' tidak didukung. Gunakan 'en' atau 'id'.",
        "msg_lang_saved": "Bahasa CLI diset permanen ke 'id' (Bahasa Indonesia).",
        "msg_gateway_listening": "{tag} Aktif di {addr} (/mcp, /mcp/compat)\n",
    },
}

_JSON_TOKEN_RE = re.compile(
    r'(?P<key>"(?:\\.|[^"\\])*"(?=\s*:))'
    r'|(?P<str>"(?:\\.|[^"\\])*")'
    r'|(?P<true>\btrue\b)'
    r'|(?P<false>\bfalse\b)'
    r'|(?P<null>\bnull\b)'
    r'|(?P<num>-?(?:0|[1-9]\d*)(?:\.\d+)?(?:[eE][+-]?\d+)?)'
)


def _normalize_language(raw: Any) -> Optional[str]:
    if not isinstance(raw, str):
        return None
    norm = raw.strip().lower()
    return norm if norm in SUPPORTED_LANGUAGES else None


def _cli_config_path(home_dir: Optional[Path]) -> Path:
    base = Path(home_dir).expanduser() if home_dir is not None else DEFAULT_HOME_DIR
    return base / CLI_CONFIG_FILENAME


def _load_saved_language(home_dir: Optional[Path]) -> Optional[str]:
    cfg_path = _cli_config_path(home_dir)
    try:
        if regular_state_file(cfg_path, optional=True) is None:
            return None
        raw_text, _ = read_state_text(cfg_path, private=False, max_bytes=_MAX_CLI_CONFIG_BYTES)
        data = json.loads(raw_text)
    except (OSError, ValueError, RecursionError, UnicodeDecodeError):
        return None
    if not isinstance(data, dict):
        return None
    return _normalize_language(data.get("language"))


def _save_language(home_dir: Optional[Path], lang: str) -> Path:
    norm = _normalize_language(lang)
    if norm is None:
        raise ValueError(f"Unsupported language: {lang}")
    cfg_path = _cli_config_path(home_dir)
    reject_symlinks(cfg_path)
    payload = (json.dumps({"language": norm}, indent=2) + "\n").encode("utf-8")
    atomic_write_secret(cfg_path, payload)
    return cfg_path


def _extract_pre_flag(argv: List[str], flag: str) -> Optional[str]:
    limit = argv.index("--") if "--" in argv else len(argv)
    found: Optional[str] = None
    i = 0
    prefix = f"{flag}="
    while i < limit:
        tok = argv[i]
        if tok == flag:
            if i + 1 < limit:
                found = argv[i + 1]
                i += 2
                continue
        elif tok.startswith(prefix):
            found = tok[len(prefix):]
        i += 1
    return found


def _resolve_language(raw_argv: List[str]) -> Tuple[str, str]:
    cli_val = _normalize_language(_extract_pre_flag(raw_argv, "--lang"))
    if cli_val is not None:
        return cli_val, "cli_flag"
    env_val = _normalize_language(os.environ.get("ACTP_LANG"))
    if env_val is not None:
        return env_val, "env"
    pre_home_raw = _extract_pre_flag(raw_argv, "--home")
    pre_home = Path(pre_home_raw).expanduser() if pre_home_raw else None
    saved = _load_saved_language(pre_home)
    if saved is not None:
        return saved, "config"
    return DEFAULT_LANGUAGE, "default"


def _t(lang: str, key: str, **kwargs: Any) -> str:
    table = _MESSAGES.get(lang, _MESSAGES[DEFAULT_LANGUAGE])
    template = table.get(key, _MESSAGES[DEFAULT_LANGUAGE][key])
    return template.format(**kwargs) if kwargs else template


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

    @broker.tool("logs.query", summary="Query sample production logs",
                 annotations={"readOnlyHint": True, "destructiveHint": False, "idempotentHint": True, "openWorldHint": False})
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
        annotations={"readOnlyHint": False, "destructiveHint": False, "idempotentHint": False, "openWorldHint": False},
        input_schema={"type": "object", "properties": {"summary": {"type": "string"}}, "required": ["summary"]},
        risk=RiskLevel.LOW_WRITE,
    )
    def _create_ticket(args: Dict[str, Any]) -> Dict[str, Any]:
        return {"ticket_id": "TCK-1001", "summary": args.get("summary", "")}

    return broker


def _print_json(obj: Any, *, no_color: bool = False) -> None:
    raw = escape_terminal(json.dumps(obj, indent=2, ensure_ascii=False))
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
    lang, lang_source = _resolve_language(raw_argv)

    parser = _ColorArgumentParser(
        prog="actp",
        description=_t(lang, "desc", version=__version__),
        no_color=pre_no_color,
    )
    parser.add_argument("--version", action="version", version=f"actp {__version__}")
    parser.add_argument("--home", default=None, help=_t(lang, "opt_home"))
    parser.add_argument("--no-color", action="store_true", help=_t(lang, "opt_no_color"))
    parser.add_argument(
        "--lang",
        default=None,
        type=str.lower,
        choices=list(SUPPORTED_LANGUAGES),
        help=_t(lang, "opt_lang"),
    )
    sub = parser.add_subparsers(dest="cmd")

    p_run = sub.add_parser("run", help=_t(lang, "cmd_run"))
    p_run.add_argument("plan", help=_t(lang, "arg_run_plan"))
    p_run.add_argument("--caller", default="internal_ops", help=_t(lang, "arg_caller"))

    p_stdio = sub.add_parser("stdio", help=_t(lang, "cmd_stdio"))
    p_stdio.add_argument("--caller", default="internal_ops", help=_t(lang, "arg_caller"))

    p_bind = sub.add_parser("bind", help=_t(lang, "cmd_bind"))
    p_bind.add_argument("target", nargs="?", default=None, help=_t(lang, "arg_bind_target"))
    p_bind.add_argument("--name", required=True, help=_t(lang, "arg_bind_name"))

    p_unbind = sub.add_parser("unbind", help=_t(lang, "cmd_unbind"))
    p_unbind.add_argument("name", help=_t(lang, "arg_unbind_name"))

    p_list = sub.add_parser("list", help=_t(lang, "cmd_list"))
    p_list.add_argument("--namespace", default=None, help=_t(lang, "arg_list_ns"))

    p_sync = sub.add_parser("sync", help=_t(lang, "cmd_sync"))
    p_sync.add_argument("--name", default=None, help=_t(lang, "arg_sync_name"))

    p_serve = sub.add_parser("serve", help=_t(lang, "cmd_serve"))
    p_serve.add_argument("--host", default=None, help=_t(lang, "arg_serve_host"))
    p_serve.add_argument("--port", type=int, default=None, help=_t(lang, "arg_serve_port"))
    p_serve.add_argument("--uds", default=None, help=_t(lang, "arg_serve_uds"))
    p_serve.add_argument("--stdio", action="store_true", help=_t(lang, "arg_serve_stdio"))
    p_serve.add_argument("--mode", choices=["native", "compat"], default="native", help=_t(lang, "arg_serve_mode"))
    p_serve.add_argument("--principal", default="stdio_local", help=_t(lang, "arg_serve_principal"))

    p_tok = sub.add_parser("tokens", help=_t(lang, "cmd_tokens"))
    tok_sub = p_tok.add_subparsers(dest="tok_cmd")
    p_tok_create = tok_sub.add_parser("create", help=_t(lang, "cmd_tok_create"))
    p_tok_create.add_argument("--harness", required=True, help=_t(lang, "arg_tok_harness"))
    p_tok_create.add_argument("--principal", required=True, help=_t(lang, "arg_tok_principal"))
    p_tok_create.add_argument("--scopes", nargs="+", default=["mcp:native", "mcp:compat"], help=_t(lang, "arg_tok_scopes"))
    tok_sub.add_parser("list", help=_t(lang, "cmd_tok_list"))
    p_tok_rev = tok_sub.add_parser("revoke", help=_t(lang, "cmd_tok_revoke"))
    p_tok_rev.add_argument("token_id", help=_t(lang, "arg_tok_id"))

    p_aprs = sub.add_parser("approvals", help=_t(lang, "cmd_approvals"))
    aprs_sub = p_aprs.add_subparsers(dest="aprs_cmd")
    p_aprs_list = aprs_sub.add_parser("list", help=_t(lang, "cmd_aprs_list"))
    p_aprs_list.add_argument("--status", default=None, help=_t(lang, "arg_aprs_status"))

    p_aprs_show = aprs_sub.add_parser("show", help=_t(lang, "cmd_aprs_show"))
    p_aprs_show.add_argument("approval_id", help=_t(lang, "arg_approval_id"))

    p_approve = sub.add_parser("approve", help=_t(lang, "cmd_approve"))
    p_approve.add_argument("approval_id", help=_t(lang, "arg_approval_id"))

    p_reject = sub.add_parser("reject", help=_t(lang, "cmd_reject"))
    p_reject.add_argument("approval_id", help=_t(lang, "arg_approval_id"))

    p_sf = sub.add_parser("skillforge", help=_t(lang, "cmd_sf"))
    sf_sub = p_sf.add_subparsers(dest="sf_cmd")
    p_sf_gen = sf_sub.add_parser("generate", help=_t(lang, "cmd_sf_gen"))
    p_sf_gen.add_argument("--namespace", default=None, help=_t(lang, "arg_sf_ns"))
    p_sf_gen.add_argument("--output", default=".", help=_t(lang, "arg_sf_out"))
    p_sf_gen.add_argument("--yes", action="store_true", help=_t(lang, "arg_sf_yes"))
    p_sf_boot = sf_sub.add_parser("bootstrap", help=_t(lang, "cmd_sf_boot"))
    p_sf_boot.add_argument("--gateway-url", default="http://127.0.0.1:1400")
    p_sf_boot.add_argument("--output", default=None, help=_t(lang, "arg_sf_boot_out"))

    p_inst = sub.add_parser("install", help=_t(lang, "cmd_install"))
    p_inst.add_argument("client", choices=list(SUPPORTED_CLIENTS), help=_t(lang, "arg_install_client"))
    p_inst.add_argument("--mode", choices=["native", "compat"], default="native", help=_t(lang, "arg_install_mode"))
    p_inst.add_argument("--gateway-url", default="http://127.0.0.1:1400", help=_t(lang, "arg_install_url"))
    p_inst.add_argument("--principal", default=None, help=_t(lang, "arg_install_principal"))
    p_inst.add_argument("--output", default=None, help=_t(lang, "arg_install_out"))
    p_inst.add_argument("--apply", action="store_true", help=_t(lang, "arg_install_apply"))

    doctor = sub.add_parser("doctor", help=_t(lang, "cmd_doctor"))
    doctor.add_argument("--init", action="store_true", help=_t(lang, "arg_doctor_init"))

    p_lang = sub.add_parser("lang", help=_t(lang, "cmd_lang"))
    p_lang.add_argument("action_or_lang", nargs="?", default=None, help=_t(lang, "arg_lang_action"))
    p_lang.add_argument("value", nargs="?", default=None, help=_t(lang, "arg_lang_value"))

    bind_stdio_tail: List[str] = []
    parse_argv = list(raw_argv)
    if "--" in parse_argv:
        dash_idx = parse_argv.index("--")
        pos = 0
        while pos < dash_idx and parse_argv[pos].startswith("-"):
            pos += 2 if parse_argv[pos] in ("--home", "--lang") else 1
        if pos < dash_idx and parse_argv[pos] == "bind":
            bind_stdio_tail = parse_argv[dash_idx + 1 :]
            parse_argv = parse_argv[:dash_idx]

    args = parser.parse_args(parse_argv)
    home_dir = Path(args.home).expanduser() if args.home else None
    no_color = bool(args.no_color)

    if args.cmd == "lang":
        cfg_path = _cli_config_path(home_dir)
        act = args.action_or_lang.strip().lower() if isinstance(args.action_or_lang, str) else None
        if act is None or (act in ("get", "show") and args.value is None):
            _print_json(
                {
                    "ok": True,
                    "language": lang,
                    "source": lang_source,
                    "supported": list(SUPPORTED_LANGUAGES),
                    "config_path": str(cfg_path),
                },
                no_color=no_color,
            )
            return 0
        if act == "set":
            target = _normalize_language(args.value)
            if target is None:
                _print_json(
                    {
                        "ok": False,
                        "code": "INVALID_LANGUAGE",
                        "error": _t(lang, "err_invalid_lang", value=args.value or ""),
                        "supported": list(SUPPORTED_LANGUAGES),
                    },
                    no_color=no_color,
                )
                return 1
            saved_path = _save_language(home_dir, target)
            _print_json(
                {
                    "ok": True,
                    "language": target,
                    "persisted": True,
                    "config_path": str(saved_path),
                    "message": _t(target, "msg_lang_saved"),
                },
                no_color=no_color,
            )
            return 0
        direct = _normalize_language(act) if args.value is None else None
        if direct is not None:
            saved_path = _save_language(home_dir, direct)
            _print_json(
                {
                    "ok": True,
                    "language": direct,
                    "persisted": True,
                    "config_path": str(saved_path),
                    "message": _t(direct, "msg_lang_saved"),
                },
                no_color=no_color,
            )
            return 0
        bad_val = args.value if args.value is not None else (args.action_or_lang or "")
        _print_json(
            {
                "ok": False,
                "code": "INVALID_LANGUAGE",
                "error": _t(lang, "err_invalid_lang", value=bad_val),
                "supported": list(SUPPORTED_LANGUAGES),
            },
            no_color=no_color,
        )
        return 1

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
                        err_msg = _paint(_t(lang, "err_label"), f"{_BOLD}{_RED}", _color_enabled(sys.stderr, no_color))
                        print(f"{err_msg} {_t(lang, 'err_bind_target')}", file=sys.stderr)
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
            sys.stderr.write(_t(lang, "msg_gateway_listening", tag=tag, addr=addr))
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
            if args.aprs_cmd == "show":
                item = reg.get_approval(args.approval_id)
                if not item:
                    _print_json({"ok": False, "code": "APPROVAL_NOT_FOUND"}, no_color=no_color)
                    return 1
                view = {k: item[k] for k in ("approval_id", "status", "mode", "principal_id", "tool_name", "canonical_args")}
                view["expires_in_sec"] = max(0, int(item["expires_at"] - time.time()))
                _print_json({"ok": True, "approval": view}, no_color=no_color)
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
