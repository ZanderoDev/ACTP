"""Universal Client Installers for Hermes, Claude, Codex, and VS Code."""

from __future__ import annotations

import json
import os
import re
import tempfile
from urllib.parse import urlsplit
from pathlib import Path
from typing import Any, Dict, Optional, Tuple

from .auth import TokenManager
from .binding import MODERN_MCP_VERSION


SUPPORTED_CLIENTS = ("hermes", "claude", "codex", "vscode")


def generate_client_config(
    client: str,
    *,
    gateway_url: str = "http://127.0.0.1:1400",
    mode: str = "native",
    bearer_token: str,
) -> Tuple[str, str]:
    """Return `(default_target_path_hint, rendered_config_text)` for the target AI harness."""
    c = client.lower().strip()
    if c not in SUPPORTED_CLIENTS:
        raise ValueError(f"Unsupported client '{client}'. Choose from: {', '.join(SUPPORTED_CLIENTS)}")
    if mode not in ("native", "compat"):
        raise ValueError("Unknown MCP mode")
    if any(not ch.isprintable() or ch.isspace() or ch in ('"', "\\") for ch in gateway_url + bearer_token):
        raise ValueError("Invalid gateway URL or token")
    parsed = urlsplit(gateway_url)
    if (parsed.scheme not in ("http", "https") or not parsed.hostname or parsed.username is not None
            or parsed.query or parsed.fragment or parsed.port == 0):
        raise ValueError("Expected HTTP(S) gateway URL")
    endpoint = f"{gateway_url.rstrip('/')}/mcp" if mode == "native" else f"{gateway_url.rstrip('/')}/mcp/compat"

    if c == "hermes":
        yaml_text = (
            "mcp_servers:\n"
            "  actp:\n"
            f"    url: \"{endpoint}\"\n"
            "    transport: \"streamable-http\"\n"
            "    headers:\n"
            f"      Authorization: \"Bearer {bearer_token}\"\n"
            f"      MCP-Protocol-Version: \"{MODERN_MCP_VERSION}\"\n"
        )
        return str(Path.home() / ".hermes" / "actp-mcp.yaml"), yaml_text

    if c == "claude":
        obj = {
            "mcpServers": {
                "actp": {
                    "type": "http",
                    "url": endpoint,
                    "headers": {
                        "Authorization": f"Bearer {bearer_token}",
                        "MCP-Protocol-Version": MODERN_MCP_VERSION,
                    },
                }
            }
        }
        return str(Path.home() / ".claude" / "actp-mcp.json"), json.dumps(obj, indent=2) + "\n"

    if c == "codex":
        toml_text = (
            "[mcp_servers.actp]\n"
            f'url = "{endpoint}"\n'
            f'http_headers = {{ Authorization = "Bearer {bearer_token}", "MCP-Protocol-Version" = "{MODERN_MCP_VERSION}" }}\n'
        )
        return str(Path.home() / ".codex" / "actp-mcp.toml"), toml_text

    # vscode
    obj = {
        "servers": {
            "actp": {
                "type": "http",
                "url": endpoint,
                "headers": {
                    "Authorization": f"Bearer {bearer_token}",
                    "MCP-Protocol-Version": MODERN_MCP_VERSION,
                },
            }
        }
    }
    return str(Path.cwd() / ".vscode" / "mcp.json"), json.dumps(obj, indent=2) + "\n"


def _write_config(target: Path, content: str) -> None:
    # A sibling temporary file keeps the replacement on the same filesystem.
    tmp = tempfile.NamedTemporaryFile(dir=target.parent, delete=False)
    try:
        with tmp:
            tmp.write(content.encode("utf-8"))
            tmp.flush()
            os.fsync(tmp.fileno())
        os.replace(tmp.name, target)
    except Exception:
        Path(tmp.name).unlink(missing_ok=True)
        raise


def install_client(
    client: str,
    token_manager: TokenManager,
    *,
    gateway_url: str = "http://127.0.0.1:1400",
    mode: str = "native",
    principal_id: Optional[str] = None,
    output_path: Optional[Path] = None,
    apply: bool = False,
) -> Dict[str, Any]:
    """Mint a dedicated per-harness Bearer token and generate/write client config."""
    c = client.lower().strip()
    pid = principal_id or f"harness_{c}"
    scopes = ["mcp:native"] if mode == "native" else ["mcp:compat"]
    default_path, template = generate_client_config(c, gateway_url=gateway_url, mode=mode, bearer_token="")
    if output_path is not None:
        raw_out = Path(output_path)
        if ".." in raw_out.parts:
            raise ValueError(f"Refusing path traversal in output_path: {output_path}")
        resolved = raw_out.expanduser().resolve()
        allowed_roots = (Path.home().resolve(), Path.cwd().resolve())
        if not any(resolved == r or r in resolved.parents for r in allowed_roots):
            raise ValueError(
                f"Refusing to write outside home/working directory: {resolved}"
            )
        target = resolved
    else:
        root = Path.cwd() if c == "vscode" else Path.home()
        target = Path(default_path)
        if target.is_symlink() or target.parent.is_symlink() or root.resolve() not in target.resolve().parents:
            raise ValueError("Unsafe default config path")
        target = target.resolve()
    existing = {}
    section = "servers" if c == "vscode" else "mcpServers"
    if apply:
        target.parent.mkdir(parents=True, exist_ok=True)
        if target.exists():
            text = target.read_text(encoding="utf-8")
            if text.strip() and c not in ("vscode", "claude"):
                # Only refresh standalone snippets previously generated for this endpoint.
                if re.sub(r"Bearer actp_gw_[A-Za-z0-9_-]+", "Bearer ", text, count=1) != template:
                    raise ValueError("Use a new --output path to preserve existing YAML or TOML.")
            elif text.strip():
                try:
                    existing = json.loads(text)
                except json.JSONDecodeError as exc:
                    raise ValueError(
                        "Expected strict JSON. For JSONC or invalid JSON, use a separate --output file."
                    ) from exc
                if not isinstance(existing, dict) or not isinstance(existing.get(section, {}), dict):
                    raise ValueError(f"Expected a JSON object with a {section} mapping.")

    token_id, raw_token = token_manager.create_token(harness_name=c, principal_id=pid, scopes=scopes)
    try:
        _, content = generate_client_config(c, gateway_url=gateway_url, mode=mode, bearer_token=raw_token)
        preview = content
        if apply:
            if existing:
                existing.setdefault(section, {})["actp"] = json.loads(content)[section]["actp"]
                content = json.dumps(existing, indent=2, ensure_ascii=False) + "\n"
            _write_config(target, content)
            preview = preview.replace(raw_token, f"{raw_token[:8]}...{raw_token[-4:]}")
    except Exception:
        token_manager.revoke_token(token_id)
        raise
    return {
        "client": c,
        "principal_id": pid,
        "token_id": token_id,
        "mode": mode,
        "target_path": str(target),
        "written": apply,
        "config_preview": preview,
    }
