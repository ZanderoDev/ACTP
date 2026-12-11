"""Universal Client Installers for Hermes, Claude, Codex, and VS Code."""

from __future__ import annotations

import json
import os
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
    token_id, raw_token = token_manager.create_token(harness_name=c, principal_id=pid, scopes=scopes)
    default_path, content = generate_client_config(
        c,
        gateway_url=gateway_url,
        mode=mode,
        bearer_token=raw_token,
    )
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
        target = Path(default_path)
    written = False
    preview = content
    if apply:
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content, encoding="utf-8")
        if os.name == "posix":
            os.chmod(target, 0o600)
        written = True
        masked = f"{raw_token[:8]}...{raw_token[-4:]}"
        preview = content.replace(raw_token, masked)
    return {
        "client": c,
        "principal_id": pid,
        "token_id": token_id,
        "mode": mode,
        "target_path": str(target),
        "written": written,
        "config_preview": preview,
    }
