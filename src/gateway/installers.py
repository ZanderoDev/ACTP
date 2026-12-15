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
from ..schema import _validate_tree
from ..labels import ACTPError
from .binding import MODERN_MCP_VERSION


SUPPORTED_CLIENTS = ("hermes", "claude", "codex", "vscode")


def validate_gateway_url(gateway_url: str) -> None:
    if not isinstance(gateway_url, str) or any(
            not c.isprintable() or c.isspace() or c in ('"', chr(92), chr(96), "<", ">") for c in gateway_url):
        raise ValueError("Invalid gateway URL")
    parsed = urlsplit(gateway_url)
    if (parsed.scheme not in ("http", "https") or not parsed.hostname or parsed.username is not None
            or "?" in gateway_url or "#" in gateway_url or parsed.netloc.endswith(":") or parsed.port == 0):
        raise ValueError("Expected HTTP(S) gateway URL")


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
    validate_gateway_url(gateway_url)
    if any(not ch.isprintable() or ch.isspace() or ch in ('"', "\\") for ch in bearer_token):
        raise ValueError("Invalid gateway URL or token")
    endpoint = f"{gateway_url.rstrip('/')}/mcp" if mode == "native" else f"{gateway_url.rstrip('/')}/mcp/compat"

    if c == "hermes":
        yaml_text = (
            "mcp_servers:\n"
            "  actp:\n"
            f"    url: \"{endpoint}\"\n"
            "    headers:\n"
            f"      Authorization: \"Bearer {bearer_token}\"\n"
            f"      MCP-Protocol-Version: \"{MODERN_MCP_VERSION}\"\n"
        )
        return str(Path.home() / ".hermes" / "config.yaml"), yaml_text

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
        return str(Path.home() / ".claude.json"), json.dumps(obj, indent=2) + "\n"

    if c == "codex":
        toml_text = (
            "[mcp_servers.actp]\n"
            f'url = "{endpoint}"\n'
            f'http_headers = {{ Authorization = "Bearer {bearer_token}", "MCP-Protocol-Version" = "{MODERN_MCP_VERSION}" }}\n'
        )
        return str(Path.home() / ".codex" / "config.toml"), toml_text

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


def _merge_config(client: str, original: str, snippet: str, template: str) -> str:
    """Preserve custom text and verify the resulting mapping before replacement."""
    from .policies import tomllib
    original = original.replace("\r\n", "\n")
    if not original.strip():
        return snippet
    toml = client == "codex"
    if toml:
        parse = tomllib.loads
    else:
        try:
            import yaml
        except ImportError as exc:
            raise ValueError("For existing Hermes YAML install actp[hermes] or use a separate --output.") from exc

        class UniqueLoader(yaml.SafeLoader):
            def construct_mapping(self, node, deep=False):
                mapping = super().construct_mapping(node, deep)
                if len(mapping) != len(node.value):
                    raise ValueError("Duplicate YAML key")
                return mapping

        def parse(text):
            try:
                return yaml.load(text, Loader=UniqueLoader)
            except (yaml.YAMLError, RecursionError) as exc:
                raise ValueError("Cannot safely merge Hermes YAML. Use a separate --output.") from exc

    before = parse(original)
    if not toml and before is None:
        before = {}
    if not isinstance(before, dict):
        raise ValueError("Expected a client configuration mapping.")
    if not toml and before.get("mcp_servers") is None:
        before["mcp_servers"] = {}
    empty_root = before.get("mcp_servers") == {}
    servers = before.setdefault("mcp_servers", {})
    if not isinstance(servers, dict):
        raise ValueError("Expected an MCP servers mapping.")

    header = re.search(r"(?m)^mcp_servers:[ \t]*(?:(?:\{[ \t]*\}|null|Null|NULL|~)[ \t]*)?(?:#.*)?$", original)
    indent = 2
    if not toml and header:
        first = re.search(r"(?m)^( +)[^ #\n]", original[header.end():])
        if first:
            indent = len(first[1])

    def block(text):
        if toml:
            return text
        body = text.split("\n", 1)[1]
        return "".join(" " * indent + line[2:] for line in body.splitlines(keepends=True))

    if "actp" in servers:
        old = servers["actp"]
        if not isinstance(old, dict) or not isinstance(old.get("url"), str):
            raise ValueError("Existing ACTP configuration differs. Use a separate --output.")
        url = parse(template)["mcp_servers"]["actp"]["url"]
        previous = block(template).replace(url, old["url"]).rstrip("\n")
        pattern = re.escape(previous).replace(re.escape("Bearer "), "Bearer actp_gw_[A-Za-z0-9_-]+")
        merged, count = re.subn("(?m)^" + pattern + "$", lambda _: block(snippet).rstrip("\n"), original)
        if count != 1:
            raise ValueError("Existing ACTP configuration differs. Use a separate --output.")
    elif not toml and header:
        line = re.sub(r"^mcp_servers:[ \t]*(?:\{[ \t]*\}|null|Null|NULL|~)", "mcp_servers:", header[0])
        merged = original[:header.start()] + line + "\n" + block(snippet) + original[header.end():]
    else:
        merged = original.rstrip("\n") + "\n\n" + snippet
        if toml and empty_root:
            # A table accepts a subtable directly. An inline {} is sealed.
            # Only remove a line proven by the parser to define the root key.
            try:
                parse(merged)
            except tomllib.TOMLDecodeError:
                pattern = r"""(?m)^[ \t]*(?:mcp_servers|"mcp_servers"|'mcp_servers')[ \t]*=[ \t]*\{[ \t]*\}[ \t]*(?=#|$)"""
                for match in re.finditer(pattern, original):
                    candidate = original[:match.start()] + original[match.end():]
                    if "mcp_servers" not in parse(candidate):
                        merged = candidate.rstrip("\n") + "\n\n" + snippet
                        break
                else:
                    raise ValueError("Cannot safely extend mcp_servers")
    servers["actp"] = parse(snippet)["mcp_servers"]["actp"]
    if parse(merged) != before:
        raise ValueError("Cannot merge without changing other settings. Use a separate --output.")
    return merged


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
        raw_out = raw_out.expanduser().absolute()
        if any(path.is_symlink() for path in (raw_out, *raw_out.parents)):
            raise ValueError("Refusing symbolic links in output path")
        resolved = raw_out.resolve()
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
    text = ""
    section = "servers" if c == "vscode" else "mcpServers"
    if apply:
        target.parent.mkdir(parents=True, exist_ok=True)
        if target.exists():
            text = target.read_text(encoding="utf-8")
            if text.strip() and c in ("vscode", "claude"):
                try:
                    existing = json.loads(text)
                    _validate_tree(existing)
                except (ValueError, RecursionError, ACTPError) as exc:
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
            if c in ("hermes", "codex"):
                content = _merge_config(c, text, content, template)
            elif existing:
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
