"""Gateway authentication, per-harness principal isolation, and HTTP Host/Origin guards."""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import secrets
import stat
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Set, Tuple
from urllib.parse import urlparse

from .crypto import DEFAULT_HOME_DIR, atomic_write_secret, ensure_secure_dir


LOOPBACK_HOSTS: Set[str] = {"127.0.0.1", "localhost", "::1", "[::1]"}
SENSITIVE_LOG_KEYS: Set[str] = {
    "authorization",
    "token",
    "secret",
    "password",
    "api_key",
    "apikey",
    "bearer",
    "master_key",
    "session_secret",
    "credential",
    "credentials",
}


@dataclass(frozen=True)
class PrincipalContext:
    token_id: str
    harness_name: str
    principal_id: str
    scopes: Tuple[str, ...]


def _hash_token(raw_token: str) -> str:
    return hashlib.sha256(raw_token.encode("utf-8")).hexdigest()


class TokenManager:
    """Stores hashed per-harness Bearer tokens in `<home>/tokens.json` (0600).

    Principal identity is ALWAYS derived from the verified Bearer token,
    never from caller-supplied headers or JSON-RPC body fields.
    """

    def __init__(self, home_dir: Optional[Path] = None) -> None:
        self.home_dir = ensure_secure_dir(Path(home_dir) if home_dir else DEFAULT_HOME_DIR)
        self.token_path = self.home_dir / "tokens.json"
        self._records: Dict[str, Dict[str, Any]] = {}
        self._load()

    def _load(self) -> None:
        if not self.token_path.exists():
            self._records = {}
            self._save()
            return
        if os.name == "posix":
            mode = stat.S_IMODE(self.token_path.stat().st_mode)
            if mode & 0o077:
                raise PermissionError(
                    f"Refusing to load token store {self.token_path}: insecure mode {oct(mode)} (expected 0600)."
                )
        data = json.loads(self.token_path.read_text(encoding="utf-8"))
        self._records = dict(data.get("tokens", {}))

    def _save(self) -> None:
        payload = {"version": 1, "tokens": self._records}
        atomic_write_secret(self.token_path, json.dumps(payload, indent=2).encode("utf-8"))

    def create_token(
        self,
        harness_name: str,
        principal_id: str,
        scopes: Optional[Iterable[str]] = None,
    ) -> Tuple[str, str]:
        """Mint a new per-harness Bearer token. Returns `(token_id, raw_token)` once."""
        harness_clean = harness_name.strip()
        principal_clean = principal_id.strip()
        if not harness_clean or not principal_clean:
            raise ValueError("harness_name and principal_id must be non-empty.")
        token_id = f"tok_{secrets.token_hex(6)}"
        raw_token = f"actp_gw_{secrets.token_urlsafe(32)}"
        scope_list = sorted(set(scopes or ["mcp:native", "mcp:compat"]))
        self._records[token_id] = {
            "token_id": token_id,
            "harness_name": harness_clean,
            "principal_id": principal_clean,
            "token_hash": _hash_token(raw_token),
            "scopes": scope_list,
            "created_at": time.time(),
            "revoked": False,
        }
        self._save()
        return token_id, raw_token

    def revoke_token(self, token_id: str) -> bool:
        rec = self._records.get(token_id)
        if not rec:
            return False
        rec["revoked"] = True
        rec["revoked_at"] = time.time()
        self._save()
        return True

    def list_tokens(self) -> List[Dict[str, Any]]:
        """List token metadata without exposing hashes or raw secrets."""
        out: List[Dict[str, Any]] = []
        for rec in self._records.values():
            out.append(
                {
                    "token_id": rec["token_id"],
                    "harness_name": rec["harness_name"],
                    "principal_id": rec["principal_id"],
                    "scopes": list(rec.get("scopes", [])),
                    "created_at": rec.get("created_at"),
                    "revoked": bool(rec.get("revoked", False)),
                }
            )
        return out

    def authenticate_bearer(self, authorization_header: Optional[str]) -> Optional[PrincipalContext]:
        """Validate `Authorization: Bearer <token>` in constant time."""
        if not authorization_header or not isinstance(authorization_header, str):
            return None
        parts = authorization_header.strip().split(" ", 1)
        if len(parts) != 2 or parts[0].lower() != "bearer":
            return None
        raw = parts[1].strip()
        if not raw:
            return None
        candidate_hash = _hash_token(raw)
        matched: Optional[Dict[str, Any]] = None
        for rec in self._records.values():
            stored_hash = str(rec.get("token_hash", ""))
            if hmac.compare_digest(candidate_hash, stored_hash):
                matched = rec
        if not matched or matched.get("revoked"):
            return None
        return PrincipalContext(
            token_id=str(matched["token_id"]),
            harness_name=str(matched["harness_name"]),
            principal_id=str(matched["principal_id"]),
            scopes=tuple(matched.get("scopes", ())),
        )


def validate_host_header(
    host_header: Optional[str],
    allowed_hosts: Optional[Set[str]] = None,
) -> bool:
    """Validate HTTP Host header against loopback/explicit allowlist (anti-DNS-rebinding)."""
    if not host_header or not isinstance(host_header, str):
        return False
    allowed = allowed_hosts if allowed_hosts is not None else LOOPBACK_HOSTS
    raw = host_header.strip().lower()
    if not raw or "@" in raw or "/" in raw or " " in raw or "\t" in raw or "\r" in raw or "\n" in raw:
        return False
    port_str: Optional[str] = None
    if raw.startswith("["):
        end = raw.find("]")
        if end == -1:
            return False
        hostname = raw[: end + 1]
        rest = raw[end + 1 :]
        if rest:
            if not rest.startswith(":"):
                return False
            port_str = rest[1:]
    else:
        if ":" in raw:
            hostname, port_str = raw.split(":", 1)
        else:
            hostname = raw
    if port_str is not None:
        if not port_str.isdigit():
            return False
        port_num = int(port_str)
        if port_num < 1 or port_num > 65535:
            return False
    return hostname in allowed or hostname.strip("[]") in allowed


def validate_origin_header(
    origin_header: Optional[str],
    allowed_origins: Optional[Set[str]] = None,
) -> bool:
    """Validate HTTP Origin header per MCP 2026-07-28.

    - Missing Origin header (non-browser CLI/daemon client): allowed.
    - Present Origin header: MUST be a valid loopback origin (or in explicit allowlist).
    - Wildcard `*` or `null` origin: rejected.
    """
    if origin_header is None or origin_header == "":
        return True
    raw = origin_header.strip()
    if raw == "*" or raw.lower() == "null":
        return False
    if allowed_origins is not None and raw in allowed_origins:
        return True
    if "@" in raw or "\r" in raw or "\n" in raw:
        return False
    try:
        parsed = urlparse(raw)
        _ = parsed.port  # Validates numeric port 0..65535
    except ValueError:
        return False
    if parsed.scheme not in ("http", "https") or parsed.username or parsed.password:
        return False
    if parsed.path not in ("", "/") or parsed.query or parsed.fragment:
        return False
    host = (parsed.hostname or "").lower()
    return host in {"127.0.0.1", "localhost", "::1"}


def redact_sensitive(obj: Any) -> Any:
    """Recursively redact Bearer tokens, credentials, and secret fields before logging."""
    if isinstance(obj, dict):
        out: Dict[str, Any] = {}
        for k, v in obj.items():
            kl = str(k).lower()
            if any(sk in kl for sk in SENSITIVE_LOG_KEYS):
                out[k] = "[REDACTED]"
            else:
                out[k] = redact_sensitive(v)
        return out
    if isinstance(obj, list):
        return [redact_sensitive(x) for x in obj]
    if isinstance(obj, str):
        if "actp_gw_" in obj or obj.lower().startswith("bearer "):
            return "[REDACTED]"
        return obj
    return obj
