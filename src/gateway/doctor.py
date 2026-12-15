"""`actp doctor` - security posture, file permissions, storage integrity, and binding diagnostics."""

from __future__ import annotations

import os
import stat
import sqlite3
from contextlib import closing
from pathlib import Path
from typing import Any, Dict, List, Optional

from .auth import LOOPBACK_HOSTS, TokenManager
from .crypto import DEFAULT_HOME_DIR, KeyRing, regular_state_file, check_database_paths
from .policies import load_policies
from .registry import GatewayRegistry


def _check_mode(path: Path, expected_mask: int, label: str) -> Dict[str, Any]:
    try:
        info = path.lstat()
    except OSError as exc:
        return {"check": label, "ok": False, "detail": str(exc)}
    check_type = stat.S_ISDIR if expected_mask == 0o700 else stat.S_ISREG
    if not check_type(info.st_mode):
        return {"check": label, "ok": False, "detail": "Wrong file type or symbolic link"}
    if os.name != "posix":
        return {"check": label, "ok": True, "detail": "Non-POSIX platform (skipped chmod check)"}
    mode = stat.S_IMODE(info.st_mode)
    ok = (mode & 0o077) == 0 and mode == expected_mask
    return {
        "check": label,
        "ok": ok,
        "detail": f"mode={oct(mode)} (expected {oct(expected_mask)})",
    }


def _readonly_database(path: Path):
    check_database_paths(path)
    if not stat.S_ISREG(path.lstat().st_mode):
        raise ValueError("Expected a regular database file")
    uri = path.absolute().as_uri() + "?mode=ro"
    wal = path.with_name(path.name + "-wal")
    if not os.access(path.parent, os.W_OK) and (not wal.exists() or not wal.lstat().st_size):
        uri += "&immutable=1"
    return closing(sqlite3.connect(uri, uri=True))


def run_doctor(home_dir: Optional[Path] = None, *, initialize: bool = False) -> Dict[str, Any]:
    base = Path(home_dir) if home_dir else DEFAULT_HOME_DIR
    try:
        for name in ("master.key", "tokens.json", "policies.toml", "master.lock", "tokens.lock", "policies.lock"):
            regular_state_file(base / name, optional=True)
        for name in ("registry.db", "cas.db"):
            check_database_paths(base / name)
    except (ValueError, OSError) as exc:
        return {"ok": False, "home_dir": str(base), "checks": [
            {"check": "home_dir_permissions", "ok": False, "detail": str(exc)}]}
    checks: List[Dict[str, Any]] = []

    # 1. Directory & key permissions
    try:
        if not initialize:
            checks.append(_check_mode(base, 0o700, "home_dir_permissions"))
        kr = KeyRing(base, initialize=initialize)
        if initialize:
            checks.append(_check_mode(base, 0o700, "home_dir_permissions"))
        checks.append(_check_mode(kr.key_path, 0o600, "master_key_permissions"))
        checks.append(
            {
                "check": "keyring_loaded",
                "ok": True,
                "detail": f"active_key_id={kr.active_key_id}, total_keys={len(kr.key_ids)}",
            }
        )
    except Exception as exc:
        checks.append({"check": "keyring_loaded", "ok": False, "detail": str(exc)})

    # 2. Tokens store
    try:
        tm = TokenManager(base, initialize=initialize)
        checks.append(_check_mode(tm.token_path, 0o600, "tokens_store_permissions"))
        active_tokens = [t for t in tm.list_tokens() if not t["revoked"]]
        checks.append(
            {
                "check": "tokens_configured",
                "ok": True,
                "detail": f"active_tokens={len(active_tokens)}",
            }
        )
    except Exception as exc:
        checks.append({"check": "tokens_configured", "ok": False, "detail": str(exc)})

    pol = None
    # 3. Policy config & loopback binding
    try:
        pol = load_policies(base, initialize=initialize)
        is_loopback = pol.host.lower() in LOOPBACK_HOSTS
        checks.append(
            {
                "check": "policies_toml_valid",
                "ok": True,
                "detail": f"policy_revision={pol.policy_revision}, cas_mode={pol.cas_mode}",
            }
        )
        checks.append(
            {
                "check": "loopback_bind_default",
                "ok": is_loopback,
                "detail": f"host={pol.host} ({'loopback' if is_loopback else 'NON-LOOPBACK WARNING'})",
            }
        )
    except Exception as exc:
        checks.append({"check": "policies_toml_valid", "ok": False, "detail": str(exc)})

    # 4. Registry DB integrity
    try:
        if initialize:
            GatewayRegistry(base).close()
        with _readonly_database(base / "registry.db") as db:
            integ = db.execute("PRAGMA integrity_check").fetchone()[0]
            sources = db.execute("SELECT count(*) FROM sources WHERE status='active'").fetchone()[0]
            counts = dict(db.execute("SELECT status, count(*) FROM approvals GROUP BY status"))
        executing = counts.get("EXECUTING", 0)
        unknown = counts.get("UNKNOWN", 0)
        checks.append({
            "check": "registry_db_integrity",
            "ok": integ.lower() == "ok",
            "detail": (f"integrity={integ}, active_sources={sources}, pending_approvals={counts.get('PENDING', 0)}, "
                       f"unknown_executions={unknown}, executing={executing}"),
        })
    except Exception as exc:
        checks.append({"check": "registry_db_integrity", "ok": False, "detail": str(exc)})

    if pol is not None and pol.cas_mode == "persistent":
        path = base / "cas.db"
        try:
            if initialize and not os.path.lexists(path):
                from ..cas import SQLiteCASBackend
                SQLiteCASBackend(str(path)).close()
                if os.name == "posix":
                    path.chmod(0o600)
            with _readonly_database(path) as db:
                result = db.execute("PRAGMA integrity_check").fetchone()[0]
                db.execute("SELECT session_id, cid, payload FROM cas_objects LIMIT 0")
                db.execute("SELECT handle, session_id, cid FROM cas_meta LIMIT 0")
            checks.append({"check": "cas_db_integrity", "ok": result == "ok", "detail": result})
        except (OSError, sqlite3.Error, ValueError) as exc:
            checks.append({"check": "cas_db_integrity", "ok": False, "detail": str(exc)})
        checks.append(_check_mode(path, 0o600, "cas.db_permissions"))

    for name in ("policies.toml", "registry.db"):
        checks.append(_check_mode(base / name, 0o600, name + "_permissions"))
    all_ok = all(c["ok"] for c in checks)
    return {"ok": all_ok, "home_dir": str(base), "checks": checks}
