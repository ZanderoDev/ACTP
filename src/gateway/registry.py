"""Persistent SQLite Registry, Revision Engine, Atomic Approval Queue, and Execution Journal."""

from __future__ import annotations

import hashlib
from contextlib import contextmanager
import json
from itertools import islice
import math
import os
import secrets
import sqlite3
import socket
import threading
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from ..labels import ACTPError
from .crypto import DEFAULT_HOME_DIR, ensure_secure_dir, check_database_paths


APPROVAL_TERMINAL_STATES = {"REJECTED", "CONSUMED", "FAILED", "UNKNOWN", "EXPIRED"}


def canonical_json(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False)


def hash_canonical(obj: Any) -> str:
    return hashlib.sha256(canonical_json(obj).encode("utf-8")).hexdigest()


class GatewayRegistry:
    """Thread-safe SQLite store for bindings, tools, revisions, approvals, and skill state."""

    def __init__(self, home_dir: Optional[Path] = None) -> None:
        self.home_dir = ensure_secure_dir(Path(home_dir) if home_dir else DEFAULT_HOME_DIR)
        self.db_path = self.home_dir / "registry.db"
        self._lock = threading.RLock()
        check_database_paths(self.db_path)
        self._conn = sqlite3.connect(str(self.db_path), check_same_thread=False, isolation_level=None)
        self._conn.row_factory = sqlite3.Row
        if os.name == "posix" and self.db_path.exists():
            os.chmod(self.db_path, 0o600)
        try:
            self._init_schema()
        except Exception:
            self._conn.close()
            raise

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    def _init_schema(self) -> None:
        with self._lock:
            self._conn.execute("PRAGMA journal_mode=WAL;")
            self._conn.execute("PRAGMA foreign_keys=ON;")
            self._conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS sources (
                    source_id TEXT PRIMARY KEY,
                    name TEXT UNIQUE NOT NULL,
                    transport TEXT NOT NULL,
                    endpoint_url TEXT,
                    command_json TEXT,
                    status TEXT NOT NULL DEFAULT 'active',
                    created_at REAL NOT NULL,
                    updated_at REAL NOT NULL,
                    last_sync_rev INTEGER NOT NULL DEFAULT 0
                );

                CREATE TABLE IF NOT EXISTS tools (
                    tool_name TEXT PRIMARY KEY,
                    source_id TEXT NOT NULL,
                    namespace TEXT NOT NULL,
                    raw_name TEXT NOT NULL,
                    summary TEXT NOT NULL,
                    input_schema_json TEXT NOT NULL,
                    schema_fingerprint TEXT NOT NULL,
                    risk_level TEXT NOT NULL,
                    integrity_level TEXT NOT NULL,
                    untrusted_metadata INTEGER NOT NULL DEFAULT 1,
                    added_rev INTEGER NOT NULL,
                    updated_rev INTEGER NOT NULL,
                    deleted INTEGER NOT NULL DEFAULT 0,
                    FOREIGN KEY (source_id) REFERENCES sources(source_id) ON DELETE CASCADE
                );

                CREATE TABLE IF NOT EXISTS revisions (
                    rev INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp REAL NOT NULL,
                    change_type TEXT NOT NULL,
                    summary_json TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS approvals (
                    approval_id TEXT PRIMARY KEY,
                    principal_id TEXT NOT NULL,
                    session_id TEXT NOT NULL,
                    source_id TEXT NOT NULL,
                    tool_name TEXT NOT NULL,
                    canonical_args_hash TEXT NOT NULL,
                    canonical_args_json TEXT NOT NULL,
                    schema_fingerprint TEXT NOT NULL,
                    policy_revision TEXT NOT NULL,
                    status TEXT NOT NULL,
                    created_at REAL NOT NULL,
                    expires_at REAL NOT NULL,
                    decided_at REAL,
                    decided_by TEXT,
                    result_json TEXT,
                    error_text TEXT
                );

                CREATE INDEX IF NOT EXISTS idx_approvals_lookup
                ON approvals(principal_id, session_id, source_id, tool_name, canonical_args_hash, status);

                CREATE TABLE IF NOT EXISTS execution_journal (
                    journal_id TEXT PRIMARY KEY,
                    approval_id TEXT,
                    principal_id TEXT NOT NULL,
                    session_id TEXT NOT NULL,
                    tool_name TEXT NOT NULL,
                    canonical_args_hash TEXT NOT NULL,
                    state TEXT NOT NULL,
                    started_at REAL NOT NULL,
                    finished_at REAL,
                    note TEXT
                );

                CREATE TABLE IF NOT EXISTS skill_sync_state (
                    namespace TEXT PRIMARY KEY,
                    last_synced_rev INTEGER NOT NULL,
                    skill_path TEXT NOT NULL,
                    content_hash TEXT NOT NULL,
                    approved_at REAL NOT NULL
                );
                """
            )

            self._recover_interrupted()

    def _recover_interrupted(self) -> None:
        """Reconcile abandoned claims without interrupting another live gateway."""
        self._conn.execute("BEGIN IMMEDIATE")
        try:
            approval_columns = {r["name"] for r in self._conn.execute("PRAGMA table_info(approvals)")}
            if "mode" not in approval_columns:
                self._conn.execute("ALTER TABLE approvals ADD COLUMN mode TEXT NOT NULL DEFAULT 'legacy'")
                # Old rows have no trustworthy endpoint binding.
                self._conn.execute("UPDATE approvals SET status='REJECTED' WHERE status IN ('PENDING','APPROVED')")
            if "reservation" not in approval_columns:
                self._conn.execute("ALTER TABLE approvals ADD COLUMN reservation TEXT")
            if "reserved_at" not in approval_columns:
                self._conn.execute("ALTER TABLE approvals ADD COLUMN reserved_at REAL")
            tool_columns = {r["name"] for r in self._conn.execute("PRAGMA table_info(tools)")}
            if "autogate_ifc_json" not in tool_columns:
                self._conn.execute("ALTER TABLE tools ADD COLUMN autogate_ifc_json TEXT")
            if "inferred_risk" not in tool_columns:
                self._conn.execute("ALTER TABLE tools ADD COLUMN inferred_risk TEXT")
            columns = {r["name"] for r in self._conn.execute("PRAGMA table_info(execution_journal)")}
            if "owner_pid" not in columns:
                self._conn.execute("ALTER TABLE execution_journal ADD COLUMN owner_pid INTEGER")
                self._conn.execute("ALTER TABLE execution_journal ADD COLUMN owner_host TEXT")
            now = time.time()
            rows = self._conn.execute("SELECT * FROM execution_journal WHERE state='EXECUTING'").fetchall()
            for row in rows:
                pid = row["owner_pid"]
                if pid and row["owner_host"] == socket.gethostname() and os.name == "posix":
                    try:
                        os.kill(pid, 0)
                    except ProcessLookupError:
                        pass
                    except PermissionError:
                        continue
                    else:
                        continue
                elif now - row["started_at"] < 86400:
                    continue
                note = "Interrupted execution. Reconcile upstream before retrying."
                self._conn.execute(
                    "UPDATE approvals SET status='UNKNOWN', error_text=? WHERE approval_id=? AND status='EXECUTING'",
                    (note, row["approval_id"]))
                self._conn.execute(
                    "UPDATE execution_journal SET state='UNKNOWN', finished_at=?, note=? WHERE journal_id=?",
                    (now, note, row["journal_id"]))
            self._conn.execute("COMMIT")
        except BaseException:
            if self._conn.in_transaction:
                self._conn.execute("ROLLBACK")
            raise

    @contextmanager
    def _transaction(self, *, write=False):
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE" if write else "BEGIN")
            try:
                yield
                self._conn.execute("COMMIT")
            except BaseException:
                if self._conn.in_transaction:
                    self._conn.execute("ROLLBACK")
                raise

    def current_revision(self) -> int:
        with self._lock:
            row = self._conn.execute("SELECT COALESCE(MAX(rev), 0) AS r FROM revisions").fetchone()
            return int(row["r"]) if row else 0

    def _bump_revision_locked(self, change_type: str, summary: Dict[str, Any]) -> int:
        cur = self._conn.execute(
            "INSERT INTO revisions(timestamp, change_type, summary_json) VALUES (?, ?, ?)",
            (time.time(), change_type, canonical_json(summary)),
        )
        return int(cur.lastrowid)

    def upsert_source_and_tools(
        self,
        *,
        name: str,
        transport: str,
        endpoint_url: Optional[str],
        command: Optional[List[str]],
        tools: List[Dict[str, Any]],
        change_type: str = "bind",
    ) -> Tuple[str, int, Dict[str, int]]:
        """Atomically persist/update a bound MCP source and its discovered tools."""
        now = time.time()
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                existing = self._conn.execute(
                    "SELECT source_id, transport, endpoint_url, command_json, status FROM sources WHERE name = ?", (name,)
                ).fetchone()
                if existing:
                    source_id = str(existing["source_id"])
                    if (existing["status"] != "active" or existing["transport"] != transport
                            or existing["endpoint_url"] != endpoint_url
                            or existing["command_json"] != (json.dumps(command) if command is not None else None)):
                        # Preserve tombstones and historical journal identities.
                        old_id, source_id = source_id, f"src_{secrets.token_hex(12)}"
                        self._conn.execute("PRAGMA defer_foreign_keys=ON")
                        self._conn.execute("UPDATE sources SET source_id=? WHERE source_id=?", (source_id, old_id))
                        self._conn.execute("UPDATE tools SET source_id=? WHERE source_id=?", (source_id, old_id))
                        self._revoke_source(old_id)
                    self._conn.execute(
                        """UPDATE sources
                           SET transport=?, endpoint_url=?, command_json=?, status='active', updated_at=?
                           WHERE source_id=?""",
                        (transport, endpoint_url, json.dumps(command) if command is not None else None, now, source_id),
                    )
                else:
                    source_id = f"src_{secrets.token_hex(6)}"
                    self._conn.execute(
                        """INSERT INTO sources(source_id, name, transport, endpoint_url, command_json, status, created_at, updated_at, last_sync_rev)
                           VALUES (?, ?, ?, ?, ?, 'active', ?, ?, 0)""",
                        (source_id, name, transport, endpoint_url, json.dumps(command) if command is not None else None, now, now),
                    )

                prev_rows = self._conn.execute(
                    "SELECT tool_name, raw_name, schema_fingerprint, risk_level, inferred_risk, autogate_ifc_json, summary, deleted, integrity_level, untrusted_metadata FROM tools WHERE source_id = ?",
                    (source_id,),
                ).fetchall()
                prev_map = {str(r["tool_name"]): dict(r) for r in prev_rows}

                # Reserve next revision
                rev = self._bump_revision_locked(change_type, {"namespace": name, "source_id": source_id})

                seen_names = set()
                added = 0
                updated = 0
                removed = 0

                for t in tools:
                    tname = str(t["tool_name"])
                    if tname in seen_names:
                        raise ValueError("Duplicate upstream tool name")
                    seen_names.add(tname)
                    prev = prev_map.get(tname)
                    schema_json = canonical_json(t["input_schema"])
                    fp = str(t["schema_fingerprint"])
                    inferred = t.get("inferred_risk", t["risk_level"])
                    ifc = canonical_json(t["autogate_ifc"]) if t.get("autogate_ifc") is not None else None
                    if prev is None:
                        added += 1
                        self._conn.execute(
                            """INSERT INTO tools(
                                tool_name, source_id, namespace, raw_name, summary,
                                input_schema_json, schema_fingerprint, risk_level, inferred_risk, autogate_ifc_json,
                                integrity_level, untrusted_metadata, added_rev, updated_rev, deleted
                               ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0)""",
                            (
                                tname,
                                source_id,
                                name,
                                str(t["raw_name"]),
                                str(t["summary"]),
                                schema_json,
                                fp,
                                str(t["risk_level"]), inferred, ifc,
                                str(t["integrity_level"]),
                                1 if t.get("untrusted_metadata", True) else 0,
                                rev,
                                rev,
                            ),
                        )
                    else:
                        changed = (
                            prev["deleted"] == 1
                            or prev["raw_name"] != str(t["raw_name"])
                            or prev["schema_fingerprint"] != fp
                            or prev["inferred_risk"] != inferred
                            or prev["autogate_ifc_json"] != ifc
                            or prev["risk_level"] != str(t["risk_level"])
                            or prev["integrity_level"] != str(t["integrity_level"])
                            or bool(prev["untrusted_metadata"]) != bool(t.get("untrusted_metadata", True))
                            or prev["summary"] != str(t["summary"])
                        )
                        if changed:
                            if prev["schema_fingerprint"] != fp or prev["raw_name"] != t["raw_name"]:
                                self._revoke_tool(source_id, tname)
                            if prev["deleted"]:
                                added += 1
                            else:
                                updated += 1
                            self._conn.execute(
                                """UPDATE tools
                                   SET raw_name=?, summary=?, input_schema_json=?, schema_fingerprint=?,
                                       risk_level=?, inferred_risk=?, autogate_ifc_json=?, integrity_level=?, untrusted_metadata=?,
                                       added_rev=CASE WHEN deleted=1 THEN ? ELSE added_rev END, updated_rev=?, deleted=0
                                   WHERE tool_name=?""",
                                (
                                    str(t["raw_name"]),
                                    str(t["summary"]),
                                    schema_json,
                                    fp,
                                    str(t["risk_level"]), inferred, ifc,
                                    str(t["integrity_level"]),
                                    1 if t.get("untrusted_metadata", True) else 0,
                                    rev, rev,
                                    tname,
                                ),
                            )

                for old_name, prev in prev_map.items():
                    if old_name not in seen_names and prev["deleted"] == 0:
                        removed += 1
                        self._revoke_tool(source_id, old_name)
                        self._conn.execute(
                            "UPDATE tools SET deleted=1, updated_rev=? WHERE tool_name=?",
                            (rev, old_name),
                        )

                # Undo the provisional revision and timestamp on a no-op sync.
                if (change_type == "sync" and existing and existing["status"] == "active"
                        and existing["transport"] == transport and existing["endpoint_url"] == endpoint_url
                        and existing["command_json"] == (json.dumps(command) if command is not None else None)
                        and not (added or updated or removed)):
                    self._conn.execute("ROLLBACK")
                    return source_id, self.current_revision(), {"added": 0, "updated": 0, "removed": 0}

                self._conn.execute(
                    "UPDATE sources SET last_sync_rev=?, updated_at=? WHERE source_id=?",
                    (rev, now, source_id),
                )
                self._conn.execute(
                    "UPDATE revisions SET summary_json=? WHERE rev=?",
                    (
                        canonical_json(
                            {
                                "namespace": name,
                                "source_id": source_id,
                                "added": added,
                                "updated": updated,
                                "removed": removed,
                            }
                        ),
                        rev,
                    ),
                )
                self._conn.execute("COMMIT")
                return source_id, rev, {"added": added, "updated": updated, "removed": removed}
            except BaseException:
                if self._conn.in_transaction:
                    self._conn.execute("ROLLBACK")
                raise

    def _revoke_tool(self, source_id, name):
        self._conn.execute("UPDATE approvals SET status='REJECTED' WHERE source_id=? AND tool_name=? "
                           "AND status IN ('PENDING','APPROVED')", (source_id, name))

    def _revoke_source(self, source_id):
        self._conn.execute("UPDATE approvals SET status='REJECTED' WHERE source_id=? AND status IN ('PENDING','APPROVED')",
                           (source_id,))

    def remove_source(self, name: str) -> Tuple[bool, int]:
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                row = self._conn.execute("SELECT source_id FROM sources WHERE name = ? AND status='active'", (name,)).fetchone()
                if not row:
                    self._conn.execute("ROLLBACK")
                    return False, self.current_revision()
                source_id = str(row["source_id"])
                self._revoke_source(source_id)
                rev = self._bump_revision_locked("unbind", {"namespace": name, "source_id": source_id})
                self._conn.execute(
                    "UPDATE tools SET deleted=1, updated_rev=? WHERE source_id=? AND deleted=0",
                    (rev, source_id),
                )
                self._conn.execute(
                    "UPDATE sources SET status='unbound', updated_at=?, last_sync_rev=? WHERE source_id=?",
                    (time.time(), rev, source_id),
                )
                self._conn.execute("COMMIT")
                return True, rev
            except BaseException:
                if self._conn.in_transaction:
                    self._conn.execute("ROLLBACK")
                raise

    def list_sources(self, include_unbound: bool = False) -> List[Dict[str, Any]]:
        with self._lock:
            if include_unbound:
                rows = self._conn.execute("SELECT * FROM sources ORDER BY name").fetchall()
            else:
                rows = self._conn.execute(
                    "SELECT * FROM sources WHERE status='active' ORDER BY name"
                ).fetchall()
            out = []
            for r in rows:
                d = dict(r)
                d["command"] = json.loads(d["command_json"]) if d["command_json"] else None
                out.append(d)
            return out

    def get_source_by_id(self, source_id: str) -> Optional[Dict[str, Any]]:
        with self._lock:
            row = self._conn.execute("SELECT * FROM sources WHERE source_id = ?", (source_id,)).fetchone()
            if not row:
                return None
            d = dict(row)
            d["command"] = json.loads(d["command_json"]) if d["command_json"] else None
            return d

    def get_source_by_name(self, name: str) -> Optional[Dict[str, Any]]:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM sources WHERE name = ? AND status='active'", (name,)
            ).fetchone()
            if not row:
                return None
            d = dict(row)
            d["command"] = json.loads(d["command_json"]) if d["command_json"] else None
            return d

    def list_tools(
        self,
        *,
        namespace: Optional[str] = None,
        include_deleted: bool = False,
    ) -> List[Dict[str, Any]]:
        with self._lock:
            clauses = []
            params: List[Any] = []
            if namespace is not None:
                if not isinstance(namespace, str) or not namespace.strip():
                    raise ValueError("Expected a non-empty namespace")
                clauses.append("namespace = ?")
                params.append(namespace)
            if not include_deleted:
                clauses.append("deleted = 0")
            where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
            rows = self._conn.execute(f"SELECT * FROM tools {where} ORDER BY tool_name", params).fetchall()
            out = []
            for r in rows:
                d = dict(r)
                d["input_schema"] = json.loads(d["input_schema_json"])
                d["untrusted_metadata"] = bool(d["untrusted_metadata"])
                d["deleted"] = bool(d["deleted"])
                out.append(d)
            return out

    def get_tool(self, tool_name: str) -> Optional[Dict[str, Any]]:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM tools WHERE tool_name = ? AND deleted = 0", (tool_name,)
            ).fetchone()
            if not row:
                return None
            d = dict(row)
            d["input_schema"] = json.loads(d["input_schema_json"])
            d["untrusted_metadata"] = bool(d["untrusted_metadata"])
            d["deleted"] = bool(d["deleted"])
            return d

    def get_changes_since(
        self,
        since_rev: int,
        *,
        namespace: Optional[str] = None,
        limit: int = 50,
        offset: int = 0,
        allowed=None,
    ) -> Dict[str, Any]:
        """Incremental delta discovery for Revision Engine."""
        if isinstance(since_rev, str) and since_rev.isascii() and since_rev.isdecimal():
            since_rev = int(since_rev)
        if type(since_rev) is not int or not 0 <= since_rev < 2**63:
            raise ValueError("Invalid revision")
        with self._transaction():
            cur_rev = self.current_revision()
            if limit <= 0 or offset < 0:
                raise ValueError("Invalid pagination")
            clauses = ["updated_rev > ?"]
            params: List[Any] = [since_rev]
            if namespace is not None:
                if not isinstance(namespace, str) or not namespace.strip():
                    raise ValueError("Expected a non-empty namespace")
                clauses.append("namespace = ?")
                params.append(namespace)
            where = " AND ".join(clauses)
            cursor = self._conn.execute(
                f"SELECT * FROM tools WHERE {where} ORDER BY updated_rev ASC, tool_name ASC", params)
            visible = (row for row in cursor if allowed is None or allowed(row["tool_name"]))
            rows = list(islice(visible, offset, offset + limit + 1))
            has_more = len(rows) > limit
            rows = rows[:limit]

            added: List[Dict[str, Any]] = []
            updated: List[Dict[str, Any]] = []
            removed: List[str] = []
            for r in rows:
                if r["deleted"]:
                    removed.append(str(r["tool_name"]))
                else:
                    entry = {
                        "tool_name": str(r["tool_name"]),
                        "namespace": str(r["namespace"]),
                        "risk_level": str(r["risk_level"]),
                        "schema_fingerprint": str(r["schema_fingerprint"]),
                        "untrusted_metadata": bool(r["untrusted_metadata"]),
                        "updated_rev": int(r["updated_rev"]),
                    }
                    if int(r["added_rev"]) > since_rev:
                        added.append(entry)
                    else:
                        updated.append(entry)
            return {
                "since_rev": int(since_rev),
                "current_rev": cur_rev,
                "added": added,
                "updated": updated,
                "removed": removed,
                "has_more": has_more,
            }

    # --- Approval Queue & Durable Execution Journal ---

    def _expire_stale_locked(self, now: float) -> None:
        # A gateway plan has a 60s deadline. A stranded reservation may have
        # performed earlier writes. Never silently authorize a second attempt.
        self._conn.execute(
            "UPDATE approvals SET status='UNKNOWN', error_text=? WHERE status='APPROVED' "
            "AND reservation IS NOT NULL AND reserved_at<=?",
            ("Interrupted plan. Reconcile earlier writes before retrying.", now - 120),
        )
        self._conn.execute(
            "UPDATE approvals SET status='EXPIRED' WHERE status IN ('PENDING', 'APPROVED') AND reservation IS NULL AND expires_at <= ?",
            (now,),
        )

    def create_approval(
        self,
        *,
        principal_id: str,
        session_id: str,
        source_id: str,
        tool_name: str,
        canonical_args: Dict[str, Any],
        schema_fingerprint: str,
        policy_revision: str,
        ttl_sec: float = 300.0,
        mode: str = "standalone",
    ) -> str:
        if mode not in ("native", "compat", "standalone"):
            raise ValueError("Invalid approval mode")
        if isinstance(ttl_sec, bool) or not isinstance(ttl_sec, (int, float)) or not 0 < ttl_sec <= 31536000:
            raise ValueError(f"Invalid approval ttl_sec: {ttl_sec}")
        args_hash = hash_canonical(canonical_args)
        args_json = canonical_json(canonical_args)
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                now = time.time()
                self._expire_stale_locked(now)
                # Reuse an identical pending or approved request without consuming it.
                existing = self._conn.execute(
                    """SELECT approval_id, reservation, status FROM approvals
                       WHERE mode=? AND principal_id=? AND session_id=? AND source_id=? AND tool_name=?
                         AND canonical_args_hash=? AND schema_fingerprint=? AND policy_revision=?
                         AND (status='EXECUTING' OR (status IN ('PENDING','APPROVED')
                              AND (reservation IS NOT NULL OR expires_at > ?)))""",
                    (mode, principal_id, session_id, source_id, tool_name, args_hash, schema_fingerprint, policy_revision, now),
                ).fetchone()
                if existing:
                    self._conn.execute("COMMIT")
                    if existing["reservation"] is not None or existing["status"] == "EXECUTING":
                        raise ACTPError("APPROVAL_IN_PROGRESS", "Another plan holds this approval.")
                    return str(existing["approval_id"])

                approval_id = f"apr_{secrets.token_hex(6)}"
                self._conn.execute(
                    """INSERT INTO approvals(
                        approval_id, principal_id, session_id, source_id, tool_name,
                        canonical_args_hash, canonical_args_json, schema_fingerprint,
                        policy_revision, status, created_at, expires_at, mode
                       ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'PENDING', ?, ?, ?)""",
                    (
                        approval_id,
                        principal_id,
                        session_id,
                        source_id,
                        tool_name,
                        args_hash,
                        args_json,
                        schema_fingerprint,
                        policy_revision,
                        now,
                        now + float(ttl_sec), mode,
                    ),
                )
                self._conn.execute("COMMIT")
                return approval_id
            except BaseException:
                if self._conn.in_transaction:
                    self._conn.execute("ROLLBACK")
                raise

    def list_approvals(self, status: Optional[str] = None) -> List[Dict[str, Any]]:
        with self._transaction(write=True):
            self._expire_stale_locked(time.time())
            if status:
                rows = self._conn.execute(
                    "SELECT * FROM approvals WHERE status = ? ORDER BY created_at DESC",
                    (status.upper(),),
                ).fetchall()
            else:
                rows = self._conn.execute(
                    "SELECT * FROM approvals ORDER BY created_at DESC"
                ).fetchall()
            out = []
            for r in rows:
                d = dict(r)
                d.pop("reservation", None)
                d["canonical_args"] = json.loads(d["canonical_args_json"])
                out.append(d)
            return out

    def reserve_native(self, approval_id: str) -> Optional[str]:
        """Reserve across processes without holding a DB transaction during a plan."""
        nonce = secrets.token_hex(16)
        with self._lock:
            now = time.time()
            changed = self._conn.execute(
                "UPDATE approvals SET reservation=?, reserved_at=? WHERE approval_id=? AND mode='native' "
                "AND reservation IS NULL AND status='APPROVED' AND expires_at>?",
                (nonce, now, approval_id, now))
            return nonce if changed.rowcount else None

    def release_native(self, approval_id, nonce):
        with self._lock:
            self._conn.execute("UPDATE approvals SET reservation=NULL, reserved_at=NULL WHERE approval_id=? AND reservation=?",
                               (approval_id, nonce))

    def get_approval(self, approval_id: str) -> Optional[Dict[str, Any]]:
        with self._transaction(write=True):
            self._expire_stale_locked(time.time())
            row = self._conn.execute(
                "SELECT * FROM approvals WHERE approval_id = ?", (approval_id,)
            ).fetchone()
            if not row:
                return None
            d = dict(row)
            d.pop("reservation", None)
            d["canonical_args"] = json.loads(d["canonical_args_json"])
            return d

    def approve(self, approval_id: str, decided_by: str = "local_user") -> Tuple[bool, str]:
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                now = time.time()
                self._expire_stale_locked(now)
                row = self._conn.execute(
                    "SELECT status FROM approvals WHERE approval_id = ?", (approval_id,)
                ).fetchone()
                if not row:
                    self._conn.execute("COMMIT")
                    return False, f"Approval {approval_id} not found."
                if row["status"] != "PENDING":
                    self._conn.execute("COMMIT")
                    return False, f"Approval {approval_id} is in state {row['status']}, cannot approve."
                self._conn.execute(
                    "UPDATE approvals SET status='APPROVED', decided_at=?, decided_by=? WHERE approval_id=?",
                    (now, decided_by, approval_id),
                )
                self._conn.execute("COMMIT")
                return True, f"Approval {approval_id} approved."
            except BaseException:
                if self._conn.in_transaction:
                    self._conn.execute("ROLLBACK")
                raise

    def reject(self, approval_id: str, decided_by: str = "local_user") -> Tuple[bool, str]:
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                now = time.time()
                self._expire_stale_locked(now)
                row = self._conn.execute(
                    "SELECT status FROM approvals WHERE approval_id = ?", (approval_id,)
                ).fetchone()
                if not row:
                    self._conn.execute("COMMIT")
                    return False, f"Approval {approval_id} not found."
                if row["status"] != "PENDING":
                    self._conn.execute("COMMIT")
                    return False, f"Approval {approval_id} is in state {row['status']}, cannot reject."
                self._conn.execute(
                    "UPDATE approvals SET status='REJECTED', decided_at=?, decided_by=? WHERE approval_id=?",
                    (now, decided_by, approval_id),
                )
                self._conn.execute("COMMIT")
                return True, f"Approval {approval_id} rejected."
            except BaseException:
                if self._conn.in_transaction:
                    self._conn.execute("ROLLBACK")
                raise

    def claim_approved_for_execution(
        self,
        *,
        principal_id: str,
        session_id: str,
        source_id: str,
        tool_name: str,
        canonical_args: Dict[str, Any],
        schema_fingerprint: str,
        policy_revision: str,
        approval_id: Optional[str] = None,
        mode: str = "standalone",
        reservation: Optional[str] = None,
    ) -> Optional[Tuple[str, str]]:
        """Atomically transition matching APPROVED record to EXECUTING + create journal entry.

        Returns `(approval_id, journal_id)` if claimed, else `None`.
        """
        args_hash = hash_canonical(canonical_args)
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                now = time.time()
                self._expire_stale_locked(now)
                if mode == "native" and (not approval_id or not reservation):
                    self._conn.execute("COMMIT")
                    return None
                row = self._conn.execute(
                    """SELECT approval_id FROM approvals
                       WHERE mode=? AND reservation IS ? AND (? IS NULL OR approval_id=?)
                         AND principal_id=? AND session_id=? AND source_id=? AND tool_name=?
                         AND canonical_args_hash=? AND schema_fingerprint=? AND policy_revision=?
                         AND status='APPROVED' AND expires_at > ?
                       ORDER BY decided_at ASC LIMIT 1""",
                    (mode, reservation, approval_id, approval_id, principal_id, session_id,
                     source_id, tool_name, args_hash, schema_fingerprint, policy_revision, now),
                ).fetchone()
                if not row:
                    self._conn.execute("COMMIT")
                    return None
                aid = str(row["approval_id"])
                jid = f"jrn_{secrets.token_hex(6)}"
                self._conn.execute(
                    "UPDATE approvals SET status='EXECUTING', reservation=NULL, reserved_at=NULL WHERE approval_id=? AND status='APPROVED'",
                    (aid,),
                )
                self._conn.execute(
                    """INSERT INTO execution_journal(
                        journal_id, approval_id, principal_id, session_id, tool_name,
                        canonical_args_hash, state, started_at, owner_pid, owner_host
                       ) VALUES (?, ?, ?, ?, ?, ?, 'EXECUTING', ?, ?, ?)""",
                    (jid, aid, principal_id, session_id, tool_name, args_hash, now, os.getpid(), socket.gethostname()),
                )
                self._conn.execute("COMMIT")
                return aid, jid
            except BaseException:
                if self._conn.in_transaction:
                    self._conn.execute("ROLLBACK")
                raise

    def complete_execution(
        self,
        approval_id: str,
        journal_id: str,
        final_status: str,
        *,
        result: Any = None,
        error_text: Optional[str] = None,
    ) -> None:
        if final_status not in ("CONSUMED", "FAILED", "UNKNOWN"):
            raise ValueError(f"Invalid final approval state: {final_status}")
        now = time.time()
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                change = self._conn.execute(
                    "UPDATE approvals SET status=?, result_json=?, error_text=? WHERE approval_id=? AND status='EXECUTING'",
                    (
                        final_status,
                        canonical_json(result) if result is not None else None,
                        error_text,
                        approval_id,
                    ),
                )
                journal = self._conn.execute(
                    "UPDATE execution_journal SET state=?, finished_at=?, note=? "
                    "WHERE journal_id=? AND approval_id=? AND state='EXECUTING'",
                    (final_status, now, error_text, journal_id, approval_id),
                )
                if change.rowcount != 1 or journal.rowcount != 1:
                    raise ValueError("No matching executing approval and journal")
                self._conn.execute("COMMIT")
            except BaseException:
                if self._conn.in_transaction:
                    self._conn.execute("ROLLBACK")
                raise

    # --- Skill Sync State ---

    def get_skill_state(self, namespace: str) -> Optional[Dict[str, Any]]:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM skill_sync_state WHERE namespace = ?", (namespace,)
            ).fetchone()
            return dict(row) if row else None

    def upsert_skill_state(self, namespace: str, rev: int, skill_path: str, content_hash: str) -> None:
        with self._lock:
            self._conn.execute(
                """INSERT INTO skill_sync_state(namespace, last_synced_rev, skill_path, content_hash, approved_at)
                   VALUES (?, ?, ?, ?, ?)
                   ON CONFLICT(namespace) DO UPDATE SET
                     last_synced_rev=excluded.last_synced_rev,
                     skill_path=excluded.skill_path,
                     content_hash=excluded.content_hash,
                     approved_at=excluded.approved_at""",
                (namespace, int(rev), skill_path, content_hash, time.time()),
            )

    def integrity_check(self) -> str:
        with self._lock:
            row = self._conn.execute("PRAGMA integrity_check").fetchone()
            return str(row[0]) if row else "unknown"
