"""Content-addressed storage and SQLite persistence."""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import sqlite3
import tempfile
import threading
import time
from collections import OrderedDict
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

from .labels import ACTPError, CapabilityLabel, IntegrityLevel


@dataclass
class CASEntry:
    handle: str
    cid: str
    data_type: str
    size_bytes: int
    label: CapabilityLabel
    source: str
    created_at: float
    in_ram: bool = True
    data: Any = None
    spill_path: Optional[str] = None
    pinned: bool = False
    metadata: Dict[str, Any] = field(default_factory=dict)


class SQLiteCASBackend:
    """Persistent SQLite CAS backend storing BOTH object payloads AND handle metadata for restart recovery."""

    def __init__(self, db_path: str):
        self.db_path = db_path
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(db_path, check_same_thread=False)
        self._conn.execute("CREATE TABLE IF NOT EXISTS cas_objects (session_id TEXT NOT NULL, cid TEXT NOT NULL, payload BLOB NOT NULL, PRIMARY KEY (session_id, cid))")
        self._conn.execute(
            """CREATE TABLE IF NOT EXISTS cas_meta (
                handle TEXT PRIMARY KEY,
                session_id TEXT NOT NULL,
                cid TEXT NOT NULL,
                data_type TEXT NOT NULL,
                size_bytes INTEGER NOT NULL,
                integrity INTEGER NOT NULL,
                readers_json TEXT NOT NULL,
                provenance TEXT NOT NULL,
                source TEXT NOT NULL,
                created_at REAL NOT NULL,
                metadata_json TEXT NOT NULL
            )"""
        )
        self._conn.commit()

    def put_bytes(self, session_id: str, cid: str, raw: bytes) -> str:
        with self._lock:
            self._conn.execute("INSERT OR REPLACE INTO cas_objects (session_id, cid, payload) VALUES (?, ?, ?)", (session_id, cid, raw))
            self._conn.commit()
            return f"sqlite://{cid}"

    def put_meta(self, session_id: str, entry: CASEntry) -> None:
        with self._lock:
            self._conn.execute(
                """INSERT OR REPLACE INTO cas_meta
                (handle, session_id, cid, data_type, size_bytes, integrity, readers_json, provenance, source, created_at, metadata_json)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (
                    entry.handle, session_id, entry.cid, entry.data_type, entry.size_bytes,
                    int(entry.label.integrity), json.dumps(sorted(entry.label.readers)),
                    entry.label.provenance, entry.source, entry.created_at, json.dumps(entry.metadata),
                ),
            )
            self._conn.commit()

    def load_session_meta(self, session_id: str) -> List[CASEntry]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT handle, cid, data_type, size_bytes, integrity, readers_json, provenance, source, created_at, metadata_json "
                "FROM cas_meta WHERE session_id = ?",
                (session_id,),
            ).fetchall()
            out: List[CASEntry] = []
            for h, cid, dt, sz, integ, r_js, prov, src, ts, m_js in rows:
                lb = CapabilityLabel(IntegrityLevel(integ), frozenset(json.loads(r_js)), prov)
                out.append(CASEntry(
                    handle=h, cid=cid, data_type=dt, size_bytes=sz, label=lb, source=src,
                    created_at=ts, in_ram=False, data=None, spill_path=f"sqlite://{cid}",
                    pinned=False, metadata=json.loads(m_js),
                ))
            return out

    def get_bytes(self, session_id: str, cid: str) -> bytes:
        with self._lock:
            row = self._conn.execute("SELECT payload FROM cas_objects WHERE session_id = ? AND cid = ?", (session_id, cid)).fetchone()
            if row is None:
                raise ACTPError("HANDLE_NOT_FOUND", f"CID '{cid}' missing in SQLite CAS backend.")
            return bytes(row[0])

    def delete_entry(self, session_id: str, handle: str, cid: str) -> None:
        with self._lock:
            self._conn.execute("DELETE FROM cas_meta WHERE session_id = ? AND handle = ?", (session_id, handle))
            self._conn.execute("DELETE FROM cas_objects WHERE session_id = ? AND cid = ?", (session_id, cid))
            self._conn.commit()

    def close(self) -> None:
        with self._lock:
            self._conn.close()


class CASHeap:
    """Thread-safe, Content-Addressed, 128-bit HMAC-Signed Out-of-Band Memory Bus with Hard Budgets."""

    def __init__(
        self,
        session_id: str,
        session_secret: bytes,
        max_ram_bytes: int = 2 * 1024 * 1024,
        max_disk_bytes: int = 20 * 1024 * 1024,
        storage_backend: Optional[SQLiteCASBackend] = None,
    ):
        self.session_id = session_id
        self._secret = session_secret
        self.max_ram_bytes = max_ram_bytes
        self.max_disk_bytes = max_disk_bytes
        self._lock = threading.RLock()
        self._entries: "OrderedDict[str, CASEntry]" = OrderedDict()
        self._ram_used = 0
        self._disk_used = 0
        self.ttl_sec: Optional[int] = None
        self.spill_events = 0
        self.evict_events = 0
        self.dedup_hits = 0
        self._backend = storage_backend
        self._spill_dir = tempfile.TemporaryDirectory(prefix="actp_cas_")

        # Recover persisted entries for this session if SQLite backend is attached
        if self._backend is not None:
            for ent in self._backend.load_session_meta(self.session_id):
                expected = f"cap://{ent.cid}.{self._sign_cid(ent.cid)}"
                if hmac.compare_digest(ent.handle, expected):
                    self._entries[ent.handle] = ent
                    self._disk_used += ent.size_bytes
            self._ensure_disk_budget(0)

    def close(self) -> None:
        with self._lock:
            # Caller owns the optional backend, which can serve multiple sessions.
            self._spill_dir.cleanup()

    def _expire_all(self):
        if self.ttl_sec is not None:
            for handle in list(self._entries):
                self._expire(handle)

    def handles(self) -> List[str]:
        with self._lock:
            self._expire_all()
            return list(self._entries.keys())

    def _serialize(self, value: Any) -> bytes:
        try:
            return json.dumps(value, ensure_ascii=False, separators=(",", ":"), sort_keys=True, allow_nan=False).encode("utf-8")
        except (ValueError, TypeError) as exc:
            raise ACTPError("SERIALIZATION_ERROR", f"CAS value is not valid RFC 8259 JSON: {exc}") from exc

    def _sign_cid(self, cid: str) -> str:
        msg = f"{self.session_id}:{cid}".encode("utf-8")
        return hmac.new(self._secret, msg, hashlib.sha256).hexdigest()[:32]  # 128-bit HMAC tag

    def _verify_handle(self, handle: str) -> str:
        if not isinstance(handle, str) or not handle.isascii() or not handle.startswith("cap://") or "." not in handle[6:]:
            raise ACTPError("CAP_FORGERY_DETECTED", f"Malformed capability handle '{handle}'.")
        cid, tag = handle[6:].split(".", 1)
        expected = self._sign_cid(cid)
        if not hmac.compare_digest(tag, expected):
            raise ACTPError("CAP_FORGERY_DETECTED", f"Invalid HMAC signature on capability handle '{handle}'.")
        return handle

    def _detect_type(self, value: Any) -> str:
        if isinstance(value, list):
            if value and all(isinstance(x, dict) for x in value[:10]):
                return "table"
            return "list"
        if isinstance(value, dict):
            return "object"
        if isinstance(value, str):
            return "text"
        return type(value).__name__

    def _build_metadata(self, value: Any, dtype: str) -> Dict[str, Any]:
        if dtype == "table" and isinstance(value, list):
            return {"rows": len(value), "cols": list(value[0].keys())[:20] if value else []}
        if dtype == "list" and isinstance(value, list):
            return {"length": len(value)}
        if dtype == "object" and isinstance(value, dict):
            return {"keys": list(value.keys())[:25]}
        if dtype == "text" and isinstance(value, str):
            return {"lines": value.count("\n") + 1, "chars": len(value)}
        return {}

    def put(self, value: Any, label: CapabilityLabel, source: str, pin: bool = False) -> CASEntry:
        raw = self._serialize(value)
        size = len(raw)
        if size > self.max_disk_bytes:
            raise ACTPError(
                "OBJECT_TOO_LARGE",
                f"Payload ({size} bytes) exceeds max CAS budget ({self.max_disk_bytes} bytes).",
            )
        # 128-bit keyed CID bound to session secret + canonical payload + full label (prevents offline secret guessing)
        cid_hash = hmac.new(self._secret, raw + b"||" + label.canonical().encode("utf-8"), hashlib.sha256).hexdigest()[:32]
        handle = f"cap://{cid_hash}.{self._sign_cid(cid_hash)}"

        if pin and size > self.max_ram_bytes:
            raise ACTPError("RAM_BUDGET_EXCEEDED", "Pinned value exceeds RAM budget.")
        with self._lock:
            self._expire(handle)
            if handle in self._entries:
                existing = self._entries[handle]
                if pin:
                    if not existing.in_ram:
                        raise ACTPError("RAM_BUDGET_EXCEEDED", "Cannot pin a spilled value.")
                    existing.pinned = True
                self.dedup_hits += 1
                self._entries.move_to_end(handle)
                return self._entries[handle]

            # Reject impossible allocations before reclaiming live entries.
            fits = size <= self.max_ram_bytes
            if pin or self._ram_used + size > self.max_ram_bytes:
                self._expire_all()
                pinned = sum(e.size_bytes for e in self._entries.values() if e.pinned and e.in_ram)
                fits = pinned + size <= self.max_ram_bytes
                if pin and not fits:
                    raise ACTPError("RAM_BUDGET_EXCEEDED", "Insufficient unpinned RAM.")
                if self._backend is not None and pinned + size > self.max_disk_bytes:
                    raise ACTPError("DISK_BUDGET_EXCEEDED", "Persistent CAS budget exhausted.")
            if self._backend is not None:
                self._ensure_disk_budget(size)
                if self._disk_used + size > self.max_disk_bytes:
                    raise ACTPError("DISK_BUDGET_EXCEEDED", "Persistent CAS budget exhausted.")
            dtype = self._detect_type(value)
            meta = self._build_metadata(value, dtype)

            # Enforce hard RAM limit! Spill unpinned entries; if still over budget, either spill incoming or reject if pinned.
            if fits:
                self._ensure_ram_budget(size)
                if self._ram_used + size <= self.max_ram_bytes:
                    entry = CASEntry(
                        handle=handle, cid=cid_hash, data_type=dtype, size_bytes=size,
                        label=label, source=source, created_at=time.time(),
                        in_ram=True, data=raw, spill_path=None, pinned=pin, metadata=meta,
                    )
                    self._entries[handle] = entry
                    self._ram_used += size
                    if self._backend is not None:
                        self._backend.put_bytes(self.session_id, cid_hash, raw)
                        self._backend.put_meta(self.session_id, entry)
                        self._disk_used += size
                    return entry
                elif pin:
                    raise ACTPError(
                        "RAM_BUDGET_EXCEEDED",
                        f"Cannot pin {size} bytes: RAM budget ({self.max_ram_bytes} bytes) exhausted by pinned entries.",
                    )

            # Spill directly to disk/SQLite backend
            self._ensure_disk_budget(size)
            if self._disk_used + size > self.max_disk_bytes:
                raise ACTPError("DISK_BUDGET_EXCEEDED", f"Disk budget ({self.max_disk_bytes} bytes) exhausted.")
            if self._backend is not None:
                spill_path = self._backend.put_bytes(self.session_id, cid_hash, raw)
            else:
                spill_path = os.path.join(self._spill_dir.name, f"{cid_hash}.json")
                with open(spill_path, "wb") as f:
                    f.write(raw)
            self.spill_events += 1
            entry = CASEntry(
                handle=handle, cid=cid_hash, data_type=dtype, size_bytes=size,
                label=label, source=source, created_at=time.time(),
                in_ram=False, data=None, spill_path=spill_path, pinned=False, metadata=meta,
            )
            self._entries[handle] = entry
            self._disk_used += size
            if self._backend is not None:
                self._backend.put_meta(self.session_id, entry)
            return entry

    def _ensure_ram_budget(self, incoming: int) -> None:
        if self._ram_used + incoming <= self.max_ram_bytes:
            return
        self._expire_all()
        for _, entry in list(self._entries.items()):
            if self._ram_used + incoming <= self.max_ram_bytes:
                break
            if entry.in_ram and not entry.pinned:
                self._spill_to_disk(entry)

    def _spill_to_disk(self, entry: CASEntry) -> None:
        if self._entries.get(entry.handle) is not entry or not entry.in_ram:
            return
        raw = entry.data if isinstance(entry.data, bytes) else self._serialize(entry.data)
        if self._backend is not None:
            spill_path = f"sqlite://{entry.cid}"
        else:
            self._ensure_disk_budget(len(raw), spilling=entry)
            # Budget reclamation may expire this same entry.
            if self._entries.get(entry.handle) is not entry or not entry.in_ram:
                return
            if self._disk_used + len(raw) > self.max_disk_bytes:
                raise ACTPError("DISK_BUDGET_EXCEEDED", "Disk budget exhausted during spill.")
            spill_path = os.path.join(self._spill_dir.name, f"{entry.cid}.json")
            with open(spill_path, "wb") as f:
                f.write(raw)
        entry.spill_path = spill_path
        entry.data = None
        entry.in_ram = False
        self._ram_used -= entry.size_bytes
        if self._backend is None:
            self._disk_used += len(raw)
        self.spill_events += 1
        if self._backend is not None:
            self._backend.put_meta(self.session_id, entry)

    def _ensure_disk_budget(self, incoming: int, *, spilling: Optional[CASEntry] = None) -> None:
        if self._disk_used + incoming <= self.max_disk_bytes:
            return
        self._expire_all()
        if spilling is not None and self._entries.get(spilling.handle) is not spilling:
            return  # Do not evict a live disk entry for an expired spill.
        for h, entry in list(self._entries.items()):
            if self._disk_used + incoming <= self.max_disk_bytes:
                break
            if not entry.pinned and (self._backend is not None or not entry.in_ram):
                self._remove(h, entry)

    def _expire(self, handle):
        entry = self._entries.get(handle)
        if entry and self.ttl_sec is not None and time.time() >= entry.created_at + self.ttl_sec:
            self._remove(handle, entry)

    def _remove(self, handle, entry):
        if self._backend is not None:
            self._backend.delete_entry(self.session_id, handle, entry.cid)
        elif entry.spill_path and os.path.exists(entry.spill_path):
            os.remove(entry.spill_path)
        if self._backend is not None or not entry.in_ram:
            self._disk_used -= entry.size_bytes
        if entry.in_ram:
            self._ram_used -= entry.size_bytes
        del self._entries[handle]
        self.evict_events += 1

    def get_entry(self, handle: str) -> CASEntry:
        self._verify_handle(handle)
        with self._lock:
            self._expire(handle)
            if handle not in self._entries:
                raise ACTPError("HANDLE_NOT_FOUND", f"Handle '{handle}' not found or evicted.")
            self._entries.move_to_end(handle)
            return self._entries[handle]

    def read_value(self, handle: str) -> Any:
        self._verify_handle(handle)
        with self._lock:
            self._expire(handle)
            if handle not in self._entries:
                raise ACTPError("HANDLE_NOT_FOUND", f"Handle '{handle}' not found or evicted.")
            self._entries.move_to_end(handle)
            entry = self._entries[handle]
            expected_cid = entry.cid
            label_canon = entry.label.canonical()
            if entry.in_ram:
                raw = entry.data if isinstance(entry.data, bytes) else self._serialize(entry.data)
            else:
                assert entry.spill_path is not None
                if self._backend is not None and entry.spill_path.startswith("sqlite://"):
                    raw = self._backend.get_bytes(self.session_id, expected_cid)
                else:
                    try:
                        with open(entry.spill_path, "rb") as f:
                            raw = f.read()
                    except FileNotFoundError as exc:
                        raise ACTPError("HANDLE_NOT_FOUND", f"Spill file for handle '{handle}' is missing.") from exc
        actual_cid = hmac.new(self._secret, raw + b"||" + label_canon.encode("utf-8"), hashlib.sha256).hexdigest()[:32]
        if not hmac.compare_digest(actual_cid, expected_cid):
            raise ACTPError("CAS_TAMPER_DETECTED", f"CAS payload hash mismatch for handle '{handle}'.")
        return json.loads(raw.decode("utf-8"))

    def fingerprint(self, entry: CASEntry) -> Dict[str, Any]:
        meta = dict(entry.metadata)
        if entry.label.integrity >= IntegrityLevel.UNTRUSTED:
            if "cols" in meta:
                meta["col_count"] = len(meta.pop("cols"))
            if "keys" in meta:
                meta["key_count"] = len(meta.pop("keys"))
        fp: Dict[str, Any] = {
            "cap": entry.handle,
            "type": entry.data_type,
            "bytes": entry.size_bytes,
            "storage": "ram" if entry.in_ram else "disk_spill",
            "integrity": entry.label.integrity.name,
            "readers": sorted(entry.label.readers),
            "meta": meta,
        }
        if entry.label.integrity >= IntegrityLevel.UNTRUSTED:
            fp["content_withheld"] = True
            fp["hint"] = "Use q_extract(handle, schema={...}) for safe finite-domain extraction."
        return fp
