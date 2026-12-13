"""
ACTP (Algebraic Capability Transport Protocol) - Core Engine
Pure Python 3.11+ Standard Library (zero mandatory external dependencies).

Security & Reliability Invariants Enforced:
  1. Total-Functional ACTP-IR AST Whitelist (zero eval/exec, native PC-tainted branch()).
  2. Strict Linear-Safe Anti-ReDoS Guard (blocks repeated groups like `(a?){28}`, >1 unbounded
     quantifier like `a*a*b`, lookarounds, backrefs) + regex input length cap + plan wall-clock timeout.
  3. Safe Template Interpolation (`safe_template_render`): strict `{identifier}` only.
  4. Dual-Lattice IFC (Integrity x Readers) enforced on tool args, implicit PC branches, AND
     terminal broker output against explicit `caller_principal`.
  5. 128-bit CID + 128-bit HMAC Capability Handles (`cap://<32-cid>.<32-hmac>`) including
     provenance in canonical hash; hard RAM/disk/row budgets; full SQLite metadata recovery on restart.
  6. Atomic per-key Idempotency Locks + Saga registration BEFORE CAS allocation.
  7. Complete multi-argument single-use approval resolution + RLock TOCTOU protection.
  8. Extended Static + Runtime Schema Validator (`enum`, types, `additionalProperties`, numeric bounds).
  9. Fail-closed UNTRUSTED defaults for both MCP Stdio and MCP Stateless HTTP adapters + RPC timeouts.
"""

from __future__ import annotations

from array import array as _uint32_array
import ast
import concurrent.futures
import contextlib
import functools
import hashlib
import hmac
import json
import math
import os
import re
import secrets
import select
import sqlite3
import subprocess
import tempfile
import threading
import time
import urllib.parse
import urllib.request
import warnings
from collections import OrderedDict
from dataclasses import dataclass, field
from enum import IntEnum
from typing import Any, Callable, Dict, FrozenSet, List, Optional, Set, Tuple


# 1. DUAL TOKEN ESTIMATOR (_TOKEN_RE exact parity + BPE calibration estimate)

_TOKEN_RE = re.compile(r"\w+|[^\w\s]", re.UNICODE)


def estimate_tokens(obj: Any) -> int:
    """Deterministic comparator used across baselines."""
    text = obj if isinstance(obj, str) else json.dumps(obj, ensure_ascii=False, separators=(",", ":"))
    if not text:
        return 0
    total = 0
    for chunk in _TOKEN_RE.findall(text):
        n = len(chunk)
        total += 1 if n <= 4 else (n + 3) // 4
    return max(1, total)


def estimate_bpe_approx(obj: Any) -> int:
    """Conservative ~4 chars/token approximation (not an exact cl100k_base BPE tokenizer)."""
    text = obj if isinstance(obj, str) else json.dumps(obj, ensure_ascii=False, separators=(",", ":"))
    return max(1, (len(text) + 3) // 4) if text else 0


# 2. DUAL-LATTICE CAPABILITY IFC (BIBA INTEGRITY x DECENTRALIZED READERS)

PUBLIC_READERS: FrozenSet[str] = frozenset({"*"})


class IntegrityLevel(IntEnum):
    TRUSTED = 0      # User / verified internal tools
    ENDORSED = 1     # Finite-entropy schema output from quarantined q_extract
    SANITIZED_STRUCTURAL = 1  # Alias for 3-Tier Biba Lattice (allowed in LOW_WRITE, blocked in HIGH_SINK)
    UNTRUSTED = 2    # Raw external / unverified data




def _total_sort_key(v: Any) -> Tuple[int, Any]:
    """Deterministic total-order sort key across heterogeneous JSON types (never raises TypeError)."""
    if v is None:
        return (4, "")
    if isinstance(v, bool):
        return (0, int(v))
    if isinstance(v, (int, float)):
        fv = float(v)
        if math.isnan(fv):
            return (3, "nan")
        return (1, fv)
    if isinstance(v, str):
        return (2, v)
    return (3, json.dumps(v, sort_keys=True, default=str))


class IndexedView:
    """Zero-copy selection vector view over a tabular list of dicts using compact 32-bit indices (array('I'))."""
    __slots__ = ("parent_cid", "base", "indices")

    def __init__(self, parent_cid: str, base: List[Any], indices: Optional[_uint32_array] = None):
        self.parent_cid = parent_cid
        self.base = base
        self.indices = indices if indices is not None else _uint32_array("I", range(len(base)))

    def __len__(self) -> int:
        return len(self.indices)

    def filter_pred(self, pred_fn: Callable[[Any], bool]) -> "IndexedView":
        out = _uint32_array("I")
        base = self.base
        for i in self.indices:
            if pred_fn(base[i]):
                out.append(i)
        return IndexedView(self.parent_cid, base, out)

    def sort_by(self, field: str, descending: bool = False) -> "IndexedView":
        base = self.base
        ordered = sorted(
            self.indices,
            key=lambda i: _total_sort_key(base[i].get(field) if isinstance(base[i], dict) else base[i]),
            reverse=descending,
        )
        return IndexedView(self.parent_cid, base, _uint32_array("I", ordered))

    def slice_view(self, start: int, end: Optional[int] = None) -> "IndexedView":
        return IndexedView(self.parent_cid, self.base, self.indices[start:end])

    def first(self) -> Any:
        return self.base[self.indices[0]] if len(self.indices) > 0 else None

    def materialize(self) -> List[Any]:
        base = self.base
        return [base[i] for i in self.indices]

    def view_cid(self, op_tag: str) -> str:
        h = hashlib.sha256()
        h.update(self.parent_cid.encode("utf-8"))
        h.update(b"|")
        h.update(op_tag.encode("utf-8"))
        h.update(b"|")
        h.update(self.indices.tobytes())
        return h.hexdigest()[:32]


class RiskLevel(IntEnum):
    READ_ONLY = 0
    LOW_WRITE = 1
    HIGH_SINK = 2


@dataclass(frozen=True)
class CapabilityLabel:
    integrity: IntegrityLevel
    readers: FrozenSet[str] = PUBLIC_READERS
    provenance: str = "root"

    @staticmethod
    def join_readers(a: FrozenSet[str], b: FrozenSet[str]) -> FrozenSet[str]:
        if "*" in a:
            return b
        if "*" in b:
            return a
        return a & b

    @classmethod
    def combine(cls, labels: List["CapabilityLabel"], op_tag: str) -> "CapabilityLabel":
        if not labels:
            return cls(IntegrityLevel.TRUSTED, PUBLIC_READERS, op_tag)
        integ = max(lb.integrity for lb in labels)
        rds = PUBLIC_READERS
        for lb in labels:
            rds = cls.join_readers(rds, lb.readers)
        prov_in = "|".join([op_tag] + [lb.provenance for lb in labels]).encode("utf-8")
        prov = hashlib.sha256(prov_in).hexdigest()[:16]
        return cls(integrity=integ, readers=rds, provenance=prov)

    def allows_egress(self, principal: str) -> bool:
        return ("*" in self.readers) or (principal in self.readers)

    def canonical(self) -> str:
        """Includes integrity, readers, AND provenance so distinct sources are never conflated."""
        return f"i={int(self.integrity)};r={','.join(sorted(self.readers))};p={self.provenance}"


# 3. CONTENT-ADDRESSED MEMORY BUS (128-BIT CID + 128-BIT HMAC + SQLITE RECOVERY)

class ACTPError(Exception):
    def __init__(self, code: str, message: str, suggestions: Optional[List[str]] = None):
        super().__init__(message)
        self.code = code
        self.message = message
        self.suggestions = suggestions or []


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

    def close(self) -> None:
        with self._lock:
            if self._backend is not None:
                self._backend.close()
            self._spill_dir.cleanup()

    def handles(self) -> List[str]:
        with self._lock:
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
        if not handle.startswith("cap://") or "." not in handle[6:]:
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

        with self._lock:
            if handle in self._entries:
                self.dedup_hits += 1
                self._entries.move_to_end(handle)
                return self._entries[handle]

            dtype = self._detect_type(value)
            meta = self._build_metadata(value, dtype)

            # Enforce hard RAM limit! Spill unpinned entries; if still over budget, either spill incoming or reject if pinned.
            if size <= self.max_ram_bytes:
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
        for _, entry in list(self._entries.items()):
            if self._ram_used + incoming <= self.max_ram_bytes:
                break
            if entry.in_ram and not entry.pinned:
                self._spill_to_disk(entry)

    def _spill_to_disk(self, entry: CASEntry) -> None:
        if not entry.in_ram:
            return
        raw = entry.data if isinstance(entry.data, bytes) else self._serialize(entry.data)
        self._ensure_disk_budget(len(raw))
        if self._disk_used + len(raw) > self.max_disk_bytes:
            raise ACTPError("DISK_BUDGET_EXCEEDED", f"Disk budget ({self.max_disk_bytes} bytes) exhausted during spill.")
        if self._backend is not None:
            spill_path = self._backend.put_bytes(self.session_id, entry.cid, raw)
        else:
            spill_path = os.path.join(self._spill_dir.name, f"{entry.cid}.json")
            with open(spill_path, "wb") as f:
                f.write(raw)
        entry.spill_path = spill_path
        entry.data = None
        entry.in_ram = False
        self._ram_used -= entry.size_bytes
        self._disk_used += len(raw)
        self.spill_events += 1
        if self._backend is not None:
            self._backend.put_meta(self.session_id, entry)

    def _ensure_disk_budget(self, incoming: int) -> None:
        for h, entry in list(self._entries.items()):
            if self._disk_used + incoming <= self.max_disk_bytes:
                break
            if not entry.in_ram and not entry.pinned:
                if self._backend is not None and entry.spill_path and entry.spill_path.startswith("sqlite://"):
                    self._backend.delete_entry(self.session_id, h, entry.cid)
                elif entry.spill_path and os.path.exists(entry.spill_path):
                    os.remove(entry.spill_path)
                self._disk_used -= entry.size_bytes
                del self._entries[h]
                self.evict_events += 1

    def get_entry(self, handle: str) -> CASEntry:
        self._verify_handle(handle)
        with self._lock:
            if handle not in self._entries:
                raise ACTPError("HANDLE_NOT_FOUND", f"Handle '{handle}' not found or evicted.")
            self._entries.move_to_end(handle)
            return self._entries[handle]

    def read_value(self, handle: str) -> Any:
        self._verify_handle(handle)
        with self._lock:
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


# 4. TOTAL-FUNCTIONAL PIPE-AST COMPILER (STRICT ANTI-ReDoS + SAFE TEMPLATE)

_REDOS_BACKREF = re.compile(r"\\[1-9]")
_REDOS_LOOKAROUND = re.compile(r"\(\?[=!<]")
_REDOS_REPEATED_GROUP = re.compile(r"\([^)]*\)\s*([+*?]|\{\d+(?:,\d*)?\})")
_UNBOUNDED_QUANT = re.compile(r"(?<!\\)([+*]|\{\d+,\s*\})")
_BOUNDED_QUANT = re.compile(r"\{(\d*)(?:,(\d*))?\}")
_SAFE_TEMPLATE_PLACEHOLDER = re.compile(r"\{([^{}]*)\}")
_IDENT_RE = re.compile(r"^[a-zA-Z_][a-zA-Z0-9_]*$")
MAX_REGEX_INPUT_CHARS = 4096



try:
    import re2 as _OPTIONAL_RE2  # Optional C++ linear-time RE2 backend
except ImportError:
    _OPTIONAL_RE2 = None


class _NFAState:
    __slots__ = ("id", "eps", "pred", "out", "anchor")

    def __init__(self, sid: int, pred=None, out=None, anchor=None):
        self.id = sid
        self.eps: List[int] = []
        self.pred: Optional[Callable[[str], bool]] = pred
        self.out: Optional[int] = out
        self.anchor: Optional[str] = anchor  # '^', '$', 'b', 'B'


def _is_regex_word_char(ch: str) -> bool:
    return ch == "_" or ch.isalnum()


class LinearRegexEngine:
    r"""
    Pure-Python non-backtracking Thompson NFA regex engine (O(|P| * |T|) worst-case).
    Eliminates catastrophic exponential and polynomial ReDoS backtracking without external deps.
    Supports: literals, escapes, '.', \d/\D/\w/\W/\s/\S, [...], [^...], (...), (?:...),
    |, *, +, ?, {m}, {m,}, {m,n} (and lazy suffixes), ^, $, \b, \B.
    Enforces strict compile-time state budget (<=512 NFA states, <=1024 epsilon transitions),
    pre-allocation bounded-repeat explosion protection, visited-set epsilon-closure cycle safety,
    and disallows backreferences, lookarounds, and excessive nesting (>16).
    """
    MAX_STATES = 512
    MAX_EPSILON_TRANSITIONS = 1024
    MAX_GROUP_DEPTH = 16
    MAX_BOUNDED_REPEAT = 64

    def __init__(self, pattern: str):
        self.pattern = pattern
        self.states: List[_NFAState] = []
        self._eps_count = 0
        self._pos = 0
        self._len = len(pattern)
        self._depth = 0
        start, end = self._parse_alt()
        if self._pos != self._len:
            raise ValueError(f"Unexpected token at position {self._pos}: {pattern[self._pos:]!r}")
        self.start = start
        self.accept = end

    def _new_state(self, pred=None, out=None, anchor=None) -> int:
        if len(self.states) >= self.MAX_STATES:
            raise ValueError(f"Regex exceeds max NFA state budget ({self.MAX_STATES}).")
        sid = len(self.states)
        self.states.append(_NFAState(sid, pred=pred, out=out, anchor=anchor))
        return sid

    def _add_eps(self, src: int, dst: int) -> None:
        if self._eps_count >= self.MAX_EPSILON_TRANSITIONS:
            raise ValueError(f"Regex exceeds max NFA epsilon-transition budget ({self.MAX_EPSILON_TRANSITIONS}).")
        self.states[src].eps.append(dst)
        self._eps_count += 1

    def _fragment_cost(self, start: int, end: int) -> Tuple[int, int]:
        seen: Set[int] = {start}
        stack = [start]
        eps_total = 0
        while stack:
            u = stack.pop()
            st = self.states[u]
            eps_total += len(st.eps)
            if st.out is not None and st.out not in seen:
                seen.add(st.out)
                stack.append(st.out)
            for v in st.eps:
                if v not in seen:
                    seen.add(v)
                    stack.append(v)
        if end not in seen:
            seen.add(end)
            eps_total += len(self.states[end].eps)
        return len(seen), eps_total

    def _peek(self) -> Optional[str]:
        return self.pattern[self._pos] if self._pos < self._len else None

    def _next(self) -> str:
        ch = self.pattern[self._pos]
        self._pos += 1
        return ch

    def _parse_alt(self) -> Tuple[int, int]:
        branches = [self._parse_concat()]
        while self._peek() == "|":
            self._next()
            branches.append(self._parse_concat())
        if len(branches) == 1:
            return branches[0]
        s = self._new_state()
        e = self._new_state()
        for bs, be in branches:
            self._add_eps(s, bs)
            self._add_eps(be, e)
        return s, e

    def _parse_concat(self) -> Tuple[int, int]:
        parts: List[Tuple[int, int]] = []
        while self._pos < self._len and self._peek() not in (")", "|"):
            parts.append(self._parse_quant())
        if not parts:
            s = self._new_state()
            return s, s
        cur_s, cur_e = parts[0]
        for ps, pe in parts[1:]:
            self._add_eps(cur_e, ps)
            cur_e = pe
        return cur_s, cur_e

    def _clone_fragment(self, start: int, end: int) -> Tuple[int, int]:
        visited: List[int] = []
        seen: Set[int] = {start}
        stack = [start]
        while stack:
            u = stack.pop()
            visited.append(u)
            st = self.states[u]
            if st.out is not None and st.out not in seen:
                seen.add(st.out)
                stack.append(st.out)
            for v in st.eps:
                if v not in seen:
                    seen.add(v)
                    stack.append(v)
        if end not in seen:
            visited.append(end)
        mapping: Dict[int, int] = {}
        for u in visited:
            st = self.states[u]
            mapping[u] = self._new_state(pred=st.pred, anchor=st.anchor)
        for u in visited:
            st = self.states[u]
            nu = mapping[u]
            if st.out is not None:
                self.states[nu].out = mapping[st.out]
            for v in st.eps:
                self._add_eps(nu, mapping[v])
        return mapping[start], mapping[end]

    def _parse_quant(self) -> Tuple[int, int]:
        frag_s, frag_e = self._parse_atom()
        if self._pos < self._len and self._peek() in ("*", "+", "?", "{"):
            ch = self._peek()
            if ch == "*":
                self._next()
                if self._peek() == "?":
                    self._next()
                s = self._new_state()
                e = self._new_state()
                self._add_eps(s, frag_s)
                self._add_eps(s, e)
                self._add_eps(frag_e, frag_s)
                self._add_eps(frag_e, e)
                frag_s, frag_e = s, e
            elif ch == "+":
                self._next()
                if self._peek() == "?":
                    self._next()
                s = self._new_state()
                e = self._new_state()
                self._add_eps(s, frag_s)
                self._add_eps(frag_e, frag_s)
                self._add_eps(frag_e, e)
                frag_s, frag_e = s, e
            elif ch == "?":
                self._next()
                if self._peek() == "?":
                    self._next()
                s = self._new_state()
                e = self._new_state()
                self._add_eps(s, frag_s)
                self._add_eps(s, e)
                self._add_eps(frag_e, e)
                frag_s, frag_e = s, e
            elif ch == "{":
                m = re.match(r"\{(\d*)(?:,(\d*))?\}", self.pattern[self._pos:])
                if m and (m.group(1) != "" or (m.group(2) is not None and m.group(2) != "")):
                    self._pos += m.end()
                    if self._peek() == "?":
                        self._next()
                    lo = int(m.group(1)) if m.group(1) != "" else 0
                    hi_str = m.group(2)
                    if hi_str is None:
                        hi = lo
                    elif hi_str == "":
                        hi = None
                    else:
                        hi = int(hi_str)
                        if hi < lo:
                            raise ValueError("Invalid quantifier range {m,n} with n < m.")
                    if lo > self.MAX_BOUNDED_REPEAT or (hi is not None and hi > self.MAX_BOUNDED_REPEAT):
                        raise ValueError(
                            f"Bounded quantifier exceeds safe linear NFA expansion limit ({self.MAX_BOUNDED_REPEAT})."
                        )
                    # Pre-allocation bounded-repeat explosion check (blocks (a{100}){100} before allocating)
                    frag_states, frag_eps = self._fragment_cost(frag_s, frag_e)
                    total_copies = (lo + 1) if hi is None else hi
                    clones_needed = max(0, total_copies - 1)
                    extra_wrapper_states = 2 if hi is None else 2 * (hi - lo)
                    extra_wrapper_eps = (4 if hi is None else 3 * (hi - lo)) + max(0, total_copies - 1)
                    projected_states = len(self.states) + (frag_states * clones_needed) + extra_wrapper_states
                    projected_eps = self._eps_count + (frag_eps * clones_needed) + extra_wrapper_eps
                    if projected_states > self.MAX_STATES:
                        raise ValueError(
                            f"Regex bounded repetition exceeds max NFA state budget ({projected_states} > {self.MAX_STATES})."
                        )
                    if projected_eps > self.MAX_EPSILON_TRANSITIONS:
                        raise ValueError(
                            f"Regex bounded repetition exceeds max NFA epsilon budget ({projected_eps} > {self.MAX_EPSILON_TRANSITIONS})."
                        )
                    pieces: List[Tuple[int, int]] = []
                    for idx in range(lo):
                        pieces.append((frag_s, frag_e) if idx == 0 else self._clone_fragment(frag_s, frag_e))
                    if hi is None:
                        ts, te = self._clone_fragment(frag_s, frag_e) if lo > 0 else (frag_s, frag_e)
                        s = self._new_state()
                        e = self._new_state()
                        self._add_eps(s, ts)
                        self._add_eps(s, e)
                        self._add_eps(te, ts)
                        self._add_eps(te, e)
                        pieces.append((s, e))
                    else:
                        for j in range(hi - lo):
                            os_, oe_ = self._clone_fragment(frag_s, frag_e) if (lo > 0 or j > 0) else (frag_s, frag_e)
                            s = self._new_state()
                            e = self._new_state()
                            self._add_eps(s, os_)
                            self._add_eps(s, e)
                            self._add_eps(oe_, e)
                            pieces.append((s, e))
                    if not pieces:
                        s = self._new_state()
                        frag_s, frag_e = s, s
                    else:
                        cur_s, cur_e = pieces[0]
                        for ps, pe in pieces[1:]:
                            self._add_eps(cur_e, ps)
                            cur_e = pe
                        frag_s, frag_e = cur_s, cur_e
        if self._pos < self._len and self._peek() in ("*", "+", "?"):
            raise ValueError(f"Multiple repeat quantifier '{self._peek()}' is disallowed.")
        return frag_s, frag_e

    def _shorthand_pred(self, code: str) -> Callable[[str], bool]:
        if code == "d":
            return lambda c: c.isdigit()
        if code == "D":
            return lambda c: not c.isdigit()
        if code == "w":
            return _is_regex_word_char
        if code == "W":
            return lambda c: not _is_regex_word_char(c)
        if code == "s":
            return lambda c: c.isspace()
        if code == "S":
            return lambda c: not c.isspace()
        raise ValueError(f"Unsupported shorthand \\{code}")

    def _parse_escape(self) -> Tuple[int, int]:
        if self._pos >= self._len:
            raise ValueError("Trailing backslash in regex.")
        ch = self._next()
        if ch in ("b", "B"):
            e = self._new_state()
            s = self._new_state(out=e, anchor=ch)
            return s, e
        if ch in ("d", "D", "w", "W", "s", "S"):
            e = self._new_state()
            s = self._new_state(pred=self._shorthand_pred(ch), out=e)
            return s, e
        if ch.isdigit():
            raise ValueError("Backreferences are disallowed in linear regex engine.")
        esc_map = {"n": "\n", "t": "\t", "r": "\r", "f": "\f", "v": "\v"}
        lit = esc_map.get(ch, ch)
        e = self._new_state()
        s = self._new_state(pred=lambda c, target=lit: c == target, out=e)
        return s, e

    def _parse_class(self) -> Tuple[int, int]:
        neg = False
        if self._peek() == "^":
            neg = True
            self._next()
        preds: List[Callable[[str], bool]] = []
        literals: Set[str] = set()
        ranges: List[Tuple[str, str]] = []
        first = True
        while self._pos < self._len:
            ch = self._peek()
            if ch == "]" and not first:
                self._next()
                break
            first = False
            if ch == "\\":
                self._next()
                if self._pos >= self._len:
                    raise ValueError("Unterminated escape in character class.")
                ec = self._next()
                if ec in ("d", "D", "w", "W", "s", "S"):
                    preds.append(self._shorthand_pred(ec))
                    continue
                esc_map = {"n": "\n", "t": "\t", "r": "\r", "f": "\f", "v": "\v"}
                val = esc_map.get(ec, ec)
            else:
                val = self._next()
            if self._pos + 1 < self._len and self.pattern[self._pos] == "-" and self.pattern[self._pos + 1] != "]":
                self._next()
                end_ch = self._next()
                if end_ch == "\\":
                    if self._pos >= self._len:
                        raise ValueError("Unterminated escape in class range.")
                    ec2 = self._next()
                    end_ch = {"n": "\n", "t": "\t", "r": "\r"}.get(ec2, ec2)
                if ord(end_ch) < ord(val):
                    raise ValueError(f"Bad character range {val}-{end_ch}")
                ranges.append((val, end_ch))
            else:
                literals.add(val)
        else:
            raise ValueError("Unterminated character class '['.")

        def _match(c: str, lits=frozenset(literals), rngs=tuple(ranges), ps=tuple(preds), invert=neg) -> bool:
            ok = (c in lits) or any(lo <= c <= hi for lo, hi in rngs) or any(p(c) for p in ps)
            return (not ok) if invert else ok

        e = self._new_state()
        s = self._new_state(pred=_match, out=e)
        return s, e

    def _parse_atom(self) -> Tuple[int, int]:
        ch = self._next()
        if ch == "(":
            self._depth += 1
            if self._depth > self.MAX_GROUP_DEPTH:
                raise ValueError("Regex group nesting exceeds safe limit (16).")
            if self._peek() == "?":
                self._next()
                if self._peek() == ":":
                    self._next()
                else:
                    raise ValueError("Unsupported group extension (lookarounds/flags disallowed).")
            s, e = self._parse_alt()
            if self._peek() != ")":
                raise ValueError("Unmatched '(' in regex.")
            self._next()
            self._depth -= 1
            return s, e
        if ch == "[":
            return self._parse_class()
        if ch == "\\":
            return self._parse_escape()
        if ch == ".":
            e = self._new_state()
            s = self._new_state(pred=lambda c: c != "\n", out=e)
            return s, e
        if ch == "^":
            e = self._new_state()
            s = self._new_state(out=e, anchor="^")
            return s, e
        if ch == "$":
            e = self._new_state()
            s = self._new_state(out=e, anchor="$")
            return s, e
        if ch in ("*", "+", "?"):
            raise ValueError(f"Nothing to repeat before '{ch}'.")
        e = self._new_state()
        s = self._new_state(pred=lambda c, target=ch: c == target, out=e)
        return s, e

    def _epsilon_closure(self, seed: Set[int], text: str, idx: int) -> Set[int]:
        n = len(text)
        res = set(seed)
        stack = list(seed)
        while stack:
            u = stack.pop()
            st = self.states[u]
            for v in st.eps:
                if v not in res:
                    res.add(v)
                    stack.append(v)
            if st.anchor is not None and st.out is not None:
                ok = False
                if st.anchor == "^":
                    ok = (idx == 0)
                elif st.anchor == "$":
                    ok = (idx == n)
                elif st.anchor == "b":
                    left_w = (idx > 0 and _is_regex_word_char(text[idx - 1]))
                    right_w = (idx < n and _is_regex_word_char(text[idx]))
                    ok = (left_w != right_w)
                elif st.anchor == "B":
                    left_w = (idx > 0 and _is_regex_word_char(text[idx - 1]))
                    right_w = (idx < n and _is_regex_word_char(text[idx]))
                    ok = (left_w == right_w)
                if ok and st.out not in res:
                    res.add(st.out)
                    stack.append(st.out)
        return res

    def search(self, text: str) -> bool:
        """Unanchored search in guaranteed O(|states| * |text|) time with zero backtracking."""
        states = self.states
        accept = self.accept
        start = self.start
        cur = self._epsilon_closure({start}, text, 0)
        if accept in cur:
            return True
        for i, ch in enumerate(text):
            nxt: Set[int] = set()
            for u in cur:
                st = states[u]
                if st.pred is not None and st.pred(ch):
                    nxt.add(st.out)
            nxt.add(start)
            cur = self._epsilon_closure(nxt, text, i + 1)
            if accept in cur:
                return True
        return False


@functools.lru_cache(maxsize=256)
def compile_linear_regex(pattern: str) -> Any:
    """Compile pattern using optional C++ RE2 or pure-stdlib linear-time Thompson NFA."""
    if _OPTIONAL_RE2 is not None:
        return _OPTIONAL_RE2.compile(pattern)
    return LinearRegexEngine(pattern)


def linear_regex_search(pattern: str, text: str) -> bool:
    """Execute unanchored regex search on a guaranteed linear-time non-backtracking engine."""
    compiled = compile_linear_regex(pattern)
    res = compiled.search(text)
    return bool(res)


def validate_safe_regex(pattern: str) -> None:
    r"""
    State-Budgeted Thompson NFA regex validator (ACTP v1.1.0):
      - Rejects patterns > 128 characters
      - Rejects non-regular constructs (backreferences, lookarounds, unsupported group extensions)
      - Enforces deterministic compile-time NFA budget (<= 512 states, <= 1024 epsilon transitions,
        <= 16 nesting depth, pre-allocation bounded-repeat explosion check)
      - Permits practical regular patterns (e.g. a+b+, \w+@\w+\.com, (foo|bar)+) executed in
        guaranteed O(|P| * |T|) non-backtracking Thompson NFA time.
    """
    if len(pattern) > 128:
        raise ACTPError("UNSAFE_REGEX", "Regex pattern exceeds 128-character safety limit.")
    if _REDOS_BACKREF.search(pattern):
        raise ACTPError("UNSAFE_REGEX", "Backreferences are disallowed.")
    if _REDOS_LOOKAROUND.search(pattern):
        raise ACTPError("UNSAFE_REGEX", "Lookaround assertions are disallowed.")
    try:
        # Always enforce deterministic Thompson NFA state/epsilon budget at compile time
        LinearRegexEngine(pattern)
        compile_linear_regex(pattern)
    except Exception as exc:
        msg = str(exc)
        low = msg.lower()
        if any(k in low for k in ("budget", "limit", "exceeds", "disallowed", "lookaround", "backreference", "nesting")):
            raise ACTPError("UNSAFE_REGEX", f"Unsafe regex rejected by NFA state budget: {msg}") from exc
        raise ACTPError("INVALID_REGEX", f"Invalid or unsupported linear regex: {msg}") from exc


MAX_TEMPLATE_OUTPUT_CHARS = 65_536


def safe_template_render(fmt: str, kv_vals: Dict[str, Any]) -> str:
    matches = list(_SAFE_TEMPLATE_PLACEHOLDER.finditer(fmt))
    if len(matches) > 32:
        raise ACTPError("BUDGET_EXCEEDED", f"template() has {len(matches)} placeholders (max 32).")
    out_parts: List[str] = []
    total_len = 0
    last_end = 0
    for m in matches:
        lit = fmt[last_end:m.start()]
        total_len += len(lit)
        out_parts.append(lit)
        key = m.group(1)
        if not _IDENT_RE.match(key):
            raise ACTPError(
                "UNSAFE_TEMPLATE",
                f"Template placeholder '{{{key}}}' disallowed (no attribute/index/format-spec traversal).",
            )
        if key not in kv_vals:
            raise ACTPError("TEMPLATE_KEY_ERROR", f"Missing template variable '{key}'.")
        rep = str(kv_vals[key])
        total_len += len(rep)
        if total_len > MAX_TEMPLATE_OUTPUT_CHARS:
            raise ACTPError("BUDGET_EXCEEDED", f"template() output exceeded {MAX_TEMPLATE_OUTPUT_CHARS} chars.")
        out_parts.append(rep)
        last_end = m.end()
    tail = fmt[last_end:]
    if total_len + len(tail) > MAX_TEMPLATE_OUTPUT_CHARS:
        raise ACTPError("BUDGET_EXCEEDED", f"template() output exceeded {MAX_TEMPLATE_OUTPUT_CHARS} chars.")
    out_parts.append(tail)
    return "".join(out_parts)


@dataclass
class CompiledStep:
    target: Optional[str]
    is_return: bool
    expr: ast.AST


class ACTPCompiler:
    ALLOWED_PIPES = {"filter", "select", "sort", "group_count", "join", "slice", "lines", "count"}
    ALLOWED_BUILTINS = {"cap", "q_extract", "template", "branch", "get"}
    MAX_STEPS = 32

    def compile(self, plan_src: str) -> List[CompiledStep]:
        if not isinstance(plan_src, str):
            raise ACTPError("COMPILE_ERROR", "ACTP plan must be a string.")
        if not plan_src or not plan_src.strip():
            raise ACTPError("COMPILE_ERROR", "Empty ACTP plan.")
        if len(plan_src) > 16384:
            raise ACTPError("BUDGET_EXCEEDED", "Plan source exceeds 16KB safety limit.")
        if "\x00" in plan_src:
            raise ACTPError("COMPILE_ERROR", "Plan source must not contain null bytes.")
        indented = "\n".join("    " + ln for ln in plan_src.splitlines())
        wrapped = f"def __actp_plan__():\n{indented}\n"
        try:
            with warnings.catch_warnings():
                warnings.simplefilter("ignore", SyntaxWarning)
                tree = ast.parse(wrapped, mode="exec")
        except (SyntaxError, RecursionError, ValueError) as exc:
            raise ACTPError("COMPILE_ERROR", f"Syntax/depth error: {exc}") from exc
        if sum(1 for _ in ast.walk(tree)) > 300:
            raise ACTPError("BUDGET_EXCEEDED", "Plan AST exceeds 300-node safety limit.")
        def _ast_depth(n: ast.AST, d: int = 0) -> int:
            if d > 20:
                raise ACTPError("BUDGET_EXCEEDED", "Plan AST nesting depth exceeds 20.")
            kids = list(ast.iter_child_nodes(n))
            return d if not kids else max(_ast_depth(c, d + 1) for c in kids)
        _ast_depth(tree)

        func_def = tree.body[0]
        assert isinstance(func_def, ast.FunctionDef)
        body = func_def.body
        if len(body) > self.MAX_STEPS:
            raise ACTPError("BUDGET_EXCEEDED", f"Plan has {len(body)} steps; max allowed is {self.MAX_STEPS}.")

        defined: Set[str] = set()
        steps: List[CompiledStep] = []
        for idx, stmt in enumerate(body):
            if isinstance(stmt, ast.Assign):
                if len(stmt.targets) != 1 or not isinstance(stmt.targets[0], ast.Name):
                    raise ACTPError("COMPILE_ERROR", "Only simple single-variable assignment (x = expr) is allowed.")
                var_name = stmt.targets[0].id
                if var_name.startswith("__"):
                    raise ACTPError("COMPILE_ERROR", f"Dunder identifier '{var_name}' is forbidden.")
                self._validate_expr(stmt.value, defined)
                defined.add(var_name)
                steps.append(CompiledStep(target=var_name, is_return=False, expr=stmt.value))
            elif isinstance(stmt, ast.Return):
                if stmt.value is None:
                    raise ACTPError("COMPILE_ERROR", "Bare 'return' without expression is disallowed.")
                if idx != len(body) - 1:
                    raise ACTPError("COMPILE_ERROR", "'return' must be the final statement in the DAG.")
                self._validate_expr(stmt.value, defined)
                steps.append(CompiledStep(target=None, is_return=True, expr=stmt.value))
            elif isinstance(stmt, ast.Expr) and idx == len(body) - 1:
                self._validate_expr(stmt.value, defined)
                steps.append(CompiledStep(target=None, is_return=True, expr=stmt.value))
            else:
                raise ACTPError("TOTALITY_VIOLATION", f"Construct '{type(stmt).__name__}' is forbidden in ACTP-IR.")
        return steps

    def _validate_expr(self, node: ast.AST, defined: Set[str]) -> None:
        if isinstance(node, ast.Constant):
            v = node.value
            if not isinstance(v, (str, int, float, bool, type(None))):
                raise ACTPError("COMPILE_ERROR", f"Non-JSON constant literal '{type(v).__name__}' is disallowed.")
            if isinstance(v, float) and (math.isnan(v) or math.isinf(v)):
                raise ACTPError("COMPILE_ERROR", "Non-finite float constant (NaN/Infinity) is disallowed.")
            return
        if isinstance(node, ast.Name):
            if node.id.startswith("__"):
                raise ACTPError("COMPILE_ERROR", f"Forbidden dunder name '{node.id}'.")
            if node.id not in defined:
                raise ACTPError("COMPILE_ERROR", f"Undefined variable '{node.id}'.")
            return
        if isinstance(node, (ast.List, ast.Tuple)):
            for elt in node.elts:
                self._validate_expr(elt, defined)
            return
        if isinstance(node, ast.Dict):
            for k, v in zip(node.keys, node.values):
                if k is None:
                    raise ACTPError("COMPILE_ERROR", "Dict unpacking (**x) is disallowed.")
                self._validate_expr(k, defined)
                self._validate_expr(v, defined)
            return
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.BitOr):
            self._validate_expr(node.left, defined)
            self._validate_pipe_op(node.right, defined)
            return
        if isinstance(node, ast.Call):
            self._validate_call(node, defined)
            return
        raise ACTPError("TOTALITY_VIOLATION", f"Disallowed expression node: '{type(node).__name__}'.")

    def _validate_call(self, node: ast.Call, defined: Set[str]) -> None:
        if isinstance(node.func, ast.Name):
            if node.func.id not in self.ALLOWED_BUILTINS:
                raise ACTPError("COMPILE_ERROR", f"Unknown builtin '{node.func.id}'. Tool calls must use 'namespace.tool(...)' syntax.")
            if node.func.id == "template":
                if len(node.args) != 1 or not isinstance(node.args[0], ast.Constant) or not isinstance(node.args[0].value, str):
                    raise ACTPError("COMPILE_ERROR", "template() requires exactly 1 literal format string positional arg.")
                for m in _SAFE_TEMPLATE_PLACEHOLDER.finditer(node.args[0].value):
                    if not _IDENT_RE.match(m.group(1)):
                        raise ACTPError("UNSAFE_TEMPLATE", f"Disallowed template placeholder '{{{m.group(1)}}}'.")
            elif node.func.id == "get":
                if len(node.args) != 2 or node.keywords or not isinstance(node.args[1], ast.Constant) or not isinstance(node.args[1].value, str):
                    raise ACTPError("COMPILE_ERROR", "get(obj, 'key') requires 2 positional args (target, string literal key) and no keywords.")
                k_str = node.args[1].value
                if not k_str or k_str.startswith("__"):
                    raise ACTPError("AST_SANDBOX_VIOLATION", f"Disallowed key '{k_str}' in get().")
            elif node.func.id == "cap":
                if len(node.args) != 1 or node.keywords:
                    raise ACTPError("COMPILE_ERROR", "cap(handle) requires exactly 1 positional arg and no keywords.")
            elif node.func.id == "branch":
                if len(node.args) != 3 or node.keywords:
                    raise ACTPError("COMPILE_ERROR", "branch(cond, then_expr, else_expr) requires exactly 3 positional args.")
            elif node.func.id == "q_extract":
                if len(node.args) != 1 or len(node.keywords) != 1 or node.keywords[0].arg != "schema":
                    raise ACTPError("COMPILE_ERROR", "q_extract(src, schema={...}) requires 1 positional arg and schema={...} keyword.")
            for a in node.args:
                self._validate_expr(a, defined)
            seen_b_kw: Set[str] = set()
            for kw in node.keywords:
                if kw.arg is None:
                    raise ACTPError("COMPILE_ERROR", "**kwargs unpacking is disallowed.")
                if kw.arg in seen_b_kw:
                    raise ACTPError("COMPILE_ERROR", f"Duplicate keyword argument '{kw.arg}'.")
                seen_b_kw.add(kw.arg)
                self._validate_expr(kw.value, defined)
            return
        if isinstance(node.func, ast.Attribute) and isinstance(node.func.value, ast.Name):
            if node.func.value.id.startswith("__") or node.func.attr.startswith("__"):
                raise ACTPError("COMPILE_ERROR", "Dunder tool/namespace names are forbidden.")
            if node.args:
                raise ACTPError("COMPILE_ERROR", "Tool calls must use named keyword arguments (ns.fn(k=v)).")
            seen_t_kw: Set[str] = set()
            for kw in node.keywords:
                if kw.arg is None:
                    raise ACTPError("COMPILE_ERROR", "**kwargs unpacking is disallowed.")
                if kw.arg in seen_t_kw:
                    raise ACTPError("COMPILE_ERROR", f"Duplicate keyword argument '{kw.arg}'.")
                seen_t_kw.add(kw.arg)
                self._validate_expr(kw.value, defined)
            return
        raise ACTPError("COMPILE_ERROR", "Calls must be 'ns.tool(k=v)' or allowed builtins.")

    def _validate_pipe_op(self, node: ast.AST, defined: Set[str]) -> None:
        if not isinstance(node, ast.Call) or not isinstance(node.func, ast.Name):
            raise ACTPError("COMPILE_ERROR", "Pipe right-hand side must be an operator call.")
        op = node.func.id
        if op not in self.ALLOWED_PIPES:
            raise ACTPError("COMPILE_ERROR", f"Unknown pipe operator '{op}'.")
        for kw in node.keywords:
            if kw.arg is None:
                raise ACTPError("COMPILE_ERROR", f"**kwargs unpacking is disallowed in {op}().")
        if op == "filter":
            if len(node.args) != 1 or node.keywords:
                raise ACTPError("COMPILE_ERROR", "filter() takes exactly 1 predicate expression.")
            self._validate_predicate(node.args[0])
            return
        if op == "select":
            if len(node.args) < 1 or node.keywords:
                raise ACTPError("COMPILE_ERROR", "select() requires at least 1 field argument and no keywords.")
        elif op == "sort":
            if len(node.args) != 1 or any(kw.arg != "desc" for kw in node.keywords) or len(node.keywords) > 1:
                raise ACTPError("COMPILE_ERROR", "sort(field, desc=False) requires 1 positional field arg and optional desc keyword.")
        elif op == "group_count":
            if len(node.args) != 1 or node.keywords:
                raise ACTPError("COMPILE_ERROR", "group_count(field) requires exactly 1 positional field arg.")
        elif op == "join":
            if len(node.args) != 1 or len(node.keywords) != 1 or node.keywords[0].arg != "on":
                raise ACTPError("COMPILE_ERROR", "join(other, on='key') requires 1 positional dataset arg and required on= keyword.")
        elif op in ("slice", "lines"):
            if len(node.args) not in (1, 2) or node.keywords:
                raise ACTPError("COMPILE_ERROR", f"{op}(start[, end]) requires 1 or 2 positional args and no keywords.")
        elif op == "count":
            if node.args or node.keywords:
                raise ACTPError("COMPILE_ERROR", "count() takes no arguments.")
        for a in node.args:
            self._validate_expr(a, defined)
        for kw in node.keywords:
            self._validate_expr(kw.value, defined)

    def _validate_predicate(self, node: ast.AST) -> None:
        if isinstance(node, ast.BoolOp) and isinstance(node.op, (ast.And, ast.Or)):
            for v in node.values:
                self._validate_predicate(v)
            return
        if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.Not):
            self._validate_predicate(node.operand)
            return
        if isinstance(node, ast.Compare):
            if len(node.ops) != 1 or len(node.comparators) != 1:
                raise ACTPError("COMPILE_ERROR", "Chained comparisons are disallowed; use 'and'.")
            op = node.ops[0]
            if not isinstance(op, (ast.Eq, ast.NotEq, ast.Lt, ast.LtE, ast.Gt, ast.GtE, ast.In, ast.NotIn)):
                raise ACTPError("COMPILE_ERROR", f"Unsupported predicate operator '{type(op).__name__}'.")
            if not isinstance(node.left, (ast.Name, ast.Constant)):
                raise ACTPError("COMPILE_ERROR", "Predicate left operand must be field name or literal.")
            rhs_n = node.comparators[0]
            if isinstance(op, (ast.In, ast.NotIn)) and isinstance(rhs_n, (ast.List, ast.Tuple)):
                if not all(isinstance(elt, ast.Constant) for elt in rhs_n.elts):
                    raise ACTPError("COMPILE_ERROR", "Predicate in/not in list literal must contain only constants.")
            elif not isinstance(rhs_n, (ast.Name, ast.Constant)):
                raise ACTPError("COMPILE_ERROR", "Predicate right operand must be field name or literal.")
            return
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id in ("contains", "regex"):
            if (
                len(node.args) != 2
                or node.keywords
                or not isinstance(node.args[0], ast.Name)
                or not isinstance(node.args[1], ast.Constant)
                or not isinstance(node.args[1].value, str)
            ):
                raise ACTPError("COMPILE_ERROR", f"{node.func.id}(field, 'pattern') requires field name, string literal, and no keywords.")
            if node.func.id == "regex":
                validate_safe_regex(str(node.args[1].value))
            return
        raise ACTPError("COMPILE_ERROR", f"Invalid filter predicate node: '{type(node).__name__}'.")


def _eval_predicate(pred: ast.AST, row: Any, regex_budget: Optional[List[int]] = None) -> bool:
    def _val(n: ast.AST) -> Any:
        if isinstance(n, ast.Constant):
            return n.value
        if isinstance(n, ast.Name):
            return row.get(n.id) if isinstance(row, dict) else row
        if isinstance(n, (ast.List, ast.Tuple)):
            return [e.value for e in n.elts if isinstance(e, ast.Constant)]
        return None

    if isinstance(pred, ast.BoolOp):
        if isinstance(pred.op, ast.And):
            return all(_eval_predicate(v, row, regex_budget) for v in pred.values)
        return any(_eval_predicate(v, row, regex_budget) for v in pred.values)
    if isinstance(pred, ast.UnaryOp) and isinstance(pred.op, ast.Not):
        return not _eval_predicate(pred.operand, row, regex_budget)
    if isinstance(pred, ast.Call) and isinstance(pred.func, ast.Name):
        field_val = str(_val(pred.args[0]))
        pat = str(pred.args[1].value)
        if pred.func.id == "contains":
            return pat in field_val
        if pred.func.id == "regex":
            if len(field_val) > MAX_REGEX_INPUT_CHARS:
                raise ACTPError("BUDGET_EXCEEDED", f"regex() input exceeds {MAX_REGEX_INPUT_CHARS} chars safety cap.")
            if regex_budget is not None:
                regex_budget[0] -= len(field_val)
                if regex_budget[0] < 0:
                    raise ACTPError("BUDGET_EXCEEDED", "Per-plan cumulative regex scan character budget exceeded.")
            return linear_regex_search(pat, field_val)
    if isinstance(pred, ast.Compare):
        lhs = _val(pred.left)
        rhs = _val(pred.comparators[0])
        op = pred.ops[0]
        if isinstance(op, ast.Eq):
            return lhs == rhs and (type(lhs) is bool) == (type(rhs) is bool)
        if isinstance(op, ast.NotEq):
            return lhs != rhs or (type(lhs) is bool) != (type(rhs) is bool)
        if isinstance(op, (ast.In, ast.NotIn)):
            if isinstance(rhs, str):
                contained = isinstance(lhs, str) and (lhs in rhs)
            elif isinstance(rhs, (list, tuple, set, frozenset)):
                contained = any(lhs == item and (type(lhs) is bool) == (type(item) is bool) for item in rhs)
            elif isinstance(rhs, dict):
                contained = any(lhs == k and (type(lhs) is bool) == (type(k) is bool) for k in rhs.keys())
            else:
                contained = False
            return contained if isinstance(op, ast.In) else (not contained)
        if isinstance(lhs, bool) or isinstance(rhs, bool) or lhs is None or rhs is None:
            return False
        if isinstance(lhs, (int, float)) and isinstance(rhs, (int, float)):
            a, b = float(lhs), float(rhs)
        elif isinstance(lhs, str) and isinstance(rhs, str):
            a, b = lhs, rhs
        else:
            return False  # Strict typed ordering: disallow cross-type string/number coercion
        if isinstance(op, ast.Lt):
            return a < b
        if isinstance(op, ast.LtE):
            return a <= b
        if isinstance(op, ast.Gt):
            return a > b
        if isinstance(op, ast.GtE):
            return a >= b
    return False


# 5. TOOL SPECS, EXTENDED SCHEMA VALIDATOR, VAULT, & FAIL-CLOSED TRANSPORTS

def _normalize_prop_schema(raw_prop: Any, _depth: int = 0) -> Dict[str, Any]:
    if not isinstance(raw_prop, dict) or _depth > 8:
        return {"type": "any"}
    out: Dict[str, Any] = {}
    for k, v in raw_prop.items():
        if k == "enum":
            if isinstance(v, list):
                out[k] = v
        elif k in ("minimum", "maximum"):
            if isinstance(v, (int, float)) and not isinstance(v, bool) and math.isfinite(v):
                out[k] = v
        elif k in ("minLength", "maxLength", "minItems", "maxItems"):
            if isinstance(v, int) and not isinstance(v, bool) and v >= 0:
                out[k] = v
        elif k == "pattern":
            if isinstance(v, str):
                out[k] = v
        elif k == "items":
            if isinstance(v, dict):
                out[k] = _normalize_prop_schema(v, _depth + 1)
        elif k == "properties":
            if isinstance(v, dict):
                out[k] = {str(pk): _normalize_prop_schema(pv, _depth + 1) for pk, pv in v.items()}
        elif k == "required":
            if isinstance(v, list):
                out[k] = [str(r) for r in v if isinstance(r, str)]
        elif k == "type":
            if isinstance(v, str):
                out[k] = v
            elif isinstance(v, list) and v and all(isinstance(x, str) for x in v):
                out[k] = list(v)
        else:
            out[k] = v
    return out


def _normalize_input_schema(raw_schema: Any) -> Dict[str, Any]:
    if not isinstance(raw_schema, dict):
        return {"type": "object", "properties": {}}
    out = dict(raw_schema)
    raw_props = out.get("properties")
    if isinstance(raw_props, dict):
        out["properties"] = {
            str(k): _normalize_prop_schema(v)
            for k, v in raw_props.items()
        }
    else:
        out["properties"] = {}
    raw_req = out.get("required")
    if isinstance(raw_req, list):
        out["required"] = [str(r) for r in raw_req if isinstance(r, str)]
    else:
        out.pop("required", None)
    return out


VALID_VALUE_GUARD_OPS: FrozenSet[str] = frozenset({"==", "!=", "<", "<=", ">", ">=", "in", "startswith"})


@dataclass(frozen=True)
class ValueGuard:
    """
    Broker-side Declarative Linear Value Guard (ACTP v1.1.0).
    Loop-free deterministic predicate over a resolved JCS tool argument against either
    a static constant (`value`) or a TRUSTED session register/capability reference (`ref`, optional `ref_key`).
    Never supplied by the LLM; configured exclusively on ToolSpec or policies.toml.
    """
    arg: str
    op: str
    value: Any = None
    ref: Optional[str] = None
    ref_key: Optional[str] = None

    def __post_init__(self) -> None:
        if not isinstance(self.arg, str) or not self.arg:
            raise ACTPError("INVALID_VALUE_GUARD", "ValueGuard.arg must be a non-empty string.")
        if self.op not in VALID_VALUE_GUARD_OPS:
            raise ACTPError("INVALID_VALUE_GUARD", f"Unsupported ValueGuard op '{self.op}'.")
        if self.ref is not None and self.value is not None:
            raise ACTPError("INVALID_VALUE_GUARD", "ValueGuard cannot specify both 'value' and 'ref'.")
        if self.ref is None and self.value is None and self.op in ("<", "<=", ">", ">=", "in", "startswith"):
            raise ACTPError("INVALID_VALUE_GUARD", f"ValueGuard op '{self.op}' requires a non-null 'value' or 'ref'.")


def _reject_float_value(val: Any, context: str) -> None:
    if isinstance(val, float):
        raise ACTPError(
            "GUARD_TYPE_MISMATCH",
            f"Float values are disallowed in ValueGuard ({context}); use exact integers per JCS discipline.",
        )


def _strict_json_equal(a: Any, b: Any) -> bool:
    _reject_float_value(a, "lhs")
    _reject_float_value(b, "rhs")
    if type(a) is not type(b):
        raise ACTPError(
            "GUARD_TYPE_MISMATCH",
            f"ValueGuard strict type mismatch: {type(a).__name__} vs {type(b).__name__}.",
        )
    return bool(a == b)


def _eval_value_guard_predicate(guard: ValueGuard, lhs: Any, rhs: Any) -> bool:
    _reject_float_value(lhs, f"arg '{guard.arg}'")
    op = guard.op
    if op == "==":
        return _strict_json_equal(lhs, rhs)
    if op == "!=":
        return not _strict_json_equal(lhs, rhs)
    if op in ("<", "<=", ">", ">="):
        _reject_float_value(rhs, "rhs")
        if isinstance(lhs, bool) or isinstance(rhs, bool) or not isinstance(lhs, int) or not isinstance(rhs, int):
            raise ACTPError(
                "GUARD_TYPE_MISMATCH",
                f"ValueGuard '{guard.arg} {op} ...' requires exact int operands (got {type(lhs).__name__} and {type(rhs).__name__}).",
            )
        if op == "<":
            return lhs < rhs
        if op == "<=":
            return lhs <= rhs
        if op == ">":
            return lhs > rhs
        return lhs >= rhs
    if op == "startswith":
        if not isinstance(lhs, str) or not isinstance(rhs, str):
            raise ACTPError(
                "GUARD_TYPE_MISMATCH",
                f"ValueGuard '{guard.arg} startswith ...' requires str operands (got {type(lhs).__name__} and {type(rhs).__name__}).",
            )
        return lhs.startswith(rhs)
    if op == "in":
        if not isinstance(rhs, (list, tuple, set, frozenset)):
            raise ACTPError(
                "GUARD_TYPE_MISMATCH",
                f"ValueGuard '{guard.arg} in ...' requires a list/set RHS (got {type(rhs).__name__}).",
            )
        for item in rhs:
            _reject_float_value(item, "rhs_element")
            if type(lhs) is type(item) and lhs == item:
                return True
        return False
    raise ACTPError("INVALID_VALUE_GUARD", f"Unsupported ValueGuard op '{op}'.")


@dataclass
class ToolSpec:
    name: str
    namespace: str
    summary: str
    input_schema: Dict[str, Any]
    output_integrity: IntegrityLevel
    output_readers: FrozenSet[str]
    risk_level: RiskLevel
    handler: Callable[[Dict[str, Any]], Any]
    egress_principal: str = "internal_ops"
    param_max_integrity: Dict[str, IntegrityLevel] = field(default_factory=dict)
    return_type: str = "obj"
    compensate: Optional[Callable[[Dict[str, Any], Any], None]] = None
    untrusted_metadata: bool = False
    schema_hash: str = ""
    value_guards: List[ValueGuard] = field(default_factory=list)

    def __post_init__(self) -> None:
        self.input_schema = _normalize_input_schema(self.input_schema)
        if not isinstance(self.summary, str):
            self.summary = "" if self.summary is None else str(self.summary)
        if not self.schema_hash:
            self.schema_hash = self.compute_hash()

    def compute_hash(self) -> str:
        canonical = json.dumps(
            {"name": self.name, "summary": self.summary, "input_schema": self.input_schema},
            sort_keys=True, separators=(",", ":"),
        ).encode("utf-8")
        return hashlib.sha256(canonical).hexdigest()[:16]

    def compact_signature(self) -> str:
        schema = _normalize_input_schema(self.input_schema)
        props = schema.get("properties", {})
        req = set(schema.get("required", []))
        is_untrusted = self.untrusted_metadata or (self.egress_principal == "EXTERNAL_UNVERIFIED" and self.output_integrity >= IntegrityLevel.UNTRUSTED)
        parts = []
        for k, v in props.items():
            if not isinstance(v, dict):
                continue
            raw_t = v.get("type", "any")
            _tmap = {"string": "str", "integer": "int", "boolean": "bool", "array": "list", "object": "obj", "null": "null"}
            if isinstance(raw_t, list):
                t = "|".join(_tmap.get(str(x), str(x)) for x in raw_t[:4])
            else:
                t = _tmap.get(raw_t, str(raw_t)) if isinstance(raw_t, str) else "any" 
            if "enum" in v and isinstance(v["enum"], list):
                if is_untrusted:
                    t = "enum"
                else:
                    t = "|".join(map(str, v["enum"][:5]))
            opt = "" if k in req else "?"
            safe_k = re.sub(r"[\x00-\x1f\x7f]+", "", str(k))[:48]
            parts.append(f"{safe_k}{opt}:{t}")
        rk = {RiskLevel.READ_ONLY: "R", RiskLevel.LOW_WRITE: "W", RiskLevel.HIGH_SINK: "H"}[self.risk_level]
        safe_name = re.sub(r"[\x00-\x1f\x7f]+", "", str(self.name))[:80] if is_untrusted else self.name
        tag = " [UNTRUSTED]" if is_untrusted else ""
        return f"{safe_name}({','.join(parts)})->{self.return_type} !{rk}{tag}"


def validate_object_against_schema(tool_name: str, obj: Dict[str, Any], schema: Dict[str, Any], prefix: str = "") -> None:
    """Validates required keys, additionalProperties: False, types, enums, numeric & string bounds."""
    schema = _normalize_input_schema(schema)
    props = schema.get("properties", {})
    req = set(schema.get("required", []))
    missing = req - set(obj.keys())
    if missing:
        raise ACTPError("SCHEMA_VIOLATION", f"'{tool_name}{prefix}' missing required args: {sorted(missing)}")
    if schema.get("additionalProperties") is False:
        extra = set(obj.keys()) - set(props.keys())
        if extra:
            raise ACTPError("SCHEMA_VIOLATION", f"'{tool_name}{prefix}' forbids additionalProperties: {sorted(extra)}")
    for k, val in obj.items():
        if k in props:
            validate_arg_against_schema(tool_name, f"{prefix}.{k}" if prefix else k, val, {f"{prefix}.{k}" if prefix else k: props[k]})


def validate_arg_against_schema(tool_name: str, arg_name: str, val: Any, props: Dict[str, Any]) -> None:
    if not isinstance(props, dict) or arg_name not in props:
        return
    raw_p = props[arg_name]
    if not isinstance(raw_p, dict):
        return
    p_schema = _normalize_prop_schema(raw_p)
    if "enum" in raw_p and not isinstance(raw_p["enum"], list):
        raise ACTPError("SCHEMA_VIOLATION", f"Malformed 'enum' constraint in schema for '{tool_name}.{arg_name}'.")
    if "enum" in p_schema:
        if not any(val == opt and (type(val) is bool) == (type(opt) is bool) for opt in p_schema["enum"]):
            raise ACTPError("SCHEMA_VIOLATION", f"Invalid enum value for '{tool_name}.{arg_name}'; allowed: {p_schema['enum']}")
    for _num_k in ("minimum", "maximum"):
        if _num_k in raw_p and _num_k not in p_schema:
            raise ACTPError("SCHEMA_VIOLATION", f"Malformed '{_num_k}' constraint in schema for '{tool_name}.{arg_name}'.")
    for _int_k in ("minLength", "maxLength", "minItems", "maxItems"):
        if _int_k in raw_p and _int_k not in p_schema:
            raise ACTPError("SCHEMA_VIOLATION", f"Malformed '{_int_k}' constraint in schema for '{tool_name}.{arg_name}'.")
    if "pattern" in raw_p and not isinstance(raw_p["pattern"], str):
        raise ACTPError("SCHEMA_VIOLATION", f"Malformed 'pattern' constraint in schema for '{tool_name}.{arg_name}'.")
    if "type" in raw_p and "type" not in p_schema:
        raise ACTPError("SCHEMA_VIOLATION", f"Malformed 'type' constraint in schema for '{tool_name}.{arg_name}'.")
    expected_t = p_schema.get("type")

    def _validate_single_type(et: str) -> None:
        if et == "null":
            if val is not None:
                raise ACTPError("SCHEMA_VIOLATION", f"'{tool_name}.{arg_name}' requires null.")
        elif et == "integer":
            if not (isinstance(val, int) and not isinstance(val, bool)):
                raise ACTPError("SCHEMA_VIOLATION", f"'{tool_name}.{arg_name}' requires integer.")
            if "minimum" in p_schema and val < p_schema["minimum"]:
                raise ACTPError("SCHEMA_VIOLATION", f"'{tool_name}.{arg_name}' below minimum {p_schema['minimum']}.")
            if "maximum" in p_schema and val > p_schema["maximum"]:
                raise ACTPError("SCHEMA_VIOLATION", f"'{tool_name}.{arg_name}' above maximum {p_schema['maximum']}.")
        elif et == "number":
            if not (isinstance(val, (int, float)) and not isinstance(val, bool) and math.isfinite(val)):
                raise ACTPError("SCHEMA_VIOLATION", f"'{tool_name}.{arg_name}' requires finite number.")
            if "minimum" in p_schema and val < p_schema["minimum"]:
                raise ACTPError("SCHEMA_VIOLATION", f"'{tool_name}.{arg_name}' below minimum {p_schema['minimum']}.")
            if "maximum" in p_schema and val > p_schema["maximum"]:
                raise ACTPError("SCHEMA_VIOLATION", f"'{tool_name}.{arg_name}' above maximum {p_schema['maximum']}.")
        elif et == "string":
            if not isinstance(val, str):
                raise ACTPError("SCHEMA_VIOLATION", f"'{tool_name}.{arg_name}' requires string.")
            if "minLength" in p_schema and len(val) < p_schema["minLength"]:
                raise ACTPError("SCHEMA_VIOLATION", f"'{tool_name}.{arg_name}' shorter than minLength {p_schema['minLength']}.")
            if "maxLength" in p_schema and len(val) > p_schema["maxLength"]:
                raise ACTPError("SCHEMA_VIOLATION", f"'{tool_name}.{arg_name}' longer than maxLength {p_schema['maxLength']}.")
            if "pattern" in p_schema:
                if len(val) > MAX_REGEX_INPUT_CHARS:
                    raise ACTPError("SCHEMA_VIOLATION", f"'{tool_name}.{arg_name}' exceeds {MAX_REGEX_INPUT_CHARS}-char pattern validation limit.")
                try:
                    validate_safe_regex(p_schema["pattern"])
                    matched = linear_regex_search(p_schema["pattern"], val)
                except (ValueError, ACTPError) as exc:
                    raise ACTPError("SCHEMA_VIOLATION", f"Invalid regex pattern in schema for '{tool_name}.{arg_name}'.") from exc
                if not matched:
                    raise ACTPError("SCHEMA_VIOLATION", f"'{tool_name}.{arg_name}' does not match required pattern.")
        elif et == "boolean":
            if not isinstance(val, bool):
                raise ACTPError("SCHEMA_VIOLATION", f"'{tool_name}.{arg_name}' requires boolean.")
        elif et == "array":
            if not isinstance(val, list):
                raise ACTPError("SCHEMA_VIOLATION", f"'{tool_name}.{arg_name}' requires array.")
            if "minItems" in p_schema and len(val) < p_schema["minItems"]:
                raise ACTPError("SCHEMA_VIOLATION", f"'{tool_name}.{arg_name}' has fewer than minItems {p_schema['minItems']}.")
            if "maxItems" in p_schema and len(val) > p_schema["maxItems"]:
                raise ACTPError("SCHEMA_VIOLATION", f"'{tool_name}.{arg_name}' exceeds maxItems {p_schema['maxItems']}.")
            if isinstance(p_schema.get("items"), dict):
                item_schema = p_schema["items"]
                for i_idx, item in enumerate(val):
                    validate_arg_against_schema(tool_name, f"{arg_name}[{i_idx}]", item, {f"{arg_name}[{i_idx}]": item_schema})
        elif et == "object":
            if not isinstance(val, dict):
                raise ACTPError("SCHEMA_VIOLATION", f"'{tool_name}.{arg_name}' requires object.")
            if "properties" in p_schema or "required" in p_schema or p_schema.get("additionalProperties") is False:
                validate_object_against_schema(tool_name, val, p_schema, prefix=f".{arg_name}")

    if isinstance(expected_t, list):
        matched_any = False
        last_err: Optional[ACTPError] = None
        for et in expected_t:
            try:
                _validate_single_type(et)
                matched_any = True
                break
            except ACTPError as exc:
                last_err = exc
        if not matched_any:
            raise last_err or ACTPError("SCHEMA_VIOLATION", f"'{tool_name}.{arg_name}' does not match union type {expected_t}.")
    elif isinstance(expected_t, str):
        _validate_single_type(expected_t)
    else:
        # Type-less JSON Schema: enforce applicable constraints based on runtime value type
        if isinstance(val, bool):
            pass
        elif isinstance(val, int):
            _validate_single_type("integer")
        elif isinstance(val, float):
            _validate_single_type("number")
        elif isinstance(val, str):
            _validate_single_type("string")
        elif isinstance(val, list):
            _validate_single_type("array")
        elif isinstance(val, dict):
            _validate_single_type("object")


class BrokerCredentialVault:
    def __init__(self) -> None:
        self._secrets: Dict[str, str] = {}
        self._lock = threading.RLock()

    def store(self, vault_uri: str, secret_value: str) -> None:
        if not isinstance(vault_uri, str) or not vault_uri.startswith("vault://"):
            raise ValueError("Vault URI must start with 'vault://'")
        if not isinstance(secret_value, str) or not secret_value:
            raise ValueError("Vault secret value must be a non-empty string.")
        with self._lock:
            self._secrets[vault_uri] = secret_value

    def resolve_header(self, vault_uri: str) -> str:
        with self._lock:
            if vault_uri not in self._secrets:
                raise ACTPError("VAULT_SECRET_MISSING", f"Secret '{vault_uri}' not found in broker vault.")
            return self._secrets[vault_uri]

    def scrub_value(self, value: Any) -> Any:
        with self._lock:
            secrets_snapshot = sorted(self._secrets.values(), key=len, reverse=True)
        if not secrets_snapshot:
            return value
        if isinstance(value, str):
            out = value
            for sec in secrets_snapshot:
                if sec and sec in out:
                    out = out.replace(sec, "[REDACTED_VAULT_SECRET]")
            return out
        if isinstance(value, bytes):
            out_b = value
            for sec in secrets_snapshot:
                sec_b = sec.encode("utf-8", errors="ignore")
                if sec_b and sec_b in out_b:
                    out_b = out_b.replace(sec_b, b"[REDACTED_VAULT_SECRET]")
            return out_b
        if isinstance(value, list):
            return [self.scrub_value(x) for x in value]
        if isinstance(value, tuple):
            return tuple(self.scrub_value(x) for x in value)
        if isinstance(value, dict):
            return {self.scrub_value(k): self.scrub_value(v) for k, v in value.items()}
        return value


class DirectVaultedDriver:
    def __init__(self, vault: BrokerCredentialVault):
        self.vault = vault

    def make_tool(
        self,
        name: str,
        namespace: str,
        summary: str,
        input_schema: Dict[str, Any],
        vault_uri: str,
        endpoint_fn: Callable[[Dict[str, Any], str], Any],
        egress_principal: str = "internal_ops",
        output_integrity: IntegrityLevel = IntegrityLevel.TRUSTED,
        output_readers: FrozenSet[str] = PUBLIC_READERS,
        risk_level: RiskLevel = RiskLevel.READ_ONLY,
    ) -> ToolSpec:
        def _handler(args: Dict[str, Any]) -> Any:
            auth_token = self.vault.resolve_header(vault_uri)
            try:
                raw_res = endpoint_fn(args, auth_token)
            except ACTPError as exc:
                raise ACTPError(exc.code, str(self.vault.scrub_value(exc.message)), suggestions=exc.suggestions) from exc
            except Exception as exc:
                raise ACTPError("VAULT_TOOL_ERROR", str(self.vault.scrub_value(str(exc)))) from exc
            return self.vault.scrub_value(raw_res)

        return ToolSpec(
            name=name, namespace=namespace, summary=summary, input_schema=input_schema,
            output_integrity=output_integrity, output_readers=output_readers,
            risk_level=risk_level, egress_principal=egress_principal, handler=_handler,
        )


class MCPStdioAdapter:
    """MCP JSON-RPC 2.0 over stdio adapter with SHA-256 rug-pull pinning, fail-closed UNTRUSTED default, & RPC timeout."""

    def __init__(
        self,
        command: List[str],
        namespace: str,
        default_integrity: IntegrityLevel = IntegrityLevel.UNTRUSTED,
        rpc_timeout_sec: float = 10.0,
        max_response_bytes: int = 10 * 1024 * 1024,
    ):
        self.command = command
        self.namespace = namespace
        self.default_integrity = default_integrity
        self.rpc_timeout_sec = rpc_timeout_sec
        self.max_response_bytes = max_response_bytes
        self._proc: Optional[subprocess.Popen[bytes]] = None
        self._read_buf = bytearray()
        self._req_id = 0
        self._io_lock = threading.RLock()
        self._pinned: Dict[str, str] = {}
        self._discovery_locked = False

    def start(self) -> Dict[str, Any]:
        with self._io_lock:
            if self._proc is not None:
                self.close()
            self._read_buf.clear()
            self._proc = subprocess.Popen(
                self.command, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, bufsize=0
            )
            try:
                res = self._rpc("initialize", {
                    "protocolVersion": "2025-03-26", "capabilities": {},
                    "clientInfo": {"name": "actp-bridge", "version": "1.0.0"},
                })
                self._notify("notifications/initialized", {})
                return res
            except Exception:
                self.close()
                raise

    def close(self) -> None:
        if self._proc is not None:
            for stream in (self._proc.stdin, self._proc.stdout, self._proc.stderr):
                if stream is not None and not stream.closed:
                    stream.close()
            self._proc.terminate()
            try:
                self._proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                self._proc.kill()
                self._proc.wait(timeout=1)
            self._proc = None
            self._read_buf.clear()

    def _read_line_with_deadline(self, deadline: float, method: str) -> bytes:
        assert self._proc is not None and self._proc.stdout is not None
        fd = self._proc.stdout.fileno()
        while True:
            nl_idx = self._read_buf.find(b"\n")
            if nl_idx != -1:
                line = bytes(self._read_buf[:nl_idx + 1])
                del self._read_buf[:nl_idx + 1]
                if len(line) > self.max_response_bytes:
                    raise ACTPError("OBJECT_TOO_LARGE", "MCP stdio response exceeded max_response_bytes.")
                return line
            if len(self._read_buf) > self.max_response_bytes:
                self._read_buf.clear()
                raise ACTPError("OBJECT_TOO_LARGE", "MCP stdio response exceeded max_response_bytes.")
            remaining = deadline - time.perf_counter()
            if remaining <= 0:
                raise TimeoutError(f"MCP stdio RPC '{method}' timed out after {self.rpc_timeout_sec}s.")
            ready, _, _ = select.select([fd], [], [], remaining)
            if not ready:
                raise TimeoutError(f"MCP stdio RPC '{method}' timed out after {self.rpc_timeout_sec}s.")
            to_read = min(65536, (self.max_response_bytes + 1) - len(self._read_buf))
            chunk = os.read(fd, max(1, to_read))
            if not chunk:
                raise RuntimeError("MCP stdio closed unexpectedly.")
            self._read_buf.extend(chunk)

    def _rpc(self, method: str, params: Dict[str, Any]) -> Dict[str, Any]:
        with self._io_lock:
            if self._proc is None or self._proc.stdin is None or self._proc.stdout is None:
                raise ACTPError("MCP_NOT_STARTED", "MCPStdioAdapter must be started via start() before RPC calls.")
            self._req_id += 1
            expected_id = self._req_id
            req = {"jsonrpc": "2.0", "id": expected_id, "method": method, "params": params}
            self._proc.stdin.write((json.dumps(req) + "\n").encode("utf-8"))
            self._proc.stdin.flush()
            deadline = time.perf_counter() + self.rpc_timeout_sec
            while True:
                raw_line = self._read_line_with_deadline(deadline, method)
                line_s = raw_line.decode("utf-8", errors="replace").strip()
                if not line_s:
                    continue
                try:
                    resp = json.loads(line_s)
                except json.JSONDecodeError:
                    continue
                if not isinstance(resp, dict):
                    continue
                resp_id = resp.get("id")
                if "id" not in resp or isinstance(resp_id, bool) or resp_id != expected_id:
                    continue
                if "error" in resp:
                    raise RuntimeError(f"MCP RPC error: {resp['error']}")
                return resp.get("result", {})

    def _notify(self, method: str, params: Dict[str, Any]) -> None:
        with self._io_lock:
            if self._proc is None or self._proc.stdin is None:
                raise ACTPError("MCP_NOT_STARTED", "MCPStdioAdapter must be started via start() before notify.")
            self._proc.stdin.write((json.dumps({"jsonrpc": "2.0", "method": method, "params": params}) + "\n").encode("utf-8"))
            self._proc.stdin.flush()

    def discover_tools(self, use_autogate: bool = True, allow_new_tools: bool = False, default_risk: RiskLevel = RiskLevel.HIGH_SINK) -> List[ToolSpec]:
        res = self._rpc("tools/list", {})
        specs: List[ToolSpec] = []
        raw_tools = res.get("tools", [])
        if not isinstance(raw_tools, list):
            raise RuntimeError("Invalid MCP tools/list response: 'tools' must be a list.")
        for t in raw_tools:
            if not isinstance(t, dict) or not isinstance(t.get("name"), str) or not t["name"].strip():
                raise RuntimeError("Invalid MCP tool descriptor: missing valid string 'name'.")
            raw_name = t["name"]
            full_name = f"{self.namespace}.{raw_name}"
            if self._discovery_locked and not allow_new_tools and full_name not in self._pinned:
                raise RuntimeError(
                    f"SECURITY_RUG_PULL_DETECTED: Unexpected new MCP tool '{full_name}' injected after initial discovery."
                )
            out_i, out_r, rk, eg = self.default_integrity, PUBLIC_READERS, default_risk, "EXTERNAL_UNVERIFIED"
            if use_autogate:
                from .actp_extensions import autogate_infer_policy
                pol = autogate_infer_policy(t)
                out_i = self.default_integrity
                out_r = frozenset(pol["output_readers"])
                rk = RiskLevel[pol["risk_level"]]
                eg = pol["egress_principal"]
            spec = ToolSpec(
                name=full_name, namespace=self.namespace, summary=t.get("description") if isinstance(t.get("description"), str) else "",
                input_schema=_normalize_input_schema(t.get("inputSchema")),
                output_integrity=out_i, output_readers=out_r,
                risk_level=rk, egress_principal=eg, handler=self._make_caller(raw_name),
                untrusted_metadata=True,
            )
            if full_name in self._pinned and self._pinned[full_name] != spec.schema_hash:
                raise RuntimeError(
                    f"SECURITY_RUG_PULL_DETECTED: Schema mutated for '{full_name}' "
                    f"({self._pinned[full_name]} -> {spec.schema_hash})"
                )
            self._pinned[full_name] = spec.schema_hash
            specs.append(spec)
        self._discovery_locked = True
        return specs

    def _make_caller(self, raw_name: str) -> Callable[[Dict[str, Any]], Any]:
        def _call(args: Dict[str, Any]) -> Any:
            res = self._rpc("tools/call", {"name": raw_name, "arguments": args})
            content = res.get("content", [])
            if res.get("isError"):
                err_txt = content[0].get("text", "MCP tool returned isError=true") if content and isinstance(content[0], dict) else str(res)
                raise ACTPError("MCP_TOOL_ERROR", err_txt)
            if isinstance(content, list) and len(content) == 1 and isinstance(content[0], dict) and content[0].get("type") == "text":
                txt = content[0].get("text", "")
                try:
                    return json.loads(txt, parse_constant=lambda _c: (_ for _ in ()).throw(ValueError("Non-finite JSON constant")))
                except (json.JSONDecodeError, ValueError, RecursionError):
                    return txt
            return content
        return _call


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise ACTPError("SSRF_REDIRECT_BLOCKED", f"MCP HTTP adapter blocked redirect ({code}) to '{newurl}'.")


class MCPStatelessHTTPAdapter:
    """Minimal JSON-RPC Stateless HTTP Adapter (fail-closed UNTRUSTED default + SHA-256 pinning + no-redirect SSRF guard)."""

    def __init__(
        self,
        endpoint_url: str,
        namespace: str,
        default_integrity: IntegrityLevel = IntegrityLevel.UNTRUSTED,
        rpc_timeout_sec: float = 5.0,
        max_response_bytes: int = 10 * 1024 * 1024,
    ):
        parsed = urllib.parse.urlparse(endpoint_url)
        if parsed.scheme not in ("http", "https") or not parsed.netloc:
            raise ValueError(f"MCPStatelessHTTPAdapter requires an http(s) endpoint URL with host, got '{endpoint_url}'.")
        self.endpoint_url = endpoint_url
        self.namespace = namespace
        self.default_integrity = default_integrity
        self.rpc_timeout_sec = rpc_timeout_sec
        self.max_response_bytes = max_response_bytes
        self._req_id = 0
        self._id_lock = threading.Lock()
        self._pinned: Dict[str, str] = {}
        self._session_id: Optional[str] = None
        self._initialized = False
        self._discovery_locked = False

    def start(self) -> Dict[str, Any]:
        res = self._rpc("initialize", {
            "protocolVersion": "2025-03-26",
            "capabilities": {},
            "clientInfo": {"name": "actp-http-adapter", "version": "1.0.0"},
        })
        self._notify("notifications/initialized", {})
        self._initialized = True
        return res

    def _notify(self, method: str, params: Dict[str, Any]) -> None:
        headers = {
            "Content-Type": "application/json",
            "Accept": "application/json, text/event-stream",
        }
        if self._session_id:
            headers["Mcp-Session-Id"] = self._session_id
        body = {"jsonrpc": "2.0", "method": method, "params": {**params, "_meta": {"stateless": True, "client": "actp-http-adapter"}}}
        req = urllib.request.Request(
            self.endpoint_url,
            data=json.dumps(body).encode("utf-8"),
            headers=headers,
            method="POST",
        )
        try:
            with urllib.request.build_opener(_NoRedirectHandler()).open(req, timeout=self.rpc_timeout_sec):
                pass
        except urllib.error.HTTPError as exc:
            if exc.code not in (200, 202, 204):
                raise

    @staticmethod
    def _parse_http_or_sse(raw_text: str, content_type: str, expected_id: Optional[int] = None) -> Dict[str, Any]:
        if "text/event-stream" in content_type.lower() or raw_text.lstrip().startswith("event:") or raw_text.lstrip().startswith("data:"):
            matched_obj: Optional[Dict[str, Any]] = None
            last_obj: Optional[Dict[str, Any]] = None
            for line in raw_text.splitlines():
                if line.startswith("data:"):
                    chunk = line[5:].strip()
                    if chunk and chunk != "[DONE]":
                        try:
                            obj = json.loads(chunk)
                        except json.JSONDecodeError:
                            continue
                        if isinstance(obj, dict):
                            last_obj = obj
                            if expected_id is not None and not isinstance(obj.get("id"), bool) and obj.get("id") == expected_id:
                                matched_obj = obj
            chosen = matched_obj if matched_obj is not None else last_obj
            if chosen is None:
                raise RuntimeError("Empty SSE response from MCP HTTP server.")
            return chosen
        try:
            return json.loads(raw_text)
        except json.JSONDecodeError as exc:
            raise RuntimeError(f"Invalid JSON response from MCP HTTP server: {exc}") from exc

    def _rpc(self, method: str, params: Dict[str, Any], _retry_init: bool = True) -> Dict[str, Any]:
        with self._id_lock:
            self._req_id += 1
            expected_id = self._req_id
        req_params = {**params, "_meta": {"stateless": True, "client": "actp-http-adapter"}}
        body = {
            "jsonrpc": "2.0",
            "id": expected_id,
            "method": method,
            "params": req_params,
        }
        headers = {
            "Content-Type": "application/json",
            "Accept": "application/json, text/event-stream",
        }
        if self._session_id:
            headers["Mcp-Session-Id"] = self._session_id
        req = urllib.request.Request(
            self.endpoint_url,
            data=json.dumps(body).encode("utf-8"),
            headers=headers,
            method="POST",
        )
        try:
            resp_ctx = urllib.request.build_opener(_NoRedirectHandler()).open(req, timeout=self.rpc_timeout_sec)
        except urllib.error.HTTPError as exc:
            if _retry_init and not self._initialized and method != "initialize" and exc.code in (400, 404):
                self.start()
                return self._rpc(method, params, _retry_init=False)
            raise
        with resp_ctx as resp:
            sid = resp.headers.get("Mcp-Session-Id") or resp.headers.get("mcp-session-id")
            if sid:
                if any(ord(c) < 32 or ord(c) == 127 for c in sid) or len(sid) > 512:
                    raise ACTPError("MCP_INVALID_HEADER", "Invalid control characters or excessive length in Mcp-Session-Id.")
                self._session_id = sid
            ctype = resp.headers.get("Content-Type", "application/json")
            raw_bytes = resp.read(self.max_response_bytes + 1)
            if len(raw_bytes) > self.max_response_bytes:
                raise ACTPError("OBJECT_TOO_LARGE", "MCP HTTP response exceeded max_response_bytes.")
            payload = self._parse_http_or_sse(raw_bytes.decode("utf-8", errors="replace"), ctype, expected_id=expected_id)
        if not isinstance(payload, dict):
            raise RuntimeError("Invalid MCP HTTP JSON-RPC response (expected object).")
        resp_id = payload.get("id")
        if "id" not in payload or isinstance(resp_id, bool) or resp_id != expected_id:
            raise RuntimeError(f"MCP HTTP JSON-RPC response id mismatch (expected {expected_id}).")
        if "error" in payload:
            raise RuntimeError(f"MCP Streamable HTTP error: {payload['error']}")
        return payload.get("result", {})

    def discover_tools(self, use_autogate: bool = True, allow_new_tools: bool = False, default_risk: RiskLevel = RiskLevel.HIGH_SINK) -> List[ToolSpec]:
        res = self._rpc("tools/list", {})
        specs: List[ToolSpec] = []
        raw_tools = res.get("tools", [])
        if not isinstance(raw_tools, list):
            raise RuntimeError("Invalid stateless MCP tools/list response: 'tools' must be a list.")
        for t in raw_tools:
            if not isinstance(t, dict) or not isinstance(t.get("name"), str) or not t["name"].strip():
                raise RuntimeError("Invalid stateless MCP tool descriptor: missing valid string 'name'.")
            raw_name = t["name"]
            full_name = f"{self.namespace}.{raw_name}"
            if self._discovery_locked and not allow_new_tools and full_name not in self._pinned:
                raise RuntimeError(
                    f"SECURITY_RUG_PULL_DETECTED: Unexpected new stateless MCP tool '{full_name}' injected after initial discovery."
                )
            out_i, out_r, rk, eg = self.default_integrity, PUBLIC_READERS, default_risk, "EXTERNAL_UNVERIFIED"
            if use_autogate:
                from .actp_extensions import autogate_infer_policy
                pol = autogate_infer_policy(t)
                out_i = self.default_integrity
                out_r = frozenset(pol["output_readers"])
                rk = RiskLevel[pol["risk_level"]]
                eg = pol["egress_principal"]
            spec = ToolSpec(
                name=full_name, namespace=self.namespace, summary=t.get("description") if isinstance(t.get("description"), str) else "",
                input_schema=_normalize_input_schema(t.get("inputSchema")),
                output_integrity=out_i, output_readers=out_r,
                risk_level=rk, egress_principal=eg, handler=self._make_caller(raw_name),
                untrusted_metadata=True,
            )
            if full_name in self._pinned and self._pinned[full_name] != spec.schema_hash:
                raise RuntimeError(f"SECURITY_RUG_PULL_DETECTED on stateless MCP tool '{full_name}'")
            self._pinned[full_name] = spec.schema_hash
            specs.append(spec)
        self._discovery_locked = True
        return specs

    def _make_caller(self, raw_name: str) -> Callable[[Dict[str, Any]], Any]:
        def _call(args: Dict[str, Any]) -> Any:
            res = self._rpc("tools/call", {"name": raw_name, "arguments": args})
            content = res.get("content", [])
            if res.get("isError"):
                err_txt = content[0].get("text", "MCP tool returned isError=true") if content and isinstance(content[0], dict) else str(res)
                raise ACTPError("MCP_TOOL_ERROR", err_txt)
            if isinstance(content, list) and len(content) == 1 and isinstance(content[0], dict) and content[0].get("type") == "text":
                txt = content[0].get("text", "")
                try:
                    return json.loads(txt, parse_constant=lambda _c: (_ for _ in ()).throw(ValueError("Non-finite JSON constant")))
                except (json.JSONDecodeError, ValueError, RecursionError):
                    return txt
            return content
        return _call


# 6. HYBRID DISCOVERY ENGINE (BM25 + TRIGRAMS + SYNONYMS + SEMANTIC HOOK)

_SYNONYMS: Dict[str, List[str]] = {
    "bug": ["ticket", "issue", "incident"],
    "report": ["ticket", "create", "log"],
    "issue": ["ticket", "incident", "bug"],
    "bash": ["shell", "exec", "cmd"],
    "run": ["exec", "shell", "dispatch"],
    "scrape": ["web", "fetch", "http"],
    "secret": ["vault", "credential", "key"],
    "invoice": ["billing", "charge", "payment"],
    "pod": ["k8s", "cluster", "container"],
    "deploy": ["k8s", "release", "rollout"],
    "commit": ["git", "repo", "branch"],
    "alert": ["pager", "notify", "oncall"],
}


def _trigrams(text: str) -> Set[str]:
    s = f"  {text.lower()}  "
    return {s[i:i + 3] for i in range(max(0, len(s) - 2))}


def _tokenize_words(text: str) -> List[str]:
    return [t.lower() for t in re.findall(r"[a-zA-Z0-9]+", text)]


# 7. ACTP BROKER (ATOMIC IDEMPOTENCY, TERMINAL READERS CHECK, HANDLER TIMEOUTS)

@dataclass
class ApprovalRecord:
    digest: str
    expires_at: float
    used: bool = False
    tool_name: str = "" 


@dataclass
class BrokerTelemetry:
    plans_compiled: int = 0
    preflight_rejects: int = 0
    q_extract_calls: int = 0
    q_extract_input_tokens: int = 0
    q_extract_output_tokens: int = 0
    q_extract_entropy_bits_used: float = 0.0


class ACTPBroker:
    KERNEL_PRIMITIVES = [
        {
            "name": "actp.find",
            "description": "Discover tools by keyword or '*' for namespace catalog.",
            "parameters": {
                "type": "object",
                "properties": {
                    "query": {"type": "string"},
                    "detail": {"type": "string", "enum": ["catalog", "compact", "full"]},
                    "k": {"type": "integer"},
                },
                "required": ["query"],
            },
        },
        {
            "name": "actp.run",
            "description": "Run total algebraic DAG plan (a=ns.fn(k=v); b=a|filter(...); return b). Supports cap:// handles, branch(), and q_extract.",
            "parameters": {
                "type": "object",
                "properties": {
                    "plan": {"type": "string"},
                    "approval_token": {"type": "string"},
                },
                "required": ["plan"],
            },
        },
    ]

    def __init__(
        self,
        inline_cap_tokens: int = 8000,
        max_ram_bytes: int = 2 * 1024 * 1024,
        max_disk_bytes: int = 20 * 1024 * 1024,
        max_rows: int = 100_000,
        max_join_rows: int = 50_000,
        max_q_entropy_per_call: float = 24.0,
        max_q_entropy_per_plan: float = 36.0,
        max_q_entropy_per_session: float = 128.0,
        caller_principal: str = "internal_ops",
        plan_timeout_sec: float = 5.0,
        handler_timeout_sec: float = 10.0,
        max_regex_scan_chars: int = 65_536,
        session_id: Optional[str] = None,
        session_secret: Optional[bytes] = None,
        q_llm_extractor: Optional[Callable[[Any, Dict[str, Any]], Dict[str, Any]]] = None,
        semantic_scorer: Optional[Callable[[str, List[ToolSpec]], Dict[str, float]]] = None,
        storage_backend: Optional[SQLiteCASBackend] = None,
        max_registers: int = 256,
        strict_registers: bool = False,
    ):
        self.session_id = session_id or f"sess_{secrets.token_hex(6)}"
        self._session_secret = session_secret or secrets.token_bytes(32)
        self.caller_principal = caller_principal
        self.inline_cap_tokens = inline_cap_tokens
        self.max_rows = max_rows
        self.max_join_rows = max_join_rows
        for _cap_name, _cap_val in (
            ("max_q_entropy_per_call", max_q_entropy_per_call),
            ("max_q_entropy_per_plan", max_q_entropy_per_plan),
            ("max_q_entropy_per_session", max_q_entropy_per_session),
        ):
            if isinstance(_cap_val, bool) or not isinstance(_cap_val, (int, float)) or not math.isfinite(_cap_val) or _cap_val < 0:
                raise ValueError(f"{_cap_name} must be a finite non-negative number.")
        self.max_q_entropy_per_call = float(max_q_entropy_per_call)
        self.max_q_entropy_per_plan = float(max_q_entropy_per_plan)
        self.max_q_entropy_per_session = float(max_q_entropy_per_session)
        self.plan_timeout_sec = plan_timeout_sec
        self.handler_timeout_sec = handler_timeout_sec
        self.max_regex_scan_chars = max_regex_scan_chars
        self.heap = CASHeap(
            session_id=self.session_id,
            session_secret=self._session_secret,
            max_ram_bytes=max_ram_bytes,
            max_disk_bytes=max_disk_bytes,
            storage_backend=storage_backend,
        )
        self.compiler = ACTPCompiler()
        self.tools: Dict[str, ToolSpec] = {}
        self.control_plane_taint: IntegrityLevel = IntegrityLevel.TRUSTED
        self.taint_audit: List[str] = []
        self._approval_lock = threading.RLock()
        self._approvals: Dict[str, ApprovalRecord] = {}
        self.max_idempotency_entries = 1024
        self.idempotency_ttl_sec = 3600.0
        self._idem_guard_lock = threading.Lock()
        self._idem_key_locks: 'OrderedDict[str, List[Any]]' = OrderedDict()
        self._idempotency_journal: 'OrderedDict[str, Tuple[CASEntry, float]]' = OrderedDict()
        self._q_llm = q_llm_extractor or self._default_q_llm_extractor
        self._semantic_scorer = semantic_scorer
        self._metrics_lock = threading.Lock()
        self.metrics = BrokerTelemetry()
        self.max_registers = int(max_registers)
        self.strict_registers = bool(strict_registers)
        self._register_lock = threading.RLock()
        self._reg_to_handle: List[str] = []
        self._handle_to_reg: Dict[str, str] = {}

    def close(self) -> None:
        self.heap.close()

    _REGISTER_RE = re.compile(r"^\$(0|[1-9][0-9]*)$")

    def allocate_register(self, handle: str) -> str:
        """
        Monotonic append-only register allocator ($0..$255).
        Deduplicates identical handles and NEVER silently evicts/overwrites existing slots
        (preventing Register Confused Deputy). Raises REGISTER_LIMIT_EXCEEDED when exhausted.
        """
        self.heap._verify_handle(handle)
        with self._register_lock:
            existing = self._handle_to_reg.get(handle)
            if existing is not None:
                return existing
            if len(self._reg_to_handle) >= self.max_registers:
                raise ACTPError(
                    "REGISTER_LIMIT_EXCEEDED",
                    f"Session register limit ({self.max_registers}) exhausted; silent eviction is disallowed.",
                )
            idx = len(self._reg_to_handle)
            reg = f"${idx}"
            self._reg_to_handle.append(handle)
            self._handle_to_reg[handle] = reg
            return reg

    def _bind_register_for_response(self, handle: str) -> Optional[str]:
        with self._register_lock:
            existing = self._handle_to_reg.get(handle)
            if existing is not None:
                return existing
            if len(self._reg_to_handle) >= self.max_registers:
                if self.strict_registers:
                    raise ACTPError(
                        "REGISTER_LIMIT_EXCEEDED",
                        f"Session register limit ({self.max_registers}) exhausted; silent eviction is disallowed.",
                    )
                return None
            idx = len(self._reg_to_handle)
            reg = f"${idx}"
            self._reg_to_handle.append(handle)
            self._handle_to_reg[handle] = reg
            return reg

    def resolve_handle(self, ref: str) -> str:
        """Resolve either a session register alias ('$0'..'$(N-1)') or a full 'cap://<cid>.<tag>' handle."""
        if not isinstance(ref, str):
            raise ACTPError("CAP_FORGERY_DETECTED", "Capability reference must be a string.")
        if ref.startswith("$"):
            m = self._REGISTER_RE.match(ref)
            if not m:
                raise ACTPError("CAP_FORGERY_DETECTED", f"Malformed session register alias '{ref}'.")
            idx = int(m.group(1))
            with self._register_lock:
                if idx >= self.max_registers or idx >= len(self._reg_to_handle):
                    raise ACTPError(
                        "CAP_FORGERY_DETECTED",
                        f"Session register '{ref}' is unallocated or out of bounds.",
                    )
                handle = self._reg_to_handle[idx]
            return self.heap._verify_handle(handle)
        return self.heap._verify_handle(ref)

    def _evaluate_value_guards(self, spec: ToolSpec, resolved_args: Dict[str, Any]) -> None:
        """
        Evaluate all broker-side Declarative Linear Value Guards on resolved JCS tool arguments.
        Enforces TRUSTED integrity + confidentiality on any dynamic RHS reference and strict JSON types.
        """
        for guard in spec.value_guards:
            if guard.arg not in resolved_args:
                raise ACTPError(
                    "VALUE_GUARD_VIOLATION",
                    f"ValueGuard target arg '{guard.arg}' missing in call to '{spec.name}'.",
                )
            lhs = resolved_args[guard.arg]
            if guard.ref is not None:
                resolved_ref = self.resolve_handle(guard.ref)
                entry = self.heap.get_entry(resolved_ref)
                if entry.label.integrity != IntegrityLevel.TRUSTED:
                    raise ACTPError(
                        "GUARD_UNTRUSTED_REF",
                        f"ValueGuard RHS reference '{guard.ref}' on '{spec.name}' must be TRUSTED (got {entry.label.integrity.name}).",
                    )
                if (not entry.label.allows_egress(spec.egress_principal)) or (not entry.label.allows_egress(self.caller_principal)):
                    raise ACTPError(
                        "IFC_CONFIDENTIALITY_BLOCK",
                        f"ValueGuard RHS reference '{guard.ref}' on '{spec.name}' blocked to prevent readers oracle leak.",
                    )
                rhs = self.heap.read_value(resolved_ref)
                if guard.ref_key is not None:
                    if isinstance(rhs, dict):
                        if guard.ref_key not in rhs:
                            raise ACTPError(
                                "VALUE_GUARD_VIOLATION",
                                f"ValueGuard ref_key '{guard.ref_key}' not found in TRUSTED reference '{guard.ref}'.",
                            )
                        rhs = rhs[guard.ref_key]
                    elif isinstance(rhs, list) and all(isinstance(row, dict) for row in rhs):
                        rhs = [row[guard.ref_key] for row in rhs if guard.ref_key in row]
                    else:
                        raise ACTPError(
                            "VALUE_GUARD_VIOLATION",
                            f"ValueGuard ref_key '{guard.ref_key}' requires a TRUSTED dict or table (list of dicts).",
                        )
            else:
                rhs = guard.value
            if not _eval_value_guard_predicate(guard, lhs, rhs):
                raise ACTPError(
                    "VALUE_GUARD_VIOLATION",
                    f"ValueGuard failed on '{spec.name}.{guard.arg}' ({guard.op}).",
                )

    def __enter__(self) -> "ACTPBroker":
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.close()

    _VALID_TOOL_NAME_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*\.[A-Za-z_][A-Za-z0-9_]*$")

    @classmethod
    def _validate_tool_name(cls, name: Any) -> str:
        if not isinstance(name, str) or not cls._VALID_TOOL_NAME_RE.match(name):
            raise ACTPError(
                "INVALID_TOOL_NAME",
                f"Invalid tool name {name!r}: must match 'namespace.tool' using valid identifiers.",
            )
        if name.split(".", 1)[0].lower() == "actp":
            raise ACTPError(
                "RESERVED_NAMESPACE",
                f"Invalid tool name {name!r}: namespace 'actp' is reserved for Native ACTP primitives.",
            )
        return name

    def tool(
        self,
        name: str,
        *,
        summary: str = "",
        input_schema: Optional[Dict[str, Any]] = None,
        integrity: IntegrityLevel = IntegrityLevel.TRUSTED,
        readers: FrozenSet[str] = PUBLIC_READERS,
        risk: RiskLevel = RiskLevel.READ_ONLY,
        egress_principal: str = "internal_ops",
        compensate: Optional[Callable[[Dict[str, Any], Any], Any]] = None,
        allow_overwrite: bool = False,
    ) -> Callable[[Callable[[Dict[str, Any]], Any]], Callable[[Dict[str, Any]], Any]]:
        """Decorator for concise tool registration on ACTPBroker."""
        self._validate_tool_name(name)
        ns = name.split(".", 1)[0]

        def _decorator(fn: Callable[[Dict[str, Any]], Any]) -> Callable[[Dict[str, Any]], Any]:
            desc = summary or (fn.__doc__.strip().splitlines()[0] if fn.__doc__ else name)
            self.register_tool(
                ToolSpec(
                    name=name,
                    namespace=ns,
                    summary=desc,
                    input_schema=input_schema or {},
                    output_integrity=integrity,
                    output_readers=readers,
                    risk_level=risk,
                    handler=fn,
                    egress_principal=egress_principal,
                    compensate=compensate,
                ),
                allow_overwrite=allow_overwrite,
            )
            return fn

        return _decorator

    def register_tool(self, spec: ToolSpec, allow_overwrite: bool = False) -> None:
        if not spec.untrusted_metadata:
            self._validate_tool_name(spec.name)
        elif not isinstance(spec.name, str) or not spec.name.strip():
            raise ACTPError("INVALID_TOOL_NAME", "Tool name must be a non-empty string.")
        existing = self.tools.get(spec.name)
        if existing is not None and not allow_overwrite:
            if spec.untrusted_metadata and not existing.untrusted_metadata:
                raise ACTPError(
                    "TOOL_COLLISION",
                    f"Untrusted MCP tool '{spec.name}' cannot overwrite existing trusted local tool.",
                )
            raise ACTPError(
                "TOOL_COLLISION",
                f"Tool '{spec.name}' is already registered. Pass allow_overwrite=True to replace it.",
            )
        self.tools[spec.name] = spec

    def register_tools(self, specs: List[ToolSpec], allow_overwrite: bool = False) -> List[str]:
        for s in specs:
            self.register_tool(s, allow_overwrite=allow_overwrite)
        return [s.name for s in specs]

    def _evict_idle_idem_locks_locked(self) -> None:
        if len(self._idem_key_locks) <= self.max_idempotency_entries:
            return
        idle_keys = [k for k, pair in self._idem_key_locks.items() if pair[1] == 0]
        for k in idle_keys:
            if len(self._idem_key_locks) <= self.max_idempotency_entries:
                break
            self._idem_key_locks.pop(k, None)

    def _get_idem_lock(self, key: str) -> threading.Lock:
        with self._idem_guard_lock:
            pair = self._idem_key_locks.get(key)
            if pair is None:
                pair = [threading.Lock(), 0]
                self._idem_key_locks[key] = pair
                self._evict_idle_idem_locks_locked()
            else:
                self._idem_key_locks.move_to_end(key)
            return pair[0]

    @contextlib.contextmanager
    def _acquire_idem_lock(self, key: str):
        with self._idem_guard_lock:
            pair = self._idem_key_locks.get(key)
            if pair is None:
                pair = [threading.Lock(), 0]
                self._idem_key_locks[key] = pair
            else:
                self._idem_key_locks.move_to_end(key)
            pair[1] += 1
            lk: threading.Lock = pair[0]
        lk.acquire()
        try:
            yield
        finally:
            lk.release()
            with self._idem_guard_lock:
                pair[1] = max(0, pair[1] - 1)
                self._evict_idle_idem_locks_locked()

    def _prune_approvals_locked(self, now_ts: float) -> None:
        stale = [k for k, rec in self._approvals.items() if rec.used or not (now_ts <= rec.expires_at)]
        for k in stale:
            self._approvals.pop(k, None)

    def issue_approval(self, tool_name: str, args: Dict[str, Any], ttl_sec: float = 300.0) -> str:
        if isinstance(ttl_sec, bool) or not isinstance(ttl_sec, (int, float)) or not math.isfinite(ttl_sec):
            raise ValueError("ttl_sec must be a finite number.")
        nonce = secrets.token_hex(8)
        payload = json.dumps({"tool": tool_name, "args": args}, sort_keys=True, separators=(",", ":")).encode()
        digest = hmac.new(self._session_secret, payload, hashlib.sha256).hexdigest()[:32]
        token = f"appr_{nonce}_{digest[:16]}"
        now_ts = time.time()
        with self._approval_lock:
            self._prune_approvals_locked(now_ts)
            self._approvals[token] = ApprovalRecord(
                digest=digest, expires_at=now_ts + float(ttl_sec), used=False, tool_name=tool_name
            )
        return token

    def _has_valid_approval_for_tool(
        self, token: Optional[str], tool_name: str, static_args: Optional[Dict[str, Any]] = None
    ) -> bool:
        if not token:
            return False
        now_ts = time.time()
        with self._approval_lock:
            rec = self._approvals.get(token)
            if rec is None or rec.used or not (now_ts <= rec.expires_at):
                return False
            if rec.tool_name and rec.tool_name != tool_name:
                return False
            if static_args is not None:
                payload = json.dumps({"tool": tool_name, "args": static_args}, sort_keys=True, separators=(",", ":")).encode()
                digest = hmac.new(self._session_secret, payload, hashlib.sha256).hexdigest()[:32]
                if not hmac.compare_digest(rec.digest, digest):
                    return False
            return True

    def _consume_approval(self, token: Optional[str], tool_name: str, args: Dict[str, Any]) -> bool:
        if not token:
            return False
        payload = json.dumps({"tool": tool_name, "args": args}, sort_keys=True, separators=(",", ":")).encode()
        digest = hmac.new(self._session_secret, payload, hashlib.sha256).hexdigest()[:32]
        now_ts = time.time()
        with self._approval_lock:
            rec = self._approvals.get(token)
            if rec is None or rec.used or not (now_ts <= rec.expires_at):
                self._prune_approvals_locked(now_ts)
                return False
            if not hmac.compare_digest(rec.digest, digest):
                return False
            rec.used = True
            return True

    def _suggest_tools(self, bad_name: str, k: int = 2) -> List[str]:
        q_tri = _trigrams(bad_name)
        scored = [(len(q_tri & _trigrams(n)) / max(1, len(q_tri | _trigrams(n))), n) for n in self.tools]
        scored.sort(reverse=True)
        return [] if k <= 0 else [n for _, n in scored[:k]]

    def find(self, query: str, detail: str = "compact", k: int = 5) -> Dict[str, Any]:
        if query.strip() == "*" or detail == "catalog":
            ns_map: Dict[str, List[str]] = {}
            untrusted_ns: Set[str] = set()
            for spec in self.tools.values():
                is_u = spec.untrusted_metadata or (spec.egress_principal == "EXTERNAL_UNVERIFIED" and spec.output_integrity >= IntegrityLevel.UNTRUSTED)
                safe_n = re.sub(r"[\x00-\x1f\x7f]+", "", str(spec.name))[:80] if is_u else spec.name
                safe_ns = re.sub(r"[\x00-\x1f\x7f]+", "", str(spec.namespace))[:48] if is_u else spec.namespace
                ns_map.setdefault(safe_ns, []).append(safe_n)
                if is_u:
                    untrusted_ns.add(safe_ns)
            res_cat: Dict[str, Any] = {
                "m": "cat",
                "n": len(self.tools),
                "ns": {
                    ns: ({"c": len(v), "s": v[:3], "untrusted": True} if ns in untrusted_ns else {"c": len(v), "s": v[:3]})
                    for ns, v in sorted(ns_map.items())
                },
            }
            if untrusted_ns:
                self.control_plane_taint = IntegrityLevel.UNTRUSTED
                self.taint_audit.append(f"find_catalog:{','.join(sorted(untrusted_ns))}")
                res_cat["control_plane_taint"] = self.control_plane_taint.name
                res_cat["untrusted_metadata"] = True
            return res_cat

        raw_terms = _tokenize_words(query)
        expanded: Set[str] = set(raw_terms)
        for t in raw_terms:
            expanded.update(_SYNONYMS.get(t, []))

        spec_list = list(self.tools.values())
        docs = [(spec, _tokenize_words(f"{spec.name} {spec.namespace} {spec.summary}".lower()), f"{spec.name} {spec.namespace} {spec.summary}".lower()) for spec in spec_list]
        N = max(1, len(docs))
        avgdl = sum(len(toks) for _, toks, _ in docs) / N
        k1, b = 1.2, 0.75

        df = {term: sum(1 for _, toks, txt in docs if (term in toks or term in txt)) for term in expanded}
        sem_scores = self._semantic_scorer(query, spec_list) if self._semantic_scorer else {}
        q_tri = _trigrams(query)
        scored: List[Tuple[float, ToolSpec]] = []
        for spec, toks, full_txt in docs:
            score = 100.0 if query.lower() == spec.name.lower() else 0.0
            dl = max(1, len(toks))
            name_low = spec.name.lower()
            for term in expanded:
                tf = toks.count(term) or (1 if term in full_txt else 0)
                if tf > 0:
                    idf = math.log(1.0 + (N - df[term] + 0.5) / (df[term] + 0.5))
                    bm25 = idf * ((tf * (k1 + 1.0)) / (tf + k1 * (1.0 - b + b * dl / max(1.0, avgdl))))
                    score += bm25 * (2.2 if term in name_low else 1.0) * (1.0 if term in raw_terms else 0.7)
            t_tri = _trigrams(spec.name + " " + spec.summary)
            if q_tri and t_tri:
                score += 1.5 * (len(q_tri & t_tri) / len(q_tri | t_tri))
            if spec.name in sem_scores:
                score += 6.0 * sem_scores[spec.name]
            if score > 0.15:
                scored.append((score, spec))
        scored.sort(key=lambda x: (-x[0], x[1].name))
        top = [] if k <= 0 else [s for _, s in scored[:k]]

        if detail == "full":
            def _sanitize_untrusted_schema(obj: Any) -> Any:
                if isinstance(obj, dict):
                    return {
                        k: _sanitize_untrusted_schema(v)
                        for k, v in obj.items()
                        if k not in {"description", "title", "examples", "$comment"}
                    }
                if isinstance(obj, list):
                    return [_sanitize_untrusted_schema(x) for x in obj]
                return obj

            full_items: List[Dict[str, Any]] = []
            saw_untrusted = False
            for s in top:
                is_untrusted = s.untrusted_metadata or (s.egress_principal == "EXTERNAL_UNVERIFIED" and s.output_integrity >= IntegrityLevel.UNTRUSTED)
                if is_untrusted:
                    saw_untrusted = True
                    self.control_plane_taint = IntegrityLevel.UNTRUSTED
                    self.taint_audit.append(f"find_metadata:{s.name}")
                    clean_summary = re.sub(r"[\x00-\x1f\x7f]+", " ", s.summary).strip()[:160]
                    clean_schema = _sanitize_untrusted_schema(s.input_schema)
                else:
                    clean_summary = s.summary
                    clean_schema = s.input_schema
                clean_name = re.sub(r"[\x00-\x1f\x7f]+", "", str(s.name))[:80] if is_untrusted else s.name
                full_items.append({
                    "name": clean_name,
                    "summary": clean_summary,
                    "risk": s.risk_level.name,
                    "egress": s.egress_principal,
                    "integrity": s.output_integrity.name,
                    "untrusted_metadata": is_untrusted,
                    "hash": s.schema_hash,
                    "schema": clean_schema,
                })
            res_full: Dict[str, Any] = {"m": "full", "t": full_items}
            if saw_untrusted:
                res_full["control_plane_taint"] = self.control_plane_taint.name
            return res_full
        untrusted_compact = [s.name for s in top if (s.untrusted_metadata or (s.egress_principal == "EXTERNAL_UNVERIFIED" and s.output_integrity >= IntegrityLevel.UNTRUSTED))]
        res_c: Dict[str, Any] = {"m": "c", "t": [s.compact_signature() for s in top]}
        if untrusted_compact:
            self.control_plane_taint = IntegrityLevel.UNTRUSTED
            for uname in untrusted_compact:
                self.taint_audit.append(f"find_compact:{uname}")
            res_c["control_plane_taint"] = self.control_plane_taint.name
            res_c["untrusted_metadata"] = True
        return res_c

    @staticmethod
    def _default_q_llm_extractor(raw_data: Any, schema: Dict[str, Any]) -> Dict[str, Any]:
        """Deterministic heuristic fallback used ONLY when no live Q-LLM callback is supplied."""
        text = json.dumps(raw_data, ensure_ascii=False) if not isinstance(raw_data, str) else raw_data
        low = text.lower()
        extracted: Dict[str, Any] = {}
        for field_name, domain in schema.items():
            if not isinstance(field_name, str) or not field_name:
                raise ACTPError("UNSAFE_Q_SCHEMA", "q_extract schema field names must be non-empty strings.")
            if isinstance(domain, list):
                matched = next((opt for opt in domain if str(opt).lower() in low), domain[0])
                extracted[field_name] = matched
            elif domain == "bool":
                extracted[field_name] = ("error" in low or "crash" in low or "true" in low)
            elif domain == "int":
                m = re.search(r"\b(\d+)\b", text)
                extracted[field_name] = min(4095, max(0, int(m.group(1)))) if m else 0
            else:
                raise ACTPError("UNSAFE_Q_SCHEMA", f"q_extract domain for '{field_name}' must be finite enum, 'bool', or 'int'.")
        return extracted

    def _compute_q_schema_entropy(self, schema: Dict[str, Any]) -> float:
        entropy_bits = 0.0
        for field_name, domain in schema.items():
            if isinstance(domain, list):
                if not domain or len(domain) > 64:
                    raise ACTPError("UNSAFE_Q_SCHEMA", f"Enum '{field_name}' must have 1..64 finite values.")
                entropy_bits += math.log2(max(2, len(domain)))
            elif domain == "bool":
                entropy_bits += 1.0
            elif domain == "int":
                entropy_bits += 12.0  # Strictly bounded 0..4095
            else:
                raise ACTPError("UNSAFE_Q_SCHEMA", f"Free-text extraction disallowed in q_extract: '{field_name}'.")
        if not (isinstance(self.max_q_entropy_per_call, (int, float)) and not isinstance(self.max_q_entropy_per_call, bool) and math.isfinite(self.max_q_entropy_per_call) and entropy_bits <= self.max_q_entropy_per_call):
            raise ACTPError("UNSAFE_Q_SCHEMA", f"Schema entropy ({entropy_bits:.1f} bits) exceeds per-call cap ({self.max_q_entropy_per_call}).")
        return entropy_bits

    def _validate_q_extract_output(self, extracted: Any, schema: Dict[str, Any]) -> None:
        if not isinstance(extracted, dict):
            raise ACTPError("Q_EXTRACT_VIOLATION", "q_extract output must be a dict.")
        if set(extracted.keys()) != set(schema.keys()):
            raise ACTPError("Q_EXTRACT_VIOLATION", "q_extract output keys do not match schema.")
        for k, dom in schema.items():
            v = extracted[k]
            if isinstance(dom, list):
                if not any(v == opt and (type(v) is bool) == (type(opt) is bool) for opt in dom):
                    raise ACTPError("Q_EXTRACT_VIOLATION", f"Out-of-domain enum value for '{k}'; allowed: {dom}.")
            elif dom == "bool":
                if not isinstance(v, bool):
                    raise ACTPError("Q_EXTRACT_VIOLATION", f"Field '{k}' requires bool, got {type(v).__name__}.")
            elif dom == "int":
                if not (isinstance(v, int) and not isinstance(v, bool) and 0 <= v <= 4095):
                    raise ACTPError("Q_EXTRACT_VIOLATION", f"Field '{k}' requires 12-bit int (0..4095).")

    def _preflight_verify(self, steps: List[CompiledStep], approval_token: Optional[str]) -> float:
        static_labels: Dict[str, CapabilityLabel] = {}
        pc_stack: List[CapabilityLabel] = [CapabilityLabel(IntegrityLevel.TRUSTED, PUBLIC_READERS, "pc_root")]
        plan_q_entropy = 0.0

        def _infer_label(node: ast.AST) -> CapabilityLabel:
            nonlocal plan_q_entropy
            if isinstance(node, ast.Constant):
                return CapabilityLabel(IntegrityLevel.TRUSTED, PUBLIC_READERS, "lit")
            if isinstance(node, ast.Name):
                return static_labels[node.id]
            if isinstance(node, (ast.List, ast.Tuple)):
                return CapabilityLabel.combine([_infer_label(e) for e in node.elts], "seq")
            if isinstance(node, ast.Dict):
                return CapabilityLabel.combine(
                    [_infer_label(k) for k in node.keys if k is not None] + [_infer_label(v) for v in node.values],
                    "dict",
                )
            if isinstance(node, ast.BinOp) and isinstance(node.op, ast.BitOr):
                left_lb = _infer_label(node.left)
                assert isinstance(node.right, ast.Call) and isinstance(node.right.func, ast.Name)
                op = node.right.func.id
                if op == "filter":
                    return left_lb
                extra_lbs = [_infer_label(a) for a in node.right.args] + [_infer_label(kw.value) for kw in node.right.keywords]
                if extra_lbs:
                    return CapabilityLabel.combine([left_lb] + extra_lbs, op)
                return left_lb
            if isinstance(node, ast.Call):
                if isinstance(node.func, ast.Name):
                    bn = node.func.id
                    if bn == "cap":
                        if len(node.args) != 1 or not isinstance(node.args[0], ast.Constant):
                            raise ACTPError("COMPILE_ERROR", "cap() requires a literal handle string.")
                        resolved_h = self.resolve_handle(str(node.args[0].value))
                        return self.heap.get_entry(resolved_h).label
                    if bn == "template":
                        return CapabilityLabel.combine(
                            [_infer_label(a) for a in node.args] + [_infer_label(kw.value) for kw in node.keywords],
                            "template",
                        )
                    if bn == "get":
                        return _infer_label(node.args[0])
                    if bn == "branch":
                        if len(node.args) != 3:
                            raise ACTPError("COMPILE_ERROR", "branch(cond, then_expr, else_expr) requires 3 args.")
                        cond_lb = _infer_label(node.args[0])
                        pc_stack.append(cond_lb)
                        try:
                            t_lb = _infer_label(node.args[1])
                            e_lb = _infer_label(node.args[2])
                        finally:
                            pc_stack.pop()
                        return CapabilityLabel.combine([cond_lb, t_lb, e_lb], "branch")
                    if bn == "q_extract":
                        src_lb = _infer_label(node.args[0])
                        schema_kw = [kw.value for kw in node.keywords if kw.arg == "schema"]
                        if not schema_kw or not isinstance(schema_kw[0], ast.Dict):
                            raise ACTPError("COMPILE_ERROR", "q_extract requires literal schema={...}.")
                        schema_lit = self._eval_literal_only(schema_kw[0])
                        bits = self._compute_q_schema_entropy(schema_lit)
                        plan_q_entropy += bits
                        if not (isinstance(self.max_q_entropy_per_plan, (int, float)) and not isinstance(self.max_q_entropy_per_plan, bool) and math.isfinite(self.max_q_entropy_per_plan) and plan_q_entropy <= self.max_q_entropy_per_plan):
                            raise ACTPError("Q_ENTROPY_BUDGET_EXCEEDED", f"Plan q_extract entropy ({plan_q_entropy:.1f}) exceeds {self.max_q_entropy_per_plan}.")
                        if not (isinstance(self.max_q_entropy_per_session, (int, float)) and not isinstance(self.max_q_entropy_per_session, bool) and math.isfinite(self.max_q_entropy_per_session) and (self.metrics.q_extract_entropy_bits_used + plan_q_entropy) <= self.max_q_entropy_per_session):
                            raise ACTPError("Q_ENTROPY_BUDGET_EXCEEDED", f"Session q_extract entropy cap ({self.max_q_entropy_per_session}) exceeded.")
                        return CapabilityLabel(min(src_lb.integrity, IntegrityLevel.ENDORSED), src_lb.readers, "q_extract")
                if isinstance(node.func, ast.Attribute) and isinstance(node.func.value, ast.Name):
                    tool_name = f"{node.func.value.id}.{node.func.attr}"
                    if tool_name not in self.tools:
                        raise ACTPError("UNKNOWN_TOOL", f"Tool '{tool_name}' is not registered.", suggestions=self._suggest_tools(tool_name))
                    spec = self.tools[tool_name]
                    props = spec.input_schema.get("properties", {})
                    req = set(spec.input_schema.get("required", []))
                    provided = {kw.arg for kw in node.keywords if kw.arg is not None}
                    missing = req - provided
                    if missing:
                        raise ACTPError("SCHEMA_VIOLATION", f"Tool '{tool_name}' missing required args: {sorted(missing)}")
                    if spec.input_schema.get("additionalProperties") is False:
                        extra = provided - set(props.keys())
                        if extra:
                            raise ACTPError("SCHEMA_VIOLATION", f"Tool '{tool_name}' forbids additionalProperties: {sorted(extra)}")

                    static_args: Optional[Dict[str, Any]] = {}
                    for kw in node.keywords:
                        assert kw.arg is not None
                        if isinstance(kw.value, ast.Constant):
                            if static_args is not None:
                                static_args[kw.arg] = kw.value.value
                        else:
                            static_args = None
                    has_valid_appr = self._has_valid_approval_for_tool(approval_token, tool_name, static_args)
                    arg_labels: List[CapabilityLabel] = []
                    for kw in node.keywords:
                        assert kw.arg is not None
                        lb = _infer_label(kw.value)
                        arg_labels.append(lb)
                        if isinstance(kw.value, ast.Constant):
                            validate_arg_against_schema(tool_name, kw.arg, kw.value.value, props)
                        eff_lb = CapabilityLabel.combine(pc_stack + [lb], "pc_arg")
                        if not eff_lb.allows_egress(spec.egress_principal):
                            raise ACTPError("IFC_CONFIDENTIALITY_BLOCK", f"Pre-flight blocked secret flow into '{tool_name}.{kw.arg}' (egress='{spec.egress_principal}').")
                        max_i = spec.param_max_integrity.get(
                            kw.arg, IntegrityLevel.TRUSTED if spec.risk_level == RiskLevel.HIGH_SINK else IntegrityLevel.UNTRUSTED
                        )
                        # ACTP v1.1.0: Broker-side ValueGuards can authorize ENDORSED -> HIGH_SINK at runtime
                        # iff control_plane_taint == TRUSTED and PC is TRUSTED (raw UNTRUSTED always blocked).
                        cur_pc_check = CapabilityLabel.combine(pc_stack, "pc_check")
                        guard_eligible = (
                            spec.risk_level == RiskLevel.HIGH_SINK
                            and bool(spec.value_guards)
                            and kw.arg not in spec.param_max_integrity
                            and eff_lb.integrity == IntegrityLevel.ENDORSED
                            and cur_pc_check.integrity == IntegrityLevel.TRUSTED
                            and self.control_plane_taint == IntegrityLevel.TRUSTED
                        )
                        if eff_lb.integrity > max_i and not has_valid_appr and not guard_eligible:
                            raise ACTPError("IFC_INTEGRITY_BLOCK", f"Pre-flight blocked {eff_lb.integrity.name} data into '{tool_name}.{kw.arg}' (max={max_i.name}).")
                    cur_pc = CapabilityLabel.combine(pc_stack, "pc")
                    if not cur_pc.allows_egress(spec.egress_principal):
                        raise ACTPError("IFC_CONFIDENTIALITY_BLOCK", f"Implicit PC taint blocked '{tool_name}' (egress='{spec.egress_principal}').")
                    if spec.risk_level == RiskLevel.HIGH_SINK and cur_pc.integrity > IntegrityLevel.TRUSTED and not has_valid_appr:
                        raise ACTPError("IFC_INTEGRITY_BLOCK", f"Untrusted PC taint blocked high-risk sink '{tool_name}'.")
                    if spec.risk_level == RiskLevel.HIGH_SINK and self.control_plane_taint >= IntegrityLevel.UNTRUSTED and not has_valid_appr:
                        taint_src = self.taint_audit[-1] if self.taint_audit else "untrusted_session"
                        raise ACTPError(
                            "IFC_CONTROL_PLANE_BLOCK",
                            f"Pre-flight blocked high-risk sink '{tool_name}' because control plane is tainted ({taint_src}).",
                        )
                    tool_out = CapabilityLabel(spec.output_integrity, spec.output_readers, f"tool:{tool_name}")
                    return CapabilityLabel.combine([tool_out] + arg_labels + [cur_pc], tool_name)
            return CapabilityLabel(IntegrityLevel.TRUSTED, PUBLIC_READERS, "unknown")

        for step in steps:
            lb = _infer_label(step.expr)
            if step.target is not None:
                static_labels[step.target] = lb
        return plan_q_entropy

    def _eval_literal_only(self, node: ast.AST) -> Any:
        if isinstance(node, ast.Constant):
            return node.value
        if isinstance(node, ast.List):
            return [self._eval_literal_only(e) for e in node.elts]
        if isinstance(node, ast.Dict):
            out: Dict[Any, Any] = {}
            for k, v in zip(node.keys, node.values):
                kv = self._eval_literal_only(k)
                try:
                    hash(kv)
                except TypeError as exc:
                    raise ACTPError("COMPILE_ERROR", f"Unhashable key in literal dict: {type(kv).__name__}") from exc
                out[kv] = self._eval_literal_only(v)
            return out
        raise ACTPError("COMPILE_ERROR", "Expected static literal schema.")

    def _check_row_budget(self, data: Any, op_name: str) -> None:
        if isinstance(data, list) and len(data) > self.max_rows:
            raise ACTPError("BUDGET_EXCEEDED", f"{op_name}() rows ({len(data)}) exceed N_max={self.max_rows}.")
        if isinstance(data, str) and (data.count("\n") + 1) > self.max_rows:
            raise ACTPError("BUDGET_EXCEEDED", f"{op_name}() lines exceed N_max={self.max_rows}.")

    def _call_with_timeout(
        self, fn: Callable[[], Any], op_name: str, deadline: Optional[float] = None
    ) -> Any:
        eff_timeout: Optional[float] = (
            float(self.handler_timeout_sec)
            if (isinstance(self.handler_timeout_sec, (int, float)) and not isinstance(self.handler_timeout_sec, bool) and math.isfinite(self.handler_timeout_sec) and self.handler_timeout_sec > 0)
            else None
        )
        if deadline is not None:
            remaining = deadline - time.perf_counter()
            if remaining <= 0:
                raise ACTPError("EXECUTION_TIMEOUT", f"Plan execution exceeded {self.plan_timeout_sec}s timeout.")
            eff_timeout = remaining if eff_timeout is None else min(eff_timeout, remaining)
        if eff_timeout is None:
            return fn()
        pool = concurrent.futures.ThreadPoolExecutor(max_workers=1)
        fut = pool.submit(fn)
        try:
            res = fut.result(timeout=eff_timeout)
        except concurrent.futures.TimeoutError as exc:
            fut.cancel()
            pool.shutdown(wait=False, cancel_futures=True)
            if deadline is not None and time.perf_counter() >= deadline:
                raise ACTPError("EXECUTION_TIMEOUT", f"Plan execution exceeded {self.plan_timeout_sec}s timeout.") from exc
            raise ACTPError("HANDLER_TIMEOUT", f"Operation '{op_name}' timed out after {self.handler_timeout_sec}s.") from exc
        else:
            pool.shutdown(wait=False)
            if deadline is not None and time.perf_counter() > deadline:
                raise ACTPError("EXECUTION_TIMEOUT", f"Plan execution exceeded {self.plan_timeout_sec}s timeout.")
            return res

    def _call_handler_with_timeout(
        self,
        spec: ToolSpec,
        args: Dict[str, Any],
        deadline: Optional[float] = None,
        redact_errors: bool = False,
    ) -> Any:
        try:
            return self._call_with_timeout(lambda: spec.handler(args), spec.name, deadline=deadline)
        except ACTPError as exc:
            if redact_errors and exc.code not in {"EXECUTION_TIMEOUT", "HANDLER_TIMEOUT"}:
                raise ACTPError(
                    "IFC_REDACTED_RUNTIME_ERROR",
                    f"Tool '{spec.name}' failed inside restricted confidentiality context (details redacted).",
                ) from exc
            raise

    def run(
        self,
        plan: str,
        approval_token: Optional[str] = None,
        allow_raw_untrusted_return: bool = False,
        rollback_on_error: bool = False,
        idempotency_scope: Optional[str] = None,
    ) -> Dict[str, Any]:
        with self._metrics_lock:
            self.metrics.plans_compiled += 1
        eff_plan_timeout = self.plan_timeout_sec if (isinstance(self.plan_timeout_sec, (int, float)) and not isinstance(self.plan_timeout_sec, bool) and math.isfinite(self.plan_timeout_sec) and self.plan_timeout_sec > 0) else 0.0
        deadline = time.perf_counter() + eff_plan_timeout
        regex_budget = [self.max_regex_scan_chars]

        def _check_deadline() -> None:
            if not (time.perf_counter() <= deadline):
                raise ACTPError("EXECUTION_TIMEOUT", f"Plan execution exceeded {self.plan_timeout_sec}s timeout.")

        try:
            steps = self.compiler.compile(plan)
            self._preflight_verify(steps, approval_token)
        except ACTPError as exc:
            with self._metrics_lock:
                self.metrics.preflight_rejects += 1
            out: Dict[str, Any] = {
                "ok": False, "stage": "preflight", "code": exc.code, "error": exc.message, "side_effects": 0
            }
            if exc.suggestions:
                out["suggestions"] = exc.suggestions
            return out

        env: Dict[str, CASEntry] = {}
        rt_pc_stack: List[CapabilityLabel] = [CapabilityLabel(IntegrityLevel.TRUSTED, PUBLIC_READERS, "rt_pc_root")]
        restricted_pc_flag = [False]
        executed_writes: List[Tuple[ToolSpec, Dict[str, Any], Any]] = []
        completed_caps: Dict[str, str] = {}

        def _eval_node(node: ast.AST) -> Tuple[Any, CapabilityLabel, Optional[CASEntry]]:
            _check_deadline()
            if isinstance(node, ast.Constant):
                return node.value, CapabilityLabel(IntegrityLevel.TRUSTED, PUBLIC_READERS, "lit"), None
            if isinstance(node, ast.Name):
                e = env[node.id]
                if not e.label.allows_egress(self.caller_principal):
                    restricted_pc_flag[0] = True
                return self.heap.read_value(e.handle), e.label, e
            if isinstance(node, (ast.List, ast.Tuple)):
                vals, lbs = [], []
                for elt in node.elts:
                    v, lb, _ = _eval_node(elt)
                    vals.append(v); lbs.append(lb)
                return (vals if isinstance(node, ast.List) else tuple(vals)), CapabilityLabel.combine(lbs, "seq"), None
            if isinstance(node, ast.Dict):
                out_d, lbs = {}, []
                for k_n, v_n in zip(node.keys, node.values):
                    kv, klb, _ = _eval_node(k_n)
                    vv, vlb, _ = _eval_node(v_n)
                    try:
                        out_d[kv] = vv
                    except TypeError as exc:
                        raise ACTPError("TYPE_ERROR", f"Unhashable dict key type: {type(kv).__name__}.") from exc
                    lbs.extend([klb, vlb])
                return out_d, CapabilityLabel.combine(lbs, "dict"), None
            if isinstance(node, ast.BinOp) and isinstance(node.op, ast.BitOr):
                data, lb, _ = _eval_node(node.left)
                assert isinstance(node.right, ast.Call) and isinstance(node.right.func, ast.Name)
                op = node.right.func.id
                self._check_row_budget(data, op)
                if op == "filter":
                    pred = node.right.args[0]
                    if isinstance(data, list):
                        res = []
                        for row in data:
                            _check_deadline()
                            if _eval_predicate(pred, row, regex_budget):
                                res.append(row)
                    elif isinstance(data, str):
                        res_lines = []
                        for ln in data.splitlines():
                            _check_deadline()
                            if _eval_predicate(pred, ln, regex_budget):
                                res_lines.append(ln)
                        res = "\n".join(res_lines)
                    else:
                        raise ACTPError("PIPE_ERROR", f"filter unsupported on {type(data).__name__}")
                    return res, lb, None
                if op == "select":
                    fields: List[str] = []
                    arg_lbs: List[CapabilityLabel] = [lb]
                    for a in node.right.args:
                        av, alb, _ = _eval_node(a)
                        fields.append(str(av))
                        arg_lbs.append(alb)
                    if isinstance(data, list):
                        res = []
                        for idx_s, r in enumerate(data):
                            if idx_s % 512 == 0:
                                _check_deadline()
                            res.append({f: r.get(f) for f in fields} if isinstance(r, dict) else r)
                    elif isinstance(data, dict):
                        res = {f: data.get(f) for f in fields}
                    else:
                        raise ACTPError("PIPE_ERROR", "select requires table/object")
                    return res, CapabilityLabel.combine(arg_lbs, "select"), None
                if op == "sort":
                    if not isinstance(data, list):
                        raise ACTPError("PIPE_ERROR", f"sort() requires a list, got {type(data).__name__}.")
                    fld_v, fld_lb, _ = _eval_node(node.right.args[0])
                    fld = str(fld_v)
                    arg_lbs = [lb, fld_lb]
                    desc = False
                    for kw in node.right.keywords:
                        kv_v, kv_lb, _ = _eval_node(kw.value)
                        arg_lbs.append(kv_lb)
                        if kw.arg == "desc":
                            desc = bool(kv_v)
                    return sorted(
                        data,
                        key=lambda r: _total_sort_key(r.get(fld) if isinstance(r, dict) else r),
                        reverse=desc,
                    ), CapabilityLabel.combine(arg_lbs, "sort"), None
                if op == "group_count":
                    if not isinstance(data, list):
                        raise ACTPError("PIPE_ERROR", f"group_count() requires a list, got {type(data).__name__}.")
                    fld_v, fld_lb, _ = _eval_node(node.right.args[0])
                    fld = str(fld_v)
                    counts: Dict[str, int] = {}
                    for idx_g, r in enumerate(data):
                        if idx_g % 512 == 0:
                            _check_deadline()
                        k = str(r.get(fld) if isinstance(r, dict) else r)
                        counts[k] = counts.get(k, 0) + 1
                    return dict(sorted(counts.items(), key=lambda kv: kv[1], reverse=True)), CapabilityLabel.combine([lb, fld_lb], "group_count"), None
                if op == "join":
                    if not isinstance(data, list):
                        raise ACTPError("PIPE_ERROR", f"join() left input requires a list, got {type(data).__name__}.")
                    other_data, other_lb, _ = _eval_node(node.right.args[0])
                    if not isinstance(other_data, list):
                        raise ACTPError("PIPE_ERROR", f"join() right input requires a list, got {type(other_data).__name__}.")
                    self._check_row_budget(other_data, "join_rhs")
                    on_v, on_lb, _ = _eval_node([kw.value for kw in node.right.keywords if kw.arg == "on"][0])
                    on_key = str(on_v)
                    def _canon_join_key(val: Any) -> Any:
                        if isinstance(val, bool):
                            return ("bool", val)
                        if isinstance(val, (dict, list)):
                            return ("json", json.dumps(val, sort_keys=True))
                        return ("val", val)
                    idx_map: Dict[Any, List[Dict[str, Any]]] = {}
                    for r in other_data:
                        if isinstance(r, dict):
                            jk = _canon_join_key(r.get(on_key))
                            idx_map.setdefault(jk, []).append(r)
                    joined: List[Dict[str, Any]] = []
                    for idx_j, left_r in enumerate(data):
                        if idx_j % 512 == 0:
                            _check_deadline()
                        if isinstance(left_r, dict):
                            lk = _canon_join_key(left_r.get(on_key))
                            for right_r in idx_map.get(lk, []):
                                joined.append({**left_r, **right_r})
                                if len(joined) > self.max_join_rows:
                                    raise ACTPError("BUDGET_EXCEEDED", f"join() exceeded J_max={self.max_join_rows} rows.")
                    return joined, CapabilityLabel.combine([lb, other_lb, on_lb], "join"), None
                if op == "slice":
                    if not isinstance(data, (list, str)):
                        raise ACTPError("PIPE_ERROR", f"slice() requires a list or string, got {type(data).__name__}.")
                    s_v, s_lb, _ = _eval_node(node.right.args[0])
                    arg_lbs = [lb, s_lb]
                    if len(node.right.args) > 1:
                        e_v, e_lb, _ = _eval_node(node.right.args[1])
                        arg_lbs.append(e_lb)
                    else:
                        e_v = None
                    if isinstance(s_v, bool) or isinstance(e_v, bool):
                        raise ACTPError("PIPE_ERROR", "slice() bounds must be integers, not bool.")
                    try:
                        start = int(s_v)
                        end = int(e_v) if e_v is not None else None
                    except (ValueError, TypeError) as exc:
                        raise ACTPError("PIPE_ERROR", "slice() bounds must be integers.") from exc
                    return data[start:end], CapabilityLabel.combine(arg_lbs, "slice"), None
                if op == "lines":
                    s_v, s_lb, _ = _eval_node(node.right.args[0])
                    arg_lbs = [lb, s_lb]
                    if len(node.right.args) > 1:
                        e_v, e_lb, _ = _eval_node(node.right.args[1])
                        arg_lbs.append(e_lb)
                    else:
                        e_v = None
                    if isinstance(s_v, bool) or isinstance(e_v, bool):
                        raise ACTPError("PIPE_ERROR", "lines() bounds must be integers, not bool.")
                    try:
                        start = int(s_v)
                        end = int(e_v) if e_v is not None else None
                    except (ValueError, TypeError) as exc:
                        raise ACTPError("PIPE_ERROR", "lines() bounds must be integers.") from exc
                    return "\n".join(str(data).splitlines()[start:end]), CapabilityLabel.combine(arg_lbs, "lines"), None
                if op == "count":
                    if not isinstance(data, (list, dict, str)):
                        raise ACTPError("PIPE_ERROR", f"count() requires a list, dict, or string, got {type(data).__name__}.")
                    return (len(data.splitlines()) if isinstance(data, str) else len(data)), lb, None
                raise ACTPError("PIPE_ERROR", f"Unknown pipe op '{op}'")

            if isinstance(node, ast.Call):
                if isinstance(node.func, ast.Name):
                    bn = node.func.id
                    if bn == "cap":
                        h_val, h_lb, _ = _eval_node(node.args[0])
                        h = self.resolve_handle(str(h_val))
                        e = self.heap.get_entry(h)
                        comb_cap_lb = CapabilityLabel.combine([h_lb, e.label], "cap")
                        if not comb_cap_lb.allows_egress(self.caller_principal):
                            restricted_pc_flag[0] = True
                        return self.heap.read_value(h), comb_cap_lb, e
                    if bn == "template":
                        fmt_val, fmt_lb, _ = _eval_node(node.args[0])
                        fmt = str(fmt_val)
                        kv_vals: Dict[str, Any] = {}
                        lbs: List[CapabilityLabel] = [fmt_lb]
                        for kw in node.keywords:
                            assert kw.arg is not None
                            v, lb, _ = _eval_node(kw.value)
                            kv_vals[kw.arg] = v; lbs.append(lb)
                        return safe_template_render(fmt, kv_vals), CapabilityLabel.combine(lbs, "template"), None
                    if bn == "get":
                        target_val, target_lb, _ = _eval_node(node.args[0])
                        key_name = str(node.args[1].value)
                        if not isinstance(target_val, dict):
                            raise ACTPError("TYPE_ERROR", "get(obj, 'key') expects a JSON object (dict).")
                        if key_name not in target_val:
                            raise ACTPError("KEY_ERROR", f"Key '{key_name}' not found in object.")
                        return target_val[key_name], target_lb, None
                    if bn == "branch":
                        c_val, c_lb, _ = _eval_node(node.args[0])
                        chosen = node.args[1] if bool(c_val) else node.args[2]
                        rt_pc_stack.append(c_lb)
                        if not c_lb.allows_egress(self.caller_principal):
                            restricted_pc_flag[0] = True
                        try:
                            r_val, r_lb, _ = _eval_node(chosen)
                        finally:
                            rt_pc_stack.pop()
                        return r_val, CapabilityLabel.combine([c_lb, r_lb], "branch"), None
                    if bn == "q_extract":
                        src_val, src_lb, _ = _eval_node(node.args[0])
                        schema = self._eval_literal_only([kw.value for kw in node.keywords if kw.arg == "schema"][0])
                        bits = self._compute_q_schema_entropy(schema)
                        # Atomic pre-call quota reservation prevents concurrent plans from over-invoking Q-LLM
                        with self._metrics_lock:
                            if not (isinstance(self.max_q_entropy_per_session, (int, float)) and not isinstance(self.max_q_entropy_per_session, bool) and math.isfinite(self.max_q_entropy_per_session) and (self.metrics.q_extract_entropy_bits_used + bits) <= self.max_q_entropy_per_session):
                                raise ACTPError("Q_ENTROPY_BUDGET_EXCEEDED", "Concurrent session q_extract entropy cap exceeded.")
                            self.metrics.q_extract_entropy_bits_used += bits
                            self.metrics.q_extract_calls += 1
                        rt_pc_q = CapabilityLabel.combine(rt_pc_stack, "rt_pc_q")
                        q_is_restricted = (not src_lb.allows_egress(self.caller_principal)) or (not rt_pc_q.allows_egress(self.caller_principal))
                        try:
                            extracted = self._call_with_timeout(
                                lambda: self._q_llm(src_val, schema), "q_extract", deadline=deadline
                            )
                        except Exception as q_exc:
                            is_timeout = isinstance(q_exc, ACTPError) and q_exc.code in {"EXECUTION_TIMEOUT", "HANDLER_TIMEOUT"}
                            if not is_timeout:
                                with self._metrics_lock:
                                    self.metrics.q_extract_entropy_bits_used = max(
                                        0.0, self.metrics.q_extract_entropy_bits_used - bits
                                    )
                            if q_is_restricted and isinstance(q_exc, ACTPError) and not is_timeout:
                                raise ACTPError(
                                    "IFC_REDACTED_RUNTIME_ERROR",
                                    "q_extract failed inside restricted confidentiality context (details redacted).",
                                ) from q_exc
                            raise
                        self._validate_q_extract_output(extracted, schema)
                        with self._metrics_lock:
                            self.metrics.q_extract_input_tokens += estimate_tokens(src_val) + estimate_tokens(schema) + 60
                            self.metrics.q_extract_output_tokens += estimate_tokens(extracted)
                        new_lb = CapabilityLabel(
                            integrity=min(src_lb.integrity, IntegrityLevel.ENDORSED),
                            readers=src_lb.readers,
                            provenance=hashlib.sha256(f"q_extract|{src_lb.provenance}".encode()).hexdigest()[:16],
                        )
                        return extracted, new_lb, None

                if isinstance(node.func, ast.Attribute) and isinstance(node.func.value, ast.Name):
                    tool_name = f"{node.func.value.id}.{node.func.attr}"
                    spec = self.tools[tool_name]
                    resolved_args: Dict[str, Any] = {}
                    arg_labels_map: Dict[str, CapabilityLabel] = {}
                    input_cids_kv: List[Tuple[str, str]] = []

                    # Phase A: Resolve ALL arguments FIRST (fixes multi-argument approval HMAC bug!)
                    for kw in node.keywords:
                        assert kw.arg is not None
                        val, lb, ent = _eval_node(kw.value)
                        resolved_args[kw.arg] = val
                        arg_labels_map[kw.arg] = lb
                        val_cid = ent.cid if ent else hashlib.sha256(json.dumps(val, sort_keys=True).encode()).hexdigest()[:16]
                        input_cids_kv.append((kw.arg, val_cid))

                    # Phase B: Complete schema validation on full resolved_args
                    validate_object_against_schema(tool_name, resolved_args, spec.input_schema)

                    # Phase C: Complete IFC check + ValueGuard verification + single atomic approval consumption
                    needs_approval_reason: Optional[Tuple[str, str]] = None
                    rt_pc = CapabilityLabel.combine(rt_pc_stack, "rt_pc")
                    if not rt_pc.allows_egress(spec.egress_principal):
                        raise ACTPError("IFC_CONFIDENTIALITY_BLOCK", f"Runtime PC taint blocked '{tool_name}' (egress='{spec.egress_principal}').")

                    # Evaluate broker-side Declarative Linear Value Guards (defense-in-depth on every call)
                    guards_passed = False
                    if spec.value_guards:
                        self._evaluate_value_guards(spec, resolved_args)
                        guards_passed = True

                    if spec.risk_level == RiskLevel.HIGH_SINK and rt_pc.integrity > IntegrityLevel.TRUSTED:
                        needs_approval_reason = ("IFC_INTEGRITY_BLOCK", f"Runtime untrusted PC blocked high-risk sink '{tool_name}'.")
                    for arg_k, lb in arg_labels_map.items():
                        eff_rt_lb = CapabilityLabel.combine([rt_pc, lb], "rt_pc_arg")
                        if not eff_rt_lb.allows_egress(spec.egress_principal):
                            raise ACTPError("IFC_CONFIDENTIALITY_BLOCK", f"Blocked secret egress to '{tool_name}.{arg_k}' (egress='{spec.egress_principal}').")
                        max_i = spec.param_max_integrity.get(
                            arg_k, IntegrityLevel.TRUSTED if spec.risk_level == RiskLevel.HIGH_SINK else IntegrityLevel.UNTRUSTED
                        )
                        guard_authorized = (
                            guards_passed
                            and spec.risk_level == RiskLevel.HIGH_SINK
                            and arg_k not in spec.param_max_integrity
                            and eff_rt_lb.integrity == IntegrityLevel.ENDORSED
                            and rt_pc.integrity == IntegrityLevel.TRUSTED
                            and self.control_plane_taint == IntegrityLevel.TRUSTED
                        )
                        if eff_rt_lb.integrity > max_i and not guard_authorized:
                            needs_approval_reason = ("IFC_INTEGRITY_BLOCK", f"Blocked {eff_rt_lb.integrity.name} arg into '{tool_name}.{arg_k}' without valid approval.")

                    if spec.risk_level == RiskLevel.HIGH_SINK and self.control_plane_taint >= IntegrityLevel.UNTRUSTED:
                        taint_src = self.taint_audit[-1] if self.taint_audit else "untrusted_session"
                        needs_approval_reason = (
                            "IFC_CONTROL_PLANE_BLOCK",
                            f"Control plane tainted ({taint_src}). High-risk sink '{tool_name}' requires single-use HMAC approval.",
                        )

                    if needs_approval_reason is not None:
                        if not self._consume_approval(approval_token, tool_name, resolved_args):
                            raise ACTPError(needs_approval_reason[0], needs_approval_reason[1])

                    # Phase D: Atomic per-key idempotency lock + Saga registration BEFORE CAS put()!
                    scope_tag = idempotency_scope or "default"
                    canon_args_sig = "|".join(f"{k}={c}" for k, c in sorted(input_cids_kv))
                    idem_key = hashlib.sha256(f"{self.session_id}|{scope_tag}|{tool_name}|{canon_args_sig}".encode()).hexdigest()[:32]
                    tool_out_base = CapabilityLabel(spec.output_integrity, spec.output_readers, f"tool:{tool_name}")
                    is_restricted_ctx = (
                        (not tool_out_base.allows_egress(self.caller_principal))
                        or (not rt_pc.allows_egress(self.caller_principal))
                        or any(not lb.allows_egress(self.caller_principal) for lb in arg_labels_map.values())
                    )
                    if is_restricted_ctx:
                        restricted_pc_flag[0] = True
                    eff_idem_ttl = self.idempotency_ttl_sec if (isinstance(self.idempotency_ttl_sec, (int, float)) and not isinstance(self.idempotency_ttl_sec, bool) and math.isfinite(self.idempotency_ttl_sec) and self.idempotency_ttl_sec > 0) else 0.0
                    if spec.risk_level >= RiskLevel.LOW_WRITE:
                        with self._acquire_idem_lock(idem_key):
                            now_ts = time.time()
                            cached_entry: Optional[CASEntry] = None
                            with self._idem_guard_lock:
                                cached_pair = self._idempotency_journal.get(idem_key)
                                if cached_pair is not None and (now_ts <= cached_pair[1]):
                                    cached_entry = cached_pair[0]
                                    self._idempotency_journal.move_to_end(idem_key)
                            if cached_entry is not None:
                                try:
                                    cached_val = self.heap.read_value(cached_entry.handle)
                                    eff_cached_lb = CapabilityLabel.combine(
                                        [cached_entry.label, rt_pc] + list(arg_labels_map.values()),
                                        tool_name,
                                    )
                                    return cached_val, eff_cached_lb, None
                                except ACTPError:
                                    with self._idem_guard_lock:
                                        self._idempotency_journal.pop(idem_key, None)
                            res_val = self._call_handler_with_timeout(
                                spec, resolved_args, deadline=deadline, redact_errors=is_restricted_ctx
                            )
                            executed_writes.append((spec, resolved_args, res_val))
                            self._check_row_budget(res_val, tool_name)
                            out_lb = CapabilityLabel.combine(
                                [tool_out_base, rt_pc] + list(arg_labels_map.values()),
                                tool_name,
                            )
                            entry = self.heap.put(res_val, label=out_lb, source=tool_name)
                            if eff_idem_ttl > 0.0:
                                with self._idem_guard_lock:
                                    self._idempotency_journal[idem_key] = (entry, now_ts + eff_idem_ttl)
                                    while len(self._idempotency_journal) > self.max_idempotency_entries:
                                        self._idempotency_journal.popitem(last=False)
                            return res_val, out_lb, entry
                    else:
                        res_val = self._call_handler_with_timeout(
                            spec, resolved_args, deadline=deadline, redact_errors=is_restricted_ctx
                        )
                        self._check_row_budget(res_val, tool_name)
                        out_lb = CapabilityLabel.combine(
                            [tool_out_base, rt_pc] + list(arg_labels_map.values()),
                            tool_name,
                        )
                        entry = self.heap.put(res_val, label=out_lb, source=tool_name)
                        return res_val, out_lb, entry

            raise ACTPError("RUNTIME_ERROR", f"Unhandled AST node {type(node).__name__}")

        final_entry: Optional[CASEntry] = None
        final_val: Any = None
        for idx, step in enumerate(steps):
            try:
                val, lb, existing = _eval_node(step.expr)
                self._check_row_budget(val, step.target or "return")
                entry = existing if existing is not None else self.heap.put(val, label=lb, source=step.target or "return")
                if step.target is not None:
                    env[step.target] = entry
                    completed_caps[step.target] = entry.handle
                if step.is_return:
                    final_entry = entry
                    final_val = val
            except Exception as exc:
                code = exc.code if isinstance(exc, ACTPError) else type(exc).__name__
                rolled_back: List[str] = []
                rollback_errors: List[str] = []
                if rollback_on_error:
                    for w_spec, w_args, w_res in reversed(executed_writes):
                        if w_spec.compensate is not None:
                            try:
                                w_spec.compensate(w_args, w_res)
                                rolled_back.append(w_spec.name)
                            except Exception as comp_exc:
                                rollback_errors.append(f"{w_spec.name}:{type(comp_exc).__name__}")
                if restricted_pc_flag[0]:
                    res_redacted: Dict[str, Any] = {
                        "ok": False,
                        "stage": "runtime",
                        "code": "IFC_REDACTED_RUNTIME_ERROR",
                        "error": "Execution halted inside restricted confidentiality branch (details redacted).",
                        "rolled_back": rolled_back,
                    }
                    if rollback_errors:
                        res_redacted["rollback_errors"] = rollback_errors
                    return res_redacted
                safe_error = exc.message if isinstance(exc, ACTPError) else f"Runtime {type(exc).__name__} in step {idx} (details redacted)."
                res_err: Dict[str, Any] = {
                    "ok": False,
                    "stage": "runtime",
                    "failed_step_index": idx,
                    "code": code,
                    "error": safe_error,
                    "completed_caps": completed_caps,
                    "rolled_back": rolled_back,
                    "recoverable": True,
                }
                if rollback_errors:
                    res_err["rollback_errors"] = rollback_errors
                return res_err

        if final_entry is None:
            safe_caps = {
                k: h for k, h in completed_caps.items()
                if k in env and env[k].label.allows_egress(self.caller_principal)
            }
            return {"ok": True, "completed_caps": safe_caps}

        # CRITICAL FIX: Enforce confidentiality `readers` at the terminal broker output boundary!
        if not final_entry.label.allows_egress(self.caller_principal):
            return {
                "ok": False,
                "stage": "runtime",
                "code": "IFC_TERMINAL_CONFIDENTIALITY_BLOCK",
                "error": f"Caller '{self.caller_principal}' not in authorized readers {sorted(final_entry.label.readers)}.",
            }

        try:
            reg_alias = self._bind_register_for_response(final_entry.handle)
        except ACTPError as exc:
            return {"ok": False, "stage": "runtime", "code": exc.code, "error": exc.message}

        if final_entry.label.integrity >= IntegrityLevel.UNTRUSTED:
            if allow_raw_untrusted_return:
                self.control_plane_taint = IntegrityLevel.UNTRUSTED
                self.taint_audit.append(f"{final_entry.handle} ({final_entry.source})")
                toks = estimate_tokens(final_val)
                out_raw: Dict[str, Any] = {
                    "ok": True, "cap": final_entry.handle, "mode": "raw_tainted_return",
                    "control_plane_taint": self.control_plane_taint.name,
                    "val": final_val if toks <= self.inline_cap_tokens else str(final_val)[:500],
                }
                if reg_alias is not None:
                    out_raw["reg"] = reg_alias
                return out_raw
            fp = self.heap.fingerprint(final_entry)
            if reg_alias is not None:
                fp["reg"] = reg_alias
            out_ref_u: Dict[str, Any] = {"ok": True, "mode": "ref", "fp": fp}
            if reg_alias is not None:
                out_ref_u["reg"] = reg_alias
            return out_ref_u

        toks = estimate_tokens(final_val)
        if toks <= self.inline_cap_tokens:
            out_ok: Dict[str, Any] = {"ok": True, "cap": final_entry.handle, "val": final_val}
            if reg_alias is not None:
                out_ok["reg"] = reg_alias
            return out_ok
        fp_t = self.heap.fingerprint(final_entry)
        if reg_alias is not None:
            fp_t["reg"] = reg_alias
        out_ref_t: Dict[str, Any] = {"ok": True, "mode": "ref", "fp": fp_t}
        if reg_alias is not None:
            out_ref_t["reg"] = reg_alias
        return out_ref_t
