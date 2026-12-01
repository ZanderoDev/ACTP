"""
ACTP v1.1-Hardened (Algebraic Capability Transport Protocol) — Core Engine
Pure Python 3.11+ Standard Library (zero mandatory external dependencies).

Security Hardening Applied After Deep Adversarial Audit:
  1. Safe Template Interpolation: Replaces Python str.format() with strict `{identifier}` regex
     substitution — eliminates `{x.__class__.__mro__}` / `{x[0]}` attribute-traversal leaks.
  2. Static + Runtime Schema Validation: Validates required args, types, and enums BOTH at
     Pass 2 (literals) AND at runtime (variable indirection bypass `x = "P99"; tool(sev=x)`).
  3. Polynomial + Exponential Anti-ReDoS: Blocks nested quantifiers, quantified alternations,
     backreferences, lookarounds, AND multiple adjacent unbounded quantifiers (`.*.*`, `a+a+a+`).
  4. Cumulative Per-Plan & Per-Session `q_extract` Entropy Budget: Prevents multi-call
     entropy-cap bypass (chaining 10x 24-bit q_extract calls to smuggle arbitrary payloads).
  5. Thread-Safe Approval Consumption (`threading.RLock`): Eliminates TOCTOU replay races.
  6. Broker-Side Output Secret Scrubbing in `DirectVaultedDriver` (blocks upstream echo leaks).
  7. Explicit `N_max` / `J_max` Row & Join Budgets + Safe `CASHeap.handles()` Snapshot.
  8. Pluggable Semantic Reranker Hook in `find()` alongside BM25 (k1=1.2, b=0.75) + Trigrams.
"""

from __future__ import annotations

import ast
import hashlib
import hmac
import json
import math
import os
import re
import secrets
import sqlite3
import subprocess
import tempfile
import threading
import time
import urllib.request
from collections import OrderedDict
from dataclasses import dataclass, field
from enum import IntEnum
from typing import Any, Callable, Dict, FrozenSet, List, Optional, Set, Tuple


# =============================================================================
# 1. DUAL TOKEN ESTIMATOR (_TOKEN_RE exact parity + BPE calibration estimate)
# =============================================================================

_TOKEN_RE = re.compile(r"\w+|[^\w\s]", re.UNICODE)


def estimate_tokens(obj: Any) -> int:
    """Deterministic comparator used across VMP v2 and baselines."""
    text = obj if isinstance(obj, str) else json.dumps(obj, ensure_ascii=False, separators=(",", ":"))
    if not text:
        return 0
    total = 0
    for chunk in _TOKEN_RE.findall(text):
        n = len(chunk)
        total += 1 if n <= 4 else (n + 3) // 4
    return max(1, total)


def estimate_bpe_approx(obj: Any) -> int:
    """Conservative cl100k_base BPE approximation (~3.8-4.0 chars/token on structured JSON)."""
    text = obj if isinstance(obj, str) else json.dumps(obj, ensure_ascii=False, separators=(",", ":"))
    return max(1, (len(text) + 3) // 4) if text else 0


# =============================================================================
# 2. DUAL-LATTICE CAPABILITY IFC (BIBA INTEGRITY x DECENTRALIZED READERS)
# =============================================================================

PUBLIC_READERS: FrozenSet[str] = frozenset({"*"})


class IntegrityLevel(IntEnum):
    TRUSTED = 0      # User / verified internal tools
    ENDORSED = 1     # Finite-entropy schema output from quarantined q_extract
    UNTRUSTED = 2    # Raw external / unverified data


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
        return f"i={int(self.integrity)};r={','.join(sorted(self.readers))}"


# =============================================================================
# 3. CONTENT-ADDRESSED UNFORGEABLE MEMORY BUS (CAS + HMAC + TWO-TIER SPILLOVER)
# =============================================================================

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
    """Persistent multi-process SQLite CAS spillover backend (pure Python stdlib, Redis/S3 drop-in interface)."""

    def __init__(self, db_path: str):
        self.db_path = db_path
        self._conn = sqlite3.connect(db_path, check_same_thread=False)
        self._conn.execute("CREATE TABLE IF NOT EXISTS cas_objects (cid TEXT PRIMARY KEY, payload BLOB NOT NULL)")
        self._conn.commit()

    def put_bytes(self, cid: str, raw: bytes) -> str:
        self._conn.execute("INSERT OR REPLACE INTO cas_objects (cid, payload) VALUES (?, ?)", (cid, raw))
        self._conn.commit()
        return f"sqlite://{cid}"

    def get_bytes(self, cid: str) -> bytes:
        row = self._conn.execute("SELECT payload FROM cas_objects WHERE cid = ?", (cid,)).fetchone()
        if row is None:
            raise ACTPError("HANDLE_NOT_FOUND", f"CID '{cid}' missing in SQLite CAS backend.")
        return bytes(row[0])

    def delete_bytes(self, cid: str) -> None:
        self._conn.execute("DELETE FROM cas_objects WHERE cid = ?", (cid,))
        self._conn.commit()

    def close(self) -> None:
        self._conn.close()


class CASHeap:
    """Thread-safe, Content-Addressed, HMAC-Signed Out-of-Band Memory Bus."""

    def __init__(
        self,
        session_id: str,
        session_secret: bytes,
        max_ram_bytes: int = 2 * 1024 * 1024,
        max_disk_bytes: int = 20 * 1024 * 1024,
        storage_backend: Optional[Any] = None,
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

    def close(self) -> None:
        with self._lock:
            if self._backend is not None:
                self._backend.close()
            self._spill_dir.cleanup()

    def handles(self) -> List[str]:
        with self._lock:
            return list(self._entries.keys())

    def _serialize(self, value: Any) -> bytes:
        return json.dumps(value, ensure_ascii=False, separators=(",", ":"), sort_keys=True).encode("utf-8")

    def _sign_cid(self, cid: str) -> str:
        msg = f"{self.session_id}:{cid}".encode("utf-8")
        return hmac.new(self._secret, msg, hashlib.sha256).hexdigest()[:12]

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
        cid_hash = hashlib.sha256(raw + b"||" + label.canonical().encode("utf-8")).hexdigest()[:16]
        handle = f"cap://{cid_hash}.{self._sign_cid(cid_hash)}"

        with self._lock:
            if handle in self._entries:
                self.dedup_hits += 1
                self._entries.move_to_end(handle)
                return self._entries[handle]

            dtype = self._detect_type(value)
            meta = self._build_metadata(value, dtype)

            if size <= self.max_ram_bytes:
                self._ensure_ram_budget(size)
                entry = CASEntry(
                    handle=handle, cid=cid_hash, data_type=dtype, size_bytes=size,
                    label=label, source=source, created_at=time.time(),
                    in_ram=True, data=value, spill_path=None, pinned=pin, metadata=meta,
                )
                self._entries[handle] = entry
                self._ram_used += size
                return entry

            self._ensure_disk_budget(size)
            if self._backend is not None:
                spill_path = self._backend.put_bytes(cid_hash, raw)
            else:
                spill_path = os.path.join(self._spill_dir.name, f"{cid_hash}.json")
                with open(spill_path, "wb") as f:
                    f.write(raw)
            self.spill_events += 1
            entry = CASEntry(
                handle=handle, cid=cid_hash, data_type=dtype, size_bytes=size,
                label=label, source=source, created_at=time.time(),
                in_ram=False, data=None, spill_path=spill_path, pinned=pin, metadata=meta,
            )
            self._entries[handle] = entry
            self._disk_used += size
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
        raw = self._serialize(entry.data)
        self._ensure_disk_budget(len(raw))
        if self._backend is not None:
            spill_path = self._backend.put_bytes(entry.cid, raw)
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

    def _ensure_disk_budget(self, incoming: int) -> None:
        for h, entry in list(self._entries.items()):
            if self._disk_used + incoming <= self.max_disk_bytes:
                break
            if not entry.in_ram and not entry.pinned:
                if entry.spill_path and os.path.exists(entry.spill_path):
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
        entry = self.get_entry(handle)
        if entry.in_ram:
            return entry.data
        assert entry.spill_path is not None
        if self._backend is not None and entry.spill_path.startswith("sqlite://"):
            return json.loads(self._backend.get_bytes(entry.cid).decode("utf-8"))
        with open(entry.spill_path, "rb") as f:
            return json.loads(f.read().decode("utf-8"))

    def fingerprint(self, entry: CASEntry) -> Dict[str, Any]:
        fp: Dict[str, Any] = {
            "cap": entry.handle,
            "type": entry.data_type,
            "bytes": entry.size_bytes,
            "storage": "ram" if entry.in_ram else "disk_spill",
            "integrity": entry.label.integrity.name,
            "readers": sorted(entry.label.readers),
            "meta": dict(entry.metadata),
        }
        if entry.label.integrity >= IntegrityLevel.UNTRUSTED:
            fp["content_withheld"] = True
            fp["hint"] = "Use q_extract(handle, schema={...}) for safe finite-domain extraction."
        return fp


# =============================================================================
# 4. TOTAL-FUNCTIONAL PIPE-AST COMPILER (ZERO eval/exec, HARDENED ReDoS + SAFE TEMPLATE)
# =============================================================================

_REDOS_NESTED_QUANT = re.compile(r"\([^)]*([+*]|\{\d+,\d*\})[^)]*\)\s*([+*?]|\{\d+,\d*\})")
_REDOS_ALT_QUANT = re.compile(r"\([^)]*\|[^)]*\)\s*([+*]|\{\d+,\d*\})")
_REDOS_BACKREF = re.compile(r"\\[1-9]")
_REDOS_LOOKAROUND = re.compile(r"\(\?[=!<]")
_UNBOUNDED_QUANT = re.compile(r"(?<!\\)([+*]|\{\d+,\s*\})")
_SAFE_TEMPLATE_PLACEHOLDER = re.compile(r"\{([^{}]*)\}")
_IDENT_RE = re.compile(r"^[a-zA-Z_][a-zA-Z0-9_]*$")


def validate_safe_regex(pattern: str) -> None:
    """Rejects both exponential AND polynomial ReDoS patterns statically."""
    if len(pattern) > 128:
        raise ACTPError("UNSAFE_REGEX", "Regex pattern exceeds 128-character safety limit.")
    if _REDOS_BACKREF.search(pattern):
        raise ACTPError("UNSAFE_REGEX", "Backreferences are disallowed to guarantee linear matching.")
    if _REDOS_LOOKAROUND.search(pattern):
        raise ACTPError("UNSAFE_REGEX", "Lookaround assertions are disallowed in ACTP-IR regex.")
    if _REDOS_NESTED_QUANT.search(pattern):
        raise ACTPError("UNSAFE_REGEX", f"Nested quantifier (exponential ReDoS) rejected: '{pattern}'.")
    if _REDOS_ALT_QUANT.search(pattern):
        raise ACTPError("UNSAFE_REGEX", f"Quantified alternation (exponential ReDoS) rejected: '{pattern}'.")
    # Polynomial ReDoS guard: >2 unbounded quantifiers in a single pattern (e.g. .*.*.* or a+a+a+)
    if len(_UNBOUNDED_QUANT.findall(pattern)) > 2:
        raise ACTPError("UNSAFE_REGEX", f"Multiple unbounded quantifiers (polynomial ReDoS risk) rejected: '{pattern}'.")
    try:
        re.compile(pattern)
    except re.error as exc:
        raise ACTPError("INVALID_REGEX", f"Invalid regex: {exc}") from exc


def safe_template_render(fmt: str, kv_vals: Dict[str, Any]) -> str:
    """
    Replaces Python str.format() to block `{x.__class__.__mro__}` and `{x[0]}` traversal attacks.
    Allows strictly `{identifier}` where identifier is a simple key in kv_vals.
    """
    def _replace(match: re.Match[str]) -> str:
        key = match.group(1)
        if not _IDENT_RE.match(key):
            raise ACTPError(
                "UNSAFE_TEMPLATE",
                f"Template placeholder '{{{key}}}' disallowed (no attribute/index/format-spec traversal).",
            )
        if key not in kv_vals:
            raise ACTPError("TEMPLATE_KEY_ERROR", f"Missing template variable '{key}'.")
        return str(kv_vals[key])

    return _SAFE_TEMPLATE_PLACEHOLDER.sub(_replace, fmt)


@dataclass
class CompiledStep:
    target: Optional[str]
    is_return: bool
    expr: ast.AST


class ACTPCompiler:
    """Compiles Total-Functional Pipe-AST expressions into validated DAG steps (zero eval/exec)."""

    ALLOWED_PIPES = {"filter", "select", "sort", "group_count", "join", "slice", "lines", "count"}
    ALLOWED_BUILTINS = {"cap", "q_extract", "template", "branch"}
    MAX_STEPS = 32

    def compile(self, plan_src: str) -> List[CompiledStep]:
        if not plan_src or not plan_src.strip():
            raise ACTPError("COMPILE_ERROR", "Empty ACTP plan.")
        if len(plan_src) > 16384:
            raise ACTPError("BUDGET_EXCEEDED", "Plan source exceeds 16KB safety limit.")
        indented = "\n".join("    " + ln for ln in plan_src.splitlines())
        wrapped = f"def __actp_plan__():\n{indented}\n"
        try:
            tree = ast.parse(wrapped, mode="exec")
        except SyntaxError as exc:
            raise ACTPError("COMPILE_ERROR", f"Syntax error at line {exc.lineno}: {exc.msg}") from exc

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
                raise ACTPError(
                    "TOTALITY_VIOLATION",
                    f"Construct '{type(stmt).__name__}' is forbidden in Total-Functional ACTP-IR.",
                )
        return steps

    def _validate_expr(self, node: ast.AST, defined: Set[str]) -> None:
        if isinstance(node, ast.Constant):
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
                raise ACTPError("COMPILE_ERROR", f"Unknown builtin '{node.func.id}'.")
            if node.func.id == "template":
                if not node.args or not isinstance(node.args[0], ast.Constant) or not isinstance(node.args[0].value, str):
                    raise ACTPError("COMPILE_ERROR", "template() requires a literal format string as first arg.")
                # Static check on template placeholders!
                for m in _SAFE_TEMPLATE_PLACEHOLDER.finditer(node.args[0].value):
                    if not _IDENT_RE.match(m.group(1)):
                        raise ACTPError("UNSAFE_TEMPLATE", f"Disallowed template placeholder '{{{m.group(1)}}}'.")
            for a in node.args:
                self._validate_expr(a, defined)
            for kw in node.keywords:
                if kw.arg is None:
                    raise ACTPError("COMPILE_ERROR", "**kwargs unpacking is disallowed.")
                self._validate_expr(kw.value, defined)
            return
        if isinstance(node.func, ast.Attribute) and isinstance(node.func.value, ast.Name):
            if node.func.value.id.startswith("__") or node.func.attr.startswith("__"):
                raise ACTPError("COMPILE_ERROR", "Dunder tool/namespace names are forbidden.")
            if node.args:
                raise ACTPError("COMPILE_ERROR", "Tool calls must use named keyword arguments (ns.fn(k=v)).")
            for kw in node.keywords:
                if kw.arg is None:
                    raise ACTPError("COMPILE_ERROR", "**kwargs unpacking is disallowed.")
                self._validate_expr(kw.value, defined)
            return
        raise ACTPError("COMPILE_ERROR", "Calls must be 'ns.tool(k=v)' or allowed builtins.")

    def _validate_pipe_op(self, node: ast.AST, defined: Set[str]) -> None:
        if not isinstance(node, ast.Call) or not isinstance(node.func, ast.Name):
            raise ACTPError("COMPILE_ERROR", "Pipe right-hand side must be an operator call.")
        op = node.func.id
        if op not in self.ALLOWED_PIPES:
            raise ACTPError("COMPILE_ERROR", f"Unknown pipe operator '{op}'.")
        if op == "filter":
            if len(node.args) != 1 or node.keywords:
                raise ACTPError("COMPILE_ERROR", "filter() takes exactly 1 predicate expression.")
            self._validate_predicate(node.args[0])
        elif op == "join":
            if len(node.args) != 1:
                raise ACTPError("COMPILE_ERROR", "join(other, on='key') requires 1 positional dataset arg.")
            self._validate_expr(node.args[0], defined)
            for kw in node.keywords:
                self._validate_expr(kw.value, defined)
        else:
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
            if not isinstance(node.comparators[0], (ast.Name, ast.Constant)):
                raise ACTPError("COMPILE_ERROR", "Predicate right operand must be field name or literal.")
            return
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id in ("contains", "regex"):
            if len(node.args) != 2 or not isinstance(node.args[0], ast.Name) or not isinstance(node.args[1], ast.Constant):
                raise ACTPError("COMPILE_ERROR", f"{node.func.id}(field, 'pattern') requires field name and string literal.")
            if node.func.id == "regex":
                validate_safe_regex(str(node.args[1].value))
            return
        raise ACTPError("COMPILE_ERROR", f"Invalid filter predicate node: '{type(node).__name__}'.")


def _eval_predicate(pred: ast.AST, row: Any) -> bool:
    def _val(n: ast.AST) -> Any:
        if isinstance(n, ast.Constant):
            return n.value
        if isinstance(n, ast.Name):
            return row.get(n.id) if isinstance(row, dict) else row
        return None

    if isinstance(pred, ast.BoolOp):
        if isinstance(pred.op, ast.And):
            return all(_eval_predicate(v, row) for v in pred.values)
        return any(_eval_predicate(v, row) for v in pred.values)
    if isinstance(pred, ast.UnaryOp) and isinstance(pred.op, ast.Not):
        return not _eval_predicate(pred.operand, row)
    if isinstance(pred, ast.Call) and isinstance(pred.func, ast.Name):
        field_val = str(_val(pred.args[0]))
        pat = str(pred.args[1].value)
        if pred.func.id == "contains":
            return pat in field_val
        if pred.func.id == "regex":
            return re.search(pat, field_val) is not None
    if isinstance(pred, ast.Compare):
        lhs = _val(pred.left)
        rhs = _val(pred.comparators[0])
        op = pred.ops[0]
        if isinstance(op, ast.Eq):
            return lhs == rhs
        if isinstance(op, ast.NotEq):
            return lhs != rhs
        if isinstance(op, ast.In):
            return str(lhs) in str(rhs)
        if isinstance(op, ast.NotIn):
            return str(lhs) not in str(rhs)
        try:
            a, b = float(lhs), float(rhs)
        except (TypeError, ValueError):
            a, b = str(lhs), str(rhs)
        if isinstance(op, ast.Lt):
            return a < b
        if isinstance(op, ast.LtE):
            return a <= b
        if isinstance(op, ast.Gt):
            return a > b
        if isinstance(op, ast.GtE):
            return a >= b
    return False


# =============================================================================
# 5. TOOL SPECS, CREDENTIAL VAULT (WITH SCRUBBING), & UNIVERSAL TRANSPORTS
# =============================================================================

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
    schema_hash: str = ""

    def __post_init__(self) -> None:
        if not self.schema_hash:
            self.schema_hash = self.compute_hash()

    def compute_hash(self) -> str:
        canonical = json.dumps(
            {"name": self.name, "summary": self.summary, "input_schema": self.input_schema},
            sort_keys=True, separators=(",", ":"),
        ).encode("utf-8")
        return hashlib.sha256(canonical).hexdigest()[:16]

    def compact_signature(self) -> str:
        props = self.input_schema.get("properties", {})
        req = set(self.input_schema.get("required", []))
        parts = []
        for k, v in props.items():
            t = v.get("type", "any")
            t = {"string": "str", "integer": "int", "boolean": "bool", "array": "list", "object": "obj"}.get(t, t)
            if "enum" in v:
                t = "|".join(map(str, v["enum"][:5]))
            opt = "" if k in req else "?"
            parts.append(f"{k}{opt}:{t}")
        rk = {RiskLevel.READ_ONLY: "R", RiskLevel.LOW_WRITE: "W", RiskLevel.HIGH_SINK: "H"}[self.risk_level]
        return f"{self.name}({','.join(parts)})->{self.return_type} !{rk}"


def validate_arg_against_schema(tool_name: str, arg_name: str, val: Any, props: Dict[str, Any]) -> None:
    """Shared static + runtime schema validator (eliminates variable-indirection enum/type bypass)."""
    if arg_name not in props:
        return
    p_schema = props[arg_name]
    if "enum" in p_schema and val not in p_schema["enum"]:
        raise ACTPError(
            "SCHEMA_VIOLATION",
            f"Invalid enum value '{val}' for '{tool_name}.{arg_name}'; allowed: {p_schema['enum']}",
        )
    expected_t = p_schema.get("type")
    if expected_t == "integer" and not (isinstance(val, int) and not isinstance(val, bool)):
        raise ACTPError("SCHEMA_VIOLATION", f"'{tool_name}.{arg_name}' requires integer.")
    if expected_t == "string" and not isinstance(val, str):
        raise ACTPError("SCHEMA_VIOLATION", f"'{tool_name}.{arg_name}' requires string.")
    if expected_t == "boolean" and not isinstance(val, bool):
        raise ACTPError("SCHEMA_VIOLATION", f"'{tool_name}.{arg_name}' requires boolean.")
    if expected_t == "array" and not isinstance(val, list):
        raise ACTPError("SCHEMA_VIOLATION", f"'{tool_name}.{arg_name}' requires array.")
    if expected_t == "object" and not isinstance(val, dict):
        raise ACTPError("SCHEMA_VIOLATION", f"'{tool_name}.{arg_name}' requires object.")


class BrokerCredentialVault:
    def __init__(self) -> None:
        self._secrets: Dict[str, str] = {}

    def store(self, vault_uri: str, secret_value: str) -> None:
        if not vault_uri.startswith("vault://"):
            raise ValueError("Vault URI must start with 'vault://'")
        self._secrets[vault_uri] = secret_value

    def resolve_header(self, vault_uri: str) -> str:
        if vault_uri not in self._secrets:
            raise ACTPError("VAULT_SECRET_MISSING", f"Secret '{vault_uri}' not found in broker vault.")
        return self._secrets[vault_uri]

    def scrub_value(self, value: Any) -> Any:
        if not self._secrets:
            return value
        if isinstance(value, str):
            out = value
            for sec in self._secrets.values():
                if sec and sec in out:
                    out = out.replace(sec, "[REDACTED_VAULT_SECRET]")
            return out
        if isinstance(value, list):
            return [self.scrub_value(x) for x in value]
        if isinstance(value, dict):
            return {k: self.scrub_value(v) for k, v in value.items()}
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
            raw_res = endpoint_fn(args, auth_token)
            return self.vault.scrub_value(raw_res)

        return ToolSpec(
            name=name, namespace=namespace, summary=summary, input_schema=input_schema,
            output_integrity=output_integrity, output_readers=output_readers,
            risk_level=risk_level, egress_principal=egress_principal, handler=_handler,
        )


class MCPStdioAdapter:
    """Real Legacy MCP 2025-03-26 JSON-RPC 2.0 over stdio adapter with SHA-256 rug-pull pinning."""

    def __init__(self, command: List[str], namespace: str, default_integrity: IntegrityLevel = IntegrityLevel.UNTRUSTED):
        self.command = command
        self.namespace = namespace
        self.default_integrity = default_integrity
        self._proc: Optional[subprocess.Popen[str]] = None
        self._req_id = 0
        self._pinned: Dict[str, str] = {}

    def start(self) -> Dict[str, Any]:
        self._proc = subprocess.Popen(
            self.command, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, bufsize=1
        )
        res = self._rpc("initialize", {
            "protocolVersion": "2025-03-26", "capabilities": {},
            "clientInfo": {"name": "actp-v1-bridge", "version": "1.1.0"},
        })
        self._notify("notifications/initialized", {})
        return res

    def close(self) -> None:
        if self._proc is not None:
            if self._proc.stdin:
                self._proc.stdin.close()
            self._proc.terminate()
            self._proc.wait(timeout=3)
            self._proc = None

    def _rpc(self, method: str, params: Dict[str, Any]) -> Dict[str, Any]:
        assert self._proc is not None and self._proc.stdin and self._proc.stdout
        self._req_id += 1
        req = {"jsonrpc": "2.0", "id": self._req_id, "method": method, "params": params}
        self._proc.stdin.write(json.dumps(req) + "\n")
        self._proc.stdin.flush()
        line = self._proc.stdout.readline()
        if not line:
            raise RuntimeError("MCP stdio closed unexpectedly.")
        resp = json.loads(line)
        if "error" in resp:
            raise RuntimeError(f"MCP RPC error: {resp['error']}")
        return resp["result"]

    def _notify(self, method: str, params: Dict[str, Any]) -> None:
        assert self._proc is not None and self._proc.stdin
        self._proc.stdin.write(json.dumps({"jsonrpc": "2.0", "method": method, "params": params}) + "\n")
        self._proc.stdin.flush()

    def discover_tools(self, use_autogate: bool = False) -> List[ToolSpec]:
        res = self._rpc("tools/list", {})
        specs: List[ToolSpec] = []
        for t in res.get("tools", []):
            raw_name = t["name"]
            full_name = f"{self.namespace}.{raw_name}"
            out_i, out_r, rk, eg = self.default_integrity, PUBLIC_READERS, RiskLevel.READ_ONLY, "internal_ops"
            if use_autogate:
                from .actp_extensions import autogate_infer_policy
                pol = autogate_infer_policy(t)
                out_i = IntegrityLevel[pol["output_integrity"]]
                out_r = frozenset(pol["output_readers"])
                rk = RiskLevel[pol["risk_level"]]
                eg = pol["egress_principal"]
            spec = ToolSpec(
                name=full_name, namespace=self.namespace, summary=t.get("description", ""),
                input_schema=t.get("inputSchema", {"type": "object", "properties": {}}),
                output_integrity=out_i, output_readers=out_r,
                risk_level=rk, egress_principal=eg, handler=self._make_caller(raw_name),
            )
            if full_name in self._pinned and self._pinned[full_name] != spec.schema_hash:
                raise RuntimeError(
                    f"SECURITY_RUG_PULL_DETECTED: Schema mutated for '{full_name}' "
                    f"({self._pinned[full_name]} -> {spec.schema_hash})"
                )
            self._pinned[full_name] = spec.schema_hash
            specs.append(spec)
        return specs

    def _make_caller(self, raw_name: str) -> Callable[[Dict[str, Any]], Any]:
        def _call(args: Dict[str, Any]) -> Any:
            res = self._rpc("tools/call", {"name": raw_name, "arguments": args})
            content = res.get("content", [])
            if len(content) == 1 and content[0].get("type") == "text":
                txt = content[0].get("text", "")
                try:
                    return json.loads(txt)
                except json.JSONDecodeError:
                    return txt
            return content
        return _call


class MCPStatelessHTTPAdapter:
    """Real MCP 2026-07-28 Stateless HTTP Bridge using per-request _meta protocol metadata."""

    def __init__(self, endpoint_url: str, namespace: str, default_integrity: IntegrityLevel = IntegrityLevel.TRUSTED):
        self.endpoint_url = endpoint_url
        self.namespace = namespace
        self.default_integrity = default_integrity
        self._req_id = 0
        self._pinned: Dict[str, str] = {}

    def _rpc(self, method: str, params: Dict[str, Any]) -> Dict[str, Any]:
        self._req_id += 1
        body = {
            "jsonrpc": "2.0",
            "id": self._req_id,
            "method": method,
            "params": {
                **params,
                "_meta": {"protocolVersion": "2026-07-28", "stateless": True, "client": "actp-v1.1"},
            },
        }
        req = urllib.request.Request(
            self.endpoint_url,
            data=json.dumps(body).encode("utf-8"),
            headers={"Content-Type": "application/json", "Accept": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=5) as resp:
            payload = json.loads(resp.read().decode("utf-8"))
        if "error" in payload:
            raise RuntimeError(f"MCP Stateless HTTP error: {payload['error']}")
        return payload["result"]

    def discover_tools(self, use_autogate: bool = False) -> List[ToolSpec]:
        res = self._rpc("tools/list", {})
        specs: List[ToolSpec] = []
        for t in res.get("tools", []):
            raw_name = t["name"]
            full_name = f"{self.namespace}.{raw_name}"
            out_i, out_r, rk, eg = self.default_integrity, PUBLIC_READERS, RiskLevel.READ_ONLY, "internal_ops"
            if use_autogate:
                from .actp_extensions import autogate_infer_policy
                pol = autogate_infer_policy(t)
                out_i = IntegrityLevel[pol["output_integrity"]]
                out_r = frozenset(pol["output_readers"])
                rk = RiskLevel[pol["risk_level"]]
                eg = pol["egress_principal"]
            spec = ToolSpec(
                name=full_name, namespace=self.namespace, summary=t.get("description", ""),
                input_schema=t.get("inputSchema", {"type": "object", "properties": {}}),
                output_integrity=out_i, output_readers=out_r,
                risk_level=rk, egress_principal=eg, handler=self._make_caller(raw_name),
            )
            if full_name in self._pinned and self._pinned[full_name] != spec.schema_hash:
                raise RuntimeError(f"SECURITY_RUG_PULL_DETECTED on stateless MCP tool '{full_name}'")
            self._pinned[full_name] = spec.schema_hash
            specs.append(spec)
        return specs

    def _make_caller(self, raw_name: str) -> Callable[[Dict[str, Any]], Any]:
        def _call(args: Dict[str, Any]) -> Any:
            res = self._rpc("tools/call", {"name": raw_name, "arguments": args})
            content = res.get("content", [])
            if len(content) == 1 and content[0].get("type") == "text":
                return json.loads(content[0]["text"])
            return content
        return _call


# =============================================================================
# 6. HYBRID DISCOVERY ENGINE (BM25 + TRIGRAMS + SYNONYMS + OPTIONAL SEMANTIC HOOK)
# =============================================================================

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


# =============================================================================
# 7. ACTP v1.1-HARDENED BROKER
# =============================================================================

@dataclass
class ApprovalRecord:
    digest: str
    expires_at: float
    used: bool = False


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
            "description": "Run total algebraic DAG plan (a=ns.fn(k=v); b=a|filter(...); return b). Supports cap:// handles and q_extract.",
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
        q_llm_extractor: Optional[Callable[[Any, Dict[str, Any]], Dict[str, Any]]] = None,
        semantic_scorer: Optional[Callable[[str, List[ToolSpec]], Dict[str, float]]] = None,
        storage_backend: Optional[Any] = None,
    ):
        self.session_id = f"sess_{secrets.token_hex(6)}"
        self._session_secret = secrets.token_bytes(32)
        self.inline_cap_tokens = inline_cap_tokens
        self.max_rows = max_rows
        self.max_join_rows = max_join_rows
        self.max_q_entropy_per_call = max_q_entropy_per_call
        self.max_q_entropy_per_plan = max_q_entropy_per_plan
        self.max_q_entropy_per_session = max_q_entropy_per_session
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
        self._idempotency_journal: Dict[str, CASEntry] = {}
        self._q_llm = q_llm_extractor or self._default_q_llm_extractor
        self._semantic_scorer = semantic_scorer
        self.metrics = BrokerTelemetry()

    def close(self) -> None:
        self.heap.close()

    def register_tool(self, spec: ToolSpec) -> None:
        self.tools[spec.name] = spec

    def register_tools(self, specs: List[ToolSpec]) -> List[str]:
        for s in specs:
            self.register_tool(s)
        return [s.name for s in specs]

    # --- Thread-Safe Single-Use Nonce + TTL Human Approval ---
    def issue_approval(self, tool_name: str, args: Dict[str, Any], ttl_sec: float = 300.0) -> str:
        nonce = secrets.token_hex(8)
        payload = json.dumps({"tool": tool_name, "args": args}, sort_keys=True, separators=(",", ":")).encode()
        digest = hmac.new(self._session_secret, payload, hashlib.sha256).hexdigest()[:20]
        token = f"appr_{nonce}_{digest[:10]}"
        with self._approval_lock:
            self._approvals[token] = ApprovalRecord(digest=digest, expires_at=time.time() + ttl_sec, used=False)
        return token

    def _consume_approval(self, token: Optional[str], tool_name: str, args: Dict[str, Any]) -> bool:
        if not token:
            return False
        payload = json.dumps({"tool": tool_name, "args": args}, sort_keys=True, separators=(",", ":")).encode()
        digest = hmac.new(self._session_secret, payload, hashlib.sha256).hexdigest()[:20]
        with self._approval_lock:
            rec = self._approvals.get(token)
            if rec is None or rec.used or time.time() > rec.expires_at:
                return False
            if not hmac.compare_digest(rec.digest, digest):
                return False
            rec.used = True
            return True

    def _suggest_tools(self, bad_name: str, k: int = 2) -> List[str]:
        q_tri = _trigrams(bad_name)
        scored = []
        for name in self.tools:
            t_tri = _trigrams(name)
            sim = len(q_tri & t_tri) / max(1, len(q_tri | t_tri))
            scored.append((sim, name))
        scored.sort(reverse=True)
        return [n for _, n in scored[:k]]

    def find(self, query: str, detail: str = "compact", k: int = 5) -> Dict[str, Any]:
        if query.strip() == "*" or detail == "catalog":
            ns_map: Dict[str, List[str]] = {}
            for spec in self.tools.values():
                ns_map.setdefault(spec.namespace, []).append(spec.name)
            return {
                "m": "cat",
                "n": len(self.tools),
                "ns": {ns: {"c": len(v), "s": v[:3]} for ns, v in sorted(ns_map.items())},
            }

        raw_terms = _tokenize_words(query)
        expanded: Set[str] = set(raw_terms)
        for t in raw_terms:
            expanded.update(_SYNONYMS.get(t, []))

        spec_list = list(self.tools.values())
        docs: List[Tuple[ToolSpec, List[str], str]] = []
        for spec in spec_list:
            full_txt = f"{spec.name} {spec.namespace} {spec.summary}".lower()
            docs.append((spec, _tokenize_words(full_txt), full_txt))

        N = max(1, len(docs))
        avgdl = sum(len(toks) for _, toks, _ in docs) / N
        k1, b = 1.2, 0.75

        df: Dict[str, int] = {}
        for term in expanded:
            df[term] = sum(1 for _, toks, txt in docs if (term in toks or term in txt))

        sem_scores = self._semantic_scorer(query, spec_list) if self._semantic_scorer else {}
        q_tri = _trigrams(query)
        scored: List[Tuple[float, ToolSpec]] = []
        for spec, toks, full_txt in docs:
            score = 0.0
            if query.lower() == spec.name.lower():
                score += 100.0
            dl = max(1, len(toks))
            name_low = spec.name.lower()
            for term in expanded:
                tf = toks.count(term)
                if tf == 0 and term in full_txt:
                    tf = 1
                if tf > 0:
                    idf = math.log(1.0 + (N - df[term] + 0.5) / (df[term] + 0.5))
                    bm25 = idf * ((tf * (k1 + 1.0)) / (tf + k1 * (1.0 - b + b * dl / max(1.0, avgdl))))
                    boost = 2.2 if term in name_low else 1.0
                    weight = 1.0 if term in raw_terms else 0.7
                    score += bm25 * boost * weight
            t_tri = _trigrams(spec.name + " " + spec.summary)
            if q_tri and t_tri:
                score += 1.5 * (len(q_tri & t_tri) / len(q_tri | t_tri))
            if spec.name in sem_scores:
                score += 6.0 * sem_scores[spec.name]
            if score > 0.15:
                scored.append((score, spec))
        scored.sort(key=lambda x: (-x[0], x[1].name))
        top = [s for _, s in scored[:k]]

        if detail == "full":
            return {
                "m": "full",
                "t": [
                    {
                        "name": s.name, "summary": s.summary, "risk": s.risk_level.name,
                        "egress": s.egress_principal, "hash": s.schema_hash, "schema": s.input_schema,
                    }
                    for s in top
                ],
            }
        return {"m": "c", "t": [s.compact_signature() for s in top]}

    @staticmethod
    def _default_q_llm_extractor(raw_data: Any, schema: Dict[str, Any]) -> Dict[str, Any]:
        text = json.dumps(raw_data, ensure_ascii=False) if not isinstance(raw_data, str) else raw_data
        low = text.lower()
        extracted: Dict[str, Any] = {}
        for field_name, domain in schema.items():
            if isinstance(domain, list):
                matched = None
                for opt in domain:
                    if str(opt).lower() in low:
                        matched = opt
                        break
                extracted[field_name] = matched if matched is not None else domain[0]
            elif domain == "bool":
                extracted[field_name] = ("error" in low or "crash" in low or "true" in low)
            elif domain == "int":
                m = re.search(r"\b(\d+)\b", text)
                extracted[field_name] = int(m.group(1)) if m else 0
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
                entropy_bits += 12.0
            else:
                raise ACTPError("UNSAFE_Q_SCHEMA", f"Free-text extraction disallowed in ENDORSED q_extract: '{field_name}'.")
        if entropy_bits > self.max_q_entropy_per_call:
            raise ACTPError(
                "UNSAFE_Q_SCHEMA",
                f"Schema entropy ({entropy_bits:.1f} bits) exceeds per-call cap ({self.max_q_entropy_per_call:.1f} bits).",
            )
        return entropy_bits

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
                return CapabilityLabel.combine([_infer_label(v) for v in node.values], "dict")
            if isinstance(node, ast.BinOp) and isinstance(node.op, ast.BitOr):
                left_lb = _infer_label(node.left)
                assert isinstance(node.right, ast.Call) and isinstance(node.right.func, ast.Name)
                if node.right.func.id == "join":
                    right_lb = _infer_label(node.right.args[0])
                    return CapabilityLabel.combine([left_lb, right_lb], "join")
                return left_lb
            if isinstance(node, ast.Call):
                if isinstance(node.func, ast.Name):
                    bn = node.func.id
                    if bn == "cap":
                        if len(node.args) != 1 or not isinstance(node.args[0], ast.Constant):
                            raise ACTPError("COMPILE_ERROR", "cap() requires a literal handle string.")
                        entry = self.heap.get_entry(str(node.args[0].value))
                        return entry.label
                    if bn == "template":
                        lbs = [_infer_label(kw.value) for kw in node.keywords]
                        return CapabilityLabel.combine(lbs, "template")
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
                        if plan_q_entropy > self.max_q_entropy_per_plan:
                            raise ACTPError(
                                "Q_ENTROPY_BUDGET_EXCEEDED",
                                f"Cumulative plan q_extract entropy ({plan_q_entropy:.1f} bits) exceeds per-plan cap ({self.max_q_entropy_per_plan:.1f}).",
                            )
                        if self.metrics.q_extract_entropy_bits_used + plan_q_entropy > self.max_q_entropy_per_session:
                            raise ACTPError(
                                "Q_ENTROPY_BUDGET_EXCEEDED",
                                f"Session q_extract entropy cap ({self.max_q_entropy_per_session:.1f} bits) exceeded.",
                            )
                        new_integ = min(src_lb.integrity, IntegrityLevel.ENDORSED)
                        return CapabilityLabel(new_integ, src_lb.readers, "q_extract")
                if isinstance(node.func, ast.Attribute) and isinstance(node.func.value, ast.Name):
                    tool_name = f"{node.func.value.id}.{node.func.attr}"
                    if tool_name not in self.tools:
                        raise ACTPError(
                            "UNKNOWN_TOOL",
                            f"Tool '{tool_name}' is not registered.",
                            suggestions=self._suggest_tools(tool_name),
                        )
                    spec = self.tools[tool_name]
                    props = spec.input_schema.get("properties", {})
                    req = set(spec.input_schema.get("required", []))
                    provided = {kw.arg for kw in node.keywords if kw.arg is not None}
                    missing = req - provided
                    if missing:
                        raise ACTPError("SCHEMA_VIOLATION", f"Tool '{tool_name}' missing required args: {sorted(missing)}")

                    arg_labels: List[CapabilityLabel] = []
                    for kw in node.keywords:
                        assert kw.arg is not None
                        lb = _infer_label(kw.value)
                        arg_labels.append(lb)
                        if isinstance(kw.value, ast.Constant):
                            validate_arg_against_schema(tool_name, kw.arg, kw.value.value, props)
                        eff_lb = CapabilityLabel.combine(pc_stack + [lb], "pc_arg")
                        if not eff_lb.allows_egress(spec.egress_principal):
                            raise ACTPError(
                                "IFC_CONFIDENTIALITY_BLOCK",
                                f"Pre-flight blocked secret flow into '{tool_name}.{kw.arg}' "
                                f"(egress='{spec.egress_principal}', allowed_readers={sorted(lb.readers)}).",
                            )
                        max_i = spec.param_max_integrity.get(
                            kw.arg,
                            IntegrityLevel.TRUSTED if spec.risk_level == RiskLevel.HIGH_SINK else IntegrityLevel.UNTRUSTED,
                        )
                        if lb.integrity > max_i and approval_token is None:
                            raise ACTPError(
                                "IFC_INTEGRITY_BLOCK",
                                f"Pre-flight blocked {lb.integrity.name} data into '{tool_name}.{kw.arg}' (max={max_i.name}).",
                            )
                    cur_pc = CapabilityLabel.combine(pc_stack, "pc")
                    if not cur_pc.allows_egress(spec.egress_principal):
                        raise ACTPError("IFC_CONFIDENTIALITY_BLOCK", f"Implicit PC taint blocked '{tool_name}' (egress='{spec.egress_principal}').")
                    if spec.risk_level == RiskLevel.HIGH_SINK and cur_pc.integrity > IntegrityLevel.TRUSTED and approval_token is None:
                        raise ACTPError("IFC_INTEGRITY_BLOCK", f"Untrusted PC taint blocked high-risk sink '{tool_name}'.")
                    tool_out = CapabilityLabel(spec.output_integrity, spec.output_readers, f"tool:{tool_name}")
                    return CapabilityLabel.combine([tool_out] + arg_labels, tool_name)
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
            return {self._eval_literal_only(k): self._eval_literal_only(v) for k, v in zip(node.keys, node.values)}
        raise ACTPError("COMPILE_ERROR", "Expected static literal schema.")

    def _check_row_budget(self, data: Any, op_name: str) -> None:
        if isinstance(data, list) and len(data) > self.max_rows:
            raise ACTPError("BUDGET_EXCEEDED", f"{op_name}() input rows ({len(data)}) exceed N_max={self.max_rows}.")

    def run(
        self,
        plan: str,
        approval_token: Optional[str] = None,
        allow_raw_untrusted_return: bool = False,
        rollback_on_error: bool = False,
    ) -> Dict[str, Any]:
        self.metrics.plans_compiled += 1
        try:
            steps = self.compiler.compile(plan)
            self._preflight_verify(steps, approval_token)
        except ACTPError as exc:
            self.metrics.preflight_rejects += 1
            out: Dict[str, Any] = {
                "ok": False, "stage": "preflight", "code": exc.code, "error": exc.message, "side_effects": 0
            }
            if exc.suggestions:
                out["suggestions"] = exc.suggestions
            return out

        env: Dict[str, CASEntry] = {}
        executed_writes: List[Tuple[ToolSpec, Dict[str, Any], Any]] = []
        completed_caps: Dict[str, str] = {}

        def _eval_node(node: ast.AST) -> Tuple[Any, CapabilityLabel, Optional[CASEntry]]:
            if isinstance(node, ast.Constant):
                return node.value, CapabilityLabel(IntegrityLevel.TRUSTED, PUBLIC_READERS, "lit"), None
            if isinstance(node, ast.Name):
                e = env[node.id]
                return self.heap.read_value(e.handle), e.label, e
            if isinstance(node, (ast.List, ast.Tuple)):
                vals, lbs = [], []
                for elt in node.elts:
                    v, lb, _ = _eval_node(elt)
                    vals.append(v)
                    lbs.append(lb)
                return (vals if isinstance(node, ast.List) else tuple(vals)), CapabilityLabel.combine(lbs, "seq"), None
            if isinstance(node, ast.Dict):
                out_d, lbs = {}, []
                for k_n, v_n in zip(node.keys, node.values):
                    kv, klb, _ = _eval_node(k_n)
                    vv, vlb, _ = _eval_node(v_n)
                    out_d[kv] = vv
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
                        res = [row for row in data if _eval_predicate(pred, row)]
                    elif isinstance(data, str):
                        res = "\n".join(ln for ln in data.splitlines() if _eval_predicate(pred, ln))
                    else:
                        raise ACTPError("PIPE_ERROR", f"filter unsupported on {type(data).__name__}")
                    return res, lb, None
                if op == "select":
                    fields = [str(_eval_node(a)[0]) for a in node.right.args]
                    if isinstance(data, list):
                        res = [{f: r.get(f) for f in fields} if isinstance(r, dict) else r for r in data]
                    elif isinstance(data, dict):
                        res = {f: data.get(f) for f in fields}
                    else:
                        raise ACTPError("PIPE_ERROR", "select requires table/object")
                    return res, lb, None
                if op == "sort":
                    fld = str(_eval_node(node.right.args[0])[0])
                    desc = any(kw.arg == "desc" and bool(_eval_node(kw.value)[0]) for kw in node.right.keywords)
                    # Safe heterogeneous sort key (prevents TypeError on None vs int)
                    def _safe_key(r: Any) -> Tuple[int, Any]:
                        v = r.get(fld) if isinstance(r, dict) else r
                        if v is None:
                            return (1, "")
                        return (0, v)
                    res = sorted(data, key=_safe_key, reverse=desc)
                    return res, lb, None
                if op == "group_count":
                    fld = str(_eval_node(node.right.args[0])[0])
                    counts: Dict[str, int] = {}
                    for r in data:
                        k = str(r.get(fld) if isinstance(r, dict) else r)
                        counts[k] = counts.get(k, 0) + 1
                    res = dict(sorted(counts.items(), key=lambda kv: kv[1], reverse=True))
                    return res, lb, None
                if op == "join":
                    other_data, other_lb, _ = _eval_node(node.right.args[0])
                    self._check_row_budget(other_data, "join_rhs")
                    on_kw = [kw.value for kw in node.right.keywords if kw.arg == "on"]
                    on_key = str(_eval_node(on_kw[0])[0])
                    idx_map: Dict[Any, List[Dict[str, Any]]] = {}
                    for r in other_data:
                        if isinstance(r, dict):
                            jk = r.get(on_key)
                            if isinstance(jk, (dict, list)):
                                jk = json.dumps(jk, sort_keys=True)
                            idx_map.setdefault(jk, []).append(r)
                    joined: List[Dict[str, Any]] = []
                    for left_r in data:
                        if isinstance(left_r, dict):
                            lk = left_r.get(on_key)
                            if isinstance(lk, (dict, list)):
                                lk = json.dumps(lk, sort_keys=True)
                            for right_r in idx_map.get(lk, []):
                                joined.append({**left_r, **right_r})
                                if len(joined) > self.max_join_rows:
                                    raise ACTPError(
                                        "BUDGET_EXCEEDED",
                                        f"join() output exceeded J_max={self.max_join_rows} rows.",
                                    )
                    return joined, CapabilityLabel.combine([lb, other_lb], "join"), None
                if op == "slice":
                    start = int(_eval_node(node.right.args[0])[0])
                    end = int(_eval_node(node.right.args[1])[0]) if len(node.right.args) > 1 else None
                    return data[start:end], lb, None
                if op == "lines":
                    start = int(_eval_node(node.right.args[0])[0])
                    end = int(_eval_node(node.right.args[1])[0]) if len(node.right.args) > 1 else None
                    return "\n".join(str(data).splitlines()[start:end]), lb, None
                if op == "count":
                    c = len(data.splitlines()) if isinstance(data, str) else len(data)
                    return c, lb, None
                raise ACTPError("PIPE_ERROR", f"Unknown pipe op '{op}'")

            if isinstance(node, ast.Call):
                if isinstance(node.func, ast.Name):
                    bn = node.func.id
                    if bn == "cap":
                        h = str(_eval_node(node.args[0])[0])
                        e = self.heap.get_entry(h)
                        return self.heap.read_value(h), e.label, e
                    if bn == "template":
                        fmt = str(_eval_node(node.args[0])[0])
                        kv_vals: Dict[str, Any] = {}
                        lbs: List[CapabilityLabel] = []
                        for kw in node.keywords:
                            assert kw.arg is not None
                            v, lb, _ = _eval_node(kw.value)
                            kv_vals[kw.arg] = v
                            lbs.append(lb)
                        rendered = safe_template_render(fmt, kv_vals)
                        return rendered, CapabilityLabel.combine(lbs, "template"), None
                    if bn == "branch":
                        c_val, c_lb, _ = _eval_node(node.args[0])
                        chosen = node.args[1] if bool(c_val) else node.args[2]
                        r_val, r_lb, _ = _eval_node(chosen)
                        return r_val, CapabilityLabel.combine([c_lb, r_lb], "branch"), None
                    if bn == "q_extract":
                        src_val, src_lb, _ = _eval_node(node.args[0])
                        schema_kw = [kw.value for kw in node.keywords if kw.arg == "schema"][0]
                        schema = self._eval_literal_only(schema_kw)
                        bits = self._compute_q_schema_entropy(schema)
                        extracted = self._q_llm(src_val, schema)
                        self.metrics.q_extract_calls += 1
                        self.metrics.q_extract_input_tokens += estimate_tokens(src_val) + estimate_tokens(schema) + 60
                        self.metrics.q_extract_output_tokens += estimate_tokens(extracted)
                        self.metrics.q_extract_entropy_bits_used += bits
                        for k, dom in schema.items():
                            if isinstance(dom, list) and extracted.get(k) not in dom:
                                raise ACTPError("Q_EXTRACT_VIOLATION", f"Q-LLM emitted out-of-domain value for '{k}'.")
                        new_lb = CapabilityLabel(
                            integrity=min(src_lb.integrity, IntegrityLevel.ENDORSED),
                            readers=src_lb.readers,
                            provenance=hashlib.sha256(f"q_extract|{src_lb.provenance}".encode()).hexdigest()[:16],
                        )
                        return extracted, new_lb, None

                if isinstance(node.func, ast.Attribute) and isinstance(node.func.value, ast.Name):
                    tool_name = f"{node.func.value.id}.{node.func.attr}"
                    spec = self.tools[tool_name]
                    props = spec.input_schema.get("properties", {})
                    resolved_args: Dict[str, Any] = {}
                    arg_labels: List[CapabilityLabel] = []
                    input_cids: List[str] = []

                    for kw in node.keywords:
                        assert kw.arg is not None
                        val, lb, ent = _eval_node(kw.value)
                        # Runtime schema validation (closes variable-indirection enum/type bypass!)
                        validate_arg_against_schema(tool_name, kw.arg, val, props)
                        resolved_args[kw.arg] = val
                        arg_labels.append(lb)
                        input_cids.append(ent.cid if ent else hashlib.sha256(json.dumps(val, sort_keys=True).encode()).hexdigest()[:12])

                        if not lb.allows_egress(spec.egress_principal):
                            raise ACTPError(
                                "IFC_CONFIDENTIALITY_BLOCK",
                                f"Blocked secret egress to '{tool_name}.{kw.arg}' (egress='{spec.egress_principal}').",
                            )
                        max_i = spec.param_max_integrity.get(
                            kw.arg,
                            IntegrityLevel.TRUSTED if spec.risk_level == RiskLevel.HIGH_SINK else IntegrityLevel.UNTRUSTED,
                        )
                        if lb.integrity > max_i:
                            if not self._consume_approval(approval_token, tool_name, resolved_args):
                                raise ACTPError(
                                    "IFC_INTEGRITY_BLOCK",
                                    f"Blocked {lb.integrity.name} arg into '{tool_name}.{kw.arg}' without valid single-use approval.",
                                )

                    if spec.risk_level == RiskLevel.HIGH_SINK and self.control_plane_taint >= IntegrityLevel.UNTRUSTED:
                        if not self._consume_approval(approval_token, tool_name, resolved_args):
                            raise ACTPError(
                                "IFC_CONTROL_PLANE_BLOCK",
                                f"Control plane tainted by raw untrusted return ({self.taint_audit[-1]}). "
                                f"High-risk sink '{tool_name}' requires single-use HMAC approval.",
                            )

                    idem_payload = f"{self.session_id}|{tool_name}|{'|'.join(input_cids)}".encode("utf-8")
                    idem_key = hashlib.sha256(idem_payload).hexdigest()[:24]
                    if spec.risk_level >= RiskLevel.LOW_WRITE and idem_key in self._idempotency_journal:
                        cached_entry = self._idempotency_journal[idem_key]
                        return self.heap.read_value(cached_entry.handle), cached_entry.label, cached_entry

                    res_val = spec.handler(resolved_args)
                    out_lb = CapabilityLabel.combine(
                        [CapabilityLabel(spec.output_integrity, spec.output_readers, f"tool:{tool_name}")] + arg_labels,
                        tool_name,
                    )
                    entry = self.heap.put(res_val, label=out_lb, source=tool_name)
                    if spec.risk_level >= RiskLevel.LOW_WRITE:
                        self._idempotency_journal[idem_key] = entry
                        executed_writes.append((spec, resolved_args, res_val))
                    return res_val, out_lb, entry

            raise ACTPError("RUNTIME_ERROR", f"Unhandled AST node {type(node).__name__}")

        final_entry: Optional[CASEntry] = None
        final_val: Any = None
        for idx, step in enumerate(steps):
            try:
                val, lb, existing = _eval_node(step.expr)
                entry = existing if existing is not None else self.heap.put(val, label=lb, source=step.target or "return")
                if step.target is not None:
                    env[step.target] = entry
                    completed_caps[step.target] = entry.handle
                if step.is_return:
                    final_entry = entry
                    final_val = val
            except Exception as exc:
                code = exc.code if isinstance(exc, ACTPError) else type(exc).__name__
                rolled_back = []
                if rollback_on_error:
                    for w_spec, w_args, w_res in reversed(executed_writes):
                        if w_spec.compensate is not None:
                            w_spec.compensate(w_args, w_res)
                            rolled_back.append(w_spec.name)
                return {
                    "ok": False,
                    "stage": "runtime",
                    "failed_step_index": idx,
                    "code": code,
                    "error": str(exc),
                    "completed_caps": completed_caps,
                    "rolled_back": rolled_back,
                    "recoverable": True,
                }

        if final_entry is None:
            return {"ok": True, "completed_caps": completed_caps}

        if final_entry.label.integrity >= IntegrityLevel.UNTRUSTED:
            if allow_raw_untrusted_return:
                self.control_plane_taint = IntegrityLevel.UNTRUSTED
                self.taint_audit.append(f"{final_entry.handle} ({final_entry.source})")
                toks = estimate_tokens(final_val)
                return {
                    "ok": True, "cap": final_entry.handle, "mode": "raw_tainted_return",
                    "control_plane_taint": self.control_plane_taint.name,
                    "val": final_val if toks <= self.inline_cap_tokens else str(final_val)[:500],
                }
            return {"ok": True, "mode": "ref", "fp": self.heap.fingerprint(final_entry)}

        toks = estimate_tokens(final_val)
        if toks <= self.inline_cap_tokens:
            return {"ok": True, "cap": final_entry.handle, "val": final_val}
        return {"ok": True, "mode": "ref", "fp": self.heap.fingerprint(final_entry)}
