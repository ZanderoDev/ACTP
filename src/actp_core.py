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
import hashlib
import hmac
import json
import math
import os
import re
import secrets
import threading
import time
from collections import OrderedDict
from dataclasses import dataclass, replace
from functools import partial
from typing import Any, Callable, Dict, FrozenSet, List, Optional, Set, Tuple


from .transports import (
    BrokerCredentialVault, DirectVaultedDriver, MCPStatelessHTTPAdapter, MCPStdioAdapter, _NoRedirectHandler,
)
from .planning import PlanOptions, RowBudget

# Preserve the original actp_core imports for SDK users and adapters.
from .labels import ACTPError, CapabilityLabel, IntegrityLevel, PUBLIC_READERS, RiskLevel
from .cas import CASEntry, CASHeap, SQLiteCASBackend
from .ir import ACTPCompiler, CompiledStep, MAX_TEMPLATE_OUTPUT_CHARS, _eval_predicate, filter_rows, safe_template_render
from .linear_regex import (
    LinearRegexEngine, MAX_REGEX_INPUT_CHARS, compile_linear_regex, linear_regex_search, validate_safe_regex,
)
from .schema import (
    ToolSpec, ValueGuard, VALID_VALUE_GUARD_OPS, _normalize_input_schema, _normalize_prop_schema, _schema_dialect,
    _enum_equal, _eval_value_guard_predicate, _reject_float_value, _strict_json_equal,
    validate_arg_against_schema, validate_object_against_schema,
)

def _envelope_object(value: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    """Data object inside an MCP tool result, so get() works without unwrapping by hand."""
    content = value.get("content")
    if not isinstance(content, list):
        return None
    data = value.get("structuredContent")
    if data is None and len(content) == 1 and isinstance(content[0], dict) and content[0].get("type") == "text":
        from .transports import _finite_float
        try:
            data = json.loads(content[0].get("text"), parse_float=_finite_float, parse_constant=_finite_float)
        except (TypeError, ValueError, RecursionError):
            return None
        from .schema import _validate_tree
        _validate_tree(data)
    return data if isinstance(data, dict) else None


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


def _total_sort_key(v: Any) -> Tuple[int, Any]:
    """Deterministic total-order sort key across heterogeneous JSON types (never raises TypeError)."""
    if v is None:
        return (4, "")
    if isinstance(v, bool):
        return (0, int(v))
    if isinstance(v, (int, float)):
        if isinstance(v, float) and math.isnan(v):
            return (3, "nan")
        return (1, v)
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
        plan_options: Optional[PlanOptions] = None,
    ):
        if type(max_registers) is not int or not 0 <= max_registers <= 256:
            raise ACTPError("INVALID_PARAMS", "max_registers must be an integer in 0..256.")
        self.plan_options = PlanOptions() if plan_options is None else plan_options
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
        self._idempotency_journal: 'OrderedDict[str, Tuple[Optional[CASEntry], float]]' = OrderedDict()
        self._writes_in_flight: Set[str] = set()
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
            m = self._REGISTER_RE.fullmatch(ref)
            if not m or len(ref) > 4:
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
        if not isinstance(name, str) or not cls._VALID_TOOL_NAME_RE.fullmatch(name):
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
        annotations: Optional[Dict[str, bool]] = None,
    ) -> Callable[[Callable[[Dict[str, Any]], Any]], Callable[[Dict[str, Any]], Any]]:
        """Decorator for concise tool registration on ACTPBroker."""
        self._validate_tool_name(name)
        ns = name.split(".", 1)[0]

        def _decorator(fn: Callable[[Dict[str, Any]], Any]) -> Callable[[Dict[str, Any]], Any]:
            desc = summary or (fn.__doc__.strip().splitlines()[0] if fn.__doc__ and fn.__doc__.strip() else name)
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
                    annotations=dict(annotations or {}),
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
        elif spec.name.split(".", 1)[0].lower() == "actp":
            self._validate_tool_name(spec.name)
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

    def discard_approval(self, token: str) -> None:
        with self._approval_lock:
            self._approvals.pop(token, None)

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

    def find(self, query: str, detail: str = "compact", k: int = 5,
             *, namespace: Optional[str] = None) -> Dict[str, Any]:
        if (not isinstance(query, str) or type(k) is not int
                or detail not in ("catalog", "compact", "full")
                or (namespace is not None and not isinstance(namespace, str))):
            raise ACTPError("INVALID_PARAMS", "Invalid discovery parameters.")
        spec_list = [spec for spec in self.tools.values() if namespace is None or spec.namespace == namespace]
        if query.strip() == "*" or detail == "catalog":
            ns_map: Dict[str, List[str]] = {}
            untrusted_ns: Set[str] = set()
            for spec in spec_list:
                is_u = spec.untrusted_metadata or (spec.egress_principal == "EXTERNAL_UNVERIFIED" and spec.output_integrity >= IntegrityLevel.UNTRUSTED)
                safe_n = re.sub(r"[\x00-\x1f\x7f]+", "", str(spec.name))[:80] if is_u else spec.name
                safe_ns = re.sub(r"[\x00-\x1f\x7f]+", "", str(spec.namespace))[:48] if is_u else spec.namespace
                ns_map.setdefault(safe_ns, []).append(safe_n)
                if is_u:
                    untrusted_ns.add(safe_ns)
            sample_size = max(0, k)
            res_cat: Dict[str, Any] = {
                "m": "cat",
                "n": len(spec_list),
                "ns": {
                    ns: ({"c": len(v), "s": v[:sample_size], "untrusted": True} if ns in untrusted_ns else {"c": len(v), "s": v[:sample_size]})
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
            def _sanitize_untrusted_schema(obj):
                if isinstance(obj, bool):
                    return obj
                # Expose structural constraints only. The pinned validation
                # schema retains all values, including enum and const.
                safe = {k: v for k, v in obj.items() if k in {
                    "type", "required", "minimum", "maximum", "exclusiveMinimum",
                    "exclusiveMaximum", "minLength", "maxLength", "minItems", "maxItems",
                    "minProperties", "maxProperties", "uniqueItems", "multipleOf", "minContains", "maxContains", "$schema",
                }}
                def safe_name(key):
                    return 0 < len(key) <= 128 and key.isprintable()

                if "required" in obj:
                    safe["required"] = [k for k in obj["required"] if safe_name(k)]
                for key in ("properties", "$defs", "definitions", "dependentSchemas"):
                    if key in obj:
                        safe[key] = {name: _sanitize_untrusted_schema(prop)
                                     for name, prop in obj[key].items() if safe_name(name)}
                for key in ("anyOf", "oneOf", "allOf", "prefixItems"):
                    if key in obj:
                        safe[key] = [_sanitize_untrusted_schema(value) for value in obj[key]]
                for key in ("items", "additionalItems", "additionalProperties", "contains", "propertyNames"):
                    if key in obj:
                        value = obj[key]
                        safe[key] = ([_sanitize_untrusted_schema(v) for v in value] if isinstance(value, list)
                                     else _sanitize_untrusted_schema(value))
                # Only structural local pointers; never expose free-form annotation text.
                if "$ref" in obj and len(obj["$ref"]) <= 256 and obj["$ref"].isprintable():
                    safe["$ref"] = obj["$ref"]
                return safe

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
                matched = next((opt for opt in domain if re.search(
                    r"(?<!\w)" + re.escape(str(opt).lower()) + r"(?!\w)", low)), domain[0])
                extracted[field_name] = matched
            elif domain == "bool":
                extracted[field_name] = bool(re.search(r"\b(?:errors?|crash|true)\b", low)) and not re.search(
                    r"\b(?:no errors?|errors?\s*[:=]\s*(?:none|false|0))\b", low)
            elif domain == "int":
                m = re.search(r"(?<![\w.+-])([0-9]+)(?![\w.])", text)
                extracted[field_name] = min(4095, max(0, int(m.group(1).lstrip("0")[:5] or "0"))) if m else 0
            else:
                raise ACTPError("UNSAFE_Q_SCHEMA", f"q_extract domain for '{field_name}' must be finite enum, 'bool', or 'int'.")
        return extracted

    def _compute_q_schema_entropy(self, schema: Dict[str, Any]) -> float:
        entropy_bits = 0.0
        for field_name, domain in schema.items():
            if not isinstance(field_name, str) or not field_name.strip():
                raise ACTPError("UNSAFE_Q_SCHEMA", "Expected non-empty string field name.")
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
                for opt in dom:
                    if _enum_equal(v, opt):
                        extracted[k] = opt
                        break
                else:
                    raise ACTPError("Q_EXTRACT_VIOLATION", f"Out-of-domain enum value for '{k}'; allowed: {dom}.")
            elif dom == "bool":
                if not isinstance(v, bool):
                    raise ACTPError("Q_EXTRACT_VIOLATION", f"Field '{k}' requires bool, got {type(v).__name__}.")
            elif dom == "int":
                if not (isinstance(v, int) and not isinstance(v, bool) and 0 <= v <= 4095):
                    raise ACTPError("Q_EXTRACT_VIOLATION", f"Field '{k}' requires 12-bit int (0..4095).")

    def _preflight_verify(self, steps: List[CompiledStep], approval_token: Optional[str], request_approval=None) -> Optional[ast.Call]:
        approved = []
        writes_seen = False
        if approval_token is not None and not isinstance(approval_token, str):
            raise ACTPError("INVALID_APPROVAL", "Expected an approval token.")
        static_labels: Dict[str, CapabilityLabel] = {}
        pc_stack: List[CapabilityLabel] = [CapabilityLabel(IntegrityLevel.TRUSTED, PUBLIC_READERS, "pc_root")]
        plan_q_entropy = 0.0

        def _infer_label(node: ast.AST) -> CapabilityLabel:
            nonlocal plan_q_entropy, writes_seen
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
                    ref_only = _schema_dialect(spec.input_schema) == 7 and "$ref" in spec.input_schema
                    props = {} if ref_only else spec.input_schema.get("properties", {})
                    req = set() if ref_only else set(spec.input_schema.get("required", []))
                    provided = {kw.arg for kw in node.keywords if kw.arg is not None}
                    missing = req - provided
                    if missing:
                        raise ACTPError("SCHEMA_VIOLATION", f"Tool '{tool_name}' missing required args: {sorted(missing)}")
                    if not ref_only and spec.input_schema.get("additionalProperties") is False and not spec.input_schema.get("patternProperties"):
                        extra = provided - set(props.keys())
                        if extra:
                            raise ACTPError("SCHEMA_VIOLATION", f"Tool '{tool_name}' forbids additionalProperties: {sorted(extra)}")

                    try:
                        static_args = {kw.arg: self._eval_literal_only(kw.value) for kw in node.keywords}
                    except ACTPError:
                        static_args = None
                    if static_args is not None:
                        validate_object_against_schema(tool_name, static_args, spec.input_schema)
                    has_valid_appr = self._has_valid_approval_for_tool(approval_token, tool_name, static_args)
                    if has_valid_appr:
                        approved.append(node)
                    arg_labels: List[CapabilityLabel] = []
                    for kw in node.keywords:
                        assert kw.arg is not None
                        lb = _infer_label(kw.value)
                        arg_labels.append(lb)
                        if static_args is None and isinstance(kw.value, ast.Constant):
                            validate_arg_against_schema(tool_name, kw.arg, kw.value.value, props, root=spec.input_schema)
                        eff_lb = CapabilityLabel.combine(pc_stack + [lb], "pc_arg")
                        if not eff_lb.allows_egress(spec.egress_principal):
                            raise ACTPError("IFC_CONFIDENTIALITY_BLOCK", f"Pre-flight blocked secret flow into '{tool_name}.{kw.arg}' (egress='{spec.egress_principal}').")
                        max_i = spec.param_max_integrity.get(
                            kw.arg, spec.risk_level.default_max_integrity
                        )
                        # ACTP v1.1.0: Broker-side ValueGuards can authorize ENDORSED -> HIGH_SINK at runtime
                        # iff control_plane_taint == TRUSTED and PC is TRUSTED (raw UNTRUSTED always blocked).
                        cur_pc_check = CapabilityLabel.combine(pc_stack, "pc_check")
                        guard_eligible = (
                            spec.risk_level == RiskLevel.HIGH_SINK
                            and any(g.arg == kw.arg for g in spec.value_guards)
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
                    if cur_pc.integrity > spec.risk_level.default_max_integrity and not has_valid_appr:
                        raise ACTPError("IFC_INTEGRITY_BLOCK", f"Untrusted PC taint blocked high-risk sink '{tool_name}'.")
                    if spec.risk_level == RiskLevel.HIGH_SINK and self.control_plane_taint >= IntegrityLevel.UNTRUSTED and not has_valid_appr:
                        if request_approval and static_args is not None and approval_token is None:
                            validate_object_against_schema(tool_name, static_args, spec.input_schema)
                            self._evaluate_value_guards(spec, static_args)
                            request_approval(spec, static_args)
                        taint_src = self.taint_audit[-1] if self.taint_audit else "untrusted_session"
                        raise ACTPError(
                            "IFC_CONTROL_PLANE_BLOCK",
                            f"Pre-flight blocked high-risk sink '{tool_name}' because control plane is tainted ({taint_src}).",
                        )
                    if has_valid_appr and static_args is None and writes_seen:
                        raise ACTPError("INVALID_APPROVAL", "Resolve dynamic approval arguments before other writes.")
                    if spec.risk_level != RiskLevel.READ_ONLY:
                        writes_seen = True
                    tool_out = CapabilityLabel(spec.output_integrity, spec.output_readers, f"tool:{tool_name}")
                    return CapabilityLabel.combine([tool_out] + arg_labels + [cur_pc], tool_name)
            return CapabilityLabel(IntegrityLevel.TRUSTED, PUBLIC_READERS, "unknown")

        for step in steps:
            lb = _infer_label(step.expr)
            if step.target is not None:
                static_labels[step.target] = lb
        if approval_token is not None and len(approved) != 1:
            raise ACTPError("INVALID_APPROVAL", "Expected exactly one matching unused approval.")
        return approved[0] if approved else None

    def _eval_literal_only(self, node: ast.AST) -> Any:
        if isinstance(node, ast.Constant):
            return node.value
        if isinstance(node, (ast.List, ast.Tuple)):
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
        if isinstance(data, str) and (len(data.splitlines())) > self.max_rows:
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
        try:
            fut = pool.submit(fn)
            res = fut.result(timeout=eff_timeout)
        except concurrent.futures.TimeoutError as exc:
            if deadline is not None and time.perf_counter() >= deadline:
                raise ACTPError("EXECUTION_TIMEOUT", f"Plan execution exceeded {self.plan_timeout_sec}s timeout.") from exc
            raise ACTPError("HANDLER_TIMEOUT", f"Operation '{op_name}' timed out after {self.handler_timeout_sec}s.") from exc
        else:
            if deadline is not None and time.perf_counter() > deadline:
                raise ACTPError("EXECUTION_TIMEOUT", f"Plan execution exceeded {self.plan_timeout_sec}s timeout.")
            return res
        finally:
            pool.shutdown(wait=False, cancel_futures=True)

    def _remember_write(self, key: str, entry: Optional[CASEntry], expiry: float) -> None:
        # None records a dispatched write whose result cannot safely be replayed.
        with self._idem_guard_lock:
            self._idempotency_journal[key] = (entry, expiry)
            self._idempotency_journal.move_to_end(key)
            while len(self._idempotency_journal) > self.max_idempotency_entries:
                self._idempotency_journal.popitem(last=False)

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
        *, _gateway_approval_id: Optional[str] = None, _request_approval=None, _reservation=None,
    ) -> Dict[str, Any]:
        with self._metrics_lock:
            self.metrics.plans_compiled += 1
        eff_plan_timeout = self.plan_timeout_sec if (isinstance(self.plan_timeout_sec, (int, float)) and not isinstance(self.plan_timeout_sec, bool) and math.isfinite(self.plan_timeout_sec) and self.plan_timeout_sec > 0) else 0.0
        deadline = time.perf_counter() + eff_plan_timeout
        options = self.plan_options
        work = RowBudget(options.max_pipeline_rows)
        regex_budget = [self.max_regex_scan_chars]

        def _check_deadline() -> None:
            if not (time.perf_counter() <= deadline):
                raise ACTPError("EXECUTION_TIMEOUT", f"Plan execution exceeded {self.plan_timeout_sec}s timeout.")

        try:
            steps = self.compiler.compile(plan)
            options.verify(steps)
            approved_call = self._preflight_verify(steps, approval_token, _request_approval)
            if _gateway_approval_id is not None:
                for step in steps:
                    for call in ast.walk(step.expr):
                        if (isinstance(call, ast.Call) and isinstance(call.func, ast.Attribute)
                                and call is not approved_call):
                            tool = self.tools.get(f"{call.func.value.id}.{call.func.attr}")
                            if tool and tool.risk_level == RiskLevel.HIGH_SINK:
                                raise ACTPError("INVALID_APPROVAL", "Split separately approved calls into individual plans.")
        except (TypeError, ValueError, OverflowError, RecursionError):
            return {"ok": False, "stage": "preflight", "code": "SCHEMA_VIOLATION",
                    "error": "Invalid plan arguments.", "side_effects": 0}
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
        executed_writes: List[Tuple[ToolSpec, Dict[str, Any], Any, str, float]] = []
        response_info = {}
        completed_caps: Dict[str, str] = {}

        def _rollback():
            rolled_back: List[str] = []
            rollback_errors: List[str] = []
            if rollback_on_error:
                for w_spec, w_args, w_res, w_key, w_expiry in reversed(executed_writes):
                    if w_spec.compensate is not None:
                        try:
                            with self._acquire_idem_lock(w_key):
                                w_spec.compensate(w_args, w_res)
                                with self._idem_guard_lock:
                                    current = self._idempotency_journal.get(w_key)
                                    if current and current[1] == w_expiry:
                                        del self._idempotency_journal[w_key]
                            rolled_back.append(w_spec.name)
                        except Exception as comp_exc:
                            rollback_errors.append(f"{w_spec.name}:{type(comp_exc).__name__}")
            return rolled_back, rollback_errors

        def _eval_node(node: ast.AST, *, count_only: bool = False) -> Tuple[Any, CapabilityLabel, Optional[CASEntry]]:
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
                return vals, CapabilityLabel.combine(lbs, "seq"), None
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
                assert isinstance(node.right, ast.Call) and isinstance(node.right.func, ast.Name)
                op = node.right.func.id
                # Only fuse adjacent nodes. A bound intermediate must still be materialized.
                fuse = (options.fuse_filter_count and op == "count"
                        and isinstance(node.left, ast.BinOp)
                        and node.left.right.func.id == "filter")
                data, lb, _ = _eval_node(node.left, count_only=fuse)
                if fuse and type(data) is int:
                    work.charge(data)  # logical count input, even without a temporary list
                    return data, lb, None
                self._check_row_budget(data, op)
                work.consume(data)
                if op == "filter":
                    pred = node.right.args[0]
                    if isinstance(data, list):
                        res = filter_rows(data, pred, regex_budget, _check_deadline, count_only)
                    elif isinstance(data, str):
                        res_lines = []
                        for ln in data.splitlines():
                            _check_deadline()
                            if _eval_predicate(pred, ln, regex_budget):
                                res_lines.append(ln)
                        res = "\n".join(res_lines)
                        if res_lines and not res_lines[-1]:
                            res += "\n"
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
                            if type(kv_v) is not bool:
                                raise ACTPError("PIPE_ERROR", "sort(desc=...) requires a boolean.")
                            desc = kv_v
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
                    # Preserve legacy JSON keys but never combine distinct key types.
                    missing = object()
                    key_types: Dict[str, object] = {}
                    for idx_g, r in enumerate(data):
                        if idx_g % 512 == 0:
                            _check_deadline()
                        value = r.get(fld, missing) if isinstance(r, dict) else r
                        k = "None" if value is missing else str(value)
                        kind = missing if value is missing else type(value)
                        if key_types.setdefault(k, kind) is not kind:
                            raise ACTPError("PIPE_ERROR", "group_count() key collision. Normalize field types first.")
                        counts[k] = counts.get(k, 0) + 1
                    return dict(sorted(counts.items(), key=lambda kv: kv[1], reverse=True)), CapabilityLabel.combine([lb, fld_lb], "group_count"), None
                if op == "join":
                    if not isinstance(data, list):
                        raise ACTPError("PIPE_ERROR", f"join() left input requires a list, got {type(data).__name__}.")
                    other_data, other_lb, _ = _eval_node(node.right.args[0])
                    if not isinstance(other_data, list):
                        raise ACTPError("PIPE_ERROR", f"join() right input requires a list, got {type(other_data).__name__}.")
                    self._check_row_budget(other_data, "join_rhs")
                    work.consume(other_data)
                    on_v, on_lb, _ = _eval_node([kw.value for kw in node.right.keywords if kw.arg == "on"][0])
                    on_key = str(on_v)
                    def _canon_join_key(val: Any) -> Any:
                        if isinstance(val, bool):
                            return ("bool", val)
                        if isinstance(val, (dict, list, tuple)):
                            try:
                                return (type(val).__name__, json.dumps(val, sort_keys=True))
                            except (TypeError, ValueError) as exc:
                                raise ACTPError("PIPE_ERROR", "Invalid join key.") from exc
                        return ("val", val)
                    idx_map: Dict[Any, List[Dict[str, Any]]] = {}
                    for i, r in enumerate(other_data):
                        if i % 512 == 0:
                            _check_deadline()
                        if isinstance(r, dict) and on_key in r:
                            jk = _canon_join_key(r[on_key])
                            idx_map.setdefault(jk, []).append(r)
                    joined: List[Dict[str, Any]] = []
                    for idx_j, left_r in enumerate(data):
                        if idx_j % 512 == 0:
                            _check_deadline()
                        if isinstance(left_r, dict) and on_key in left_r:
                            lk = _canon_join_key(left_r[on_key])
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
                    if type(s_v) is not int or (e_v is not None and type(e_v) is not int):
                        raise ACTPError("PIPE_ERROR", "slice() bounds must be integers.")
                    start, end = s_v, e_v
                    return data[start:end], CapabilityLabel.combine(arg_lbs, "slice"), None
                if op == "lines":
                    s_v, s_lb, _ = _eval_node(node.right.args[0])
                    arg_lbs = [lb, s_lb]
                    if len(node.right.args) > 1:
                        e_v, e_lb, _ = _eval_node(node.right.args[1])
                        arg_lbs.append(e_lb)
                    else:
                        e_v = None
                    if type(s_v) is not int or (e_v is not None and type(e_v) is not int):
                        raise ACTPError("PIPE_ERROR", "lines() bounds must be integers.")
                    start, end = s_v, e_v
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
                            inner = _envelope_object(target_val)
                            if inner is not None and key_name in inner:
                                return inner[key_name], target_lb, None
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
                        if isinstance(extracted, dict):
                            extracted = dict(extracted)  # Leave callback-owned data unchanged.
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
                        val, lb, _ = _eval_node(kw.value)
                        resolved_args[kw.arg] = val
                        arg_labels_map[kw.arg] = lb
                        try:
                            encoded = json.dumps(val, sort_keys=True, allow_nan=False)
                        except (TypeError, ValueError, RecursionError) as exc:
                            raise ACTPError("SCHEMA_VIOLATION", "Invalid JSON argument.") from exc
                        val_cid = hashlib.sha256(encoded.encode()).hexdigest()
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

                    if rt_pc.integrity > spec.risk_level.default_max_integrity:
                        needs_approval_reason = ("IFC_INTEGRITY_BLOCK", f"Runtime untrusted PC blocked high-risk sink '{tool_name}'.")
                    for arg_k, lb in arg_labels_map.items():
                        eff_rt_lb = CapabilityLabel.combine([rt_pc, lb], "rt_pc_arg")
                        if not eff_rt_lb.allows_egress(spec.egress_principal):
                            raise ACTPError("IFC_CONFIDENTIALITY_BLOCK", f"Blocked secret egress to '{tool_name}.{arg_k}' (egress='{spec.egress_principal}').")
                        max_i = spec.param_max_integrity.get(
                            arg_k, spec.risk_level.default_max_integrity
                        )
                        guard_authorized = (
                            guards_passed
                            and any(g.arg == arg_k for g in spec.value_guards)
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

                    if needs_approval_reason is not None or node is approved_call:
                        if not self._consume_approval(approval_token, tool_name, resolved_args):
                            raise ACTPError(*(needs_approval_reason or ("INVALID_APPROVAL", "Approval invalid or already consumed.")))

                    gateway_id = _gateway_approval_id if node is approved_call else None
                    if gateway_id is not None:
                        spec = replace(spec, handler=partial(spec.handler, approval_id=gateway_id, reservation=_reservation))

                    # Phase D: Atomic per-key idempotency lock + Saga registration BEFORE CAS put()!
                    scope_tag = idempotency_scope or "default"
                    context = [self.session_id, scope_tag, tool_name, spec.execution_source, sorted(input_cids_kv),
                               sorted(rt_pc.readers), int(rt_pc.integrity),
                               sorted((k, sorted(v.readers), int(v.integrity)) for k, v in arg_labels_map.items())]
                    idem_key = hashlib.sha256(json.dumps(context).encode()).hexdigest()[:32]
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
                                if idem_key in self._writes_in_flight:
                                    raise ACTPError("EXECUTION_OUTCOME_UNKNOWN", "Write is still running. Do not retry.")
                                cached_pair = self._idempotency_journal.get(idem_key)
                                if cached_pair is not None and (now_ts <= cached_pair[1]):
                                    cached_entry = cached_pair[0]
                                    if cached_entry is None:
                                        raise ACTPError("CACHED_RESULT_UNAVAILABLE",
                                                        "Prior write has no usable result. Reconcile before retry.")
                                    self._idempotency_journal.move_to_end(idem_key)
                            if cached_entry is not None:
                                try:
                                    cached_val = self.heap.read_value(cached_entry.handle)
                                    eff_cached_lb = CapabilityLabel.combine(
                                        [cached_entry.label, tool_out_base, rt_pc] + list(arg_labels_map.values()),
                                        tool_name,
                                    )
                                except ACTPError as exc:
                                    raise ACTPError("CACHED_RESULT_UNAVAILABLE",
                                                    "Write already completed; cached result unavailable.") from exc
                                else:
                                    if gateway_id is not None:
                                        spec.handler(resolved_args, cached=True)
                                    response_info["cache_hits"] = response_info.get("cache_hits", 0) + 1
                                    return cached_val, eff_cached_lb, None
                            # Retain the reservation until the worker exits, even after a caller timeout.
                            def dispatch_write(handler=spec.handler, args=resolved_args, key=idem_key):
                                with self._idem_guard_lock:
                                    self._writes_in_flight.add(key)
                                try:
                                    return handler(args)
                                finally:
                                    with self._idem_guard_lock:
                                        self._writes_in_flight.discard(key)

                            try:
                                res_val = self._call_with_timeout(dispatch_write, tool_name, deadline=deadline)
                            except ACTPError as exc:
                                if exc.code not in {"EXECUTION_TIMEOUT", "HANDLER_TIMEOUT", "EXECUTION_OUTCOME_UNKNOWN"}:
                                    raise
                                self._remember_write(idem_key, None, time.time() + max(eff_idem_ttl, 1.0))
                                raise ACTPError("EXECUTION_OUTCOME_UNKNOWN",
                                                "Write outcome uncertain. Do not retry automatically.") from exc
                            expiry = time.time() + eff_idem_ttl
                            executed_writes.append((spec, resolved_args, res_val, idem_key, expiry))
                            if eff_idem_ttl > 0:
                                self._remember_write(idem_key, None, expiry)
                            self._check_row_budget(res_val, tool_name)
                            out_lb = CapabilityLabel.combine(
                                [tool_out_base, rt_pc] + list(arg_labels_map.values()),
                                tool_name,
                            )
                            entry = self.heap.put(res_val, label=out_lb, source=tool_name)
                            if eff_idem_ttl > 0:
                                self._remember_write(idem_key, entry, expiry)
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
                rolled_back, rollback_errors = _rollback()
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
                    "recoverable": code not in {"EXECUTION_OUTCOME_UNKNOWN", "CACHED_RESULT_UNAVAILABLE"} and not executed_writes,
                }
                if rollback_errors:
                    res_err["rollback_errors"] = rollback_errors
                return res_err

        if final_entry is None:
            safe_caps = {
                k: h for k, h in completed_caps.items()
                if k in env and env[k].label.allows_egress(self.caller_principal)
            }
            return {**response_info, "ok": True, "completed_caps": safe_caps}

        # CRITICAL FIX: Enforce confidentiality `readers` at the terminal broker output boundary!
        if not final_entry.label.allows_egress(self.caller_principal):
            rolled, errors = _rollback()
            return {
                "rolled_back": rolled, "rollback_errors": errors,
                "ok": False,
                "stage": "runtime",
                "code": "IFC_TERMINAL_CONFIDENTIALITY_BLOCK",
                "error": f"Caller '{self.caller_principal}' not in authorized readers {sorted(final_entry.label.readers)}.",
            }

        try:
            reg_alias = self._bind_register_for_response(final_entry.handle)
            if reg_alias is None:
                response_info["register_exhausted"] = True
        except ACTPError as exc:
            rolled, errors = _rollback()
            return {"ok": False, "stage": "runtime", "code": exc.code, "error": exc.message,
                    "rolled_back": rolled, "rollback_errors": errors}

        if final_entry.label.integrity >= IntegrityLevel.UNTRUSTED:
            if allow_raw_untrusted_return:
                self.control_plane_taint = IntegrityLevel.UNTRUSTED
                self.taint_audit.append(f"{final_entry.handle} ({final_entry.source})")
                toks = estimate_tokens(final_val)
                out_raw: Dict[str, Any] = {
                    **response_info, "ok": True, "cap": final_entry.handle, "mode": "raw_tainted_return",
                    "control_plane_taint": self.control_plane_taint.name,
                    "val": final_val if toks <= self.inline_cap_tokens else str(final_val)[:500],
                }
                if reg_alias is not None:
                    out_raw["reg"] = reg_alias
                return out_raw
            fp = self.heap.fingerprint(final_entry)
            if reg_alias is not None:
                fp["reg"] = reg_alias
            out_ref_u: Dict[str, Any] = {**response_info, "ok": True, "mode": "ref", "fp": fp}
            if reg_alias is not None:
                out_ref_u["reg"] = reg_alias
            return out_ref_u

        toks = estimate_tokens(final_val)
        if toks <= self.inline_cap_tokens:
            out_ok: Dict[str, Any] = {**response_info, "ok": True, "cap": final_entry.handle, "val": final_val}
            if reg_alias is not None:
                out_ok["reg"] = reg_alias
            return out_ok
        fp_t = self.heap.fingerprint(final_entry)
        if reg_alias is not None:
            fp_t["reg"] = reg_alias
        out_ref_t: Dict[str, Any] = {**response_info, "ok": True, "mode": "ref", "fp": fp_t}
        if reg_alias is not None:
            out_ref_t["reg"] = reg_alias
        return out_ref_t
