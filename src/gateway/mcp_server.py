"""Dual-Era ACTP MCP Server (2026-07-28 + Legacy) over Streamable HTTP, UDS, and Stdio."""

from __future__ import annotations

import http.server
import math
import re
import json
import os
import socket
import socketserver
import stat
import sys
import threading
import weakref
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Set, Tuple

import time
from ..actp_extensions import autogate_infer_policy
from ..schema import ValueGuard, check_static_guards
from .. import __version__ as ACTP_VERSION
from ..actp_core import (
    ACTPBroker,
    ACTPError,
    IntegrityLevel,
    PUBLIC_READERS,
    RiskLevel,
    SQLiteCASBackend,
    ToolSpec,
    validate_object_against_schema,
)
from .auth import (
    LOOPBACK_HOSTS,
    PrincipalContext,
    TokenManager,
    escape_terminal,
    redact_sensitive,
    validate_host_header,
    validate_origin_header,
)
from .binding import (
    LEGACY_MCP_VERSION,
    LEGACY_MCP_VERSIONS,
    MODERN_MCP_VERSION,
    UpstreamBinder,
    UpstreamTransportUncertainError,
    UpstreamToolResultError,
)
from .crypto import KeyRing, reject_symlinks, check_database_paths
from .policies import PolicyConfig, load_policies
from .registry import GatewayRegistry


SUPPORTED_MCP_VERSIONS: Tuple[str, ...] = (MODERN_MCP_VERSION, *LEGACY_MCP_VERSIONS)
MAX_HTTP_BODY_BYTES = 2 * 1024 * 1024  # 2 MiB per JSON-RPC request


NATIVE_TOOLS_SCHEMA: List[Dict[str, Any]] = [
    {
        "name": "actp.find",
        "annotations": {"readOnlyHint": True, "destructiveHint": False, "idempotentHint": True, "openWorldHint": False},
        "description": (
            "Discover tools or incremental registry changes since a revision. "
            "Supports query search (detail='compact'|'full'|'catalog') and delta sync via since_rev."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "query": {"type": "string", "description": "Search query or '*' for all tools"},
                "detail": {"type": "string", "enum": ["compact", "full", "catalog"]},
                "k": {"type": "integer", "minimum": 1, "maximum": 100},
                "since_rev": {"type": ["integer", "null"], "minimum": 0},
                "namespace": {"type": ["string", "null"]},
                "limit": {"type": "integer", "minimum": 1, "maximum": 200},
                "offset": {"type": "integer", "minimum": 0},
            },
        },
    },
    {
        "name": "actp.run",
        "annotations": {"readOnlyHint": False, "destructiveHint": True, "idempotentHint": False, "openWorldHint": True},
        "description": (
            "Run an ACTP-IR plan in the broker (information-flow checks, approvals). "
            "Syntax: `x = ns.tool(k=v); return x | op`. Keyword args only; no loops, if, import or arithmetic. "
            "Pipes: filter(field == 'a' and n > 5 and contains(msg, 's')), select('a','b'), sort('n', desc=True), "
            "group_count('a'), join(y, on='id'), slice(0,10), count(). "
            "Functions: get(x,'key'), q_extract(x, schema={'f': ['a','b'], 'n': 'int', 'ok': 'bool'}), cap('$0'). "
            "get(x,'key') also reads keys inside MCP result envelopes. "
            "mode=ref means the value is withheld: pipe it further or q_extract finite values (int is 0..4095), e.g. q_extract({'n': count}, schema={'n': 'int'})."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "plan": {"type": "string", "description": "ACTP-IR program string"},
                "session_handle": {"type": "string", "description": "Optional principal-scoped session handle"},
                "approval_id": {"type": ["string", "null"], "description": "Optional approved apr_* ID for retry-match"},
            },
            "required": ["plan"],
        },
    },
]


def _jsonrpc_ok(req_id: Any, result: Any, protocol_version: str = MODERN_MCP_VERSION) -> Dict[str, Any]:
    if isinstance(result, dict):
        meta = dict(result.get("_meta", {}))
        meta["io.modelcontextprotocol/serverInfo"] = {
            "name": "actp-gateway",
            "version": ACTP_VERSION,
        }
        meta["io.modelcontextprotocol/protocolVersion"] = protocol_version
        result = {**result, "_meta": meta}
    return {"jsonrpc": "2.0", "id": req_id, "result": result}


def _jsonrpc_err(req_id: Any, code: int, message: str, data: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    err: Dict[str, Any] = {"code": code, "message": message}
    if data is not None:
        err["data"] = data
    return {"jsonrpc": "2.0", "id": req_id, "error": err}


def _extract_fields(data, schema):
    """Offline gateway extraction requires explicit, unambiguous field values."""
    if isinstance(data, dict) and isinstance(data.get("structuredContent"), dict):
        data = data["structuredContent"]
    elif isinstance(data, dict) and isinstance(data.get("content"), list):
        content = data["content"]
        if len(content) == 1 and isinstance(content[0], dict) and content[0].get("type") == "text":
            data = content[0].get("text")
    if isinstance(data, str):
        try:
            def unique_fields(pairs):
                obj = dict(pairs)
                if len(obj) != len(pairs):
                    raise ACTPError("Q_EXTRACT_VIOLATION", "Expected unique field assignments.")
                return obj
            data = json.loads(data, object_pairs_hook=unique_fields)
        except RecursionError as exc:
            raise ACTPError("Q_EXTRACT_VIOLATION", "Input exceeds JSON nesting limit.") from exc
        except ValueError:
            fields = {}
            for line in data.splitlines():
                if not line.strip():
                    continue
                pair = re.fullmatch(r"\s*([\w.-]+)\s*[:=]\s*(.*?)\s*", line)
                if not pair or pair[1] in fields:
                    raise ACTPError("Q_EXTRACT_VIOLATION", "Expected unique field assignments.")
                fields[pair[1]] = pair[2]
            data = fields
    if not isinstance(data, dict):
        raise ACTPError("Q_EXTRACT_VIOLATION", "Expected structured fields or an extraction callback.")
    from ..schema import _validate_tree
    _validate_tree(data)
    result = {}
    for name, domain in schema.items():
        if name not in data:
            raise ACTPError("Q_EXTRACT_VIOLATION", "Missing requested field.")
        value = data[name]
        if isinstance(value, str):
            if domain == "bool" and value.lower() in ("true", "false"):
                value = value.lower() == "true"
            elif domain == "int" and re.fullmatch(r"[0-9]{1,4}", value):
                value = int(value)
        result[name] = value
    return result  # The broker validates every output against its finite domain.


class _PolicyBusy(ValueError):
    pass


class ACTPGatewayEngine:
    """Core execution engine shared by `/mcp` (Native), `/mcp/compat` (Compat), and Stdio."""

    def __init__(
        self,
        *,
        home_dir: Optional[Path] = None,
        gateway_id: str = "local",
        q_llm_extractor: Optional[Callable[[Any, Dict[str, Any]], Dict[str, Any]]] = None,
        upstream_invoker: Optional[Callable[[Dict[str, Any], str, Dict[str, Any]], Any]] = None,
    ) -> None:
        self.home_dir = Path(home_dir) if home_dir else None
        self.gateway_id = gateway_id
        self.keyring = KeyRing(self.home_dir)
        self.tokens = TokenManager(self.home_dir)
        self.policy: PolicyConfig = load_policies(self.home_dir)
        self.registry = GatewayRegistry(self.home_dir)
        self.binder = UpstreamBinder(self.registry, self.policy)
        self._custom_invoker = upstream_invoker
        self._extractor = q_llm_extractor or _extract_fields
        self._last_use = {}
        self._active = {}
        self._session_taint = {}
        self._principal_limit = 32
        self._lock = threading.RLock()
        self._brokers: Dict[Tuple[str, str], Tuple[ACTPBroker, int]] = {}
        self._cas_backend: Optional[SQLiteCASBackend] = None
        if self.policy.cas_mode == "persistent":
            cas_path = self.keyring.home_dir / "cas.db"
            check_database_paths(cas_path)
            self._cas_backend = SQLiteCASBackend(str(cas_path))
            if os.name == "posix" and cas_path.exists():
                os.chmod(cas_path, 0o600)

    def close(self) -> None:
        with self._lock:
            for broker, _ in self._brokers.values():
                try:
                    broker.close()
                except Exception:
                    pass
            self._brokers.clear()
            if self._cas_backend is not None:
                self._cas_backend.close()
        self.registry.close()

    def reload_policy(self) -> PolicyConfig:
        with self._lock:
            updated = load_policies(self.home_dir, initialize=False)
            if updated.cas_mode != self.policy.cas_mode:
                raise ValueError("Restart gateway to change cas_mode")
            if updated.policy_revision != self.policy.policy_revision:
                if self._active or any(b._writes_in_flight for b, _ in self._brokers.values()):
                    raise _PolicyBusy("Policy transition pending active requests")
                for key, (broker, _) in self._brokers.items():
                    if broker.control_plane_taint == IntegrityLevel.UNTRUSTED:
                        self._session_taint[key] = self._last_use[key]
                self._brokers.clear()
                self._last_use.clear()
            self.policy = updated
            self.binder.policy = self.policy
            return self.policy

    def _resolve_session_id(self, principal: PrincipalContext, session_handle: Optional[str]) -> str:
        """Bind session_id strictly under principal_id so harnesses cannot cross-contaminate."""
        if session_handle is not None and (not isinstance(session_handle, str) or not session_handle.strip()
                                           or session_handle != session_handle.strip()):
            raise ACTPError("INVALID_PARAMS", "Expected a non-empty session handle without outer whitespace.")
        if session_handle and len(session_handle) > 64:
            raise ACTPError("INVALID_PARAMS", "Session handle exceeds 64 characters.")
        clean = session_handle or "default"
        if ":" in principal.principal_id or ":" in clean:
            # Legacy IDs always contain a colon. Use a disjoint namespace.
            return "v2-" + json.dumps([principal.principal_id, clean]).encode().hex()
        return f"{principal.principal_id}:{clean}"

    def _invoke_source(self, source: Dict[str, Any], raw_name: str, args: Dict[str, Any]) -> Any:
        if self._custom_invoker is not None:
            return self._custom_invoker(source, raw_name, args)
        return self.binder.invoke_upstream_tool(source, raw_name, args)

    def _record_success(self, aid, jid, out):
        try:
            json.dumps(out, allow_nan=False, sort_keys=True, ensure_ascii=False).encode()
        except (TypeError, ValueError, RecursionError) as exc:
            raise UpstreamTransportUncertainError("Result could not be serialized") from exc
        self.registry.complete_execution(aid, jid, "CONSUMED", result=out)

    def _effective_risk(self, t: Dict[str, Any], policy=None) -> RiskLevel:
        policy = policy or self.policy
        return RiskLevel[policy.registry_risk(t)]

    def _get_or_build_broker(self, principal: PrincipalContext, session_id: str) -> ACTPBroker:
        cur_rev = self.registry.current_revision()
        key = (principal.principal_id, session_id)
        with self._lock:
            now = time.monotonic()
            for old_key, last in list(self._session_taint.items()):
                if now - last >= max(3600, self.policy.cas_ttl_sec):
                    del self._session_taint[old_key]
            for old_key, last in list(self._last_use.items()):
                if now - last >= max(3600, self.policy.cas_ttl_sec) and not self._active.get(old_key):
                    old = self._brokers.get(old_key)
                    if old and not old[0]._writes_in_flight:
                        del self._brokers[old_key]
                        del self._last_use[old_key]
            cached = self._brokers.get(key)
            if cached is None and sum(k[0] == key[0] and k != key for k in self._brokers.keys() | self._session_taint.keys()) >= self._principal_limit:
                raise ACTPError("SESSION_LIMIT", "Principal session capacity reached.")
            if cached is not None and cached[1] == cur_rev:
                self._last_use[key] = now
                return cached[0]

            if cached and (self._active.get(key) or cached[0]._writes_in_flight):
                raise ACTPError("REGISTRY_CHANGED", "Retry after outstanding calls complete.")
            if cached is None and key not in self._session_taint and len(self._brokers) + len(self._session_taint) >= 256:
                raise ACTPError("SESSION_LIMIT", "Gateway session capacity reached.")
            _, session_secret = self.keyring.derive_secret(
                gateway_id=self.gateway_id,
                principal_id=principal.principal_id,
                session_id=session_id,
                # A persisted capability must not recover labels minted under
                # older IFC semantics or a different effective trust policy.
                purpose=f"cas-session-ifc-v1:{self.policy.policy_revision}",
            )
            broker = ACTPBroker(
                caller_principal=principal.principal_id,
                session_id=session_id,
                session_secret=session_secret,
                storage_backend=self._cas_backend,
                q_llm_extractor=self._extractor,
                plan_timeout_sec=60.0,
                handler_timeout_sec=45.0,
            )

            # A retired broker can still serve an in-flight call. Its spill directory
            # belongs to the broker, while the persistent backend is shared.
            broker.heap.ttl_sec = self.policy.cas_ttl_sec
            weakref.finalize(broker, broker.heap._spill_dir.cleanup)
            policy_revision = self.policy.policy_revision
            # Register all active registry tools authorized for this principal
            sources_cache: Dict[str, Dict[str, Any]] = {}
            for t in self.registry.list_tools(include_deleted=False):
                tname = str(t["tool_name"])
                if not self.policy.is_principal_allowed(principal.principal_id, tname):
                    continue
                sid = str(t["source_id"])
                if sid not in sources_cache:
                    src = self.registry.get_source_by_id(sid)
                    if src:
                        sources_cache[sid] = src
                source = sources_cache.get(sid)
                if not source:
                    continue

                risk_enum = self._effective_risk(t)
                integ_enum = IntegrityLevel[self.policy.default_integrity]
                readers, egress = PUBLIC_READERS, self.policy.egress_principal
                if self.policy.use_autogate:
                    # Older registries already contain the original name, schema and
                    # summary needed to reconstruct reader and egress constraints.
                    ifc = (json.loads(t["autogate_ifc_json"]) if t.get("autogate_ifc_json")
                           else autogate_infer_policy({
                               "name": f"{t['namespace']}.{t['raw_name']}", "description": t["summary"],
                               "inputSchema": t["input_schema"],
                           }))
                    readers = frozenset(ifc["output_readers"])
                    egress = ifc["egress_principal"]
                raw_name = str(t["raw_name"])
                schema_fp = str(t["schema_fingerprint"])

                def _make_handler(
                    _src: Dict[str, Any],
                    _raw: str,
                    _tname: str,
                    _sid: str,
                    _fp: str,
                    _risk: RiskLevel,
                ) -> Callable[[Dict[str, Any]], Any]:
                    def _handler(call_args: Dict[str, Any], *, approval_id=None, reservation=None, cached=False) -> Any:
                        if policy_revision != self.policy.policy_revision:
                            raise ACTPError("POLICY_CHANGED", "Policy changed. Submit a new plan.")
                        if _risk == RiskLevel.HIGH_SINK:
                            # Durable journal + atomic approval consumption
                            claimed = None if approval_id is None else self.registry.claim_approved_for_execution(
                                approval_id=approval_id, mode="native", reservation=reservation,
                                principal_id=principal.principal_id,
                                session_id=session_id,
                                source_id=_sid,
                                tool_name=_tname,
                                canonical_args=call_args,
                                schema_fingerprint=_fp,
                                policy_revision=self.policy.policy_revision,
                            )
                            if not claimed and approval_id is not None:
                                raise ACTPError("INVALID_APPROVAL", "Approval no longer valid.")
                            if not claimed:
                                apr_id = self.registry.create_approval(
                                    mode="native",
                                    principal_id=principal.principal_id,
                                    session_id=session_id,
                                    source_id=_sid,
                                    tool_name=_tname,
                                    canonical_args=call_args,
                                    schema_fingerprint=_fp,
                                    policy_revision=self.policy.policy_revision,
                                    ttl_sec=float(self.policy.approval_ttl_sec),
                                )
                                raise ACTPError(
                                    "APPROVAL_REQUIRED",
                                    f"Approval required: {apr_id} (run `actp approve {apr_id}` then retry).",
                                )
                            aid, jid = claimed
                            try:
                                if cached:
                                    self.registry.complete_execution(aid, jid, "CONSUMED", result={"cache_hit": True})
                                    return None
                                out = self._invoke_source(_src, _raw, call_args)
                                self._record_success(aid, jid, out)
                                return out
                            except UpstreamTransportUncertainError as exc:
                                self.registry.complete_execution(aid, jid, "UNKNOWN", error_text=str(exc))
                                raise ACTPError(
                                    "EXECUTION_OUTCOME_UNKNOWN",
                                    f"Approval {aid} marked UNKNOWN after transport drop; manual reconciliation required.",
                                ) from exc
                            except Exception as exc:
                                self.registry.complete_execution(aid, jid, "FAILED", error_text=str(exc))
                                raise
                        try:
                            return self._invoke_source(_src, _raw, call_args)
                        except UpstreamTransportUncertainError as exc:
                            code = "UPSTREAM_UNAVAILABLE" if _risk == RiskLevel.READ_ONLY else "EXECUTION_OUTCOME_UNKNOWN"
                            raise ACTPError(code, "Could not confirm upstream result.") from exc

                    return _handler

                spec = ToolSpec(
                    name=tname,
                    namespace=str(t["namespace"]),
                    summary=str(t["summary"]),
                    input_schema=dict(t["input_schema"]),
                    output_integrity=integ_enum,
                    output_readers=readers,
                    risk_level=risk_enum,
                    handler=_make_handler(source, raw_name, tname, sid, schema_fp, risk_enum),
                    egress_principal=egress,
                    untrusted_metadata=bool(t["untrusted_metadata"]),
                    schema_hash=schema_fp, execution_source=sid,
                    value_guards=[ValueGuard(**g) for g in self.policy.effective_value_guards(tname)],
                )
                broker.register_tool(spec, allow_overwrite=True)

            if cached is not None:
                # Publish a complete tool snapshot while retaining session IFC,
                # register aliases, budgets, and the write journal.
                cached[0].tools = broker.tools
                broker.close()
                broker = cached[0]
            if self._session_taint.pop(key, None) is not None:
                broker.control_plane_taint = IntegrityLevel.UNTRUSTED
            self._brokers[key] = (broker, cur_rev)
            self._last_use[key] = now
            return broker

    def _call_native_tool(
        self,
        principal: PrincipalContext,
        tool_name: str,
        arguments: Dict[str, Any],
    ) -> Dict[str, Any]:
        session_id = self._resolve_session_id(principal, arguments.get("session_handle"))
        key = (principal.principal_id, session_id)
        with self._lock:
            broker = self._get_or_build_broker(principal, session_id)
            self._active[key] = self._active.get(key, 0) + 1
        try:
            return self._run_native(principal, tool_name, arguments, session_id, broker)
        finally:
            with self._lock:
                self._active[key] -= 1
                if not self._active[key]:
                    del self._active[key]
                if key in self._brokers:
                    self._last_use[key] = time.monotonic()

    def _run_native(self, principal, tool_name, arguments, session_id, broker):
        if tool_name == "actp.find":
            def _strict_int(val: Any, name: str, lo: int, hi: int) -> int:
                if isinstance(val, bool) or not isinstance(val, int):
                    raise ACTPError("INVALID_PARAMS", f"Parameter '{name}' must be an integer.")
                if val < lo or val > hi:
                    raise ACTPError("INVALID_PARAMS", f"Parameter '{name}' out of range [{lo}, {hi}].")
                return val

            if (not isinstance(arguments.get("query", "*"), str)
                    or arguments.get("detail", "compact") not in ("compact", "full", "catalog")
                    or (arguments.get("namespace") is not None and (not isinstance(arguments["namespace"], str) or not arguments["namespace"].strip()))):
                raise ACTPError("INVALID_PARAMS", "Invalid discovery parameters.")
            if "since_rev" in arguments and arguments["since_rev"] is not None:
                delta = self.registry.get_changes_since(
                    _strict_int(arguments["since_rev"], "since_rev", 0, 10**9),
                    namespace=str(arguments["namespace"]) if arguments.get("namespace") is not None else None,
                    limit=_strict_int(arguments.get("limit", 50), "limit", 1, 200),
                    allowed=lambda name: self.policy.is_principal_allowed(principal.principal_id, name),
                    offset=_strict_int(arguments.get("offset", 0), "offset", 0, 10**7),
                )
                for entry in delta["added"] + delta["updated"]:
                    spec = broker.tools.get(entry["tool_name"])
                    if spec is None:
                        raise ACTPError("REGISTRY_CHANGED", "Retry discovery.")
                    entry["risk_level"] = spec.risk_level.name
                    if entry["untrusted_metadata"]:
                        broker.control_plane_taint = IntegrityLevel.UNTRUSTED
                return {
                    "content": [{"type": "text", "text": json.dumps(delta, ensure_ascii=False, separators=(",", ":"))}],
                    "structuredContent": delta,
                    "isError": False,
                }
            query = str(arguments.get("query", "*"))
            detail = str(arguments.get("detail", "compact"))
            k = _strict_int(arguments.get("k", 10), "k", 1, 100)
            found = broker.find(query, detail=detail, k=k, namespace=arguments.get("namespace"))
            found["registry_rev"] = self.registry.current_revision()
            return {
                "content": [{"type": "text", "text": json.dumps(found, ensure_ascii=False, separators=(",", ":"))}],
                "structuredContent": found,
                "isError": False,
            }

        if tool_name == "actp.run":
            plan = arguments.get("plan")
            if not isinstance(plan, str) or not plan.strip():
                return {
                    "content": [{"type": "text", "text": json.dumps({"ok": False, "code": "INVALID_PARAMS", "error": "'plan' must be a non-empty string."})}],
                    "isError": True,
                }
            if arguments.get("approval_id") is not None:
                aid = arguments["approval_id"]
                apr = self.registry.get_approval(aid) if isinstance(aid, str) else None
                current = self.registry.get_tool(apr["tool_name"]) if apr else None
                if (apr and apr["mode"] == "native" and current and current["source_id"] == apr["source_id"]
                        and current["schema_fingerprint"] == apr["schema_fingerprint"]
                        and apr["status"] == "APPROVED" and apr["expires_at"] > time.time()
                        and apr["principal_id"] == principal.principal_id and apr["session_id"] == session_id
                        and apr["policy_revision"] == self.policy.policy_revision
                        and apr["tool_name"] in broker.tools
                        and apr["schema_fingerprint"] == broker.tools[apr["tool_name"]].schema_hash
                        and broker.tools[apr["tool_name"]].risk_level == RiskLevel.HIGH_SINK):
                    reservation = self.registry.reserve_native(aid)
                else:
                    reservation = None
                if not reservation:
                    res = {"ok": False, "code": "INVALID_APPROVAL", "stage": "preflight", "side_effects": 0}
                else:
                    try:
                        token = broker.issue_approval(apr["tool_name"], apr["canonical_args"])
                        try:
                            res = broker.run(plan, token, _gateway_approval_id=aid, _reservation=reservation)
                        finally:
                            broker.discard_approval(token)
                    finally:
                        self.registry.release_native(aid, reservation)
            else:
                def request_approval(spec, args):
                    tool = self.registry.get_tool(spec.name)
                    if not tool or tool["schema_fingerprint"] != spec.schema_hash:
                        raise ACTPError("REGISTRY_CHANGED", "Retry discovery.")
                    pending = self.registry.create_approval(
                        mode="native",
                        principal_id=principal.principal_id, session_id=session_id,
                        source_id=tool["source_id"], tool_name=spec.name, canonical_args=args,
                        schema_fingerprint=spec.schema_hash, policy_revision=self.policy.policy_revision,
                        ttl_sec=self.policy.approval_ttl_sec)
                    raise ACTPError("APPROVAL_REQUIRED", f"Approval required: {pending}")
                res = broker.run(plan, _request_approval=request_approval)
            if not res.get("ok") and res.get("code") == "APPROVAL_REQUIRED":
                match = re.search(r"\bapr_[A-Za-z0-9_-]+", res.get("error", ""))
                res["hint"] = "Approve the request, then retry the same plan with approval_id."
                if match:
                    res["approval_id"] = match.group()
                    approval = self.registry.get_approval(match.group())
                    if approval and approval["status"] == "APPROVED":
                        res["hint"] = "Already approved. Retry the same plan with approval_id."
            res["session_handle"] = arguments.get("session_handle") or "default"
            return {
                "content": [{"type": "text", "text": json.dumps(res, ensure_ascii=False, separators=(",", ":"))}],
                "structuredContent": res,
                "isError": not bool(res.get("ok")),
            }

        raise ACTPError("UNKNOWN_TOOL", f"Unknown Native ACTP primitive: {tool_name}")

    def _call_compat_tool(
        self,
        principal: PrincipalContext,
        tool_name: str,
        arguments: Dict[str, Any],
    ) -> Dict[str, Any]:
        # Track compat independently so it cannot extend a native session's lifetime.
        key = (principal.principal_id, None)
        with self._lock:
            self._active[key] = self._active.get(key, 0) + 1
        try:
            return self._run_compat(principal, tool_name, arguments)
        finally:
            with self._lock:
                self._active[key] -= 1
                if not self._active[key]:
                    del self._active[key]

    @staticmethod
    def _compat_result(out, *, is_error=False):
        # Preserve standard MCP content blocks (including image/audio/resource)
        # and structuredContent rather than serializing the envelope into text.
        # Non-standard results keep the previous backwards-compatible wrapper.
        if isinstance(out, dict) and isinstance(out.get("content"), list) and all(
            isinstance(item, dict) and isinstance(item.get("type"), str) for item in out["content"]
        ):
            result = {"content": out["content"], "isError": is_error}
            if isinstance(out.get("structuredContent"), dict):
                result["structuredContent"] = out["structuredContent"]
            if is_error:
                result["_meta"] = {"actp/errorCode": "UPSTREAM_TOOL_ERROR"}
            return result
        return {"content": [{"type": "text", "text": json.dumps(out, ensure_ascii=False, separators=(",", ":"))}],
                "structuredContent": out if isinstance(out, dict) else {"result": out}, "isError": is_error}

    def _run_compat(self, principal, tool_name, arguments):
        """Compatibility Mode: per-call policy, schema validation, and Approval Queue.

        Security note: Compatibility Mode enforces per-call authorization, schema pinning,
        and HIGH_SINK approval, but does NOT provide full end-to-end pipeline IFC because
        raw upstream tool outputs are returned directly to the calling model.
        """
        policy = self.policy
        t = self.registry.get_tool(tool_name)
        if not t:
            raise ACTPError("UNKNOWN_TOOL", f"Tool '{tool_name}' is not registered.")
        if not policy.is_principal_allowed(principal.principal_id, tool_name):
            raise ACTPError("FORBIDDEN", f"Principal '{principal.principal_id}' is not authorized for '{tool_name}'.")

        source = self.registry.get_source_by_id(str(t["source_id"]))
        if not source or source.get("status") != "active":
            raise ACTPError("UPSTREAM_UNAVAILABLE", f"Upstream source for '{tool_name}' is inactive.")

        # Validate arguments against pinned input_schema
        validate_object_against_schema(tool_name, arguments, t["input_schema"])
        check_static_guards([ValueGuard(**g) for g in policy.effective_value_guards(tool_name)], arguments)

        session_id = self._resolve_session_id(principal, None)
        risk = self._effective_risk(t, policy).name
        schema_fp = str(t["schema_fingerprint"])
        source_id = str(t["source_id"])

        if risk == "HIGH_SINK":
            claimed = self.registry.claim_approved_for_execution(
                mode="compat", principal_id=principal.principal_id,
                session_id=session_id,
                source_id=source_id,
                tool_name=tool_name,
                canonical_args=arguments,
                schema_fingerprint=schema_fp,
                policy_revision=policy.policy_revision,
            )
            if not claimed:
                apr_id = self.registry.create_approval(
                    mode="compat", principal_id=principal.principal_id,
                    session_id=session_id,
                    source_id=source_id,
                    tool_name=tool_name,
                    canonical_args=arguments,
                    schema_fingerprint=schema_fp,
                    policy_revision=policy.policy_revision,
                    ttl_sec=float(policy.approval_ttl_sec),
                )
                payload = {
                    "ok": False,
                    "code": "APPROVAL_REQUIRED",
                    "approval_id": apr_id,
                    "tool": tool_name,
                    "message": f"Action requires user approval. Run `actp approve {apr_id}` and retry identical call.",
                }
                return {
                    "content": [{"type": "text", "text": json.dumps(payload, ensure_ascii=False, separators=(",", ":"))}],
                    "structuredContent": payload,
                    "isError": True,
                }
            aid, jid = claimed
            try:
                out = self._invoke_source(source, str(t["raw_name"]), arguments)
                self._record_success(aid, jid, out)
                return self._compat_result(out)
            except UpstreamToolResultError as exc:
                self.registry.complete_execution(aid, jid, "FAILED", error_text=exc.message)
                return self._compat_result(exc.result, is_error=True)
            except UpstreamTransportUncertainError as exc:
                self.registry.complete_execution(aid, jid, "UNKNOWN", error_text=str(exc))
                payload = {
                    "ok": False,
                    "code": "EXECUTION_OUTCOME_UNKNOWN",
                    "approval_id": aid,
                    "message": "Upstream connection dropped during execution; outcome UNKNOWN. Do not auto-retry; reconcile manually.",
                }
                return {
                    "content": [{"type": "text", "text": json.dumps(payload, ensure_ascii=False, separators=(",", ":"))}],
                    "structuredContent": payload,
                    "isError": True,
                }
            except Exception as exc:
                self.registry.complete_execution(aid, jid, "FAILED", error_text=str(exc))
                raise

        # READ_ONLY / LOW_WRITE
        try:
            out = self._invoke_source(source, str(t["raw_name"]), arguments)
        except UpstreamToolResultError as exc:
            return self._compat_result(exc.result, is_error=True)
        except UpstreamTransportUncertainError as exc:
            code = "UPSTREAM_UNAVAILABLE" if risk == "READ_ONLY" else "EXECUTION_OUTCOME_UNKNOWN"
            raise ACTPError(code, "Could not confirm upstream result.") from exc
        return self._compat_result(out)

    def handle_jsonrpc(self, **kwargs):
        try:
            status, response = self._dispatch_jsonrpc(**kwargs)
            if response is not None:
                json.dumps(response, ensure_ascii=False, allow_nan=False).encode("utf-8")
            return status, response
        except Exception:
            request = kwargs.get("req")
            rid = request.get("id") if isinstance(request, dict) else None
            return 200, _jsonrpc_err(rid if type(rid) in (int, str) or (type(rid) is float and math.isfinite(rid)) else None, -32603, "Gateway error")

    def _dispatch_jsonrpc(
        self,
        *,
        mode: str,
        principal: PrincipalContext,
        req: Dict[str, Any],
        header_protocol_version: Optional[str] = None,
        header_method: Optional[str] = None,
        header_name: Optional[str] = None,
    ) -> Tuple[int, Optional[Dict[str, Any]]]:
        """Process a single JSON-RPC 2.0 request/notification. Returns `(http_status, response_dict_or_None)`."""
        if mode not in ("native", "compat"):
            return 400, _jsonrpc_err(None, -32602, "Invalid gateway mode.")
        if not isinstance(req, dict) or req.get("jsonrpc") != "2.0" or not isinstance(req.get("method"), str):
            return 400, _jsonrpc_err(None, -32600, "Invalid JSON-RPC 2.0 request.")

        req_id = req.get("id")
        if (req_id is not None and type(req_id) not in (str, int, float)) or (type(req_id) is float and not math.isfinite(req_id)):
            return 400, _jsonrpc_err(None, -32600, "Invalid request id")
        notification = "id" not in req
        if not notification and "params" in req and not isinstance(req["params"], dict):
            return 400, _jsonrpc_err(req_id, -32602, "Expected object params")
        method = str(req["method"])
        params = req.get("params") if isinstance(req.get("params"), dict) else {}
        meta = params.get("_meta") if isinstance(params.get("_meta"), dict) else {}

        # Header consistency checks (MCP 2026-07-28)
        meta_ver = meta.get("io.modelcontextprotocol/protocolVersion")
        if header_protocol_version is not None:
            if header_protocol_version not in SUPPORTED_MCP_VERSIONS:
                return 400, None if notification else _jsonrpc_err(
                    req_id,
                    -32022,
                    "Unsupported protocol version",
                    {"supported": list(SUPPORTED_MCP_VERSIONS), "requested": header_protocol_version},
                )
            if meta_ver is not None and str(meta_ver) != header_protocol_version:
                return 400, None if notification else _jsonrpc_err(
                    req_id,
                    -32023,
                    "HeaderMismatch: MCP-Protocol-Version header does not match _meta protocolVersion.",
                )
        if meta_ver is not None and str(meta_ver) not in SUPPORTED_MCP_VERSIONS:
            return 400, None if notification else _jsonrpc_err(
                req_id,
                -32022,
                "Unsupported protocol version",
                {"supported": list(SUPPORTED_MCP_VERSIONS), "requested": str(meta_ver)},
            )
        if header_method is not None and header_method != method:
            return 400, None if notification else _jsonrpc_err(req_id, -32023, "HeaderMismatch: Mcp-Method does not match JSON-RPC method.")
        if header_name is not None and method == "tools/call":
            if str(params.get("name", "")) != header_name:
                return 400, None if notification else _jsonrpc_err(req_id, -32023, "HeaderMismatch: Mcp-Name does not match params.name.")

        if notification:
            return 202, None
        proto_ver = str(meta_ver or header_protocol_version or MODERN_MCP_VERSION)

        if method == "ping":
            return 200, _jsonrpc_ok(req_id, {}, protocol_version=proto_ver)
        if method in ("tools/list", "tools/call"):
            try:
                self.reload_policy()
            except _PolicyBusy:
                return 503, _jsonrpc_err(req_id, -32603, "Policy change pending active calls. Retry later.")
            except (ValueError, OSError, RecursionError):
                return 503, _jsonrpc_err(req_id, -32603, "Invalid gateway policy. Tool access suspended.")

        # 1. Modern 2026-07-28 mandatory discovery RPC
        if method == "server/discover":
            return 200, _jsonrpc_ok(
                req_id,
                {
                    "supportedVersions": list(SUPPORTED_MCP_VERSIONS),
                    "protocolVersion": MODERN_MCP_VERSION,
                    "serverInfo": {"name": "actp-gateway", "version": ACTP_VERSION},
                    "capabilities": {
                        "tools": {"listChanged": False},
                    },
                    "mode": mode,
                },
                protocol_version=proto_ver,
            )

        # 2. Legacy 2025-11-25 (and earlier) initialize handshake
        if method == "initialize":
            req_ver = str(params.get("protocolVersion", LEGACY_MCP_VERSION))
            negotiated = req_ver if req_ver in SUPPORTED_MCP_VERSIONS else LEGACY_MCP_VERSION
            return 200, _jsonrpc_ok(
                req_id,
                {
                    "protocolVersion": negotiated,
                    "capabilities": {"tools": {"listChanged": False}},
                    "serverInfo": {"name": "actp-gateway", "version": ACTP_VERSION},
                },
                protocol_version=negotiated,
            )

        # 3. tools/list
        if method == "tools/list":
            if mode == "native":
                if "mcp:native" not in principal.scopes:
                    return 403, _jsonrpc_err(req_id, -32001, "Token lacks 'mcp:native' scope.")
                return 200, _jsonrpc_ok(req_id, {"tools": NATIVE_TOOLS_SCHEMA}, protocol_version=proto_ver)
            else:
                if "mcp:compat" not in principal.scopes:
                    return 403, _jsonrpc_err(req_id, -32001, "Token lacks 'mcp:compat' scope.")
                policy = self.policy
                tools_out: List[Dict[str, Any]] = []
                for t in self.registry.list_tools(include_deleted=False):
                    tname = str(t["tool_name"])
                    if not policy.is_principal_allowed(principal.principal_id, tname):
                        continue
                    summary = "".join(c if c.isprintable() else " " for c in t["summary"])
                    prefix = "[UNTRUSTED] " if t["untrusted_metadata"] else ""
                    # Policy supplies a risk class, not a guarantee of idempotence or locality.
                    risk = self._effective_risk(t, policy)
                    read_only = risk == RiskLevel.READ_ONLY
                    tools_out.append(
                        {
                            "name": tname,
                            "annotations": {
                                "readOnlyHint": read_only,
                                "destructiveHint": not read_only,
                                "idempotentHint": read_only,
                                "openWorldHint": True,
                            },
                            "description": f"{prefix}{summary} (risk={risk.name}, compat per-call enforcement)",
                            "inputSchema": t["input_schema"],
                        }
                    )
                return 200, _jsonrpc_ok(req_id, {"tools": tools_out}, protocol_version=proto_ver)

        # 4. tools/call
        if method == "tools/call":
            tname = params.get("name")
            targs = params.get("arguments", {})
            if not isinstance(tname, str) or not tname.strip():
                return 400, _jsonrpc_err(req_id, -32602, "Invalid params: 'name' must be a non-empty string.")
            if not isinstance(targs, dict):
                return 400, _jsonrpc_err(req_id, -32602, "Invalid params: 'arguments' must be an object.")
            try:
                if mode == "native":
                    if "mcp:native" not in principal.scopes:
                        return 403, _jsonrpc_err(req_id, -32001, "Token lacks 'mcp:native' scope.")
                    result = self._call_native_tool(principal, tname, targs)
                else:
                    if "mcp:compat" not in principal.scopes:
                        return 403, _jsonrpc_err(req_id, -32001, "Token lacks 'mcp:compat' scope.")
                    result = self._call_compat_tool(principal, tname, targs)
                return 200, _jsonrpc_ok(req_id, result, protocol_version=proto_ver)
            except ACTPError as exc:
                return 200, _jsonrpc_ok(
                    req_id,
                    {
                        "content": [{"type": "text", "text": json.dumps({"ok": False, "code": exc.code, "error": exc.message}, separators=(",", ":"))}],
                        "isError": True,
                    },
                    protocol_version=proto_ver,
                )


        # Unknown RPC method -> HTTP 404 + JSON-RPC -32601 per MCP 2026-07-28
        return 404, _jsonrpc_err(req_id, -32601, f"Method not found: {method}")


class _UnixThreadingHTTPServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    address_family = getattr(socket, "AF_UNIX", None)
    daemon_threads = True

    def server_bind(self) -> None:
        self.socket.bind(self.server_address)
        if os.name == "posix":
            os.chmod(self.server_address, 0o600)
        self.server_name = "localhost"
        self.server_port = 0


class _TCPThreadingHTTPServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    request_queue_size = 64  # Allow concurrent local clients to connect in bursts.
    daemon_threads = True
    allow_reuse_address = True


class _IPv6ThreadingHTTPServer(_TCPThreadingHTTPServer):
    address_family = socket.AF_INET6


class ACTPHTTPGateway:
    """Loopback Streamable HTTP (or Unix Domain Socket) ACTP Gateway hosting `/mcp` and `/mcp/compat`."""

    def __init__(
        self,
        engine: ACTPGatewayEngine,
        *,
        host: str = "127.0.0.1",
        port: int = 1400,
        uds_path: Optional[str] = None,
        allowed_hosts: Optional[Set[str]] = None,
        allowed_origins: Optional[Set[str]] = None,
        require_protocol_version_header: bool = True,
    ) -> None:
        self.engine = engine
        self.host = host
        self.port = port
        self.uds_path = uds_path
        self.allowed_hosts = allowed_hosts if allowed_hosts is not None else set(LOOPBACK_HOSTS)
        self.allowed_origins = allowed_origins
        self.require_protocol_version_header = require_protocol_version_header
        self._server: Optional[http.server.HTTPServer] = None
        self._lifecycle = threading.RLock()
        self._stopping = threading.Event()
        self._worker = None
        self._closed = threading.Event()

    def _build_handler(self) -> type[http.server.BaseHTTPRequestHandler]:
        gateway = self

        class _Handler(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"
            timeout = 15.0

            def log_message(self, format: str, *args: Any) -> None:
                # Safe redacted stderr logging (never leaks tokens/secrets)
                msg = format % args
                safe = redact_sensitive(msg)
                sys.stderr.write(f"[actp-gateway] {escape_terminal(safe)}\n")

            def _send_json(self, status: int, body: Optional[Dict[str, Any]], as_sse: bool = False) -> None:
                if status >= 400:
                    self.close_connection = True
                if body is None:
                    self.send_response(status)
                    if self.close_connection:
                        self.send_header("Connection", "close")
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return
                raw = json.dumps(body, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
                if as_sse:
                    sse_bytes = b"event: message\ndata: " + raw + b"\n\n"
                    self.send_response(status)
                    if self.close_connection:
                        self.send_header("Connection", "close")
                    self.send_header("Content-Type", "text/event-stream; charset=utf-8")
                    self.send_header("Cache-Control", "no-cache")
                    self.send_header("Content-Length", str(len(sse_bytes)))
                    self.end_headers()
                    self.wfile.write(sse_bytes)
                else:
                    self.send_response(status)
                    if self.close_connection:
                        self.send_header("Connection", "close")
                    self.send_header("Content-Type", "application/json; charset=utf-8")
                    self.send_header("Cache-Control", "no-store")
                    self.send_header("Content-Length", str(len(raw)))
                    self.end_headers()
                    if self.command != "HEAD":
                        self.wfile.write(raw)

            def parse_request(self) -> bool:
                # Run once before method dispatch, including unsupported verbs.
                if not super().parse_request() or not self._security_preflight():
                    return False
                if self.command not in ("GET", "POST", "DELETE"):
                    self.close_connection = True
                    self.send_response(405)
                    self.send_header("Connection", "close")
                    self.send_header("Allow", "GET" if self.path == "/health" else "POST")
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return False
                return True

            def _security_preflight(self) -> bool:
                if any(len(self.headers.get_all(h, [])) > 1 for h in
                       ("Host", "Origin", "Content-Length", "Authorization", "MCP-Protocol-Version", "Mcp-Method", "Mcp-Name")) or "Transfer-Encoding" in self.headers:
                    self.close_connection = True
                    self._send_json(400, _jsonrpc_err(None, -32600, "Ambiguous headers"))
                    return False
                if self.command in ("GET", "DELETE") and self.headers.get("Content-Length", "0") != "0":
                    self._send_json(400, _jsonrpc_err(None, -32600, "Unexpected request body"))
                    return False
                if not gateway.uds_path:
                    if not validate_host_header(self.headers.get("Host"), gateway.allowed_hosts):
                        self._send_json(403, _jsonrpc_err(None, -32000, "Forbidden: invalid Host header."))
                        return False
                if not validate_origin_header(self.headers.get("Origin"), gateway.allowed_origins):
                    self._send_json(403, _jsonrpc_err(None, -32000, "Forbidden: invalid Origin header."))
                    return False
                return True

            def do_GET(self) -> None:
                if self.path == "/health":
                    self._send_json(
                        200,
                        {
                            "status": "ok",
                            "service": "actp-gateway",
                            "version": ACTP_VERSION,
                            "mcp_version": MODERN_MCP_VERSION,
                            "endpoints": ["/mcp", "/mcp/compat"],
                        },
                    )
                    return
                if self.path in ("/mcp", "/mcp/compat"):
                    # MCP 2026-07-28 removes standalone GET SSE stream -> 405 Method Not Allowed
                    self.close_connection = True
                    self.send_response(405)
                    self.send_header("Connection", "close")
                    self.send_header("Allow", "POST")
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return
                self._send_json(404, {"error": "Not found"})

            def do_DELETE(self) -> None:
                if self.path in ("/mcp", "/mcp/compat"):
                    self.close_connection = True
                    self.send_response(405)
                    self.send_header("Connection", "close")
                    self.send_header("Allow", "POST")
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return
                self._send_json(404, {"error": "Not found"})

            def do_POST(self) -> None:
                if self.requestline.split()[1].startswith("//"):
                    self._send_json(404, {"error": "Not found"})
                    return
                if self.path == "/mcp":
                    mode = "native"
                elif self.path == "/mcp/compat":
                    mode = "compat"
                else:
                    self._send_json(404, {"error": "Not found"})
                    return

                principal = gateway.engine.tokens.authenticate_bearer(self.headers.get("Authorization"))
                if principal is None:
                    self.close_connection = True
                    self.send_response(401)
                    self.send_header("Connection", "close")
                    self.send_header("WWW-Authenticate", 'Bearer realm="actp-gateway"')
                    body = json.dumps(_jsonrpc_err(None, -32001, "Unauthorized: valid Bearer token required.")).encode("utf-8")
                    self.send_header("Content-Type", "application/json; charset=utf-8")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                    return

                proto_hdr = self.headers.get("MCP-Protocol-Version")
                if gateway.require_protocol_version_header and not proto_hdr:
                    self._send_json(
                        400,
                        _jsonrpc_err(
                            None,
                            -32600,
                            "Missing required MCP-Protocol-Version header.",
                            {"supported": list(SUPPORTED_MCP_VERSIONS)},
                        ),
                    )
                    return

                try:
                    cl = self.headers.get("Content-Length", "")
                    if not cl.isascii() or not cl.isdigit():
                        raise ValueError("Invalid length")
                    length = int(cl)
                except ValueError:
                    self.close_connection = True
                    self._send_json(400, _jsonrpc_err(None, -32700, "Invalid Content-Length."))
                    return
                if length <= 0 or length > MAX_HTTP_BODY_BYTES:
                    self.close_connection = True
                    self._send_json(413 if length > MAX_HTTP_BODY_BYTES else 400, _jsonrpc_err(None, -32700, "Invalid body size."))
                    return

                raw = self.rfile.read(length)
                try:
                    if len(raw) != length:
                        raise ValueError("Incomplete body")
                    req = _load_request(raw.decode("utf-8"))
                except Exception:
                    self._send_json(400, _jsonrpc_err(None, -32700, "Parse error: invalid JSON."))
                    return

                status, resp = gateway.engine.handle_jsonrpc(
                    mode=mode,
                    principal=principal,
                    req=req,
                    header_protocol_version=proto_hdr,
                    header_method=self.headers.get("Mcp-Method"),
                    header_name=self.headers.get("Mcp-Name"),
                )
                accept = (self.headers.get("Accept") or "").lower()
                as_sse = ("text/event-stream" in accept) and ("application/json" not in accept)
                self._send_json(status, resp, as_sse=as_sse)

        return _Handler

    def start(self) -> Tuple[str, int]:
        with self._lifecycle:
            if self._server is not None:
                raise RuntimeError("Gateway already started.")
            self._closed = threading.Event()
            self._stopping.clear()
            return self._bind()

    def _bind(self):
        handler = self._build_handler()
        if self.uds_path:
            if not hasattr(socket, "AF_UNIX"):
                raise ValueError("Unix sockets are unavailable on this platform.")
            sock_path = Path(self.uds_path)
            if os.path.lexists(sock_path):
                raise FileExistsError(f"UDS path already exists: {sock_path}")
            reject_symlinks(sock_path.parent)
            parent = sock_path.parent.lstat()
            if os.name == "posix" and (not stat.S_ISDIR(parent.st_mode)
                    or parent.st_uid != os.geteuid() or stat.S_IMODE(parent.st_mode) != 0o700):
                raise PermissionError("UDS requires a private 0700 directory owned by the current user.")
            self._server = _UnixThreadingHTTPServer(str(sock_path), handler)
            self._uds_stat = sock_path.lstat()
            return str(sock_path), 0
        server_cls = _IPv6ThreadingHTTPServer if ":" in self.host else _TCPThreadingHTTPServer
        self._server = server_cls((self.host, self.port), handler)
        addr, actual_port = self._server.server_address[:2]
        self.port = int(actual_port)
        return str(addr), self.port

    def serve_forever(self) -> None:
        with self._lifecycle:
            if self._worker is not None:
                raise RuntimeError("Gateway already serving.")
            if self._stopping.is_set():
                return
            if self._server is None:
                self.start()
            server = self._server
            server.timeout = 0.1
            self._worker = threading.current_thread()
        try:
            while not self._stopping.is_set():
                server.handle_request()
        finally:
            with self._lifecycle:
                self._worker = None
                self._close_server()

    def shutdown(self) -> None:
        with self._lifecycle:
            self._stopping.set()
            if self._worker is None:
                self._close_server()
                return
            if self._worker is threading.current_thread():
                return
            closed = self._closed
        closed.wait()

    def _close_server(self):
        try:
            if self._server is None:
                return
            self._server.server_close()
            self._server = None
            if self.uds_path:
                try:
                    path = Path(self.uds_path)
                    if os.path.samestat(path.lstat(), self._uds_stat):
                        path.unlink()
                except OSError:
                    pass
        finally:
            self._closed.set()


def _load_request(text):
    from ..transports import _finite_float
    return json.loads(text, parse_float=_finite_float, parse_constant=_finite_float)


def serve_stdio_mcp(
    engine: ACTPGatewayEngine,
    *,
    principal_id: str = "stdio_local",
    mode: str = "native",
    stdin: Any = None,
    stdout: Any = None,
) -> int:
    """Serve Dual-Era MCP JSON-RPC 2.0 over newline-delimited stdin/stdout."""
    if mode not in ("native", "compat"):
        raise ValueError("Invalid gateway mode")
    in_stream = stdin if stdin is not None else sys.stdin
    in_stream = getattr(in_stream, "buffer", in_stream)
    out_stream = stdout if stdout is not None else sys.stdout
    principal = PrincipalContext(
        token_id="stdio",
        harness_name="stdio",
        principal_id=principal_id,
        scopes=("mcp:native", "mcp:compat"),
    )
    max_line = 2 * 1024 * 1024
    while True:
        line = in_stream.readline(max_line + 1)
        if not line:
            break
        newline = b"\n" if isinstance(line, bytes) else "\n"
        if len(line) > max_line and not line.endswith(newline):
            while True:
                rest = in_stream.readline(max_line)
                if not rest or rest.endswith(newline):
                    break
            out_stream.write(json.dumps(_jsonrpc_err(None, -32600, "Line exceeds 2MB limit.")) + "\n")
            out_stream.flush()
            continue
        s = line.strip()
        if not s:
            continue
        try:
            req = _load_request(s.decode("utf-8") if isinstance(s, bytes) else s)
        except (ValueError, RecursionError):
            out_stream.write(json.dumps(_jsonrpc_err(None, -32700, "Parse error.")) + "\n")
            out_stream.flush()
            continue
        _, resp = engine.handle_jsonrpc(mode=mode, principal=principal, req=req)
        if resp is not None:
            out_stream.write(json.dumps(resp, ensure_ascii=False, separators=(",", ":")) + "\n")
            out_stream.flush()
    return 0
