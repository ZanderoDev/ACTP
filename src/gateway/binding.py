"""Universal Binding System for HTTP and Stdio MCP servers with Dual-Era discovery & schema pinning."""

from __future__ import annotations

import http.client
import ipaddress
import hashlib
import keyword
import socket
import threading
import time
import json
import re
import urllib.error
import urllib.request
from urllib.parse import urlparse
from typing import Any, Dict, List, Optional, Tuple

from ..actp_core import (
    ACTPError,
    IntegrityLevel,
    RiskLevel,
    _normalize_input_schema,
)
from ..actp_extensions import autogate_infer_policy
from ..transports import MCPStdioAdapter, _read_rpc_response, collect_tool_pages
from .policies import NAMESPACE_RE as NAMESPACE_RE, PolicyConfig, validate_namespace
from .registry import GatewayRegistry, hash_canonical


MODERN_MCP_VERSION = "2026-07-28"
LEGACY_MCP_VERSION = "2025-11-25"
MAX_UPSTREAM_BYTES = 10 * 1024 * 1024
LEGACY_MCP_VERSIONS = (LEGACY_MCP_VERSION, "2025-06-18", "2025-03-26")


class UpstreamTransportUncertainError(Exception):
    """Raised when an upstream call fails AFTER transmission so side-effect outcome is UNKNOWN."""


class UpstreamToolResultError(ACTPError):
    """A confirmed upstream tool-level error, with the original MCP result."""
    def __init__(self, raw_name, result):
        super().__init__("UPSTREAM_TOOL_ERROR", f"Upstream tool {raw_name} reported failure.")
        self.result = result


def _validate_namespace(name: str) -> str:
    return validate_namespace(name)


UPSTREAM_TOOL_NAME_RE = re.compile(r"[A-Za-z0-9_.-]{1,64}")


def _local_name(raw: str) -> str:
    # Preserve ordinary identifiers. Reserve a suffix for escaped names so that
    # an upstream cannot impersonate an alias by publishing its literal spelling.
    if raw.isidentifier() and not raw.startswith("__") and not keyword.iskeyword(raw) and not re.search(r"__mcp_[a-f0-9]{20}$", raw):
        return raw
    stem = re.sub(r"[^a-zA-Z0-9_]", "_", raw)
    if stem[0].isdigit():
        stem = "_" + stem
    if stem.startswith("__") or stem == "_":
        stem = "t" + stem
    return stem[:38] + "__mcp_" + hashlib.sha256(raw.encode()).hexdigest()[:20]


def _validate_upstream_url(url: str) -> str:
    if not isinstance(url, str) or not url.strip():
        raise ACTPError("INVALID_URL", "Upstream URL must be a non-empty string.")
    raw = url.strip()
    if any(ch.isspace() or not ch.isprintable() for ch in url):
        raise ACTPError("INVALID_URL", "Upstream URL contains illegal control characters.")
    try:
        parsed = urlparse(raw)
    except ValueError as exc:
        raise ACTPError("INVALID_URL", "Malformed upstream URL.") from exc
    if parsed.username is not None or "%" in parsed.netloc or chr(92) in parsed.netloc:
        raise ACTPError("INVALID_URL", "Invalid upstream authority.")
    if parsed.scheme.lower() not in ("http", "https"):
        raise ACTPError("INVALID_URL", f"Only http/https upstream URLs are allowed, got {parsed.scheme!r}.")
    if not parsed.hostname:
        raise ACTPError("INVALID_URL", "Upstream URL must include a valid hostname.")
    try:
        port = parsed.port
    except ValueError as exc:
        raise ACTPError("INVALID_URL", f"Invalid port in upstream URL: {exc}") from exc
    if port is not None and (port < 1 or port > 65535):
        raise ACTPError("INVALID_URL", f"Port out of range in upstream URL: {port}")
    return raw


def _checked_connection(address, timeout, source_address=None):
    """Check the entire DNS answer and connect only to the checked addresses."""
    host, port = address
    local = host.lower() in {"localhost", "127.0.0.1", "::1"}
    answers = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    for _, _, _, _, addr in answers:
        ip = ipaddress.ip_address(addr[0])
        ip = getattr(ip, "ipv4_mapped", None) or ip
        allowed = ip.is_loopback if local else (ip.is_global and not ip.is_multicast and not ip.is_reserved)
        if not allowed:
            raise ACTPError("INVALID_URL", "Non-public upstream destination denied.")
    last_error = OSError("No upstream address")
    for family, kind, proto, _, addr in answers:
        sock = socket.socket(family, kind, proto)
        try:
            sock.settimeout(timeout)
            if source_address:
                sock.bind(source_address)
            sock.connect(addr)
            return sock
        except OSError as exc:
            sock.close()
            last_error = exc
    raise last_error


class _CheckedHTTP(http.client.HTTPConnection):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self._create_connection = _checked_connection


class _CheckedHTTPS(http.client.HTTPSConnection):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self._create_connection = _checked_connection


class _HTTPHandler(urllib.request.HTTPHandler):
    def http_open(self, req):
        return self.do_open(_CheckedHTTP, req)


class _HTTPSHandler(urllib.request.HTTPSHandler):
    def https_open(self, req):
        return self.do_open(_CheckedHTTPS, req)


class _SafeRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        fp.close()
        raise ACTPError("INVALID_URL", "Bind the final MCP URL directly. Redirects are disabled.")


# Keep TLS verification on the original hostname and enforce the address policy locally.
_SAFE_HTTP_OPENER = urllib.request.build_opener(
    urllib.request.ProxyHandler({}), _HTTPHandler(), _HTTPSHandler(), _SafeRedirectHandler()
)


def _http_post_jsonrpc(
    url: str,
    payload: Dict[str, Any],
    *,
    protocol_version: str = MODERN_MCP_VERSION,
    timeout_sec: float = 10.0,
    extra_headers: Optional[Dict[str, str]] = None,
) -> Dict[str, Any]:
    url = _validate_upstream_url(url)
    body = json.dumps(payload).encode("utf-8")
    headers = {
        "Content-Type": "application/json",
        "Accept": "application/json, text/event-stream",
        "MCP-Protocol-Version": protocol_version,
        "Mcp-Method": str(payload.get("method", "")),
        "User-Agent": "ACTP-Gateway/1.0",
    }
    params = payload.get("params")
    if isinstance(params, dict) and "name" in params:
        headers["Mcp-Name"] = str(params["name"])
    if extra_headers:
        headers.update(extra_headers)
    req = urllib.request.Request(url, data=body, headers=headers, method="POST")
    deadline = time.monotonic() + timeout_sec
    try:
        with _SAFE_HTTP_OPENER.open(req, timeout=timeout_sec) as resp:
            if extra_headers is not None and payload.get("method") == "initialize":
                sid = resp.headers.get("Mcp-Session-Id")
                if sid is not None:
                    if not re.fullmatch(r"[!-~]{1,512}", sid):
                        raise ACTPError("UPSTREAM_PROTOCOL_ERROR", "Invalid MCP session header.")
                    extra_headers["Mcp-Session-Id"] = sid
            message = _read_rpc_response(resp, MAX_UPSTREAM_BYTES, deadline, payload.get("id"))
            if not isinstance(message, dict):
                raise ACTPError("UPSTREAM_PROTOCOL_ERROR", "Expected a JSON-RPC object.")
            if payload.get("method") == "tools/call" and "id" not in message:
                raise ACTPError("UPSTREAM_PROTOCOL_ERROR", "Missing response ID.")
            return message
    except (UnicodeError, json.JSONDecodeError) as exc:
        raise ACTPError("UPSTREAM_PROTOCOL_ERROR", "Invalid JSON response.") from exc
    except urllib.error.HTTPError as exc:
        with exc:
            err_body = exc.read(4096).decode("utf-8", errors="replace")
        if exc.code == 404 and extra_headers and "Mcp-Session-Id" in extra_headers:
            raise ACTPError("UPSTREAM_SESSION_EXPIRED", "Upstream session expired.") from exc
        if payload.get("method") == "tools/call" and exc.code >= 500:
            raise UpstreamTransportUncertainError(f"HTTP {exc.code} during tool invocation") from exc
        try:
            parsed = json.loads(err_body)
            if isinstance(parsed, dict) and "error" in parsed and parsed.get("id") == payload.get("id"):
                return parsed
        except Exception:
            pass
        raise ACTPError("UPSTREAM_HTTP_ERROR", f"HTTP {exc.code}: {err_body[:200]}") from exc


def _stdio_request(command: List[str], timeout: float, call: Optional[Dict[str, Any]] = None,
                   *, verify=None, env: Optional[Dict[str, str]] = None) -> Any:
    adapter = MCPStdioAdapter(command, "gateway", rpc_timeout_sec=timeout, env=env)
    deadline = time.monotonic() + timeout

    def remaining():
        adapter.rpc_timeout_sec = deadline - time.monotonic()
        if adapter.rpc_timeout_sec <= 0:
            raise ACTPError("UPSTREAM_UNAVAILABLE", "Stdio discovery deadline exceeded.")

    def page(params):
        remaining()
        return adapter._rpc("tools/list", params)

    try:
        try:
            adapter.start(LEGACY_MCP_VERSION)
        except (OSError, RuntimeError, ACTPError) as exc:
            raise ACTPError("UPSTREAM_UNAVAILABLE", "Stdio initialization failed.") from exc
        if call is None:
            return collect_tool_pages(page)
        if verify is not None:
            # Every stdio launch is a new session. Verify the actual process
            # that will execute the call, without granting each page a new timeout.
            try:
                snapshot = collect_tool_pages(page)
            except (OSError, RuntimeError, ACTPError) as exc:
                raise ACTPError("UPSTREAM_UNAVAILABLE", "Stdio discovery failed before invocation.") from exc
            verify(snapshot)
        remaining()
        return adapter._rpc("tools/call", call)
    except RuntimeError as exc:
        raise ACTPError("UPSTREAM_TOOL_ERROR" if call else "UPSTREAM_ERROR", str(exc)) from exc
    finally:
        adapter.close()


def _classify_tools(
    namespace: str,
    raw_tools: List[Dict[str, Any]],
    policy: PolicyConfig,
) -> List[Dict[str, Any]]:
    """Validate schemas, compute SHA-256 fingerprints, and apply AutoGate + policy overrides."""
    validate_namespace(namespace)
    classified: List[Dict[str, Any]] = []
    for item in raw_tools:
        if not isinstance(item, dict) or not isinstance(item.get("name"), str) or not item["name"].strip():
            raise ACTPError("SCHEMA_VIOLATION", "Upstream MCP tool entry missing valid 'name'.")
        raw_name = item["name"]
        if not UPSTREAM_TOOL_NAME_RE.fullmatch(raw_name):
            raise ACTPError(
                "INVALID_TOOL_NAME",
                "Invalid upstream tool name. Expected 1..64 ASCII letters, digits, underscores, dots or hyphens.",
            )
        full_name = f"{namespace}.{_local_name(raw_name)}"
        raw_desc = "".join(c if c.isprintable() else " " for c in str(item.get("description", ""))[:500])
        raw_schema = item.get("inputSchema")
        if raw_schema is None:
            raw_schema = {"type": "object", "properties": {}}
        norm_schema = _normalize_input_schema(raw_schema)
        fp = hash_canonical(norm_schema)

        inferred = autogate_infer_policy({
            "name": f"{namespace}.{raw_name}", "description": raw_desc,
            "inputSchema": norm_schema, "annotations": item.get("annotations"),
        })
        inferred_risk = inferred["risk_level"]
        base = inferred_risk if policy.use_autogate else policy.mcp_default_risk
        final_risk = policy.effective_tool_risk(full_name, base)
        final_integrity = policy.default_integrity

        classified.append(
            {
                "tool_name": full_name,
                "namespace": namespace,
                "raw_name": raw_name,
                "summary": raw_desc,
                "input_schema": norm_schema,
                "schema_fingerprint": fp,
                "risk_level": final_risk,
                "inferred_risk": inferred_risk,
                "autogate_ifc": {k: inferred[k] for k in ("output_readers", "egress_principal")},
                "integrity_level": final_integrity,
                "untrusted_metadata": True,
            }
        )
    return classified


class UpstreamBinder:
    """Universal Binding manager for HTTP and Stdio MCP servers."""

    def __init__(self, registry: GatewayRegistry, policy: PolicyConfig) -> None:
        self.registry = registry
        self.policy = policy
        self._session_lock = threading.RLock()
        self._session_tools = {}
        self._sessions: Dict[str, Tuple[str, Dict[str, str]]] = {}

    def _discover_http(self, url: str, timeout_sec: float = 10.0) -> List[Dict[str, Any]]:
        deadline = time.monotonic() + timeout_sec

        def remaining():
            left = deadline - time.monotonic()
            if left <= 0:
                raise TimeoutError("HTTP discovery deadline exceeded")
            return left

        # Try Modern 2026-07-28 stateless discovery first
        modern_req = {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/list",
            "params": {
                "_meta": {
                    "io.modelcontextprotocol/protocolVersion": MODERN_MCP_VERSION,
                    "io.modelcontextprotocol/clientInfo": {"name": "actp-gateway", "version": "0.1.0"},
                    "io.modelcontextprotocol/clientCapabilities": {},
                }
            },
        }
        headers: Dict[str, str] = {}
        version = MODERN_MCP_VERSION
        try:
            first = _http_post_jsonrpc(url, modern_req, protocol_version=version, timeout_sec=remaining())
        except ACTPError as exc:
            if exc.code != "UPSTREAM_HTTP_ERROR":
                raise
            first = {}
        request_id = 1
        if not isinstance(first.get("result"), dict) or "tools" not in first["result"]:
            version = LEGACY_MCP_VERSION
            init = {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {
                "protocolVersion": version, "capabilities": {},
                "clientInfo": {"name": "actp-gateway", "version": "0.1.0"},
            }}
            reply = _http_post_jsonrpc(url, init, protocol_version=version,
                                       timeout_sec=remaining(), extra_headers=headers)
            info = reply.get("result")
            if not isinstance(info, dict) or info.get("protocolVersion", version) not in LEGACY_MCP_VERSIONS:
                raise ACTPError("UPSTREAM_ERROR", "Legacy MCP initialization failed.")
            version = info.get("protocolVersion", version)
            notice = {"jsonrpc": "2.0", "method": "notifications/initialized"}
            ack = _http_post_jsonrpc(url, notice, protocol_version=version,
                                     timeout_sec=remaining(), extra_headers=headers)
            if "error" in ack:
                raise ACTPError("UPSTREAM_ERROR", str(ack["error"]))
            first = None

        def fetch(params: Dict[str, Any]) -> Dict[str, Any]:
            nonlocal request_id
            if not params and first is not None:
                return first["result"]
            request_id += 1
            if version == MODERN_MCP_VERSION:
                params = {**modern_req["params"], **params}
            req = {"jsonrpc": "2.0", "id": request_id, "method": "tools/list", "params": params}
            response = _http_post_jsonrpc(url, req, protocol_version=version,
                                          timeout_sec=remaining(), extra_headers=headers)
            if "error" in response:
                raise ACTPError("UPSTREAM_ERROR", str(response["error"]))
            return response.get("result", {})

        tools = collect_tool_pages(fetch)
        with self._session_lock:
            self._sessions[url] = (version, headers)
            self._session_tools[url] = tools
        return tools

    def _discover_stdio(self, command: List[str], timeout_sec: float = 15.0,
                        env: Optional[Dict[str, str]] = None) -> List[Dict[str, Any]]:
        if not command:
            raise ValueError("Stdio command list cannot be empty.")
        return _stdio_request(command, timeout_sec, env=env)

    def bind_http(self, url: str, name: str, *, timeout_sec: float = 10.0) -> Dict[str, Any]:
        ns = _validate_namespace(name)
        url = _validate_upstream_url(url)
        raw_tools = self._discover_http(url, timeout_sec=timeout_sec)
        classified = _classify_tools(ns, raw_tools, self.policy)
        source_id, rev, diff = self.registry.upsert_source_and_tools(
            name=ns,
            transport="http",
            endpoint_url=url,
            command=None,
            tools=classified,
            change_type="bind",
        )
        return {
            "source_id": source_id,
            "namespace": ns,
            "transport": "http",
            "endpoint_url": url,
            "tool_count": len(classified),
            "revision": rev,
            "diff": diff,
        }

    def bind_stdio(self, command: List[str], name: str, *, timeout_sec: float = 15.0) -> Dict[str, Any]:
        ns = _validate_namespace(name)
        raw_tools = self._discover_stdio(command, timeout_sec=timeout_sec, env=self.policy.child_env(ns))
        classified = _classify_tools(ns, raw_tools, self.policy)
        source_id, rev, diff = self.registry.upsert_source_and_tools(
            name=ns,
            transport="stdio",
            endpoint_url=None,
            command=list(command),
            tools=classified,
            change_type="bind",
        )
        return {
            "source_id": source_id,
            "namespace": ns,
            "transport": "stdio",
            "command": list(command),
            "tool_count": len(classified),
            "revision": rev,
            "diff": diff,
        }

    def unbind(self, name: str) -> Dict[str, Any]:
        with self._session_lock:
            src = self.registry.get_source_by_name(name)
            ok, rev = self.registry.remove_source(name)
            if ok and src:
                self._sessions.pop(src.get("endpoint_url"), None)
                self._session_tools.pop(src.get("endpoint_url"), None)
        return {"ok": ok, "namespace": name, "revision": rev}

    def sync(self, name: Optional[str] = None) -> List[Dict[str, Any]]:
        if name is not None:
            validate_namespace(name)
        sources = (
            [self.registry.get_source_by_name(name)]
            if name
            else self.registry.list_sources(include_unbound=False)
        )
        results: List[Dict[str, Any]] = []
        for src in sources:
            if not src:
                continue
            ns = str(src["name"])
            try:
                validate_namespace(ns)
                if src["transport"] == "http":
                    raw_tools = self._discover_http(str(src["endpoint_url"]))
                else:
                    raw_tools = self._discover_stdio(list(src["command"] or []), env=self.policy.child_env(ns))
                classified = _classify_tools(ns, raw_tools, self.policy)
                source_id, rev, diff = self.registry.upsert_source_and_tools(
                    name=ns,
                    transport=str(src["transport"]),
                    endpoint_url=src.get("endpoint_url"),
                    command=src.get("command"),
                    tools=classified,
                    change_type="sync",
                )
            except (OSError, http.client.HTTPException, ValueError, RuntimeError, ACTPError) as exc:
                if name:
                    raise
                results.append({"namespace": ns, "ok": False,
                                "code": exc.code if isinstance(exc, ACTPError) else "SYNC_FAILED"})
                continue
            results.append(
                {
                    "source_id": source_id,
                    "namespace": ns,
                    "tool_count": len(classified),
                    "revision": rev,
                    "diff": diff,
                }
            )
        return results

    def invoke_upstream_tool(
        self,
        source: Dict[str, Any],
        raw_name: str,
        arguments: Dict[str, Any],
        *,
        timeout_sec: float = 15.0,
    ) -> Any:
        """Invoke a bound upstream MCP tool. Raises UpstreamTransportUncertainError on post-send drop."""
        def verify(snapshot):
            if source.get("source_id"):
                candidates = [item for item in snapshot or [] if isinstance(item, dict) and item.get("name") == raw_name]
                pinned = self.registry.get_tool(f"{source['name']}.{_local_name(raw_name)}")
                fresh = _classify_tools(source["name"], candidates, self.policy) if len(candidates) == 1 else []
                if (not pinned or not fresh or pinned["source_id"] != source["source_id"]
                        or pinned["raw_name"] != raw_name
                        or any(pinned[field] != fresh[0][field] for field in
                               ("schema_fingerprint", "inferred_risk", "summary"))
                        or (pinned.get("autogate_ifc_json") and
                            json.loads(pinned["autogate_ifc_json"]) != fresh[0]["autogate_ifc"])):
                    raise ACTPError("SECURITY_RUG_PULL_DETECTED", "Upstream definition changed. Review before sync.")

        call_payload = {
            "jsonrpc": "2.0",
            "id": 10,
            "method": "tools/call",
            "params": {
                "name": raw_name,
                "arguments": arguments,
                "_meta": {
                    "io.modelcontextprotocol/protocolVersion": MODERN_MCP_VERSION,
                    "io.modelcontextprotocol/clientInfo": {"name": "actp-gateway", "version": "0.1.0"},
                    "io.modelcontextprotocol/clientCapabilities": {},
                },
            },
        }
        if source["transport"] == "http":
            url = str(source["endpoint_url"])
            with self._session_lock:
                session = self._sessions.get(url)
                snapshot = self._session_tools.get(url)
            if session is None:
                try:
                    self._discover_http(url, timeout_sec)
                except (OSError, http.client.HTTPException) as exc:
                    raise ACTPError("UPSTREAM_UNAVAILABLE", "MCP discovery failed before invocation.") from exc
                with self._session_lock:
                    session = self._sessions.get(url)
                    snapshot = self._session_tools.get(url)
                if session is None:
                    raise ACTPError("UPSTREAM_UNAVAILABLE", "Session expired during discovery.")
            version, headers = session
            verify(snapshot)
            if version in LEGACY_MCP_VERSIONS:
                call_payload["params"].pop("_meta")
        try:
            if source["transport"] == "http":
                resp = _http_post_jsonrpc(url, call_payload, protocol_version=version,
                                          timeout_sec=timeout_sec, extra_headers=headers)
            else:
                call_payload["params"].pop("_meta")
                result = _stdio_request(list(source["command"] or []), timeout_sec, call_payload["params"], verify=verify,
                                        env=self.policy.child_env(str(source.get("name", ""))))
                resp = {"result": result}
        except ACTPError as exc:
            if exc.code == "UPSTREAM_SESSION_EXPIRED" and source["transport"] == "http":
                # Only invalidate this generation. Never replay the failed call.
                with self._session_lock:
                    if self._sessions.get(url, (None, None))[1] is headers:
                        self._sessions.pop(url, None)
                        self._session_tools.pop(url, None)
                raise UpstreamTransportUncertainError("Session expired during invocation.") from exc
            if exc.code not in {"UPSTREAM_PROTOCOL_ERROR", "UPSTREAM_HTTP_ERROR",
                                "BUDGET_EXCEEDED", "OBJECT_TOO_LARGE"}:
                raise
            raise UpstreamTransportUncertainError("Unusable response to tools/call") from exc
        except (OSError, http.client.HTTPException) as exc:
            reason = getattr(exc, "reason", exc)
            if isinstance(reason, (ConnectionRefusedError, socket.gaierror, FileNotFoundError)):
                raise ACTPError("UPSTREAM_UNAVAILABLE", "Could not connect to upstream.") from exc
            raise UpstreamTransportUncertainError(
                f"Transport lost during upstream execution of {raw_name}: {exc}"
            ) from exc

        if "id" in resp and (type(resp["id"]) is not int or resp["id"] != call_payload["id"]):
            raise UpstreamTransportUncertainError("Unexpected tools/call response ID")
        if "error" in resp:
            if not isinstance(resp["error"], dict) or "result" in resp:
                raise UpstreamTransportUncertainError("Invalid tools/call error")
            raise ACTPError("UPSTREAM_TOOL_ERROR", str(resp["error"]))
        result = resp.get("result")
        if not isinstance(result, dict) or not isinstance(result.get("isError", False), bool):
            raise UpstreamTransportUncertainError("Invalid MCP tool result")
        if result.get("isError") is True:
            raise UpstreamToolResultError(raw_name, result)
        return result
