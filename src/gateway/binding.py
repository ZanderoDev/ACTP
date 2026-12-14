"""Universal Binding System for HTTP and Stdio MCP servers with Dual-Era discovery & schema pinning."""

from __future__ import annotations

import http.client
import ipaddress
import socket
import json
import re
import select
import time
import subprocess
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
from .policies import PolicyConfig
from .registry import GatewayRegistry, hash_canonical


MODERN_MCP_VERSION = "2026-07-28"
LEGACY_MCP_VERSION = "2025-11-25"
MAX_UPSTREAM_BYTES = 10 * 1024 * 1024
NAMESPACE_RE = re.compile(r"^[a-zA-Z][a-zA-Z0-9_-]{0,47}$")


class UpstreamTransportUncertainError(Exception):
    """Raised when an upstream call fails AFTER transmission so side-effect outcome is UNKNOWN."""


def _validate_namespace(name: str) -> str:
    clean = name.strip()
    if not NAMESPACE_RE.match(clean):
        raise ValueError(f"Invalid namespace '{name}': must match {NAMESPACE_RE.pattern}")
    if clean.lower() == "actp":
        raise ValueError("Namespace 'actp' is reserved for Native ACTP primitives.")
    return clean


UPSTREAM_TOOL_NAME_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,63}$")


def _validate_upstream_url(url: str) -> str:
    if not isinstance(url, str) or not url.strip():
        raise ACTPError("INVALID_URL", "Upstream URL must be a non-empty string.")
    raw = url.strip()
    if any(ch in raw for ch in ("\r", "\n", "\x00")):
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
    try:
        with _SAFE_HTTP_OPENER.open(req, timeout=timeout_sec) as resp:
            raw = resp.read(MAX_UPSTREAM_BYTES + 1)
            if len(raw) > MAX_UPSTREAM_BYTES:
                raise ACTPError("BUDGET_EXCEEDED", "Upstream HTTP response exceeded 10MB limit.")
            ctype = resp.headers.get("Content-Type", "")
            text = raw.decode("utf-8")
            if "text/event-stream" in ctype:
                # Extract last JSON-RPC data event from request-scoped SSE stream
                last_obj: Optional[Dict[str, Any]] = None
                for line in text.splitlines():
                    if line.startswith("data:"):
                        chunk = line[5:].strip()
                        if chunk:
                            parsed = json.loads(chunk)
                            if isinstance(parsed, dict) and ("result" in parsed or "error" in parsed):
                                last_obj = parsed
                if last_obj is None:
                    raise ACTPError("UPSTREAM_PROTOCOL_ERROR", "SSE response contained no JSON-RPC result.")
                return last_obj
            return json.loads(text)
    except urllib.error.HTTPError as exc:
        err_body = exc.read(4096).decode("utf-8", errors="replace")
        try:
            parsed = json.loads(err_body)
            if isinstance(parsed, dict) and "error" in parsed:
                return parsed
        except Exception:
            pass
        raise ACTPError("UPSTREAM_HTTP_ERROR", f"HTTP {exc.code}: {err_body[:200]}") from exc


def _stdio_rpc_exchange(
    command: List[str],
    requests: List[Dict[str, Any]],
    *,
    timeout_sec: float = 15.0,
) -> List[Dict[str, Any]]:
    """Run a bounded subprocess stdio JSON-RPC exchange and terminate cleanly."""
    proc = subprocess.Popen(
        command,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    responses: List[Dict[str, Any]] = []
    try:
        assert proc.stdin is not None and proc.stdout is not None
        for req in requests:
            proc.stdin.write(json.dumps(req) + "\n")
            proc.stdin.flush()
            if "id" not in req:
                continue  # Notification
            if hasattr(select, "select"):
                ready, _, _ = select.select([proc.stdout], [], [], timeout_sec)
                if not ready:
                    raise TimeoutError(f"Stdio MCP server timed out after {timeout_sec}s.")
            line = proc.stdout.readline(MAX_UPSTREAM_BYTES + 1)
            if not line:
                raise ACTPError("UPSTREAM_EOF", "Stdio MCP server closed stdout unexpectedly.")
            if len(line) > MAX_UPSTREAM_BYTES:
                raise ACTPError("BUDGET_EXCEEDED", "Stdio MCP server response exceeded 10MB limit.")
            parsed = json.loads(line)
            if parsed.get("id") != req["id"]:
                raise ACTPError("UPSTREAM_PROTOCOL_ERROR", f"JSON-RPC id mismatch: expected {req['id']}, got {parsed.get('id')}")
            responses.append(parsed)
    finally:
        for stream in (proc.stdin, proc.stdout, proc.stderr):
            try:
                if stream:
                    stream.close()
            except Exception:
                pass
        try:
            proc.wait(timeout=2.0)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=2.0)
    return responses


def _classify_tools(
    namespace: str,
    raw_tools: List[Dict[str, Any]],
    policy: PolicyConfig,
) -> List[Dict[str, Any]]:
    """Validate schemas, compute SHA-256 fingerprints, and apply AutoGate + policy overrides."""
    classified: List[Dict[str, Any]] = []
    for item in raw_tools:
        if not isinstance(item, dict) or not isinstance(item.get("name"), str) or not item["name"].strip():
            raise ACTPError("SCHEMA_VIOLATION", "Upstream MCP tool entry missing valid 'name'.")
        raw_name = item["name"].strip()
        if not UPSTREAM_TOOL_NAME_RE.match(raw_name):
            raise ACTPError(
                "INVALID_TOOL_NAME",
                f"Invalid upstream tool name {raw_name!r}: must match ^[A-Za-z_][A-Za-z0-9_]{{0,63}}$.",
            )
        full_name = f"{namespace}.{raw_name}"
        raw_desc = str(item.get("description", ""))[:500]
        raw_schema = item.get("inputSchema")
        if raw_schema is None:
            raw_schema = {"type": "object", "properties": {}}
        norm_schema = _normalize_input_schema(raw_schema)
        fp = hash_canonical(norm_schema)

        if policy.use_autogate:
            ag_info = autogate_infer_policy(
                {"name": full_name, "description": raw_desc, "inputSchema": norm_schema, "annotations": item.get("annotations")}
            )
            ag_risk = ag_info.get("risk_level", policy.mcp_default_risk)
            inferred_risk = ag_risk.name if isinstance(ag_risk, RiskLevel) else str(ag_risk)
        else:
            inferred_risk = policy.mcp_default_risk

        final_risk = policy.effective_tool_risk(full_name, inferred_risk)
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

    def _discover_http(self, url: str, timeout_sec: float = 10.0) -> List[Dict[str, Any]]:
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
        try:
            resp = _http_post_jsonrpc(url, modern_req, protocol_version=MODERN_MCP_VERSION, timeout_sec=timeout_sec)
            if "result" in resp and isinstance(resp["result"], dict) and "tools" in resp["result"]:
                return list(resp["result"]["tools"])
        except ACTPError:
            pass

        # Fallback to Legacy 2025-11-25 initialize + tools/list
        init_req = {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": LEGACY_MCP_VERSION,
                "capabilities": {},
                "clientInfo": {"name": "actp-gateway", "version": "0.1.0"},
            },
        }
        _http_post_jsonrpc(url, init_req, protocol_version=LEGACY_MCP_VERSION, timeout_sec=timeout_sec)
        list_req = {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}}
        resp = _http_post_jsonrpc(url, list_req, protocol_version=LEGACY_MCP_VERSION, timeout_sec=timeout_sec)
        if "error" in resp:
            raise ACTPError("UPSTREAM_ERROR", str(resp["error"]))
        return list(resp.get("result", {}).get("tools", []))

    def _discover_stdio(self, command: List[str], timeout_sec: float = 15.0) -> List[Dict[str, Any]]:
        if not command:
            raise ValueError("Stdio command list cannot be empty.")
        # Try legacy-compatible sequence (accepted by both legacy and dual-era stdio servers)
        reqs = [
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {
                    "protocolVersion": LEGACY_MCP_VERSION,
                    "capabilities": {},
                    "clientInfo": {"name": "actp-gateway", "version": "0.1.0"},
                },
            },
            {"jsonrpc": "2.0", "method": "notifications/initialized"},
            {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
        ]
        resps = _stdio_rpc_exchange(command, reqs, timeout_sec=timeout_sec)
        if len(resps) < 2:
            raise ACTPError("UPSTREAM_PROTOCOL_ERROR", "Incomplete stdio discovery response.")
        list_resp = resps[-1]
        if "error" in list_resp:
            raise ACTPError("UPSTREAM_ERROR", str(list_resp["error"]))
        return list(list_resp.get("result", {}).get("tools", []))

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
        raw_tools = self._discover_stdio(command, timeout_sec=timeout_sec)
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
        ok, rev = self.registry.remove_source(name)
        return {"ok": ok, "namespace": name, "revision": rev}

    def sync(self, name: Optional[str] = None) -> List[Dict[str, Any]]:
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
            if src["transport"] == "http":
                raw_tools = self._discover_http(str(src["endpoint_url"]))
            else:
                raw_tools = self._discover_stdio(list(src["command"] or []))
            classified = _classify_tools(ns, raw_tools, self.policy)
            source_id, rev, diff = self.registry.upsert_source_and_tools(
                name=ns,
                transport=str(src["transport"]),
                endpoint_url=src.get("endpoint_url"),
                command=src.get("command"),
                tools=classified,
                change_type="sync",
            )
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
        try:
            if source["transport"] == "http":
                resp = _http_post_jsonrpc(
                    str(source["endpoint_url"]),
                    call_payload,
                    protocol_version=MODERN_MCP_VERSION,
                    timeout_sec=timeout_sec,
                )
            else:
                reqs = [
                    {
                        "jsonrpc": "2.0",
                        "id": 1,
                        "method": "initialize",
                        "params": {
                            "protocolVersion": LEGACY_MCP_VERSION,
                            "capabilities": {},
                            "clientInfo": {"name": "actp-gateway", "version": "0.1.0"},
                        },
                    },
                    {"jsonrpc": "2.0", "method": "notifications/initialized"},
                    call_payload,
                ]
                resps = _stdio_rpc_exchange(list(source["command"] or []), reqs, timeout_sec=timeout_sec)
                resp = resps[-1]
        except (TimeoutError, ConnectionError, urllib.error.URLError, OSError) as exc:
            raise UpstreamTransportUncertainError(
                f"Transport lost during upstream execution of {raw_name}: {exc}"
            ) from exc

        if "error" in resp:
            raise ACTPError("UPSTREAM_TOOL_ERROR", str(resp["error"]))
        return resp.get("result", {})
