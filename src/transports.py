"""Vault and MCP transport adapters."""
from __future__ import annotations

import hashlib
import json
import math
import os
import re
import select
import subprocess
import threading
import time
import urllib.parse
import urllib.request
from typing import Any, Callable, Dict, FrozenSet, List, Optional

from .labels import ACTPError, IntegrityLevel, PUBLIC_READERS, RiskLevel
from .schema import ToolSpec, _normalize_input_schema, _validate_tree


def _discovery_pin(spec, raw):
    # Keep the public schema hash stable. Discovery also pins security metadata.
    material = [spec.schema_hash, raw.get("annotations"), spec.risk_level.name,
                spec.output_integrity.name, sorted(spec.output_readers), spec.egress_principal]
    return hashlib.sha256(json.dumps(material, sort_keys=True, allow_nan=False).encode()).hexdigest()


def _finite_float(value):
    number = float(value)
    if not math.isfinite(number):
        raise ValueError("Non-finite JSON number")
    return number


def _rpc_json(text):
    try:
        obj = json.loads(text, parse_float=_finite_float, parse_constant=_finite_float)
        if not isinstance(obj, dict):
            raise ValueError("Expected JSON-RPC object")
        stack = [(obj, 0)]
        while stack:
            current, depth = stack.pop()
            if depth > 128:
                raise ValueError("JSON nesting limit exceeded")
            values = current.values() if isinstance(current, dict) else current
            stack.extend((item, depth + 1) for item in values if isinstance(item, (dict, list)))
        return obj
    except (ValueError, RecursionError) as exc:
        raise ACTPError("UPSTREAM_PROTOCOL_ERROR", "Invalid JSON response.") from exc


def _read_rpc_response(resp, limit, deadline, expected_id):
    try:
        return _read_rpc_body(resp, limit, deadline, expected_id)
    except UnicodeDecodeError as exc:
        raise ACTPError("UPSTREAM_PROTOCOL_ERROR", "Invalid UTF-8 response.") from exc


def _read_rpc_body(resp, limit, deadline, expected_id):
    """Bound the entire body read, including streams that never reach EOF."""
    ctype = resp.headers.get("Content-Type", "")
    stream = "text/event-stream" in ctype.lower()
    sock = getattr(getattr(getattr(resp, "fp", None), "raw", None), "_sock", None)
    read = getattr(resp, "read1", None) or resp.read
    buf = bytearray()
    consumed = start = scan = 0
    while True:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError("MCP HTTP deadline exceeded")
        if sock is not None and sock.fileno() >= 0:
            sock.settimeout(remaining)
        chunk = read(min(65536, limit + 1 - consumed))
        if time.monotonic() >= deadline:
            raise TimeoutError("MCP HTTP deadline exceeded")
        if not chunk:
            break
        consumed += len(chunk)
        if consumed > limit:
            raise ACTPError("OBJECT_TOO_LARGE", "MCP HTTP response exceeded byte limit.")
        buf.extend(chunk)
        if stream:
            for match in _EVENT_END.finditer(buf, scan):
                event = buf[start:match.start()].decode("utf-8")
                start = match.end()
                result = MCPStatelessHTTPAdapter._parse_http_or_sse(event, ctype, expected_id, partial=True)
                if result is not None:
                    return result
            scan = max(start, len(buf) - 3)
    if not buf and expected_id is None:
        return {}
    return MCPStatelessHTTPAdapter._parse_http_or_sse(buf[start:].decode("utf-8"), ctype, expected_id)


_EVENT_END = re.compile(rb"\r\n\r\n|\n\n|\r\r|\r\n\n|\n\r\n")


def _tool_text(text):
    try:
        value = json.loads(text, parse_float=_finite_float, parse_constant=_finite_float)
        _validate_tree(value)
        return value
    except (ACTPError, ValueError, RecursionError):
        # Text content is permitted to be plain text.
        return text


def _tool_content(res):
    if not isinstance(res, dict) or not isinstance(res.get("content"), list):
        raise ACTPError("UPSTREAM_PROTOCOL_ERROR", "Invalid tools/call response.")
    for item in res["content"]:
        if not isinstance(item, dict) or (item.get("type") == "text" and not isinstance(item.get("text"), str)):
            raise ACTPError("UPSTREAM_PROTOCOL_ERROR", "Invalid tool content.")
    return res["content"]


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

    def scrub_value(self, value: Any, _depth=0) -> Any:
        if _depth > 128:
            raise ACTPError("BUDGET_EXCEEDED", "Vault value nesting limit exceeded.")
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
        if isinstance(value, (set, frozenset)):
            return type(value)(self.scrub_value(x, _depth + 1) for x in value)
        if isinstance(value, bytearray):
            return bytearray(self.scrub_value(bytes(value), _depth + 1))
        if isinstance(value, bytes):
            out_b = value
            for sec in secrets_snapshot:
                sec_b = sec.encode("utf-8", errors="ignore")
                if sec_b and sec_b in out_b:
                    out_b = out_b.replace(sec_b, b"[REDACTED_VAULT_SECRET]")
            return out_b
        if isinstance(value, list):
            return [self.scrub_value(x, _depth + 1) for x in value]
        if isinstance(value, tuple):
            return tuple(self.scrub_value(x, _depth + 1) for x in value)
        if isinstance(value, dict):
            return {self.scrub_value(k, _depth + 1): self.scrub_value(v, _depth + 1) for k, v in value.items()}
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
                failure = ACTPError(exc.code, str(self.vault.scrub_value(exc.message)),
                                    suggestions=self.vault.scrub_value(exc.suggestions))
            except Exception as exc:
                failure = ACTPError("VAULT_TOOL_ERROR", str(self.vault.scrub_value(str(exc))))
            else:
                return self.vault.scrub_value(raw_res)
            raise failure

        return ToolSpec(
            name=name, namespace=namespace, summary=summary, input_schema=input_schema,
            output_integrity=output_integrity, output_readers=output_readers,
            risk_level=risk_level, egress_principal=egress_principal, handler=_handler,
        )


def collect_tool_pages(fetch: Callable[[Dict[str, Any]], Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Collect a complete catalog or fail before updating the registry."""
    tools = []
    seen = set()
    params: Dict[str, Any] = {}
    for _ in range(100):
        page = fetch(params)
        if not isinstance(page, dict) or not isinstance(page.get("tools"), list):
            raise ACTPError("UPSTREAM_PROTOCOL_ERROR", "Expected a tools array.")
        tools.extend(page["tools"])
        if len(tools) > 10000:
            raise ACTPError("BUDGET_EXCEEDED", "Discovery exceeded 10000 tools.")
        cursor = page.get("nextCursor")
        if cursor is None:
            return tools
        if not isinstance(cursor, str) or not cursor or cursor in seen:
            raise ACTPError("UPSTREAM_PROTOCOL_ERROR", "Invalid or repeated tools/list cursor.")
        seen.add(cursor)
        params = {"cursor": cursor}
    raise ACTPError("BUDGET_EXCEEDED", "Discovery exceeded 100 pages.")


def _wait_for_pipe(fd: int, timeout: float) -> bool:
    """Windows select() accepts sockets only. Poll the anonymous pipe without consuming bytes."""
    if os.name != "nt":
        return bool(select.select([fd], [], [], timeout)[0])
    import ctypes
    import msvcrt
    from ctypes import wintypes

    peek = ctypes.WinDLL("kernel32", use_last_error=True).PeekNamedPipe
    peek.argtypes = (wintypes.HANDLE, wintypes.LPVOID, wintypes.DWORD, wintypes.LPDWORD,
                     wintypes.LPDWORD, wintypes.LPDWORD)
    peek.restype = wintypes.BOOL
    handle = msvcrt.get_osfhandle(fd)
    available = wintypes.DWORD()
    end = time.perf_counter() + timeout
    while True:
        if not peek(handle, None, 0, None, ctypes.byref(available), None):
            raise ctypes.WinError(ctypes.get_last_error())
        if available.value:
            return True
        remaining = end - time.perf_counter()
        if remaining <= 0:
            return False
        time.sleep(min(0.005, remaining))


class MCPStdioAdapter:
    """MCP JSON-RPC 2.0 over stdio adapter with SHA-256 rug-pull pinning, fail-closed UNTRUSTED default, & RPC timeout."""

    def __init__(
        self,
        command: List[str],
        namespace: str,
        default_integrity: IntegrityLevel = IntegrityLevel.UNTRUSTED,
        rpc_timeout_sec: float = 10.0,
        max_response_bytes: int = 10 * 1024 * 1024,
        env: Optional[Dict[str, str]] = None,
    ):
        self.command = command
        self.env = env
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

    def start(self, protocol_version: str = "2025-03-26") -> Dict[str, Any]:
        with self._io_lock:
            if self._proc is not None:
                self.close()
            self._read_buf.clear()
            self._proc = subprocess.Popen(
                self.command, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, bufsize=0, env=self.env
            )
            try:
                res = self._rpc("initialize", {
                    "protocolVersion": protocol_version, "capabilities": {},
                    "clientInfo": {"name": "actp-bridge", "version": "1.0.0"},
                })
                self._notify("notifications/initialized", {})
                return res
            except Exception:
                self.close()
                raise

    def close(self) -> None:
        with self._io_lock:
            self._close_locked()

    def _close_locked(self):
        proc = self._proc
        try:
            if proc is None:
                return
            try:
                if proc.poll() is None:
                    try:
                        proc.terminate()
                        proc.wait(timeout=3)
                    except (OSError, subprocess.TimeoutExpired):
                        if proc.poll() is None:
                            proc.kill()
                            proc.wait(timeout=1)
            except (OSError, subprocess.TimeoutExpired):
                # A cleanup failure must not invalidate an acknowledged call.
                pass
            finally:
                for stream in (proc.stdin, proc.stdout, proc.stderr):
                    if stream is not None and not stream.closed:
                        try:
                            stream.close()
                        except OSError:
                            pass
        finally:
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
                self.close()
                raise ACTPError("OBJECT_TOO_LARGE", "MCP stdio response exceeded max_response_bytes.")
            remaining = deadline - time.perf_counter()
            if remaining <= 0:
                raise TimeoutError(f"MCP stdio RPC '{method}' timed out after {self.rpc_timeout_sec}s.")
            if not _wait_for_pipe(fd, remaining):
                raise TimeoutError(f"MCP stdio RPC '{method}' timed out after {self.rpc_timeout_sec}s.")
            to_read = min(65536, (self.max_response_bytes + 1) - len(self._read_buf))
            chunk = os.read(fd, max(1, to_read))
            if not chunk:
                raise ConnectionError("MCP stdio closed unexpectedly.")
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
                try:
                    line_s = raw_line.decode("utf-8").strip()
                except UnicodeDecodeError as exc:
                    raise ACTPError("UPSTREAM_PROTOCOL_ERROR", "Invalid UTF-8 stdio response.") from exc
                if not line_s:
                    continue
                resp = _rpc_json(line_s)
                if not isinstance(resp, dict):
                    continue
                resp_id = resp.get("id")
                # Peer requests use an independent ID space, even during initialization.
                if "method" in resp:
                    if resp_id is not None:
                        reply = {"jsonrpc": "2.0", "id": resp_id}
                        if resp["method"] == "ping":
                            reply["result"] = {}
                        else:
                            reply["error"] = {"code": -32601, "message": "Method not found"}
                        self._proc.stdin.write((json.dumps(reply) + "\n").encode())
                        self._proc.stdin.flush()
                    continue
                if type(resp_id) is not int or resp_id != expected_id:
                    continue
                if resp.get("error") is not None:
                    raise RuntimeError(f"MCP RPC error: {resp['error']}")
                if not isinstance(resp.get("result"), dict):
                    raise ACTPError("UPSTREAM_PROTOCOL_ERROR", "Missing or invalid stdio result.")
                return resp["result"]

    def _notify(self, method: str, params: Dict[str, Any]) -> None:
        with self._io_lock:
            if self._proc is None or self._proc.stdin is None:
                raise ACTPError("MCP_NOT_STARTED", "MCPStdioAdapter must be started via start() before notify.")
            self._proc.stdin.write((json.dumps({"jsonrpc": "2.0", "method": method, "params": params}) + "\n").encode("utf-8"))
            self._proc.stdin.flush()

    def discover_tools(self, use_autogate: bool = True, allow_new_tools: bool = False, default_risk: RiskLevel = RiskLevel.HIGH_SINK) -> List[ToolSpec]:
        raw_tools = collect_tool_pages(lambda params: self._rpc("tools/list", params))
        specs: List[ToolSpec] = []
        pending = {}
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
                input_schema=_normalize_input_schema(t.get("inputSchema", {})),
                output_integrity=out_i, output_readers=out_r,
                risk_level=rk, egress_principal=eg, handler=self._make_caller(raw_name),
                untrusted_metadata=True,
            )
            pin = _discovery_pin(spec, t)
            if full_name in self._pinned and self._pinned[full_name] != pin:
                raise RuntimeError(
                    f"SECURITY_RUG_PULL_DETECTED: Schema mutated for '{full_name}' "
                    f"({self._pinned[full_name]} -> {pin})"
                )
            if full_name in pending:
                raise ACTPError("UPSTREAM_PROTOCOL_ERROR", "Duplicate tool")
            pending[full_name] = pin
            specs.append(spec)
        self._pinned.update(pending)
        self._discovery_locked = True
        return specs

    def _make_caller(self, raw_name: str) -> Callable[[Dict[str, Any]], Any]:
        def _call(args: Dict[str, Any]) -> Any:
            res = self._rpc("tools/call", {"name": raw_name, "arguments": args})
            content = _tool_content(res)
            if res.get("isError"):
                err_txt = content[0].get("text") if content else None
                if not isinstance(err_txt, str):
                    err_txt = "MCP tool returned isError=true"
                raise ACTPError("MCP_TOOL_ERROR", err_txt)
            if isinstance(content, list) and len(content) == 1 and isinstance(content[0], dict) and content[0].get("type") == "text":
                txt = content[0].get("text", "")
                return _tool_text(txt)
            return content
        return _call


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if fp is not None:
            fp.close()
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
        self._session_lock = threading.RLock()
        self._needs_init = False
        self._discovery_locked = False

    def start(self) -> Dict[str, Any]:
        with self._session_lock:
            self._session_id = None
            self._initialized = False
            self._needs_init = True
            res = self._rpc("initialize", {
                "protocolVersion": "2025-03-26",
                "capabilities": {},
                "clientInfo": {"name": "actp-http-adapter", "version": "1.0.0"},
            })
            self._notify("notifications/initialized", {})
            self._initialized = True
            self._needs_init = False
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
            with urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirectHandler()).open(req, timeout=self.rpc_timeout_sec):
                pass
        except urllib.error.HTTPError as exc:
            if exc.code not in (200, 202, 204):
                raise

    @staticmethod
    def _parse_http_or_sse(raw_text: str, content_type: str, expected_id: Optional[int] = None, *, partial=False) -> Optional[Dict[str, Any]]:
        raw_text = raw_text.removeprefix("\ufeff")
        if "text/event-stream" not in content_type.lower() and not raw_text.lstrip().startswith(("data:", "event:")):
            return _rpc_json(raw_text)
        lines = raw_text.replace("\r\n", "\n").replace("\r", "\n").split("\n")
        data = []
        for line in lines + [""]:
            if line.startswith("data:"):
                data.append(line[5:].removeprefix(" "))
            elif not line and data:
                chunk = "\n".join(data)
                data.clear()
                if not chunk.strip() or chunk.strip() == "[DONE]":
                    continue
                obj = _rpc_json(chunk)
                if not isinstance(obj, dict) or not ("result" in obj or obj.get("error") is not None):
                    continue
                if expected_id is None or (type(obj.get("id")) is type(expected_id) and obj["id"] == expected_id):
                    return obj
        if partial:
            return None
        if expected_id is None and all(not line.strip() or line.startswith(":") for line in lines):
            return {}
        raise ACTPError("UPSTREAM_PROTOCOL_ERROR", "No matching SSE result.")

    def _rpc(self, method: str, params: Dict[str, Any], _retry_init: bool = True) -> Dict[str, Any]:
        with self._session_lock:
            if self._needs_init and method != "initialize":
                self.start()
            session = self._session_id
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
        if session:
            headers["Mcp-Session-Id"] = session
        req = urllib.request.Request(
            self.endpoint_url,
            data=json.dumps(body).encode("utf-8"),
            headers=headers,
            method="POST",
        )
        deadline = time.monotonic() + self.rpc_timeout_sec
        try:
            resp_ctx = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirectHandler()).open(req, timeout=self.rpc_timeout_sec)
        except urllib.error.HTTPError as exc:
            if method == "initialize" or exc.code not in (400, 404):
                raise
            with self._session_lock:
                if exc.code == 400 and self._initialized:
                    raise
                if self._session_id == session:
                    self._session_id = None
                    self._initialized = False
                    self._needs_init = True
            # Only discovery is safe to repeat. Reinitialize before a subsequent explicit call.
            if _retry_init and method == "tools/list":
                exc.close()
                return self._rpc(method, params, _retry_init=False)
            raise
        with resp_ctx as resp:
            sid = resp.headers.get("Mcp-Session-Id", resp.headers.get("mcp-session-id"))
            if sid is not None:
                if not isinstance(sid, str) or not re.fullmatch(r"[!-~]{1,512}", sid):
                    raise ACTPError("MCP_INVALID_HEADER", "Invalid control characters or excessive length in Mcp-Session-Id.")
                with self._session_lock:
                    if self._session_id == session and (method == "initialize" or not self._needs_init):
                        self._session_id = sid
            payload = _read_rpc_response(resp, self.max_response_bytes, deadline, expected_id)
        if not isinstance(payload, dict):
            raise RuntimeError("Invalid MCP HTTP JSON-RPC response (expected object).")
        resp_id = payload.get("id")
        if type(resp_id) is not int or resp_id != expected_id or "method" in payload:
            raise RuntimeError(f"MCP HTTP JSON-RPC response id mismatch (expected {expected_id}).")
        if payload.get("error") is not None:
            raise RuntimeError(f"MCP Streamable HTTP error: {payload['error']}")
        if not isinstance(payload.get("result"), dict):
            raise ACTPError("UPSTREAM_PROTOCOL_ERROR", "Missing or invalid HTTP result.")
        return payload["result"]

    def discover_tools(self, use_autogate: bool = True, allow_new_tools: bool = False, default_risk: RiskLevel = RiskLevel.HIGH_SINK) -> List[ToolSpec]:
        raw_tools = collect_tool_pages(lambda params: self._rpc("tools/list", params))
        specs: List[ToolSpec] = []
        pending = {}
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
                input_schema=_normalize_input_schema(t.get("inputSchema", {})),
                output_integrity=out_i, output_readers=out_r,
                risk_level=rk, egress_principal=eg, handler=self._make_caller(raw_name),
                untrusted_metadata=True,
            )
            pin = _discovery_pin(spec, t)
            if full_name in self._pinned and self._pinned[full_name] != pin:
                raise RuntimeError(f"SECURITY_RUG_PULL_DETECTED on stateless MCP tool '{full_name}'")
            if full_name in pending:
                raise ACTPError("UPSTREAM_PROTOCOL_ERROR", "Duplicate tool")
            pending[full_name] = pin
            specs.append(spec)
        self._pinned.update(pending)
        self._discovery_locked = True
        return specs

    def _make_caller(self, raw_name: str) -> Callable[[Dict[str, Any]], Any]:
        def _call(args: Dict[str, Any]) -> Any:
            res = self._rpc("tools/call", {"name": raw_name, "arguments": args})
            content = _tool_content(res)
            if res.get("isError"):
                err_txt = content[0].get("text") if content else None
                if not isinstance(err_txt, str):
                    err_txt = "MCP tool returned isError=true"
                raise ACTPError("MCP_TOOL_ERROR", err_txt)
            if isinstance(content, list) and len(content) == 1 and isinstance(content[0], dict) and content[0].get("type") == "text":
                txt = content[0].get("text", "")
                return _tool_text(txt)
            return content
        return _call
