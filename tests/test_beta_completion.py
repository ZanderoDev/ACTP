"""Gateway interoperability and plan regression cases using local fixtures."""
import http.client
import io
import json
from pathlib import Path
import socket
import sys
import tempfile
import threading
import unittest
import urllib.error
from unittest.mock import patch

from src.actp_core import ACTPBroker, ToolSpec
from src.gateway.auth import PrincipalContext, TokenManager
from src.gateway.installers import install_client
from src.gateway.mcp_server import ACTPGatewayEngine, ACTPHTTPGateway
from src.gateway.policies import tomllib
from src.labels import IntegrityLevel, PUBLIC_READERS, RiskLevel
from src.linear_regex import linear_regex_search
from src.transports import MCPStatelessHTTPAdapter, MCPStdioAdapter


def _has_ipv6():
    try:
        with socket.socket(socket.AF_INET6) as sock:
            sock.bind(("::1", 0))
        return True
    except OSError:
        return False


class Interop(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.home = Path(tmp.name)
        self.user = PrincipalContext("id", "test", "alice", ("mcp:native",))

    def gateway(self):
        self.calls = []
        engine = ACTPGatewayEngine(home_dir=self.home,
            upstream_invoker=lambda src, name, args: self.calls.append(name) or {"value": 1})
        self.addCleanup(engine.close)
        return engine

    def test_default_install_targets(self):
        manager = TokenManager(self.home / "state")
        with patch.object(Path, "home", return_value=self.home):
            for client, filename in (("codex", ".codex/config.toml"), ("claude", ".claude.json"),
                                     ("hermes", ".hermes/config.yaml")):
                path = self.home / filename
                for _ in range(2):
                    result = install_client(client, manager, apply=True)
                    self.assertEqual(Path(result["target_path"]), path.resolve())
                    self.assertEqual(path.read_text().count("Bearer actp_gw_"), 1)
            self.assertIn("actp", json.loads((self.home / ".claude.json").read_text())["mcpServers"])

    def test_preserve_custom_config(self):
        manager = TokenManager(self.home / "state")
        path = self.home / "config.toml"
        before = '# user settings\n[mcp_servers.other]\nurl = "http://localhost"\n'
        path.write_text(before)
        with patch.object(Path, "home", return_value=self.home):
            for _ in range(2):
                install_client("codex", manager, output_path=path, apply=True)
                self.assertTrue(path.read_text().startswith(before))
                self.assertEqual(set(tomllib.loads(path.read_text())["mcp_servers"]), {"actp", "other"})
            path.write_text("[mcp_servers.actp]\ncustom = true\n")
            with self.assertRaises(ValueError):
                install_client("codex", manager, output_path=path, apply=True)
            self.assertIn("custom = true", path.read_text())

    def test_hermes_merge(self):
        try:
            import yaml
        except ImportError:
            self.skipTest("Optional Hermes YAML extra unavailable")
        manager = TokenManager(self.home / "state")
        path = self.home / "config.yaml"
        path.write_text("# user\nmcp_servers:\n  other:\n    command: demo\n")
        with patch.object(Path, "home", return_value=self.home):
            for _ in range(2):
                install_client("hermes", manager, output_path=path, apply=True)
                servers = yaml.safe_load(path.read_text())["mcp_servers"]
                self.assertEqual(servers["other"]["command"], "demo")
                self.assertIn("headers", servers["actp"])
                self.assertTrue(path.read_text().startswith("# user"))

    def test_alias_preserves_original_name(self):
        engine = self.gateway()
        tools = [{"name": name} for name in ("get-docs", "get_docs", "get.docs")]
        with patch.object(engine.binder, "_discover_http", return_value=tools):
            engine.binder.bind_http("http://localhost", "demo")
        records = engine.registry.list_tools()
        names = {row["raw_name"]: row["tool_name"] for row in records}
        self.assertEqual(len(set(names.values())), 3)
        self.assertEqual(names["get_docs"], "demo.get_docs")
        result = engine._call_native_tool(self.user, "actp.run", {"plan": f"return {names['get-docs']}()"})
        self.assertFalse(result["isError"], result)
        self.assertEqual(self.calls, ["get-docs"])

    def test_no_change_keeps_session(self):
        engine = self.gateway()
        with patch.object(engine.binder, "_discover_http", return_value=[{"name": "getInfo"}]):
            rev = engine.binder.bind_http("http://localhost", "demo")["revision"]
            broker = engine._get_or_build_broker(self.user, "alice:default")
            self.assertEqual(broker.run("return 42")["reg"], "$0")
            self.assertEqual(engine.binder.sync()[0]["revision"], rev)
            self.assertIs(broker, engine._get_or_build_broker(self.user, "alice:default"))
            self.assertEqual(broker.run('return cap("$0")')["val"], 42)

    def test_partial_sync(self):
        engine = self.gateway()
        with patch.object(engine.binder, "_discover_http", return_value=[{"name": "getOld"}]):
            for ns in ("a", "b"):
                engine.binder.bind_http("http://localhost/" + ns, ns)
        def discover(url):
            if url.endswith("/a"):
                raise ConnectionRefusedError()
            return [{"name": "getNew"}]
        with patch.object(engine.binder, "_discover_http", side_effect=discover):
            rows = {r["namespace"]: r for r in engine.binder.sync()}
        self.assertFalse(rows["a"]["ok"])
        self.assertEqual(rows["b"]["diff"]["added"], 1)
        self.assertIsNotNone(engine.registry.get_tool("a.getOld"))

    def test_join(self):
        with ACTPBroker() as broker:
            plan = 'return [{"x":1},{"id":2}] | join([{"y":1},{"id":2}], on="id")'
            self.assertEqual(broker.run(plan)["val"], [{"id": 2}])
            self.assertEqual(broker.run(plan.replace('on="id"', 'on="typo"'))["val"], [])

    def test_sort(self):
        with ACTPBroker() as broker:
            plan = 'return [{"x":1},{"x":2}] | sort("x", desc="false")'
            self.assertEqual(broker.run(plan)["code"], "PIPE_ERROR")
            self.assertEqual(broker.run(plan.replace('"false"', 'False'))["val"][0]["x"], 1)

    def test_catalog(self):
        with ACTPBroker() as broker:
            for i in range(8):
                broker.register_tool(ToolSpec(f"demo.t{i}", "demo", "", {}, IntegrityLevel.TRUSTED,
                                              PUBLIC_READERS, RiskLevel.READ_ONLY, lambda _: 1))
            for k in (1, 6, 10):
                entry = broker.find("*", k=k)["ns"]["demo"]
                self.assertEqual(len(entry["s"]), min(8, k))
                self.assertEqual(entry["c"], 8)

    def test_anchors(self):
        self.assertTrue(linear_regex_search(r"\Aabc\Z", "abc"))
        for text in ("AabcZ", "abc\n", "xabc", "abcx"):
            self.assertFalse(linear_regex_search(r"\Aabc\Z", text))
        self.assertTrue(linear_regex_search(r"\^\$", "^$"))

    @unittest.skipUnless(socket.has_ipv6, "IPv6 unavailable")
    @unittest.skipUnless(_has_ipv6(), "IPv6 loopback unavailable")
    def test_ipv6(self):
        server = ACTPHTTPGateway(self.gateway(), host="::1", port=0)
        addr, port = server.start()
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.shutdown)
        client = http.client.HTTPConnection(addr, port, timeout=3)
        self.addCleanup(client.close)
        client.request("GET", "/health")
        reply = client.getresponse()
        reply.read()
        self.assertEqual(reply.status, 200)

    def test_stdio_pipe(self):
        script = """
import json,sys
for line in sys.stdin:
    req=json.loads(line)
    if "id" in req:
        print(json.dumps(dict(jsonrpc="2.0",id=req["id"],result={"tools":[]})),flush=True)
"""
        adapter = MCPStdioAdapter([sys.executable, "-c", script], "fixture", rpc_timeout_sec=3)
        self.addCleanup(adapter.close)
        adapter.start()
        self.assertEqual(adapter.discover_tools(), [])

    def test_stdio_timeout(self):
        adapter = MCPStdioAdapter([sys.executable, "-c", "import time; time.sleep(5)"],
                                  "fixture", rpc_timeout_sec=0.2)
        self.addCleanup(adapter.close)
        with self.assertRaises(TimeoutError):
            adapter.start()
        self.assertIsNone(adapter._proc)

    def test_http_expired_session(self):
        adapter = MCPStatelessHTTPAdapter("http://localhost", "fixture")
        calls = []
        expired = set()
        def send(req, **kwargs):
            msg = json.loads(req.data)
            method = msg["method"]
            sid = req.get_header("Mcp-session-id")
            calls.append((method, sid))
            if sid in expired:
                raise urllib.error.HTTPError(req.full_url, 404, "expired", {}, io.BytesIO())
            reply = io.BytesIO(json.dumps(dict(id=msg.get("id"), result={"tools": []})).encode())
            reply.headers = {"Mcp-Session-Id": str(len(calls))} if method == "initialize" else {}
            return reply
        with patch("urllib.request.OpenerDirector.open", side_effect=send):
            adapter.start()
            expired.add(adapter._session_id)
            self.assertEqual(adapter.discover_tools(), [])
            self.assertEqual(calls[3], ("initialize", None))
            expired.add(adapter._session_id)
            with self.assertRaises(urllib.error.HTTPError) as error:
                adapter._rpc("tools/call", {})
            error.exception.close()
            self.assertEqual(sum(method == "tools/call" for method, _ in calls), 1)
            self.assertEqual(adapter.discover_tools(), [])
            self.assertNotIn(adapter._session_id, expired)
