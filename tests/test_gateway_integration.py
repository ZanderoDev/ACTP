import contextlib
import io
import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from src.cli import main
from src.gateway import binding
from src.gateway.auth import PrincipalContext
from src.gateway.installers import install_client
from src.gateway.mcp_server import ACTPGatewayEngine
from src.gateway.skillforge import sync_skills
from src.labels import ACTPError
from src.transports import MCPStatelessHTTPAdapter, MCPStdioAdapter, collect_tool_pages


def page(params):
    if params.get("cursor") == "next":
        return {"tools": [{"name": "getB"}]}
    return {"tools": [{"name": "getA"}], "nextCursor": "next"}


class GatewayIntegration(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory(dir=Path.cwd())
        self.addCleanup(temp.cleanup)
        self.home = Path(temp.name).resolve()
        self.engine = ACTPGatewayEngine(home_dir=self.home)
        self.addCleanup(self.engine.close)
        self.principal = PrincipalContext("test", "test", "internal_ops", ("mcp:native", "mcp:compat"))
        self.url = "https://example.org/mcp"

    def test_json_install_preserves_other_servers_and_inputs(self):
        for client, section in [("vscode", "servers"), ("claude", "mcpServers")]:
            target = self.home / (client + ".json")
            before = {section: {"calendar": {"url": "local"}}, "inputs": ["existing"]}
            target.write_text(json.dumps(before))
            install_client(client, self.engine.tokens, output_path=target, apply=True)
            after = json.loads(target.read_text())
            after[section].pop("actp")
            self.assertEqual(after, before)

    def test_failed_install(self):
        target = self.home / "config.json"
        target.write_text("invalid")
        with self.assertRaises(ValueError):
            install_client("vscode", self.engine.tokens, output_path=target, apply=True)
        self.assertEqual(self.engine.tokens.list_tokens(), [])
        target.write_text("{}")
        with patch("src.gateway.installers._write_config", side_effect=OSError("disk full")):
            with self.assertRaises(OSError):
                install_client("vscode", self.engine.tokens, output_path=target, apply=True)
        self.assertFalse(any(not t["revoked"] for t in self.engine.tokens.list_tokens()))
        self.assertEqual(target.read_text(), "{}")

    def test_adapter_pages_and_cycle(self):
        for adapter in (MCPStdioAdapter(["fixture"], "demo"), MCPStatelessHTTPAdapter(self.url, "demo")):
            with patch.object(adapter, "_rpc", side_effect=lambda method, params: page(params)):
                self.assertEqual([t.name for t in adapter.discover_tools()], ["demo.getA", "demo.getB"])
        with self.assertRaises(ACTPError):
            collect_tool_pages(lambda params: page({}))

    def test_stdio_notification_and_cursor(self):
        server = """
import json, sys
for line in sys.stdin:
    req = json.loads(line)
    if 'id' not in req:
        continue
    result = {}
    if req['method'] == 'tools/list':
        print(json.dumps(dict(jsonrpc='2.0',method='notifications/message',params={'level':'info','data':'ready'})))
        if req['params'].get('cursor') == 'next':
            result = {'tools':[{'name':'getB'}]}
        else:
            result = {'tools':[{'name':'getA'}],'nextCursor':'next'}
    print(json.dumps(dict(jsonrpc='2.0',id=req['id'],result=result)),flush=True)
"""
        result = self.engine.binder.bind_stdio([sys.executable, "-c", server], "demo")
        self.assertEqual(result["tool_count"], 2)

    def test_legacy_call_error_both_modes(self):
        calls = []

        def legacy(url, payload, protocol_version, **kwargs):
            if protocol_version == binding.MODERN_MCP_VERSION:
                self.assertEqual(payload["method"], "tools/list")
                return {"error": {"code": -32602}}
            if payload["method"] == "initialize":
                kwargs["extra_headers"]["Mcp-Session-Id"] = "session"
                return {"result": {"protocolVersion": binding.LEGACY_MCP_VERSION}}
            self.assertEqual(kwargs["extra_headers"]["Mcp-Session-Id"], "session")
            if payload["method"] == "notifications/initialized":
                return {}
            if payload["method"] == "tools/list":
                return {"result": page(payload["params"])}
            calls.append(payload["method"])
            return {"result": {"isError": True, "content": []}}

        with patch.object(binding, "_http_post_jsonrpc", side_effect=legacy):
            self.assertEqual(self.engine.binder.bind_http(self.url, "demo")["tool_count"], 2)
            for mode, name, args in [("compat", "demo.getB", {}),
                                     ("native", "actp.run", {"plan": "return demo.getB()"})]:
                req = {"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                       "params": {"name": name, "arguments": args}}
                status, response = self.engine.handle_jsonrpc(mode=mode, principal=self.principal, req=req)
                self.assertEqual(status, 200)
                self.assertTrue(response["result"]["isError"])
                self.assertIn("UPSTREAM_TOOL_ERROR", str(response))
        self.assertEqual(calls, ["tools/call", "tools/call"])

    def test_sync_and_catalog(self):
        def modern(url, payload, **kwargs):
            return {"result": page(payload["params"])}
        with patch.object(binding, "_http_post_jsonrpc", side_effect=modern):
            for ns in ("demo", "other"):
                self.engine.binder.bind_http(self.url, ns)
            sync_skills(self.engine.registry, self.home, auto_approve=True)
            self.engine.binder.sync()
            self.assertEqual([r["status"] for r in sync_skills(self.engine.registry, self.home)],
                             ["unchanged", "unchanged"])
            response = self.engine._call_native_tool(self.principal, "actp.find", {"namespace": "demo"})
            self.assertEqual(list(response["structuredContent"]["ns"]), ["demo"])
            self.assertEqual(response["structuredContent"]["n"], 2)

    def test_cli_sync_errors(self):
        self.engine.registry.upsert_source_and_tools(name="fixture", transport="stdio",
            endpoint_url=None, command=[str(self.home / "missing")], tools=[])
        for args, code in [(["sync", "--name", "fixture"], "SYNC_FAILED"),
                           (["sync", "--name", "missing"], "NAMESPACE_NOT_FOUND"),
                           (["skillforge", "generate", "--namespace", "missing",
                             "--output", str(self.home)], "NAMESPACE_NOT_FOUND")]:
            with contextlib.redirect_stdout(io.StringIO()) as stdout:
                self.assertEqual(main(["--no-color", "--home", str(self.home)] + args), 1)
            self.assertEqual(json.loads(stdout.getvalue())["code"], code)
