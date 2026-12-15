"""Regression checks for gateway outcomes, lifecycle and configuration."""
import http.server
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import threading
import unittest

from src.gateway import binding
from src.labels import ACTPError
from src.gateway.auth import PrincipalContext, redact_sensitive, validate_host_header
from src.gateway.binding import _http_post_jsonrpc
from src.gateway.doctor import run_doctor
from src.gateway.installers import install_client
from src.gateway.mcp_server import ACTPGatewayEngine, ACTPHTTPGateway
from src.gateway.policies import load_policies
from src.gateway.registry import GatewayRegistry
from src.linear_regex import LinearRegexEngine
from src.transports import MCPStatelessHTTPAdapter


class Reliability(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory(dir=Path.cwd())
        self.addCleanup(temp.cleanup)
        self.home = Path(temp.name).resolve()
        self.engine = ACTPGatewayEngine(home_dir=self.home)
        self.addCleanup(self.engine.close)
        self.user = PrincipalContext("t", "test", "svc:agent", ("mcp:compat", "mcp:native"))

    def serve(self):
        self.calls = 0
        self.reply = (200, "application/json", b"{")
        case = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_POST(self):
                req = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                if req["method"] == "tools/list":
                    tools = [{"name": "getStatus"}, {"name": "commit"}]
                    body = json.dumps({"jsonrpc": "2.0", "id": req["id"], "result": {"tools": tools}}).encode()
                    status, content_type = 200, "application/json"
                else:
                    case.calls += 1
                    status, content_type, body = case.reply
                self.send_response(status)
                self.send_header("Content-Type", content_type)
                self.end_headers()
                self.wfile.write(body)

        server = http.server.HTTPServer(("127.0.0.1", 0), Handler)
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.url = f"http://127.0.0.1:{server.server_port}/mcp"
        self.engine.binder.bind_http(self.url, "demo")
        return server

    def rpc(self, name, args=None, mode="compat"):
        request = {"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                   "params": {"name": name, "arguments": args or {}}}
        return self.engine.handle_jsonrpc(mode=mode, principal=self.user, req=request)[1]["result"]

    def test_ambiguous_replies(self):
        self.serve()
        for index, reply in enumerate([(200, "application/json", b"{"),
                                       (502, "application/json", b'{"error":{}}'),
                                       (200, "text/event-stream", b"data: invalid\n\n")], 1):
            self.reply = reply
            self.rpc("demo.commit")
            reg = self.engine.registry
            aid = reg.list_approvals(status="PENDING")[0]["approval_id"]
            reg.approve(aid)
            result = self.rpc("demo.commit")
            self.assertEqual(result["structuredContent"]["code"], "EXECUTION_OUTCOME_UNKNOWN")
            self.assertEqual(reg.get_approval(aid)["status"], "UNKNOWN")
            self.assertEqual(self.calls, index)

    def test_native_uncertain(self):
        self.serve()
        args = {"plan": "return demo.commit()"}
        self.rpc("actp.run", args, "native")
        reg = self.engine.registry
        aid = reg.list_approvals(status="PENDING")[0]["approval_id"]
        reg.approve(aid)
        result = self.rpc("actp.run", dict(args, approval_id=aid), "native")
        self.assertEqual(reg.get_approval(aid)["status"], "UNKNOWN")
        self.assertIn("EXECUTION_OUTCOME_UNKNOWN", str(result))
        self.assertEqual(self.calls, 1)

    def test_disconnected_read(self):
        server = self.serve()
        server.shutdown()
        server.server_close()
        self.assertIn("UPSTREAM_UNAVAILABLE", str(self.rpc("demo.getStatus")))
        self.assertTrue(self.rpc("actp.run", {"plan": "return 1"}, "native")["structuredContent"]["ok"])

    def test_policy_and_session(self):
        self.serve()
        args = {"plan": "return 1"}
        out = self.rpc("actp.run", args, "native")["structuredContent"]
        self.assertEqual(out["session_handle"], "default")
        session = self.engine._resolve_session_id(self.user, out["session_handle"])
        broker = self.engine._get_or_build_broker(self.user, session)
        self.assertIn("demo.getStatus", broker.tools)
        path = self.home / "policies.toml"
        path.write_text('[namespaces.demo]\nallowed_principals=[]\n')
        self.engine.reload_policy()
        self.assertNotIn("demo.getStatus", self.engine._get_or_build_broker(self.user, session).tools)
        self.assertIn("FORBIDDEN", str(self.rpc("demo.getStatus")))

    def test_policy_types_and_toml(self):
        path = self.home / "policies.toml"
        for section, item in [("gateway", "port=-5"), ("gateway", "cas_ttl_sec=-1"),
                              ("defaults", 'use_autogate="false"'), ("namespaces.demo", 'allowed_principals="a"'),
                              ("namespaces.demo", 'denied_principals="a"')]:
            path.write_text(f"[{section}]\n{item}\n")
            with self.assertRaises(ValueError):
                load_policies(self.home)
        path.write_text('[namespaces.demo]\nallowed_principals=[\n"a,#b",\n]\n')
        self.assertTrue(load_policies(self.home).is_principal_allowed("a,#b", "demo.read"))

    @unittest.skipUnless(os.name == "posix", "POSIX process liveness check")
    def test_dead_owner(self):
        script = """
import os, sys
from pathlib import Path
from src.gateway.registry import GatewayRegistry
reg = GatewayRegistry(Path(sys.argv[1]))
fields = dict(principal_id="p", session_id="s", source_id="src", tool_name="demo.commit",
              canonical_args={}, schema_fingerprint="fp", policy_revision="rev")
aid = reg.create_approval(**fields)
reg.approve(aid)
assert reg.claim_approved_for_execution(**fields)
os._exit(0)
"""
        subprocess.run([sys.executable, "-c", script, str(self.home)], check=True)
        GatewayRegistry(self.home).close()
        self.assertEqual(len(self.engine.registry.list_approvals(status="UNKNOWN")), 1)

    def test_execution_recovery(self):
        reg = self.engine.registry
        data = dict(principal_id="p", session_id="s", source_id="source", tool_name="demo.commit",
                    canonical_args={}, schema_fingerprint="f", policy_revision="r")
        aid = reg.create_approval(**data)
        reg.approve(aid)
        _, jid = reg.claim_approved_for_execution(**data)
        GatewayRegistry(self.home).close()
        self.assertEqual(reg.get_approval(aid)["status"], "EXECUTING")
        self.assertIn("executing=1", str(run_doctor(self.home)))
        reg._conn.execute("UPDATE execution_journal SET owner_pid=NULL, started_at=0 WHERE journal_id=?", (jid,))
        GatewayRegistry(self.home).close()
        self.assertEqual(reg.get_approval(aid)["status"], "UNKNOWN")
        self.assertIn("unknown_executions=1", str(run_doctor(self.home)))

    def test_read_only_doctor_and_uds(self):
        empty = self.home / "missing"
        self.assertFalse(run_doctor(empty)["ok"])
        self.assertFalse(empty.exists())
        if os.name == "posix":
            self.home.chmod(0o755)
            self.assertFalse(run_doctor(self.home)["ok"])
            self.assertEqual(self.home.stat().st_mode & 0o777, 0o755)
        file = self.home / "regular"
        file.write_text("keep")
        with self.assertRaises(FileExistsError):
            ACTPHTTPGateway(self.engine, uds_path=str(file)).start()
        self.assertEqual(file.read_text(), "keep")

    def test_auth_and_installer(self):
        _, token = self.engine.tokens.create_token("demo", "user", scopes=[])
        self.assertEqual(self.engine.tokens.authenticate_bearer("Bearer " + token).scopes, ())
        self.assertFalse(validate_host_header("localhost:٨٠"))
        self.assertNotIn(token, str(redact_sensitive(({"token": token},))))
        path = self.home / "config.json"
        path.write_text('{// comment\n}')
        with self.assertRaisesRegex(ValueError, "JSONC"):
            install_client("vscode", self.engine.tokens, apply=True, output_path=path)
        self.assertEqual(path.read_text(), '{// comment\n}')

    def test_sse_unicode(self):
        self.serve()
        value = "a\u2028b\u0085c"
        data = {"id": 10, "result": {"message": value}}
        text = "data: " + json.dumps(data, ensure_ascii=False) + "\r\n\r\n"
        self.reply = (200, "text/event-stream", text.encode())
        self.assertEqual(_http_post_jsonrpc(self.url, {"id": 10, "method": "tools/call"}), data)
        self.assertEqual(MCPStatelessHTTPAdapter._parse_http_or_sse(text, "text/event-stream", 10), data)

    def test_vault_error_chain(self):
        from src.transports import BrokerCredentialVault, DirectVaultedDriver
        vault = BrokerCredentialVault()
        vault.store("vault://demo", "fixture-value")

        def fail(args, value):
            raise RuntimeError(value)

        tool = DirectVaultedDriver(vault).make_tool(
            "demo.get", "demo", "demo", {"type": "object"}, "vault://demo", fail)
        with self.assertRaises(ACTPError) as caught:
            tool.handler({})
        self.assertNotIn("fixture-value", str(caught.exception))
        self.assertIsNone(caught.exception.__cause__)
        self.assertIsNone(caught.exception.__context__)

    def test_expired_session(self):
        self.serve()
        binder = self.engine.binder
        binder._sessions[self.url] = (binding.LEGACY_MCP_VERSION, {"Mcp-Session-Id": "old"})
        self.reply = (404, "application/json", b"{}")
        self.assertTrue(self.rpc("demo.getStatus")["isError"])
        self.assertNotIn(self.url, binder._sessions)
        self.assertEqual(self.calls, 1)
        self.reply = (200, "application/json", b'{"id":10,"result":{"content":[]}}')
        self.assertFalse(self.rpc("demo.getStatus")["isError"])
        self.assertEqual(self.calls, 2)

    def test_regex(self):
        for pattern, char in [(r"\x41", "A"), (r"\u00e9", "é"), (r"[\x41-\u005a]", "X")]:
            self.assertTrue(LinearRegexEngine(pattern).search(char))
        for pattern in (r"\x4", r"[\u00zz]"):
            with self.assertRaises(ValueError):
                LinearRegexEngine(pattern)
