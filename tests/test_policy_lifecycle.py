import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from src.actp_core import ACTPBroker
from src.gateway.auth import redact_sensitive, validate_origin_header, validate_host_header
from src.gateway.binding import _classify_tools
from src.gateway.crypto import KeyRing
from src.gateway.mcp_server import ACTPGatewayEngine
from src.gateway.registry import canonical_json
from src.gateway.skillforge import generate_actp_md
from src.ir import safe_template_render
from src.labels import ACTPError, IntegrityLevel, PUBLIC_READERS, RiskLevel
from src.linear_regex import validate_safe_regex
from src.schema import ToolSpec, ValueGuard, validate_object_against_schema


class Lifecycle(unittest.TestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.home = Path(tmp.name)
        self.engine = ACTPGatewayEngine(home_dir=self.home)
        self.addCleanup(self.engine.close)
        self.registry = self.engine.registry

    def bind(self):
        tools = _classify_tools("demo", [{"name": "commit", "inputSchema": {}}], self.engine.policy)
        return self.registry.upsert_source_and_tools(name="demo", transport="http",
            endpoint_url="http://localhost", command=None, tools=tools)[0]

    def policy(self, text):
        (self.home / "policies.toml").write_text(text)
        self.engine.reload_policy()

    def test_live_risk(self):
        self.policy('[defaults]\nuse_autogate=false\n[tools."demo.commit"]\nrisk_level="READ_ONLY"')
        self.bind()
        tool = self.registry.get_tool("demo.commit")
        self.assertEqual(self.engine._effective_risk(tool), RiskLevel.READ_ONLY)
        self.policy('[defaults]\nuse_autogate=false')
        self.assertEqual(self.engine._effective_risk(tool), RiskLevel.HIGH_SINK)

    def test_source_generation(self):
        first = self.bind()
        self.assertEqual(self.bind(), first)
        self.registry.remove_source("demo")
        self.assertNotEqual(self.bind(), first)

    def test_key_rotation(self):
        a, b = KeyRing(self.home), KeyRing(self.home)
        self.assertNotEqual(a.rotate_key(), b.rotate_key())
        self.assertEqual(len(KeyRing(self.home).key_ids), 3)

    def test_guard_config(self):
        for op, v in [("<=", "true"), ("startswith", "123"), ("in", "123")]:
            with self.subTest(op=op), self.assertRaises(ValueError):
                self.policy(f'[[tools."demo.commit".value_guards]]\narg="x"\nop="{op}"\nvalue={v}')

    def test_schema(self):
        for prop, val in [({"const": 2}, 3), ({"exclusiveMinimum": 1}, 1),
                          ({"type": "object"}, {1: 2}), ({"additionalProperties": {"type": "string"}}, {"a": 3})]:
            with self.subTest(prop=prop), self.assertRaises(ACTPError):
                validate_object_against_schema("t", {"x": val}, {"properties": {"x": prop}})
        validate_object_against_schema("t", {"x": 10**400}, {"properties": {"x": {"type": "number", "minimum": 10**400}}})

    def test_inputs(self):
        with ACTPBroker() as b:
            for op, exc in [
                (lambda: b.find(None), ACTPError),
                (lambda: b.heap.get_entry(None), ACTPError),
                (lambda: b.register_tool(ToolSpec("actp.x", "actp", "", {}, IntegrityLevel.TRUSTED,
                    PUBLIC_READERS, RiskLevel.READ_ONLY, dict, untrusted_metadata=True)), ACTPError),
                (lambda: ValueGuard("x", "==", value=1, ref_key="x"), ACTPError),
                (lambda: generate_actp_md("bad\nurl"), ValueError),
                (lambda: canonical_json(float("nan")), ValueError),
            ]:
                with self.subTest(op=op), self.assertRaises(exc):
                    op()

    def test_regex(self):
        for pattern in (None, "a{,}", "{2}", "^*", "$*", r"\b+", r"\e"):
            with self.subTest(pattern=pattern), self.assertRaises(ACTPError):
                validate_safe_regex(pattern)

    def test_template(self):
        self.assertEqual(safe_template_render("{{x}} {x}", {"x": 1}), "{x} 1")

    def test_headers(self):
        self.assertFalse(validate_origin_header("http://localhost:0"))
        self.assertTrue(validate_host_header("example", {"EXAMPLE"}))
        self.assertNotIn("abc", redact_sensitive("log Bearer abc"))

    def test_tuple(self):
        with ACTPBroker() as b:
            self.assertTrue(b.run("return (1, 2) | count()")["ok"])

    def test_native_requires_specific_approval(self):
        from src.gateway.auth import PrincipalContext
        self.bind()
        user = PrincipalContext("id", "fixture", "alice", ("mcp:native",))
        calls = []
        self.engine._custom_invoker = lambda *args: calls.append(args) or {}
        run = self.engine._call_native_tool
        plan = "n = 1; return demo.commit(n=n)"
        pending = run(user, "actp.run", {"plan": plan})["structuredContent"]
        aid = pending["approval_id"]
        self.registry.approve(aid)
        retry = run(user, "actp.run", {"plan": plan})["structuredContent"]
        self.assertEqual(retry["code"], "APPROVAL_REQUIRED")
        self.assertFalse(calls)
        self.assertTrue(run(user, "actp.run", {"plan": plan, "approval_id": aid})["structuredContent"]["ok"])
        self.assertEqual(len(calls), 1)

    def test_approval_revocation(self):
        sid = self.bind()
        aid = self.registry.create_approval(principal_id="a", session_id="a:default",
            source_id=sid, tool_name="demo.commit", canonical_args={},
            schema_fingerprint="fp", policy_revision=self.engine.policy.policy_revision)
        self.registry.approve(aid)
        self.registry.remove_source("demo")
        self.assertEqual(self.registry.get_approval(aid)["status"], "REJECTED")

    def test_reload_during_write(self):
        from src.gateway.auth import PrincipalContext
        self.bind()
        user = PrincipalContext("id", "fixture", "alice", ("mcp:native",))
        b = self.engine._get_or_build_broker(user, "alice:default")
        with self.assertRaises(ValueError):
            self.engine._active[("alice", "alice:default")] = 1
            self.policy('[defaults]\nuse_autogate=false')
        self.assertIs(self.engine._brokers[("alice", "alice:default")][0], b)
        self.engine._active.clear()
        self.assertFalse(self.engine.reload_policy().use_autogate)

    def test_token_mode(self):
        import os
        if os.name != "posix":
            self.skipTest("POSIX modes")
        tm = self.engine.tokens
        _, raw = tm.create_token("test", "alice")
        self.assertIsNotNone(tm.authenticate_bearer("Bearer " + raw))
        tm.token_path.chmod(0o644)
        self.assertIsNone(tm.authenticate_bearer("Bearer " + raw))

    def test_rollback_terminal(self):
        calls = []
        with ACTPBroker(max_registers=0, strict_registers=True) as b:
            b.tool("db.save", risk=RiskLevel.LOW_WRITE, compensate=lambda *_: calls.append("undo"))(
                lambda _: calls.append("save") or 1)
            self.assertFalse(b.run("return db.save()", rollback_on_error=True)["ok"])
            self.assertEqual(calls, ["save", "undo"])

    def test_dynamic_preflight(self):
        calls = []
        with ACTPBroker() as b:
            b.tool("db.save", risk=RiskLevel.LOW_WRITE)(lambda _: calls.append("save") or 1)
            b.tool("db.publish", risk=RiskLevel.HIGH_SINK)(lambda _: calls.append("publish") or 1)
            token = b.issue_approval("db.publish", {"x": 2})
            res = b.run("v = db.save(); return db.publish(x=v)", token)
            self.assertFalse(res["ok"])
            self.assertEqual(calls, [])

    def test_heap(self):
        from src.cas import CASHeap, SQLiteCASBackend
        from src.labels import CapabilityLabel
        backend = SQLiteCASBackend(str(self.home / "heap.db"))
        self.addCleanup(backend.close)
        heap = CASHeap("s", b"secret", max_ram_bytes=4, storage_backend=backend)
        self.addCleanup(heap.close)
        label = CapabilityLabel(IntegrityLevel.TRUSTED, PUBLIC_READERS, "src")
        heap.ttl_sec = 1
        heap.put("aa", label, "a", pin=True).created_at -= 2
        heap.put("bb", label, "b", pin=True)
        self.assertEqual(len(heap.handles()), 1)
        heap.close()
        self.assertEqual(len(backend.load_session_meta("s")), 1)

    def test_static_types(self):
        from src import PlanOptions
        with ACTPBroker(plan_options=PlanOptions(strict_types=True)) as b:
            for plan in ('[] | slice("a")', '[] | sort("id",desc=1)', 'get([1], "k")',
                         'branch(True, 1, "a") | sort("id")', '"x" | lines(1.5)'):
                with self.subTest(plan=plan):
                    self.assertEqual(b.run("return " + plan)["stage"], "preflight")
            self.assertTrue(b.run("return (1, 2) | count()")["ok"])

    def test_metadata(self):
        with ACTPBroker() as b:
            schema = {"properties": {"description": {"type": "string", "description": "hidden"}}}
            b.register_tool(ToolSpec("demo.read", "demo", "", schema, IntegrityLevel.UNTRUSTED,
                PUBLIC_READERS, RiskLevel.READ_ONLY, dict, untrusted_metadata=True))
            props = b.find("read", detail="full")["t"][0]["schema"]["properties"]
            self.assertEqual(props, {"description": {"type": "string"}})

    def test_extract(self):
        from src.actp_extensions import tiered_q_extract
        for text, options in [("flag=true flag=1", [True, 1]),
                              ("flag=pay now or pay later", ["pay now", "pay later"])]:
            with self.subTest(text=text):
                self.assertTrue(tiered_q_extract(text, {"flag": options})[1]["conflict_detected"])
        huge = "9" * 5000
        self.assertEqual(ACTPBroker._default_q_llm_extractor(huge, {"n": "int"})["n"], 4095)
        self.assertLessEqual(tiered_q_extract("n=" + huge, {"n": "int"})[0]["n"], 4095)

    def test_stream(self):
        from unittest.mock import Mock, patch
        from src.transports import _read_rpc_response
        response = Mock(headers={"Content-Type": "text/event-stream"}, fp=None)
        response.read1.side_effect = [b'data: {"id":2,"result":{}}\n\n', b'data: {"id":1,',
                                      b'"result":{}}\r\n\r\n', AssertionError("EOF wait")]
        with patch("src.transports.time.monotonic", return_value=0):
            self.assertEqual(_read_rpc_response(response, 500, 1, 1)["id"], 1)
        response.read1.side_effect = [b"x", b"y"]
        with patch("src.transports.time.monotonic", side_effect=[0, 0.6, 0.7, 1.2]), self.assertRaises(TimeoutError):
            _read_rpc_response(response, 500, 1, 1)

    def test_configs(self):
        try:
            import yaml  # noqa: F401
        except ImportError:
            self.skipTest("Optional Hermes YAML extra unavailable")
        from src.gateway.installers import generate_client_config, _merge_config
        for client, text in [("codex", "mcp_servers = {}"), ("hermes", "mcp_servers: {}"),
                             ("hermes", "# comment"), ("hermes", "mcp_servers:"),
                             ("hermes", "mcp_servers:\n    other:\n        command: demo")]:
            with self.subTest(text=text):
                for mode in ("native", "compat"):
                    args = dict(mode=mode, gateway_url="http://localhost/" + mode)
                    snippet = generate_client_config(client, bearer_token="actp_gw_test", **args)[1]
                    template = generate_client_config(client, bearer_token="", **args)[1]
                    text = _merge_config(client, text.rstrip(), snippet, template)
                    self.assertIn("localhost/" + mode, text)
                self.assertEqual(text.count("mcp_servers"), 1)

    def test_native_two_approvals(self):
        from src.gateway.auth import PrincipalContext
        self.bind()
        user = PrincipalContext("id", "fixture", "alice", ("mcp:native",))
        calls = []
        self.engine._custom_invoker = lambda *args: calls.append(args) or {}
        def run(plan, **extra):
            return self.engine._call_native_tool(user, "actp.run", {"plan": plan, **extra})["structuredContent"]
        ids = [run(f"return demo.commit(n={n})")["approval_id"] for n in (1, 2)]
        for aid in ids:
            self.registry.approve(aid)
        result = run("v = demo.commit(n=1); return demo.commit(n=2)", approval_id=ids[0])
        self.assertFalse(result["ok"])
        self.assertFalse(calls)
        self.assertTrue(all(self.registry.get_approval(a)["status"] == "APPROVED" for a in ids))

    def test_annotation_survives_override(self):
        self.policy('[tools."demo.getData"]\nrisk_level="READ_ONLY"')
        tools = _classify_tools("demo", [{"name": "getData", "annotations": {"readOnlyHint": False}}], self.engine.policy)
        self.registry.upsert_source_and_tools(name="demo", transport="http",
            endpoint_url="http://localhost", command=None, tools=tools)
        self.policy("")
        self.assertEqual(self.engine._effective_risk(self.registry.get_tool("demo.getData")), RiskLevel.HIGH_SINK)

    def test_strict_json(self):
        from src.gateway.mcp_server import _load_request
        from src.transports import MCPStatelessHTTPAdapter, MCPStdioAdapter
        from unittest.mock import patch
        for text in ("NaN", "Infinity", "1e309"):
            with self.assertRaises(ValueError):
                _load_request(text)
        for adapter in (MCPStatelessHTTPAdapter("http://localhost", "demo"), MCPStdioAdapter(["demo"], "demo")):
            result = {"content": [{"type": "text", "text": "[1e309]"}]}
            with patch.object(adapter, "_rpc", return_value=result):
                self.assertEqual(adapter._make_caller("read")({}), "[1e309]")

    def test_predicates(self):
        with ACTPBroker() as b:
            for pred in ('contains(x, "None")', 'regex(x, "^None$")', "v == w", "v in options"):
                plan = 'return [{"v":[True],"w":[1],"options":[[1]]}] | filter(' + pred + ') | count()'
                with self.subTest(pred=pred):
                    self.assertEqual(b.run(plan)["val"], 0)
            self.assertFalse(b.run('return [] | filter(__x == 1)')["ok"])

    def test_cli(self):
        import io
        from contextlib import redirect_stdout
        from unittest.mock import patch
        from src.cli import main, _no_color
        target = self.home / "new" / "ACTP.md"
        self.assertFalse(_no_color(["bind", "--", "command", "--no-color"]))
        with patch.dict("os.environ", {"FORCE_COLOR": "1"}), redirect_stdout(io.StringIO()) as out:
            args = ["--no-color", "--home", str(self.home)]
            self.assertEqual(main(args + ["skillforge", "bootstrap", "--output", str(target),
                                          "--gateway-url", "http://localhost:3456"]), 0)
            self.assertIn("http://localhost:3456", target.read_text())
            self.assertEqual(main(args + ["serve", "--port", "70000"]), 1)
            self.assertEqual(main(args + ["bind", "http://localhost", "--name", "demo", "--", "child"]), 1)
            self.assertNotIn("\x1b", out.getvalue())

    def test_deep_values(self):
        from src.transports import BrokerCredentialVault
        from src.schema import _reject_float_value
        vault = BrokerCredentialVault()
        vault.store("vault://example", "fixture")
        nested = "x"
        for _ in range(1500):
            nested = [nested]
        with self.assertRaises(ACTPError):
            vault.scrub_value(nested)
        for val in (nested, {1.5: 1}):
            with self.assertRaises(ACTPError):
                _reject_float_value(val, "test")

    def test_paths(self):
        from src.gateway.installers import install_client
        from src.gateway.skillforge import sync_skills
        from src.gateway.doctor import _check_mode
        self.bind()
        target = self.home / "ordinary"
        target.write_text("unchanged")
        link = self.home / "link"
        link.symlink_to(target)
        with self.assertRaises(ValueError):
            install_client("codex", self.engine.tokens, output_path=link, apply=True)
        target.chmod(0o600)
        self.assertFalse(_check_mode(link, 0o600, "key")["ok"])
        target.chmod(0o700)
        self.assertFalse(_check_mode(target, 0o700, "home")["ok"])
        with self.assertRaises(ValueError):
            sync_skills(self.registry, target)
        (self.home / "actp-demo" / "SKILL.md").mkdir(parents=True)
        with self.assertRaises(ValueError):
            sync_skills(self.registry, self.home)

    def test_http_stream_open(self):
        import threading
        from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
        from src.transports import MCPStatelessHTTPAdapter
        release = threading.Event()

        class Fixture(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, *args):
                pass

            def do_POST(self):
                self.rfile.read(int(self.headers["Content-Length"]))
                self.send_response(200)
                self.send_header("Content-Type", "text/event-stream")
                self.end_headers()
                self.wfile.write(b'data: {"id":1,"result":{"ok":true}}\n\n')
                self.wfile.flush()
                release.wait(3)
                self.close_connection = True

        with ThreadingHTTPServer(("127.0.0.1", 0), Fixture) as server:
            worker = threading.Thread(target=server.serve_forever, args=(0.02,))
            worker.start()
            try:
                adapter = MCPStatelessHTTPAdapter(f"http://127.0.0.1:{server.server_port}", "demo", rpc_timeout_sec=1)
                self.assertEqual(adapter._rpc("tools/list", {}), {"ok": True})
            finally:
                release.set()
                server.shutdown()
                worker.join()

    def test_corrupt_registry(self):
        from contextlib import redirect_stdout
        from src.cli import main
        import io
        import json
        bad = self.home / "bad"
        bad.mkdir()
        (bad / "registry.db").write_bytes(b"not a SQLite database" * 10)
        with redirect_stdout(io.StringIO()) as out:
            self.assertEqual(main(["--no-color", "--home", str(bad), "list"]), 1)
            self.assertFalse(json.loads(out.getvalue())["ok"])
