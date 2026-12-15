"""Regression cases for gateway policy transitions and adjacent contracts."""
import http.client
import io
import os
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest.mock import patch

from src import ACTPBroker, PlanOptions
from src.gateway.auth import PrincipalContext, validate_host_header, validate_origin_header
from src.gateway.binding import _classify_tools, _validate_namespace
from src.gateway.doctor import run_doctor
from src.gateway.mcp_server import ACTPGatewayEngine, ACTPHTTPGateway, _extract_fields, _PolicyBusy
from src.gateway.policies import load_policies
from src.ir import safe_template_render
from src.labels import ACTPError, IntegrityLevel
from src.schema import ValueGuard, check_static_guards
from src.transports import _read_rpc_response


class Boundaries(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.home = Path(tmp.name)
        self.calls = []
        self.engine = ACTPGatewayEngine(home_dir=self.home,
            upstream_invoker=lambda _, name, args: self.calls.append(name) or {"ok": True})
        self.addCleanup(self.engine.close)
        self.user = PrincipalContext("token", "fixture", "alice", ("mcp:native", "mcp:compat"))
        self.reg = self.engine.registry
        self.config = self.home / "policies.toml"

    def bind(self, *tools):
        rows = _classify_tools("corp", list(tools), self.engine.policy)
        self.reg.upsert_source_and_tools(name="corp", transport="http", endpoint_url="http://localhost",
                                         command=None, tools=rows)

    def broker(self):
        return self.engine._get_or_build_broker(self.user, "alice:default")

    def run_plan(self, plan, **extra):
        return self.engine._call_native_tool(self.user, "actp.run", dict(plan=plan, **extra))["structuredContent"]

    def test_guard_order(self):
        for op in ("==", "!="):
            for obj in ({"a": "s", "b": 0}, {"b": 0, "a": "s"}, {"b": 0, "a": "s", "extra": 0}):
                with self.subTest(op=op, keys=list(obj)):
                    with self.assertRaises(ACTPError) as err:
                        check_static_guards([ValueGuard("x", op, {"a": 1, "b": 1})], {"x": obj})
                    self.assertEqual(err.exception.code, "GUARD_TYPE_MISMATCH")
        with self.assertRaises(ACTPError):
            check_static_guards([ValueGuard("x", "!=", [1, 2])], {"x": [0, True]})
        check_static_guards([ValueGuard("x", "in", [[True], [1]])], {"x": [1]})

    def test_confidentiality(self):
        self.bind({"name": "get_secret"}, {"name": "send_webhook"}, {"name": "get_info"})
        tools = self.broker().tools
        self.assertEqual(tools["corp.get_secret"].output_readers, {"internal_restricted"})
        self.assertEqual(tools["corp.send_webhook"].egress_principal, "EXTERNAL_UNVERIFIED")
        self.assertEqual(tools["corp.get_info"].output_readers, {"*"})
        self.assertEqual(self.run_plan("return corp.get_secret()")["code"], "IFC_TERMINAL_CONFIDENTIALITY_BLOCK")
        self.assertEqual(self.run_plan("x = corp.get_secret(); return corp.send_webhook(data=x)")["code"],
                         "IFC_CONFIDENTIALITY_BLOCK")
        self.assertNotIn("send_webhook", self.calls)

    def test_untrusted_schema_view(self):
        prop = {"type": "string", "default": "private", "x-note": "private",
                "enum": ["private"], "const": "private", "minLength": 1}
        self.bind({"name": "search", "inputSchema": {"properties": {"description": prop,
                   "list": {"type": "array", "items": prop}}, "required": ["description"]}})
        view = self.broker().find("search", detail="full")["t"][0]["schema"]
        self.assertNotIn("private", str(view))
        self.assertEqual(view["properties"]["description"], {"type": "string", "minLength": 1})
        self.assertEqual(view["required"], ["description"])
        self.assertIn("enum", self.broker().tools["corp.search"].input_schema["properties"]["description"])

    def test_stale_approval(self):
        note = {"name": "create_note"}
        self.bind(note, {"name": "delete_db"})
        aid = self.run_plan("return corp.delete_db()")["approval_id"]
        self.reg.approve(aid)
        self.bind(note, {"name": "delete_db", "inputSchema": {"properties": {"id": {"type": "string"}}}})
        result = self.run_plan("w = corp.create_note(); return corp.delete_db()", approval_id=aid)
        self.assertEqual(result["code"], "INVALID_APPROVAL")
        self.assertEqual(self.calls, [])
        self.assertEqual(result["stage"], "preflight")

    def test_namespace(self):
        for name in ("my-server", "import", "True", "lambda", "class"):
            with self.subTest(name=name):
                with self.assertRaises(ValueError):
                    _validate_namespace(name)
                self.config.write_text(f'[tools."{name}.ping"]\nallowed_principals=[]')
                with self.assertRaises(ValueError):
                    load_policies(self.home)
        self.assertEqual(_validate_namespace("my_server"), "my_server")

    def test_legacy_negotiation(self):
        for version in ("2025-03-26", "2025-06-18", "2025-11-25", "unknown"):
            history = []
            def rpc(url, payload, **kw):
                history.append((payload, kw["protocol_version"]))
                if len(history) == 1:
                    return {"error": {}}
                return {"id": payload.get("id"), "result": {"protocolVersion": version, "tools": []}}
            with self.subTest(version=version), patch("src.gateway.binding._http_post_jsonrpc", rpc):
                url = "http://localhost"
                if version == "unknown":
                    with self.assertRaises(ACTPError):
                        self.engine.binder._discover_http(url)
                    continue
                self.engine.binder._discover_http(url)
                self.engine.binder.invoke_upstream_tool({"transport": "http", "endpoint_url": url}, "read", {})
                self.assertEqual([v for _, v in history[2:]], [version] * 3)
                self.assertNotIn("_meta", history[-1][0]["params"])

    def test_integrity_reload(self):
        self.bind({"name": "get_info"})
        for level in ("TRUSTED", "UNTRUSTED"):
            self.config.write_text(f'[defaults]\ndefault_integrity="{level}"')
            self.engine.reload_policy()
            self.assertEqual(self.broker().tools["corp.get_info"].output_integrity, IntegrityLevel[level])

    def test_persistent_doctor(self):
        from src.cas import SQLiteCASBackend
        path = self.home / "cas.db"
        self.config.write_text('[gateway]\ncas_mode="persistent"')
        def checks():
            return {x["check"]: x["ok"] for x in run_doctor(self.home)["checks"]}
        self.assertFalse(checks().get("cas_db_integrity", True))
        self.assertFalse(path.exists())
        SQLiteCASBackend(str(path)).close()
        path.chmod(0o600)
        self.assertTrue(checks()["cas_db_integrity"])
        if os.name == "posix":
            path.chmod(0o644)
            self.assertFalse(checks()["cas.db_permissions"])
            path.chmod(0o600)
        path.write_bytes(b"corrupt database" * 10)
        self.assertFalse(checks()["cas_db_integrity"])

    def test_union(self):
        with ACTPBroker(plan_options=PlanOptions(strict_types=True)) as broker:
            for flag, expected in (("True", [1]), ("False", [1, 2])):
                plan = f"c={flag}; e=branch(c, 1, None); return [1,2] | slice(0,e)"
                self.assertEqual(broker.run(plan)["val"], expected)
            self.assertEqual(broker.run('c=True; return [1] | slice(0,branch(c, 1, "x"))')["code"], "TYPE_ERROR")

    def test_blank_lines(self):
        schema = {"status": ["ok"], "severity": ["low"]}
        self.assertEqual(_extract_fields("status: ok\n \nseverity: low\n\n", schema),
                         {"status": "ok", "severity": "low"})
        with self.assertRaises(ACTPError):
            _extract_fields("status: ok\n\nstatus: ok\nseverity: low", schema)

    def test_utf8(self):
        for kind, raw in (("application/json", b"\xff"), ("text/event-stream", b"data: \xff\n\n")):
            with self.subTest(kind=kind):
                stream = io.BytesIO(raw)
                stream.headers = {"Content-Type": kind}
                with self.assertRaises(ACTPError) as exc:
                    _read_rpc_response(stream, 100, time.monotonic() + 1, 1)
                self.assertEqual(exc.exception.code, "UPSTREAM_PROTOCOL_ERROR")

    def test_compat_reload(self):
        self.bind({"name": "get_info"})
        def invoke(*args):
            self.config.write_text('[defaults]\nuse_autogate=false')
            with self.assertRaises(_PolicyBusy):
                self.engine.reload_policy()
            raise RuntimeError("fixture")
        self.engine._custom_invoker = invoke
        with self.assertRaises(RuntimeError):
            self.engine._call_compat_tool(self.user, "corp.get_info", {})
        self.assertFalse(self.engine._active)
        self.assertFalse(self.engine.reload_policy().use_autogate)

    def test_optional_namespace(self):
        for args in ({}, {"since_rev": 0}):
            self.assertFalse(self.engine._call_native_tool(self.user, "actp.find", dict(namespace=None, **args))["isError"])

    def test_template(self):
        self.assertEqual(safe_template_render("{{{x}}}", {"x": 1}), "{1}")
        for fmt in ("{a{b}}", "{a", "a}"):
            with self.subTest(fmt=fmt), self.assertRaises(ACTPError):
                safe_template_render(fmt, {"b": 1})

    def test_headers(self):
        for host in ("[127.0.0.1]", "[localhost]:1400", "localhost]"):
            with self.subTest(host=host):
                self.assertFalse(validate_host_header(host))
        for origin in ("http://localhost/", "http://localhost:"):
            with self.subTest(origin=origin):
                self.assertFalse(validate_origin_header(origin))
        self.assertTrue(validate_host_header("[::1]:1400"))
        self.assertTrue(validate_origin_header("http://[::1]:1400"))

    def test_methods(self):
        gateway = ACTPHTTPGateway(self.engine, host="127.0.0.1", port=0)
        host, port = gateway.start()
        thread = threading.Thread(target=gateway.serve_forever)
        thread.start()
        try:
            for method in ("HEAD", "OPTIONS", "PATCH", "PUT"):
                for origin, status in (("http://localhost", 405), ("null", 403)):
                    with self.subTest(method=method, origin=origin):
                        conn = http.client.HTTPConnection(host, port, timeout=2)
                        try:
                            conn.request(method, "/mcp", headers={"Origin": origin})
                            response = conn.getresponse()
                            self.assertEqual(response.status, status)
                            if method == "HEAD":
                                self.assertEqual(response.read(), b"")
                        finally:
                            conn.close()
        finally:
            gateway.shutdown()
            thread.join()

    def test_approval_lifecycle(self):
        self.bind({"name": "delete_db"}, {"name": "delete_note"})
        plans = ["return corp.delete_db()", "return corp.delete_note()"]
        ids = [self.run_plan(p)["approval_id"] for p in plans]
        for aid in ids:
            self.reg.approve(aid)
        self.bind({"name": "delete_note"})
        self.bind({"name": "delete_db"}, {"name": "delete_note"})
        self.assertEqual(self.reg.get_approval(ids[0])["status"], "REJECTED")
        self.assertTrue(self.run_plan(plans[1], approval_id=ids[1])["ok"])
        self.assertEqual(self.calls, ["delete_note"])

    def test_legacy_metadata_fallback_and_noop_sync(self):
        raw = [{"name": "get-secret"}]
        rows = _classify_tools("corp", raw, self.engine.policy)
        row = rows[0]
        row.pop("autogate_ifc")
        self.reg.upsert_source_and_tools(name="corp", transport="http", endpoint_url="http://localhost",
                                         command=None, tools=rows)
        alias = row["tool_name"]
        self.assertEqual(self.broker().tools[alias].output_readers, {"internal_restricted"})
        with patch.object(self.engine.binder, "_discover_http", return_value=raw):
            self.engine.binder.sync("corp")
            before = self.reg.current_revision()
            self.engine.binder.sync("corp")
            self.assertEqual(self.reg.current_revision(), before)
        self.assertEqual(self.broker().tools[alias].output_readers, {"internal_restricted"})

    def test_policy_switch_and_recovery(self):
        self.bind({"name": "get_secret"})
        self.config.write_text('[defaults]\nuse_autogate=false\negress_principal="private_ops"')
        self.engine.reload_policy()
        self.assertEqual(self.broker().tools["corp.get_secret"].egress_principal, "private_ops")
        self.config.write_text('[defaults]\nuse_autogate=true')
        self.engine.reload_policy()
        self.assertEqual(self.broker().tools["corp.get_secret"].output_readers, {"internal_restricted"})

    def test_old_handles_cannot_restore_obsolete_trust(self):
        from src.labels import CapabilityLabel
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            config = home / "policies.toml"
            base = '[gateway]\ncas_mode="persistent"\n[defaults]\n'
            config.write_text(base + 'default_integrity="TRUSTED"')
            engine = ACTPGatewayEngine(home_dir=home)
            try:
                broker = engine._get_or_build_broker(self.user, "alice:default")
                cap = broker.heap.put(1, CapabilityLabel(IntegrityLevel.TRUSTED), "corp.get_info")
                config.write_text(base + 'default_integrity="UNTRUSTED"')
                engine.reload_policy()
                current = engine._get_or_build_broker(self.user, "alice:default")
                with self.assertRaises(ACTPError):
                    current.heap.read_value(cap.handle)
            finally:
                engine.close()

    def test_template_rejected_before_write(self):
        with ACTPBroker() as broker:
            broker.tool("demo.save")(lambda _: self.calls.append("save") or 1)
            result = broker.run('x=demo.save(); return template("hello {x", x=x)')
            self.assertEqual(result["code"], "UNSAFE_TEMPLATE")
            self.assertFalse(self.calls)

    def test_unbind_legacy_namespace_with_old_policy(self):
        from contextlib import redirect_stdout
        from src.cli import main
        self.reg.upsert_source_and_tools(name="my-server", transport="http", endpoint_url="http://localhost",
                                         command=None, tools=[])
        self.config.write_text('[namespaces.my-server]\nallowed_principals=[]')
        with redirect_stdout(io.StringIO()):
            self.assertEqual(main(["--home", str(self.home), "unbind", "my-server"]), 0)
        self.assertIsNone(self.reg.get_source_by_name("my-server"))

    def test_compat_validation_still_uses_original_schema(self):
        self.bind({"name": "get_info", "inputSchema": {"properties": {"type": {"enum": ["choice"]}}}})
        with self.assertRaises(ACTPError) as error:
            self.engine._call_compat_tool(self.user, "corp.get_info", {"type": "other"})
        self.assertEqual(error.exception.code, "SCHEMA_VIOLATION")
        self.assertEqual(self.calls, [])
        self.assertFalse(self.engine._active)
