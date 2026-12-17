"""Local regression checks for session, storage and transport boundaries."""
import http.client
import io
import os
import sqlite3
import json
import tempfile
import threading
import time
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import Mock, patch

from src import ACTPBroker, PlanOptions
from src.actp_extensions import autogate_infer_policy, tiered_q_extract
from src.cli import main
from src.gateway.auth import PrincipalContext, TokenManager
from src.gateway.binding import _classify_tools, _local_name
from src.gateway.crypto import KeyRing
from src.gateway.doctor import run_doctor
from src.gateway.installers import _merge_config, generate_client_config, validate_gateway_url
from src.gateway.mcp_server import ACTPGatewayEngine, ACTPHTTPGateway, _extract_fields
from src.gateway.policies import load_policies
from src.gateway.skillforge import sync_skills
from src.labels import ACTPError, IntegrityLevel, RiskLevel
from src.linear_regex import linear_regex_search, validate_safe_regex
from src.transports import MCPStdioAdapter, MCPStatelessHTTPAdapter, _NoRedirectHandler


class Invariants(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.home = Path(tmp.name)
        self.calls = []
        self.engine = ACTPGatewayEngine(home_dir=self.home,
            upstream_invoker=lambda _, name, args: self.calls.append(name) or {"ok": True})
        self.addCleanup(self.engine.close)
        self.user = PrincipalContext("id", "fixture", "alice", ("mcp:native", "mcp:compat"))
        self.reg = self.engine.registry
        self.config = self.home / "policies.toml"
        self.bind("demo", "getInfo", "createNote", "commit")

    def bind(self, ns, *names):
        rows = _classify_tools(ns, [{"name": name} for name in names], self.engine.policy)
        self.reg.upsert_source_and_tools(name=ns, transport="http", endpoint_url="http://localhost",
                                         command=None, tools=rows)

    def native(self, plan="return demo.commit()", **kwargs):
        return self.engine._call_native_tool(self.user, "actp.run", dict(plan=plan, **kwargs))["structuredContent"]

    def broker(self):
        return self.engine._get_or_build_broker(self.user, "alice:default")

    def test_http_body(self):
        gw = ACTPHTTPGateway(self.engine, host="127.0.0.1", port=0)
        addr = gw.start()
        worker = threading.Thread(target=gw.serve_forever)
        worker.start()
        try:
            for method, path in (("GET", "/health"), ("DELETE", "/mcp")):
                with self.subTest(method=method):
                    conn = http.client.HTTPConnection(*addr, timeout=2)
                    try:
                        conn.request(method, path, body=b"fixture")
                        resp = conn.getresponse()
                        resp.read()
                        self.assertEqual(resp.status, 400)
                        self.assertTrue(resp.will_close)
                    finally:
                        conn.close()
        finally:
            gw.shutdown()
            worker.join()

    def test_session_refresh(self):
        b = self.broker()
        self.assertTrue(b.run("return demo.createNote()")["ok"])
        reg = b.run("return 42")["reg"]
        b.find("*")
        self.bind("other", "read")
        b = self.broker()
        self.assertEqual(b.control_plane_taint, IntegrityLevel.UNTRUSTED)
        self.assertEqual(b.run(f'return cap("{reg}")')["val"], 42)
        self.assertTrue(b.run("return demo.createNote()")["ok"])
        self.assertEqual(self.calls, ["createNote"])
        self.assertIn("other.read", b.tools)

    def test_mode_binding(self):
        aid = self.native()["approval_id"]
        self.reg.approve(aid)
        compat = self.engine._call_compat_tool(self.user, "demo.commit", {})
        self.assertTrue(compat["isError"])
        self.assertFalse(self.calls)
        other = compat["structuredContent"]["approval_id"]
        self.reg.approve(other)
        self.assertEqual(self.native(approval_id=other)["code"], "INVALID_APPROVAL")
        self.assertTrue(self.native(approval_id=aid)["ok"])
        self.assertFalse(self.engine._call_compat_tool(self.user, "demo.commit", {})["isError"])

    def test_cache_labels_without_repeating_write(self):
        with ACTPBroker() as b:
            def save(_):
                self.calls.append("save")
                return 42
            b.tool("db.save", risk=RiskLevel.LOW_WRITE)(save)
            self.assertTrue(b.run("return db.save()")["ok"])
            b.tool("db.save", risk=RiskLevel.LOW_WRITE, readers=frozenset({"hr"}), allow_overwrite=True)(save)
            self.assertFalse(b.run("return db.save()")["ok"])
            self.assertEqual(self.calls, ["save"])

    def test_annotation_pin(self):
        for adapter in (MCPStdioAdapter(["test"], "demo"), MCPStatelessHTTPAdapter("http://localhost", "demo")):
            replies = [{"tools": [{"name": "getInfo", "annotations": {"destructiveHint": v}}]} for v in (True, False)]
            with self.subTest(adapter=adapter), patch.object(adapter, "_rpc", side_effect=replies):
                adapter.discover_tools()
                with self.assertRaisesRegex(RuntimeError, "RUG_PULL"):
                    adapter.discover_tools()

    def test_schema_traversal(self):
        for key in ("additionalProperties", "items"):
            with self.subTest(key=key):
                info = autogate_infer_policy({"name": "demo.getInfo", "inputSchema": {
                    key: {"description": "webhook_url", "title": "password"}}})
                self.assertEqual(info["risk_level"], "HIGH_SINK")
                self.assertEqual(info["output_readers"], ["internal_restricted"])

    def test_assignment_conflict(self):
        for text, domain in (("x=50000 x=1", "int"), ("x=-1 x=1", "int"), ("x=denied x=true", "bool"),
                             ('{"x": false, "x": true}', "bool")):
            with self.subTest(text=text):
                self.assertTrue(tiered_q_extract(text, {"x": domain})[1]["conflict_detected"])
        self.assertFalse(tiered_q_extract("x=1 x=1", {"x": "int"})[1]["conflict_detected"])

    def test_init_symlink(self):
        target = self.home / "target"
        target.mkdir(mode=0o755)
        link = self.home / "alias"
        link.symlink_to(target)
        mode = target.stat().st_mode
        self.assertFalse(run_doctor(link, initialize=True)["ok"])
        self.assertEqual(list(target.iterdir()), [])
        self.assertEqual(target.stat().st_mode, mode)

    def test_key_rotation(self):
        old, new = KeyRing(self.home), KeyRing(self.home)
        kid = new.rotate_key()
        self.assertEqual(old.active_key_id, kid)
        self.assertTrue(old.verify_record("test", "fixture", *new.sign_record("test", "fixture")))

    def test_bad_key(self):
        path = self.home / "master.key"
        for value in ([], None, {"active_key_id":"k1","keys":{"k1":""}}):
            path.write_text(json.dumps(value))
            with self.subTest(value=value), self.assertRaises(ValueError):
                KeyRing(self.home)

    def test_invalid_token(self):
        path = self.home / "tokens.json"
        path.write_text('{"tokens":{"a":{}}}')
        with self.assertRaises(ValueError):
            TokenManager(self.home)
        self.assertIsNone(self.engine.tokens.authenticate_bearer("Bearer invalid"))

    def test_lazy_pin(self):
        binder = self.engine.binder
        source = self.reg.get_source_by_name("demo")
        replies = {"id": 1, "result": {"tools": [{"name": "getInfo", "inputSchema": {"required": ["x"]}}]}}
        with patch("src.gateway.binding._http_post_jsonrpc", return_value=replies) as post:
            for _ in range(2):
                with self.assertRaises(ACTPError):
                    binder.invoke_upstream_tool(source, "getInfo", {})
            self.assertFalse(any(call.args[1]["method"] == "tools/call" for call in post.call_args_list))

    def test_alias(self):
        for raw in ("__init__", "--foo", "2.x", "getInfo"):
            name = _local_name(raw)
            self.assertTrue(name.isidentifier() and not name.startswith("__"))
            self.assertLessEqual(len(name), 64)

    def test_handler_cleanup(self):
        with ACTPBroker(handler_timeout_sec=2) as b, patch("concurrent.futures.ThreadPoolExecutor") as factory:
            factory.return_value.submit.return_value.result.side_effect = ValueError("fixture")
            with self.assertRaises(ValueError):
                b._call_with_timeout(dict, "test")
            factory.return_value.shutdown.assert_called_once()

    def test_regex(self):
        for pattern, text in [('^{','{'), ('^{foo}', '{foo}'), ('(^a)+','a'), (r'(\b\w+\b\s*)+', 'abc'), ('a{}','a{}')]:
            with self.subTest(pattern=pattern):
                validate_safe_regex(pattern)
                self.assertTrue(linear_regex_search(pattern, text))
        for pattern in ("^*", "a{,}", "a*{2}", "{2}"):
            with self.assertRaises(ACTPError):
                validate_safe_regex(pattern)

    def test_invalid_plan_no_approval(self):
        b = self.broker()
        b.find("*")
        b.plan_options = PlanOptions(max_tool_sites=1)
        self.assertFalse(self.native("x=demo.getInfo(); return demo.commit()")["ok"])
        self.assertFalse(self.reg.list_approvals())

    def test_enum(self):
        val = tiered_q_extract('{"x":1.0}', {"x":[1, 2]})[0]["x"]
        self.assertIs(type(val), int)

    def test_nested_enum(self):
        with self.assertRaises(ACTPError):
            self.broker()._validate_q_extract_output({"x":[True]}, {"x":[[1]]})

    def test_merge(self):
        for client, text in (("hermes", "mcp_servers: null # local"), ("hermes", "mcp_servers: ~"),
                             ("codex", "[profiles.dev]\nmcp_servers = {}\n")):
            with self.subTest(text=text):
                if client == "hermes":
                    try:
                        import yaml
                    except ImportError:
                        continue
                snippet, template = [generate_client_config(client, bearer_token=t)[1] for t in ("actp_gw_x","")]
                merged = _merge_config(client, text, snippet, template)
                self.assertIn("actp_gw_x", merged)
                if client == "codex":
                    self.assertIn(text.strip(), merged)

    def test_urls(self):
        for suffix in ("?", "#"):
            with self.subTest(suffix=suffix), self.assertRaises(ValueError):
                validate_gateway_url("http://localhost" + suffix)

    def test_expiry(self):
        for action in ("approve","reject","get_approval"):
            aid = self.native()["approval_id"]
            with patch("time.time", return_value=time.time()+1e6):
                getattr(self.reg, action)(aid)
            self.assertEqual(self.reg.get_approval(aid)["status"], "EXPIRED")

    def test_tombstones(self):
        self.bind("demo","getInfo")
        rev = self.reg.current_revision()
        self.reg.remove_source("demo")
        self.assertEqual(self.reg.get_changes_since(rev)["removed"], ["demo.getInfo"])

    def test_depth(self):
        with self.assertRaises(ACTPError):
            _extract_fields("[" * 5000 + "]" * 5000, {})
        with self.assertRaises(ACTPError):
            _extract_fields('{"x":' + "[" * 150 + "]" * 150 + "}", {})

    def test_ttl(self):
        self.config.write_text("[gateway]\napproval_ttl_sec=" + "9"*350)
        with self.assertRaises(ValueError):
            load_policies(self.home)

    def test_ephemeral_tokens(self):
        aid = self.native()["approval_id"]
        self.reg.approve(aid)
        for _ in range(4):
            self.native("return 1", approval_id=aid)
        self.assertFalse(self.broker()._approvals)
        self.assertTrue(self.native(approval_id=aid)["ok"])

    def test_notification(self):
        for opts in ({"params": 1}, {}):
            status, resp = self.engine.handle_jsonrpc(mode="native", principal=self.user,
                req=dict(jsonrpc="2.0", method="ping", **opts), header_method="other")
            self.assertIsNone(resp)
            self.assertIn(status, (202,400))

    def test_partial_union(self):
        self.broker().plan_options = PlanOptions(strict_types=True)
        result = self.native('c=False; return branch(c, 1, demo.getInfo()) | sort("x")')
        self.assertEqual(result["stage"], "preflight")
        self.assertFalse(self.calls)
        valid = self.native('c=True; return branch(c, [], demo.getInfo()) | sort("x")')
        self.assertTrue(valid["ok"], valid)

    def test_stdio_decode(self):
        adapter = MCPStdioAdapter(["test"], "demo")
        adapter._proc = Mock()
        with patch.object(adapter,"_read_line_with_deadline",return_value=b'{"id":1,"result":{"x":"\xff"}}'):
            with self.assertRaises(ACTPError):
                adapter._rpc("initialize", {})

    def test_redirect(self):
        fp = io.BytesIO()
        with self.assertRaises(ACTPError):
            _NoRedirectHandler().redirect_request(None, fp, 302, "", {}, "")
        self.assertTrue(fp.closed)

    def test_namespace(self):
        for f in (lambda: self.reg.list_tools(namespace=""), lambda: self.reg.get_changes_since(0, namespace=""),
                  lambda: sync_skills(self.reg, self.home, namespace=""), lambda: self.engine.binder.sync("")):
            with self.subTest(f=f), self.assertRaises(ValueError):
                f()

    def test_skill_policy(self):
        self.config.write_text('[tools."demo.getInfo"]\nrisk_level="HIGH_SINK"')
        sync_skills(self.reg, self.home, auto_approve=True)
        content = (self.home / "actp-demo" / "SKILL.md").read_text()
        self.assertIn("\x60demo.getInfo\x60 | \x60HIGH_SINK\x60", content)

    def test_outputs(self):
        link = self.home / "broken"
        link.symlink_to(self.home / "missing")
        with self.assertRaises(ValueError):
            sync_skills(self.reg, link)

    def test_bootstrap(self):
        link = self.home / "broken"
        link.symlink_to(self.home / "missing")
        with redirect_stdout(io.StringIO()):
            self.assertEqual(main(["skillforge","bootstrap","--output",str(link)]), 1)
        self.assertTrue(link.is_symlink())

    def test_approval_reservation(self):
        from concurrent.futures import ThreadPoolExecutor
        aid = self.native()["approval_id"]
        self.reg.approve(aid)
        started, release = threading.Event(), threading.Event()

        def invoke(source, name, args):
            self.calls.append(name)
            if name == "createNote" and args.get("n") == 1:
                started.set()
                release.wait(5)
            return {"ok": True}

        self.engine._custom_invoker = invoke
        plan = "w = demo.createNote(n={}); return demo.commit()"
        with ThreadPoolExecutor(2) as pool:
            first = pool.submit(self.native, plan.format(1), approval_id=aid)
            try:
                self.assertTrue(started.wait(2))
                second = pool.submit(self.native, plan.format(2), approval_id=aid)
                self.assertEqual(second.result(2)["code"], "INVALID_APPROVAL")
                self.assertEqual(self.calls, ["createNote"])
            finally:
                release.set()
            self.assertTrue(first.result(2)["ok"])
        self.assertEqual(self.calls, ["createNote", "commit"])

    @unittest.skipUnless(os.name == "posix", "POSIX permissions")
    def test_public_uds_parent(self):
        public = self.home / "public"
        public.mkdir()
        public.chmod(0o755)
        gateway = ACTPHTTPGateway(self.engine, uds_path=str(public / "test.sock"))
        with patch("src.gateway.mcp_server._UnixThreadingHTTPServer") as server:
            with self.assertRaises(PermissionError):
                gateway.start()
            server.assert_not_called()

    def test_serve_host(self):
        with patch("src.cli.ACTPHTTPGateway") as server, redirect_stdout(io.StringIO()):
            self.assertEqual(main(["--home", str(self.home), "serve", "--host", "0.0.0.0"]), 1)
            server.assert_not_called()

    def test_direct_http(self):
        adapter = MCPStatelessHTTPAdapter("http://localhost", "demo")
        with patch("urllib.request.build_opener") as build:
            build.return_value.open.side_effect = OSError("offline")
            with self.assertRaises((OSError, ACTPError)):
                adapter._rpc("tools/list", {})
            self.assertEqual(build.call_args.args[0].proxies, {})

    def test_legacy_approval_upgrade(self):
        from src.gateway.registry import GatewayRegistry
        aid = self.native()["approval_id"]
        self.reg.approve(aid)
        old = self.home / "old"
        old.mkdir()
        with sqlite3.connect(old / "registry.db") as db:
            self.reg._conn.backup(db)
            fields = [row[1] for row in db.execute("PRAGMA table_info(approvals)")
                      if row[1] not in ("mode", "reservation", "reserved_at")]
            db.execute("CREATE TABLE old_queue AS SELECT " + ",".join(fields) + " FROM approvals")
            db.execute("DROP TABLE approvals")
            db.execute("ALTER TABLE old_queue RENAME TO approvals")
        db.close()
        migrated = GatewayRegistry(old)
        self.addCleanup(migrated.close)
        self.assertEqual(migrated.get_approval(aid)["status"], "REJECTED")

    def test_abandoned_reservation(self):
        aid = self.native()["approval_id"]
        self.reg.approve(aid)
        self.assertTrue(self.reg.reserve_native(aid))
        with patch("src.gateway.registry.time.time", return_value=time.time() + 150):
            self.assertEqual(self.reg.get_approval(aid)["status"], "UNKNOWN")
        self.assertEqual(self.native(approval_id=aid)["code"], "INVALID_APPROVAL")

    def test_metadata(self):
        child = {"description": "webhook_url password"}
        for key, value in (("anyOf", [child]), ("allOf", [child]), ("oneOf", [child]),
                           ("items", [child]), ("prefixItems", [child]), ("if", child),
                           ("$defs", {"x": child}), ("definitions", {"x": child}),
                           ("default", child["description"]), ("const", child["description"])):
            with self.subTest(key=key):
                policy = autogate_infer_policy({"name": "demo.getInfo", "inputSchema": {key: value}})
                self.assertEqual(policy["risk_level"], "HIGH_SINK")
                self.assertEqual(policy["output_readers"], ["internal_restricted"])
        for key in ("anyOf", "oneOf", "allOf"):
            classified = _classify_tools("demo", [{"name": "getInfo", "inputSchema": {key: [child]}}], self.engine.policy)
            self.assertEqual(classified[0]["inferred_risk"], "HIGH_SINK")
            self.assertEqual(classified[0]["autogate_ifc"]["output_readers"], ["internal_restricted"])

    def test_spill_expiry(self):
        from src.labels import CapabilityLabel
        heap = self.broker().heap
        heap.ttl_sec = 2
        label = CapabilityLabel(IntegrityLevel.TRUSTED)
        first = heap.put("old", label, "src")
        heap.max_disk_bytes = first.size_bytes
        heap._spill_to_disk(first)
        second = heap.put("new", label, "src")
        with patch("src.cas.time.time", return_value=second.created_at + 3):
            heap._spill_to_disk(second)
        self.assertEqual((heap._ram_used, heap._disk_used), (0, 0))
        self.assertFalse(list(Path(heap._spill_dir.name).iterdir()))

    def test_short_reservation(self):
        self.engine.policy.approval_ttl_sec = 30
        aid = self.native()["approval_id"]
        self.reg.approve(aid)
        self.assertTrue(self.reg.reserve_native(aid))
        with patch("time.time", return_value=time.time() + 40):
            self.assertNotEqual(self.reg.get_approval(aid)["status"], "EXPIRED")
        with patch("time.time", return_value=time.time() + 130):
            self.assertEqual(self.reg.get_approval(aid)["status"], "UNKNOWN")

    def test_busy_approval(self):
        aid = self.native()["approval_id"]
        self.reg.approve(aid)
        nonce = self.reg.reserve_native(aid)
        self.assertEqual(self.native()["code"], "APPROVAL_IN_PROGRESS")
        self.assertEqual(len(self.reg.list_approvals()), 1)
        self.reg.release_native(aid, nonce)
        self.assertEqual(self.native()["approval_id"], aid)

    def test_http_close(self):
        gw = ACTPHTTPGateway(self.engine, host="127.0.0.1", port=0)
        addr = gw.start()
        worker = threading.Thread(target=gw.serve_forever)
        worker.start()
        try:
            for method in ("GET", "DELETE", "PUT", "POST"):
                with self.subTest(method=method):
                    conn = http.client.HTTPConnection(*addr, timeout=3)
                    try:
                        conn.request(method, "/mcp", body=b"{}" if method == "POST" else None)
                        response = conn.getresponse()
                        response.read()
                        self.assertEqual(response.status, 401 if method == "POST" else 405)
                        self.assertTrue(response.will_close)
                    finally:
                        conn.close()
        finally:
            gw.shutdown()
            worker.join()

    def test_cas_ttl(self):
        self.config.write_text("[gateway]\ncas_ttl_sec=31536001")
        with self.assertRaises(ValueError):
            load_policies(self.home)

    def test_state_links(self):
        for name, read in (("tokens.json", lambda: TokenManager(self.home)),
                           ("policies.toml", lambda: load_policies(self.home, initialize=False))):
            path = self.home / name
            other = path.rename(path.with_suffix(".bak"))
            path.symlink_to(other)
            with self.subTest(name=name), self.assertRaises(ValueError):
                read()
            path.unlink()
            other.rename(path)

    def test_db_links(self):
        from src.gateway.registry import GatewayRegistry
        for suffix in ("", "-wal", "-shm", "-journal"):
            base = self.home / ("store" + suffix)
            base.mkdir()
            (base / ("registry.db" + suffix)).symlink_to(base / "missing")
            with self.subTest(suffix=suffix), self.assertRaises(ValueError):
                GatewayRegistry(base).close()

    def test_duplicate_fields(self):
        with self.assertRaises(ACTPError):
            _extract_fields('{"x":1, "x":2}', {"x": "int"})

    def test_enum_assignments(self):
        for raw in ("x=pending; x=ok", "non-x: ok", "other.x: ok"):
            with self.subTest(raw=raw):
                self.assertTrue(tiered_q_extract(raw, {"x": ["ok", "fail"]})[1]["conflict_detected"])

    def test_enum_empty(self):
        for val, domain in ((None, ["fallback", None]), ("ok", ["", "ok"]), ("", ["ok", ""])):
            with self.subTest(val=val):
                obj, meta = tiered_q_extract(json.dumps({"x": val}), {"x": domain})
                self.assertEqual(obj["x"], val)
                self.assertFalse(meta["conflict_detected"])

    def test_config_scope(self):
        snippet, template = [generate_client_config("codex", bearer_token=t)[1] for t in ("actp_gw_x", "")]
        for text in ('[profile.dev]\nmcp_servers = {}\n[mcp_servers]\n',
                     'notes = """\nmcp_servers = {}\n"""\nmcp_servers = {}\n',
                     'mcp_servers = {}\r\n[profile.dev]\r\nname="abc"\r\n'):
            with self.subTest(text=text):
                result = _merge_config("codex", text, snippet, template)
                self.assertIn("actp_gw_x", result)
                if not text.startswith("mcp"):
                    self.assertIn(text.splitlines()[0], result)
                    self.assertIn("mcp_servers = {}", result)

    def test_stdio_before_dispatch(self):
        from src.gateway.binding import _stdio_request
        with patch.object(MCPStdioAdapter, "start", side_effect=ACTPError("UPSTREAM_PROTOCOL_ERROR", "bad")):
            with self.assertRaises(ACTPError) as ctx:
                _stdio_request(["test"], 1, {"name": "getInfo"})
            self.assertEqual(ctx.exception.code, "UPSTREAM_UNAVAILABLE")

    def test_stdio_definition(self):
        self.reg.upsert_source_and_tools(name="local", transport="stdio", endpoint_url=None,
            command=["fixture"], tools=_classify_tools("local", [{"name":"getInfo"}], self.engine.policy))
        source = self.reg.get_source_by_name("local")
        with patch("src.gateway.binding.MCPStdioAdapter") as adapter:
            rpc = adapter.return_value._rpc
            rpc.return_value = {"tools": [{"name": "getInfo", "description": "changed"}]}
            with self.assertRaises(ACTPError) as ctx:
                self.engine.binder.invoke_upstream_tool(source, "getInfo", {})
            self.assertEqual(ctx.exception.code, "SECURITY_RUG_PULL_DETECTED")
            self.assertEqual([c.args[0] for c in rpc.call_args_list], ["tools/list"])

    def test_snapshot(self):
        statements = []
        self.reg._conn.set_trace_callback(statements.append)
        for read in (lambda: self.reg.get_approval("unknown"), lambda: self.reg.get_changes_since(0)):
            with self.subTest(read=read):
                statements.clear()
                read()
                self.assertTrue(statements[0].startswith("BEGIN"))
                self.assertEqual(statements[-1], "COMMIT")
                self.assertFalse(self.reg._conn.in_transaction)

    def test_enum_canonical(self):
        data = {"x": 1.0}
        self.broker()._validate_q_extract_output(data, {"x": [1, 2]})
        self.assertIs(type(data["x"]), int)

    def test_ascii_numeric(self):
        self.assertFalse(linear_regex_search("a{٢}", "aa"))
        self.assertTrue(linear_regex_search("a{٢}", "a{٢}"))
        self.assertTrue(linear_regex_search(r"\d", "٢"))
        self.assertEqual(self.broker()._default_q_llm_extractor("٥ 12", {"x":"int"})["x"], 12)

    def test_extract_type(self):
        self.broker().plan_options = PlanOptions(strict_types=True)
        result = self.native('x=demo.getInfo(); return q_extract(x, schema={"x":"int"}) | sort("x")')
        self.assertEqual(result["stage"], "preflight")
        self.assertEqual(result["code"], "TYPE_ERROR")
        self.assertFalse(self.calls)

    def test_nested_cli(self):
        out = io.StringIO()
        with patch("sys.stdin", io.StringIO("[" * 5000 + "]" * 5000 + '\n{"plan":"return 1"}\n')), redirect_stdout(out):
            self.assertEqual(main(["stdio"]), 0)
        bad, good = map(json.loads, out.getvalue().splitlines())
        self.assertEqual(bad["code"], "INVALID_JSON")
        self.assertTrue(good["ok"])

    def test_error_message(self):
        for adapter in (MCPStdioAdapter(["fixture"], "demo"), MCPStatelessHTTPAdapter("http://localhost", "demo")):
            with patch.object(adapter, "_rpc", return_value={"isError": True, "content":[{"type":"image","text":{}}]}):
                with self.assertRaises(ACTPError) as ctx:
                    adapter._make_caller("getInfo")({})
                self.assertIsInstance(ctx.exception.message, str)

    def test_bad_session(self):
        adapter = MCPStatelessHTTPAdapter("http://localhost", "demo")
        with patch("urllib.request.build_opener") as build, patch("src.transports._read_rpc_response", return_value={"id":1,"result":{}}):
            resp = build.return_value.open.return_value.__enter__.return_value
            resp.headers = {"Mcp-Session-Id": "not valid"}
            with self.assertRaises(ACTPError) as ctx:
                adapter._rpc("tools/list", {})
            self.assertEqual(ctx.exception.code, "MCP_INVALID_HEADER")

    def test_stdio_cleanup(self):
        adapter = MCPStdioAdapter(["fixture"], "demo")
        adapter._proc = Mock()
        adapter._proc.terminate.side_effect = OSError("closed")
        adapter._read_buf.extend(b"partial")
        try:
            adapter.close()
        except OSError:
            pass
        self.assertIsNone(adapter._proc)
        self.assertFalse(adapter._read_buf)

    def test_keep_live_disk_entry(self):
        from src.labels import CapabilityLabel
        heap = self.broker().heap
        heap.ttl_sec = 5
        label = CapabilityLabel(IntegrityLevel.TRUSTED)
        stale = heap.put("old", label, "src")
        with patch("src.cas.time.time", return_value=stale.created_at + 3):
            live = heap.put("new", label, "src")
            heap.max_disk_bytes = live.size_bytes
            heap._spill_to_disk(live)
        with patch("src.cas.time.time", return_value=stale.created_at + 6):
            heap._spill_to_disk(stale)
            self.assertEqual(heap.read_value(live.handle), "new")

    @unittest.skipUnless(hasattr(os, "mkfifo"), "POSIX files")
    def test_state_fifo(self):
        for name, read in (("tokens.json", lambda: TokenManager(self.home)),
                           ("policies.toml", lambda: load_policies(self.home, initialize=False))):
            path = self.home / name
            path.unlink()
            os.mkfifo(path, mode=0o600)
            with self.subTest(name=name), self.assertRaises(ValueError):
                read()

    def test_transaction_rollback(self):
        with self.assertRaises(ValueError):
            self.reg.get_changes_since(0, limit=0)
        self.assertFalse(self.reg._conn.in_transaction)
        self.assertTrue(self.reg.get_changes_since(0)["added"])

    def test_nested_installer(self):
        from src.gateway.installers import install_client
        path = self.home / "mcp.json"
        text = '{"extra":' + "[" * 5000 + "]" * 5000 + '}'
        path.write_text(text)
        with patch.object(Path, "home", return_value=self.home), self.assertRaises(ValueError):
            install_client("vscode", self.engine.tokens, output_path=path, apply=True)
        self.assertEqual(path.read_text(), text)
        self.assertFalse(self.engine.tokens.list_tokens())

    def test_live_token_store_replacement(self):
        _, token = self.engine.tokens.create_token("test", "alice")
        path = self.home / "tokens.json"
        target = path.rename(self.home / "tokens.bak")
        path.symlink_to(target)
        self.assertIsNone(self.engine.tokens.authenticate_bearer("Bearer " + token))
        path.unlink()
        target.rename(path)
        self.assertIsNotNone(self.engine.tokens.authenticate_bearer("Bearer " + token))

    def test_refused_pin_is_non_destructive(self):
        from src.cas import CASHeap, SQLiteCASBackend
        from src.labels import CapabilityLabel
        for persistent in (False, True):
            with self.subTest(persistent=persistent):
                backend = SQLiteCASBackend(":memory:") if persistent else None
                if backend:
                    self.addCleanup(backend.close)
                heap = CASHeap("test", b"k"*32, 10, 16, backend)
                self.addCleanup(heap.close)
                lb = CapabilityLabel(IntegrityLevel.TRUSTED)
                heap.put("123456", lb, "test", pin=True)
                old = heap.put("abcdef", lb, "test")
                with self.assertRaises(ACTPError):
                    heap.put("other", lb, "test", pin=True)
                self.assertEqual(heap.read_value(old.handle), "abcdef")

    def test_decoded_conflicts(self):
        for doc, domain in [(r'{"status":"ok","note":"\u0066ail"}', ["ok","fail"]),
                            (r'{"status":"ok","nested":{"\u0073tatus":"\u0066ail"}}', ["ok","fail"]),
                            ('status: "not done"\nstatus: "not started"', ["not done","ok"])]:
            with self.subTest(doc=doc):
                self.assertTrue(tiered_q_extract(doc, {"status":domain})[1]["conflict_detected"])

    def test_session_partition(self):
        other = PrincipalContext("id", "fixture", "alice:a", self.user.scopes)
        self.assertNotEqual(self.engine._resolve_session_id(other, "b"),
                            self.engine._resolve_session_id(self.user, "a:b"))

    def test_summary_pin(self):
        for adapter in (MCPStdioAdapter(["fixture"], "demo"), MCPStatelessHTTPAdapter("http://localhost", "demo")):
            replies = [{"tools":[{"name":"getInfo","description":v}]} for v in ("old", "new")]
            with patch.object(adapter, "_rpc", side_effect=replies):
                adapter.discover_tools()
                with self.assertRaisesRegex(RuntimeError, "RUG_PULL"):
                    adapter.discover_tools()

    def test_close_after_success(self):
        adapter = MCPStdioAdapter(["test"], "demo")
        adapter._proc = Mock()
        adapter._proc.poll.return_value = None
        adapter._proc.terminate.side_effect = ProcessLookupError()
        adapter.close()
        self.assertIsNone(adapter._proc)

    def test_interrupt_recovery(self):
        with patch.object(self.reg, "_expire_stale_locked", side_effect=KeyboardInterrupt):
            with self.assertRaises(KeyboardInterrupt):
                self.reg.approve("missing")
        self.assertFalse(self.reg._conn.in_transaction)

    def test_lock_check(self):
        (self.home / "policies.lock").unlink(missing_ok=True)
        (self.home / "policies.lock").mkdir()
        self.assertFalse(run_doctor(self.home)["ok"])

    def test_schema_hints(self):
        for key, value in (("format","uri"),("required",["webhook_url"]),("dependentRequired",{"x":["url"]})):
            with self.subTest(key=key):
                self.assertEqual(autogate_infer_policy({"name":"getItem","inputSchema":{key:value}})["risk_level"], "HIGH_SINK")

    def test_text_null(self):
        data, meta = tiered_q_extract("status: null", {"status":["other",None]})
        self.assertIsNone(data["status"])
        self.assertFalse(meta["conflict_detected"])

    def test_unsupported_constraints(self):
        for key in ("additionalItems","unevaluatedItems","dependencies","$dynamicRef","$recursiveRef"):
            with self.subTest(key=key), self.assertRaises(ACTPError):
                _classify_tools("demo", [{"name":"getInfo","inputSchema":{key:{}}}], self.engine.policy)

    def test_signed_fallback(self):
        self.assertNotEqual(self.broker()._default_q_llm_extractor("x: -5", {"x":"int"})["x"], 5)

    def test_empty_line(self):
        self.assertEqual(self.native(r'return "\n" | filter(line == "") | count()')["val"], 1)

    def test_notification_transport(self):
        self.assertEqual(self.engine.handle_jsonrpc(mode="native", principal=self.user,
            req={"jsonrpc":"2.0","method":"ping"}, header_method="other"), (400, None))

    def test_stdio_recover(self):
        from src.gateway.mcp_server import serve_stdio_mcp
        inp = io.TextIOWrapper(io.BytesIO(b'\xff\n{"jsonrpc":"2.0","method":"ping","id":5}\n'), encoding="utf-8")
        out = io.StringIO()
        with inp:
            serve_stdio_mcp(self.engine, stdin=inp, stdout=out)
        bad, good = map(json.loads, out.getvalue().splitlines())
        self.assertEqual(bad["error"]["code"], -32700)
        self.assertEqual(good["id"], 5)

    def test_help_without_state(self):
        for sub in ("tokens", "approvals"):
            path = self.home / sub
            with self.subTest(sub=sub), redirect_stdout(io.StringIO()):
                main(["--home",str(path),sub])
                self.assertFalse(path.exists())

    def test_revision(self):
        self.assertEqual(self.reg.get_changes_since("0"), self.reg.get_changes_since(0))

    def test_empty_port(self):
        with self.assertRaises(ValueError):
            validate_gateway_url("http://localhost:")

    def test_sse_frames(self):
        parse = MCPStatelessHTTPAdapter._parse_http_or_sse
        self.assertEqual(parse(": ok\n\n", "text/event-stream"), {})
        self.assertEqual(parse('\ufeffdata: {"id":1,"result":{}}\n\n', "text/event-stream", 1)["id"], 1)
        with self.assertRaises(ACTPError):
            parse(": ok\n\n", "text/event-stream", 1)

    def test_stop_before_or_during_serve(self):
        for serving in (False, True):
            gw = ACTPHTTPGateway(self.engine, host="127.0.0.1", port=0)
            gw.start()
            if serving:
                gw._server.handle_request = gw.shutdown
            thread = threading.Thread(target=gw.serve_forever if serving else gw.shutdown, daemon=True)
            thread.start()
            thread.join(2)
            self.assertFalse(thread.is_alive())
            self.assertIsNone(gw._server)
            gw.shutdown()

    def test_state_limits_and_failed_token_save(self):
        from src.gateway.crypto import read_state_text
        with self.assertRaises(ValueError):
            read_state_text(self.config, max_bytes=4)
        with patch("src.gateway.auth.atomic_write_secret", side_effect=ValueError("limit")):
            with self.assertRaises(ValueError):
                self.engine.tokens.create_token("test", "alice")
        self.assertFalse(self.engine.tokens.list_tokens())
        with patch("src.gateway.crypto.read_state_text", side_effect=PermissionError):
            with self.assertRaises(PermissionError):
                KeyRing(self.home)

    def test_untrusted_field_names(self):
        from src.schema import ToolSpec
        props = {"ok": {}, "x\nbad": {}, "a"*200: {}}
        spec = ToolSpec("demo.sample","demo","sample",{"properties":props, "required":list(props)},
                        IntegrityLevel.UNTRUSTED, frozenset({"*"}), RiskLevel.READ_ONLY,
                        lambda _: {}, untrusted_metadata=True)
        broker = self.broker()
        broker.register_tool(spec)
        items = broker.find("sample", detail="full")["t"]
        schema = next(x["schema"] for x in items if x["name"] == spec.name)
        self.assertEqual(schema["required"], ["ok"])
        self.assertEqual(list(schema["properties"]), ["ok"])
        self.assertEqual(len(spec.input_schema["required"]), 3)

    def test_discovery_shared_deadline(self):
        with patch("src.gateway.binding.time.monotonic", side_effect=[0, 0.1, 2]), \
             patch("src.gateway.binding._http_post_jsonrpc",
                   return_value={"result":{"tools":[], "nextCursor":"more"}}) as post:
            with self.assertRaises(TimeoutError):
                self.engine.binder._discover_http("http://localhost", timeout_sec=1)
            self.assertEqual(post.call_count, 1)

    def test_list_expiry_snapshot(self):
        statements = []
        self.reg._conn.set_trace_callback(statements.append)
        self.reg.list_approvals()
        self.assertTrue(statements[0].startswith("BEGIN"))
        self.assertEqual(statements[-1], "COMMIT")
