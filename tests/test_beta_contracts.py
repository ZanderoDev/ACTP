"""Local regression checks for gateway, broker and adapter contracts."""
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from src.actp_core import ACTPBroker, ACTPCompiler, CASHeap, SQLiteCASBackend
from src.actp_extensions import FuelBoundedAlgebraicVM, LabeledValue, autogate_infer_policy
from src.gateway.auth import PrincipalContext, validate_origin_header
from src.gateway.installers import generate_client_config
from src.gateway.mcp_server import ACTPGatewayEngine
from src.gateway.skillforge import generate_namespace_skill, sync_skills
from src.labels import ACTPError, CapabilityLabel, IntegrityLevel, PUBLIC_READERS, RiskLevel
from src.linear_regex import linear_regex_search, validate_safe_regex
from src.planning import RowBudget
from src.schema import ToolSpec, ValueGuard, validate_object_against_schema
from src.transports import BrokerCredentialVault, MCPStatelessHTTPAdapter, MCPStdioAdapter

TRUSTED = IntegrityLevel.TRUSTED
SCHEMA = {"type": "object", "properties": {"n": {"type": "integer", "minimum": 1}},
          "required": ["n"], "additionalProperties": False}


class GatewayContracts(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.home = Path(tmp.name)
        self.calls = []
        self.engine = ACTPGatewayEngine(home_dir=self.home,
            upstream_invoker=lambda src, name, args: self.calls.append(args) or {"n": args["n"]})
        self.addCleanup(self.engine.close)
        self.reg = self.engine.registry
        self.user = PrincipalContext("id", "fixture", "alice", ("mcp:native", "mcp:compat"))
        self.tools = [dict(tool_name="demo."+name, raw_name=name, summary="fixture",
                           risk_level=risk, integrity_level="TRUSTED", input_schema=SCHEMA,
                           untrusted_metadata=True, schema_fingerprint="fp")
                      for name, risk in (("getCount", "READ_ONLY"), ("commit", "HIGH_SINK"))]
        self.bind()

    def bind(self):
        return self.reg.upsert_source_and_tools(name="demo", transport="http",
            endpoint_url="http://localhost", command=None, tools=self.tools)

    def rpc(self, name, **args):
        mode = "native" if name.startswith("actp.") else "compat"
        req = {"jsonrpc": "2.0", "id": 1, "method": "tools/call",
               "params": {"name": name, "arguments": args}}
        return self.engine.handle_jsonrpc(mode=mode, principal=self.user, req=req)[1]["result"]

    def policy(self, text):
        (self.home / "policies.toml").write_text(text)
        self.engine.reload_policy()

    def test_compat_schema_before_dispatch(self):
        for args in ({}, {"n": True}, {"n": 0}, {"n": 2, "extra": 1}):
            self.assertIn("SCHEMA_VIOLATION", str(self.rpc("demo.getCount", **args)))
        self.assertFalse(self.calls)
        self.assertFalse(self.rpc("demo.getCount", n=2)["isError"])

    def test_guard_both_modes(self):
        self.policy('[[tools."demo.getCount".value_guards]]\narg="n"\nop="<="\nvalue=2')
        self.assertIn("VALUE_GUARD_VIOLATION", str(self.rpc("demo.getCount", n=3)))
        self.assertIn("VALUE_GUARD_VIOLATION", str(self.rpc("actp.run", plan="return demo.getCount(n=3)")))
        self.assertFalse(self.calls)
        self.assertFalse(self.rpc("demo.getCount", n=2)["isError"])

    def test_delta_and_approval(self):
        self.policy('[tools."demo.getCount"]\nallowed_principals=[]')
        delta = self.rpc("actp.find", since_rev=0, limit=1)["structuredContent"]
        self.assertEqual([row["tool_name"] for row in delta["added"]], ["demo.commit"])
        self.assertFalse(delta["has_more"])
        self.assertEqual(self.engine._brokers[("alice", "alice:default")][0].control_plane_taint,
                         IntegrityLevel.UNTRUSTED)
        plan = "return demo.commit(n=2)"
        pending = self.rpc("actp.run", plan=plan)["structuredContent"]
        self.assertEqual(pending["code"], "APPROVAL_REQUIRED")
        aid = pending["approval_id"]
        self.assertFalse(self.calls)
        self.reg.approve(aid)
        self.assertTrue(self.rpc("actp.run", plan=plan, approval_id=aid)["structuredContent"]["ok"])
        self.assertTrue(self.rpc("actp.run", plan=plan, approval_id=aid)["isError"])
        self.assertEqual(self.calls, [{"n": 2}])

    def test_unknown_result_terminal(self):
        self.engine._custom_invoker = lambda *_: object()
        aid = self.rpc("demo.commit", n=2)["structuredContent"]["approval_id"]
        self.reg.approve(aid)
        self.assertIn("EXECUTION_OUTCOME_UNKNOWN", str(self.rpc("demo.commit", n=2)))
        with self.assertRaises(ValueError):
            self.reg.complete_execution(aid, "missing", "CONSUMED")
        self.assertEqual(self.reg.get_approval(aid)["status"], "UNKNOWN")

    def test_native_find_then_approve(self):
        self.rpc("actp.find", query="demo.commit", detail="full")
        plan = "return demo.commit(n=2)"
        aid = self.rpc("actp.run", plan=plan)["structuredContent"]["approval_id"]
        self.assertFalse(self.calls)
        self.reg.approve(aid)
        result = self.rpc("actp.run", plan=plan, approval_id=aid)
        self.assertTrue(result["structuredContent"]["ok"])
        self.assertEqual(self.calls, [{"n": 2}])

    def test_registry_revisions(self):
        self.tools[0].update(integrity_level="UNTRUSTED", untrusted_metadata=False)
        self.bind()
        row = self.reg.get_tool("demo.getCount")
        self.assertEqual(row["integrity_level"], "UNTRUSTED")
        self.assertFalse(row["untrusted_metadata"])
        _, rev = self.reg.remove_source("demo")
        self.assertEqual(self.reg.remove_source("demo"), (False, rev))
        self.bind()
        self.assertEqual(len(self.reg.get_changes_since(rev)["added"]), 2)
        with self.assertRaises(ValueError):
            self.reg.get_changes_since(0, limit=0)
        self.tools.append(self.tools[0])
        with self.assertRaises(ValueError):
            self.bind()

    def test_rpc_error_isolation(self):
        def dispatch(**fields):
            req = dict(jsonrpc="2.0", method="ping", **fields)
            return self.engine.handle_jsonrpc(mode="native", principal=self.user, req=req)[1]
        self.assertIsNone(dispatch())
        self.assertIsNone(dispatch(id=None)["id"])
        for invalid in (True, [], {}):
            self.assertEqual(dispatch(id=invalid)["error"]["code"], -32600)
        self.assertEqual(dispatch(id=1, params=[])["error"]["code"], -32602)
        with patch.object(self.engine, "_call_compat_tool", side_effect=OSError("fixture")):
            req = dict(jsonrpc="2.0", method="tools/call", id=4,
                       params={"name": "demo.getCount", "arguments": {"n": 1}})
            response = self.engine.handle_jsonrpc(mode="compat", principal=self.user, req=req)[1]
            self.assertEqual(response["error"]["code"], -32603)
        self.assertFalse(self.rpc("demo.getCount", n=1)["isError"])

    def test_policy_validation(self):
        for text in ('[gateway]\nhost=""', 'created=2025-01-01', '[defaults]\negress_principal=3',
                     '[tools."demo.commit"]\nvalue_guards=["n"]', '[gateway]\ncas_mode="persistent"'):
            with self.assertRaises(ValueError):
                self.policy(text)

    def test_skill_paths(self):
        self.assertIn("string,null", generate_namespace_skill("demo", [
            dict(self.tools[0], input_schema=None),
            dict(self.tools[1], input_schema={"properties": {"v": {"type": ["string", "null"]}}})], 1))
        out = self.home / "skills"
        folder = out / "actp-demo"
        folder.mkdir(parents=True)
        target = self.home / "fixture"
        target.write_text("unchanged")
        (folder / "SKILL.md").symlink_to(target)
        with self.assertRaises(ValueError):
            sync_skills(self.reg, out, auto_approve=True)
        self.assertEqual(target.read_text(), "unchanged")

    def test_key_separation(self):
        kr = self.engine.keyring
        def key(p, s):
            return kr.derive_secret(gateway_id="g", principal_id=p, session_id=s, purpose="test")
        self.assertNotEqual(key("a|b", "c"), key("a", "b|c"))
        kid, _ = kr.sign_record("test", "x")
        self.assertFalse(kr.verify_record("test", "x", kid, "é"))


class CoreContracts(unittest.TestCase):
    def test_per_parameter(self):
        with ACTPBroker() as broker:
            calls = []
            broker.register_tool(ToolSpec("demo.read", "demo", "", {}, IntegrityLevel.UNTRUSTED,
                                          PUBLIC_READERS, RiskLevel.READ_ONLY, lambda _: "blue"))
            broker.register_tool(ToolSpec("demo.record", "demo", "", {}, TRUSTED, PUBLIC_READERS,
                                          RiskLevel.HIGH_SINK, calls.append,
                                          value_guards=[ValueGuard("n", "<=", 3)]))
            plan = ('m = demo.read(); q = q_extract(m, schema={"color":["blue","red"]}); '
                    'return demo.record(n=1, color=get(q, "color"))')
            self.assertEqual(broker.run(plan)["code"], "IFC_INTEGRITY_BLOCK")
            self.assertEqual(calls, [])

    def test_guard_vm(self):
        spec = ToolSpec("demo.record", "demo", "", {}, TRUSTED, PUBLIC_READERS,
                        RiskLevel.LOW_WRITE, lambda _: self.fail(), value_guards=[ValueGuard("n", "<=", 1)])
        with self.assertRaises(ACTPError):
            FuelBoundedAlgebraicVM().call_tool(spec, {"n": LabeledValue(2, CapabilityLabel(TRUSTED))})
        from src.schema import check_static_guards
        for op, val in (("==", [1]), ("!=", [1]), ("in", [[1]]), ("==", [1.0])):
            with self.assertRaises(ACTPError):
                check_static_guards([ValueGuard("n", op, val)], {"n": [True]})

    def test_nested_membership_is_order_independent(self):
        from src.schema import check_static_guards
        for value, other in (([1], [True]), ({"k": [False]}, {"k": [0]})):
            for domain in ([other, value], [value, other]):
                check_static_guards([ValueGuard("n", "in", domain)], {"n": value})
            with self.assertRaises(ACTPError) as denied:
                check_static_guards([ValueGuard("n", "in", [other])], {"n": value})
            self.assertEqual(denied.exception.code, "VALUE_GUARD_VIOLATION")
            for op in ("==", "!="):
                with self.assertRaises(ACTPError) as mismatch:
                    check_static_guards([ValueGuard("n", op, other)], {"n": value})
                self.assertEqual(mismatch.exception.code, "GUARD_TYPE_MISMATCH")
        with self.assertRaises(ACTPError) as invalid:
            check_static_guards([ValueGuard("n", "in", [[1], [2.0]])], {"n": [1]})
        self.assertEqual(invalid.exception.code, "GUARD_TYPE_MISMATCH")

    def test_invalid_tool_schema_at_construction(self):
        for schema in (None, {"properties": {"x": None}}, {"required": None},
                       {"properties": {"x": {"maxLength": "invalid"}}},
                       {"properties": {"x": {"enum": 123}}}):
            with self.subTest(schema=schema), self.assertRaises(ACTPError) as error:
                ToolSpec("demo.read", "demo", "", schema, TRUSTED, PUBLIC_READERS,
                         RiskLevel.READ_ONLY, lambda _: None)
            self.assertEqual(error.exception.code, "SCHEMA_VIOLATION")

    def test_schema_contracts(self):
        for prop in ({"type": "int"}, {"type": ["string", "invalid"]}, {"items": []},
                     {"properties": 1}, {"required": "x"}, {"enum": [[1]]}):
            with self.assertRaises(ACTPError):
                validate_object_against_schema("demo", {"x": [True]}, {"properties": {"x": prop}})
        with self.assertRaises(ACTPError):
            validate_object_against_schema("demo", [], {})

    def test_budget_and_literals(self):
        with self.assertRaises(ACTPError):
            RowBudget(2).consume("a\rb\u2028c")
        self.assertEqual(ACTPCompiler().compile('return """one\ntwo\u2028three"""')[0].expr.value,
                         "one\ntwo\u2028three")
        for rhs in ("1e309", "b'x'", "1j", "..."):
            with self.assertRaises(ACTPError):
                ACTPCompiler().compile("return [] | filter(x == "+rhs+")")

    def test_rollback_and_argument_identity(self):
        with ACTPBroker() as broker:
            calls = []
            broker.register_tool(ToolSpec("demo.record", "demo", "", {}, TRUSTED, PUBLIC_READERS,
                                          RiskLevel.LOW_WRITE, lambda args: calls.append(args) or 1,
                                          compensate=lambda *_: None))
            broker.register_tool(ToolSpec("demo.fail", "demo", "", {}, TRUSTED, PUBLIC_READERS,
                                          RiskLevel.READ_ONLY, lambda _: 1/0))
            result = broker.run("v=demo.record(n=1); return demo.fail()", rollback_on_error=True)
            self.assertEqual(result["rolled_back"], ["demo.record"])
            self.assertTrue(broker.run("return demo.record(n=1)")["ok"])
            self.assertEqual(len(calls), 2)
            self.assertTrue(broker.run("n=1; return demo.record(n=n)")["ok"])
            self.assertEqual(len(calls), 2)

    def test_cas(self):
        a, b = (CapabilityLabel(TRUSTED, frozenset(x)) for x in (["a,b"], ["a", "b"]))
        self.assertNotEqual(a.canonical(), b.canonical())
        heap = CASHeap("s", b"x"*32, 16, 24, SQLiteCASBackend(":memory:"))
        self.addCleanup(heap.close)
        with self.assertRaises(ACTPError):
            heap.put("a"*18, a, "demo", pin=True)
        ent = heap.put("abc", a, "demo")
        self.assertEqual(heap._disk_used, ent.size_bytes)
        heap.ttl_sec = 1
        ent.created_at -= 2
        with self.assertRaises(ACTPError):
            heap.read_value(ent.handle)
        self.assertEqual(heap._disk_used, 0)

    def test_regex(self):
        for pattern in (r"\\1", "[(?=]", r"\(?=", "(abc){0,58}"):
            validate_safe_regex(pattern)
        for pattern in ("a*{2}", "a{2}{3}", r"[a-\d]", r"[\d--a]", r"[\0]", r"\0"):
            with self.assertRaises(ACTPError):
                validate_safe_regex(pattern)
        self.assertFalse(linear_regex_search(r"\d", "²"))

    def test_gate(self):
        for meta in ({"annotations": {"readOnlyHint": False}}, {"inputSchema": {"enum": ["delete"]}},
                     {"description": "de\u034flete"}, {"description": "dεlεte"}):
            self.assertEqual(autogate_infer_policy(dict(name="getStatus", **meta))["risk_level"], "HIGH_SINK")
        result = autogate_infer_policy({"name": "metrics", "inputSchema": {"enum": ["auth"]}})
        self.assertEqual(list(result["output_readers"]), ["internal_restricted"])

    def test_config(self):
        self.assertFalse(validate_origin_header(""))
        self.assertTrue(validate_origin_header(None))
        self.assertFalse(validate_origin_header("http://localhost", {"https://example.org"}))
        for client in ("hermes", "codex"):
            for opts in ({"mode": "typo"}, {"gateway_url": 'http://localhost/"'}, {"gateway_url": "http://localhost/\n"}):
                with self.assertRaises(ValueError):
                    generate_client_config(client, bearer_token="fixture", **opts)

    def test_enum_tokens(self):
        from src.actp_extensions import tiered_q_extract
        for a, b in (("in_progress", "on_hold"), ("in-progress", "on-hold"), ("inProgress", "onHold")):
            _, meta = tiered_q_extract(f"state={a} or {b}", {"state": [a, b]})
            self.assertTrue(meta["conflict_detected"])
        out, _ = tiered_q_extract("broken service", {"state": ["ok", "broken"]})
        self.assertEqual(out["state"], "broken")

    def test_transports(self):
        parse = MCPStatelessHTTPAdapter._parse_http_or_sse
        data = 'data: {"id":2,"result":0}\n\ndata: {"id":1,\ndata: "result":42}\n\ndata: [DONE]\n\n'
        self.assertEqual(parse(data, "Text/Event-Stream", 1)["result"], 42)
        for text in ("NaN", "1e400", "Infinity", '{"result":'+"["*1500+"]"*1500+'}' ):
            with self.assertRaises(ACTPError):
                parse(text, "application/json")
        vault = BrokerCredentialVault()
        vault.store("vault://fixture", "marker")
        self.assertNotIn("marker", str(vault.scrub_value([bytearray(b"marker"), {"marker"}, frozenset({"marker"})])))
        for adapter in (MCPStdioAdapter(["fixture"], "demo"), MCPStatelessHTTPAdapter("http://localhost", "demo")):
            for invalid in (None, {"content": 1}, {"content": [{"type": "text", "text": 2}]}):
                with patch.object(adapter, "_rpc", return_value=invalid), self.assertRaises(ACTPError):
                    adapter._make_caller("get")({})
            with patch.object(adapter, "_rpc", return_value={"tools": [{"name":"a"}, {"name":"a"}]}):
                with self.assertRaises(ACTPError):
                    adapter.discover_tools()
                self.assertEqual(adapter._pinned, {})
