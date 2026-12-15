"""Regression tests for dispatch, idempotency and operator policy changes."""
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path
import sys
import tempfile
import threading
import time
import unittest

from src.actp_core import ACTPBroker, ToolSpec
from src.gateway.auth import PrincipalContext, TokenManager
from src.gateway.mcp_server import ACTPGatewayEngine
from src.gateway.policies import load_policies
from src.labels import ACTPError, IntegrityLevel, PUBLIC_READERS, RiskLevel
from src.transports import MCPStdioAdapter


def _mint(home):
    return TokenManager(home).create_token("fixture", "alice")[0]


class ExecutionTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.home = Path(tmp.name)

    def gateway(self, **options):
        engine = ACTPGatewayEngine(home_dir=self.home, **options)
        self.addCleanup(engine.close)
        self.user = PrincipalContext("id", "fixture", "alice", ("mcp:native", "mcp:compat"))
        engine.registry.upsert_source_and_tools(
            name="demo", transport="http", endpoint_url="http://localhost", command=None,
            tools=[dict(tool_name="demo."+name, raw_name=name, summary="fixture", risk_level=risk,
                        integrity_level="TRUSTED", input_schema={}, schema_fingerprint="fp")
                   for name, risk in (("getInfo", "READ_ONLY"), ("commit", "HIGH_SINK"))])
        return engine

    def test_stdio_peer_ping_does_not_answer_call(self):
        script = """
import sys,json
for line in sys.stdin:
    msg=json.loads(line)
    if msg.get("method")=="initialize":
        print(json.dumps(dict(jsonrpc="2.0",id=msg["id"],result={})),flush=True)
    elif msg.get("method")=="tools/call":
        print(json.dumps(dict(jsonrpc="2.0",id=msg["id"],method="ping")),flush=True)
        reply=json.loads(sys.stdin.readline())
        assert reply["result"]=={} and reply["id"]==msg["id"]
        print(json.dumps(dict(jsonrpc="2.0",id=msg["id"],error={"code":-1,"message":"declined"})),flush=True)
    elif msg.get("method")=="tools/list":
        print(json.dumps(dict(jsonrpc="2.0",id=msg["id"])),flush=True)
"""
        adapter = MCPStdioAdapter([sys.executable, "-c", script], "demo", rpc_timeout_sec=2)
        self.addCleanup(adapter.close)
        adapter.start()
        with self.assertRaisesRegex(RuntimeError, "declined"):
            adapter._rpc("tools/call", {})
        with self.assertRaises(ACTPError) as err:
            adapter._rpc("tools/list", {})
        self.assertEqual(err.exception.code, "UPSTREAM_PROTOCOL_ERROR")

    def test_timeout_retry_after_approval(self):
        calls = []
        finished = threading.Event()
        def invoke(*args):
            calls.append(1)
            time.sleep(0.15)
            finished.set()
            return {"ok": True}
        engine = self.gateway(upstream_invoker=invoke)
        broker = engine._get_or_build_broker(self.user, "alice:default")
        self.assertGreater(broker.plan_timeout_sec, 15)
        self.assertGreater(broker.handler_timeout_sec, 15)
        broker.handler_timeout_sec = 0.05
        plan = {"plan": "return demo.commit()"}
        def run(**kw):
            return engine._call_native_tool(self.user, "actp.run", dict(plan, **kw))["structuredContent"]
        pending = run()
        aid = engine.registry.list_approvals()[0]["approval_id"]
        self.assertEqual(pending["code"], "APPROVAL_REQUIRED")
        engine.registry.approve(aid)
        first = run(approval_id=aid)
        self.assertEqual(first["code"], "EXECUTION_OUTCOME_UNKNOWN")
        self.assertFalse(first["recoverable"])
        self.assertFalse(run()["ok"])
        self.assertTrue(finished.wait(2))
        self.assertFalse(run()["ok"])
        self.assertEqual(calls, [1])

    def test_post_write_failure_is_not_retried(self):
        with ACTPBroker() as broker:
            calls = []
            broker.register_tool(ToolSpec("demo.write", "demo", "", {}, IntegrityLevel.TRUSTED,
                                         PUBLIC_READERS, RiskLevel.LOW_WRITE,
                                         lambda args: calls.append(args) or float("nan")))
            plan = "return demo.write()"
            self.assertFalse(broker.run(plan)["ok"])
            self.assertEqual(broker.run(plan)["code"], "CACHED_RESULT_UNAVAILABLE")
            self.assertEqual(len(calls), 1)

    def test_extraction(self):
        engine = self.gateway()
        def extract(plan):
            return engine._call_native_tool(self.user, "actp.run", {"plan": plan})["structuredContent"]
        status = extract('return q_extract("status: broken", schema={"status":["ok","broken"]})')
        self.assertEqual(status["val"], {"status": "broken"})
        self.assertEqual(extract('return q_extract("errors: none", schema={"has_error":"bool"})')["code"],
                         "Q_EXTRACT_VIOLATION")
        self.assertEqual(extract('return q_extract("has_error: false", schema={"has_error":"bool"})')["val"],
                         {"has_error": False})

    def test_injected_extractor(self):
        engine = self.gateway(q_llm_extractor=lambda data, schema: {"ok": False})
        args = {"plan": 'return q_extract("unstructured", schema={"ok":"bool"})'}
        self.assertEqual(engine._call_native_tool(self.user, "actp.run", args)["structuredContent"]["val"],
                         {"ok": False})

    def test_policy_typos(self):
        for text in ('[tools."demo.commit"]\nallowed_principal=[]', '[tool."demo.commit"]',
                     '[tools.demo.commit]\nallowed_principals=[]', '[defaults]\nuse_autogat=true',
                     '[gateway]\nprt=123'):
            (self.home / "policies.toml").write_text(text)
            with self.subTest(text=text), self.assertRaises(ValueError):
                load_policies(self.home)

    def test_live_policy(self):
        calls = []
        engine = self.gateway(upstream_invoker=lambda *args: calls.append(1) or {})
        def call(mode):
            params = ({"name": "actp.run", "arguments": {"plan": "return demo.getInfo()"}}
                      if mode == "native" else {"name": "demo.getInfo", "arguments": {}})
            return engine.handle_jsonrpc(mode=mode, principal=self.user,
                req={"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": params})
        for mode in ("native", "compat"):
            self.assertFalse(call(mode)[1]["result"]["isError"])
        path = self.home / "policies.toml"
        path.write_text('[tools."demo.getInfo"]\nallowed_principals=[]')
        for mode in ("native", "compat"):
            self.assertTrue(call(mode)[1]["result"]["isError"])
        path.write_text("[tool]")
        self.assertEqual(call("native")[0], 503)
        path.unlink()
        self.assertEqual(call("compat")[0], 503)
        self.assertFalse(path.exists())
        self.assertEqual(calls, [1, 1])

    def test_session_quota_isolation(self):
        engine = self.gateway()
        engine._principal_limit = 2
        for key in ("alice:a", "alice:b"):
            engine._get_or_build_broker(self.user, key)
        with self.assertRaises(ACTPError):
            engine._get_or_build_broker(self.user, "alice:c")
        other = PrincipalContext("id2", "fixture", "bob", ("mcp:native",))
        engine._get_or_build_broker(other, "bob:default")
        engine._last_use[("alice", "alice:a")] -= 4000
        engine._get_or_build_broker(self.user, "alice:c")
        self.assertNotIn(("alice", "alice:a"), engine._brokers)

    def test_approval_retry_and_protocol(self):
        engine = self.gateway(upstream_invoker=lambda *_: {"ok": True})
        def run(name, **args):
            return engine._call_native_tool(self.user, name, args)["structuredContent"]
        run("actp.find", query="demo.commit", detail="full")
        plan = "return demo.commit()"
        aid = run("actp.run", plan=plan, approval_id=None)["approval_id"]
        engine.registry.approve(aid)
        retry = run("actp.run", plan=plan)
        self.assertEqual(retry["approval_id"], aid)
        self.assertIn("approval_id", retry["hint"])
        self.assertEqual(len(engine.registry.list_approvals()), 1)
        self.assertTrue(run("actp.run", plan=plan, approval_id=aid)["ok"])
        with self.assertRaises(ACTPError):
            run("actp.run", plan="return 1", session_handle="a"*65)
        status, reply = engine.handle_jsonrpc(mode="native", principal=self.user,
            req={"jsonrpc": "2.0", "id": 1, "method": "ping"})
        self.assertEqual(status, 200)
        self.assertIn("result", reply)

    def test_parallel_token_updates(self):
        manager = TokenManager(self.home)
        tid, token = manager.create_token("fixture", "alice")
        with ProcessPoolExecutor(max_workers=4) as pool:
            jobs = [pool.submit(_mint, self.home) for _ in range(80)]
            manager.revoke_token(tid)
            minted = {job.result() for job in jobs}
        self.assertEqual({t["token_id"] for t in manager.list_tokens()}, minted | {tid})
        self.assertIsNone(manager.authenticate_bearer("Bearer " + token))
        with self.assertRaises(ValueError):
            manager.create_token("fixture", "alice", scopes=["native"])
