import unittest
from src.actp_core import ACTPBroker, ToolSpec, RiskLevel, IntegrityLevel, PUBLIC_READERS
from src.actp_extensions import autogate_infer_policy


class PolicyTests(unittest.TestCase):
    def test_classification(self):
        for name in ("commit", "merge", "apply", "sync_records", "sendEmail", "post", "upload"):
            self.assertEqual(autogate_infer_policy({"name": "demo."+name})["risk_level"], "HIGH_SINK")

    def test_integrity(self):
        with ACTPBroker() as b:
            calls = []
            for name, risk in [("read", RiskLevel.READ_ONLY), ("save", RiskLevel.LOW_WRITE)]:
                b.register_tool(ToolSpec("demo."+name, "demo", name, {"type":"object","properties":{"text":{"type":"string"}}}, IntegrityLevel.UNTRUSTED, PUBLIC_READERS, risk, lambda args: calls.append(args) or "data"))
            r = b.run("x = demo.read()\nreturn demo.save(text=x)")
            self.assertEqual(r.get("code"), "IFC_INTEGRITY_BLOCK", r)
            self.assertEqual(calls, [])

    def test_single_use(self):
        with ACTPBroker() as b:
            calls = []
            b.register_tool(ToolSpec("demo.save", "demo", "save", {"type":"object","properties":{}}, IntegrityLevel.TRUSTED, PUBLIC_READERS, RiskLevel.HIGH_SINK, lambda args: calls.append(args) or "done"))
            token = b.issue_approval("demo.save", {})
            plan = "return demo.save()"
            self.assertTrue(b.run(plan, token)["ok"])
            self.assertEqual(b.run(plan, token).get("code"), "INVALID_APPROVAL")
            self.assertEqual(b.run(plan).get("cache_hits"), 1)
            self.assertEqual(calls, [{}])

    def test_gateway(self):
        from tempfile import TemporaryDirectory
        from pathlib import Path
        from src.gateway.auth import PrincipalContext
        from src.gateway.binding import _classify_tools
        from src.gateway.mcp_server import ACTPGatewayEngine
        with TemporaryDirectory() as home:
            calls = []
            e = ACTPGatewayEngine(home_dir=Path(home), upstream_invoker=lambda *args: calls.append(1) or "done")
            try:
                p = PrincipalContext("test", "test", "internal_ops", ("mcp:native",))
                tools = _classify_tools("demo", [{"name":"commit"}], e.policy)
                e.registry.upsert_source_and_tools(name="demo", transport="stdio", endpoint_url=None, command=["fixture"], tools=tools)
                def run(**kw):
                    return e._call_native_tool(p, "actp.run", {"plan":"return demo.commit()", **kw})["structuredContent"]
                self.assertEqual(run()["code"], "APPROVAL_REQUIRED")
                self.assertFalse(calls)
                aid = e.registry.list_approvals(status="PENDING")[0]["approval_id"]
                e.registry.approve(aid)
                result = run(approval_id=aid)
                self.assertTrue(result["ok"], result)
                self.assertEqual(run(approval_id=aid)["code"], "INVALID_APPROVAL")
                self.assertEqual(calls, [1])
            finally:
                e.close()
