import contextlib
import io
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from src.actp_core import ACTPBroker
from src.cli import main
from src.gateway.policies import load_policies
from src.transports import MCPStdioAdapter
from src.gateway.auth import escape_terminal
from src.gateway.mcp_server import NATIVE_TOOLS_SCHEMA
from src.gateway.registry import GatewayRegistry
from src.ir import ACTPCompiler
from src.labels import ACTPError


class UsabilitySafety(unittest.TestCase):
    def test_terminal_escape_keeps_json_value(self):
        value = "a\u202eb\x9bc\x7f\nd"
        shown = escape_terminal(json.dumps(value, ensure_ascii=False))
        self.assertFalse(any(c in shown for c in "\u202e\x9b\x7f"))
        self.assertEqual(json.loads(shown), value)

    def test_approval_show(self):
        with tempfile.TemporaryDirectory() as home:
            reg = GatewayRegistry(home + "/h")
            aid = reg.create_approval(
                principal_id="p", session_id="s", source_id="x", tool_name="a.send",
                canonical_args={"to": "me\u202e"}, schema_fingerprint="f", policy_revision="r")
            reg.close()
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                code = main(["--home", home + "/h", "approvals", "show", aid])
            self.assertEqual(code, 0)
            self.assertNotIn("\u202e", out.getvalue())
            self.assertEqual(json.loads(out.getvalue())["approval"]["canonical_args"], {"to": "me\u202e"})

    def test_builtin_used_as_pipe_explains_fix(self):
        with self.assertRaisesRegex(ACTPError, "is a function"):
            ACTPCompiler().compile("x = [1]; return x | get('a')")

    def test_grammar_operators_in_description_compile(self):
        self.assertIn("Pipes:", NATIVE_TOOLS_SCHEMA[1]["description"])
        ACTPCompiler().compile(
            "x = a.b(); y = x | filter(field == 'a' and n > 5 and contains(msg, 's')) | select('a','b') "
            "| sort('n', desc=True) | slice(0,10); z = y | group_count('a'); j = y | join(y, on='id'); "
            "g = get(x,'key'); q = q_extract(x, schema={'f': ['a','b'], 'n': 'int', 'ok': 'bool'}); "
            "c = cap('$0'); return y | count()")

    def test_get_reads_mcp_envelope_and_keeps_label(self):
        from src.labels import IntegrityLevel
        text = {"content": [{"type": "text", "text": '{"n": 2}'}]}
        structured = {"content": [], "structuredContent": {"n": 3}}
        with ACTPBroker(caller_principal="internal_ops") as broker:
            for name, value in (("a.text", text), ("a.obj", structured)):
                broker.tool(name, integrity=IntegrityLevel.UNTRUSTED)(lambda _, v=value: v)
                out = broker.run(f"x = {name}(); return get(x, 'n')")
                self.assertTrue(out["ok"], out)
                self.assertEqual(out["mode"], "ref")
                self.assertEqual(broker.run(f"x = {name}(); return get(x, 'zz')")["code"], "KEY_ERROR")
            old = broker.run("x = a.obj(); y = get(x, 'structuredContent'); return get(y, 'n')")
            self.assertTrue(old["ok"], old)

    def test_env_passthrough(self):
        with tempfile.TemporaryDirectory() as home:
            base = Path(home) / "h"
            self.assertIsNone(load_policies(base).child_env("gh"))
            (base / "policies.toml").write_text('[namespaces.gh]\nenv_passthrough = ["ACTP_KEEP"]\n')
            with mock.patch.dict(os.environ, {"ACTP_KEEP": "1", "ACTP_SECRET": "2"}):
                env = load_policies(base).child_env("gh")
            self.assertEqual(env.get("ACTP_KEEP"), "1")
            self.assertNotIn("ACTP_SECRET", env)
            (base / "policies.toml").write_text('[namespaces.gh]\nenv_passthrough = "X"\n')
            with self.assertRaises(ValueError):
                load_policies(base)

    def test_adapter_passes_env_to_child(self):
        code = ("import os,sys,json; r=json.loads(sys.stdin.readline()); "
                "print(json.dumps({'jsonrpc':'2.0','id':r['id'],'result':{'seen':os.environ.get('ACTP_SECRET')}}), flush=True); "
                "sys.stdin.read()")
        env = {k: v for k, v in os.environ.items() if k != "ACTP_SECRET"}
        with mock.patch.dict(os.environ, {"ACTP_SECRET": "2"}):
            adapter = MCPStdioAdapter([sys.executable, "-c", code], "t", env=env)
            try:
                self.assertIsNone(adapter.start()["seen"])
            finally:
                adapter.close()


if __name__ == "__main__":
    unittest.main()
