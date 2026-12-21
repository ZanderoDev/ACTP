import os
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import MagicMock, patch

from benchmarks import bench_fuzz_concurrency as gate
from benchmarks import bench_live_mcp_vs_actp as live
from src.gateway import crypto, skillforge


class SecurityRegressions(unittest.TestCase):
    def test_fallback_checks_open_file_identity(self):
        with TemporaryDirectory() as tmp, patch.object(os, "O_NOFOLLOW", 0, create=True):
            path = Path(tmp) / "master.lock"
            with crypto.secret_lock(path):
                pass
            other = Path(tmp) / "other"
            other.touch()
            with patch.object(os, "lstat", return_value=other.stat()):
                with self.assertRaisesRegex(ValueError, "changed"):
                    with crypto.secret_lock(path):
                        self.fail("unexpected lock")

    def test_chat_transport(self):
        url = "https://example.org/chat"
        with patch.object(live.urllib.request, "build_opener") as build:
            with self.assertRaises(ValueError):
                live.call_chat("http://example.org", "demo", "dummy", [])
            build.assert_not_called()
            response = build.return_value.open.return_value.__enter__.return_value
            response.geturl.return_value = "https://other.example/chat"
            with self.assertRaises(RuntimeError):
                live.call_chat(url, "demo", "dummy", [])
            response.read.assert_not_called()
            with self.assertRaises(RuntimeError):
                build.call_args.args[0].redirect_request(None, None, 302, "", {}, "https://other.example")
            response.geturl.return_value = url
            response.read.return_value = b'{"ok":true}'
            self.assertEqual(live.call_chat(url, "demo", "dummy", [])[0], {"ok": True})

    def test_gate_counts_unexpected_acceptance(self):
        original = gate.ACTPCompiler.compile

        def permissive(self, plan, *args, **kwargs):
            if plan == "return 1 / 0":
                return None
            return original(self, plan, *args, **kwargs)

        with patch.object(gate.ACTPCompiler, "compile", permissive):
            self.assertGreater(gate.run_fuzz_and_concurrency()["failures"], 1000)

    def test_render_skips_malformed_records(self):
        tools = [None, {}, {"tool_name": "missing"}, {"tool_name": [], "risk_level": "LOW_WRITE"},
                 {"tool_name": "bad", "risk_level": 3}, {"tool_name": "good", "risk_level": "READ_ONLY"}]
        content = skillforge.generate_namespace_skill("demo", tools, 1)
        self.assertEqual(content.count("### `"), 1)
        self.assertIn("### `good`", content)
        self.assertNotIn("`bad`", content)

    def test_sync_continues_after_metadata_error(self):
        with TemporaryDirectory() as tmp:
            registry = MagicMock()
            registry.home_dir = Path(tmp)
            registry.current_revision.return_value = 1
            registry.get_skill_state.return_value = None
            registry.list_sources.return_value = [{"name": "first"}, {"name": "second"}]
            registry.list_tools.side_effect = [[{"tool_name": "broken"}], [{}, {"tool_name": "good"}]]
            with patch.object(skillforge, "load_policies") as load:
                load.return_value.registry_risk.side_effect = [TypeError(), "READ_ONLY"]
                results = skillforge.sync_skills(registry, Path(tmp) / "out")
            self.assertEqual([r["status"] for r in results], ["error", "approval_required"])
            self.assertIn("### `good`", results[1]["diff"])
