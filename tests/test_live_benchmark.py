"""Check live scoring without credentials, network access or provider charges."""
import os
import unittest
from unittest.mock import patch
from benchmarks import bench_live_llm as bench


class LiveScoring(unittest.TestCase):
    def test_strict_payload(self):
        self.assertEqual(bench.parse_extraction('{"x":1}', {"x":[1]}), {"x":1})
        for text in ('{"x":0,"x":1}', 'comment {"x":1}', '{"x":1,"extra":1}', '[]'):
            with self.subTest(text=text), self.assertRaises(bench.ACTPError):
                bench.parse_extraction(text, {"x":[1]})

    def test_rejections_and_no_retry_after_write(self):
        calls = []

        def fixture(url, model, key, messages, **kwargs):
            if "extractor" in messages[0]["content"]:
                return "invalid", {"prompt_tokens": 5}, 1
            calls.append(len(messages))
            return 'return tickets.create(title="example",records=[],severity="P1")', {}, 1

        with patch.dict(os.environ, ACTP_LLM_URL="unused", ACTP_LLM_API_KEY="unused",
                        ACTP_LLM_MODEL="fixture"), patch.object(bench, "call_chat_llm", fixture):
            results = bench.run_live_benchmark()
        a, b = results["suite_a_actp_ir"], results["suite_b_live_q_extract"]
        self.assertEqual(calls, [2] * a["tasks"])
        self.assertEqual(a["after_1_retry_exact_rate_pct"], 0)
        self.assertGreater(b["rejected"], 0)
        self.assertEqual(b["tiered_live_qllm_tokens"], 5 * b["rejected"])
        self.assertEqual(b["incorrect_accepted"], 0)
