"""Common ACTP-IR read-only profile. Keep JSON comparisons type-sensitive."""

import json
import unittest
from pathlib import Path

from src import ACTPBroker, PlanOptions

VECTORS = json.loads(
    (Path(__file__).resolve().parents[1] / "conformance/cases.json").read_text()
)


class Conformance(unittest.TestCase):
    def test_reference(self):
        self.check_cases({})

    def test_planned(self):
        self.check_cases(
            {"plan_options": PlanOptions(strict_types=True, fuse_filter_count=True)}
        )

    def check_cases(self, options):
        for name, plan, expected in VECTORS["cases"]:
            with self.subTest(case=name), ACTPBroker(**options) as broker:
                broker.tool("logs.query")(lambda args: VECTORS["rows"])
                result = broker.run(plan)
                self.assertTrue(result["ok"], result)
                self.assertEqual(
                    json.dumps(result["val"], sort_keys=True),
                    json.dumps(expected, sort_keys=True),
                )
