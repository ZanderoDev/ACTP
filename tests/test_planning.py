import random
import unittest

from src import ACTPBroker, PlanOptions
from src.actp_core import ACTPCompiler, CASHeap, LinearRegexEngine, ValueGuard
from src import ir, cas, linear_regex, schema


class PlanningTests(unittest.TestCase):
    def test_compatibility(self):
        from src.actp_core import _NoRedirectHandler
        from src import transports
        self.assertIs(_NoRedirectHandler, transports._NoRedirectHandler)
        for old, new in [
            (ACTPCompiler, ir.ACTPCompiler),
            (CASHeap, cas.CASHeap),
            (LinearRegexEngine, linear_regex.LinearRegexEngine),
            (ValueGuard, schema.ValueGuard),
        ]:
            self.assertIs(old, new)

    def test_preflight(self):
        for options, code, plan in [
            (
                PlanOptions(strict_types=True),
                "TYPE_ERROR",
                'x = data.read(); n = x | count(); return n | sort("id")',
            ),
            (
                PlanOptions(max_tool_sites=1),
                "BUDGET_EXCEEDED",
                "x = data.read(); return data.read()",
            ),
            (
                PlanOptions(max_tool_sites=1),
                "BUDGET_EXCEEDED",
                "return branch(True, data.read(), data.read())",
            ),
        ]:
            with self.subTest(plan=plan), ACTPBroker(plan_options=options) as broker:
                calls = []
                broker.tool("data.read")(lambda _: calls.append(1) or [])
                result = broker.run(plan)
                self.assertEqual((result["stage"], result["code"]), ("preflight", code))
                self.assertEqual(calls, [])

    def test_limits(self):
        for bad in (False, 2.5, -1, "10"):
            with self.assertRaises(ValueError):
                PlanOptions(max_pipeline_rows=bad)
        for fuse in (True, False):
            for limit in (4, 5):
                options = PlanOptions(max_pipeline_rows=limit, fuse_filter_count=fuse)
                with ACTPBroker(plan_options=options) as broker:
                    for _ in range(2):
                        r = broker.run("return [1,2,3] | filter(x > 1) | count()")
                        if limit == 4:
                            self.assertEqual(r["code"], "BUDGET_EXCEEDED")
                        else:
                            self.assertEqual(r["val"], 2)

    def test_dynamic_and_strict(self):
        with ACTPBroker() as broker:
            self.assertEqual(broker.run("return 1 | count()")["stage"], "runtime")
        with ACTPBroker(plan_options=PlanOptions(strict_types=True)) as broker:
            broker.tool("data.read")(lambda _: 1)
            self.assertEqual(
                broker.run("return data.read() | count()")["stage"], "runtime"
            )
            self.assertEqual(broker.run("return 1 | count()")["stage"], "preflight")
            self.assertEqual(broker.run('return {"a": 1} | count()')["val"], 1)

    def test_fusion_differential(self):
        rng = random.Random(13)
        with (
            ACTPBroker() as ref,
            ACTPBroker(plan_options=PlanOptions(fuse_filter_count=True)) as opt,
        ):
            for _ in range(100):
                rows = [rng.randrange(10) for _ in range(rng.randrange(25))]
                threshold = rng.randrange(10)
                plan = f"return {rows} | filter(x > {threshold}) | count()"
                expected = sum(x > threshold for x in rows)
                for broker in (ref, opt):
                    self.assertEqual(broker.run(plan)["val"], expected)
            for plan in [
                r'return "a\n\nb" | filter(x != "b") | count()',
                "a = [1,2] | filter(x == 1); return [a, a | count()]",
            ]:
                self.assertEqual(ref.run(plan)["val"], opt.run(plan)["val"])

    def test_join_budget(self):
        plan = 'return [{"id":1}] | join([{"id":1}], on="id")'
        with ACTPBroker(plan_options=PlanOptions(max_pipeline_rows=1)) as broker:
            self.assertEqual(broker.run(plan)["code"], "BUDGET_EXCEEDED")


class LabelModelTests(unittest.TestCase):
    def test_reader_and_integrity_product(self):
        from itertools import product
        from src import CapabilityLabel, IntegrityLevel, PUBLIC_READERS

        domains = [
            PUBLIC_READERS,
            frozenset(),
            frozenset({"a"}),
            frozenset({"b"}),
            frozenset({"a", "b"}),
        ]
        labels = [
            CapabilityLabel(level, readers)
            for level, readers in product(IntegrityLevel, domains)
        ]
        for left, right in product(labels, repeat=2):
            actual = CapabilityLabel.combine([left, right], "pair")
            self.assertEqual(actual.integrity, max(left.integrity, right.integrity))
            for principal in ("a", "b", "other"):
                self.assertEqual(
                    actual.allows_egress(principal),
                    all(x.allows_egress(principal) for x in (left, right)),
                )
