import unittest

from src import ACTPBroker, PlanOptions


class NumericOrder(unittest.TestCase):
    def test_exact_order(self):
        for fuse in (False, True):
            with ACTPBroker(plan_options=PlanOptions(fuse_filter_count=fuse)) as broker:
                for n in (2**53, 10**350):
                    rows = [{"n": n + 1}, {"n": n}]
                    for op, expected in [(">", 1), ("<=", 1), ("<", 0), (">=", 2)]:
                        plan = f"return {rows} | filter(n {op} {n}) | count()"
                        self.assertEqual(broker.run(plan).get("val"), expected)
                    plan = f'return {rows} | sort("n")'
                    self.assertEqual(broker.run(plan).get("val"), rows[::-1])
                plan = "return [9007199254740993] | filter(x > 9007199254740992.0) | count()"
                self.assertEqual(broker.run(plan).get("val"), 1)
