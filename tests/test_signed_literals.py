"""Signed ACTP-IR literals keep the same type and bounds as unsigned literals."""

import unittest

from src import ACTPBroker


class SignedLiterals(unittest.TestCase):
    def test_signed_literals_and_predicates(self):
        with ACTPBroker() as broker:
            for literal, value in [("-2", -2), ("-0.25", -0.25), ("-9007199254740993", -9007199254740993)]:
                result = broker.run(f"return {literal}")
                self.assertTrue(result["ok"], result)
                self.assertEqual(result["val"], value)
                self.assertIs(type(result["val"]), type(value))
            plan = 'return [{"x": -2}, {"x": 0}] | filter(x in [-2.0, -1]) | count()'
            self.assertEqual(broker.run(plan).get("val"), 1)

    def test_only_numeric_constants_can_be_negated(self):
        with ACTPBroker() as broker:
            for plan in ("return -True", "return --2", "x = 1; return -x", "return -1e999"):
                self.assertFalse(broker.run(plan)["ok"], plan)
