import unittest

from src import ACTPBroker


class GroupCount(unittest.TestCase):
    def group(self, rows):
        with ACTPBroker() as broker:
            @broker.tool("demo.rows")
            def sample(_args):
                return rows

            return broker.run('return demo.rows() | group_count("k")')

    def test_collisions(self):
        rows = [{}, {"k": None}, {"k": "None"}, {"k": 1}, {"k": "1"},
                {"k": True}, {"k": "True"}]
        for case in (rows, rows[:2], rows[1:3], [rows[0], rows[2]], rows[3:5],
                     rows[5:], [1, "1"], [{"k": [1]}, {"k": "[1]"}]):
            for ordered in (case, case[::-1]):
                with self.subTest(rows=ordered):
                    result = self.group(ordered)
                    self.assertFalse(result["ok"])
                    self.assertEqual(result["code"], "PIPE_ERROR")

    def test_compatible_keys(self):
        rows = [{"k": 1}, {"k": True}, {"k": "ok"}, {"k": 1}, {"k": None}]
        self.assertEqual(self.group(rows)["val"], {"1": 2, "True": 1, "ok": 1, "None": 1})
        self.assertEqual(self.group([{}, {}])["val"], {"None": 2})
        self.assertEqual(self.group([])["val"], {})
