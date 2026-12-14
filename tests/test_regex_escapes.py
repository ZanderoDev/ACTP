"""Check the portable regex control escapes against Python's reference semantics."""
import re
import unittest

from src.linear_regex import LinearRegexEngine, linear_regex_search


class ControlEscapes(unittest.TestCase):
    def test_escape_parity(self):
        patterns = [r"\a", r"[\a]", r"[^\a]", r"[\a-\t]", "[\x06-\\a]",
                    r"\\a", r"[\b]", r"\babc\b", r"[\t-\f]", r"[\n-\v]"]
        samples = [chr(c) for c in range(128)] + ["", r"\a", "abc", "abc!", "abcx"]
        for pattern in patterns:
            engine = LinearRegexEngine(pattern)
            for text in samples:
                with self.subTest(pattern=pattern, text=text):
                    expected = bool(re.search(pattern, text))
                    self.assertEqual(bool(engine.search(text)), expected)
                    self.assertEqual(linear_regex_search(pattern, text), expected)
