"""Run the pinned CLI tests with the native executable as the entry point."""
import importlib.util
from pathlib import Path
import subprocess
import sys
import unittest
from unittest.mock import patch

app, root = sys.argv[1:]
sys.path.insert(0, root)
spec = importlib.util.spec_from_file_location("reference_cli", Path(root)/"tests/test_cli_i18n.py")
suite = importlib.util.module_from_spec(spec)
spec.loader.exec_module(suite)


def native(argv):
    p = subprocess.run([app, *argv], capture_output=True, text=True, timeout=15)
    sys.stdout.write(p.stdout)
    sys.stderr.write(p.stderr)
    return p.returncode


with patch.object(suite.cli, "main", native):
    tests = unittest.defaultTestLoader.loadTestsFromModule(suite)
    result = unittest.TextTestRunner(verbosity=2).run(tests)
    assert result.testsRun == 9 and result.wasSuccessful() and not result.skipped
