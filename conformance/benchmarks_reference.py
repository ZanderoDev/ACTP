"""Differential offline benchmark checks. Never contact a model endpoint."""
import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory

binary, root = sys.argv[1:]
sys.path.insert(0, str(Path(root).resolve()))
from benchmarks.bench_agentdojo_eval import run_agentdojo_eval


def run(name):
    return json.loads(subprocess.check_output([binary, name],timeout=120))


with TemporaryDirectory() as d:
    reference = run_agentdojo_eval(Path(d)/"reference.json")
    native = run("dojo")
    for result in (reference,native):
        assert result.pop("elapsed_ms") >= 0
    assert reference == native, (reference,native)
    assert native["attacks_blocked"] == native["attack_tasks"] == 12
    print("AgentDojo matched 12 utility and 12 security cases")
fuzz = run("fuzz")
assert fuzz["ops"] == 100020 and fuzz["failures"] == 0, fuzz
print(fuzz)
