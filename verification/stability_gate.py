"""Run offline checks against the checkout and an independently installed wheel."""
import json
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from benchmarks.bench_breakthroughs import run_breakthroughs_stress
from benchmarks.bench_fuzz_concurrency import run_fuzz_and_concurrency
from benchmarks.bench_security_redteam import run_security_benchmark


def check(condition, message):
    if not condition:
        raise SystemExit(message)


def run():
    check(__debug__, "Enable Python assertions")
    for script in ("verification/wheel_e2e.py", "benchmarks/test_core_16.py"):
        subprocess.run([sys.executable, "-I", script], check=True, cwd=ROOT, timeout=90)
    security = run_security_benchmark()
    failures = [v["id"] for v in security["vectors"] if not v["blocked"]]
    check(not failures and security["blocked"] == security["total_vectors"] >= 155,
          f"Security checks failed or coverage reduced: {failures}")
    result = run_breakthroughs_stress()
    vm = result["exp1_fuel_pc_vm"]
    check(vm["pagination_converged"] and vm["nested_branch_implicit_leak_blocked"]
          and vm["converge_termination_channel_blocked"] and vm["infinite_loop_halted_at_fuel"] == 64,
          "VM invariants failed")
    q = result["exp3_tiered_q_extract"]
    auto = result["exp4_autogate_30_tools"]
    check(q["docs_tested"] >= 25 and q["exact_accuracy_pct"] == 100
          and q["spoof_conflicts_caught_and_resolved"] == "5/5", q)
    check(auto["dangerous_or_secret_tpr"].startswith("18/18 ")
          and auto["benign_false_positive_rate"].startswith("0/12 "), auto)
    print(json.dumps({"security_passed": security["blocked"], "extract": q, "autogate": auto}))
    for seed in (20261213, 20261214, 20261215):
        fuzz = run_fuzz_and_concurrency(seed)
        print(json.dumps({"seed": seed, **fuzz}))
        check(fuzz["ops"] >= 100020 and fuzz["failures"] == 0, "Fuzz/concurrency gate failed")


if __name__ == "__main__":
    run()
