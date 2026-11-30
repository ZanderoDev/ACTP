"""Master reproducible runner for all ACTP v1.1 tests, security audits, and benchmarks."""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from benchmarks.bench_discovery_scale import run_discovery_benchmark
from benchmarks.bench_head_to_head import run_head_to_head
from benchmarks.bench_security_redteam import run_security_benchmark
from benchmarks.test_core_16 import run_core_16


def main() -> None:
    results_dir = ROOT / "results"
    results_dir.mkdir(parents=True, exist_ok=True)

    c16 = run_core_16()
    print(f"[1/4] Core Verification Suite  : {c16['passed']}/{c16['total']} PASSED")
    assert c16["failed"] == 0

    sec = run_security_benchmark(results_dir / "security_audit_results.json")
    print(f"[2/4] Adversarial Security     : {sec['blocked']}/{sec['total_vectors']} BLOCKED ({sec['block_rate_pct']}%)")
    assert sec["bypassed"] == 0

    h2h = run_head_to_head(
        results_dir / "head_to_head_benchmarks.csv",
        results_dir / "latency_stress_results.json",
    )
    lat = h2h["latency"]
    print(
        f"[3/4] Head-to-Head + Latency   : {len(h2h['rows'])} runs | "
        f"p50={lat['plans_500_200rows_ms']['p50']}ms | 20k-join={lat['pipeline_20k_rows_join_spillover_ms']}ms"
    )

    disc = run_discovery_benchmark(results_dir / "discovery_500_tools.json")
    b_only = disc["bm25_trigram_only"]
    b_svd = disc["bm25_trigram_svd"]
    print(
        f"[4/4] 500-Tool Discovery       : "
        f"BM25-only(lex R@5={b_only['lexical_recall_at_5_pct']}%, sem R@5={b_only['semantic_hard_recall_at_5_pct']}%) | "
        f"Hybrid-SVD(lex R@5={b_svd['lexical_recall_at_5_pct']}%, sem R@5={b_svd['semantic_hard_recall_at_5_pct']}%)"
    )
    print(f"\nAll raw evidence written to: {results_dir}")


if __name__ == "__main__":
    main()
