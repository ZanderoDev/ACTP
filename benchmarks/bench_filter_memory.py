"""Measure additional Python allocations in the list filter only."""

import ast
import json
import sys
import tracemalloc
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from src.ir import filter_rows


def peak(rows, fused):
    pred = ast.parse("x >= 0", mode="eval").body
    tracemalloc.start()
    try:
        result = filter_rows(rows, pred, None, lambda: None, fused)
        count = result if fused else len(result)
        if count != len(rows):
            raise ValueError(count)
        return tracemalloc.get_traced_memory()[1]
    finally:
        tracemalloc.stop()


if __name__ == "__main__":
    rows = list(range(50000))
    for fused in (False, True):
        peak(rows[:100], fused)
    print(
        json.dumps(
            dict(
                rows=len(rows),
                selectivity=1.0,
                python=sys.version.split()[0],
                reference_peak_bytes=peak(rows, False),
                fused_peak_bytes=peak(rows, True),
            ),
            indent=2,
        )
    )
