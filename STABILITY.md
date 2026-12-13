# ACTP stability work on 2693c6d

Python SDK 1.2.0 keeps the wire protocol and gateway defaults unchanged. Python's core module still exposes the original public imports. Labels, storage, regex, IR, schemas and transport adapters now live in separate modules.

## Opt-in planning

```python
from actp import ACTPBroker, PlanOptions

options = PlanOptions(strict_types=True, fuse_filter_count=True,
                      max_tool_sites=4, max_pipeline_rows=100_000)
with ACTPBroker(plan_options=options) as broker:
    assert broker.run("return [1,2,3] | filter(x > 1) | count()")["val"] == 2
```

- Strict preflight infers known pipeline input types from literals, assignments, branches and operators. It checks both branch arms. Tool outputs and other unknowns still require runtime validation.
- The tool limit counts syntactic tool call sites, including both branch arms. The runtime row limit charges each pipeline input, both sides of joins, object keys and newline-delimited string records. Budgets reset for each plan. They do not bound total process memory, remote work or CPU time.
- Fusion applies to adjacent list filter and count only. Both plans charge the same logical rows. Strings keep their line semantics. The reference mode remains the default.

## Reproduction

From the Python repository with an active Python 3.12 virtual environment and Rust 1.90 on PATH, use the companion checkout at 2941b7163503b11954bc657f152b532cc96ac888. The shared runner builds a temporary copy of its source.

```sh
python -m pip install .
python benchmarks/test_core_16.py
python -m unittest discover -s tests
cargo test --locked --manifest-path ../ACTP-RS/Cargo.toml
./conformance/run.sh ../ACTP-RS
python -m pip install z3-solver==5.5.0.0 mcp==2.3.0
python verification/prove.py
python benchmarks/bench_matched.py
python benchmarks/bench_filter_memory.py
```

Z3 and MCP are optional test dependencies. The workflow runs regression and proof checks on GitHub when enabled. Local execution passed 16 core tests, 41 Rust tests and 10 shared read-only cases in both Python modes and Rust. Python unittest passed 20 of 21. AF_UNIX creation failed with EPERM on the base revision and after changes. Rerun on a host supporting Unix sockets before release. The initial stability workflow passed on GitHub, including the Unix socket test.

## Interpretation

The matched benchmark uses one MCP stdio server and one upstream request per sample. It checks the integer 36 on every run, warms each arm five times and measures 100 shuffled repetitions per arm. Direct MCP uses the adapter with a Python reduction or a server count. ACTP runs a prewritten plan using the same tools. See results/matched_stdio.json for samples. This measures local execution only, without model latency, tokens or network cost.

| Path | Median ms | p95 ms |
| --- | ---: | ---: |
| Direct MCP with local reduction | 1.662 | 2.176 |
| ACTP with local reduction | 3.390 | 4.387 |
| ACTP with fused reduction | 3.420 | 4.804 |
| Direct MCP with server aggregation | 0.868 | 1.361 |
| ACTP with server aggregation | 1.338 | 1.990 |

Server aggregation was fastest. Fusion did not improve median latency in this run. The isolated filter allocation benchmark in results/filter_memory.json measured 444,808 vs 520 peak traced bytes on 50,000 matching integers. It excludes input allocation, broker storage and transport.

The Z3 script proves eight obligations in a mathematical model of filter/count induction, row accounting and label combination. It assumes the same predicate decisions, represents reader membership pointwise and omits provenance. The regression suite exercises 100 seeded queries and 225 label pairs. Neither the proof nor the ten shared vectors establish full implementation equivalence or end-to-end security.
