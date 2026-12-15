# ACTP stability criteria

A green run qualifies a beta for further testing. A stable release needs both tables below to pass on the same candidate. Missing evidence means HOLD. A retry does not erase an unexplained failure. Record the commit, wheel SHA-256, runner, seed and failed step. Repeat qualification when code, packaging or dependencies change.

## Automated checks

| Check | Required result |
|---|---|
| Linux regression | All tests pass on Python 3.10 through 3.13 with Hermes enabled, including Unix sockets, SQLite restart, approval races, interrupted transactions and policy reload. No unexpected skips. |
| Windows | Both stdio tests pass. This covers pipes and timeouts only. |
| Clean wheel | Install the candidate in an empty Python 3.12 venv with no index, run pip check and the CLI scenario below. |
| Execution | 16/16 core cases and every security probe passes, with at least 155 probes. No change to thresholds to clear a failure. |
| Concurrency | Seeds 20261213, 20261214 and 20261215 each run at least 100,020 operations with zero failures and one winning approval. |
| Extraction and discovery | All 25 extraction documents, 5 conflicts, 18 restricted tools and 12 benign tools classified correctly. VM branch, termination and fuel checks pass. These are fixed local fixtures. |
| Companion | Z3 obligations, pinned Rust tests and shared conformance vectors all pass. |

Run from the candidate checkout in a fresh Python 3.12 environment. Use an empty wheel directory.

```sh
python -m pip wheel --no-deps --wheel-dir dist .
python -m venv .venv-gate
. .venv-gate/bin/activate
python -m pip install --no-index dist/*.whl
python -m pip check
python -I verification/stability_gate.py
```

The CLI test executes the installed wheel from a temporary home. It creates a token, binds a separate local stdio peer, checks native output withholding over HTTP, requests approval, kills and restarts the gateway, checks mode isolation, counts one approved write, rejects replay, revokes the token and checks the durable journal after a second restart. The other benchmarks import the checkout. The peer is deterministic and local.

## Stable release decision

| Evidence to attach to the candidate | Pass condition |
|---|---|
| Reliability | Three consecutive full CI runs on the same SHA. Investigate every timeout, flaky check or unexpected skip. |
| Interoperability | Independent MCP client and server implementations exercise HTTP and stdio, including discovery, approved write, error handling and session restart. Record versions and counts. |
| Crash and load | Run 60 minutes at 20 concurrent clients. Stop the gateway before dispatch, during a write and after acknowledgement. Compare upstream receipts with the registry. Zero unauthorized or duplicate writes, no silent success, no unreconciled unknowns, no stuck reservations after recovery. |
| Resource and performance | After warmup, compare repeated identical workloads on the same runner. No growing file descriptor or spill-file count after cleanup. Median of three p95 latencies within 15% of the previous accepted baseline per transport. Capture a baseline first if missing. |
| Review | No unresolved critical or high defects, data loss, authorization regression or unreviewed dependency advisory. Document accepted lower risks, migrations and rollback before approval. |

## Dependency decisions

- Python 3.11+ uses the standard library for normal operation. Keep tomli on 3.10 for TOML parity. Setuptools and packaging are build requirements. NumPy belongs to discovery-scale benchmarks. Z3 and the MCP SDK are verification tools.
- Keep PyYAML optional for merging existing Hermes configurations. Test both the base wheel and the Hermes extra. A missing parser must leave existing configuration intact.
- Always use the internal bounded Thompson NFA. An ambient re2 installation previously changed the dialect. Keep Unicode character classes and ACTP state limits deterministic.
- Retain the documented schema subset. Compare against jsonschema in a separate test environment before widening it. A replacement must preserve unsupported-keyword rejection, numeric equality and bounded patterns.
- Retain HTTP and SQLite for this beta. Evaluate h11 against framing fixtures if HTTP parsing changes. Changing the HTTP parser would still require ACTP checks for origins, sessions, budgets and dispatch outcome. Use SQLite transactions for snapshots and approval claims.
- pip check verifies dependency compatibility only. Review resolved artifacts and vulnerability advisories separately before release.

## Upgrade notes

State documents are limited to 8 MiB each. Verify sizes before upgrading. A colon in either a principal or a session handle now selects a disjoint persistent session key. Recreate affected handles and review outstanding approvals before resubmitting. Other session IDs are unchanged. Sync reviewed tool definitions to refresh inferred risk. Full discovery omits nonprintable, empty and overlong untrusted field names while validation retains the original schema. Unsupported schema constraints fail registration.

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

## Historical benchmark reproduction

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
