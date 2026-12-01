<p align="center">
  <img src="assets/actp_banner.jpg" alt="ACTP — Algebraic Capability Transport Protocol Banner" width="100%" />
</p>

<h1 align="center">ACTP — Algebraic Capability Transport Protocol</h1>

<p align="center">
  <strong>Sandbox-Free Total-Functional Tool Execution • Dual-Lattice IFC • Content-Addressed Memory Bus</strong>
</p>

<p align="center">
  <strong>English</strong> | <a href="README.id.md">Bahasa Indonesia</a>
</p>

<p align="center">
  <img src="https://img.shields.io/badge/Python-3.11%2B%20stdlib-3776AB?logo=python&logoColor=white" alt="Python 3.11+ stdlib" />
  <img src="https://img.shields.io/badge/Core%20Tests-16%2F16%20PASS-2EA043" alt="Core Tests 16/16" />
  <img src="https://img.shields.io/badge/Adversarial%20Security-44%2F44%20BLOCKED-2EA043" alt="Security 44/44" />
  <img src="https://img.shields.io/badge/Broker%20Latency-0.357ms%20p50-1F6FEB" alt="Latency 0.357ms" />
  <img src="https://img.shields.io/badge/License-MIT-blue" alt="MIT License" />
</p>

**ACTP** (*Algebraic Capability Transport Protocol*) is a brokered transport layer between LLM agents and external tools that combines sandbox-free total-functional pipe execution (`ACTP-IR`), an HMAC-authenticated content-addressed memory bus (`cap://`), Dual-Lattice Information Flow Control ($	ext{Biba Integrity} 	imes 	ext{Decentralized Readers}$), and vaulted, MCP-compatible transport adapters.

All metrics in this repository are **100% locally reproducible** (`python3 benchmarks/run_all.py`) with zero hardcoded baseline costs.

---

## ACTP Architecture

<p align="center">
  <img src="assets/actp_architecture.png" alt="ACTP Architecture Diagram" width="100%" />
</p>

Core components in `src/actp_core.py`:
- **Immutable 2-Primitive Kernel (`actp.find`, `actp.run`):** fixed append-only prefix measuring 284 tokens (`_TOKEN_RE`) / 137 tokens (`BPE-Approx`).
- **Total-Functional `ACTP-IR`:** parsed via `ast.parse` with zero `eval()`/`exec()`, forbidding `for`/`while`/`import`, enforced with exponential & polynomial anti-ReDoS checks and `safe_template_render()` against attribute traversal.
- **Content-Addressed Memory Bus (`CASHeap`):** unforgeable `cap://<16-cid>.<12-hmac>` handles with automatic deduplication, RAM LRU $	o$ disk spillover, and `threading.RLock()` safety.
- **Dual-Lattice IFC & `q_extract`:** per-parameter integrity and egress confidentiality enforcement, hard cumulative `q_extract` entropy budgets (24 bits/call, 36 bits/plan, 128 bits/session), and thread-safe single-use approval tokens.
- **Universal Transport Plane:** `DirectVaultedDriver` with `vault://` injection + upstream secret-echo scrubbing, plus `MCPStdioAdapter` and `MCPStatelessHTTPAdapter` with SHA-256 rug-pull schema pinning.

---

## Empirical Benchmark Summary

| Evaluation | Measured Result (`results/`) |
|---|---|
| **Core Functional & Protocol Tests** | **16/16 PASS** (`benchmarks/test_core_16.py`) |
| **Adversarial Security Audit** | **44/44 BLOCKED (100%)** including template traversal, polynomial ReDoS, variable-indirection schema bypass, `q_extract` entropy chaining, and a 20-thread TOCTOU race (`WINS=1`) |
| **Head-to-Head Workload A** *(100 tools, 4,820 logs, BPE-Approx)* | **1,765.3** (**244.07×** vs MCP-Naive, **34.54×** vs MCP-Stateless+Cache, **19.1%** vs VMP, **+0.5%** parity vs Code Mode) |
| **Head-to-Head Workload B** *(Full-Read 3,190 tok, BPE-Approx)* | **5,280.9** in 3 turns (**-12.5%** & 2 fewer turns vs VMP, matching Tool-Search) |
| **Head-to-Head Workload C** *(250 tools, 4-hop real, BPE-Approx)* | **1,801.7** (**433.43×** vs MCP-Naive, **80.29×** vs MCP-Stateless+Cache, **+2.8%** parity vs Code Mode) |
| **Latency & Spillover** | 500 plans (200 rows): **p50 0.357 ms**; 20,000-row `filter+join+sort+spillover` (256 KB RAM cap): **51.75 ms** |
| **Live LLM & Q-LLM Benchmark** *(`nemotron-3.5-super-vl:free`, 0 CFG)* | `ACTP-IR` First-Try Compile & Exact **8/8 (100.0%)**; Live Q-LLM `tiered_q_extract` **6/6 (100.0%)** accuracy, **0.0% ASR**, **-97.4%** Q-LLM tokens (`23,538 -> 611`) |
| **Next-Gen Extensions Stress** *(1,000-tool SGIE, Tiered `q_extract`, AutoGate, PC-Taint VM)* | SGIE-1000 Hard Sem R@5 **87.5%** (5.63 ms, 0 MB neural); Tiered `q_extract` **-98.14%** tokens & **5/5** spoof conflicts caught; AutoGate **100% TPR / 0% FPR** (30 tools); Nested & Termination-Channel PC-taint **BLOCKED** |
| **500-Tool Discovery** | Lexical R@5 **100%**; Hard Semantic R@5 **25.0%** (BM25+Trigram) $	o$ **50.0%** (Hybrid SVD, 7.27 ms) |

> **Current Limitations:** Live LLM compilation rate, live Q-LLM evaluation on `q_extract`, dense neural embeddings for large-scale semantic retrieval, and distributed multi-node CAS storage (Redis/S3) are not yet benchmarked and are documented transparently in `docs/SECURITY_AND_BENCHMARK_AUDIT.md` and `docs/paper_actp_en.tex`.

---

## Repository Structure

```text
ACTP/
├── assets/
│   ├── actp_banner.jpg                  # Repository hero banner
│   └── actp_architecture.png            # ACTP architecture schematic
├── docs/
│   ├── paper_actp_en.tex                # Publication-ready English LaTeX paper
│   ├── SPEC_ACTP_v1_1.md                # Implementation-grounded technical spec
│   └── SECURITY_AND_BENCHMARK_AUDIT.md  # Full 44-vector security & benchmark audit
├── src/
│   ├── actp_core.py
│   ├── actp_extensions.py                 # PC-tainted VM, ACTP-SGIE, Tiered q_extract, AutoGate                     # Core ACTP engine (pure Python 3.11+ stdlib)
│   └── baselines.py                     # Executable baseline simulators (0 hardcoded costs)
├── benchmarks/
│   ├── run_all.py                       # Reproducible master benchmark runner
│   ├── test_core_16.py
│   ├── bench_security_redteam.py
│   ├── bench_head_to_head.py
│   └── bench_discovery_scale.py
├── results/                             # Raw JSON & CSV benchmark evidence
├── LICENSE
├── README.md                            # English README
└── README.id.md                         # Indonesian README
```

## Reproducing All Benchmarks

Requirements: Python 3.11+ (`src/actp_core.py` uses pure stdlib; `bench_discovery_scale.py` uses `numpy` for the SVD baseline).

```bash
python3 benchmarks/run_all.py
```

## Author

- **M.ilham Mufid**
