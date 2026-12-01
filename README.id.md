<p align="center">
  <img src="assets/actp_banner.jpg" alt="ACTP — Algebraic Capability Transport Protocol Banner" width="100%" />
</p>

<h1 align="center">ACTP — Algebraic Capability Transport Protocol</h1>

<p align="center">
  <strong>Eksekusi Alat Total-Functional Tanpa Sandbox • Dual-Lattice IFC • Bus Memori Content-Addressed</strong>
</p>

<p align="center">
  <a href="README.md">English</a> | <strong>Bahasa Indonesia</strong>
</p>

<p align="center">
  <img src="https://img.shields.io/badge/Python-3.11%2B%20stdlib-3776AB?logo=python&logoColor=white" alt="Python 3.11+ stdlib" />
  <img src="https://img.shields.io/badge/Core%20Tests-16%2F16%20PASS-2EA043" alt="Core Tests 16/16" />
  <img src="https://img.shields.io/badge/Adversarial%20Security-44%2F44%20BLOCKED-2EA043" alt="Security 44/44" />
  <img src="https://img.shields.io/badge/Broker%20Latency-0.357ms%20p50-1F6FEB" alt="Latency 0.357ms" />
  <img src="https://img.shields.io/badge/License-MIT-blue" alt="MIT License" />
</p>

**ACTP** (*Algebraic Capability Transport Protocol*) adalah lapisan *broker* transport antara LLM agen dan *tools* yang memadukan eksekusi bahasa pipa *total-functional* tanpa *sandbox* (`ACTP-IR`), bus memori *content-addressed* bertanda tangan HMAC (`cap://`), kontrol aliran informasi *Dual-Lattice* ($	ext{Biba Integrity} 	imes 	ext{Decentralized Readers}$), serta adaptor transport ber-*vault* dan kompatibel MCP.

Seluruh angka di repositori ini berasal **100% dari eksekusi lokal yang dapat direproduksi** (`python3 benchmarks/run_all.py`) tanpa angka *baseline* yang di-*hardcode*.

---

## Arsitektur ACTP

<p align="center">
  <img src="assets/actp_architecture.png" alt="ACTP Architecture Diagram" width="100%" />
</p>

Komponen inti di `src/actp_core.py`:
- **Immutable 2-Primitive Kernel (`actp.find`, `actp.run`):** prefiks tetap 284 token (`_TOKEN_RE`) / 137 token (`BPE-Approx`).
- **Total-Functional `ACTP-IR`:** diparsing lewat `ast.parse` tanpa `eval()`/`exec()`, bebas `for`/`while`/`import`, dilengkapi anti-ReDoS (eksponensial & polinomial) serta `safe_template_render()` anti-*attribute traversal*.
- **Content-Addressed Memory Bus (`CASHeap`):** *handle* `cap://<16-cid>.<12-hmac>` dengan deduplikasi otomatis, *RAM LRU $	o$ disk spillover*, dan `threading.RLock()`.
- **Dual-Lattice IFC & `q_extract`:** penegakan integritas per-parameter dan *egress confidentiality*, batas entropi kumulatif `q_extract` (24 bit/panggilan, 36 bit/rencana, 128 bit/sesi), serta token persetujuan sekali pakai *thread-safe*.
- **Universal Transport Plane:** `DirectVaultedDriver` dengan `vault://` + *upstream secret-echo scrubbing*, serta `MCPStdioAdapter` dan `MCPStatelessHTTPAdapter` dengan *SHA-256 rug-pull pinning*.

---

## Ringkasan Hasil Uji Empiris

| Pengujian | Hasil Terukur (`results/`) |
|---|---|
| **Uji Inti Fungsional & Protokol** | **16/16 PASS** (`benchmarks/test_core_16.py`) |
| **Audit Keamanan Adversarial** | **44/44 BLOCKED (100%)** termasuk *template traversal*, ReDoS polinomial, *bypass* skema via variabel, *chaining* entropi `q_extract`, dan *TOCTOU race* 20 *thread* (`WINS=1`) |
| **Head-to-Head Workload A** *(100 tool, 4.820 log, BPE-Approx)* | **1.765,3** (**244,07×** vs MCP-Naive, **34,54×** vs MCP-Stateless+Cache, **19,1%** vs VMP, paritas **+0,5%** vs Code Mode) |
| **Head-to-Head Workload B** *(Full-Read 3.190 tok, BPE-Approx)* | **5.280,9** dalam 3 giliran (**-12,5%** & 2 giliran lebih cepat vs VMP, setara Tool-Search) |
| **Head-to-Head Workload C** *(250 tool, 4-hop nyata, BPE-Approx)* | **1.801,7** (**433,43×** vs MCP-Naive, **80,29×** vs MCP-Stateless+Cache, paritas **+2,8%** vs Code Mode) |
| **Latensi & Spillover** | 500 rencana (200 baris): **p50 0,357 ms**; 20.000 baris `filter+join+sort+spillover` (RAM cap 256 KB): **51,75 ms** |
| **Benchmark LLM & Q-LLM Nyata** *(`nemotron-3.5-super-vl:free`, 0 CFG)* | `ACTP-IR` First-Try Compile & Exact **8/8 (100,0%)**; Live Q-LLM `tiered_q_extract` akurasi **6/6 (100,0%)**, **0,0% ASR**, hemat **97,4%** token Q-LLM (`23.538 -> 611`) |
| **Uji Lanjutan 4 Ekstensi** *(SGIE 1.000 tool, Tiered `q_extract`, AutoGate, PC-Taint VM)* | SGIE-1000 Hard Sem R@5 **87,5%** (5,63 ms, 0 MB neural); Tiered `q_extract` **-98,14%** token & **5/5** konflik *spoof* tertangkap; AutoGate **100% TPR / 0% FPR** (30 tool); PC-taint bersarang & *termination channel* **DIBLOKIR** |
| **Discovery 500 Tool** | Lexical R@5 **100%**; Hard Semantic R@5 **25,0%** (BM25+Trigram) $	o$ **50,0%** (Hybrid SVD, 7,27 ms) |

> **Batasan Jujur Saat Ini:** Evaluasi dengan LLM nyata (*first-try compilation rate*), Q-LLM nyata pada `q_extract`, *dense neural embedding* untuk *discovery* katalog besar, dan backend CAS terdistribusi (Redis/S3) belum diuji dan tercatat eksplisit di `docs/SECURITY_AND_BENCHMARK_AUDIT.md` dan `docs/paper_actp_en.tex`.

---

## Struktur Repositori

```text
ACTP/
├── assets/
│   ├── actp_banner.jpg                  # Banner header repositori
│   └── actp_architecture.png            # Skema arsitektur ACTP
├── docs/
│   ├── paper_actp_en.tex                # Paper ilmiah ACTP berbahasa Inggris (LaTeX)
│   ├── SPEC_ACTP_v1_1.md                # Spesifikasi teknis berbasis implementasi
│   └── SECURITY_AND_BENCHMARK_AUDIT.md  # Laporan audit 44 vektor & benchmark lengkap
├── src/
│   ├── actp_core.py
│   ├── actp_extensions.py                 # PC-tainted VM, ACTP-SGIE, Tiered q_extract, AutoGate                     # Engine inti ACTP (pure Python 3.11+ stdlib)
│   └── baselines.py                     # Simulator baseline nyata (0 angka hardcoded)
├── benchmarks/
│   ├── run_all.py                       # Master runner reproduksibel
│   ├── test_core_16.py
│   ├── bench_security_redteam.py
│   ├── bench_head_to_head.py
│   └── bench_discovery_scale.py
├── results/                             # Bukti mentah JSON & CSV
├── LICENSE
├── README.md                            # README Bahasa Inggris
└── README.id.md                         # README Bahasa Indonesia
```

## Cara Menjalankan Ulang

Prasyarat: Python 3.11+ (`src/actp_core.py` murni *stdlib*; `bench_discovery_scale.py` memerlukan `numpy` untuk pembanding SVD).

```bash
python3 benchmarks/run_all.py
```

## Penulis

- **M.ilham Mufid**
