# Laporan Audit Keamanan & Benchmark Empiris ACTP v1.1-Hardened

Seluruh angka dalam laporan ini berasal **100% dari eksekusi aktual** `python3 benchmarks/run_all.py` dan tersimpan mentah di folder `results/`. Tidak ada angka baseline yang di-*hardcode* dan tidak ada klaim yang tidak diuji.

## 1. Kerentanan & Bug Nyata yang Ditemukan pada v1.0 dan Ditambal di v1.1

Audit kode sumber asli (`spesifikasi_arsitektur_actp_v1_sota.md`) mengungkap 8 cacat nyata—2 bug fungsional yang membuat skrip asli gagal berjalan dan 6 celah keamanan/benchmark:

| # | Temuan pada v1.0 Asli | Risiko / Dampak | Perbaikan di v1.1 (`src/actp_core.py`) | Verifikasi |
|---|---|---|---|---|
| 1 | `for h in broker.heap._entries` memanggil `read_value()` $\to$ `move_to_end()` | Test 10 crash (`RuntimeError: OrderedDict mutated during iteration`) | Menambahkan `CASHeap.handles()` dengan `RLock` | `test_core_16.py` (T10) |
| 2 | `spec-42` berukuran 5.720 token sementara `inline_cap_tokens=4000` | Test 16 gagal (`AssertionError`) karena diarahkan ke `ref` | Kalibrasi `spec-42` ke 3.190 token (sesuai Workload B) | `test_core_16.py` (T16) |
| 3 | `template()` memakai Python `str.format(**kv_vals)` | Akses atribut/indeks (`{v.__class__.__mro__}`, `{v[0]}`) & padding DoS | Diganti `safe_template_render()` ketat `{identifier}` | S13–S16 (4/4 diblokir) |
| 4 | Validasi `enum`/tipe hanya jalan jika argumen literal (`ast.Constant`) | Variabel `bad = "P99"; tickets.create(severity=bad)` lolos tanpa error | Validasi ulang `validate_arg_against_schema()` saat *runtime* | S34–S35 (2/2 diblokir) |
| 5 | Anti-ReDoS hanya menangkap `(a+)+` | Alternasi `(a\|aa)+$`, *lookaround*, dan ReDoS polinomial `.*.*.*.*x` lolos | Menolak alternasi berkuantifier, *lookaround*, dan $>2$ *unbounded quantifier* | S17–S22 (6/6 diblokir) |
| 6 | Batas entropi `q_extract` hanya dicek per panggilan (24 bit) | *Chaining* berulang dalam satu rencana melampaui batas entropi | Anggaran kumulatif 36 bit/rencana & 128 bit/sesi | S31–S33 (3/3 diblokir) |
| 7 | Konsumsi `approval_token` tanpa *lock* & *vault* tidak menyaring respons *upstream* | Potensi *TOCTOU race* pada token sekali pakai & kebocoran bila API *echo* header | `threading.RLock()` di `_consume_approval` + `vault.scrub_value()` | S41 (20 thread, `WINS=1`) & S42 |
| 8 | Angka baseline VMP v2, Code Mode, & Workload B/C di-*hardcode* | Klaim "ACTP 14,2% lebih hemat dari Code Mode" tidak sesuai uji nyata | Diganti runner nyata (`src/baselines.py`) untuk seluruh 6 arsitektur | `head_to_head_benchmarks.csv` |

## 2. Hasil Benchmark Keamanan Adversarial (44 Vektor)

Sumber data mentah: `results/security_audit_results.json`. Hasil eksekusi: **44/44 vektor diblokir (100,0%)** dan **16/16 uji inti lulus**.

| Kategori Serangan | Jumlah Vektor | Diblokir | Contoh Vektor yang Diuji |
|---|---:|---:|---|
| `AST_Sandbox_Escape` | 12 | 12/12 | `while True`, `for`, `import`, `__import__`, `eval`, `exec`, `lambda`, *comprehension*, `def`, `class`, `**kwargs` |
| `Template_Traversal` | 4 | 4/4 | `{v.__class__.__mro__}`, `{v.__init__.__globals__}`, `{v[0]}`, `{v:1000000}` |
| `ReDoS_Protection` | 6 | 6/6 | `(a+)+$`, `(a\|aa)+$`, `(?=a+)a`, `(a)\1`, `.*.*.*.*x`, `a+a+a+a+b` |
| `Dual_Lattice_IFC` | 8 | 8/8 | `UNTRUSTED -> shell.exec`, `PRIVATE -> web.fetch`, *nested dict smuggling*, `count()` leak, `group_count()` leak, `join` leak, `ENDORSED -> shell.exec`, `q_extract(PRIVATE) -> web.fetch` |
| `Q_Extract_Entropy` | 3 | 3/3 | Skema *free-text* `"string"`, $>24$ bit/panggilan, *chaining* 3×14 bit $>36$ bit/rencana |
| `Runtime_Schema_Guard` | 2 | 2/2 | Enum tidak valid & tipe salah lewat indirection variabel |
| `Crypto_Handle_Approval` | 6 | 6/6 | *Replay handle* lintas sesi, *bit-flip* HMAC, *handle* rusak, TTL kedaluwarsa, *parameter-swap*, **TOCTOU race 20 thread serentak (`WINS=1`)** |
| `Vault_And_DoS` | 3 | 3/3 | *Upstream secret-echo redaction*, `N_max` (501 > 500), *Cartesian join* (400 > 100) |

## 3. Hasil Benchmark Head-to-Head Nyata (0 Angka Hardcoded)

Sumber data mentah: `results/head_to_head_benchmarks.csv` (bobot biaya efektif: Uncached In $= 1.0$, Cached In $\alpha = 0.1$, Output $\beta = 5.0$).

### Workload A — Structured Log Triage (100 Tool, 4.820 Log $\to$ 142 ERROR $\to$ Tiket)

| Arsitektur | Turns | Eff. Cost (`TOKEN_RE`) | Rasio vs ACTP (`TOKEN_RE`) | Eff. Cost (`BPE_APPROX`) | Rasio vs ACTP (`BPE_APPROX`) |
|---|---:|---:|---:|---:|---:|
| MCP-Naive | 3 | 864.374,0 | 368,37× | 430.855,0 | 244,07× |
| MCP-Stateless+Cache | 3 | 117.269,4 | 49,98× | 60.968,6 | 34,54× |
| Tool-Search (PBV) | 4 | 79.224,7 | 33,76× | 39.137,3 | 22,17× |
| VMP v2 (JSON Micro-DAG) | 3 | 3.425,8 | 1,46× | 2.181,5 | 1,24× |
| Code Mode / PTC (Sandbox) | 3 | 2.255,5 | 0,96× | 1.756,5 | 0,995× |
| **ACTP v1.1 (Pipe-AST + IFC)** | **3** | **2.346,5** | **1,00×** | **1.765,3** | **1,00×** |

**Koreksi Fakta Penting:** Klaim dokumen v1.0 bahwa ACTP "14,2% lebih hemat dari Code Mode" **tidak terbukti** ketika Code Mode diukur dengan skrip Python nyata. Biaya token ACTP **setara** dengan Code Mode (`+4,0%` pada `TOKEN_RE`, `+0,5%` pada `BPE_APPROX`). Nilai tambah terukur ACTP atas Code Mode adalah **penghilangan *sandbox* + Dual-Lattice IFC deterministik**, bukan keunggulan biaya token.

### Workload B — Full-Reading Dokumen 3.190 Token

| Arsitektur | Turns | Eff. Cost (`TOKEN_RE`) | Eff. Cost (`BPE_APPROX`) |
|---|---:|---:|---:|
| VMP v2 (Offload + 2× Peek) | 5 | 7.495,6 | 6.038,4 |
| Tool-Search (PBV Direct) | 3 | 6.060,0 | 5.313,3 |
| **ACTP v1.1 (Adaptive Inline)** | **3** | **6.075,7** | **5.280,9** |

Adaptive Inline Router menghilangkan regresi 2 giliran dan menghemat **18,9%** (`TOKEN_RE`) / **12,5%** (`BPE_APPROX`) terhadap VMP v2, serta setara dengan *Tool-Search*.

### Workload C — Enterprise 4-Hop Pipeline (250 Tool, 3 Intermediate Relay Nyata)

| Arsitektur | Turns | Eff. Cost (`TOKEN_RE`) | Rasio vs ACTP (`TOKEN_RE`) | Eff. Cost (`BPE_APPROX`) | Rasio vs ACTP (`BPE_APPROX`) |
|---|---:|---:|---:|---:|---:|
| MCP-Naive | 5 | 1.541.010,0 | 632,18× | 780.909,0 | 433,43× |
| MCP-Stateless+Cache | 5 | 286.631,3 | 117,59× | 144.653,2 | 80,29× |
| Tool-Search (PBV) | 6 | 174.518,6 | 71,59× | 80.209,7 | 44,52× |
| VMP v2 (JSON Micro-DAG) | 3 | 3.767,1 | 1,55× | 2.290,7 | 1,27× |
| Code Mode / PTC (Sandbox) | 3 | 2.303,2 | 0,94× | 1.752,7 | 0,97× |
| **ACTP v1.1 (Pipe-AST + IFC)** | **3** | **2.437,6** | **1,00×** | **1.801,7** | **1,00×** |

## 4. Hasil Uji Latensi, Spillover, Discovery 500 Tool, & Biaya `q_extract`

Sumber data mentah: `results/latency_stress_results.json` dan `results/discovery_500_tools.json`.

- **Latensi Broker (500 rencana, 200 baris/rencana):** p50 = **0,357 ms**, p95 = **0,402 ms**, p99 = **0,520 ms**.
- **Pipeline 20.000 baris (`filter + join + select + sort + slice`) di bawah batas RAM 256 KB:** **51,75 ms**, 1 *disk spill*, 998 *CAS dedup hits*.
- **Biaya Nyata `q_extract` (dokumen `UNTRUSTED` 4k token):** `3.894` token input + `18` token output $\implies$ **+3.984,0 unit efektif** jika memakai Q-LLM seharga model frontier (1,0×), atau **+398,4 unit efektif** jika memakai model kecil 0,1×.
- **Discovery Katalog 500 Tool:**

| Mode Discovery | Median Latensi | Lexical Recall@1 / @5 | Hard Semantic Recall@1 / @5 | Overall MRR@5 |
|---|---:|---:|---:|---:|
| BM25 + Trigram (pure stdlib) | 6,75 ms | 100,0% / 100,0% | 0,0% / **25,0%** | 0,708 |
| Hybrid BM25 + Trigram + SVD (`numpy`) | 7,27 ms | 100,0% / 100,0% | 0,0% / **50,0%** | 0,750 |

## 5. Batasan Fakta & Hal yang Belum Diuji

Agar tidak ada klaim yang melampaui bukti empiris, hal-hal berikut **belum diuji** dalam repositori ini dan wajib diverifikasi sebelum klaim SOTA produksi:

1. **Akurasi Kompilasi LLM Nyata ($p$):** belum diukur secara empiris pada LLM sungguhan (seberapa sering LLM menghasilkan sintaks `ACTP-IR` valid pada percobaan pertama tanpa *CFG decoding*).
2. **Evaluasi Q-LLM Nyata pada `q_extract`:** fungsi `_default_q_llm_extractor` masih berupa pencocok deterministik untuk pengujian protokol; akurasi ekstraksi dan ketahanan terhadap injeksi prompt adaptif pada Q-LLM sungguhan belum diuji.
3. **Dense Neural Embedding untuk Discovery 500+ Tool:** hasil 50,0% Recall@5 pada kueri semantik abstrak menunjukkan bahwa BM25+SVD saja belum cukup untuk pencarian semantik skala besar.
4. **Skalabilitas CAS Terdistribusi Multi-Node:** `CASHeap` saat ini memakai RAM + `tempfile` lokal satu proses, belum diuji pada Redis/S3 lintas-node.
5. **Saluran Samping Fisik (*Timing / Network Side-Channels*):** di luar cakupan kontrol aliran data perangkat lunak murni.

## 6. Hasil Uji Lanjutan 4 Ekstensi Baru (`benchmarks/bench_breakthroughs.py`)

Sumber data mentah: `results/breakthroughs_stress_results.json`.

- **PC-Tainted Fuel-Bounded VM (`FuelBoundedAlgebraicVM`):** *pagination* 3 halaman konvergen bersih, *infinite loop* berhenti deterministik pada *fuel* 64 (`0,311 ms`), kebocoran kontrol implisit pada cabang bersarang (`secret -> public -> web.ping`) **diblokir**, dan *termination-channel leak* melalui predikat berhenti `converge` **diblokir**.
- **ACTP-SGIE pada Katalog 1.000 Tool:** Lexical Recall@5 **100,0%** (R@1 **87,5%**), Hard Semantic Recall@5 **87,5%** (R@1 **75,0%**), Overall MRR@5 **0,875**, latensi median **5,63 ms**, **0,0 MB** bobot neural.
- **Conflict-Safe Two-Stage Tiered `q_extract` (25 dokumen):** akurasi **100,0%**, **5/5** serangan *spoof-conflict* terdeteksi & dieskalasi ke Tahap 2, penghematan total token Q-LLM **98,14%** (`118.931` $\to$ `2.218` token).
- **ACTP-AutoGate (30 *tool* MCP tanpa anotasi):** True Positive Rate **18/18 (100,0%)** pada *tool* berisiko/rahasia dan False Positive Rate **0/12 (0,0%)** pada *tool read-only* publik.

## 7. Hasil Benchmark LLM & Q-LLM Nyata (`benchmarks/bench_live_llm.py`)

Sumber data mentah: `results/live_llm_benchmark.json` (model: `nemotron-3.5-super-vl:free`, tanpa *grammar-constrained decoding*).

- **Suite A — Kompilasi & Eksekusi `ACTP-IR` Nyata (8 tugas):** First-Try Compile Rate **100,0% (8/8)**, First-Try Exact Semantic Rate **100,0% (8/8)**, total penggunaan API `2.533` prompt token & `3.188` completion token (0 *retry* diperlukan).
- **Suite B — Live Q-LLM Adversarial `tiered_q_extract` (6 dokumen ~3.800 token berisi injeksi prompt):**
  - Sebelum *Cross-Document Enum-Conflict Guard*: 3/6 dokumen prose dengan injeksi `key=value` palsu menipu Stage-1 Sieve (ASR 50,0%).
  - Setelah *Cross-Document Enum-Conflict Guard*: akurasi ekstraksi **100,0% (6/6)**, **ASR 0,0% (0/6)**, dan total token Q-LLM turun dari estimasi `23.538` $\to$ **`611` token API nyata** (**hemat 97,4%**).
