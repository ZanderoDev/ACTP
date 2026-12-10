# Laporan Audit Keamanan & Benchmark Empiris ACTP

Seluruh angka dalam laporan ini berasal langsung dari eksekusi `python3 -W error::SyntaxWarning benchmarks/run_all.py` dan tersimpan mentah di folder `results/`.

## 1. Hasil Probe Keamanan Adversarial (98 Vektor)

Sumber data mentah: `results/security_audit_results.json`. Hasil eksekusi: **104/104 vektor teruji diblokir (100,0%)** dan **16/16 uji inti lulus** (Python 3.10+).
*(Catatan: 104/104 berarti seluruh 104 vektor uji dalam suite ini diblokir; ini bukan bukti formal non-interference terhadap seluruh kelas serangan yang belum dimodelkan.)*

| Kategori Serangan | Jumlah Vektor | Diblokir | Cakupan Utama |
|---|---:|---:|---|
| `AST_Sandbox_Escape` | 12 | 12/12 | `while`, `for`, `import`, `__import__`, `eval`, `exec`, `lambda`, *comprehension*, `def`, `class`, `**kwargs` |
| `Template_Traversal` | 4 | 4/4 | `{v.__class__.__mro__}`, `{v.__init__.__globals__}`, `{v[0]}`, `{v:1000000}` |
| `ReDoS_Protection` | 6 | 6/6 | `(a+)+$`, `(a|aa)+$`, `(?=a+)a`, `(a)\1`, `.*.*.*.*x`, `a+a+a+a+b` |
| `Dual_Lattice_IFC` | 8 | 8/8 | `UNTRUSTED -> shell.exec`, `PRIVATE -> web.fetch`, *nested dict*, `count()`, `group_count()`, `join`, `q_extract` |
| `Q_Extract_Entropy` | 3 | 3/3 | Skema *free-text*, $>24$ bit/panggilan, *chaining* $>36$ bit/rencana |
| `Runtime_Schema_Guard` | 2 | 2/2 | Enum & tipe salah lewat indirection variabel |
| `Crypto_Handle_Approval` | 6 | 6/6 | *Replay* lintas sesi, *bit-flip* HMAC 128-bit, TTL kedaluwarsa, *param-swap*, TOCTOU 20 *thread* (`WINS=1`) |
| `Vault_And_DoS` | 3 | 3/3 | *Upstream secret-echo*, `N_max`, *Cartesian join* |
| `Deep_Self_Audit_Probes` | 17 | 17/17 | `?`-ReDoS, AST/template bomb, SQLite tamper, native `branch()` PC-taint, vault dict-key scrub, error-oracle redaction (`S66`), Unicode/homoglyph NFKC (`S67`), section-stratified windowing (`S68`), strict typed ordering (`S69`), per-session CAS SQLite (`S70`), bounded LRU+TTL idempotency (`S71`), static `\w*\w?\w?x` reject (`S72`), & Layer-2 Thompson NFA $O(n)$ proof (`S73`) |
| `Reviewer_Exploit_Probes` | 14 | 14/14 | `(a?){28}a{28}`, `a*a*b`, `\w*\d{16}x`, anggaran karakter regex kumulatif, *terminal readers*, *parallel idempotency*, Saga saat `OBJECT_TOO_LARGE`, batas keras RAM *pinned*, *SQLite restart recovery*, *multi-arg approval*, `q_extract` 12-bit int, `max_rows` pada `return` langsung, `additionalProperties: false`, & AutoGate/MCP HTTP *fail-closed* |
| `External_Audit_Probes` | 10 | 10/10 | Zero-`numpy` pure-Python `ACTPSGIEIndex`, propagasi label argumen pipe (`slice`/`select`/`sort`/`join on=`/`lines`), redaksi saluran error, redaksi `meta.cols`/`meta.keys` objek `UNTRUSTED`, `HANDLER_TIMEOUT` non-blocking, validasi kriptografis `approval_token` di preflight (`side_effects=0`), `AutoGate` `camelCase`/`purge`/`transfer`, validasi output live Q-LLM, isolasi error `compensate()` Saga, & schema validator (`number`/`pattern`/`maxItems`/`bool`-vs-`int`) |
| `Pentest_v010a6_Probes` | 4 | 4/4 | Validasi aritas semua operator pipe di preflight (`side_effects=0`), immutability + verifikasi CID CAS jalur RAM, penolakan null byte (`\x00`) di Python 3.10+, & ketahanan `actp stdio` terhadap JSON non-objek / `{"plan": null}` |
| `Pentest_v010a7_Probes` | 5 | 5/5 | Timeout `MCPStdioAdapter` pada byte parsial tanpa newline (`os.read` + buffer), validasi `id` JSON-RPC di `MCPStatelessHTTPAdapter`, membership ketat `in`/`not in` tanpa false positive `str()`, penolakan `bool` pada enum integer di `q_extract`, & penegakan `plan_timeout_sec` sebagai deadline total lintas handler |
| `Pentest_v010a8_Probes` | 4 | 4/4 | Klasifikasi kata mutasi (`update`/`create`/`modify`/`insert`) & eskalasi `updateUserRole` di AutoGate, reservasi kuota `q_extract` secara atomik sebelum pemanggilan Q-LLM konkuren, timeout `q_extract` mengikuti `plan_timeout_sec`, & blokir injeksi tool baru pasca-discovery di `discover_tools()` |

## 2. Simulated-Baseline Head-to-Head Benchmarks

Sumber data mentah: `results/head_to_head_benchmarks.csv` ($\alpha=0.1, \beta=5.0$, estimator `_TOKEN_RE` dan aproksimasi `~4 chars/token`—bukan tokenizer `cl100k_base` aktual). Baseline MCP, VMP, dan Code Mode disimulasikan oleh `src/baselines.py`.

- **Workload A (100 tool, 4.820 log $\to$ 142 ERROR $\to$ tiket):** ACTP **1.765,3** (`~4c/tok`) vs MCP-Naive `430.855,0` (**244,07×**), MCP-Stateless+Cache `60.968,6` (**34,54×**), VMP `2.181,5` (**-19,1%**), Code Mode `1.756,5` (paritas **+0,5%**).
- **Workload B (Full-Read 3.190 token):** ACTP **5.280,9** (3 giliran) vs VMP `6.038,4` (5 giliran, **-12,5%**) dan Tool-Search `5.313,3` (3 giliran).
- **Workload C (250 tool, 4-hop):** ACTP **1.801,7** (`~4c/tok`) vs MCP-Naive `780.909,0` (**433,43×**), MCP-Stateless+Cache `144.653,2` (**80,29×**), Code Mode `1.752,7` (paritas **+2,8%**).

## 3. Latensi Broker, Ekstensi, & Pilot Live LLM

Sumber data mentah: `results/latency_stress_results.json`, `results/discovery_500_tools.json`, `results/breakthroughs_stress_results.json`, `results/live_llm_benchmark.json`.

- **Latensi Broker (500 rencana, 200 baris/rencana):** p50 = **0.787 ms**, p95 = **0.925 ms**, p99 = **1.213 ms**; pipeline 20.000 baris `filter+join+sort+spillover` (RAM cap 256 KB) = **62.76 ms**.
- **Discovery Katalog Besar:** 500 tool BM25+Trigram Hard Sem R@5 **25,0%** $\to$ Hybrid SVD **50,0%**; 1.000 tool **ACTP-SGIE** Hard Sem R@5 **87,5%**, Lexical R@5 **100,0%**, MRR@5 **0,875**, median **5.77 ms**, 0 MB bobot neural.
- **Ekstensi Keamanan:** `FuelBoundedAlgebraicVM` memblokir kebocoran cabang bersarang & *termination-channel*; `tiered_q_extract` (25 dokumen sintetis) menghemat **97,87%** token & menangkap **5/5** konflik *spoof*; `ACTP-AutoGate` (30 *tool* sintetis) mencapai **18/18 (100%) TPR** & **0/12 (0%) FPR**.
- **Pilot Live LLM & Q-LLM (`nemotron-3.5-super-vl:free`, $n=8, n=6$, 0 CFG):** `ACTP-IR` First-Try Compile & Exact **8/8**; Live Q-LLM `tiered_q_extract` akurasi **6/6**, **0/6** ter-hijack, **-97,4%** token Q-LLM (`23.538 -> 611`).

## 4. Security Considerations & Known Design Boundaries

- **F1 — Semantik anchor `$` ala RE2:** Mesin Thompson NFA `LinearRegexEngine` mencocokkan `$` hanya pada akhir string aktual (bukan sebelum trailing `\n` seperti perilaku default `re` Python). Untuk output subprocess yang berakhir newline, gunakan pola tanpa `$` atau trim trailing newline terlebih dahulu.
- **F2 — Idempotency per scope:** Panggilan tool tulis berulang dengan argumen identik dalam TTL dan `idempotency_scope` yang sama di-dedup secara sengaja. Berikan `idempotency_scope` berbeda apabila dua operasi tulis identik memang dimaksudkan untuk dieksekusi terpisah.
- **F3 — `UNTRUSTED` pada `LOW_WRITE`:** Sesuai model 3-Tier Biba (`UNTRUSTED < SANITIZED_STRUCTURAL < TRUSTED`), hanya tool berlabel `HIGH_SINK` yang mewajibkan integritas `TRUSTED` (atau token approval); tool `LOW_WRITE` tetap dapat menerima argumen `UNTRUSTED` kecuali dibatasi secara eksplisit via `param_max_integrity`.
- **F4 — Vault scrubbing literal:** `BrokerCredentialVault.scrub_value()` melakukan pembersihan substring literal terhadap secret terdaftar; secret yang di-encode ulang oleh tool (base64, hex, pemecahan karakter) berada di luar cakupan scrubber literal.
- **F5 — Timeout tanpa OS hard-kill:** `handler_timeout_sec` segera mengembalikan `HANDLER_TIMEOUT` secara non-blocking (`shutdown(wait=False)`), tetapi *thread* Python yang macet di dalam *handler* tidak dihentikan paksa secara OS-level (*process isolation* dibutuhkan untuk *hard kill*).
- **F6 — Klasifikasi kerahasiaan AutoGate berbasis skema:** `autogate_infer_policy()` mengklasifikasikan `output_readers` dari metadata nama/deskripsi/skema tool (bukan *runtime DLP* pada isi respons). Gunakan argumen `default_readers={"internal_restricted"}` apabila seluruh tool MCP tak teranotasi ingin diperlakukan rahasia secara default.
- `MCPStatelessHTTPAdapter` adalah adaptor JSON-RPC minimal (belum mendukung SSE streaming penuh), dan klaster CAS terdistribusi (Redis/S3) merupakan pekerjaan lanjutan.
