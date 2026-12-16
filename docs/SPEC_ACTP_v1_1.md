# Spesifikasi Arsitektur ACTP v1.1-Hardened

> Arsip historis. Untuk implementasi saat ini lihat [panduan gateway](../ACTP.md), [spesifikasi XML](ietf/draft-mufid-actp-04.xml) dan [pengujian](../STABILITY.md).

Dokumen ini hanya mendeskripsikan komponen yang **benar-benar diimplementasikan dan terverifikasi** di `src/actp_core.py`. Klaim pemasaran, proyeksi tanpa uji, dan perbandingan yang tidak diukur secara langsung telah dihapus.

## 1. Tujuan Desain

ACTP (*Algebraic Capability Transport Protocol*) adalah lapisan *broker* antara LLM agen dan *tools* dengan tiga sasaran rekayasa:

1. **Mengurangi beban token data perantara** dengan menyimpan hasil antar-*tool* di luar konteks LLM (*Content-Addressed Out-of-Band Memory Bus*) dan mengeksekusi transformasi data deterministik dalam satu panggilan.
2. **Menghindari *sandbox* eksekusi kode arbitrer** dengan membatasi bahasa rencana (`ACTP-IR`) pada subset *total-functional* tanpa *loop*, rekursi, `import`, `eval`, atau `exec`.
3. **Menegakkan kontrol aliran informasi (*Dual-Lattice IFC*) secara deterministik** pada tingkat *broker* untuk integritas (*Biba*) dan kerahasiaan (*Decentralized Readers*).

## 2. Dua Primitif Kernel (`ACTPBroker.KERNEL_PRIMITIVES`)

Prefiks definisi *tool* bersifat tetap (*append-only*) dan berukuran **284 token** pada `_TOKEN_RE` (**137 token** pada aproksimasi BPE `cl100k`):

1. `actp.find(query, detail="compact", k=5)`:
   - `query="*"` atau `detail="catalog"`: daftar *namespace* dan jumlah *tool*.
   - `detail="compact"`: tanda tangan padat (`ns.fn(req:type,opt?:enum1|enum2)->ret !R|W|H`).
   - `detail="full"`: skema JSON lengkap beserta `risk`, `egress`, dan `schema_hash`.
2. `actp.run(plan, approval_token=None)`:
   - Menjalankan rencana `ACTP-IR` melalui validasi *pre-flight* sebelum satu pun *tool* dipanggil.

## 3. Tata Bahasa Terbatas `ACTP-IR` (`ACTPCompiler`)

Rencana dikompilasi menggunakan `ast.parse` tanpa pernah memanggil `eval()` atau `exec()`.

- **Diizinkan:** ikatan variabel tunggal (`x = expr`), `return expr` pada baris terakhir, panggilan `ns.tool(k=v)` dengan argumen bernama, *builtin* (`cap`, `q_extract`, `template`), dan operator pipa `|` (`filter`, `select`, `sort`, `group_count`, `join`, `slice`, `lines`, `count`).
- **Ditolak secara statis:** `for`, `while`, `import`, `def`, `class`, `lambda`, *comprehension*, `__dunder__`, `**kwargs` unpacking, rencana $>32$ langkah atau $>16\text{ KB}$, serta pola regex berbahaya (*nested quantifier*, *quantified alternation*, *backreference*, *lookaround*, atau $>2$ *unbounded quantifier*).
- **Interpolasi aman (`safe_template_render`):** `template()` menolak `str.format()` Python dan hanya mengizinkan placeholder `{identifier}` sederhana sehingga akses atribut/indeks (`{v.__class__}`, `{v[0]}`) diblokir.

## 4. Content-Addressed Memory Bus (`CASHeap`)

Setiap objek beserta label keamanannya disimpan dengan alamat:

- `cid = SHA-256(canonical_json(value) || "||" || canonical_label)[:16]`
- `tag = HMAC-SHA256(session_secret, session_id + ":" + cid)[:32]` (128-bit HMAC tag)
- `handle = cap://<cid>.<tag>`

Sifat yang terimplementasi:
- **Deduplikasi otomatis** untuk pasangan `(payload, label)` yang identik.
- **Anti-pemalsuan & isolasi sesi** menggunakan `hmac.compare_digest`.
- **Two-tier spillover (RAM LRU $\to$ disk `tempfile`)** dan penolakan `OBJECT_TOO_LARGE` sebelum alokasi jika melebihi `max_disk_bytes`.
- **Thread-safe** melalui `threading.RLock()` dan snapshot `handles()`.

## 5. Dual-Lattice IFC & Isolasi `q_extract`

Setiap nilai membawa `CapabilityLabel(integrity, readers, provenance)`:

- **Integritas:** `TRUSTED(0) < ENDORSED(1) < UNTRUSTED(2)` dengan penggabungan $\max$.
- **Kerahasiaan:** himpunan `readers` (`{"*"}` untuk publik, atau himpunan *principal* terbatas) dengan penggabungan irisan ($\cap$).
- **Penegakan Egress:** setiap *tool* mendeklarasikan `egress_principal`; argumen yang tidak mengizinkan *principal* tersebut diblokir dengan `IFC_CONFIDENTIALITY_BLOCK`.
- **Penegakan Integritas:** parameter dapat menetapkan `param_max_integrity`; *tool* `HIGH_SINK` secara bawaan mensyaratkan `TRUSTED`.
- **Operator `q_extract(handle, schema={...})`:**
  - Hanya mengizinkan domain terbatas (*enum* 1–64 nilai, `bool`, `int`); *free-text* ditolak (`UNSAFE_Q_SCHEMA`).
  - Dibatasi anggaran entropi keras: maks **24 bit/panggilan**, **36 bit/rencana**, dan **128 bit/sesi** (`Q_ENTROPY_BUDGET_EXCEEDED`).
  - Menurunkan integritas maksimal ke `ENDORSED(1)` sambil **mempertahankan `readers` asli** dan menjaga `control_plane_taint` tetap `TRUSTED`.
- **Single-Use Approval Token:** terikat HMAC pada `(tool_name, canonical_args)` dengan TTL dan dikonsumsi secara atomik di bawah `threading.RLock()`.

## 6. Validasi Skema, Idempotensi, Saga, & Transport

- **Validasi Skema Statis + Runtime (`validate_arg_against_schema`):** memeriksa argumen wajib, tipe, dan `enum` baik untuk literal pada *pre-flight* maupun untuk nilai dari variabel saat *runtime*.
- **Merkle Idempotency & Saga:** langkah *write* dicatat dengan kunci `SHA-256(session_id | tool | input_cids)` untuk mencegah duplikasi saat *retry*; kegagalan fatal dengan `rollback_on_error=True` memanggil `compensate()` dalam urutan terbalik.
- **Transport Plane:**
  - `DirectVaultedDriver` + `BrokerCredentialVault`: menyuntikkan rahasia `vault://` hanya di batas transport dan menyaring (*scrub*) respons *upstream* bila rahasia terpantul balik.
  - `MCPStdioAdapter` (JSON-RPC 2.0 `stdio`) & `MCPStatelessHTTPAdapter` (HTTP POST dengan `_meta.stateless=True`): keduanya memverifikasi pin `SHA-256` skema untuk mendeteksi mutasi skema tengah sesi (`SECURITY_RUG_PULL_DETECTED`).
- **Adaptive Inline/Reference Router:** *edge* perantara tetap `cap://`; ekspresi terminal `TRUSTED` berukuran $\le$ `inline_cap_tokens` dikembalikan langsung *inline*, sedangkan nilai `UNTRUSTED` atau di atas batas dikembalikan sebagai *fingerprint* `ref`.
