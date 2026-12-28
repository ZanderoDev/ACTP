# ACTP untuk MoonBit

[English](README.md) · [Cakupan migrasi](MIGRATION.md) · [Draf protokol](https://datatracker.ietf.org/doc/draft-mufid-actp/)

ACTP menjalankan pemanggilan tool dan pengolahan data dalam satu sesi. Branch eksperimental `actp-MoonBit` menghasilkan CLI native dan pustaka MoonBit. CLI berjalan tanpa Python, Rust, Node.js, atau Wine.

[Implementasi Python](https://github.com/ZanderoDev/ACTP/tree/5e0e02b18a87cf407dfc44e5a68cfbe238f279a4) tersedia di revisi lama. Periksa batas kompatibilitas sebelum memindahkan gateway yang sudah berjalan. Direktori bersama mendukung katalog Python, kapabilitas persisten bertanda tangan, kebijakan TOML dan token v1. Katalog baru memakai antrean persetujuan SQLite. Direktori dengan approvals.json tetap memakai antrean lama. Lihat [matriks pengujian](PARITY.md).

## Instalasi di Debian 13

Pasang dependensi kompilasi dan [toolchain resmi MoonBit](https://www.moonbitlang.com/download). Lewati pemasangan toolchain jika MoonBit Anda sudah menyertakan paket async bawaan. Versi yang diuji adalah `moonc v1.0.0-rc3`. Versi yang terpasang bisa lebih baru.

```sh
sudo apt update
sudo apt install -y git curl ca-certificates build-essential libicu-dev libsqlite3-dev libyaml-dev
curl -fsSL https://cli.moonbitlang.com/install/unix.sh | bash
export PATH="$HOME/.moon/bin:$HOME/.local/bin:$PATH"
moon version --all
```

Gunakan direktori terpisah. Jika Anda sudah mengunduh branch ini, mulai dari `cd ACTP-MoonBit`. Nama `actp-moonbit` menjaga agar perintah `actp` yang sudah terpasang tetap tersedia.

```sh
git clone --depth 1 --single-branch --branch actp-MoonBit https://github.com/ZanderoDev/ACTP.git ACTP-MoonBit
cd ACTP-MoonBit
moon update && moon check && moon test && moon build --release && install -Dm755 _build/native/release/build/cmd/actp/actp.exe "$HOME/.local/bin/actp-moonbit"
actp-moonbit --version
```

MoonBit juga menggunakan akhiran `.exe` pada Linux. Agar perintah tetap tersedia saat membuka terminal Bash baru, tambahkan baris `export PATH` di atas satu kali ke `~/.bashrc`.

## Uji sebuah rencana

Gunakan direktori sementara yang kosong agar demo berjalan terpisah dari tool Anda. Hasilnya harus memuat `"val":2`.

```sh
demo_home=$(mktemp -d)
actp-moonbit --home "$demo_home" run 'return logs.query() | filter(level == "ERROR") | count()'
actp-moonbit lang set id
actp-moonbit --help
```

Pilih `en` atau `id`. Opsi `--lang` mendapat prioritas tertinggi, diikuti variabel `ACTP_LANG` dan pengaturan tersimpan.

## Hubungkan tool MCP

ACTP menyimpan katalog baru di `registry.db`, kapabilitas persisten di `cas.db`, serta catatan token dalam berkas JSON dengan penguncian di `~/.actp-moonbit`. Gunakan `--home DIR` atau `ACTP_HOME` untuk memilih direktori privat. Sesi native bersifat sementara secara bawaan. Atur `cas_mode = "persistent"` pada bagian `[gateway]` di `policies.toml` untuk memulihkan kapabilitas, register, dan anggaran ekstraksi. Cache operasi tulis berlaku selama proses berjalan.

Ganti URL contoh dengan alamat server Anda. Untuk program lokal tepercaya, gunakan `actp-moonbit bind --name notes -- /lokasi/absolut/notes-mcp`. Server lokal berjalan dengan hak akses akun Anda.

```sh
actp-moonbit doctor --init
actp-moonbit bind https://example.org/mcp --name notes
actp-moonbit list
actp-moonbit sync --name notes
```

Hapus koneksi dengan `actp-moonbit unbind notes`. Untuk stdio, atur klien MCP agar menjalankan `actp-moonbit serve --stdio --principal local_dev`. Untuk HTTP, jalankan perintah berikut dan rahasiakan nilai `bearer_token`.

```sh
actp-moonbit tokens create --harness editor --principal local_dev --scopes mcp:native
actp-moonbit serve --port 1400
```

Gunakan `http://127.0.0.1:1400/mcp` untuk `actp.find` dan `actp.run`. Endpoint `/mcp/compat` memerlukan cakupan `mcp:compat`. Kelola kredensial dari terminal lain dengan `actp-moonbit tokens list` dan `actp-moonbit tokens revoke TOKEN_ID`.

## Kebijakan dan persetujuan

Direktori baru menggunakan AutoGate dengan integritas keluaran `UNTRUSTED`. Operasi yang tidak dikenali dan pengiriman eksternal mendapat risiko `HIGH_SINK`. Pilih salah satu berkas kebijakan untuk setiap direktori, yaitu `policies.toml` atau `policy.json` lama dari MoonBit. Periksa permintaan dengan `actp-moonbit approvals list`. Gunakan `actp-moonbit approve ID` atau `actp-moonbit reject ID`. Untuk mengulang permintaan yang disetujui, sertakan `approval_id` dengan identitas, sesi, tool, argumen, serta revisi registry dan kebijakan yang sama.

Tambahkan aturan ini ke `~/.actp-moonbit/policies.toml` setelah memastikan tool hanya membaca data.

```toml
[tools."notes.search"]
risk_level = "READ_ONLY"
allowed_principals = ["local_dev"]
```

Broker mengembalikan referensi untuk hasil eksternal. Jika Anda menerima register `$0`, gunakan dalam sesi yang sama. Ekstraksi menggunakan heuristik sehingga hasil penting perlu diverifikasi secara terpisah.

```text
return q_extract(cap("$0"), schema={"has_error":"bool"})
```

## Verifikasi build

Jalankan dari direktori utama repositori setelah kompilasi rilis. Pengujian lokal mencakup autentikasi HTTP, pencabutan token, stdio, persetujuan, pencarian tool, dan eksekusi rencana tanpa kunci API.

```sh
base="$PWD/_build/native/release/build/cmd"
"$base/qualify/qualify.exe" "$base/actp/actp.exe"
```

## Ekspor proyek MoonBit

Buat ZIP sumber dari commit aktif beserta data pengujian dan kode situs dokumentasi.

```sh
git archive --format=zip --prefix=ACTP-MoonBit/ -o ACTP-MoonBit.zip HEAD -- \
  '*.mbt' '*.mbti' moon.mod moon.pkg '*/moon.mod' '*/moon.pkg' \
  'conformance/*.json' LICENSE NOTICE README.md README.id.md MIGRATION.md
```

Untuk membangun ulang kode browser dari sumber MoonBit di `site/`, jalankan `(cd site && moon build --release)` dan salin `site/_build/js/release/build/actp_site.js` ke `docs/app.js`.

Lisensi Apache-2.0. Lihat [LICENSE](LICENSE) dan [NOTICE](NOTICE).
