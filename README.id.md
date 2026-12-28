# ACTP untuk MoonBit

Branch ini mempertahankan sumber Python untuk perbandingan. Implementasi MoonBit menghasilkan program native Linux. Gunakan toolchain MoonBit dengan dukungan native dan paket async bawaan.

```sh
git clone --branch actp-MoonBit --single-branch https://github.com/ZanderoDev/ACTP.git
cd ACTP
moon check
moon test
moon build --release
base="$PWD/_build/native/release/build/cmd"
"$base/actp/actp.exe" run 'return logs.query() | filter(level == "ERROR") | count()'
"$base/qualify/qualify.exe" "$base/actp/actp.exe"
```

Contoh pertama menghasilkan nilai 2 jika registry masih kosong. Program kedua menguji gateway lokal, otorisasi, koneksi MCP, dan kinerja broker tanpa API berbayar.

Gunakan `actp lang set id` untuk menyimpan pilihan bahasa Indonesia. Petunjuk [ekspor sumber MoonBit](README.md#export-just-the-moonbit-project) tersedia untuk membuat ZIP mandiri.

Data tersimpan di `~/.actp-moonbit`. Gunakan direktori privat yang terpisah dari instalasi Python. Format kebijakan, token, dan penyimpanan sesi berubah. Periksa [cakupan migrasi](MIGRATION.md) sebelum mencoba beban kerja lama. [Panduan lengkap](README.md) menjelaskan konfigurasi dan persetujuan.
