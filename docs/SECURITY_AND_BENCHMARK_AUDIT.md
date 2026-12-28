> Historical reference for the Python implementation. For the MoonBit branch, see [migration coverage](https://github.com/ZanderoDev/ACTP/blob/actp-MoonBit/MIGRATION.md).

# Hasil pengujian ACTP

## Ekstraksi live dan keandalan gateway

![Token API untuk enam dokumen dan uji beban gateway terpisah](../assets/actp_benchmark_analysis.png)

| Pengujian | Hasil |
|---|---|
| Pembuatan rencana oleh gpt-6.2-astra | 8/8 tepat pada percobaan pertama |
| Enam dokumen sintetis yang sama | Kedua metode benar 6/6. Dokumen penuh memakai 11.650 token dan ekstraksi bertingkat 765 token, hemat 93,43%. |
| Total waktu panggilan API | Dokumen penuh 36,585 detik dan ekstraksi bertingkat 38,893 detik. Satu kasus selesai secara lokal. |
| Linux lokal, 20 sesi, 60 menit | 72.000 permintaan berhasil, 0 gagal, p95 29,12 ms. Tanpa panggilan model. |
| Regresi dan konkurensi | 245 tes Linux, 16 kasus inti, 155 pemeriksaan keamanan dan 300.060 operasi tanpa kegagalan |

Token mencakup input dan output. Sampel ini membandingkan dua metode ekstraksi pada satu model. Hasilnya tidak mengukur penghematan terhadap MCP atau Code Mode. ACTP belum menjalani audit keamanan produksi independen.

[Token per dokumen](../results/paired_extraction_astra.json) · [Data uji](../results/qualification.json) · [Metode dan batasan](../STABILITY.md) · [XML draf untuk ditinjau](ietf/draft-mufid-actp-04.xml)

## Batas verifikasi

[155 pemeriksaan keamanan](../results/security_audit_results.json) mencakup penolakan input berbahaya serta penerimaan input valid. Pengujian ini dilakukan oleh proyek. Lihat [tiga putaran CI](https://github.com/ZanderoDev/ACTP/actions/runs/49667804281) untuk hasil per platform. Pada simulasi gateway terhenti setelah operasi tulis diterima upstream, status menjadi UNKNOWN. Verifikasi bukti penerimaan sebelum memutuskan untuk mencoba lagi.
