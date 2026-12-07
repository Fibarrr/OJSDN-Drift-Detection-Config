# Hasil replay eksperimen

Tanggal: 7 Desember 2026. Semua angka pada dokumen ini berasal dari replay fixture lokal dengan backend `rules`, mode `dry_run`, dan 10 pengulangan per skenario. Replay tidak mengubah router.

File lengkap yang dihasilkan tersimpan di direktori `artifacts/` yang diabaikan Git:

- `artifacts/research-40x10-rules-v2/`
- `artifacts/research-density-replay-v2/{sparse,medium,dense}/`

Perintah untuk membuat ulang fixture dan replay tersedia di [README](../README.md#remediation-dan-eksperimen).

## Dataset 40 skenario

Dataset berisi 8 seed awal dan 32 variasi: 12 perubahan MTU, 6 perubahan alamat interface, 4 perubahan area OSPF, 4 perubahan local-preference BGP, 4 perubahan ACL, dan 2 perubahan operational-only. Seed juga mencakup route, cosmetic, unchanged, dan kasus operasional. Total labelnya 35 skenario configuration drift dan 5 skenario tanpa configuration drift. Dataset ini dibuat dari fixture pengembangan, bukan data held-out.

Setiap metode menjalankan 40 skenario sebanyak 10 kali (400 run per metode):

| Metode | TP | FP | FN | TN | Precision | Recall | F1 | Akurasi rekomendasi | Error |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `blind_gitops` | 350 | 50 | 0 | 0 | 0.875 | 1.000 | 0.933 | 0.722 | 0 |
| `text_diff` | 350 | 50 | 0 | 0 | 0.875 | 1.000 | 0.933 | 0.722 | 0 |
| `graph_rules` | 350 | 0 | 0 | 50 | 1.000 | 1.000 | 1.000 | 1.000 | 0 |

`graph_rules` menghasilkan laporan yang sama dengan ground truth pada seluruh 400 run, dan akurasi rekomendasinya 100% pada 18 skenario yang memiliki keputusan rekomendasi. Dua baseline menganggap setiap perubahan teks sebagai alasan untuk revert, sehingga semua 5 kasus tanpa drift menjadi false positive di setiap pengulangan. Angka ini hanya mengukur definisi baseline sederhana tersebut.

Waktu komputasi lokal backend rules:

| Pengukuran | Run | Mean (ms) | Median (ms) | P95 (ms) |
| --- | ---: | ---: | ---: | ---: |
| Graph detection | 400 | 0.839 | 0.737 | 1.305 |
| Patch generation | 180 | 3.653 | 2.619 | 16.134 |
| Pipeline total | 180 | 26.397 | 24.978 | 40.239 |

Waktu pipeline hanya tersedia untuk skenario yang memerlukan keputusan. Backend rules tidak mengukur inference Ollama; angka ini bukan latency jaringan atau waktu pemulihan layanan.

## Variasi kepadatan graf

Generator membuat state sintetis untuk enam router dengan 7, 10, dan 15 link. Setiap profil menjalankan 40 skenario × 10 pengulangan untuk tiga metode, atau 1.200 run metode per profil dan 3.600 total. Tidak ada topologi kepadatan ini yang di-deploy ke Containerlab.

| Profil | Link | Graph F1 | Baseline F1 | Graph detection mean / P95 (ms) | Patch generation mean / P95 (ms) | Pipeline rules mean (ms) |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Sparse | 7 | 1.000 | 0.933 | 1.582 / 2.248 | 5.584 / 35.511 | 46.298 |
| Medium | 10 | 1.000 | 0.933 | 1.949 / 2.713 | 6.059 / 40.328 | 51.700 |
| Dense | 15 | 1.000 | 0.933 | 2.483 / 3.429 | 7.222 / 47.250 | 61.245 |

Akurasi yang sama terjadi karena ketiga profil menggunakan mutasi dan label fixture yang sama. Perbedaan waktu hanya menggambarkan replay graf sintetis pada mesin lokal.

## Batas hasil

- Pengulangan menjalankan kembali fixture yang sama; hasil bukan sampel independen atau pengukuran generalisasi.
- `graph_rules` menguji detector deterministik, bukan model SLM. Belum ada hasil akurasi Ollama.
- `blind_gitops` dan `text_diff` memakai aturan sederhana “setiap perbedaan teks → usulkan revert”; hasilnya hanya berlaku untuk pembanding tersebut.
- BGP, ACL, dan route-map sudah dimasukkan ke baseline, parser, detector, konfigurasi FRR, dan fixture simulasi. Konfigurasi keenam router cocok secara statis dengan intent, tetapi BGP/ACL belum dapat dinyatakan aktif dan tervalidasi pada lab hidup.
- Replay tidak mengubah jaringan, jadi tidak menghasilkan ukuran packet loss, waktu patch live, atau pemulihan layanan.
- Smoke injeksi/pemulihan route dengan Ollama belum dijalankan karena server Ollama lokal tidak tersedia dan sesi ini tidak dapat mengakses Docker/WSL.
- Validasi Containerlab, OSPF, ping, dan route drift yang lebih lama tercatat pada 29 Oktober 2026; itu bukan bukti kondisi lab saat ini.
