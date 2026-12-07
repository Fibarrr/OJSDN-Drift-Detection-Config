# Catatan validasi

Pemeriksaan kode dan fixture terakhir: 8 Desember 2026.

| Pemeriksaan | Hasil | Bukti / batas |
| --- | --- | --- |
| Unit test | Lulus | 66 test mencakup parser, kontrak, graph/detector, collector/WSL routing, rekomendasi, replay, fixture kepadatan, serta jalur gagal-aman smoke. |
| Konfigurasi enam router | Cocok secara statis | Parser membaca `frr.conf` r1–r6 dan hasil BGP, ACL, route-map/local-preference, OSPF, serta static route cocok dengan baseline. Ini tidak membuktikan daemon menerima atau menjalankan konfigurasi. |
| Replay 40 skenario | Lulus sebagai simulasi | 40 kasus × 10 pengulangan × 3 metode; nol error. Graph rules memiliki F1 1.0 dan exact-report match 1.0; baseline sederhana menghasilkan false positive. |
| Replay tiga kepadatan graf | Lulus sebagai simulasi | Profil enam router dengan 7, 10, dan 15 link; 3.600 run metode total. Graf sintetis tidak di-deploy ke Containerlab. |
| Containerlab enam router | Pernah lulus pada 29 Oktober 2026 | Catatan lama menyebut Containerlab 0.82 dan r1–r6 berjalan di Ubuntu WSL Docker Engine. Tidak diperiksa ulang pada sesi ini. |
| OSPF dan konektivitas | Pernah lulus pada 29 Oktober 2026 | Catatan lama: dua neighbor `Full` per router; ping r1→r4 dan r3→r6 masing-masing 3/3 reply. Tidak diperiksa ulang pada sesi ini. |
| Baseline detector dan route drift live | Pernah lulus pada 29 Oktober 2026 | Catatan lama: snapshot enam router nol drift, route sementara terdeteksi, lalu route dihapus dan baseline kembali bersih. Tidak diperiksa ulang pada sesi ini. |
| BGP/ACL live | Belum diverifikasi | BGP, ACL, dan route-map telah ditambahkan ke konfigurasi serta detector, tetapi perubahan ini belum di-deploy dan diuji di router hidup. |
| Docker Desktop | Aktif, tetapi tidak cocok untuk deploy Containerlab | Server 29.8.0 merespons. Deploy Tubes gagal dengan `namespace path not available`; enam container lama yang terikat ke repo Project tidak diubah. Resource parsial yang sempat dibuat untuk lab Tubes sudah dibersihkan. |
| Native Docker Engine di Ubuntu-22.04 | Service aktif, endpoint belum terverifikasi | `docker.service` dan Containerlab tersedia, tetapi perintah `docker` masih terhubung ke server Docker Desktop. Collector Windows kini mengarah ke distro ini secara default agar memakai native engine setelah WSL Integration Docker Desktop dimatikan untuk distro tersebut. |
| Ollama smoke dan packet loss | Belum dijalankan | Endpoint Ollama lokal tidak merespons. Belum ada hasil inference SLM, injeksi/pemulihan live, atau packet loss untuk kampanye ini. |

Smoke runner menyimpan probe sebelum injeksi, saat injeksi, dan setelah pemulihan; `manifest.json` merangkum jumlah paket dan packet loss untuk fase yang sempat dijalankan, termasuk jika run berhenti karena error. Belum ada angka jaringan hidup sampai Docker dan lab bisa berjalan.

## Cara mengulang pemeriksaan kode

```powershell
.\.venv\Scripts\python.exe -m unittest discover -s tests -v
```

Perintah replay dan generator fixture ada di [README](../README.md#remediation-dan-eksperimen). Hasil angka dan penjelasan metode ada di [hasil eksperimen](experiment-results.md).

## Batas validasi

- Replay memakai kasus deterministik yang dibangkitkan dari fixture development; pengulangan bukan sampel independen dan bukan dataset held-out.
- Backend `rules` menguji detector dan alur rekomendasi berbasis aturan. Ia tidak menilai kualitas model SLM.
- Generator kepadatan hanya mengubah graf fixture. Ia tidak mengubah atau mengukur jaringan Containerlab.
- Konfigurasi BGP/ACL saat ini baru diperiksa dengan parser statis. Status adjacency BGP, kebijakan rute aktif, dampak ACL, konektivitas, dan packet loss masih memerlukan validasi live.
- Validasi live yang tercatat pada 29 Oktober 2026 tidak membuktikan container masih berjalan sekarang.
- Pada validasi lama, `vtysh` memberi warning tentang `/etc/frr/vtysh.conf` yang tidak tersedia, tetapi perintah yang diuji berhasil.
