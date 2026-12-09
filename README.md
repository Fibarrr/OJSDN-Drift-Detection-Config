# Configuration Drift Detection

Prototype penelitian **Out-of-Band Configuration Drift Detection and Intent Resynchronization via Graph Differentials**. Sistem membandingkan intent jaringan dengan state yang dikumpulkan dari router, mendeteksi perubahan semantik, dan membuat rekomendasi keputusan yang dibatasi policy.

## Status terakhir

Pemeriksaan terakhir: 8 Desember 2026. Prototipe CLI, lab enam router, baseline Git, collector, Graph Differential, integrasi Ollama `mistral:7b`, validator, dan usulan patch sudah tersedia. Pengujian yang tercatat:

- **Static route dan MTU:** masing-masing diuji dua kali pada lab nyata dengan model; drift terdeteksi dan baseline dipulihkan. Uji MTU menggunakan probe paket kecil dan belum mengukur dampak paket besar.
- **BGP local preference:** perubahan konfigurasi diuji dan dipulihkan. Pengujian jalur terpisah pada kedua topologi menunjukkan best path berpindah dari `r2` ke `r3`, dengan probe layanan berhasil. Validator meminta review jika bukti pemulihan jalur belum cukup.
- **ACL trafik:** filter ICMP IPv4 `tc flower` diuji pada lab; probe terblokir saat rule aktif dan berhasil kembali setelah reset. Pada topologi kedua, satu dari dua rekomendasi ditahan validator karena referensi evidence tidak lengkap; run tersebut tetap dicatat sebagai tidak konsisten.
- **Pengujian kode:** 92 unit test lulus pada pemeriksaan terakhir. Run awal yang gagal dan hasil ulangan disimpan di `artifacts/`, yang diabaikan Git.
- **Evaluasi keputusan:** replay terpisah pada dua fixture menggunakan Mistral nyata sudah berjalan. Jumlah ini terlalu kecil untuk menyimpulkan akurasi model.

Daftar skenario lab dan ground truth tersedia di `research/scenarios/lab-scenarios.json`. Skenario dengan konteks sintetis menandainya sebagai data eksperimen; hasil fixture pengembangan tidak menggantikan pengujian lab.

Untuk menjalankan satu kasus pada lab ring setelah lab dan Ollama siap:

```bash
python -m drift_detection.cli smoke --apply-scenario --scenario research/scenarios/lab-scenarios.json --scenario-id S20 --repetitions 1 --output artifacts/lab-s20
```

Untuk eksperimen penuh pada kedua lab proyek, dengan lima pengulangan per topologi:

```bash
python -m drift_detection.cli lab-batch --apply-scenario --output artifacts/lab-batch
```

Perintah batch menghasilkan manifest, `results.csv`, dan ringkasan. Ini mode usulan: tidak mengukur overwrite layanan atau reconciliation time yang diterapkan. Kasus emergency menggunakan konteks insiden dan approval sintetis; konteks tersebut tidak menjadi bukti keamanan live.

## Isi repository

- `topology/`: topologi Containerlab ring dengan enam router FRRouting.
- `intent/ring-6-baseline.yml`: source of truth interface, alamat IP, MTU, static route, OSPF, BGP, ACL, dan route-map.
- `src/drift_detection/`: collector, normalisasi, graph detector, analisis hubungan, validasi rekomendasi, dan proposal dry-run.
- `research/`: policy, smoke scenario, generator fixture 40 kasus, dan generator profil kepadatan graf.
- `tests/`: unit test dan seed fixture.
- `docs/`: rencana addressing, validasi, dan catatan hasil eksperimen.

## Menyiapkan Python

Python 3.12 atau lebih baru diperlukan.

```powershell
py -3.12 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -e .
.\.venv\Scripts\python.exe -m unittest discover -s tests -v
```

## Menjalankan lab dan mengambil state

Containerlab perlu Docker Engine native di distro Linux/WSL agar bisa mengakses namespace router. Di mesin ini Docker Desktop merespons perintah CLI, tetapi Containerlab gagal mengambil namespace container. Distro `Ubuntu-22.04` sudah memiliki `docker.service`; matikan WSL Integration Docker Desktop untuk distro itu lewat **Docker Desktop → Settings → Resources → WSL Integration**, lalu buka ulang distro dan pastikan `docker version` mengarah ke engine native. Lab Tubes memakai nama `drift-detection-tubes` dan network management `clab-drift-detection-tubes` agar tidak berbenturan dengan stack lama dari folder Project:

```bash
containerlab deploy -t topology/ring-6.clab.yml
containerlab inspect -t topology/ring-6.clab.yml
```

Dari PowerShell, collector memakai Docker CLI di WSL distro `Ubuntu-22.04` secara default. Gunakan `--wsl-distro` atau environment `DRIFT_WSL_DISTRO` bila lab berjalan di distro lain. Kumpulkan state dan bandingkan dengan baseline:

```powershell
.\.venv\Scripts\python.exe -m drift_detection.cli collect --baseline intent/ring-6-baseline.yml --output artifacts/live_state.json
.\.venv\Scripts\python.exe -m drift_detection.cli detect --baseline intent/ring-6-baseline.yml --observed artifacts/live_state.json --format json --output artifacts/drift.json
.\.venv\Scripts\python.exe -m drift_detection.cli analyze --baseline intent/ring-6-baseline.yml --observed artifacts/live_state.json --output artifacts/relationships.json
```

Configuration state dipisah dari operational state; route dinamis OSPF tidak dibandingkan sebagai static-route intent.

Analisis ACL trafik pada interface yang tercantum dalam baseline dapat menggunakan aliran uji JSON:

```bash
python -m drift_detection.cli analyze --baseline intent/ring-6-baseline.yml --observed artifacts/live_state.json --traffic-test-flows research/scenarios/smoke/traffic-test-flows.json
```

Subset ACL trafik saat ini berupa filter ingress Linux `tc flower` untuk ICMP IPv4 dengan source, destination, prioritas, dan aksi drop atau pass. Interface yang dipantau ditetapkan oleh `traffic_acl_interfaces` dalam baseline. Hasil analisis adalah perkiraan konfigurasi; probe diperlukan untuk membuktikan perilaku paket. Sintaks filter lain dilaporkan sebagai tidak didukung.

## Decision dan eksperimen

`recommend` menjalankan pemeriksaan policy dan evidence lalu menghasilkan `decision.json` serta patch usulan. Patch tidak diterapkan otomatis. Ollama memakai server lokal dan model yang tersedia (default `mistral:7b`).

Replay seed fixture:

```powershell
.\.venv\Scripts\python.exe -m drift_detection.cli replay --fixtures tests/fixtures --policy tests/fixtures/policy.yml --repetitions 10 --backend rules --output artifacts/replay-seed
```

Untuk menilai keputusan pada context fixture secara terpisah dari deteksi, gunakan `replay-decisions`. Hasil JSONL dan CSV mencatat keputusan mentah model, hasil validator, label yang tersedia, dan kasus yang dikecualikan:

```bash
python -m drift_detection.cli replay-decisions --fixtures tests/fixtures --policy tests/fixtures/policy.yml --backend ollama --model mistral:7b --output artifacts/decision-replay
```

Context ini bersifat simulasi; label ground truth tidak dikirim ke model. Gunakan `--backend rules` untuk memeriksa alur tanpa inference model.

Bangkitkan fixture pengembangan 40 kasus dan ulangi 10 kali:

```powershell
.\.venv\Scripts\python.exe research/generators/generate_research_fixtures.py --force
.\.venv\Scripts\python.exe -m drift_detection.cli replay --fixtures research/fixtures --policy research/fixtures/policy.yml --repetitions 10 --backend rules --output artifacts/research-40x10-rules-v2
```

Dataset memuat perubahan MTU, alamat interface, OSPF, local-preference BGP, ACL, perubahan operational-only, serta kasus seed/cosmetic. Hasil `rules` adalah pemeriksaan pipeline deterministik, bukan ukuran kualitas model. Kasus dibangkitkan dari fixture development dan bukan data held-out atau perubahan live yang independen.

Replay menandai drift tanpa context keputusan sebagai error dan menghasilkan `REVIEW_REQUIRED`; ringkasan memisahkan jumlah kasus berlabel keputusan dari kasus yang belum memiliki label. Karena itu fixture pengembangan yang context-nya belum lengkap dapat menghasilkan exit code 2 meskipun perbandingan deteksinya cocok.

Untuk mengukur keputusan model lokal, pastikan server Ollama aktif dan model tersedia (`ollama list`), lalu jalankan replay terpisah:

```powershell
.\.venv\Scripts\python.exe -m drift_detection.cli replay --fixtures research/fixtures --policy research/fixtures/policy.yml --repetitions 10 --backend ollama --model mistral:7b --output artifacts/research-40x10-ollama
```

Replay memanggil model untuk drift yang memiliki context keputusan dan untuk kasus kosmetik dengan evidence yang tersedia. Ground truth dipakai untuk penilaian hasil, bukan untuk menentukan input model. Hasilnya tetap simulasi fixture dan tidak mewakili keputusan pada jaringan live.

Untuk replay simulasi pada tiga kepadatan graf enam-router (7, 10, dan 15 link):

```powershell
.\.venv\Scripts\python.exe research/generators/generate_density_fixtures.py
foreach ($density in @('sparse', 'medium', 'dense')) {
  .\.venv\Scripts\python.exe -m drift_detection.cli replay --fixtures "artifacts/research-density-fixtures/$density" --policy "artifacts/research-density-fixtures/$density/policy.yml" --repetitions 10 --backend rules --output "artifacts/research-density-replay-v2/$density"
}
```

Profil sparse, medium, dan dense berisi enam router dengan masing-masing 7, 10, dan 15 link. Ini membandingkan ukuran graf pada replay fixture; generator tidak deploy topologi ke Containerlab. Pilih direktori output baru saat mengulang replay.

`smoke` melakukan injeksi/penghapusan satu route hanya setelah `--apply-scenario` diberikan. Jalankan hanya terhadap lab Tubes yang benar, dalam kondisi bersih. Smoke memeriksa ownership container, baseline, dan konektivitas; `manifest.json` merangkum packet loss sebelum injeksi, saat injeksi, dan setelah pemulihan. Route selalu dibersihkan sebelum model diminta membuat proposal dry-run.

```powershell
.\.venv\Scripts\python.exe -m drift_detection.cli smoke --apply-scenario --repetitions 10 --output artifacts/smoke-ollama-10x
```

Lihat [validasi](docs/validation.md) dan [hasil eksperimen](docs/experiment-results.md) untuk catatan pengujian sebelumnya; status terakhir tercantum di bagian atas README ini.
