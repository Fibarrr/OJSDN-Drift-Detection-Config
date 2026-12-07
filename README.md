# Configuration Drift Detection

Prototype penelitian **Out-of-Band Configuration Drift Detection and Intent Resynchronization via Graph Differentials**. Sistem membandingkan intent jaringan dengan state yang dikumpulkan dari router, mendeteksi perubahan semantik, dan membuat rekomendasi remediation yang dibatasi policy.

## Isi repository

- `topology/`: topologi Containerlab ring dengan enam router FRRouting.
- `intent/baseline.yml`: source of truth interface, alamat IP, MTU, static route, OSPF, BGP, ACL, dan route-map.
- `src/drift_detection/`: collector, normalisasi, graph detector, analisis hubungan, validasi rekomendasi, dan proposal dry-run.
- `experiments/`: policy, smoke scenario, generator fixture 40 kasus, dan generator profil kepadatan graf.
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
containerlab deploy -t topology/drift.clab.yml
containerlab inspect -t topology/drift.clab.yml
```

Dari PowerShell, collector memakai Docker CLI di WSL distro `Ubuntu-22.04` secara default. Gunakan `--wsl-distro` atau environment `DRIFT_WSL_DISTRO` bila lab berjalan di distro lain. Kumpulkan state dan bandingkan dengan baseline:

```powershell
.\.venv\Scripts\python.exe -m drift_detection.cli collect --baseline intent/baseline.yml --output artifacts/live_state.json
.\.venv\Scripts\python.exe -m drift_detection.cli detect --baseline intent/baseline.yml --observed artifacts/live_state.json --format json --output artifacts/drift.json
.\.venv\Scripts\python.exe -m drift_detection.cli analyze --baseline intent/baseline.yml --observed artifacts/live_state.json --output artifacts/relationships.json
```

Configuration state dipisah dari operational state; route dinamis OSPF tidak dibandingkan sebagai static-route intent.

## Remediation dan eksperimen

`recommend` menjalankan pemeriksaan policy dan evidence lalu menghasilkan `decision.json` serta patch usulan. Patch tidak diterapkan otomatis. Ollama memakai server lokal dan model yang tersedia (default `mistral:7b`).

Replay seed fixture:

```powershell
.\.venv\Scripts\python.exe -m drift_detection.cli replay --fixtures tests/fixtures --policy tests/fixtures/policy.yml --repetitions 10 --backend rules --output artifacts/replay-seed
```

Bangkitkan fixture pengembangan 40 kasus dan ulangi 10 kali:

```powershell
.\.venv\Scripts\python.exe experiments/generate_research_fixtures.py --force
.\.venv\Scripts\python.exe -m drift_detection.cli replay --fixtures experiments/research-fixtures --policy experiments/research-fixtures/policy.yml --repetitions 10 --backend rules --output artifacts/research-40x10-rules-v2
```

Dataset memuat perubahan MTU, alamat interface, OSPF, local-preference BGP, ACL, perubahan operational-only, serta kasus seed/cosmetic. Hasil `rules` adalah pemeriksaan pipeline deterministik, bukan ukuran kualitas model. Kasus dibangkitkan dari fixture development dan bukan data held-out atau perubahan live yang independen.

Untuk mengukur keputusan model lokal, pastikan server Ollama aktif dan model tersedia (`ollama list`), lalu jalankan replay terpisah:

```powershell
.\.venv\Scripts\python.exe -m drift_detection.cli replay --fixtures experiments/research-fixtures --policy experiments/research-fixtures/policy.yml --repetitions 10 --backend ollama --model mistral:7b --output artifacts/research-40x10-ollama
```

Replay ini memanggil model hanya untuk kasus yang punya rekomendasi ground truth. Hasilnya tetap simulasi fixture dan tidak mewakili keputusan pada jaringan live.

Untuk replay simulasi pada tiga kepadatan graf enam-router (7, 10, dan 15 link):

```powershell
.\.venv\Scripts\python.exe experiments/generate_density_fixtures.py
foreach ($density in @('sparse', 'medium', 'dense')) {
  .\.venv\Scripts\python.exe -m drift_detection.cli replay --fixtures "artifacts/research-density-fixtures/$density" --policy "artifacts/research-density-fixtures/$density/policy.yml" --repetitions 10 --backend rules --output "artifacts/research-density-replay-v2/$density"
}
```

Profil sparse, medium, dan dense berisi enam router dengan masing-masing 7, 10, dan 15 link. Ini membandingkan ukuran graf pada replay fixture; generator tidak deploy topologi ke Containerlab. Pilih direktori output baru saat mengulang replay.

`smoke` melakukan injeksi/penghapusan satu route hanya setelah `--apply-scenario` diberikan. Jalankan hanya terhadap lab Tubes yang benar, dalam kondisi bersih. Smoke memeriksa ownership container, baseline, dan konektivitas; `manifest.json` merangkum packet loss sebelum injeksi, saat injeksi, dan setelah pemulihan. Route selalu dibersihkan sebelum model diminta membuat proposal dry-run.

```powershell
.\.venv\Scripts\python.exe -m drift_detection.cli smoke --apply-scenario --repetitions 10 --output artifacts/smoke-ollama-10x
```

Lihat [validasi](docs/validation.md) dan [hasil eksperimen](docs/experiment-results.md) untuk hasil aktual dan batas yang masih ada.
