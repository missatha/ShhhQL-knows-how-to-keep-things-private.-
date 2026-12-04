#!/usr/bin/env bash
# Reproduksi seluruh hasil. Prasyarat: Python 3.11+, openssl; pip install -r requirements.txt
# Letakkan dump sintetis di data/anggota_dummy.sql (tidak disertakan dalam lampiran).
set -euo pipefail
python3 parse.py data/anggota_dummy.sql          # SQL -> df.pkl
python3 detect.py                                # bukti deteksi per kolom (evidence.json)
python3 migrasi.py                               # bangun basis terproteksi + keyring (KEK acak di out/KEK.b64: HANYA untuk lab)
python3 uji_roundtrip.py                         # kebenaran fungsi: 29 kolom x 734 baris
python3 simulasi_bocor.py                        # simulasi kebocoran S0-S5
python3 uji_api.py                               # 32 uji keamanan API/frontend/audit
python3 uji_operasi.py                           # 17 uji backup/rotasi/pemulihan/TLS/paparan sekunder
python3 build_bench.py 50000                     # dataset sintetis 50.000 baris
rm -f bench/hasil_mentah.jsonl
for r in 1 2 3 4 5; do python3 bench.py before $r; python3 bench.py after $r; done
python3 analisis_bench.py                        # evaluasi terhadap targets.json (ditetapkan sebelum uji; lihat targets.sha256)
python3 bench_tls.py                             # biaya TLS
