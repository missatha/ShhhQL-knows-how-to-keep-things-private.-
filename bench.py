"""Benchmark sebelum (plaintext) vs sesudah (terproteksi).
Pemakaian: python bench.py <before|after> <ulangan>
"""

import os
import sys
import json
import time
import random
import shutil
import sqlite3
import tempfile
import gc
import psutil

from proteksi import *


mode, rep = sys.argv[1], int(sys.argv[2])

if mode not in ("before", "after"):
    raise SystemExit("Mode harus before atau after")

R = random.Random(100 + rep)
N = 50000

os.makedirs("bench", exist_ok=True)
work = tempfile.mkdtemp(dir="bench")

out = []


def pct(values, p):
    values = sorted(values)
    return values[min(len(values) - 1, int(p / 100 * len(values)))]


def rss_mb():
    return psutil.Process(os.getpid()).memory_info().rss / (1024 * 1024)


def run(op, n, fn, args):
    lat = []
    err = 0

    c0 = time.process_time()
    t0 = time.perf_counter()

    for a in args:
        s = time.perf_counter_ns()

        try:
            fn(a)
        except Exception as e:
            err += 1
            print(f"[ERROR] {op}: {type(e).__name__}: {e}")

        lat.append((time.perf_counter_ns() - s) / 1e6)

    wall = time.perf_counter() - t0
    cpu = time.process_time() - c0

    out.append({
        "mode": mode,
        "rep": rep,
        "op": op,
        "n": len(args),
        "p50_ms": pct(lat, 50),
        "p95_ms": pct(lat, 95),
        "p99_ms": pct(lat, 99),
        "max_ms": max(lat) if lat else 0,
        "throughput": len(args) / wall if wall > 0 else 0,
        "errors": err,
        "cpu_s": cpu,
    })


ids = [R.randint(1, N) for _ in range(3000)]


try:

    # =========================================================
    # BEFORE: PLAINTEXT
    # =========================================================

    if mode == "before":

        shutil.copy("bench/plain.db", work + "/plain.db")

        c = sqlite3.connect(work + "/plain.db")
        c.execute("PRAGMA temp_store=MEMORY")

        try:

            emails = [
                c.execute(
                    "SELECT email FROM anggota WHERE id=?",
                    (i,)
                ).fetchone()[0]
                for i in ids
            ]

            cols = ORIG_COLS

            run(
                "O1_baca_lengkap",
                0,
                lambda i: c.execute(
                    "SELECT * FROM anggota WHERE id=?",
                    (i,)
                ).fetchone(),
                ids
            )

            run(
                "O2_baca_minimal",
                0,
                lambda i: c.execute(
                    "SELECT nama FROM anggota WHERE id=?",
                    (i,)
                ).fetchone(),
                ids
            )

            run(
                "O3_cari_email",
                0,
                lambda e: c.execute(
                    "SELECT id FROM anggota WHERE email=?",
                    (e,)
                ).fetchall(),
                emails
            )

            from synth import gen
            import secrets

            new = gen(300, seed=900 + rep)

            def ins(r):
                c.execute(
                    f"INSERT INTO anggota VALUES(NULL,?,"
                    f"{','.join('?' * len(cols))})",
                    [secrets.token_hex(8)] + [r[x] for x in cols]
                )
                c.commit()

            run("O4_insert_commit", 0, ins, new)

            t = time.perf_counter()
            c0 = time.process_time()

            a = c.execute(
                "SELECT pekerjaan_terakhir,count(*) "
                "FROM anggota GROUP BY 1"
            ).fetchall()

            out.append({
                "mode": mode,
                "rep": rep,
                "op": "O5a_agregat_plain",
                "n": 1,
                "p50_ms": (time.perf_counter() - t) * 1e3,
                "cpu_s": time.process_time() - c0,
                "errors": 0,
            })

            t = time.perf_counter()
            c0 = time.process_time()

            a = c.execute(
                "SELECT status_kawin,count(*) "
                "FROM anggota GROUP BY 1"
            ).fetchall()

            out.append({
                "mode": mode,
                "rep": rep,
                "op": "O5b_agregat_status",
                "n": 1,
                "p50_ms": (time.perf_counter() - t) * 1e3,
                "cpu_s": time.process_time() - c0,
                "errors": 0,
            })

        finally:
            c.close()

        out.append({
            "mode": mode,
            "rep": rep,
            "op": "RSS_sebelum_backup_MB",
            "n": 1,
            "nilai": rss_mb(),
            "errors": 0,
        })

        # Backup plaintext
        t = time.perf_counter()

        s = sqlite3.connect("bench/plain.db")
        m = sqlite3.connect(work + "/b.tmp")

        try:
            s.backup(m)
            m.commit()
        finally:
            m.close()
            s.close()

        tb = time.perf_counter() - t

        os.replace(
            work + "/b.tmp",
            work + "/b.bak"
        )

        # Restore plaintext
        t = time.perf_counter()

        with open(work + "/b.bak", "rb") as src:
            with open(work + "/r.db", "wb") as dst:
                dst.write(src.read())

        r = sqlite3.connect(work + "/r.db")

        try:
            r.execute(
                "SELECT count(*) FROM anggota"
            ).fetchone()
        finally:
            r.close()

        tr = time.perf_counter() - t

        out.append({
            "mode": mode,
            "rep": rep,
            "op": "O7_backup_restore",
            "n": 1,
            "backup_s": tb,
            "restore_s": tr,
            "ukuran_backup_B": os.path.getsize(
                work + "/b.bak"
            ),
            "errors": 0,
        })

        # HTTP plaintext
        from flask import Flask, jsonify

        app = Flask("b")

        cc = sqlite3.connect(
            work + "/plain.db",
            check_same_thread=False
        )

        cc.row_factory = sqlite3.Row

        @app.get("/api/anggota/<pid>")
        def g(pid):
            row = cc.execute(
                "SELECT * FROM anggota WHERE public_id=?",
                (pid,)
            ).fetchone()

            if row is None:
                return jsonify({"error": "not_found"}), 404

            return jsonify(dict(row))

        # Preserve duplicate IDs in workload
        pids = [
            cc.execute(
                "SELECT public_id FROM anggota WHERE id=?",
                (i,)
            ).fetchone()[0]
            for i in ids[:1500]
        ]

        cl = app.test_client()

        try:
            run(
                "O6_http_baca",
                0,
                lambda p: cl.get(
                    "/api/anggota/" + p
                ).get_json(),
                pids
            )
        finally:
            # Flask test_client tidak perlu cl.close().
            # Tutup koneksi SQLite plaintext.
            cc.close()

            # Lepaskan client dan app sebelum cleanup temporary directory.
            del cl
            del app

            gc.collect()


    # =========================================================
    # AFTER: PROTECTED
    # =========================================================

    else:

        for f in (
            "protected.db",
            "vault.db",
            "keyring.json"
        ):
            shutil.copy(
                "bench/prot/" + f,
                work + "/" + f
            )

        with open("bench/prot/KEK.b64", encoding="utf-8") as f:
            kek = unb64(f.read())

        ring = KeyRing(
            work + "/keyring.json",
            kek
        )

        st = ProtectedStore(
            work + "/protected.db",
            work + "/vault.db",
            ring
        )

        try:

            emails = [
                f"dummy{i:07d}@example.test"
                for i in ids
            ]

            run(
                "O1_baca_lengkap",
                0,
                lambda i: st.get(i),
                ids
            )

            run(
                "O2_baca_minimal",
                0,
                lambda i: st.get(i, ["nama"]),
                ids
            )

            run(
                "O3_cari_email",
                0,
                lambda e: st.find("email", e),
                emails
            )

            from synth import gen

            new = gen(300, seed=900 + rep)

            run(
                "O4_insert_commit",
                0,
                lambda r: st.insert(r),
                new
            )

            t = time.perf_counter()
            c0 = time.process_time()

            a = st.c.execute(
                "SELECT pekerjaan_terakhir,count(*) "
                "FROM anggota_p GROUP BY 1"
            ).fetchall()

            out.append({
                "mode": mode,
                "rep": rep,
                "op": "O5a_agregat_plain",
                "n": 1,
                "p50_ms": (time.perf_counter() - t) * 1e3,
                "cpu_s": time.process_time() - c0,
                "errors": 0,
            })

            from collections import Counter

            t = time.perf_counter()
            c0 = time.process_time()

            a = Counter(
                st.column("status_kawin")
            )

            out.append({
                "mode": mode,
                "rep": rep,
                "op": "O5b_agregat_status",
                "n": 1,
                "p50_ms": (time.perf_counter() - t) * 1e3,
                "cpu_s": time.process_time() - c0,
                "errors": 0,
            })

        finally:
            # Tutup koneksi protected store.
            for attr in ("c", "v"):
                conn = getattr(st, attr, None)

                if conn is not None:
                    try:
                        conn.close()
                    except Exception as e:
                        print(
                            f"[WARNING] Koneksi store.{attr} "
                            f"gagal ditutup: {e}"
                        )

            del st
            gc.collect()

        out.append({
            "mode": mode,
            "rep": rep,
            "op": "RSS_sebelum_backup_MB",
            "n": 1,
            "nilai": rss_mb(),
            "errors": 0,
        })

        # Backup protected
        t = time.perf_counter()

        backup_encrypt(
            work + "/protected.db",
            ring,
            work + "/b1.bak"
        )

        backup_encrypt(
            work + "/vault.db",
            ring,
            work + "/b2.bak"
        )

        tb = time.perf_counter() - t

        # Restore protected
        t = time.perf_counter()

        backup_decrypt(
            work + "/b1.bak",
            ring,
            work + "/r1.db"
        )

        backup_decrypt(
            work + "/b2.bak",
            ring,
            work + "/r2.db"
        )

        r = sqlite3.connect(work + "/r1.db")

        try:
            r.execute(
                "SELECT count(*) FROM anggota_p"
            ).fetchone()
        finally:
            r.close()

        tr = time.perf_counter() - t

        out.append({
            "mode": mode,
            "rep": rep,
            "op": "O7_backup_restore",
            "n": 1,
            "backup_s": tb,
            "restore_s": tr,
            "ukuran_backup_B": (
                os.path.getsize(work + "/b1.bak")
                + os.path.getsize(work + "/b2.bak")
            ),
            "errors": 0,
        })

        # HTTP protected: login, RBAC, decrypt, audit
        from app import create_app, seed_accounts

        app = create_app(work, kek)

        seed_accounts(app, [])

        cl = app.test_client()

        try:

            login = cl.post(
                "/api/login",
                json={
                    "username": "adm1",
                    "password": "Adm1n-Lab!"
                }
            )

            if login.status_code != 200:
                raise RuntimeError(
                    f"Login benchmark gagal: {login.status_code}"
                )

            tok = login.json["token"]

            # Preserve duplicate IDs exactly like BEFORE
            pids = [
                app.store.c.execute(
                    "SELECT public_id FROM anggota_p WHERE id=?",
                    (i,)
                ).fetchone()[0]
                for i in ids[:1500]
            ]

            run(
                "O6_http_baca",
                0,
                lambda p: (
                    cl.get(
                        "/api/anggota/" + p,
                        headers={
                            "Authorization": "Bearer " + tok
                        }
                    ).status_code == 200
                ) or 1 / 0,
                pids
            )

        finally:
            # Tutup koneksi store yang tersedia.
            store = getattr(app, "store", None)

            if store is not None:
                for attr in ("c", "v"):
                    conn = getattr(store, attr, None)

                    if conn is not None:
                        try:
                            conn.close()
                        except Exception as e:
                            print(
                                f"[WARNING] Koneksi store.{attr} "
                                f"gagal ditutup: {e}"
                            )

            # Lepaskan objek Flask sebelum cleanup folder.
            del cl
            del app
            del store

            gc.collect()


    # =========================================================
    # FINAL RSS
    # =========================================================

    out.append({
        "mode": mode,
        "rep": rep,
        "op": "RSS_puncak_akhir_MB",
        "n": 1,
        "nilai": rss_mb(),
        "errors": 0,
    })


    # =========================================================
    # SAVE RAW RESULTS
    # =========================================================

    with open(
        "bench/hasil_mentah.jsonl",
        "a",
        encoding="utf-8"
    ) as f:

        f.write(
            "\n".join(
                json.dumps(x)
                for x in out
            ) + "\n"
        )

    print("\nBenchmark selesai.")
    print("Mode:", mode)
    print("Ulangan:", rep)
    print("Jumlah operasi:", len(out))
    print("Hasil tersimpan: bench/hasil_mentah.jsonl")


finally:

    # Cleanup temporary directory.
    # Windows dapat mempertahankan handle SQLite sesaat,
    # jadi lakukan GC dan retry terbatas.
    gc.collect()

    cleanup_error = None

    for attempt in range(5):
        try:
            shutil.rmtree(work)
            cleanup_error = None
            break

        except Exception as e:
            cleanup_error = e
            time.sleep(0.25 * (attempt + 1))
            gc.collect()

    if cleanup_error is not None:
        print(
            "[WARNING] Temporary directory belum bisa dihapus:",
            work,
            cleanup_error
        )