"""Menjalankan dashboard lab (setelah migrasi.py). Hanya peluncur: tidak mengubah logika aplikasi.
Pemakaian: python3 run_server.py [port]            -> HTTPS (bawaan) di https://127.0.0.1:5000, password akun lab ACAK dicetak di terminal
           python3 run_server.py --akun-tetap      -> password lab tetap (Adm1n-Lab! dst.), hanya untuk uji/demo
           python3 run_server.py --http [port]     -> HTTP biasa (hanya untuk uji lokal)
Sertifikat self-signed dibuat otomatis di folder sementara saat start dan dihapus saat berhenti: tidak ada kunci privat di lampiran."""
import os, sys, ssl, signal, secrets, shutil, atexit, tempfile, datetime, ipaddress
from cryptography import x509
from cryptography.x509.oid import NameOID
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from proteksi import unb64
from app import create_app, seed_accounts, hash_pw

HERE = os.path.dirname(os.path.abspath(__file__)); OUT = os.path.join(HERE, 'out')

def build_app(fixed):
    kp = os.path.join(OUT, 'KEK.b64')
    if not os.path.exists(kp): sys.exit('Basis belum dibuat. Jalankan dulu:  python3 parse.py data/anggota_dummy.sql  &&  python3 migrasi.py')
    app = create_app(OUT, unb64(open(kp).read()))
    if fixed: seed_accounts(app, [1, 2, 3]); return app, None   # --akun-tetap: password lab tetap (untuk uji/demo.py)
    rows = [('adm1', 'admin', None), ('keu1', 'keuangan', None), ('pub1', 'publik', None), ('ana1', 'analis', None)] + [(f'ang{i}', 'anggota', i) for i in (1, 2, 3)]
    creds = []; app.acc.execute('DELETE FROM akun')
    for u, r, m in rows:
        pw = secrets.token_urlsafe(9); app.acc.execute('INSERT INTO akun VALUES(?,?,?,?)', (u, r, m, hash_pw(pw))); creds.append((u, r, pw))
    app.acc.commit(); return app, creds   # password acak per start: tidak ada rahasia akun tertulis di kode/lampiran

def tls_context():
    key = ec.generate_private_key(ec.SECP256R1()); name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, 'ShhhQL lab (self-signed)')]); now = datetime.datetime.now(datetime.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(minutes=5)).not_valid_after(now + datetime.timedelta(days=7))
            .add_extension(x509.SubjectAlternativeName([x509.DNSName('localhost'), x509.IPAddress(ipaddress.ip_address('127.0.0.1'))]), critical=False)
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True).sign(key, hashes.SHA256()))
    d = tempfile.mkdtemp(prefix='shhhql_tls_'); atexit.register(shutil.rmtree, d, True)
    cp, kp = os.path.join(d, 'srv.crt'), os.path.join(d, 'srv.key')
    open(cp, 'wb').write(cert.public_bytes(serialization.Encoding.PEM))
    open(kp, 'wb').write(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())); os.chmod(kp, 0o600)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); ctx.minimum_version = ssl.TLSVersion.TLSv1_2; ctx.load_cert_chain(cp, kp); return ctx

if __name__ == '__main__':
    signal.signal(signal.SIGTERM, lambda *a: sys.exit(0))   # agar folder sertifikat sementara tetap dihapus saat dimatikan
    args = [a for a in sys.argv[1:] if not a.startswith('--')]; http = '--http' in sys.argv
    app, creds = build_app('--akun-tetap' in sys.argv)
    port = int(args[0]) if args else 5000
    if http: print(f'Dashboard (HTTP, hanya lokal): http://127.0.0.1:{port}')
    else: print(f'Dashboard (HTTPS, TLS>=1.2): https://127.0.0.1:{port}\nBrowser akan memperingatkan sertifikat self-signed: itu wajar untuk lab (Advanced > Proceed).')
    if creds: print('\nAkun lab untuk sesi ini (acak, hilang saat server dimatikan):\n' + '\n'.join(f'  {u:5s} ({r:8s}) password: {p}' for u, r, p in creds) + '\n')
    else: print('\nMode --akun-tetap: password lab tetap dari seed_accounts (hanya untuk uji/demo).\n')
    app.run(host='127.0.0.1', port=port, threaded=True, ssl_context=None if http else tls_context())
