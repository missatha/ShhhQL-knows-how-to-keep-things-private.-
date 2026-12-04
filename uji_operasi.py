"""Uji at-rest (backup, rotasi, pemulihan), in-transit (TLS), dan paparan sekunder (log/file sementara)."""
import os, sys, ssl, json, shutil, socket, threading, time, subprocess, urllib.request, urllib.error, pandas as pd
from werkzeug.serving import make_server
from proteksi import *
from app import create_app, seed_accounts
shutil.rmtree('out_ops',ignore_errors=True); shutil.copytree('out','out_ops',ignore=shutil.ignore_patterns('plain.db','KEK.b64','sim.log','hasil_*.json')); os.path.exists('out_ops/akun.db') and os.remove('out_ops/akun.db')
kek=unb64(open('out/KEK.b64').read()); df=pd.read_pickle('df.pkl'); T=[]
def t(id,desc,ok,bukti=''): T.append({'id':id,'uji':desc,'hasil':'LULUS' if ok else 'GAGAL','bukti':str(bukti)}); print(('LULUS ' if ok else 'GAGAL ')+id,desc,'|',bukti)
ring=KeyRing('out_ops/keyring.json',kek)
def check_all(db,vault,r):
    st=ProtectedStore(db,vault,r); bad=0
    for i in range(1,735):
        g=st.get(i)
        for c in ORIG_COLS:
            a=df.iloc[i-1][c]; bad+= (None if pd.isna(a) else str(a))!=(None if g.get(c) is None else str(g[c]))
    return bad
# ---- at rest: backup terenkripsi + restore
t0=time.time(); h1=backup_encrypt('out_ops/protected.db',ring,'out_ops/b_main.bak'); h2=backup_encrypt('out_ops/vault.db',ring,'out_ops/b_vault.bak'); tb=time.time()-t0
t0=time.time(); backup_decrypt('out_ops/b_main.bak',ring,'out_ops/r_main.db'); backup_decrypt('out_ops/b_vault.bak',ring,'out_ops/r_vault.db'); tr=time.time()-t0
t('H1','backup terenkripsi dapat dipulihkan; 734x29 sel identik dengan sumber',check_all('out_ops/r_main.db','out_ops/r_vault.db',ring)==0,f'backup {tb:.3f}s restore {tr:.3f}s')
raw=open('out_ops/b_main.bak','rb').read(); t('H2','berkas backup tidak memuat plaintext maupun SQLite header',b'SQLite format' not in raw and sum(str(v).encode() in raw for v in df.nama.head(200))==0)
b=bytearray(raw); b[len(b)//2]^=1; open('out_ops/b_bad.bak','wb').write(b)
try: backup_decrypt('out_ops/b_bad.bak',ring,'out_ops/x.db'); ok=False
except Exception: ok=True
t('H3','backup yang diubah 1 bit ditolak saat restore',ok)
try: backup_decrypt('out_ops/b_main.bak',KeyRing('out_ops/keyring.json',os.urandom(32)),'out_ops/x.db'); ok=False
except Exception: ok=True
t('H4','restore dengan KEK salah gagal',ok)
# ---- rotasi kunci data
v=ring.rotate('enc_kontak'); st=ProtectedStore('out_ops/protected.db','out_ops/vault.db',ring)
old_ok=check_all('out_ops/protected.db','out_ops/vault.db',ring)==0
t('I1','setelah rotasi kunci enc_kontak ke v%d, data lama (v1) tetap terbaca'%v,old_ok)
t0=time.time(); n=reencrypt_purpose(st,'enc_kontak'); dt=time.time()-t0
vers={r[0] for col in ('telpon_jakarta','telpon_daerah','handphone','email') for r in st.c.execute(f'SELECT substr(e_{col},2,1) FROM anggota_p')}
t('I2','job re-enkripsi memindahkan semua sel kontak ke kunci baru',n==734*4 and all(x[0] if isinstance(x,tuple) else x for x in vers) and check_all('out_ops/protected.db','out_ops/vault.db',ring)==0,f'{n} sel, {dt:.2f}s')
t('I3','backup lama (sebelum rotasi) tetap dapat dipulihkan karena kunci v1 disimpan',check_all('out_ops/r_main.db','out_ops/r_vault.db',ring)==0)
# ---- rotasi KEK
new=os.urandom(32); rewrap_keyring('out_ops/keyring.json',kek,new)
try: KeyRing('out_ops/keyring.json',kek).key('enc_kontak',1); ok=False
except Exception: ok=True
r2=KeyRing('out_ops/keyring.json',new); t('I4','rotasi KEK: KEK lama tidak lagi membuka keyring; KEK baru membuka dan data tetap benar',ok and check_all('out_ops/protected.db','out_ops/vault.db',r2)==0)
# ---- kehilangan keyring
shutil.copy('out_ops/keyring.json','out_ops/keyring.offline.json'); os.remove('out_ops/keyring.json')
try: KeyRing('out_ops/keyring.json',new); lost=False
except Exception: lost=True
shutil.copy('out_ops/keyring.offline.json','out_ops/keyring.json'); t('J1','tanpa keyring data tak terbaca; pemulihan dari salinan keyring offline berhasil',lost and check_all('out_ops/protected.db','out_ops/vault.db',KeyRing('out_ops/keyring.json',new))==0)
# ---- in transit: TLS + penyadap TCP
os.makedirs('out_ops/tls',exist_ok=True); d='out_ops/tls/'
sh=lambda c: subprocess.run(c,shell=True,check=True,capture_output=True)
sh(f'openssl req -x509 -newkey rsa:2048 -nodes -keyout {d}ca.key -out {d}ca.crt -days 2 -subj "/CN=Lab CA" 2>/dev/null')
sh(f'openssl req -newkey rsa:2048 -nodes -keyout {d}srv.key -out {d}srv.csr -subj "/CN=localhost" 2>/dev/null')
open(d+'ext.cnf','w').write('subjectAltName=DNS:localhost\n'); sh(f'openssl x509 -req -in {d}srv.csr -CA {d}ca.crt -CAkey {d}ca.key -CAcreateserial -out {d}srv.crt -days 2 -extfile {d}ext.cnf 2>/dev/null')
app=create_app('out_ops',new); seed_accounts(app,[1]); pid=app.store.get(1,['nama'])['public_id']
ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); ctx.minimum_version=ssl.TLSVersion.TLSv1_2; ctx.load_cert_chain(d+'srv.crt',d+'srv.key')
tls=make_server('127.0.0.1',18443,app,ssl_context=ctx,threaded=True); plain=make_server('127.0.0.1',18080,app,threaded=True)
for s in (tls,plain): threading.Thread(target=s.serve_forever,daemon=True).start()
rec={'tls':b'','plain':b''}
def proxy(lp,tp,key):
    ls=socket.socket(); ls.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1); ls.bind(('127.0.0.1',lp)); ls.listen(5)
    def pump(a,b):
        try:
            while (x:=a.recv(65536)): rec[key]+=x; b.sendall(x)
        except Exception: pass
        finally:
            try: b.shutdown(socket.SHUT_WR)
            except Exception: pass
    def loop():
        while True:
            c,_=ls.accept(); u=socket.create_connection(('127.0.0.1',tp)); threading.Thread(target=pump,args=(c,u),daemon=True).start(); threading.Thread(target=pump,args=(u,c),daemon=True).start()
    threading.Thread(target=loop,daemon=True).start()
proxy(19443,18443,'tls'); proxy(19080,18080,'plain'); time.sleep(.3)
good=ssl.create_default_context(cafile=d+'ca.crt')
def call(url,ctxs=None,data=None,hd=None):
    rq=urllib.request.Request(url,data=data,headers=hd or {})
    return urllib.request.urlopen(rq,context=ctxs,timeout=5)
body=json.dumps({'username':'adm1','password':'Adm1n-Lab!'}).encode()
# kontrol: HTTP biasa terlihat di jaringan
r=call('http://127.0.0.1:19080/api/login',data=body,hd={'Content-Type':'application/json'}); tok=json.loads(r.read())['token']
call('http://127.0.0.1:19080/api/anggota/'+pid,hd={'Authorization':'Bearer '+tok}).read(); time.sleep(.2)
t('K1','kontrol negatif: pada HTTP biasa password dan token terlihat oleh penyadap',b'Adm1n-Lab!' in rec['plain'] and tok.encode() in rec['plain'])
r=call('https://localhost:19443/api/login',good,data=body,hd={'Content-Type':'application/json'}); tok2=json.loads(r.read())['token']
resp=call('https://localhost:19443/api/anggota/'+pid,good,hd={'Authorization':'Bearer '+tok2}).read(); time.sleep(.2)
email=json.loads(resp)['email'].encode()
t('K2','pada TLS penyadap tidak melihat password, token, atau email di aliran byte',b'Adm1n-Lab!' not in rec['tls'] and tok2.encode() not in rec['tls'] and email not in rec['tls'],f'{len(rec["tls"])} byte direkam')
def fails(url,ctxs):
    try: call(url,ctxs); return False
    except (ssl.SSLError,urllib.error.URLError,ConnectionError,OSError) as e: return type(e.reason).__name__ if hasattr(e,'reason') else type(e).__name__
t('K3','klien tanpa CA tepercaya menolak sertifikat server (verifikasi identitas)',bool(fails('https://localhost:19443/',ssl.create_default_context())),fails('https://localhost:19443/',ssl.create_default_context()))
t('K4','nama host tak cocok SAN ditolak (127.0.0.1 vs localhost)',bool(fails('https://127.0.0.1:19443/',good)))
bad=ssl.create_default_context(cafile=d+'ca.crt'); 
try:
    with socket.create_connection(('127.0.0.1',18443)) as s: s.sendall(b'GET / HTTP/1.1\r\nHost: x\r\n\r\n'); s.settimeout(3); x=s.recv(100)
    plain_to_tls=b'HTTP/1.1 200' in x
except Exception: plain_to_tls=False
t('K5','HTTP biasa ke port TLS tidak dilayani',not plain_to_tls)
ver=good.wrap_socket(socket.create_connection(('127.0.0.1',18443)),server_hostname='localhost'); t('K6','versi protokol minimum TLS1.2; terpakai: '+ver.version(),ver.version() in('TLSv1.2','TLSv1.3'),ver.cipher()[0]); ver.close()
# ---- paparan sekunder
files=[os.path.join(dp,f) for dp,_,fs in os.walk('out_ops') for f in fs if not f.endswith(('.crt','.key','.csr'))]; blob=b''.join(open(p,'rb').read() for p in files)
hits=sum(str(v).encode() in blob for col in ('nama','email','handphone','no_ktp','rekening','alamat_jakarta') for v in df[col].head(300) if len(str(v))>=8)
t('L1',f'{len(files)} berkas runtime (db, vault, audit, backup, restore, keyring) bersih dari plaintext 300 baris x 6 kolom; baseline plain.db sengaja dikecualikan',hits==0,hits)
tmp=[f for f in os.listdir('out_ops') if f.endswith(('-wal','-journal','-shm'))]; t('L2','tidak ada berkas sementara SQLite tertinggal (journal/wal)',not tmp,tmp)
json.dump(T,open('out/hasil_uji_operasi.json','w'),indent=1,ensure_ascii=False); print(sum(x['hasil']=='LULUS' for x in T),'/',len(T))
