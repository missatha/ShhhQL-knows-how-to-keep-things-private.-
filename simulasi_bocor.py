"""Simulasi kebocoran salinan database: baseline plaintext vs terproteksi, empat skenario kunci."""
import os, sys, json, sqlite3, hmac, hashlib, time, math, collections, pandas as pd
from proteksi import *
df=pd.read_pickle('df.pkl'); N=len(df); R={}
# ---------- baseline plaintext
if os.path.exists('out/plain.db'): os.remove('out/plain.db')
c=sqlite3.connect('out/plain.db'); df.to_sql('anggota',c,index=False)
for col in ('email','handphone','no_ktp'): c.execute(f'CREATE INDEX i_{col} ON anggota({col})')
c.commit(); c.close()
LONG=[col for col in ORIG_COLS if df[col].nunique()>50]   # kolom dengan nilai cukup panjang untuk dicari sebagai byte
def scan(paths):
    blob=b''.join(open(p,'rb').read() for p in paths); res={}
    for col in LONG:
        vals=[v for v in df[col].dropna().astype(str).tolist() if len(v)>=6]; hit=sum(v.encode() in blob for v in vals)
        if vals: res[col]=round(hit/len(vals),3)
    return res
def readable_columns(dbpath,table):
    c=sqlite3.connect(dbpath); cols=[r[1] for r in c.execute(f'PRAGMA table_info({table})')]; out=[]
    for col in cols:
        t=c.execute(f'SELECT typeof({col}), count(*) FROM {table} GROUP BY 1').fetchall()
        if any(x[0] in('text','integer','real') for x in t) and col not in ('public_id',): out.append(col)
    return out
S={}
S['S0_baseline_plaintext']={'dump_byte_scan':scan(['out/plain.db']),'kolom_terbaca':len(readable_columns('out/plain.db','anggota'))}
S['S1_bocor_tanpa_kunci']={'dump_byte_scan':scan(['out/protected.db','out/vault.db']),
   'kolom_terbaca':readable_columns('out/protected.db','anggota_p')}
# dump logis (iterdump) juga dipindai
def logical(db): return '\n'.join(sqlite3.connect(db).iterdump())
lp=logical('out/protected.db')+logical('out/vault.db'); S['S1_bocor_tanpa_kunci']['dump_logis_hit']=sum(v in lp for col in LONG for v in df[col].dropna().astype(str).tolist() if len(v)>=6)
# ---------- S2: DB + keyring terbungkus, tanpa KEK
kek=unb64(open('out/KEK.b64').read()); fails=0; tries=200
for i in range(tries):
    try: KeyRing('out/keyring.json',os.urandom(32)).key('enc_kontak')
    except Exception: fails+=1
S['S2_db_dan_keyring_tanpa_KEK']={'percobaan_KEK_acak':tries,'gagal_dekripsi':fails}
# ---------- S3: data + kunci bocor
ring=KeyRing('out/keyring.json',kek); st=ProtectedStore('out/protected.db','out/vault.db',ring); ok=0; tot=0
for i in range(1,N+1):
    g=st.get(i)
    for col in ORIG_COLS:
        a=df.iloc[i-1][col]; tot+=1; ok+= (None if pd.isna(a) else str(a))==(None if g.get(col) is None else str(g[col]))
S['S3_data_dan_kunci_bocor']={'sel_pulih':ok,'dari':tot,'persen':round(100*ok/tot,2)}
# ---------- S4: hanya kunci indeks HMAC bocor (+ DB): brute force ruang ponsel
k=ring.key('idx_hp'); base=hmac.new(k,b'v1|',hashlib.sha256)
bis={bytes(r[0]):r[1] for r in sqlite3.connect('out/protected.db').execute('SELECT bi_handphone,id FROM anggota_p')}
t=time.time(); cnt=0
for n in range(8100000000,8100000000+300000):
    h=base.copy(); h.update(('0'+str(n)).encode()); d=h.digest()[:16]; cnt+=1
rate=cnt/(time.time()-t)
# demonstrasi pemulihan pada subruang yang memuat prefiks nyata
pref=df.handphone.str[:6].value_counts().index[0]; sub=df[df.handphone.str.startswith(pref)]; found=0; t=time.time()
cand=set(bis)
for n in range(10000):          # 10^4 kandidat sesudah prefiks 6 digit (ruang 10 digit -> 4 digit tersisa)
    s=pref+f'{n:04d}'; h=base.copy(); h.update(s.encode()); found+= h.digest()[:16] in cand
S['S4_kunci_indeks_bocor']={'laju_hmac_per_detik':round(rate),'ruang_ponsel_08xxxxxxxx':10**8,'estimasi_detik_ruang_penuh_1_core':round(1e8/rate),
   'prefiks_diuji':pref,'baris_dengan_prefiks':len(sub),'nomor_dipulihkan_dari_prefiks':found}
# ---------- metadata tanpa kunci
cp=sqlite3.connect('out/protected.db'); M={}
for col in ENC:
    L=collections.Counter(len(r[0]) for r in cp.execute(f'SELECT e_{col} FROM anggota_p'))
    M[col]={'panjang_ciphertext_berbeda':len(L)}
M['baris']=cp.execute('SELECT count(*) FROM anggota_p').fetchone()[0]
M['kolom_plaintext_tersisa']={c:cp.execute(f'SELECT count(DISTINCT {c}) FROM anggota_p').fetchone()[0] for c in PLAIN+['dekade_lahir']}
M['bank_distribusi']=dict(cp.execute('SELECT nama_bank,count(*) FROM anggota_p GROUP BY 1').fetchall())
M['duplikat_blind_index']={c:N-cp.execute(f'SELECT count(DISTINCT bi_{c}) FROM anggota_p').fetchone()[0] for c in BI}
# serangan inferensi: tebak status_kawin dari metadata ciphertext
maj=max(df.status_kawin.value_counts())/N
def naive_len(col,rid,val): return len(seal(ring,col,rid,val,pad=False)) if val is not None else 0   # desain naif: tanpa padding, NULL tetap NULL
naive_pred=[('K' if naive_len('tanggal_pernikahan',i+1,None if pd.isna(r.tanggal_pernikahan) else r.tanggal_pernikahan)>0 else 'TK') for i,r in enumerate(df.itertuples())]
naive_acc=sum(p==a for p,a in zip(naive_pred,df.status_kawin))/N
Ls=set(r[0] for r in cp.execute('SELECT length(e_tanggal_pernikahan) FROM anggota_p'))
hard_acc=maj if len(Ls)==1 else None
# panjang nama: korelasi dengan panjang asli
import numpy as np
nl=df.nama.str.len().values; naive_n=np.array([len(seal(ring,'nama',i+1,v,pad=False)) for i,v in enumerate(df.nama)])
hard_n=np.array([r[0] for r in cp.execute('SELECT length(e_nama) FROM anggota_p ORDER BY id')])
M['inferensi']={'status_kawin_tebakan_acak_mayoritas':round(maj,3),'naif_tanpa_padding_NULL_terlihat':round(naive_acc,3),
   'terproteksi':round(hard_acc,3) if hard_acc else 'bocor','korelasi_panjang_nama_naif':round(float(np.corrcoef(nl,naive_n)[0,1]),3),
   'korelasi_panjang_nama_terproteksi':(0.0 if hard_n.std()==0 else round(float(np.corrcoef(nl,hard_n)[0,1]),3))}
S['metadata_tanpa_kunci']=M
# ---------- batas vault: DB utama saja tidak memuat rekening
S['S5_batas_vault']={'rekening_di_db_utama':sum(str(v).encode() in open('out/protected.db','rb').read() for v in df.rekening),'token_contoh':cp.execute('SELECT rekening_token FROM anggota_p LIMIT 1').fetchone()[0]}
json.dump(S,open('out/hasil_simulasi.json','w'),indent=1,ensure_ascii=False)
print(json.dumps(S,indent=1,ensure_ascii=False)[:6000])
