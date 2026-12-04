"""Uji kebenaran fungsi: data terproteksi harus merekonstruksi dump asli 100% (29 kolom x 734 baris)."""
import os, sys, pandas as pd
from proteksi import *
kek=unb64(open('out/KEK.b64').read()); ring=KeyRing('out/keyring.json',kek)
st=ProtectedStore('out/protected.db','out/vault.db',ring); df=pd.read_pickle('df.pkl')
bad={c:0 for c in ORIG_COLS}; n=0
for _,r in df.iterrows():
    rid=int(r['ruangan'][-3:]); g=st.get(rid); n+=1
    for c in ORIG_COLS:
        a=None if pd.isna(r[c]) else str(r[c]); b=None if g.get(c) is None else str(g[c])
        if a!=b: bad[c]+=1
tot=sum(bad.values()); print(f'baris={n} sel={n*len(ORIG_COLS)} selisih={tot}')
print({k:v for k,v in bad.items() if v}) 
# pencarian blind index harus mengembalikan baris yang benar
ok=0
for _,r in df.sample(200,random_state=1).iterrows():
    for col in ('email','handphone','no_ktp','pengguna'):
        ok+= (int(r['ruangan'][-3:]) in st.find(col,r[col]))
print('blind index benar',ok,'dari',200*4)
# integritas: nilai yang dipertukarkan antar baris harus ditolak (AAD berisi id)
import sqlite3
c=sqlite3.connect('out/protected.db'); a,b=[x[0] for x in c.execute('SELECT e_nama FROM anggota_p WHERE id IN (1,2) ORDER BY id')]
try: unseal(ring,'nama',2,a); print('GAGAL: pertukaran ciphertext tidak terdeteksi')
except Exception as e: print('pertukaran ciphertext antar baris ditolak:',type(e).__name__)
t=bytearray(a); t[-1]^=1
try: unseal(ring,'nama',1,bytes(t)); print('GAGAL: manipulasi tidak terdeteksi')
except Exception as e: print('manipulasi 1 bit ditolak:',type(e).__name__)
