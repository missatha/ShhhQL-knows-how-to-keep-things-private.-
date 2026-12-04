import os, sys, time, sqlite3, secrets, shutil, random, json
from proteksi import *; from synth import gen
N=int(sys.argv[1]) if len(sys.argv)>1 else 50000
recs=gen(N); shutil.rmtree('bench',ignore_errors=True); os.makedirs('bench/prot')
# --- sebelum: plaintext
t=time.time(); c=sqlite3.connect('bench/plain.db'); cols=ORIG_COLS
c.execute('CREATE TABLE anggota(id INTEGER PRIMARY KEY, public_id TEXT, '+', '.join(f'{x} TEXT' for x in cols)+')')
for i,r in enumerate(recs,1): c.execute(f'INSERT INTO anggota VALUES({",".join("?"*(len(cols)+2))})',[i,secrets.token_hex(8)]+[r[x] for x in cols])
for x in ('public_id','email','handphone','no_ktp'): c.execute(f'CREATE INDEX i_{x} ON anggota({x})')
c.commit(); c.close(); tp=time.time()-t
# --- sesudah: terproteksi
kek=os.urandom(32); ring=KeyRing.create('bench/prot/keyring.json',kek); open('bench/prot/KEK.b64','w').write(b64(kek))
t=time.time(); st=ProtectedStore('bench/prot/protected.db','bench/prot/vault.db',ring)
for i,r in enumerate(recs,1): st.insert(r,rid=i,commit=False)
st.c.commit(); st.v.commit(); ta=time.time()-t
# kebenaran sampel 1000 baris x 29 kolom
R=random.Random(7); bad=0; samp=R.sample(range(1,N+1),1000)
for i in samp:
    g=st.get(i)
    for x in ORIG_COLS: bad+= str(recs[i-1][x])!=str(g[x])
sz=lambda p: os.path.getsize(p)
res={'N':N,'migrasi_plain_s':round(tp,2),'migrasi_protected_s':round(ta,2),'ukuran_plain_B':sz('bench/plain.db'),
 'ukuran_protected_B':sz('bench/prot/protected.db')+sz('bench/prot/vault.db'),'sel_salah_dari_29000':bad}
json.dump(res,open('bench/build.json','w'),indent=1); print(res)
