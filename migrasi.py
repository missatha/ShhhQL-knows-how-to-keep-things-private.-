"""Migrasi dump plaintext -> basis terproteksi. Idempoten (hapus target lalu bangun ulang), tidak mengubah sumber."""
import os, sys, time, pandas as pd
from proteksi import *
def migrate(src_pkl, outdir, kek):
    os.makedirs(outdir,exist_ok=True)
    for f in ('protected.db','vault.db','audit.db','keyring.json'):
        p=os.path.join(outdir,f); os.path.exists(p) and os.remove(p)
    ring=KeyRing.create(os.path.join(outdir,'keyring.json'),kek)
    st=ProtectedStore(os.path.join(outdir,'protected.db'),os.path.join(outdir,'vault.db'),ring)
    df=pd.read_pickle(src_pkl); t=time.time()
    for _,r in df.iterrows():
        rec={k:(None if pd.isna(v) else v) for k,v in r.items()}
        st.insert(rec,rid=int(rec['ruangan'][-3:]),commit=False)
    st.c.commit(); st.v.commit(); return ring,st,time.time()-t
if __name__=='__main__':
    kek=os.urandom(32); ring,st,dt=migrate('df.pkl','out',kek)
    open('out/KEK.b64','w').write(b64(kek))   # hanya untuk laboratorium; produksi: OpenBao/HSM
    print('migrasi selesai',round(dt,2),'detik')
