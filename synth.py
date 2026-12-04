import random, pandas as pd
def gen(n, seed=42):
    base=pd.read_pickle('df.pkl').to_dict('records'); R=random.Random(seed); out=[]
    dg=lambda k:''.join(R.choice('0123456789') for _ in range(k))
    for i in range(1,n+1):
        r=dict(R.choice(base)); r['nama']=f"{r['nama']} {i}"[:60]; r['nama_lengkap']=r['nama_tanpa_gelar']=r['nama']; r['nama_rekening']=r['nama'][:20]
        r['email']=f'dummy{i:07d}@example.test'; r['pengguna']=f'dummy_{i}'; r['handphone']='08'+dg(8); r['no_ktp']=dg(14); r['npwp']=dg(15); r['nip_kppn']=dg(18); r['rekening']=dg(16)
        r['telpon_jakarta']='021'+dg(8); r['telpon_daerah']=dg(10); r['alamat_jakarta']=f"Jl. Contoh No. {R.randint(1,999)}, Jakarta {i}"; r['alamat_daerah']=f"Jl. Contoh No. {R.randint(1,999)}, Kota {i%50}"
        r['ruangan']=f'DUMMY-{i:03d}'; r['kode_bank']=dg(3); out.append(r)
    return out
