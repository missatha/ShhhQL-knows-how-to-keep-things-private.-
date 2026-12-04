import pandas as pd,re,json
df=pd.read_pickle('df.pkl')
for c in ['jumlah_anak','jumlah_tanggungan','jumlah_jiwa']: df[c]=df[c].astype(int)
N=len(df)
def sv(c): return df[c].dropna().astype(str)
# ---- Lapis 1: nama kolom (lemah, hanya petunjuk)
NAME_HINTS=[(r'nama(_lengkap|_tanpa_gelar)?$|^nama$','nama orang'),(r'ktp|nik','id nasional'),(r'npwp','id pajak'),(r'nip','id pegawai'),
 (r'rekening','rekening bank'),(r'telp|handphone|hp$','kontak telepon'),(r'email','email'),(r'alamat','alamat'),(r'lahir','lahir'),
 (r'agama','agama'),(r'kawin|nikah|pernikahan','status keluarga'),(r'jumlah_(anak|tanggungan|jiwa)','tanggungan'),(r'pengguna|user','akun')]
def l1(c):
    return [h for p,h in NAME_HINTS if re.search(p,c)]
# ---- Lapis 2: struktur & isi
def l2(c):
    s=sv(c); ev=[]; 
    L=s.str.len(); card=s.nunique()/len(s)
    if s.str.fullmatch(r'\d+').all():
        ev.append(f'numerik-string panjang tetap {L.min()}' if L.min()==L.max() else 'numerik-string')
        if card==1: ev.append('unik 100% (pengenal)')
        if s.str.match(r'^0{4,}').all(): ev.append('zero-padded')
    if s.str.fullmatch(r'\d{4}-\d{2}-\d{2}').all(): ev.append('tanggal ISO')
    if s.str.contains(r'@').all() : ev.append('pola email')
    if s.str.fullmatch(r'08\d{8,11}').all(): ev.append('pola ponsel 08xx')
    if s.str.fullmatch(r'021\d{8}').all(): ev.append('pola telepon area 021')
    if s.str.contains(r'^Jl\. ').all(): ev.append('pola alamat jalan')
    if s.nunique()<=10 and card<0.05: ev.append(f'kategorikal {s.nunique()} nilai')
    if card==1 and not ev: ev.append('unik 100%')
    uniq_rows=(s.map(s.value_counts())==1).mean()
    if 0.3<=uniq_rows<1 and s.nunique()>50: ev.append(f'kardinalitas tinggi, {uniq_rows:.0%} baris bernilai unik: kandidat pseudo-identifier/sidik jari baris')
    return ev,card
# ---- Lapis 3: relasi/derivasi antar kolom (tanpa FK, jadi dependensi fungsional)
def deriv():
    d=[]
    if (df.nama==df.nama_lengkap).all() and (df.nama==df.nama_tanpa_gelar).all(): d.append(('nama_lengkap,nama_tanpa_gelar','salinan identik dari nama'))
    if (df.nama_rekening==df.nama.str[:20]).all(): d.append(('nama_rekening','= 20 karakter pertama nama (membawa identitas ke blok keuangan)'))
    if df.pengguna.str.startswith('dummy_').all(): d.append(('pengguna','diturunkan dari nama + nomor urut'))
    em=df.apply(lambda r:r.pengguna.split('_')[-1]==re.search(r'(\d+)@',r.email).group(1),axis=1).mean()
    d.append(('email',f'local-part diturunkan dari nama + nomor urut (nomor urut cocok dengan pengguna {em:.0%})'))
    if (df.alamat_daerah.str.extract(r', (.*)$')[0]==df.tempat_lahir).all(): d.append(('alamat_daerah','kota = tempat_lahir pada 100% baris (saling membocorkan)'))
    if ((df.status_kawin=='K')==df.tanggal_pernikahan.notna()).all(): d.append(('tanggal_pernikahan','NULL <=> status_kawin=TK (nilai NULL sendiri membocorkan status)'))
    if (df.jumlah_jiwa==df.jumlah_anak+(df.status_kawin=='K')+1).all(): d.append(('jumlah_jiwa','= jumlah_anak + pasangan + 1 (turunan, redundan)'))
    if (df.jumlah_tanggungan==df.jumlah_anak+(df.status_kawin=='K')).all(): d.append(('jumlah_tanggungan','= jumlah_anak + pasangan (turunan, redundan)'))
    d.append(('kode_bank',f'{df.groupby("nama_bank").kode_bank.nunique().min()}+ nilai berbeda per bank; tidak konsisten sebagai kode referensi'))
    return d
if __name__=='__main__':
    out={}
    for c in df.columns:
        ev,card=l2(c); out[c]={'petunjuk_nama':l1(c),'bukti_isi':ev,'kardinalitas':round(card,3),'null':int(df[c].isna().sum())}
    json.dump({'kolom':out,'relasi':deriv()},open('evidence.json','w'),ensure_ascii=False,indent=1)
    for c,v in out.items(): print(c,v)
    print(); [print(x) for x in deriv()]
    # kuasi-identifier
    q=['tanggal_lahir','jenis_kelamin','tempat_lahir']
    g=df.groupby(q).size(); print('QI unik',(g==1).sum()/N)
    g=df.groupby(q+['agama','pekerjaan_terakhir']).size(); print('QI+agama+pekerjaan unik',(g==1).sum()/N)
    print('nama pola non-alfabet', df.nama.str.contains(r'[.,]').mean(), 'ada titik/koma sebagai gelar?', df.nama.str.contains(r'\b(Dr|Ir)\b').mean())
    print(df.nama.head(8).tolist())
