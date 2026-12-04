"""Uji keamanan API (negatif + positif). Bekerja pada salinan basis agar basis utama tidak berubah."""
import os, sys, json, shutil, sqlite3, re, pandas as pd
from app import *
shutil.rmtree('out_uji',ignore_errors=True); shutil.copytree('out','out_uji'); os.remove('out_uji/akun.db') if os.path.exists('out_uji/akun.db') else None
kek=unb64(open('out/KEK.b64').read()); app=create_app('out_uji',kek); seed_accounts(app,[1,2,3]); c=app.test_client()
df=pd.read_pickle('df.pkl'); st=app.store
def login(u,p): return c.post('/api/login',json={'username':u,'password':p})
def H(u,p): return {'Authorization':'Bearer '+login(u,p).json['token']}
HA,HK,HP,HN=H('adm1','Adm1n-Lab!'),H('keu1','Keu1-Lab!'),H('pub1','Pub1-Lab!'),H('ana1','Ana1-Lab!'); H1=H('ang1','Ang1-Lab!')
pids={i:st.get(i,['nama'])['public_id'] for i in range(1,735)}
T=[]
def t(id,desc,ok,bukti=''): T.append({'id':id,'uji':desc,'hasil':'LULUS' if ok else 'GAGAL','bukti':str(bukti)}); print(('LULUS ' if ok else 'GAGAL ')+id,desc,'|',bukti)
# autentikasi
t('A1','tanpa token ditolak 401',c.get('/api/anggota/'+pids[1]).status_code==401)
t('A2','token palsu ditolak 401',c.get('/api/anggota/'+pids[1],headers={'Authorization':'Bearer xxx'}).status_code==401)
codes=[login('adm1','salah').status_code for _ in range(6)]; t('A3','brute force login dibatasi (429 setelah 5 gagal)',codes[:5]==[401]*5 and codes[5]==429,codes)
tk=login('pub1','Pub1-Lab!').json['token']; hk=hashlib.sha256(tk.encode()).hexdigest(); ok_before=c.get('/api/anggota/'+pids[1],headers={'Authorization':'Bearer '+tk}).status_code==200
app.sessions[hk]['exp']=0; t('A4','sesi valid=200, setelah kedaluwarsa=401',ok_before and c.get('/api/anggota/'+pids[1],headers={'Authorization':'Bearer '+tk}).status_code==401)
tk2=login('pub1','Pub1-Lab!').json['token']; lo=c.post('/api/logout',headers={'Authorization':'Bearer '+tk2}); t('A5','logout mengakhiri sesi di server (200; token yang sama lalu 401; tanpa token 401)',lo.status_code==200 and c.get('/api/anggota/'+pids[1],headers={'Authorization':'Bearer '+tk2}).status_code==401 and c.post('/api/logout').status_code==401)
# otorisasi peran + whitelist field
body={}
for name,h in (('admin',HA),('keuangan',HK),('publik',HP)):
    body[name]=[c.get('/api/anggota/'+pids[i],headers=h).get_data(as_text=True) for i in range(1,735)]
def leaks(role,cols):
    n=0
    for i in range(734):
        for col in cols:
            v=df.iloc[i][col]
            if v is not None and str(v) in body[role][i]: n+=1
    return n
t('B1','peran publik: 0 nilai kontak/identitas/keuangan di 734 respons',leaks('publik',['email','handphone','no_ktp','npwp','rekening','alamat_jakarta','tanggal_lahir','agama'])==0)
t('B2','peran admin: NIK penuh, NPWP, NIP, rekening tidak pernah dikirim (734 respons)',leaks('admin',['no_ktp','npwp','nip_kppn','rekening'])==0)
t('B3','peran keuangan: email, ponsel, alamat, tgl lahir tidak dikirim (734 respons)',leaks('keuangan',['email','handphone','alamat_jakarta','alamat_daerah','tanggal_lahir','no_ktp'])==0)
t('B4','peran keuangan menerima rekening yang benar',all(df.iloc[i]['rekening'] in body['keuangan'][i] for i in range(0,734,37)))
t('B5','analis tidak boleh baca rekaman',c.get('/api/anggota/'+pids[1],headers=HN).status_code==403 and c.get('/api/anggota',headers=HN).status_code==403)
t('B6','publik tidak boleh /api/cari, /api/statistik, create',all(x==403 for x in (c.get('/api/cari?email=a@b.c',headers=HP).status_code,c.get('/api/statistik/agama',headers=HP).status_code,c.post('/api/anggota',headers=HP,json={}).status_code)))
# BOLA/IDOR
t('C1','anggota membaca rekaman sendiri (200)',c.get('/api/anggota/'+pids[1],headers=H1).status_code==200)
t('C2','anggota membaca rekaman orang lain -> 404 (100 percobaan)',all(c.get('/api/anggota/'+pids[i],headers=H1).status_code==404 for i in range(2,102)))
r=c.get('/api/anggota/'+pids[1],headers=H1).json; t('C3','anggota: rekening dan NIK hanya termasker',r['rekening'].startswith('*') and r['no_ktp'].startswith('*') and df.iloc[0]['no_ktp'] not in json.dumps(r))
# id berurutan tidak dapat ditebak
t('C4','public_id acak 64-bit (bukan urutan baris): id sekuensial ditolak',c.get('/api/anggota/1',headers=HA).status_code==400 and c.get('/api/anggota/0000000000000001',headers=HA).status_code==404)
# injeksi & validasi
inj=["' OR '1'='1","a@b.c' UNION SELECT * FROM akun--","x@y.z; DROP TABLE anggota_p;--"]
t('D1','SQLi pada /api/cari ditolak validasi (400)',all(c.get('/api/cari',query_string={'email':p},headers=HA).status_code==400 for p in inj))
t('D2','SQLi pada path id ditolak (400)',all(c.get('/api/anggota/'+p.replace(' ','%20'),headers=HA).status_code in (400,404) for p in inj))
t('D3','SQLi pada login -> 401, tabel akun utuh',login("' OR 1=1--",'x').status_code==401 and app.acc.execute('SELECT count(*) FROM akun').fetchone()[0]==7)
t('D4','tabel utama utuh setelah payload',st.c.execute('SELECT count(*) FROM anggota_p').fetchone()[0]==734)
t('D5','badan >8 KB ditolak 413',c.post('/api/login',json={'username':'a'*9000,'password':'x'}).status_code==413)
t('D6','tipe data salah ditolak 400',c.post('/api/anggota',headers=HA,json={'nama':{'$ne':1},'email':[1],'handphone':1,'no_ktp':2,'pengguna':3,'rekening':4}).status_code==400)
r=c.post('/api/anggota',headers=HA,json={'nama':'<script>alert(1)</script>','email':'x@y.zz','handphone':'0811111111','no_ktp':'00000000012345','pengguna':'u1','rekening':'0000000000009999','id':999,'public_id':'a'*16,'bi_email':'x','tempat_lahir':'Kota Langka'})
t('D7','create valid 201; kolom di luar whitelist (id, public_id, bi_email) diabaikan',r.status_code==201 and r.json['public_id']!='a'*16 and st.c.execute('SELECT max(id) FROM anggota_p').fetchone()[0]==735)
t('D8','rekaman hasil POST dapat dibaca kembali (GET 200) dan halaman daftar yang memuatnya tidak error',c.get('/api/anggota/'+r.json['public_id'],headers=HA).status_code==200 and c.get('/api/anggota?limit=5&offset=730',headers=HA).status_code==200)
# XSS / frontend
rr=c.get('/api/anggota/'+r.json['public_id'],headers=HA); t('E1','payload XSS tersimpan; keluaran application/json + nosniff + CSP tanpa inline script',rr.mimetype=='application/json' and rr.headers['X-Content-Type-Options']=='nosniff' and "script-src 'self'" in rr.headers['Content-Security-Policy'])
js=re.sub(r'//.*','',open('static/app.js').read()); t('E2','frontend: tanpa innerHTML/localStorage/sessionStorage/eval',not re.search(r'innerHTML|outerHTML|document\.write|eval\(|localStorage|sessionStorage',js))
t('E3','API: Cache-Control no-store',rr.headers['Cache-Control']=='no-store' and 'private' not in rr.headers['Cache-Control'])
t('E4','tidak ada CORS terbuka',('Access-Control-Allow-Origin' not in rr.headers))
t('E6','HSTS hanya dikirim lewat HTTPS',c.get('/',base_url='https://localhost').headers.get('Strict-Transport-Security','').startswith('max-age=') and 'Strict-Transport-Security' not in c.get('/').headers)
t('E5','error server tidak membocorkan jejak tumpukan',c.get('/api/anggota/zzzz',headers=HA).get_json()=={'error':'format id salah'} and 'Traceback' not in c.get('/api/nope').get_data(as_text=True))
# verifikasi NIK tidak mengembalikan nilai
v=c.post('/api/verifikasi-ktp',headers=HA,json={'public_id':pids[5],'no_ktp':df.iloc[4]['no_ktp']}); v2=c.post('/api/verifikasi-ktp',headers=HA,json={'public_id':pids[5],'no_ktp':df.iloc[5]['no_ktp']})
t('F1','verifikasi NIK: cocok=true utk benar, false utk salah, tanpa mengembalikan NIK',v.json=={'cocok':True} and v2.json=={'cocok':False})
# statistik: k-anonimitas
s=c.get('/api/statistik/tempat_lahir',headers=HN).json; t('F2','statistik: kelompok <5 disembunyikan (Kota Langka n=1)',('Kota Langka' not in s['hitung']) and s['disembunyikan_kelompok_kecil']==1,s['disembunyikan_kelompok_kecil'])
t('F3','statistik: analis tak dapat memilih dimensi di luar whitelist',c.get('/api/statistik/no_ktp',headers=HN).status_code==400)
# audit
n=app.audit.c.execute('SELECT count(*) FROM audit').fetchone()[0]; den=app.audit.c.execute("SELECT count(*) FROM audit WHERE result LIKE '40%'").fetchone()[0]
t('G1','audit mencatat akses sukses & ditolak; rantai hash valid',app.audit.verify() and den>0,f'{n} entri, {den} penolakan')
app.audit.c.execute("UPDATE audit SET result='ok' WHERE n=(SELECT min(n) FROM audit WHERE result LIKE '403%')"); app.audit.c.commit(); t('G2','pengubahan entri audit terdeteksi',not app.audit.verify())
blob=open('out_uji/audit.db','rb').read(); hits=sum(str(v).encode() in blob for col in ('email','handphone','no_ktp','rekening','nama') for v in df[col].head(300) if len(str(v))>=8)
t('G3','audit tidak memuat nilai data pribadi (300 baris x 5 kolom)',hits==0,hits)
json.dump(T,open('out/hasil_uji_api.json','w'),indent=1,ensure_ascii=False); print(sum(x['hasil']=='LULUS' for x in T),'/',len(T))
