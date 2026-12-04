"""Demo 3 menit (jalankan setelah migrasi.py dan simulasi_bocor.py): salinan bocor vs terproteksi, lalu akses sah per peran."""
import sqlite3, os, json
from proteksi import *; from app import create_app, seed_accounts
kek=unb64(open('out/KEK.b64').read())
print('=== 1. SALINAN BOCOR: tanpa proteksi ===')
c=sqlite3.connect('out/plain.db'); print(c.execute('SELECT nama,email,handphone,no_ktp,rekening FROM anggota LIMIT 2').fetchall())
print('\n=== 2. SALINAN BOCOR: terproteksi, TANPA kunci ===')
p=sqlite3.connect('out/protected.db'); r=p.execute('SELECT public_id,hex(substr(e_nama,1,12)),hex(substr(e_email,1,12)),rekening_token,pekerjaan_terakhir FROM anggota_p LIMIT 2').fetchall(); [print(x) for x in r]
print('\n=== 3. AKSES SAH: peran berbeda, rekaman sama ===')
if os.path.exists('out/akun.db'): os.remove('out/akun.db')
app=create_app('out',kek); seed_accounts(app,[1]); cl=app.test_client(); pid=app.store.get(1,['nama'])['public_id']
for u,pw in (('pub1','Pub1-Lab!'),('keu1','Keu1-Lab!'),('adm1','Adm1n-Lab!'),('ang1','Ang1-Lab!')):
    t=cl.post('/api/login',json={'username':u,'password':pw}).json['token']; r=cl.get('/api/anggota/'+pid,headers={'Authorization':'Bearer '+t})
    print(f'-- {u:5s} -> HTTP {r.status_code}, field: {sorted(r.json)[:8]}...' if r.status_code==200 else f'-- {u} -> {r.status_code}')
t=cl.post('/api/login',json={'username':'ang1','password':'Ang1-Lab!'}).json['token']
other=app.store.get(2,['nama'])['public_id']; print('-- ang1 membaca rekaman anggota LAIN ->',cl.get('/api/anggota/'+other,headers={'Authorization':'Bearer '+t}).status_code)
print('\n=== 4. DATA + KUNCI IKUT BOCOR (batas) ===')
print('dekripsi penuh rekaman 1:',{k:v for k,v in app.store.get(1,['nama','email','rekening']).items() if k in('nama','email','rekening')})
