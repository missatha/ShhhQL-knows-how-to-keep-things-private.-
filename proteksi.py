"""Lapisan proteksi data anggota (prototipe SQLite, enkripsi di aplikasi).
Kontrol: AES-256-GCM per sel (AAD = tabel|kolom|id|versi kunci), padding panjang,
envelope key (KEK -> DEK per tujuan), HMAC blind index, tokenisasi rekening ke vault terpisah,
minimisasi (kolom turunan tidak disimpan), audit berantai hash."""
import os, json, hmac, hashlib, sqlite3, secrets, base64, struct, time
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

ORIG_COLS = ['nama','nama_lengkap','nama_tanpa_gelar','jenis_kelamin','tempat_lahir','tanggal_lahir','tanggal_pernikahan','no_ktp',
 'pekerjaan_terakhir','alamat_jakarta','telpon_jakarta','alamat_daerah','telpon_daerah','handphone','email','ruangan','status_kawin',
 'jumlah_anak','jumlah_tanggungan','jumlah_jiwa','rekening','nama_rekening','npwp','nama_kppn','nip_kppn','nama_bank','kode_bank','pengguna','agama']
# kolom -> tujuan kunci (pemisahan kunci per domain data)
ENC = {'nama':'enc_identitas','pengguna':'enc_identitas',
 'jenis_kelamin':'enc_demografi','tempat_lahir':'enc_demografi','tanggal_lahir':'enc_demografi','agama':'enc_demografi',
 'status_kawin':'enc_keluarga','tanggal_pernikahan':'enc_keluarga','jumlah_anak':'enc_keluarga',
 'no_ktp':'enc_pengenal','npwp':'enc_pengenal','nip_kppn':'enc_pengenal','kode_bank':'enc_pengenal',
 'telpon_jakarta':'enc_kontak','telpon_daerah':'enc_kontak','handphone':'enc_kontak','email':'enc_kontak',
 'alamat_jakarta':'enc_alamat','alamat_daerah':'enc_alamat'}
BI = {'email':'idx_email','handphone':'idx_hp','no_ktp':'idx_ktp','pengguna':'idx_user'}
PLAIN = ['pekerjaan_terakhir','nama_bank','nama_kppn']   # risiko rendah, dipakai untuk layanan/statistik
PURPOSES = sorted(set(ENC.values())|set(BI.values())|{'vault','backup','audit'})
BUCKETS = (64,128,256,512)
b64=lambda b: base64.b64encode(b).decode(); unb64=lambda s: base64.b64decode(s)

class KeyRing:
    """Keyring terbungkus: setiap DEK dienkripsi KEK (KEK tidak pernah disimpan bersama database)."""
    def __init__(self, path, kek):
        self.kek=AESGCM(kek); self.path=path; self.data=json.load(open(path)); self._c={}
    @staticmethod
    def create(path, kek):
        k=AESGCM(kek); d={}
        for p in PURPOSES:
            d[p]={'current':1,'keys':{'1':KeyRing._wrap(k,p,1,os.urandom(32))}}
        json.dump(d,open(path,'w'),indent=1); return KeyRing(path,kek)
    @staticmethod
    def _wrap(k,p,v,dek):
        n=os.urandom(12); return b64(n+k.encrypt(n,dek,f'{p}|{v}'.encode()))
    def key(self,p,v=None):
        v=str(v or self.data[p]['current'])
        if (p,v) not in self._c:
            raw=unb64(self.data[p]['keys'][v]); self._c[(p,v)]=self.kek.decrypt(raw[:12],raw[12:],f'{p}|{v}'.encode())
        return self._c[(p,v)]
    def current(self,p): return self.data[p]['current']
    def rotate(self,p):
        v=self.data[p]['current']+1; self.data[p]['keys'][str(v)]=self._wrap(self.kek,p,v,os.urandom(32))
        self.data[p]['current']=v; json.dump(self.data,open(self.path,'w'),indent=1); return v

def _pad(b):
    n=len(b)+2
    for k in BUCKETS:
        if n<=k: return struct.pack('>H',len(b))+b+b'\0'*(k-n)
    raise ValueError('nilai terlalu panjang')
def _unpad(p): n=struct.unpack('>H',p[:2])[0]; return p[2:2+n]
def _encode(v): return b'\x00' if v is None else b'\x01'+str(v).encode()
def _decode(b): return None if b[:1]==b'\x00' else b[1:].decode()

def seal(ring, col, rid, value, pad=True):
    p=ENC[col]; kv=ring.current(p); n=os.urandom(12); pt=_encode(value); pt=_pad(pt) if pad else pt
    return bytes([1,kv])+n+AESGCM(ring.key(p,kv)).encrypt(n,pt,f'anggota|{col}|{rid}|{kv}'.encode())
def unseal(ring, col, rid, blob, pad=True):
    p=ENC[col]; kv=blob[1]; pt=AESGCM(ring.key(p,kv)).decrypt(blob[2:14],blob[14:],f'anggota|{col}|{rid}|{kv}'.encode())
    return _decode(_unpad(pt) if pad else pt)
def norm(col,v):
    v=str(v).strip()
    return v.lower() if col in('email','pengguna') else ''.join(ch for ch in v if ch.isdigit())
def blind(ring,col,v):
    return hmac.new(ring.key(BI[col],ring.current(BI[col])),b'v1|'+norm(col,v).encode(),hashlib.sha256).digest()[:16]

SCHEMA = """CREATE TABLE IF NOT EXISTS anggota_p(id INTEGER PRIMARY KEY, public_id TEXT UNIQUE NOT NULL,
 %s, %s, rekening_token TEXT, %s, dekade_lahir INTEGER);
 CREATE INDEX IF NOT EXISTS i_email ON anggota_p(bi_email); CREATE INDEX IF NOT EXISTS i_hp ON anggota_p(bi_handphone);
 CREATE INDEX IF NOT EXISTS i_ktp ON anggota_p(bi_no_ktp); CREATE INDEX IF NOT EXISTS i_user ON anggota_p(bi_pengguna);"""
SCHEMA = SCHEMA % (', '.join(f'e_{c} BLOB' for c in ENC), ', '.join(f'bi_{c} BLOB' for c in BI), ', '.join(f'{c} TEXT' for c in PLAIN))

class ProtectedStore:
    def __init__(self, db, vault, ring):
        self.ring=ring; self.c=sqlite3.connect(db,check_same_thread=False); self.c.execute('PRAGMA temp_store=MEMORY'); self.c.executescript(SCHEMA)
        self.v=sqlite3.connect(vault,check_same_thread=False); self.v.execute('CREATE TABLE IF NOT EXISTS vault(token TEXT PRIMARY KEY, ct BLOB NOT NULL)')
    def tokenize(self,val):
        t='tk_'+secrets.token_hex(12); k=self.ring.key('vault'); n=os.urandom(12)
        self.v.execute('INSERT INTO vault VALUES(?,?)',(t,n+AESGCM(k).encrypt(n,val.encode(),t.encode()))); return t
    def detokenize(self,t):
        r=self.v.execute('SELECT ct FROM vault WHERE token=?',(t,)).fetchone()
        return AESGCM(self.ring.key('vault')).decrypt(r[0][:12],r[0][12:],t.encode()).decode()
    def insert(self, rec, rid=None, commit=True):
        cur=self.c.cursor()
        if rid is None: rid=(cur.execute('SELECT COALESCE(MAX(id),0)+1 FROM anggota_p').fetchone()[0])
        cols=['id','public_id']+[f'e_{c}' for c in ENC]+[f'bi_{c}' for c in BI]+['rekening_token']+PLAIN+['dekade_lahir']
        vals=[rid,secrets.token_hex(8)]+[seal(self.ring,c,rid,rec.get(c)) for c in ENC]+[blind(self.ring,c,rec[c]) for c in BI]
        vals+=[self.tokenize(rec['rekening']) if rec.get('rekening') else None]+[rec.get(c) for c in PLAIN]
        td=rec.get('tanggal_lahir'); vals.append(int(td[:4])//10*10 if td else None)
        cur.execute(f'INSERT INTO anggota_p({",".join(cols)}) VALUES({",".join("?"*len(cols))})',vals)
        if commit: self.c.commit()
        return rid
    def get(self, rid, fields=None):
        """Dekripsi hanya field yang diminta (prinsip hak minimum pada level data)."""
        r=self.c.execute('SELECT * FROM anggota_p WHERE id=?',(rid,)); row=r.fetchone()
        if not row: return None
        d=dict(zip([x[0] for x in r.description],row)); return self._row(d,fields)
    def get_public(self, pid, fields=None):
        r=self.c.execute('SELECT * FROM anggota_p WHERE public_id=?',(pid,)); row=r.fetchone()
        if not row: return None
        return self._row(dict(zip([x[0] for x in r.description],row)),fields)
    def _row(self,d,fields):
        rid=d['id']; out={}; want=set(fields) if fields else None
        derive={'nama_lengkap','nama_tanpa_gelar','nama_rekening','jumlah_tanggungan','jumlah_jiwa','ruangan'}
        need=set(ENC) if want is None else {c for c in ENC if c in want}
        if want is None or want&{'nama_lengkap','nama_tanpa_gelar','nama_rekening'}: need.add('nama')
        if want is None or want&{'jumlah_tanggungan','jumlah_jiwa'}: need|={'jumlah_anak','status_kawin'}
        for c in need: out[c]=unseal(self.ring,c,rid,d[f'e_{c}'])
        for c in PLAIN: out[c]=d[c]
        if 'nama' in out:
            out['nama_lengkap']=out['nama_tanpa_gelar']=out['nama']; out['nama_rekening']=out['nama'][:20]
        if 'jumlah_anak' in out and 'status_kawin' in out:
            out['jumlah_tanggungan']=int(out['jumlah_anak'] or 0)+(out['status_kawin']=='K'); out['jumlah_jiwa']=out['jumlah_tanggungan']+1
        out['ruangan']=f'DUMMY-{rid:03d}'
        if want is None or 'rekening' in want: out['rekening']=self.detokenize(d['rekening_token']) if d['rekening_token'] else None
        out['public_id']=d['public_id']; out['id']=rid
        return out if want is None else {k:v for k,v in out.items() if k in want or k in('public_id','id')}
    def find(self, col, value):
        r=self.c.execute(f'SELECT id FROM anggota_p WHERE bi_{col}=?',(blind(self.ring,col,value),)).fetchall(); return [x[0] for x in r]
    def column(self, col):
        """Dekripsi satu kolom penuh (untuk statistik oleh peran berwenang)."""
        if col in PLAIN: return [x[0] for x in self.c.execute(f'SELECT {col} FROM anggota_p ORDER BY id')]
        if col=='dekade_lahir': return [x[0] for x in self.c.execute('SELECT dekade_lahir FROM anggota_p ORDER BY id')]
        return [unseal(self.ring,col,i,b) for i,b in self.c.execute(f'SELECT id,e_{col} FROM anggota_p ORDER BY id')]

class Audit:
    """Log akses berantai hash: pengubahan/penghapusan baris terdeteksi saat verifikasi."""
    def __init__(self,path,key):
        self.c=sqlite3.connect(path,check_same_thread=False); self.key=key
        self.c.execute('CREATE TABLE IF NOT EXISTS audit(n INTEGER PRIMARY KEY AUTOINCREMENT, ts REAL, actor TEXT, role TEXT, action TEXT, target TEXT, fields TEXT, result TEXT, h BLOB)')
    def log(self,actor,role,action,target,fields,result):
        prev=self.c.execute('SELECT h FROM audit ORDER BY n DESC LIMIT 1').fetchone(); prev=prev[0] if prev else b'\0'*32
        row=(time.time(),actor,role,action,target,','.join(fields or []),result)
        h=hmac.new(self.key,prev+json.dumps(row).encode(),hashlib.sha256).digest()
        self.c.execute('INSERT INTO audit(ts,actor,role,action,target,fields,result,h) VALUES(?,?,?,?,?,?,?,?)',row+(h,)); self.c.commit()
    def verify(self):
        prev=b'\0'*32
        for r in self.c.execute('SELECT ts,actor,role,action,target,fields,result,h FROM audit ORDER BY n'):
            h=hmac.new(self.key,prev+json.dumps(r[:7]).encode(),hashlib.sha256).digest()
            if h!=r[7]: return False
            prev=h
        return True

# ---------------- backup terenkripsi, streaming per 1 MB (kunci 'backup' terpisah dari kunci data; keyring TIDAK ikut di dalam backup)
MAGIC=b'PLMB1'; CHUNK=1<<20
def backup_encrypt(srcdb, ring, dest):
    tmp=dest+'.tmp'; s=sqlite3.connect(srcdb); m=sqlite3.connect(tmp); s.backup(m); m.close(); s.close()   # salinan konsisten; isinya sudah ciphertext
    total=os.path.getsize(tmp); kv=ring.current('backup'); key=AESGCM(ring.key('backup',kv)); h=hashlib.sha256()
    with open(tmp,'rb') as fi, open(dest,'wb') as f:
        f.write(MAGIC+bytes([kv])+struct.pack('>Q',total)); idx=0
        while chunk:=fi.read(CHUNK):
            h.update(chunk); n=os.urandom(12); f.write(n+key.encrypt(n,chunk,MAGIC+struct.pack('>QQ',idx,total))); idx+=1
    os.remove(tmp); return h.hexdigest()
def backup_decrypt(src, ring, destdb):
    h=hashlib.sha256()
    with open(src,'rb') as f:
        if f.read(5)!=MAGIC: raise ValueError('format salah')
        kv=f.read(1)[0]; total=struct.unpack('>Q',f.read(8))[0]; key=AESGCM(ring.key('backup',kv)); done=0; idx=0
        try:
          with open(destdb+'.part','wb') as o:
            while done<total:
                clen=min(CHUNK,total-done)+16; n=f.read(12); blk=f.read(clen)
                if len(blk)<clen: raise ValueError('terpotong')
                pt=key.decrypt(n,blk,MAGIC+struct.pack('>QQ',idx,total)); o.write(pt); h.update(pt); done+=len(pt); idx+=1
            if f.read(1): raise ValueError('data berlebih')
        except Exception:
            os.path.exists(destdb+'.part') and os.remove(destdb+'.part'); raise
    os.replace(destdb+'.part',destdb); return h.hexdigest()
def reencrypt_purpose(store, purpose):
    """Rotasi: enkripsi ulang semua sel untuk satu tujuan ke versi kunci terkini (job idempoten, dapat dilanjutkan)."""
    cols=[c for c,p in ENC.items() if p==purpose]; n=0; cur=store.c
    for rid, in cur.execute('SELECT id FROM anggota_p').fetchall():
        for c in cols:
            blob=cur.execute(f'SELECT e_{c} FROM anggota_p WHERE id=?',(rid,)).fetchone()[0]
            if blob[1]!=store.ring.current(purpose):
                cur.execute(f'UPDATE anggota_p SET e_{c}=? WHERE id=?',(seal(store.ring,c,rid,unseal(store.ring,c,rid,blob)),rid)); n+=1
    cur.commit(); return n
def rewrap_keyring(path, old_kek, new_kek):
    d=json.load(open(path)); o=AESGCM(old_kek); n=AESGCM(new_kek)
    for p,e in d.items():
        for v,w in e['keys'].items():
            raw=unb64(w); dek=o.decrypt(raw[:12],raw[12:],f'{p}|{v}'.encode()); e['keys'][v]=KeyRing._wrap(n,p,int(v),dek)
    json.dump(d,open(path,'w'),indent=1)
