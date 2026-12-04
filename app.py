"""API anggota terproteksi: autentikasi, otorisasi peran + record, query berparameter, validasi, audit."""
import os, re, time, json, hmac, hashlib, secrets, sqlite3, logging, threading
from flask import Flask, request, jsonify, g, send_from_directory
from proteksi import *

POLICY = {  # peran -> field yang BOLEH keluar dari API (whitelist, bukan blacklist)
 'admin':    ['nama','jenis_kelamin','tempat_lahir','tanggal_lahir','agama','pekerjaan_terakhir','status_kawin','tanggal_pernikahan','jumlah_anak',
              'jumlah_tanggungan','jumlah_jiwa','alamat_jakarta','telpon_jakarta','alamat_daerah','telpon_daerah','handphone','email','pengguna','no_ktp:mask'],
 'keuangan': ['nama','nip_kppn','npwp','rekening','nama_rekening','nama_bank','kode_bank','nama_kppn'],
 'publik':   ['nama','pekerjaan_terakhir'],
 'anggota':  ['nama','jenis_kelamin','tempat_lahir','tanggal_lahir','agama','pekerjaan_terakhir','status_kawin','tanggal_pernikahan','jumlah_anak',
              'jumlah_tanggungan','jumlah_jiwa','alamat_jakarta','telpon_jakarta','alamat_daerah','telpon_daerah','handphone','email','pengguna','no_ktp:mask','rekening:mask'],
}
STAT_DIM={'pekerjaan_terakhir','dekade_lahir','nama_bank','status_kawin','jenis_kelamin','agama','tempat_lahir'}
K_MIN=5
def mask(v): return None if v is None else '*'*max(len(v)-4,0)+v[-4:]
RE_PID=re.compile(r'^[0-9a-f]{16}$'); RE_EMAIL=re.compile(r'^[^@\s]{1,64}@[^@\s]{1,120}$'); RE_DIGITS=re.compile(r'^\d{6,20}$')

def hash_pw(pw,salt=None):
    salt=salt or os.urandom(16); return salt+hashlib.scrypt(pw.encode(),salt=salt,n=2**14,r=8,p=1,dklen=32)
def check_pw(pw,stored): return hmac.compare_digest(hashlib.scrypt(pw.encode(),salt=stored[:16],n=2**14,r=8,p=1,dklen=32),stored[16:])

def create_app(outdir, kek, accounts_db=None):
    app=Flask(__name__,static_folder=None); app.config['MAX_CONTENT_LENGTH']=8192
    ring=KeyRing(os.path.join(outdir,'keyring.json'),kek)
    store=ProtectedStore(os.path.join(outdir,'protected.db'),os.path.join(outdir,'vault.db'),ring)
    audit=Audit(os.path.join(outdir,'audit.db'),ring.key('audit'))
    acc=sqlite3.connect(accounts_db or os.path.join(outdir,'akun.db'),check_same_thread=False)
    acc.execute('CREATE TABLE IF NOT EXISTS akun(username TEXT PRIMARY KEY, role TEXT NOT NULL, member_id INTEGER, pw BLOB NOT NULL)')
    sessions={}; fails={}
    lg=logging.getLogger('shhhql'); lg.setLevel(logging.INFO)   # log hanya aksi + public_id, tanpa nilai data pribadi
    app.store, app.audit, app.sessions, app.acc, app.ring = store, audit, sessions, acc, ring

    _lock=threading.RLock()   # lab: serialisasi akses SQLite; produksi: pool koneksi PostgreSQL
    @app.before_request
    def _acq(): _lock.acquire()
    @app.teardown_request
    def _rel(e):
        try: _lock.release()
        except RuntimeError: pass
    @app.after_request
    def hdr(r):
        r.headers.update({'X-Content-Type-Options':'nosniff','X-Frame-Options':'DENY','Referrer-Policy':'no-referrer',
          'Content-Security-Policy':"default-src 'self'; script-src 'self'; style-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'"})
        if request.path.startswith('/api'): r.headers['Cache-Control']='no-store'; r.headers['Pragma']='no-cache'
        if request.is_secure: r.headers['Strict-Transport-Security']='max-age=31536000'   # hanya lewat HTTPS
        return r
    def deny(code,msg='ditolak'): return jsonify(error=msg),code
    def auth():
        h=request.headers.get('Authorization','')
        if not h.startswith('Bearer '): return None
        s=sessions.get(hashlib.sha256(h[7:].encode()).hexdigest())
        if not s or s['exp']<time.time(): return None
        return s
    def need(*roles):
        def deco(f):
            def w(*a,**k):
                s=auth()
                if not s: audit.log('-','-',request.method+' '+request.path,'-',[],'401'); return deny(401,'autentikasi diperlukan')
                if s['role'] not in roles: audit.log(s['u'],s['role'],request.method+' '+request.path,'-',[],'403'); return deny(403)
                g.s=s; return f(*a,**k)
            w.__name__=f.__name__; return w
        return deco

    @app.post('/api/login')
    def login():
        d=request.get_json(silent=True) or {}; u=str(d.get('username',''))[:64]; p=str(d.get('password',''))[:128]; key=(u,request.remote_addr)
        f=fails.get(key,(0,0))
        if f[0]>=5 and time.time()-f[1]<60: return deny(429,'terlalu banyak percobaan')
        r=acc.execute('SELECT role,member_id,pw FROM akun WHERE username=?',(u,)).fetchone()
        ok=check_pw(p,r[2]) if r else (check_pw(p,hash_pw('x')) and False)   # waktu relatif konstan untuk user tak dikenal
        if not ok: fails[key]=(f[0]+1,time.time()); audit.log(u,'-','login','-',[],'gagal'); return deny(401,'kredensial salah')
        fails.pop(key,None); tok=secrets.token_urlsafe(32)
        sessions[hashlib.sha256(tok.encode()).hexdigest()]={'u':u,'role':r[0],'member':r[1],'exp':time.time()+900}
        audit.log(u,r[0],'login','-',[],'ok'); return jsonify(token=tok,role=r[0],expires_in=900)

    @app.post('/api/logout')
    @need('admin','keuangan','publik','analis','anggota')
    def logout():   # mengakhiri sesi di server (sebelumnya token hanya dibuang di browser)
        sessions.pop(hashlib.sha256(request.headers['Authorization'][7:].encode()).hexdigest(),None)
        audit.log(g.s['u'],g.s['role'],'logout','-',[],'ok'); return jsonify(ok=True)

    def shape(role,rec):
        out={}
        for spec in POLICY[role]:
            f,_,m=spec.partition(':')
            if f in rec: out[f]=mask(rec[f]) if m=='mask' else rec[f]
        return out
    @app.get('/api/anggota/<pid>')
    @need('admin','keuangan','publik','anggota')
    def get_member(pid):
        if not RE_PID.match(pid): return deny(400,'format id salah')
        s=g.s; fields=[x.partition(':')[0] for x in POLICY[s['role']]]
        rec=store.get_public(pid,fields)
        if not rec: return deny(404,'tidak ditemukan')
        if s['role']=='anggota' and rec['id']!=s['member']:          # otorisasi level record (anti-BOLA/IDOR)
            audit.log(s['u'],s['role'],'GET anggota',pid,[],'403-bukan-pemilik'); return deny(404,'tidak ditemukan')
        out=shape(s['role'],rec); audit.log(s['u'],s['role'],'GET anggota',pid,list(out),'ok'); return jsonify(out)
    @app.get('/api/anggota')
    @need('admin','keuangan','publik')
    def list_members():
        lim=min(max(int(request.args.get('limit','20') if request.args.get('limit','20').isdigit() else 20),1),50)
        off=int(request.args.get('offset','0') if request.args.get('offset','0').isdigit() else 0); s=g.s
        fields=[x.partition(':')[0] for x in POLICY[s['role']]]
        ids=[r[0] for r in store.c.execute('SELECT id FROM anggota_p ORDER BY id LIMIT ? OFFSET ?',(lim,off))]
        out=[dict(public_id=store.get(i,['nama'])['public_id'],**shape(s['role'],store.get(i,fields))) for i in ids]
        audit.log(s['u'],s['role'],'LIST anggota',f'{off}+{lim}',[x.partition(':')[0] for x in POLICY[s['role']]],'ok'); return jsonify(out)
    @app.get('/api/cari')
    @need('admin')
    def cari():
        q=request.args; kinds=[k for k in ('email','handphone') if k in q]
        if len(kinds)!=1: return deny(400,'tepat satu kriteria')
        k=kinds[0]; v=q[k]
        if k=='email' and not RE_EMAIL.match(v) or k=='handphone' and not RE_DIGITS.match(v): return deny(400,'format salah')
        ids=store.find(k,v); pids=[store.get(i,['nama'])['public_id'] for i in ids]
        audit.log(g.s['u'],'admin','CARI '+k,'-',[k],f'{len(pids)} hasil'); return jsonify(public_id=pids)
    @app.post('/api/verifikasi-ktp')
    @need('admin','keuangan')
    def vktp():
        d=request.get_json(silent=True) or {}
        if not RE_PID.match(str(d.get('public_id',''))) or not RE_DIGITS.match(str(d.get('no_ktp',''))): return deny(400,'format salah')
        rec=store.get_public(d['public_id'],['nama']); ids=store.find('no_ktp',d['no_ktp'])
        ok=bool(rec) and rec['id'] in ids; audit.log(g.s['u'],g.s['role'],'VERIFIKASI-KTP',d['public_id'],[],'cocok' if ok else 'tidak'); return jsonify(cocok=ok)   # tidak mengembalikan nilai NIK
    @app.get('/api/statistik/<dim>')
    @need('analis','admin')
    def stat(dim):
        if dim not in STAT_DIM: return deny(400,'dimensi tidak dikenal')
        from collections import Counter
        c=Counter(store.column(dim)); out={str(k):v for k,v in c.items() if v>=K_MIN}; sup=sum(v for v in c.values() if v<K_MIN)
        audit.log(g.s['u'],g.s['role'],'STAT',dim,[dim],'ok'); return jsonify(dimensi=dim,hitung=out,disembunyikan_kelompok_kecil=sup)
    @app.post('/api/anggota')
    @need('admin')
    def create():
        d=request.get_json(silent=True)
        need_f=['nama','email','handphone','no_ktp','pengguna','rekening']
        if not isinstance(d,dict) or any(not isinstance(d.get(k),str) or not d[k] or len(d[k])>200 for k in need_f): return deny(400,'data tidak valid')
        if not RE_EMAIL.match(d['email']) or not RE_DIGITS.match(d['handphone']) or not RE_DIGITS.match(d['no_ktp']): return deny(400,'format salah')
        allowed=set(ENC)|set(PLAIN)|{'rekening'}; rec={k:(v if isinstance(v,str) else None) for k,v in d.items() if k in allowed}   # mass-assignment: hanya kolom whitelist
        store.c.execute('BEGIN IMMEDIATE'); rid=store.insert(rec); pid=store.get(rid,['nama'])['public_id']
        audit.log(g.s['u'],'admin','CREATE',pid,list(rec),'ok'); return jsonify(public_id=pid),201
    @app.get('/')
    def index(): return send_from_directory('static','index.html')
    @app.get('/app.js')
    def js(): return send_from_directory('static','app.js')
    @app.get('/style.css')   # sebelumnya tidak ada rute ini: halaman tampil tanpa gaya (404 JSON, ditolak nosniff)
    def css(): return send_from_directory('static','style.css')
    @app.get('/favicon.svg')
    def favicon(): return send_from_directory('static','favicon.svg')
    @app.errorhandler(Exception)
    def err(e):
        code=getattr(e,'code',500) if hasattr(e,'code') and isinstance(getattr(e,'code'),int) else 500
        return jsonify(error='kesalahan permintaan' if code<500 else 'kesalahan server'),code
    return app

def seed_accounts(app, member_ids):
    a=app.acc; a.execute('DELETE FROM akun')
    rows=[('adm1','admin',None,'Adm1n-Lab!'),('keu1','keuangan',None,'Keu1-Lab!'),('pub1','publik',None,'Pub1-Lab!'),('ana1','analis',None,'Ana1-Lab!')]
    rows+=[(f'ang{i}','anggota',i,f'Ang{i}-Lab!') for i in member_ids]
    for u,r,m,p in rows: a.execute('INSERT INTO akun VALUES(?,?,?,?)',(u,r,m,hash_pw(p)))
    a.commit()
