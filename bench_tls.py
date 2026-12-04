"""Biaya TLS: HTTPS vs HTTP biasa pada server nyata (loopback), koneksi baru vs keep-alive. 5 pengulangan."""
import os, ssl, json, time, threading, subprocess, http.client, statistics as S, shutil
from http.server import ThreadingHTTPServer, BaseHTTPRequestHandler
# Server dev Werkzeug selalu mengirim 'Connection: close' sehingga keep-alive tak dapat diukur; dipakai server HTTP/1.1 minimal
# yang meneruskan permintaan ke aplikasi Flask yang SAMA, identik untuk HTTP dan HTTPS.
from proteksi import *; from app import create_app, seed_accounts
shutil.rmtree('bench_tls',ignore_errors=True); os.makedirs('bench_tls/tls')
for f in ('protected.db','vault.db','keyring.json'): shutil.copy('out/'+f,'bench_tls/'+f)
kek=unb64(open('out/KEK.b64').read()); d='bench_tls/tls/'; sh=lambda c: subprocess.run(c,shell=True,check=True,capture_output=True)
sh(f'openssl req -x509 -newkey rsa:2048 -nodes -keyout {d}ca.key -out {d}ca.crt -days 2 -subj "/CN=Lab CA" 2>/dev/null')
sh(f'openssl req -newkey rsa:2048 -nodes -keyout {d}s.key -out {d}s.csr -subj "/CN=localhost" 2>/dev/null'); open(d+'e.cnf','w').write('subjectAltName=DNS:localhost\n')
sh(f'openssl x509 -req -in {d}s.csr -CA {d}ca.crt -CAkey {d}ca.key -CAcreateserial -out {d}s.crt -days 2 -extfile {d}e.cnf 2>/dev/null')
app=create_app('bench_tls',kek); seed_accounts(app,[]); pid=app.store.get(1,['nama'])['public_id']
ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); ctx.minimum_version=ssl.TLSVersion.TLSv1_2; ctx.load_cert_chain(d+'s.crt',d+'s.key')
cli=app.test_client()
class KA(BaseHTTPRequestHandler):
    protocol_version='HTTP/1.1'; wbufsize=65536; disable_nagle_algorithm=True   # hindari jebakan Nagle+delayed-ACK (~40 ms)
    def log_message(self,*a): pass
    def _do(self):
        n=int(self.headers.get('Content-Length') or 0); body=self.rfile.read(n) if n else None
        r=cli.open(self.path,method=self.command,headers={k:v for k,v in self.headers.items()},data=body); b=r.get_data()
        self.send_response(r.status_code)
        for k,v in r.headers: 
            if k.lower()!='content-length': self.send_header(k,v)
        self.send_header('Content-Length',str(len(b))); self.end_headers(); self.wfile.write(b)
    do_GET=do_POST=_do
class Srv(ThreadingHTTPServer): daemon_threads=True
def serve(port,tls):
    sv=Srv(('127.0.0.1',port),KA)
    if tls: sv.socket=ctx.wrap_socket(sv.socket,server_side=True)
    threading.Thread(target=sv.serve_forever,daemon=True).start()
serve(28443,True); serve(28080,False)
time.sleep(.3); cl=ssl.create_default_context(cafile=d+'ca.crt')
def conn(tls): return http.client.HTTPSConnection('localhost',28443,context=cl,timeout=5) if tls else http.client.HTTPConnection('localhost',28080,timeout=5)
def login(tls):
    c=conn(tls); c.request('POST','/api/login',json.dumps({'username':'adm1','password':'Adm1n-Lab!'}),{'Content-Type':'application/json'}); return json.loads(c.getresponse().read())['token']
pct=lambda v,p: sorted(v)[min(len(v)-1,int(p/100*len(v)))]; R=[]
for rep in range(1,6):
    for tls in (False,True):
        tok=login(tls); H={'Authorization':'Bearer '+tok}
        for mode in ('keepalive','konek_baru'):
            lat=[]; err=0; c=conn(tls) if mode=='keepalive' else None; n=500 if mode=='keepalive' else 200
            for _ in range(n):
                s=time.perf_counter_ns()
                try:
                    cc=c or conn(tls); cc.request('GET','/api/anggota/'+pid,headers=H); r=cc.getresponse(); r.read(); err+= r.status!=200
                    if not c: cc.close()
                except Exception: err+=1
                lat.append((time.perf_counter_ns()-s)/1e6)
            R.append({'rep':rep,'transport':'https' if tls else 'http','mode':mode,'p50':pct(lat,50),'p95':pct(lat,95),'p99':pct(lat,99),'errors':err,'n':n})
json.dump(R,open('bench_tls/hasil_mentah.json','w'),indent=1)
out={}
for t in ('http','https'):
    for m in ('keepalive','konek_baru'):
        rs=[r for r in R if r['transport']==t and r['mode']==m]; out[f'{t}|{m}']={k:round(S.median(r[k] for r in rs),3) for k in('p50','p95','p99')}|{'errors':sum(r['errors'] for r in rs)}
print(json.dumps(out,indent=1)); json.dump(out,open('bench_tls/ringkasan.json','w'),indent=1)
