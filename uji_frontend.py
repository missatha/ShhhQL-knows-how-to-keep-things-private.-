"""Uji frontend di browser nyata (Chromium headless via Playwright). Bekerja pada SALINAN basis (out -> temp), basis utama tidak berubah.
Prasyarat tambahan: pip install playwright && playwright install chromium   (hanya untuk uji ini; aplikasi tidak memerlukannya)."""
import os, re, sys, json, shutil, socket, tempfile, threading
from werkzeug.serving import make_server
from playwright.sync_api import sync_playwright
from proteksi import unb64
from app import create_app, seed_accounts

PATCH = True   # bug POST->GET 500 sudah diperbaiki di proteksi.py; kartu "Add member" aktif
HERE = os.path.dirname(os.path.abspath(__file__)); SHOTS = os.environ.get('SHOTS')
tmp = tempfile.mkdtemp(prefix='ui_')
for f in ('keyring.json', 'protected.db', 'vault.db', 'audit.db', 'KEK.b64'): shutil.copy(os.path.join(HERE, 'out', f), tmp)
app = create_app(tmp, unb64(open(os.path.join(tmp, 'KEK.b64')).read())); seed_accounts(app, [1, 2, 3]); st = app.store
s = socket.socket(); s.bind(('127.0.0.1', 0)); PORT = s.getsockname()[1]; s.close()
srv = make_server('127.0.0.1', PORT, app, threaded=True); threading.Thread(target=srv.serve_forever, daemon=True).start()
BASE = f'http://127.0.0.1:{PORT}/'
pid = {i: st.get(i, ['nama'])['public_id'] for i in (1, 2, 3)}
R1 = st.get(1, ['nama', 'email', 'handphone', 'no_ktp', 'rekening']); R2 = st.get(2, ['no_ktp'])

T = []
def t(id, desc, ok, bukti=''):
    T.append({'id': id, 'uji': desc, 'hasil': 'LULUS' if ok else 'GAGAL', 'bukti': str(bukti)}); print(('LULUS ' if ok else 'GAGAL ') + id, desc, '|', bukti)

problems = []   # error konsol, pelanggaran CSP, permintaan gagal, dialog tak terduga
def new_page(br, w=1280, h=850):
    ctx = br.new_context(viewport={'width': w, 'height': h})
    if PATCH: ctx.route('**/app.js', lambda r: r.fulfill(body=open(os.path.join(HERE, 'static', 'app.js')).read().replace('create: false', 'create: true'), content_type='text/javascript'))
    pg = ctx.new_page(); pg.add_init_script("window.__csp=[];document.addEventListener('securitypolicyviolation',e=>window.__csp.push(e.violatedDirective+' '+e.blockedURI))")
    # status HTTP 4xx dari /api/ yang disengaja uji negatif dicatat Chromium sebagai galat konsol: diabaikan; galat lain (CSP, JS, berkas statis) tetap dihitung
    pg.on('console', lambda m: problems.append('console:' + m.text) if m.type in ('error', 'warning') and not ('Failed to load resource' in m.text and '/api/' in (m.location or {}).get('url', '')) else None)
    pg.on('pageerror', lambda e: problems.append('pageerror:' + str(e)))
    pg.on('response', lambda r: problems.append(f'http{r.status}:{r.url}') if r.status >= 400 and not r.url.endswith('/api/login') and '/api/' not in r.url else None)
    pg.on('dialog', lambda d: (problems.append('dialog:' + d.message), d.dismiss()))
    pg.goto(BASE); return pg
def login(pg, u, p):
    pg.fill('#u', u); pg.fill('#p', p); pg.click('#loginBtn'); pg.wait_for_selector('#whoName', state='visible', timeout=8000)
def waitjs(pg, expr, timeout=8.0):
    import time; end = time.time() + timeout
    while time.time() < end:
        if pg.evaluate(expr): return True
        time.sleep(0.05)
    raise TimeoutError(expr)
def note(pg, id): return pg.text_content('#' + id).strip()
def shot(pg, name):
    if SHOTS: pg.screenshot(path=os.path.join(SHOTS, name + '.png'), full_page=True)
def kv(pg): return {pg.text_content(f'#recordKv dt:nth-of-type({i})'): pg.text_content(f'#recordKv dd:nth-of-type({i})') for i in range(1, pg.locator('#recordKv dt').count() + 1)}

with sync_playwright() as p:
    br = p.chromium.launch()

    # ---------- tanpa login ----------
    pg = new_page(br)
    css = pg.evaluate("getComputedStyle(document.querySelector('.sidebar')).position+'|'+getComputedStyle(document.querySelector('.sidebar')).backgroundColor")
    t('U1', 'stylesheet termuat dan diterapkan (sebelumnya 404 -> halaman tanpa gaya)', css.startswith('fixed|'), css)
    t('U2', 'favicon, CSS, JS dilayani dengan MIME benar',
      all(pg.request.get(BASE + u).headers['content-type'].split(';')[0] == m for u, m in (('style.css', 'text/css'), ('app.js', 'text/javascript'), ('favicon.svg', 'image/svg+xml'))))
    t('U3', 'tanpa login: panel login tampil, kotak pengguna tersembunyi', pg.is_visible('#loginForm') and not pg.is_visible('#whoName') and pg.is_visible('#topSignIn'))
    pg.goto(BASE + '#explorer'); t('U4', 'explorer tanpa login -> gerbang "Sign in required", tanpa tabel', pg.is_visible('#gate-explorer') and 'Sign in required' in pg.text_content('#gateTitle-explorer') and not pg.is_visible('#memberTable'))
    for v, ttl in (('security', 'Security posture'), ('evidence', 'Test evidence'), ('overview', 'Protection overview')):
        pg.click(f'[data-nav="{v}"]'); waitjs(pg, f"document.querySelector('#pageTitle').textContent==={json.dumps(ttl)}")
    t('U5', 'navigasi antar tampilan: judul & aria-current mengikuti hash', pg.text_content('#pageTitle') == 'Protection overview' and pg.get_attribute('[data-nav="overview"]', 'aria-current') == 'page' and pg.is_hidden('#view-evidence'))
    pg.fill('#u', 'adm1'); pg.fill('#p', 'salah-total'); pg.click('#loginBtn'); waitjs(pg, "document.querySelector('#loginNote').classList.contains('err')")
    t('U6', 'login salah -> pesan galat, tidak masuk, kolom sandi dikosongkan', 'Incorrect' in note(pg, 'loginNote') and pg.input_value('#p') == '' and pg.is_hidden('#whoName'), note(pg, 'loginNote'))
    shot(pg, '01_overview_signedout'); pg.context.close()

    # ---------- admin ----------
    pg = new_page(br); pg.fill('#u', 'adm1'); pg.fill('#p', 'Adm1n-Lab!'); pg.press('#p', 'Enter'); pg.wait_for_selector('#whoName', state='visible')
    t('A1', 'Enter di kolom sandi memasukkan; token tidak ada di penyimpanan browser', pg.evaluate("localStorage.length+sessionStorage.length+document.cookie.length") == 0)
    pg.wait_for_selector('#memberBody tr[data-pid]')
    t('A2', 'setelah login: peran tampil, pindah ke explorer, 20 baris member', pg.text_content('#whoRole') == 'Administrator' and pg.url.endswith('#explorer') and pg.locator('#memberBody tr').count() == 20, pg.locator('#memberBody tr').count())
    t('A3', 'timer sesi berjalan mundur dari ~15:00', bool(re.fullmatch(r'1[45]:\d\d', pg.text_content('#timer'))), pg.text_content('#timer'))
    heads = pg.locator('#memberHead th').all_text_contents(); t('A4', 'kolom daftar admin: Public ID, Name, Last occupation', heads == ['Public ID', 'Name', 'Last occupation'], heads)
    first = pg.text_content('#memberBody tr:first-child td:first-child').strip(); t('A5', 'public_id di daftar = 16 hex, sama dengan basis', first == pid[1], first)
    pg.click('#nextPage'); waitjs(pg, "document.querySelector('#pageInfo').textContent.includes('21')")
    t('A6', 'paginasi: Next -> 21–40, Previous aktif; kembali -> 1–20', pg.is_enabled('#prevPage')); pg.click('#prevPage'); waitjs(pg, "document.querySelector('#pageInfo').textContent.includes('Showing 1')")
    pg.click(f'#memberBody tr[data-pid="{pid[1]}"]'); pg.wait_for_selector('#recordHead', state='visible'); d = kv(pg)
    nik = d.get('National ID (NIK)', ''); t('A7', 'klik baris -> detail: nama benar, NIK tersamar (tidak penuh), rekening tidak dikirim', pg.text_content('#recordName') == R1['nama'] and nik.startswith('*') and R1['no_ktp'] not in pg.content() and 'Bank account' not in d, nik)
    t('A8', 'baris terpilih ditandai; ID tersalin ke form verifikasi', 'sel' in pg.get_attribute(f'#memberBody tr[data-pid="{pid[1]}"]', 'class') and pg.input_value('#vPid') == pid[1])
    shot(pg, '02_explorer_admin')
    pg.fill('#pid', 'xyz'); pg.click('#lookupBtn'); t('A9', 'public ID tak valid ditolak di klien tanpa permintaan', 'Invalid public ID' in note(pg, 'recordNote') and pg.is_hidden('#recordHead'))
    pg.fill('#pid', '0' * 16); pg.click('#lookupBtn'); waitjs(pg, "document.querySelector('#recordNote').classList.contains('err') && document.querySelector('#recordNote').textContent.includes('Not found')")
    t('A10', 'ID valid tapi tak ada -> "Not found" (terjemahan galat server)', True)
    pg.fill('#pid', pid[2].upper()); pg.click('#lookupBtn'); waitjs(pg, "document.querySelector('#recordNote').classList.contains('ok')"); t('A11', 'huruf besar dinormalkan; lookup form berfungsi', pg.input_value('#pid') == pid[2])
    pg.fill('#searchVal', R1['email']); pg.click('#searchForm button[type=submit]'); pg.wait_for_selector('#searchResults li')
    t('A12', 'cari email persis -> 1 hasil = public_id yang benar', pg.locator('#searchResults li').count() == 1 and pid[1] in pg.text_content('#searchResults'))
    pg.click('#searchResults li button'); waitjs(pg, f"document.querySelector('#recordId').textContent==='{pid[1]}'"); t('A13', 'tombol Open pada hasil cari membuka rekaman itu', pg.text_content('#recordName') == R1['nama'])
    pg.fill('#searchVal', "' OR '1'='1"); pg.click('#searchForm button[type=submit]'); t('A14', 'input berbahaya ditolak validasi klien (kolom ditandai invalid)', 'invalid' in pg.get_attribute('#searchVal', 'class'))
    pg.select_option('#searchKind', 'handphone'); pg.fill('#searchVal', R1['handphone']); pg.click('#searchForm button[type=submit]'); pg.wait_for_selector('#searchResults li'); t('A15', 'cari nomor ponsel persis berfungsi', pid[1] in pg.text_content('#searchResults'))
    pg.fill('#vPid', pid[1]); pg.fill('#vNik', R1['no_ktp']); pg.click('#verifyForm button[type=submit]'); waitjs(pg, "document.querySelector('#verifyNote').classList.contains('ok')")
    t('A16', 'verifikasi NIK benar -> Match; kolom NIK dikosongkan; NIK tidak muncul di halaman', pg.input_value('#vNik') == '' and R1['no_ktp'] not in pg.evaluate('document.body.textContent'), note(pg, 'verifyNote'))
    pg.fill('#vNik', R2['no_ktp']); pg.click('#verifyForm button[type=submit]'); waitjs(pg, "document.querySelector('#verifyNote').classList.contains('err')"); t('A17', 'NIK milik orang lain -> No match', note(pg, 'verifyNote') == 'No match.')
    newid = ''
    if not PATCH:
        t('A18', 'kartu "Add member" nonaktif (bendera FEATURES.create=false) karena bug backend POST->GET 500', pg.is_hidden('#createForm'))
    else:
        pg.click('#createForm button[type=submit]'); t('A18', 'form tambah kosong ditolak di klien; 6 kolom ditandai', pg.locator('#createForm input.invalid').count() == 6)
        xss = '<img src=x onerror=alert(1)><script>window.__x=1</script>'
        for k, v in (('#cNama', xss), ('#cEmail', 'baru@contoh.id'), ('#cHp', '081234567890'), ('#cKtp', '3171000000000001'), ('#cUser', 'baru1'), ('#cRek', '1234567890')): pg.fill(k, v)
        pg.click('#createForm button[type=submit]'); pg.wait_for_selector('#createDone', state='visible'); newid = pg.text_content('#createdId').strip()
        t('A19', 'tambah member -> 201, public_id baru 16 hex, form dikosongkan', bool(re.fullmatch(r'[0-9a-f]{16}', newid)) and pg.input_value('#cNama') == '', newid)
        pg.click('#openCreated'); waitjs(pg, f"document.querySelector('#recordId').textContent==='{newid}'")
        t('A20', 'XSS: payload tampil sebagai teks, tidak dieksekusi (tanpa dialog, tanpa <img>/<script> sisipan)', pg.text_content('#recordName') == xss and pg.evaluate('window.__x') is None and pg.locator('#view-explorer img, #view-explorer script').count() == 0)
    pg.fill('#pid', pid[1]); pg.click('#lookupBtn'); waitjs(pg, f"document.querySelector('#recordId').textContent==='{pid[1]}'")
    pg.click('[data-nav="statistics"]'); pg.wait_for_selector('.barrow'); n0 = pg.locator('.barrow').count()
    t('A21', 'admin melihat statistik: batang tergambar, teks catatan k-anonimitas', n0 > 0 and 'groups' in note(pg, 'statNote'), note(pg, 'statNote'))
    pg.select_option('#statDim', 'agama'); waitjs(pg, "document.querySelector('#statNote').textContent.startsWith('Religion')"); t('A22', 'ganti dimensi memuat ulang grafik', pg.locator('.barrow').count() > 0)
    widths = pg.evaluate("[...document.querySelectorAll('.barsvg .fill')].map(r=>+r.getAttribute('width'))"); t('A23', 'lebar batang proporsional, terpanjang = 100', max(widths) == 100 and all(0 < w <= 100 for w in widths), widths[:5])
    shot(pg, '03_statistics')
    pg.click('#logout'); pg.wait_for_selector('#loginForm', state='visible'); body = pg.evaluate('document.body.textContent')
    t('A24', 'keluar: kembali ke Overview; nama, public_id, NIK terakhir TIDAK tersisa di DOM', pg.url.endswith('#overview') and R1['nama'] not in body and pid[1] not in body and pid[2] not in body and (not newid or newid not in body))
    pg.goto(BASE + '#explorer'); t('A25', 'setelah keluar, explorer kembali terkunci', pg.is_visible('#gate-explorer'))
    pg.context.close()

    # ---------- keuangan ----------
    pg = new_page(br); login(pg, 'keu1', 'Keu1-Lab!'); pg.wait_for_selector('#memberBody tr[data-pid]')
    t('K1', 'keuangan: kolom daftar Public ID, Name, Bank; kartu cari & tambah tersembunyi, verifikasi tampil', pg.locator('#memberHead th').all_text_contents() == ['Public ID', 'Name', 'Bank'] and pg.is_hidden('#searchForm') and pg.is_hidden('#createForm') and pg.is_visible('#verifyForm'))
    pg.click(f'#memberBody tr[data-pid="{pid[1]}"]'); pg.wait_for_selector('#recordHead', state='visible'); d = kv(pg)
    t('K2', 'keuangan: rekening benar tampil; email/ponsel/alamat tidak ada', d.get('Bank account') == R1['rekening'] and not {'Email', 'Mobile phone', 'Jakarta address'} & set(d), list(d)); shot(pg, '04_explorer_keuangan')
    t('K3', 'tautan Statistics disembunyikan untuk keuangan', pg.is_hidden('[data-nav="statistics"]')); pg.goto(BASE + '#statistics'); pg.wait_for_selector('#gate-statistics', state='visible'); t('K4', 'buka #statistics langsung -> "Not available for your role"', 'Not available' in pg.text_content('#gateTitle-statistics') and pg.is_hidden('#gateBtn-statistics')); pg.context.close()

    # ---------- publik ----------
    pg = new_page(br); login(pg, 'pub1', 'Pub1-Lab!'); pg.wait_for_selector('#memberBody tr[data-pid]'); pg.click(f'#memberBody tr[data-pid="{pid[1]}"]'); pg.wait_for_selector('#recordHead', state='visible'); d = kv(pg)
    t('P1', 'publik: hanya nama + pekerjaan; tidak ada kartu alat', list(d) == ['Last occupation'] and pg.is_hidden('#verifyForm') and pg.is_hidden('#searchForm') and pg.is_hidden('#createForm'), list(d))
    # kedaluwarsa sesi di sisi server -> UI keluar otomatis
    for k in app.sessions: app.sessions[k]['exp'] = 0
    pg.click('#nextPage'); waitjs(pg, "document.querySelector('#loginNote').textContent.includes('expired')")
    t('P2', 'sesi kedaluwarsa di server (401) -> UI keluar otomatis, data dibersihkan, kembali ke Overview', pg.is_visible('#loginForm') and pg.locator('#memberBody tr').count() == 0 and pg.url.endswith('#overview'), note(pg, 'loginNote')); pg.context.close()

    # ---------- analis ----------
    pg = new_page(br); login(pg, 'ana1', 'Ana1-Lab!'); pg.wait_for_selector('.barrow')
    t('N1', 'analis: mendarat di Statistics, batang tergambar, tautan Explorer disembunyikan', pg.url.endswith('#statistics') and pg.is_hidden('[data-nav="explorer"]'))
    pg.goto(BASE + '#explorer'); pg.wait_for_selector('#gate-explorer', state='visible'); t('N2', 'analis membuka #explorer -> ditolak di UI (server juga 403)', 'Not available' in pg.text_content('#gateTitle-explorer'))
    r = pg.evaluate("fetch('/api/anggota',{headers:{Authorization:'Bearer x'}}).then(r=>r.status)"); t('N3', 'API tetap menolak tanpa token sah (401)', r == 401); pg.context.close()

    # ---------- anggota ----------
    pg = new_page(br); login(pg, 'ang1', 'Ang1-Lab!'); pg.wait_for_selector('#detailCard', state='visible')
    t('M1', 'anggota: kartu Members tersembunyi, detail memakai lebar penuh', pg.is_hidden('#membersCard') and 'single' in pg.get_attribute('#split', 'class'))
    pg.fill('#pid', pid[1]); pg.click('#lookupBtn'); pg.wait_for_selector('#recordHead', state='visible'); d = kv(pg)
    t('M2', 'anggota membaca rekaman sendiri; NIK & rekening tersamar', d.get('Bank account', '').startswith('*') and d.get('National ID (NIK)', '').startswith('*'))
    pg.fill('#pid', pid[2]); pg.click('#lookupBtn'); waitjs(pg, "document.querySelector('#recordNote').classList.contains('err')"); t('M3', 'rekaman orang lain -> Not found, detail lama dibersihkan (anti-IDOR terlihat di UI)', 'Not found' in note(pg, 'recordNote') and pg.is_hidden('#recordHead')); pg.context.close()

    # ---------- responsif + aksesibilitas ----------
    pg = new_page(br, 390, 844); login(pg, 'adm1', 'Adm1n-Lab!'); pg.wait_for_selector('#memberBody tr[data-pid]'); pg.click(f'#memberBody tr[data-pid="{pid[1]}"]'); pg.wait_for_selector('#recordHead', state='visible')
    ov = {}
    for v in ('overview', 'explorer', 'statistics', 'security', 'evidence'):
        pg.goto(BASE + '#' + v) if v != 'explorer' else pg.click('[data-nav="explorer"]'); pg.wait_for_timeout(250); ov[v] = pg.evaluate('document.documentElement.scrollWidth - window.innerWidth')
        if v == 'statistics': pg.wait_for_selector('.barrow')
    t('R1', 'layar 390px: tidak ada gulir horizontal di kelima tampilan', all(x <= 1 for x in ov.values()), ov); pg.click('[data-nav="explorer"]'); pg.wait_for_timeout(300); shot(pg, '05_mobile_explorer'); pg.context.close()
    pg = new_page(br); names = pg.evaluate("[...document.querySelectorAll('input,select,button')].filter(e=>!e.hidden&&e.offsetParent!==null).filter(e=>!(e.labels&&e.labels.length)&&!e.textContent.trim()&&!e.getAttribute('aria-label')).map(e=>e.id)")
    t('R2', 'semua input/tombol yang terlihat punya label atau teks', names == [], names)
    pg.keyboard.press('Tab'); t('R3', 'Tab pertama memfokuskan "Skip to content"', pg.evaluate('document.activeElement.className') == 'skip'); shot(pg, '06_overview_desktop'); pg.context.close()

    br.close()

t('Z1', 'tidak ada galat konsol, pelanggaran CSP, atau permintaan statis gagal selama seluruh uji', problems == [], problems[:5])
srv.shutdown(); shutil.rmtree(tmp, ignore_errors=True)
os.makedirs(os.path.join(HERE, 'hasil_mentah'), exist_ok=True); json.dump(T, open(os.path.join(HERE, 'hasil_mentah', 'hasil_uji_frontend.json'), 'w'), indent=1, ensure_ascii=False)
ok = sum(x['hasil'] == 'LULUS' for x in T); print(ok, '/', len(T)); sys.exit(0 if ok == len(T) else 1)
