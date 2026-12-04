import json, statistics as S, collections, hashlib
rows=[json.loads(l) for l in open('bench/hasil_mentah.jsonl')]; tg=json.load(open('targets.json'))['target']; build=json.load(open('bench/build.json'))
g=collections.defaultdict(list)
for r in rows: g[(r['mode'],r['op'])].append(r)
med=lambda mode,op,k: S.median(x[k] for x in g[(mode,op)])
rng=lambda mode,op,k: (min(x[k] for x in g[(mode,op)]),max(x[k] for x in g[(mode,op)]))
R={}
for op in ('O1_baca_lengkap','O2_baca_minimal','O3_cari_email','O4_insert_commit','O6_http_baca'):
    for m in ('before','after'):
        R[(m,op)]={k:med(m,op,k) for k in ('p50_ms','p95_ms','p99_ms','throughput','cpu_s','errors')}; R[(m,op)]['p95_rentang']=rng(m,op,'p95_ms')
out=[]
print(f"{'op':20s} {'mode':7s} {'p50':>8s} {'p95':>8s} {'p99':>8s} {'ops/s':>9s} {'cpu_s':>6s} err  p95[min-max]")
for op in ('O1_baca_lengkap','O2_baca_minimal','O3_cari_email','O4_insert_commit','O6_http_baca'):
    for m in ('before','after'):
        d=R[(m,op)]; print(f"{op:20s} {m:7s} {d['p50_ms']:8.3f} {d['p95_ms']:8.3f} {d['p99_ms']:8.3f} {d['throughput']:9.0f} {d['cpu_s']:6.2f} {int(d['errors'])}  [{d['p95_rentang'][0]:.3f}-{d['p95_rentang'][1]:.3f}]")
agg={m:{op:med(m,op,'p50_ms') for op in ('O5a_agregat_plain','O5b_agregat_status')} for m in ('before','after')}
bk={m:(med(m,'O7_backup_restore','backup_s'),med(m,'O7_backup_restore','restore_s'),med(m,'O7_backup_restore','ukuran_backup_B')) for m in ('before','after')}
rss={m:(med(m,'RSS_sebelum_backup_MB','nilai'),med(m,'RSS_puncak_akhir_MB','nilai')) for m in ('before','after')}
print('agregat ms',agg); print('backup,restore,ukuran',bk); print('RSS sebelum backup / puncak MB',rss)
ratio=build['ukuran_protected_B']/build['ukuran_plain_B']; print('ukuran',build['ukuran_plain_B'],build['ukuran_protected_B'],round(ratio,2))
tot={m:bk[m][0]+bk[m][1] for m in bk}
# evaluasi target
chk=[]
def add(id,desc,nilai,batas,ok): chk.append({'id':id,'target':desc,'hasil':nilai,'batas':batas,'status':'TERCAPAI' if ok else 'TIDAK TERCAPAI'})
a=R[('after','O1_baca_lengkap')]; add('T1','Baca rekaman lengkap p95 (ms) & throughput',f"p95={a['p95_ms']:.3f} ms; {a['throughput']:.0f} ops/s",f"p95<={tg['T1_baca_rekaman_lengkap_p95_ms']} ms; >= {tg['T1_throughput_min_ops_s']} ops/s",a['p95_ms']<=tg['T1_baca_rekaman_lengkap_p95_ms'] and a['throughput']>=tg['T1_throughput_min_ops_s'])
a=R[('after','O2_baca_minimal')]; add('T2','Baca minimal p95 (ms)',f"{a['p95_ms']:.3f}",f"<={tg['T2_baca_minimal_p95_ms']}",a['p95_ms']<=tg['T2_baca_minimal_p95_ms'])
a=R[('after','O3_cari_email')]; add('T3','Cari eksak p95 (ms)',f"{a['p95_ms']:.3f}",f"<={tg['T3_cari_eksak_p95_ms']}",a['p95_ms']<=tg['T3_cari_eksak_p95_ms'])
rr=R[('after','O4_insert_commit')]['p50_ms']/R[('before','O4_insert_commit')]['p50_ms']; add('T4','Insert+commit: rasio p50 sesudah/sebelum',f"{rr:.2f}x",f"<={tg['T4_insert_commit_p50_rasio_maks']}x",rr<=tg['T4_insert_commit_p50_rasio_maks'])
r5=agg['after']['O5a_agregat_plain']/agg['before']['O5a_agregat_plain']; add('T5a','Agregat kolom plaintext: rasio',f"{r5:.2f}x",f"<={tg['T5a_agregat_kolom_plain_rasio_maks']}x",r5<=tg['T5a_agregat_kolom_plain_rasio_maks'])
s5=agg['after']['O5b_agregat_status']/1000; add('T5b','Agregat kolom terenkripsi (50k baris), detik',f"{s5:.3f}",f"<={tg['T5b_agregat_kolom_terenkripsi_detik_maks']}",s5<=tg['T5b_agregat_kolom_terenkripsi_detik_maks'])
a=R[('after','O6_http_baca')]; add('T6','HTTP baca p95 (ms)',f"{a['p95_ms']:.3f}",f"<={tg['T6_http_baca_p95_ms']}",a['p95_ms']<=tg['T6_http_baca_p95_ms'])
add('T7','Pertumbuhan penyimpanan (rasio)',f"{ratio:.2f}x",f"<={tg['T7_pertumbuhan_penyimpanan_rasio_maks']}x",ratio<=tg['T7_pertumbuhan_penyimpanan_rasio_maks'])
rb=tot['after']/tot['before']; add('T8','Backup+restore: rasio waktu',f"{rb:.2f}x ({tot['after']:.3f}s vs {tot['before']:.3f}s)",f"<={tg['T8_backup_restore_rasio_maks']}x",rb<=tg['T8_backup_restore_rasio_maks'])
er=sum(x['errors'] for x in rows)/max(1,sum(x.get('n',1) for x in rows if x['op'].startswith('O') and x['op'][1] in '1234')); add('T9','Error rate',f"{er:.4f}",f"<={tg['T9_error_rate_maks']}",er<=tg['T9_error_rate_maks'])
add('T10','Kebenaran sampel 1000 baris x 29 kolom',f"{100-100*build['sel_salah_dari_29000']/29000:.2f}%",f">= {tg['T10_kebenaran_sampel_min_persen']}%",build['sel_salah_dari_29000']==0)
for c in chk: print(c['status'].ljust(15),c['id'].ljust(4),c['target'],'|',c['hasil'],'| batas',c['batas'])
json.dump({'ringkas':{f'{m}|{op}':v for (m,op),v in R.items()},'agregat_ms':agg,'backup':bk,'rss':rss,'ukuran':{'plain':build['ukuran_plain_B'],'protected':build['ukuran_protected_B'],'rasio':ratio},'evaluasi_target':chk,
 'targets_sha256':hashlib.sha256(open('targets.json','rb').read()).hexdigest(),'targets_ditetapkan':open('targets.timestamp').read().strip()},open('bench/ringkasan.json','w'),indent=1,ensure_ascii=False)
