"""Bandingkan klasifikasi detektor dengan acuan tim.
Pakai: python uji_akurasi.py inventaris_data_pribadi.csv acuan_tim.csv
acuan_tim.csv: kolom `kolom`,`label_acuan` (isi: pribadi_umum / pribadi_spesifik / bukan_pribadi)
"""
import csv,sys
def norm(s):
    s=s.lower()
    if s.startswith('non-pribadi'): return 'bukan_pribadi'
    if s.startswith('spesifik'): return 'pribadi_spesifik'
    return 'pribadi_umum'
det={r['kolom']:norm(r['klasifikasi_deteksi']) for r in csv.DictReader(open(sys.argv[1],encoding='utf-8-sig'))}
ref={r['kolom']:r['label_acuan'].strip() for r in csv.DictReader(open(sys.argv[2],encoding='utf-8-sig'))}
ks=[k for k in ref if k in det]
acc=sum(det[k]==ref[k] for k in ks)/len(ks)
print(f'Akurasi: {acc:.1%} ({len(ks)} kolom)')
for lab in sorted(set(ref.values())):
    tp=sum(det[k]==lab and ref[k]==lab for k in ks); fp=sum(det[k]==lab and ref[k]!=lab for k in ks); fn=sum(det[k]!=lab and ref[k]==lab for k in ks)
    p=tp/(tp+fp) if tp+fp else 0; r=tp/(tp+fn) if tp+fn else 0
    print(f'{lab}: presisi {p:.2f} recall {r:.2f}')
for k in ks:
    if det[k]!=ref[k]: print('BEDA',k,'deteksi=',det[k],'acuan=',ref[k])
