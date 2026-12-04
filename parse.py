import re,pandas as pd
import sys; t=open(sys.argv[1] if len(sys.argv)>1 else 'data/anggota_dummy.sql',encoding='utf-8',errors='replace').read()
rows=[];cols=None
def parse_vals(s):
    out=[];i=0;n=len(s)
    while i<n:
        while i<n and s[i] in ' ,': i+=1
        if i>=n:break
        if s[i]=="'":
            i+=1;b=[]
            while i<n:
                if s[i]=="\\" and i+1<n: b.append(s[i+1]);i+=2;continue
                if s[i]=="'":
                    if i+1<n and s[i+1]=="'": b.append("'");i+=2;continue
                    i+=1;break
                b.append(s[i]);i+=1
            out.append(''.join(b))
        else:
            j=i
            while j<n and s[j]!=',': j+=1
            v=s[i:j].strip();out.append(None if v=='NULL' else v);i=j
    return out
for m in re.finditer(r"INSERT INTO `anggota` \((.*?)\) VALUES \((.*)\);\s*$",t,re.M):
    cols=[c.strip('` ') for c in m.group(1).split(',')]
    v=parse_vals(m.group(2))
    if len(v)!=len(cols): print('mismatch',len(v)); continue
    rows.append(v)
df=pd.DataFrame(rows,columns=cols)
df.to_pickle('df.pkl')
print(df.shape)
