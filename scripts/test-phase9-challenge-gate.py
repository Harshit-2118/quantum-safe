"""Review gate over actual scanner receipts; not a native scanner execution."""
import json,sys,pathlib
def read(p):return [json.loads(l) for l in pathlib.Path(p).read_text().splitlines()]
baseline,first,final,gate=sys.argv[1:]
B=read(baseline);F=read(first);T=read(final)
def checked(rows,n):
 return len(rows)==n and len({x['id'] for x in rows})==n
assert checked(B,1024) and checked(T,1024) and checked(F,64)
b={x['id']:x for x in B}; t={x['id']:x for x in T}
assert all(b[x['id']]['caseDigest']==x['caseDigest'] for x in F+T)
assert set(b)==set(t) and all(x['reserved'] for x in F)
def counts(r):
 p=[x for x in r if x['truth']=='positive']
 return {'cases':len(r),'eligibles':len(p),'exact':sum(x['project'].get('exact')==1 for x in p),'pass':sum(x['state']=='pass' for x in r),'sentinel':sum(x['project'].get('sentinel')==1 for x in r),'contrary':sum(bool(x['project'].get('wrong')) for x in r)}
f=counts(F);z=counts(T)
loss=sum(x['truth']=='positive' and x['project'].get('exact')==1 and t[x['id']]['project'].get('exact')!=1 for x in B)
if gate=='challenge':
 ok=z['pass']==1024 and z['sentinel']==1024 and z['contrary']==0 and loss==0
elif gate=='first-look':
 ok=f['exact']*100>=85*f['eligibles'] and f['sentinel']==64 and f['contrary']==0
else:raise ValueError(gate)
print(json.dumps({'gate':gate,'ok':ok,'firstLook':f,'final':z,'baselineLosses':loss},sort_keys=True))
sys.exit(0 if ok else 1)
