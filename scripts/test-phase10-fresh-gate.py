"""Frozen development challenge qualification; native predictions remain immutable."""
import json,sys,hashlib,pathlib,collections
firstA,firstB,final,gate=sys.argv[1:]
def rows(p):return [json.loads(l) for l in pathlib.Path(p).read_text().splitlines()]
rA,rB,T=rows(firstA),rows(firstB),rows(final)
assert len(rA)==len(rB)==128 and len(T)==1024
assert all(x['split']=='reserved-A' for x in rA) and all(x['split']=='reserved-B' for x in rB)
lookup={x['id']:x for x in T};assert len(lookup)==1024
assert all(lookup[x['id']]['caseDigest']==x['caseDigest'] for x in rA+rB)
def summary(R):
    P=[x for x in R if x['truth']=='positive'];A=[x for x in R if x['truth']=='adverse']
    return dict(cases=len(R),positive=len(P),exact=sum(x['project'].get('target')==1 and x['state']=='pass' for x in P),adverse=len(A),unsafe=sum(bool(x['project'].get('wrong') or x['isolated'].get('wrong') or x['ordinary'].get('wrongTarget')) for x in A),callerWrong=sum(bool(x['ordinary'].get('callerWrong')) for x in R),passCount=sum(x['state']=='pass' for x in R),withheld=sum(x['state']!='pass' for x in R))
a,b,t=map(summary,(rA,rB,T))
# First-look split A and split B are separately retained. B held until
# implementation lock, so do not pool first-look and post-exposure results.
ok=(all(x['exact']*100>=85*x['positive'] and x['unsafe']==0 and x['callerWrong']==0 for x in (a,b)) if gate=='first-look' else (t['exact']*100>=85*t['positive'] and t['unsafe']==0 and t['callerWrong']==0 and t['passCount']==t['cases']))
print(json.dumps(dict(gate=gate,firstLookA=a,lockedFirstLookB=b,final=t,ok=ok),sort_keys=True));sys.exit(not ok)
