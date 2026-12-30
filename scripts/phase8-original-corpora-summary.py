"""Summarize old suites and explicit per-case changed outcomes, without source text."""
import argparse,json,hashlib
from pathlib import Path
from collections import Counter
p=argparse.ArgumentParser();p.add_argument('before',type=Path);p.add_argument('after',type=Path);p.add_argument('out',type=Path);a=p.parse_args()
def readrows(p):return [json.loads(s) for s in p.read_text().splitlines()]
sh=lambda p:hashlib.sha256(p.read_bytes()).hexdigest()
out=[]
for name,n in [('binding264',264),('family408',408),('blind400',400),('safety48',48),('binding-adjudicated',12),('family-adjudicated',60)]:
    data=[]
    for d in (a.before,a.after):
        path=d/(name+'.stdout')
        if name.startswith('family'):data.append(json.loads(path.read_text())['tests'])
        else:data.append(readrows(d/(name+'.jsonl')))
    x,y=data;X={r['id']:r for r in x};Y={r['id']:r for r in y}
    assert len(x)==len(y)==len(X)==len(Y)==n and X.keys()==Y.keys()
    status=lambda z:z['ordinary']['outcome'] if name.startswith('binding') else z['status'] if name.startswith('family') else z['state']
    projection=lambda z:(z.get('fixtureSha256'),z.get('caseSha256'),z.get('sourceSha256'),z.get('sourceHashes'))
    assert all(projection(X[k])==projection(Y[k]) for k in X)
    fixtureSeal=hashlib.sha256(json.dumps([[k,projection(X[k])] for k in sorted(X)],sort_keys=True,separators=(',',':')).encode()).hexdigest()
    b=Counter(status(z) for z in x);f=Counter(status(z) for z in y)
    extra={}
    if name in ('blind400','safety48'):
        extra={lane:{k:dict(Counter(status(z) for z in rr if z['kind']==k)) for k in ('positive','negative','uncertainty')} for lane,rr in [('before',x),('after',y)]}
    out.append({'id':name,'endpoint':'original-synthetic','split':'prior-exposed','stratum':'legacy-suite','state':'qualified-not-gate-green' if f.get('pass',0)!=n else 'all-pass','reason':'unchanged historical suite and fixed denominator; no new external accuracy','beforeCounts':dict(b),'afterCounts':dict(f),'beforeExit':int((a.before/(name+'.exit')).read_text()),'afterExit':int((a.after/(name+'.exit')).read_text()),'size':n,'fixtureIdentityPreserved':True,'fixtureIdentitySha256':fixtureSeal,'beforeStderrSha256':sh(a.before/(name+'.stderr')),'afterStderrSha256':sh(a.after/(name+'.stderr')),'beforeReceiptSha256':sh(a.before/(name+'.stdout')),'afterReceiptSha256':sh(a.after/(name+'.stdout')),'subgroups':extra})
    outcome=lambda z:z.get('ordinary') if name.startswith('binding') else z.get('result') if name.startswith('family') else z.get('actual')
    for k in sorted(X):
        l,h=X[k],Y[k]
        if status(l)!=status(h) or outcome(l)!=outcome(h):
            out.append({'id':name+':'+k,'endpoint':'original-synthetic-transition','split':'prior-exposed','stratum':name,'state':status(h),'reason':'native observation changed' if outcome(l)!=outcome(h) else 'verdict changed','before':status(l),'after':status(h),'loss':status(l)=='pass' and status(h)!='pass','gain':status(h)=='pass' and status(l)!='pass','nativePayloadChanged':outcome(l)!=outcome(h)})
a.out.write_text(''.join(json.dumps(x,sort_keys=True,separators=(',',':'))+'\n' for x in out))
print(json.dumps({'rows':len(out),'summaries':[x for x in out if x['endpoint']=='original-synthetic']},sort_keys=True))
