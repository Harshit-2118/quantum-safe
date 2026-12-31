"""Unchanged transfer labels/canonical scorer comparison of actual CLI captures.
Raw local coordinates hashed in returned evidence. No runtime or precision inference.
"""
import argparse,collections as C,hashlib,json,pathlib as P,runpy
p=argparse.ArgumentParser()
for x in ('kit','candidate','before','after','output'):p.add_argument(x,type=P.Path)
a=p.parse_args();a.output.mkdir();load=lambda p:json.loads(p.read_bytes());rows=lambda p:[json.loads(s)for s in p.read_bytes().splitlines()if s];canon=lambda x:json.dumps(x,sort_keys=True,separators=(',',':'),ensure_ascii=True).encode();sha=lambda x:hashlib.sha256(x).hexdigest()
K=runpy.run_path(str((a.kit/'tools/accuracy.py').resolve()));K['verify']();tree=K['digest'](K['collect'](a.candidate));
for d in (a.before,a.after):
 seal=load(d/'scored/RECEIPT-SEAL.json');assert all(sha((d/'scored'/k).read_bytes())==v for k,v in seal.items()),'scored seal drift'
 assert len(load(d/'shard-exits.json'))==8 and all(v[2]==0 for v in load(d/'shard-exits.json'))
assert (a.before/'manifest-private.json').read_bytes()==(a.after/'manifest-private.json').read_bytes()
h=rows(a.kit/'reference9/detail-transfer.jsonl');assert len(h)==960
H={(r['route'],r['id']):r for r in h};assert len(H)==960
summary=[];detail=[];deltas=[]
def runs_summary(r):return {'count':len(r),'accepted':sum(x['accepted'] for x in r),'exitCounts':dict(C.Counter(str(x['exit']) for x in r)),'receiptDigest':sha(canon(r))}
for cmd in ('ordinary','optional'):
 for mode in ('isolated','project'):
  tag=cmd+'-'+mode;b=load(a.before/'scored'/f'{tag}.json');c=load(a.after/'scored'/f'{tag}.json');assert b['labels']==c['labels']==240
  X={r['assertionId']:r for r in b['dispositions']};Y={r['assertionId']:r for r in c['dispositions']};assert X.keys()==Y.keys()and len(X)==240
  positive=sum(r['canonical']in ('tp','fn')for r in X.values());assert positive==84
  def clean(q):return {k:q[k]for k in ('accepted','canonical','cliExit','disposition','reason','status')}
  for k in sorted(X):
   x,y=X[k],Y[k];assert x['semanticState']==y['semanticState'] and x['project']==y['project'];detail.append(dict(id=tag+'-'+k,tree=tree,endpoint=tag,case=k,truth=x['semanticState'],before=clean(x),after=clean(y),historicalAgreement=clean(x)==H[(tag,k)]['after'],changed=clean(x)!=clean(y),baselineAssertionDigest=sha(canon(x)),candidateAssertionDigest=sha(canon(y))))
  U=load(a.before/cmd/'predictions.json');V=load(a.after/cmd/'predictions.json');key=lambda q:canon({x:v for x,v in q.items()if x!='predId'});u=C.Counter(key(q)for q in U if q['mode']==mode);v=C.Counter(key(q)for q in V if q['mode']==mode);
  for direction,Z in [('added',v-u),('removed',u-v)]:
   for value,count in sorted(Z.items()):
    q=json.loads(value);deltas.append(dict(id=tag+'-'+direction+'-'+sha(value)[:24],tree=tree,endpoint=tag,direction=direction,count=count,tupleDigest=sha(value),geometryDigest=sha(canon([q['fileId'],q.get('start'),q.get('end')])),**{k:q.get(k)for k in ('fileId','origin','operation','role','provider','family','claimTier','uncertainty')}))
  summary.append(dict(id=tag,tree=tree,endpoint=tag,baseline=b['canonicalLabelCounts'],candidate=c['canonicalLabelCounts'],baselineStates=b['counts'],candidateStates=c['counts'],baselineRuns=runs_summary(b['runs']),candidateRuns=runs_summary(c['runs']),rawBefore=sum(u.values()),rawAfter=sum(v.values()),rawAdded=sum((v-u).values()),rawRemoved=sum((u-v).values()),eligible=positive,historicalAgreement=sum(r['historicalAgreement']for r in detail if r['endpoint']==tag),strictPrecision=None,projectionUnchanged=True))
for n,r in [('detail-transfer-summary.jsonl',summary),('detail-transfer-sites.jsonl',detail),('detail-transfer-raw.jsonl',deltas)]:(a.output/n).write_bytes(b''.join(canon(x)+b'\n'for x in r))
print(json.dumps(summary,sort_keys=True));
