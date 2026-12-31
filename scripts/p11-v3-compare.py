"""Compare two actual frozen V3 extractions with the unchanged matcher/validator.
Do not repair status flags or relabel an unavailable scan. Source geometry and raw
facts stay in the private capture, only digests and counts enter review details.
"""
import argparse,collections as C,hashlib,json,pathlib as P,runpy
p=argparse.ArgumentParser()
for k in ('kit','reference','baseline','candidate','before','after','output'):p.add_argument(k,type=P.Path)
a=p.parse_args();a.output.mkdir();canon=lambda x:json.dumps(x,sort_keys=True,separators=(',',':'),ensure_ascii=True).encode();sha=lambda x:hashlib.sha256(x).hexdigest();rows=lambda p:[json.loads(l) for l in p.read_bytes().splitlines()if l]
load=lambda p:json.loads(p.read_bytes());
A=runpy.run_path(str((a.baseline/'scripts/test-phase7-real-replay.py').resolve()))['Replay'](a.baseline,a.reference,a.kit)
B=runpy.run_path(str((a.candidate/'scripts/test-phase7-real-replay.py').resolve()))['Replay'](a.candidate,a.reference,a.kit)
assert A.eligible==B.eligible and A.files.keys()==B.files.keys() and all(A.files[k]['sha256']==B.files[k]['sha256']for k in A.files)
base,am=A.strict_waterfall(a.before,'base');final,bm=B.strict_waterfall(a.after,'final')
key=lambda r:(r['case'],r['mode']);x={key(r):r for r in base};y={key(r):r for r in final};assert x.keys()==y.keys()and len(x)==630
assert B.ceiling()['publicLexicalOperationUpperBound']==4 and B.ceiling()['publicLexicalProjectUpperBound']==1
result=[];deltas=[]
for k in sorted(x):
 b,c=x[k],y[k];assert b['language']==c['language'] and b['split']==c['split']
 result.append(dict(id='v3-'+k[0]+'-'+k[1],kind='strict-site',tree=B.tree,baseTree=A.tree,before=b,after=c,retained=b['strictMatch']and c['strictMatch'],lost=b['strictMatch']and not c['strictMatch'],gained=not b['strictMatch']and c['strictMatch']))
for mode in ('isolated','project'):
 aa={r['file']:r for r in rows(a.before/f'raw-base-{mode}.jsonl')};bb={r['file']:r for r in rows(a.after/f'raw-final-{mode}.jsonl')};assert aa.keys()==bb.keys()==A.files.keys()
 for fid in sorted(aa):
  b,c=aa[fid],bb[fid];assert b['sha256']==c['sha256']==A.files[fid]['sha256'];X=C.Counter(canon(v)for v in b['facts']);Y=C.Counter(canon(v)for v in c['facts'])
  diffs=[]
  for name,Z in [('added',Y-X),('removed',X-Y)]:
   for v,n in sorted(Z.items()):
    j=json.loads(v);diffs.append(dict(direction=name,tupleDigest=sha(v),multiplicity=n,geometryDigest=sha(canon([j.get(k)for k in ('start','end','anchorStart','anchorEnd')])),**{k:j.get(k)for k in ('family','operation','role','provider','origin','evidenceTier')}))
  deltas.append(dict(id='raw-'+fid+'-'+mode,tree=B.tree,baseTree=A.tree,opaqueFile=fid,sourceSha256=b['sha256'],mode=mode,beforeStatus=b['status'],afterStatus=c['status'],beforeFacts=sum(X.values()),afterFacts=sum(Y.values()),retained=sum((X&Y).values()),deltas=diffs))
aggregate=[]
for mode in ('isolated','project'):
 for split in ('repair','replication'):
  for lang in ('all','javascript','python'):
   rr=[q for q in result if q['after']['mode']==mode and q['after']['split']==split and (lang=='all'or q['after']['language']==lang)]
   aggregate.append(dict(id=f'v3-{mode}-{split}-{lang}',tree=B.tree,baseTree=A.tree,kind='site-delta-aggregate',lane=['v3-strict',mode,split],language=lang,counts=dict(eligible=len(rr),baseline=sum(q['before']['strictMatch']for q in rr),candidate=sum(q['after']['strictMatch']for q in rr),retained=sum(q['retained']for q in rr),lost=sum(q['lost']for q in rr),gained=sum(q['gained']for q in rr))))
assert all(sha((a.baseline/'scripts'/f).read_bytes())==sha((a.candidate/'scripts'/f).read_bytes())for f in ('benchmark-v3-score.py','benchmark-precision-project.mjs','benchmark-recovery-scan.mjs'))
summary=dict(id='v3-summary',tree=B.tree,baseTree=A.tree,kind='v3-summary',rows=len(result),rawRows=len(deltas),rawAdded=sum(d['multiplicity']for r in deltas for d in r['deltas']if d['direction']=='added'),rawRemoved=sum(d['multiplicity']for r in deltas for d in r['deltas']if d['direction']=='removed'),strictGained=sum(q['gained']for q in result),strictLost=sum(q['lost']for q in result),ceiling=B.ceiling(),beforeMetrics=am,afterMetrics=bm,projectionUnchanged=True,precision=None)
for name,r in [('detail-v3-sites.jsonl',result),('detail-v3-raw.jsonl',deltas),('detail-v3-aggregate.jsonl',aggregate),('detail-v3-summary.jsonl',[summary])]: (a.output/name).write_bytes(b''.join(canon(x)+b'\n'for x in r))
print(json.dumps({k:v for k,v in summary.items()if k not in ('beforeMetrics','afterMetrics','ceiling')},sort_keys=True));print(json.dumps(aggregate));
