#!/usr/bin/env python3
"""Recount actual CLI receipts without importing product or matching implementation.
Classify sidecar geometry against independently replayed legacy native inventory.
"""
import argparse,collections,hashlib,json
from pathlib import Path
def rows(p):return [json.loads(x) for x in p.read_text(encoding='utf8').splitlines() if x.strip()]
def read(p):return json.loads(p.read_text(encoding='utf8'))
def sha(p):return hashlib.sha256(p.read_bytes()).hexdigest()
def can(v):return json.dumps(v,sort_keys=True,ensure_ascii=False,separators=(',',':'))
def uniq(rs,key):
 d={}
 for x in rs:
  k=key(x)
  if k in d:raise ValueError('duplicate identity')
  d[k]=x
 return d
GEO=('start','end','anchorStart','anchorEnd')
def key(x):return tuple(x[k] for k in ('file','split','sourceSha256',*GEO,'operation','relation','category'))
def geo(x):return tuple(x[k] for k in GEO)
def recount(handoff, acquisition, score, legacy):
 modes=('isolated','project')
 files=uniq(read(handoff/'expansion.json'),lambda x:x['id'])
 sp=uniq(read(handoff/'split.json'),lambda x:x['id'])
 queue=uniq(rows(handoff/'configuration-queue.jsonl'),lambda x:x['id'])
 assert len(queue)==26
 predicted=uniq(rows(acquisition/'facts.jsonl'),lambda x:(x['mode'],x['file'],x['id']))
 ac=read(acquisition/'seal.json')
 for f in ('facts','files','receipts'):assert ac[f+'Sha256']==sha(acquisition/(f+'.jsonl'))
 assert ac['old'] is False and ac['rawFacts']==len(predicted)
 ac_files=uniq(rows(acquisition/'files.jsonl'),lambda x:(x['mode'],x['file']))
 byhash={x['sha256']:i for i,x in files.items()}
 extracted={}
 # Use actual stdout JSON file bytes and their recorded hashes, not merely the projected table.
 for rc in rows(acquisition/'receipts.jsonl'):
  path=acquisition/(rc['mode']+'-'+str(rc['group'])+'.json')
  assert path.stat().st_size==rc['stdoutBytes'] and sha(path)==rc['stdoutSha256'] and rc['exit'] in (0,2)
  report=read(path);assert report['mode']==rc['mode'] and report['authenticatedAuthority']==report['runtime']=='not-established'
  assert report['scope']=='local-configuration-proof' and report['version']==1
  actual={byhash[x['sourceSha256']] for x in report['files']}
  assert actual==set(rc['files']) and len(actual)==len(rc['files'])
  for af in report['files']:
   i=byhash[af['sourceSha256']];f=files[i];q=ac_files[rc['mode'],i]
   assert af['status']==q['status'] and af['reasons']==q['reasons'] and len(af['facts'])==q['count']
   b=(handoff/f['path']).read_bytes();assert sha(handoff/f['path'])==q['sourceSha256']==f['sha256']
   length=len(b.decode('utf8'))
   for fact in af['facts']:
    k=(rc['mode'],i,fact['id']);assert k not in extracted
    assert 0<=fact['start']<=fact['anchorStart']<fact['anchorEnd']<=fact['end']<=length
    assert 0<=fact['configStart']<fact['configEnd']<=length
    if fact['relation']!='forwarded':assert fact['start']<=fact['configStart']<fact['configEnd']<=fact['end']
    extracted[k]={'mode':rc['mode'],'file':i,'split':sp[i]['split'],'sourceSha256':af['sourceSha256'],**fact}
 assert extracted==predicted
 def srows(n):return rows(score/('detail-configproof-'+n+'.jsonl'))
 refs=uniq(srows('references'),lambda x:x['id']);assert set(refs)==set(queue)
 for i,r in refs.items():
  assert all(queue[i][k]==r[k] for k in queue[i])
  assert r['tier']=='source-only' and r['runtime']==r['authority']=='not-established'
 projected=uniq(srows('projection'),lambda x:(x['mode'],x['file'],x['id']))
 expected={k:x for k,x in predicted.items() if x['operation']=='configuration' and x['completeness'] in ('explicit','default-syntax')}
 assert expected==projected
 sites=uniq(srows('sites'),lambda x:(x['mode'],x['id']))
 assert len(sites)==52
 legacy_data={}
 for mode in modes:
  for entry in rows(legacy/('raw-base-'+mode+'.jsonl')):
   legacy_data[mode,entry['file']]=entry
   assert entry['sha256']==files[entry['file']]['sha256']
 assert len(legacy_data)==62
 matrix=uniq(srows('matrix'),lambda x:(x['mode'],x['split'],x['product'],x['projection']))
 output=[]
 for mode in modes:
  for split in ('repair','replication'):
   pp=[x for x in projected.values() if x['mode']==mode and x['split']==split]
   raw=[x for x in predicted.values() if x['mode']==mode and x['split']==split]
   rr=[x for x in refs.values() if x['split']==split]
   cap=sum((collections.Counter(key(r) for r in rr if r['evaluable'])&collections.Counter(key(p) for p in pp)).values())
   assigned=[]
   for r in rr:
    site=sites[mode,r['id']]
    if site['match'] is None:continue
    m=projected[mode,r['file'],site['match']]
    assert key(r)==key(m) and r['evaluable'];assigned.append(m)
   assert len({(x['file'],x['id']) for x in assigned})==len(assigned)==cap
   def classify(xs):
    counts=collections.Counter()
    for x in xs:
     old=legacy_data[mode,x['file']]['facts']
     there=[z for z in old if geo(x)==geo(z)]
     c='old-same-operation-geometry' if any(z['operation']==x['operation'] for z in there) else 'old-other-operation-geometry' if there else 'new-exact-native-geometry'
     counts[c]+=1
    return dict(counts)
   m=matrix[mode,split,'new','new']
   assert m['matched']==cap and m['evaluable']==sum(x['evaluable'] for x in rr) and m['full']==len(rr)
   assert m['rawFacts']==len(raw) and m['projected']==len(pp)
   output.append({'mode':mode,'split':split,'full':len(rr),'evaluable':m['evaluable'],'matched':cap,
     'rawFacts':len(raw),'projectedFacts':len(pp),'allNewSidecarGeometry':classify(raw),
     'matchedGeometryAgainstActualLegacy':classify(assigned),'referenceIds':[r['id'] for r in rr],
     'matchedIds':[x['id'] for x in assigned], 'legacyConfigOperationCredit':0,
     'interpretation':'geometry-classification-not-installed-authority-or-runtime-or-accuracy'})
 return output
def main():
 p=argparse.ArgumentParser()
 for n in ('handoff','acquisition','score','legacy','out'):p.add_argument('--'+n,type=Path,required=True)
 a=p.parse_args();o=recount(a.handoff,a.acquisition,a.score,a.legacy)
 with a.out.open('x',encoding='utf8') as f:
  for row in o:f.write(can(row)+'\n')
 print(can({'rows':len(o),'digest':sha(a.out),'groups':[{k:x[k] for k in ('mode','split','matched','evaluable','rawFacts','allNewSidecarGeometry','matchedGeometryAgainstActualLegacy')} for x in o]}))
if __name__=='__main__':main()
