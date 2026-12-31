"""Original immutable V2 measurement, with verified Phase10 input-tree identity.
Historical xxl.py tree utility not included; only chain-of-custody call adapted
to this handoff's original tools/accuracy.py. No detector/scorer modifications.
Raw intermediate artifacts stay local; output only aggregate metrics and hashes.
"""
import argparse,collections,hashlib,json,runpy
from pathlib import Path
p=argparse.ArgumentParser();p.add_argument('outer',type=Path);p.add_argument('reference',type=Path);p.add_argument('scanner',type=Path);p.add_argument('output',type=Path)
p.add_argument('--baseline',type=Path);p.add_argument('--baseline-receipt',type=Path);p.add_argument('--candidate-receipt',type=Path)
a=p.parse_args();outer,ref,root,out=[getattr(a,k).resolve()for k in ('outer','reference','scanner','output')]
assert not any(out.is_relative_to(x)for x in (outer,ref,root))
kit=runpy.run_path(str(outer/'tools/accuracy.py'));kit['verify']()
m=runpy.run_path(str(root/'scripts/test-realaccuracy-replay.py'))
def tree(scanner,reference):return kit['digest'](kit['collect'](scanner))
m['independent_scan'].__globals__['tree']=tree
if a.baseline is None:
 r=m['independent_scan'](root,ref,out)
 print(json.dumps({'tree':r['tree'],'input':r['input'],'reference':r['reference'],'costs':r['costs'],'cold':r['cold'],'identityMethod':'original Phase10 accuracy.py tool; missing original historical xxl.py'},sort_keys=True))
else:
 assert a.baseline_receipt and a.candidate_receipt
 out.mkdir()
 result=m['assemble'](a.baseline_receipt.resolve(),a.candidate_receipt.resolve(),a.baseline.resolve(),root,ref,out/'evidence')
 controls=m['controls'](out/'evidence',ref,a.baseline.resolve())
 rows=m['rows'](out/'evidence'/'detail-v2.jsonl')
 labels=m['rows'](out/'evidence'/'detail-v2-labels.jsonl')
 counts=m['C']['counts']
 summary=[]
 for phase in ('base','final'):
  for lang in ('python','javascript'):
   for mode in ('raw','normalized'):
    rr=[r for r in rows if r['phase']==phase and r['language']==lang and r['mode']==mode]
    summary.append({'phase':phase,'language':lang,'mode':mode,**counts(rr)})
 t=tree(root,ref);bt=tree(a.baseline.resolve(),ref)
 digest=lambda x:hashlib.sha256(json.dumps(x,sort_keys=True,separators=(',',':'),ensure_ascii=True).encode()).hexdigest()
 compact=[]
 for i,r in enumerate(summary,1):
  compact.append({'id':f'v2-independent-{i:02}','kind':'v2-fixed-independent-endpoint','tree':t,'baseTree':bt,'phase':r['phase'],'language':r['language'],'mode':r['mode'],'matched':r['tp'],'eligible':r['tp']+r['fn'],'missedReferences':r['fn'],'nominalUnmatchedPredictions':r['fp'],'precision':None,'limitation':'Frozen historical labels; no separate precision or TS denominator.'})
 for phase,sc in (('base',a.baseline_receipt),('final',a.candidate_receipt)):
  d=json.loads((sc/'native/metrics-v2.json').read_bytes())
  for lang,key in (('javascript','displayExactCore'),('javascript','relaxedFamilyRoleLine'),('python','exactCoreWithoutPurposeContext'),('python','relaxedFamilyRoleLine')):
   r=d[lang][key]
   compact.append({'id':'v2-native-'+phase+'-'+lang+'-'+key,'kind':'v2-native-historical-endpoint','tree':t,'baseTree':bt,'phase':phase,'language':lang,'mode':key,'matched':r['tp'],'eligible':r['tp']+r['fn'],'missedReferences':r['fn'],'nominalUnmatchedPredictions':r['fp'],'precision':None,'limitation':'Distinct original native historical denominator, not pooled with independent V2 match.'})
 units=m['rows'](out/'evidence'/'detail-v2-prediction-units.jsonl')
 def keyed(phase):
  x=[{k:v for k,v in r.items()if k!='phase'}for r in units if r['phase']==phase]
  return collections.Counter(digest(v)for v in x),{digest(v):v for v in x}
 X,bm=keyed('base');Y,cm=keyed('final');n=0
 for direction,U,M in (('removed',X-Y,bm),('added',Y-X,cm)):
  for h,count in sorted(U.items()):
   n+=1;r=M[h]
   compact.append({'id':f'v2-prediction-{n:04}','kind':'v2-prediction-delta','tree':t,'baseTree':bt,'direction':direction,'digest':h,'multiplicity':count,'language':r['language'],'family':r['family'],'role':r['role'],'provider':r['provider'],'sourceSha256':r['sha256'],'geometrySha256':digest([r.get('line'),r.get('column'),r.get('anchor')])})
 for k,v in sorted(controls.items()):
  compact.append({'id':'v2-control-'+k,'kind':'v2-immutable-verifier-control','tree':t,'baseTree':bt,'status':v})
 for i,x in enumerate(compact,1):assert 'id'in x
 assert len({x['id']for x in compact})==len(compact)
 (out/'detail-v2-compact.jsonl').write_text(''.join(json.dumps(x,sort_keys=True,separators=(',',':'))+'\n'for x in compact))
 print(json.dumps({'summary':result,'counts':summary,'controls':controls,'referenceRows':len(labels),'candidateTree':t,'comparison':'original historical scorer unchanged; only original current handoff tree boundary substituted for absent historical xxl.py'},sort_keys=True))
 raise SystemExit(int('fail'in controls.values()))
