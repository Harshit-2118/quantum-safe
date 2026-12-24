"""Reconcile the actually supplied frozen V2 development rubric; V3 unavailable.
Raw is the original display-coordinate endpoint, normalized uses analyzer-anchor
positions under the same frozen role/provider projection. No new labels.
"""
import argparse,collections,hashlib,json,pathlib
sha=lambda b:hashlib.sha256(b).hexdigest()
def conf(tp,fp,fn):
 return {'tp':tp,'fp':fp,'fn':fn,'eligible':tp+fn,'precision':tp/(tp+fp) if tp+fp else None,'recall':tp/(tp+fn) if tp+fn else None,'f1':2*tp/(2*tp+fp+fn) if 2*tp+fp+fn else None}
def score(metric,index,split):
 # IDs are fixed entryId:... from the reviewed V2 rubric; exact lookup and
 # reject any unfamiliar prefix instead of attempting arbitrary path matching.
 sources={r['id']:r['path'] for r in index['rows']}
 languages={k:{'.py':'python','.js':'javascript','.ts':'typescript'}[pathlib.PurePosixPath(v).suffix] for k,v in sources.items()}
 def lang(id):
  s=id.split(':',1)[0]
  if s not in languages:raise ValueError('unknown-reviewed-entry-id')
  return languages[s]
 out=collections.defaultdict(collections.Counter)
 for r in metric['matches']:
  l=lang(r['expectedId'])
  if l!=lang(r['predictionId']):raise ValueError('cross-language-matched-id')
  out[l]['tp']+=1
 for x in metric['extra']:out[lang(x)]['fp']+=1
 for x in metric['missed']:out[lang(x)]['fn']+=1
 for k in ('tp','fp','fn'):
  if sum(v[k] for v in out.values())!=metric[k]:raise ValueError('count-conservation')
 return out
def run(metrics_raw,index_raw):
 m=json.loads(metrics_raw);i=json.loads(index_raw)
 assert sha(index_raw)=='143a612a77bafe3a8ce593bb6390947e8dfbb22baedbdf93dd1c6d4233216a4a'
 result=[]
 for match,keys in [('raw',('exactCoreWithoutPurposeContext','displayExactCore')),('normalized',('analyzerAnchorCore','analyzerAnchorCore'))]:
  p=score(m['python'][keys[0]],i,'python');j=score(m['javascript'][keys[1]],i,'javascript')
  for language,group in [('python',p),('javascript',j),('typescript',j)]:
   vals=group[language];x=conf(*(vals[k] for k in ('tp','fp','fn')))
   result.append({'language':language,'split':'development','match':match,**x,'unknown':0,'unavailable':0,'scope':'frozen-v2-approved-core; raw display coordinate vs normalized analyzer anchor; inherited frozen role projection','receiptSha256':sha(metrics_raw)})
  for language in ('java','go'):result.append({'language':language,'split':'development','match':match,'unmeasured':'No independently labeled approved Java/Go real-source files in supplied V2 scope.'})
 return {'metricRows':result,'context':{'eligible':m['context']['eligibleSourceContextLabels'],'counts':m['context']['counts']},'referenceScope':'153 Python + 20 JS/TS V2 eligible; historical extended V3 annotation missing, not replayed; human review pending'}
if __name__=='__main__':
 p=argparse.ArgumentParser();p.add_argument('--metrics',required=True,type=pathlib.Path);p.add_argument('--index',required=True,type=pathlib.Path);a=p.parse_args();print(json.dumps(run(a.metrics.read_bytes(),a.index.read_bytes()),sort_keys=True))
