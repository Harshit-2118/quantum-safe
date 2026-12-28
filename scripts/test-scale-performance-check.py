#!/usr/bin/env python3
"""Independently recount bounded performance receipts by exact workload identity."""
from __future__ import annotations
import argparse,json,statistics,sys
from collections import Counter
from pathlib import Path

def unique(pairs):
 d={}
 for k,v in pairs:
  if k in d:raise ValueError("duplicate JSON field")
  d[k]=v
 return d
def rows(paths):
 seen={}
 for p in paths:
  for line in p.read_text().splitlines():
   if not line.strip():continue
   r=json.loads(line,object_pairs_hook=unique)
   if 'measurement' not in r:continue
   if r['id'] in seen:raise ValueError('duplicate invocation id')
   seen[r['id']]=r
 return list(seen.values())
def normal(rs):
 return [r for r in rs if r.get('shape')=='sparse' and r.get('reportKind')=='inventory' and r.get('stagingPolicy','fresh-disposable-root')=='fresh-disposable-root'
         and r.get('files')!=5000]
def matching_key(r):return r['language'],r['files'],r['shape'],r['repetition'],r['parserRequested'],r['reportKind']
def valid(r):return r['measurement']['stop'] is None and r.get('reduced') is not None and r['measurement']['exit'] in (0,2)
def times(rs):return [r['measurement']['elapsedSeconds'] for r in rs]
def memory(rs):return [r['measurement']['childPeakSampledRssKiB'] for r in rs if r['measurement']['childPeakSampledRssKiB'] is not None]
def summarize(rs):return {'calls':len(rs),'censored':sum(r['measurement']['stop'] is not None for r in rs),
 'exits':dict(Counter(str(r['measurement']['exit']) for r in rs)),'elapsedSecondsRange':[min(times(rs)),max(times(rs))] if rs else None}
def assert_baseline(base):
 inv=normal(base);assert len(inv)==31
 assert len({matching_key(r) for r in inv})==31 and all(valid(r) and r['unchangedAfter'] for r in inv)
 return summarize(inv)
def assert_candidate(base,candidate):
 bm={matching_key(r):r for r in normal(base)};cm={matching_key(r):r for r in normal(candidate)}
 assert set(bm)==set(cm)
 assert all(bm[k]['inputDigest']==cm[k]['inputDigest'] and bm[k]['files']==cm[k]['files'] and bm[k]['bytes']==cm[k]['bytes'] for k in bm)
 assert all(valid(r) and r['unchangedAfter'] for r in cm.values())
 return {'sameInputWorkloads':len(bm),'baseline':summarize(list(bm.values())),'candidate':summarize(list(cm.values())),
         'comparisonScope':'unequal graph capabilities; actual wall observations, no speedup inference'}
def assert_memory(base,candidate):
 active=[r for r in base+candidate if 'measurement' in r]
 assert active and all(r['measurement']['elapsedSeconds']>=0 for r in active)
 measured=[r for r in active if r['measurement']['rssSamples']>0]
 assert len(measured)==len(active)
 assert all(r['measurement']['childPeakSampledRssKiB']>0 and r['measurement']['harnessPeakSampledRssKiB']>0 for r in active)
 return {'sampledChildAndHarnessCalls':len(active),'maxChildTreeRssKiB':max(memory(active)),
         'maxHarnessRssKiB':max(r['measurement']['harnessPeakSampledRssKiB'] for r in active),
         'method':'50ms descendant process-sum samples, shared pages not deduplicated; lower-bound observation not instantaneous RSS limit'}
def startup(base,candidate):
 grouped=[]
 for rs in (base,candidate):
  a=[r for r in rs if r.get('reportKind')=='help-text-no-source']
  assert len(a)==3 and all(r['measurement']['stop'] is None and r['measurement']['exit']==0 and r['measurement']['helpRecognized'] for r in a)
  grouped.append({'seconds':times(a),'rssKiB':memory(a)})
 return {'legacy':grouped[0],'candidate':grouped[1],'scope':'fresh process loader + CLI help; no target parse; not pure language parser startup'}
def warm(base,candidate):
 out=[]
 for group in (base,candidate):
  entries={}
  for r in group:
   if r.get('stagingPolicy')=='same-disposable-root':entries.setdefault(r['language'],[]).append(r)
  assert set(entries)=={'python','javascript','typescript'}
  details={}
  for lang,rr in entries.items():
   rr=sorted(rr,key=lambda r:r['repetition'])
   assert len(rr)==3 and len({r['inputDigest'] for r in rr})==1 and all(valid(r) and r['unchangedAfter'] for r in rr)
   assert all(r['reduced']==rr[0]['reduced'] for r in rr)
   details[lang]={'seconds':times(rr),'medianSeconds':statistics.median(times(rr)),'rssKiB':memory(rr),'nonvolatileAggregateExact':True}
  out.append(details)
 return {'legacy':out[0],'candidate':out[1],'scope':'same disposable input directory; fresh processes each; filesystem cache may be warm, no cache-hit claim'}
def agg(rs,language,n,shape='sparse'):
 candidates=[r for r in rs if r.get('language')==language and r.get('files')==n and r.get('shape')==shape
             and r.get('reportKind')=='aggregate' and r.get('parserRequested',True) is (language=='python')]
 assert len(candidates)==1
 r=candidates[0];assert valid(r)
 return r['reduced'],r
def thousand(candidate):
 result={}
 for l in ('python','javascript','typescript'):
  d,r=agg(candidate,l,1000);t=d['totals']
  assert t['discovered']==1000 and t['read']==1000
  assert d['resources']['retainedFiles']<=1000 and t['graphAnalyzed']<=1000
  result[l]={'read':t['read'],'graphAnalyzed':t['graphAnalyzed'],'graphPartial':t['graphPartial'],'graphAdmitted':t['graphAdmitted'],
             'fileOnly':t['fileOnly'],'unavailable':t['unavailable'],'incomplete':d['incomplete'],'aggregateExit':r['measurement']['exit']}
 return result
def fivek(candidate):
 d,r=agg(candidate,'javascript',5000);t=d['totals']
 assert d['discoveryComplete'] is False and d['incomplete'] and r['measurement']['exit']==2
 assert d['resources']['entriesRead']<=4097 and d['resources']['bytesRead']==0 and t['read']==0 and t['discovered']==0
 assert d['reasons'].get('entry-limit',0)>0
 return {'stagedFiles':5000,'boundedObservedEntries':d['resources']['entriesRead'],'filesRead':t['read'],
         'discoveredCountNotWholeRoot':t['discovered'],'scope':'entry-limit rejected whole directory, no prefix inference'}
def heavy(candidate):
 d,r=agg(candidate,'javascript',1,'heavy');t=d['totals']
 assert d['incomplete'] and r['measurement']['exit']==2 and d['resources']['retainedFiles']==0 and t['graphAnalyzed']==0 and t['graphPartial']==0
 assert r['bytes']>1024*1024 and r['bytes']<2*1024*1024
 return {'inputBytes':r['bytes'],'reportedRead':t['read'],'retained':d['resources']['retainedFiles'],
         'graphAnalyzed':t['graphAnalyzed'],'textOnly':t['textOnly'],'unavailable':t['unavailable'],'explicitReasons':d['reasons']}
def dense(candidate):
 result={}
 for l,n in (('javascript',65),('typescript',65),('python',129)):
  d,r=agg(candidate,l,n,'dense');t=d['totals']
  assert d['incomplete'] and r['measurement']['exit']==2 and t['graphAnalyzed']==0 and t['graphPartial']==0
  assert t['read']==n
  result[l]={'files':n,'graphAnalyzed':0,'fileOnly':t['fileOnly'],'unavailable':t['unavailable'],'reasons':d['reasons']}
 return result
def output_size(base,candidate):
 active=base+candidate
 assert active and all(0<=r['measurement']['stdoutBytes']<=r['measurement']['stdoutCeilingBytes'] for r in active)
 assert all(len(r['measurement']['stdoutSha256'])==64 and len(r['measurement']['stderrSha256'])==64 for r in active)
 return {'recordedStdoutBytesEveryInvocation':len(active),'largestStdoutBytes':max(r['measurement']['stdoutBytes'] for r in active),
         'censoredCalls':sum(r['measurement']['stop'] is not None for r in active)}
def main():
 p=argparse.ArgumentParser();p.add_argument('--baseline',type=Path,action='append',required=True);p.add_argument('--candidate',type=Path,action='append',required=True);p.add_argument('--case',action='append',required=True);a=p.parse_args()
 base=rows(a.baseline);cand=rows(a.candidate)
 funcs={'13-01':lambda:assert_baseline(base),'13-02':lambda:assert_candidate(base,cand),'13-03':lambda:assert_memory(base,cand),
        '13-04':lambda:startup(base,cand),'13-05':lambda:warm(base,cand),'13-06':lambda:thousand(cand),'13-07':lambda:fivek(cand),
        '13-09':lambda:heavy(cand),'13-10':lambda:dense(cand),'13-11':lambda:output_size(base,cand)}
 results={}
 for c in a.case:
  try:results[c]={'state':'pass','observed':funcs[c]()}
  except Exception as e:results[c]={'state':'fail','observed':{'reason':type(e).__name__}}
 print(json.dumps({'results':results,'runtime':sys.version.split()[0]},sort_keys=True))
 return 0 if all(r['state']=='pass' for r in results.values()) else 1
if __name__=='__main__':sys.exit(main())
