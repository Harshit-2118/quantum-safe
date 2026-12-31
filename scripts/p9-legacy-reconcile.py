#!/usr/bin/env python3
"""Reconcile the unchanged legacy scoring routes and actual command receipts.
Run only with fresh external captures produced by original kit wrapper.
No source discovery or execution; no private geometry is emitted.
"""
from pathlib import Path
from collections import Counter
import argparse, csv, hashlib, json, runpy
p=argparse.ArgumentParser()
p.add_argument('outer',type=Path);p.add_argument('baseline',type=Path);p.add_argument('candidate',type=Path)
p.add_argument('--selected',nargs='*');p.add_argument('--output',type=Path)
a=p.parse_args()
def rows(p):return [json.loads(x) for x in p.read_bytes().splitlines() if x]
def canon(x):return json.dumps(x,sort_keys=True,separators=(',',':'),ensure_ascii=True).encode()
def sha(x):return hashlib.sha256(x).hexdigest()
def digest(x):return sha(canon(x))
hist={r['id']:r for r in rows(a.outer/'history/detail-legacy-command.jsonl')}
tasks={r['subject']:r['id'] for r in csv.DictReader((a.outer/'tasks.csv').open()) if r['id'][:2] in {'13','14','15'}}
assert len(hist)==len(tasks)==185
def key(lane,r):
 return (lane,r['command'],r['mode'],sha(r['group'].encode()))
def histkey(r):
 return (r['split'],r['command'],r['stratum'],r['opaqueGroupSha256'])
def load(d):
 return {key(l,r):r for l in ('ordinary','scale') for r in rows(d/l/'receipts.jsonl')}
B,C=load(a.baseline),load(a.candidate)
assert len(B)==len(C)==185 and B.keys()==C.keys()=={histkey(x) for x in hist.values()}
selected=set(a.selected or tasks.values())
out=[];details=[];firsts=[]
def facet(f):
 # Stable facts and geometry are included in the digest, never emitted.
 return dict(fileId=f['fileId'],sourceSha256=f['sha256'],bytes=f['bytes'],status=f['status'],
  reasons=f['reasons'],parserStatus=f['parserStatus'],seenBytes=f['seenBytes'],
  coverage=f['coverage'],factCount=len(f['predictions']),factDigest=digest(f['predictions']))
def cause(f):
 r=f['reasons']
 if f['status']=='complete':return 'complete'
 if 'source-attribution-withheld' in r or 'metadata-only-report' in r:return 'privacy-projection'
 if 'excluded-by-native-policy' in r:return 'intentional-policy-exclusion'
 if any('admitted' in x or 'native-read' in x or 'size-limit' in x or 'line-length' in x for x in r):return 'admission/read'
 if 'python-regex-only' in r:return 'ordinary-python-no-syntax-provider'
 if f['parserStatus'] not in ('parsed','partial'):return 'parser:'+f['parserStatus']
 if 'native-long-lines-omitted' in r:return 'line-admission'
 if 'native-flow-or-project-limit' in r:
  if f['coverage'].get('projectIncomplete'):return 'project-incomplete'
  return 'flow-limit'
 if any(x in r for x in ('unsupported-dynamic-import','unresolved-local-module','missing-local-module','ambiguous-local-module')):return 'module-closure'
 if 'command-reported-incomplete' in r:return 'command-shared-incompleteness'
 return 'native-partial:'+','.join(r)
for hid,h in sorted(hist.items()):
 tid=tasks[hid]
 if tid not in selected:continue
 b,c=B[histkey(h)],C[histkey(h)]
 sameStage=len(set((b['sourceDigestBefore'],b['sourceDigestAfter'],c['sourceDigestBefore'],c['sourceDigestAfter'],h['stageDigest'])))==1
 before={x['fileId']:x for x in b['files']};after={x['fileId']:x for x in c['files']}
 sameFiles=before.keys()==after.keys() and all(before[k]['sha256']==after[k]['sha256'] and before[k]['bytes']==after[k]['bytes'] for k in before)
 assert sameFiles and sameStage and all(b[k]==c[k] for k in ('command','mode','argv','runtime','manifestSha256','staging'))
 changes=[]
 for k in sorted(before):
  x,y=before[k],after[k]
  bx,cy=facet(x),facet(y)
  # Stable fact tuples are compared in full, not by family-only set.
  old=Counter(canon(v) for v in x['predictions']);new=Counter(canon(v) for v in y['predictions'])
  changes.append(dict(before=bx,after=cy,firstLimitingLayerBefore=cause(x),firstLimitingLayerAfter=cause(y),
   removedFacts=[{'sha256':sha(v),'count':n} for v,n in sorted((old-new).items())],
   addedFacts=[{'sha256':sha(v),'count':n} for v,n in sorted((new-old).items())]))
 bcounts=Counter(x['status'] for x in before.values());ccounts=Counter(x['status'] for x in after.values())
 inheritedMatch=b['exit']==h['afterExit'] and b['summary']['incomplete']==h['afterIncomplete'] and dict(bcounts)==h['afterFileStatuses']
 accepted=all(x['exit'] in (0,2) and x['failure'] is None for x in (b,c))
 lost=sum(sum(v['count'] for v in x['removedFacts']) for x in changes)
 added=sum(sum(v['count'] for v in x['addedFacts']) for x in changes)
 readLoss=any((before[k]['seenBytes'] or 0)>(after[k]['seenBytes'] or 0) for k in before)
 complete=c['exit']==0 and c['summary']['incomplete'] is False and ccounts.get('complete',0)==len(after)
 # Changed raw facts require separate source adjudication; do not count as clean.
 state='pass' if accepted and inheritedMatch and complete and not lost and not readLoss else 'fail' if not accepted or readLoss or (b['exit']==0 and c['exit']==2) else 'partial'
 reason=('actual command incomplete or attribution deliberately withheld' if not complete else 'baseline replay drift or changed fact requires separate adjudication')
 if state=='fail':reason='command acceptance/read coverage regressed'
 observed=dict(exit=c['exit'],incomplete=c['summary']['incomplete'],fileStatuses=ccounts,accepted=c['failure'] is None,removedFacts=lost,addedFacts=added,readLoss=readLoss,firstLimitingLayers=dict(Counter(cause(x) for x in after.values())))
 first=dict(exit=b['exit'],incomplete=b['summary']['incomplete'],fileStatuses=bcounts,phase8HistoricalAgreement=inheritedMatch)
 out.append(dict(id=tid,state=state,first=canon(first).decode(),expected='Actual accepted complete command and no loss of admitted file coverage or earlier exact facts, otherwise explicitly diagnose the first missing capability.',observed=canon(observed).decode(),mode='measurement',batch='P9L-completion',test=hid,**({'reason':reason} if state!='pass' else{})))
 details.append(dict(id='completion-'+hid,taskId=tid,endpoint='unchanged-command-admission',lane=h['split'],command=h['command'],mode=h['stratum'],tree=c['benchmarkTree'],baseTree=b['benchmarkTree'],historicalAgreement=inheritedMatch,stageDigest=h['stageDigest'],
  beforeReceiptSha256=digest(b),afterReceiptSha256=digest(c),beforeExit=b['exit'],afterExit=c['exit'],beforeSummary=b['summary'],afterSummary=c['summary'],beforeFailure=b['failure'],afterFailure=c['failure'],files=changes,state=state))
if a.output:
 a.output.mkdir()
 (a.output/'tasks.jsonl').write_bytes(b''.join(canon(x)+b'\n' for x in out))
 (a.output/'details.jsonl').write_bytes(b''.join(canon(x)+b'\n' for x in details))
print(json.dumps({'tests':{x['test']:x['state'] for x in out},'states':Counter(x['state'] for x in out),'commands':len(out)}))
raise SystemExit(0 if all(x['state']=='pass' for x in out) else 2 if all(x['state']!='fail' for x in out) else 1)
