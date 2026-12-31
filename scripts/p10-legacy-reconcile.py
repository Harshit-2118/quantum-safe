"""Join Phase10 real commands to Phase9 immutable receipts and actual cold replay.
Only compact hashes, known fields and opaque file IDs leave this reader.
"""
from pathlib import Path
from collections import Counter
import argparse,csv,hashlib,json
p=argparse.ArgumentParser()
for k in ('outer','baseline','candidate'):p.add_argument(k,type=Path)
p.add_argument('--probes',type=Path);p.add_argument('--output',type=Path);p.add_argument('--selected',nargs='*')
a=p.parse_args()
def rows(p):return [json.loads(x)for x in p.read_bytes().splitlines()if x]
def canon(x):return json.dumps(x,sort_keys=True,separators=(',',':'),ensure_ascii=True).encode()
def sha(x):return hashlib.sha256(x).hexdigest()
def digest(x):return sha(canon(x))
hist={r['id']:r for r in rows(a.outer/'history/detail-legacy-completion.jsonl')}
tasks={r['subject']:r['id']for r in csv.DictReader((a.outer/'tasks.csv').open())if r['id'][:2]in('01','02','03')}
assert len(hist)==len(tasks)==185 and hist.keys()==tasks.keys()
def key(l,r):return(l,r['command'],r['mode'],r['sourceDigestBefore'])
def hk(r):return(r['lane'],r['command'],r['mode'],r['stageDigest'])
def read_capture(d):
 R=[(l,r)for l in('ordinary','scale')for r in rows(d/l/'receipts.jsonl')]
 x={key(l,r):r for l,r in R};assert len(x)==len(R)==185
 return x
B,C=read_capture(a.baseline),read_capture(a.candidate)
assert B.keys()==C.keys()=={hk(x)for x in hist.values()}
probes={}
if a.probes:
 for f in sorted(a.probes.glob('*.json')):
  r=json.loads(f.read_bytes())
  if len(r.get('fileIds',[]))==1 and r.get('failure')is None and r.get('diagnostic'):
   probes[(r['lane'],r['command'],r['mode'],r['fileIds'][0])]=r['diagnostic']
def facet(f):return dict(fileId=f['fileId'],sourceSha256=f['sha256'],bytes=f['bytes'],status=f['status'],reasons=f['reasons'],parserStatus=f['parserStatus'],seenBytes=f['seenBytes'],coverage=f['coverage'],factCount=len(f['predictions']),factDigest=digest(f['predictions']))
def cause(f,probe=None):
 r=f['reasons'];cov=f['coverage']
 if f['status']=='complete':return 'complete'
 if 'excluded-by-native-policy'in r:return 'intentional-policy-exclusion'
 if any('admitted'in x or 'native-read'in x or 'size-limit'in x or 'line-length'in x for x in r):return 'admission/read'
 if 'source-attribution-withheld'in r:return 'privacy-projection-withheld'
 if 'python-regex-only'in r:return 'ordinary-python-no-syntax-provider'
 if f['parserStatus'] not in ('parsed','partial'):return 'parser:'+f['parserStatus']
 if 'native-long-lines-omitted'in r:return 'line-admission'
 if cov.get('limitReached'):return 'flow-limit'
 if cov.get('projectIncomplete'):return 'project-incomplete'
 if 'privileged-binding-unverified'in r:return 'unverified-provider-privilege'
 if 'declaration-only-no-execution'in r:return 'declaration-no-runtime'
 if 'project-cross-file-authority-bounded'in r:return 'project-cross-file-authority-bounded'
 if 'command-reported-incomplete'in r:
  if probe:
   d=probe[0];p=d.get('pythonProject')or{};ls=d.get('limitations')or[]
   if 'python-flow-incomplete'in ls:return 'python-flow-incomplete'
   if (p.get('issueCounts')or{}).get('relative-import-outside-root'):return 'python-relative-import-outside-root'
   if 'scale-scope-incomplete'in ls:return 'scale-scope-incomplete'
   if 'js-aes-incomplete'in ls:return 'js-aes-incomplete'
  return 'command-shared-incompleteness'
 if 'metadata-only-report'in r:return 'privacy-metadata-only'
 return 'native-partial:'+','.join(r)
out=[];details=[];counts=Counter();selected=set(a.selected or tasks.values())
for hid,h in sorted(hist.items()):
 tid=tasks[hid]
 if tid not in selected:continue
 b,c=B[hk(h)],C[hk(h)]
 assert len({b['sourceDigestBefore'],b['sourceDigestAfter'],c['sourceDigestBefore'],c['sourceDigestAfter'],h['stageDigest']})==1
 before={x['fileId']:x for x in b['files']};after={x['fileId']:x for x in c['files']}
 assert before.keys()==after.keys() and all(before[k]['sha256']==after[k]['sha256'] and before[k]['bytes']==after[k]['bytes']for k in before)
 assert all(b[k]==c[k]for k in ('command','mode','argv','runtime','manifestSha256','staging'))
 hf={x['after']['fileId']:x['after']for x in h['files']}
 assert hf.keys()==before.keys()and all(hf[k]['sourceSha256']==before[k]['sha256'] and hf[k]['bytes']==before[k]['bytes']for k in before)
 inherited=b['exit']==h['afterExit'] and b['failure']==h['afterFailure'] and b['summary']==h['afterSummary'] and all(facet(before[k])==hf[k]for k in before)
 changes=[]
 for k in sorted(before):
  x,y=before[k],after[k];bx,cy=facet(x),facet(y)
  X=Counter(canon(v)for v in x['predictions']);Y=Counter(canon(v)for v in y['predictions'])
  pr=probes.get((h['lane'],h['command'],h['mode'],k))
  # Only baseline probe was actually observed. Candidate cause remains based on its own closed receipt.
  changes.append(dict(before=bx,after=cy,firstLimitingLayerBefore=cause(x,pr),firstLimitingLayerAfter=cause(y),
   baselineDiagnostic=pr,removedFacts=[{'sha256':sha(v),'count':n}for v,n in sorted((X-Y).items())],addedFacts=[{'sha256':sha(v),'count':n}for v,n in sorted((Y-X).items())]))
 bcounts=Counter(x['status']for x in before.values());ccounts=Counter(x['status']for x in after.values())
 accepted=all(x['exit']in(0,2)and x['failure']is None for x in (b,c))
 lost=sum(sum(v['count']for v in x['removedFacts'])for x in changes);added=sum(sum(v['count']for v in x['addedFacts'])for x in changes)
 readLoss=any((before[k]['seenBytes']or 0)>(after[k]['seenBytes']or 0)for k in before)
 complete=c['exit']==0 and not c['summary']['incomplete'] and ccounts.get('complete',0)==len(after)
 completeGain=b['exit']==2 and complete and accepted and inherited and not lost and not readLoss
 state='pass'if accepted and inherited and complete and not lost and not readLoss else 'fail'if not accepted or readLoss or(b['exit']==0 and c['exit']==2)else 'partial'
 reason=('actual command incomplete or attribution deliberately withheld'if not complete else 'baseline replay drift or changed fact requires separate adjudication')
 if state=='fail':reason='command acceptance/read coverage regressed'
 first=dict(exit=b['exit'],incomplete=b['summary']['incomplete'],fileStatuses=bcounts,phase9HistoricalAgreement=inherited)
 observed=dict(exit=c['exit'],incomplete=c['summary']['incomplete'],fileStatuses=ccounts,accepted=c['failure']is None,removedFacts=lost,addedFacts=added,readLoss=readLoss,verifiedCompletionGain=completeGain,firstLimitingLayers=dict(Counter(cause(x)for x in after.values())))
 out.append(dict(id=tid,state=state,first=canon(first).decode(),expected='Actual accepted complete command, preserved admitted file bytes and earlier exact facts; retain unresolved causes and abstention.',observed=canon(observed).decode(),mode='measurement',batch='P10L-completion',test=hid,**({'reason':reason}if state!='pass'else{})))
 details.append(dict(id=hid,taskId=tid,endpoint='unchanged-command-admission',lane=h['lane'],command=h['command'],mode=h['mode'],tree=c['benchmarkTree'],baseTree=b['benchmarkTree'],historicalAgreement=inherited,stageDigest=h['stageDigest'],beforeReceiptSha256=digest(b),afterReceiptSha256=digest(c),beforeExit=b['exit'],afterExit=c['exit'],beforeSummary=b['summary'],afterSummary=c['summary'],beforeFailure=b['failure'],afterFailure=c['failure'],files=changes,readLoss=readLoss,verifiedCompletionGain=completeGain,state=state))
 counts['beforeExit0']+=int(b['exit']==0);counts['afterExit0']+=int(c['exit']==0);counts['historicalAgreement']+=int(inherited);counts['accepted']+=int(accepted);counts['verifiedCompletionGains']+=int(completeGain);counts['exit0Regressions']+=int(b['exit']==0 and c['exit']!=0);counts['removedFacts']+=lost;counts['addedFacts']+=added
if a.output:
 a.output.mkdir();(a.output/'tasks.jsonl').write_bytes(b''.join(canon(x)+b'\n'for x in out));(a.output/'details.jsonl').write_bytes(b''.join(canon(x)+b'\n'for x in details));(a.output/'summary.json').write_bytes(canon(counts))
print(json.dumps({'tests':{x['test']:x['state']for x in out},'states':Counter(x['state']for x in out),'commands':len(out),'counts':counts}))
raise SystemExit(0 if all(x['state']=='pass'for x in out)else 2 if all(x['state']!='fail'for x in out)else 1)
