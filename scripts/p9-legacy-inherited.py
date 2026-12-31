#!/usr/bin/env python3
"""Reconcile inherited Phase8 unmet assertions from actual old-suite replays.
A historical task is never considered recovered merely because the review completed.
"""
import argparse,csv,json,hashlib
from pathlib import Path
from collections import Counter,defaultdict
p=argparse.ArgumentParser()
for n in ('root','outer','before','after','out'):p.add_argument(n,type=Path)
p.add_argument('--transfer-base',type=Path);p.add_argument('--transfer-final',type=Path)
p.add_argument('--census',type=Path);p.add_argument('--field-before',type=Path);p.add_argument('--field-after',type=Path)
p.add_argument('--gate-results',type=Path);p.add_argument('--cold-results',type=Path)
a=p.parse_args()
def canon(x):return json.dumps(x,sort_keys=True,separators=(',',':'),ensure_ascii=True).encode()
def digest(x):return hashlib.sha256(canon(x)).hexdigest()
def read(p):return json.loads(p.read_bytes())
def rows(p):return [json.loads(x)for x in p.read_bytes().splitlines()if x]
def records(p):
 try:
  d=read(p)
  if isinstance(d,list):return d
  for k in ('rows','tests','results','records'):
   if isinstance(d.get(k),list):return d[k]
 except ValueError: pass
 return rows(p)
def status(r):
 if 'state'in r:return r['state']
 if 'status'in r and r['status']in('pass','fail','partial','skip'):return r['status']
 if 'pass'in r:return 'pass'if r['pass']else 'fail'
 return 'unreviewed'
def suite(dir,s):
 try:
  path=dir/(s+'.stdout');ex=int((dir/(s+'.exit')).read_text());rr=records(path)
  return ex,{r['id']:r for r in rr if isinstance(r,dict)and 'id'in r}
 except (OSError,ValueError,TypeError,KeyError):return None,{}
M={'P8R-firstparty':'firstparty','P8R-realjs':'realjs','P8R-matcher':'matcher','P8R-node-matrix':'node-matrix',
'P8R-library-matrix':'library-full','P8R-flow-matrix':'flow-full','P8R-caller':'caller','P8R-parser-graph':'parser-graph',
'LEGACY-SEPARATION-FULL':'separation','P8R-canaries':'canaries','P8R-source-recovery-original':'recovery',
'P8R-config-analyzer':'config-analyzer','P8R-binding-budget':'binding-budget','P8R-compat-review':'review',
'P8R-compat-source-schema':'schema','P8R-compat-consumers':'consumers','LEGACY-COORDINATE':'coordinates'}
old={r['id']:r for r in rows(a.outer/'history/tasks.jsonl')}
new=[r for r in csv.DictReader((a.outer/'tasks.csv').open())if '16'<=r['id'][:2]<='19']
base={s:suite(a.before,s)for s in set(M.values())};final={s:suite(a.after,s)for s in set(M.values())}
details=[];tasks=[];selected=defaultdict(list)
def mapping(path):
 if path is None:return {}
 return {x['id']:x for x in read(path)['rows']}
tb,tf=mapping(a.transfer_base),mapping(a.transfer_final)
gate={}
if a.gate_results and a.gate_results.exists():gate={x['id']:x for x in rows(a.gate_results)}
for row in new:
 h=old[row['subject']];t=row['id'];batch=h.get('batch');test=h.get('test');state=h['state']
 if state=='blocked':
  tasks.append(dict(id=t,state='blocked',reason=h['reason']))
  details.append(dict(id=t,original=h['id'],state='blocked',reason=h['reason']))
  continue
 observed=None;first=None;bx=cx=None;reason=h.get('reason','unresolved predicate')
 recovered=False;suiteName=M.get(batch)
 if suiteName:
  bx,X=base[suiteName];cx,Y=final[suiteName];first=X.get(test);observed=Y.get(test)
  # Historical label geometry is not available for firstparty; separate reannotation
  # no automatic equivalence or historical pass. Other cases retain source and test IDs.
  if first and observed:
   initial=status(first);actual=status(observed)
   if actual=='fail' and state!='partial':state='fail'
   elif actual=='fail' and initial=='pass':state='fail';reason='new failure of original assertion'
   elif batch in ('P8R-flow-matrix','P8R-library-matrix')and actual=='pass'and initial!='pass':
    recovered=True;state='pass';selected[suiteName].append(test)
   else:state='partial' if h['state']=='partial' else actual
  else:
   state='blocked';reason='Original test receipt could not be reconstructed or parsed; rerun '+suiteName+' from p9-legacy-suites.txt.'
 elif batch=='P8-TRANSFER-ACCOUNT':
  first=tb.get(h['id']);observed=tf.get(h['id']);suiteName='transfer-mapping'
  if first and observed:
   bx=cx=0;actual=observed['state'];state=actual
   # The historical exact-aligned negative or positive can become a pass, but only
   # when original positive context and route are qualified. Verify targeted.
   if actual=='pass':state='pass';selected[suiteName].append(h['id']);reason='Original mapped exact transfer assertion and guard require targeted proof.'
   elif actual=='blocked':reason=observed['reason']
   else:reason=observed['reason']
  else:state='blocked';reason='Original aligned transfer mapping unavailable; rerun phase8-transfer/matrix_mapping.py with sealed original normalized labels and actual baseline/final scores.'
 elif batch=='P8R-gate-receipts':
  suiteName='original-gate-predicate'
  gateId={'40-11':'typescript','40-16':'focused','40-26':'depth','40-31':'strict'}[test]
  observed=gate.get(gateId)
  if observed:
   cx=observed.get('exit')
   # Gate typescript can be disputed; the original full-green predicate fails.
   state='partial' if observed['status']=='pass' else 'fail'
   reason='Original full-green predicate still nonpassing.'if state=='fail'else 'Gate green but separate original predicate rerun needed.'
  else:state='blocked';reason='Actual original gate runner unavailable; rerun run-unified-gates.py --lane '+({'40-11':'release','40-16':'focused','40-26':'depth','40-31':'release'}[test])+' --out <fresh>'
 elif batch in ('P8R-census','P8R-qualification'):
  suiteName='source-reannotation'
  if a.census and a.census.exists() and a.field_before and a.field_after and (a.field_after/'summary.json').exists():
   labels=read(a.census/'labels.json');b=read(a.field_before/'summary.json');c=read(a.field_after/'summary.json')
   first={'labels':len(labels),'states':Counter(x['state']for x in labels),'summarySha256':digest(b)}
   observed={'labels':len(labels),'states':Counter(x['state']for x in labels),'summarySha256':digest(c),'precisionWithheld':all(x.get('precision')is None for x in c)}
   bx=cx=0;state='partial';reason='Historical exact private geometry and reviewer seal absent; new independent reannotation and actual field score retained separately. Original historical full predicate not repeated.'
  else:state='blocked';reason='Missing historical private geometry and reannotated capture; rerun source seal and original field-report.py.'
 elif batch=='LEGACY-DEPTH-ALT':
  suiteName='depth-alt';bp=a.before/'depth-alt.exit';cp=a.after/'depth-alt.exit'
  if bp.exists()and cp.exists():
   bx=int(bp.read_text());cx=int(cp.read_text());first={'exit':bx};observed={'exit':cx};state='partial'
  else:state='blocked';reason='Alternate offline depth runner unavailable; rerun test-phase7-depth-offline.py . <new-output>.'
 elif batch=='LEGACY-COLD-SUBSET':
  suiteName='cold-selected-real'
  if a.cold_results and a.cold_results.exists():
   observed={'rows':len(rows(a.cold_results)),'equal':sum(x['equivalentValidatedProjection']for x in rows(a.cold_results))}
   cx=0 if observed['equal']==observed['rows']else 1;state='partial'
  else:state='blocked';reason='Cold subset replay not yet available; rerun test-phase7-cold-real-subset.py with exact final capture.'
 else:
  state='blocked';reason='No authorized exact original input or receipt; rerun original historical suite '+str(batch)+'.'
 if state=='blocked':
  tasks.append(dict(id=t,state=state,reason=str(reason)))
 else:
  # Store exact actual result digests without private geometry or paths. Retain
  # original state separately from newly observed direct assertion.
  tasks.append(dict(id=t,state=state,first=str(h['first']),expected=str(h['expected']),observed=canon({'baselineReceiptSha256':digest(first),'finalReceiptSha256':digest(observed),'actualOriginalTestState':status(observed) if isinstance(observed,dict) else 'unavailable','actualExit':cx,'recovered':recovered}).decode(),mode=h['mode'],batch='P9L-inherited-'+str(suiteName),test=test,**({'reason':str(reason)}if state!='pass'else {})))
 details.append(dict(id=t,original=h['id'],originalState=h['state'],suite=suiteName,test=test,baselineExit=bx,candidateExit=cx,baselineState=status(first)if isinstance(first,dict)else None,candidateState=status(observed)if isinstance(observed,dict)else None,baselineResultSha256=digest(first),candidateResultSha256=digest(observed),state=state,reason=reason if state!='pass'else None))
a.out.mkdir()
(a.out/'tasks.jsonl').write_bytes(b''.join(canon(x)+b'\n'for x in tasks))
(a.out/'details.jsonl').write_bytes(b''.join(canon(x)+b'\n'for x in details))
(a.out/'targeted.json').write_bytes(canon(selected))
print(json.dumps({'tasks':len(tasks),'states':Counter(x['state']for x in tasks),'targeted':selected}))
