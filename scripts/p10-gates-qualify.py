#!/usr/bin/env python3
"""Offline original qualification receipt reconciliation.
Result rows attest measured gate predicates, not installed-green if adapter-only.
"""
from pathlib import Path
from collections import Counter
import argparse,json,hashlib
p=argparse.ArgumentParser()
p.add_argument('tree');p.add_argument('before',type=Path);p.add_argument('after',type=Path);p.add_argument('suites',type=Path)
p.add_argument('completion',type=Path);p.add_argument('legacy',type=Path);p.add_argument('--selected',nargs='*');p.add_argument('--output',type=Path)
a=p.parse_args()
def load(p):return json.loads(p.read_bytes())
def rows(p): return [json.loads(x) for x in p.read_bytes().splitlines() if x]
def parse(suite):
 path=a.suites/(suite+'.stdout')
 try:
  d=load(path)
  if isinstance(d,list):return d
  for k in ('rows','tests','results','records'):
   if isinstance(d.get(k),list):return d[k]
 except (ValueError,KeyError):pass
 return rows(path)
def suite_state(s):
 try:
  rr=parse(s); ex=int((a.suites/(s+'.exit')).read_text())
  states=Counter(r.get('state',r.get('status','pass' if r.get('pass') is True else 'fail' if r.get('pass') is False else 'unknown')) for r in rr)
  return {'suite':s,'exit':ex,'states':states,'checks':len(rr)}
 except (OSError,ValueError,TypeError):return {'suite':s,'exit':None,'states':{},'checks':0}
def count_gate(g):
 rows=load(a.after/(g+'.json'))['results'] if g=='installed' else load(a.after/'depth/summary.json')['results']
 return dict(Counter(r['state'] for r in rows))
def lane(g):
 r=[r for r in rows(a.after/'progress.jsonl') if r['lane']==g]
 assert len(r)=={'security':6,'focused':33,'configproof':1,'depth':1,'release':1}[g]
 return {'checks':len(r),'exits':dict(Counter(str(x['exit'])for x in r)),'exit':0 if all(not x['exit'] for x in r) else 1}
def outrow(id,status,receipt,exit=None,checks=None,reason=None):
 x={'id':id,'tree':a.tree,'status':status,'receipt':receipt}
 if exit is not None:x['exit']=exit
 if checks:x['checks']=checks
 if reason:x['reason']=reason
 out.append(x)
def adapter(id,suites,reason=None):
 x=[suite_state(s)for s in suites]
 n=sum(r['states'].get('pass',0)for r in x)
 bad=any(r['exit']not in (0,2) for r in x)
 partial=not n or any(r['exit']==2 or r['states'].get('partial',0) or r['states'].get('fail',0) for r in x)
 status='fail' if bad else 'disputed' if partial or reason else 'pass'
 outrow(id,status,x,exit=next((r['exit']for r in x if r['exit']not in (None,0)),1 if bad else 0),checks=n if status=='pass'else None,
  reason=(reason or 'Retain nonpassing or partially qualified native tests.')if status!='pass'else None)
out=[]
# Root handles baseline/identity and structural independent reconstruction? This
# baseline gate specifically qualifies original replay identity and actual 185 commands.
C=rows(a.completion/'details.jsonl')
actual=len(C)==185 and all(x['historicalAgreement'] for x in C)
outrow('baseline','pass'if actual else 'disputed','185 historical Phase9 replay exit/summary/file identity/status/fact digest agreements',exit=0 if actual else 1,checks=185 if actual else None,reason=None if actual else 'Baseline replay differs from Phase9 history; retain rows.')
outrow('identity','pass'if len(C)==185 and all(x['tree']==a.tree for x in C)else 'fail','185 candidate capture tree identities bound by original validators',exit=0 if len(C)==185 and all(x['tree']==a.tree for x in C)else 1,checks=185 if len(C)==185 and all(x['tree']==a.tree for x in C)else None,reason=None if len(C)==185 and all(x['tree']==a.tree for x in C)else 'Incomplete or stale receipt tree.')
adapter('parser',['parser-graph'])
adapter('esm',['flow-full'],'Original mixed ESM/project flow suite includes unresolved closure paths; do not promote partial.')
adapter('commonjs',['flow-full'],'Original mixed CJS/CTS suite includes unresolved closure paths; installed original qualification separate.')
strict=count_gate('installed')
typecheck=next(x for x in load(a.after/'installed.json')['results'] if x['id']=='typecheck')
outrow('typescript','pass'if typecheck['state']=='pass'else 'disputed',{'first-party':suite_state('firstparty'),'typecheck':{'state':typecheck['state'],'exit':typecheck['exit']}},exit=typecheck.get('exit'),checks=1 if typecheck['state']=='pass'else None,reason=None if typecheck['state']=='pass'else 'Original installed typecheck remains non-green; first-party source proof does not establish external TS labels.')
adapter('binding',['flow-full','binding-budget'],'Native flow and binding controls, original 240/264 target separate.')
adapter('flow',['flow-full'])
adapter('node',['node-web'])
adapter('webcrypto',['descriptors'])
adapter('libraries',['library-full'])
adapter('configuration',['config-policy','config-analyzer','policy'])
adapter('ambiguity',['caller','skeptic-caller'])
# Immutable original matcher recount.
legacy=rows(a.legacy)
strictRows=[r for r in legacy if r['kind']=='site-delta-aggregate' and r['lane'][0]=='v3-strict' and r['language']=='all']
lost=sum(x['counts'].get('lost',0)for x in strictRows)
assert len(strictRows)==4
commandsLost=sum(r['beforeExit']==0 and r['afterExit']!=0 for r in C)
siteLosses=sum(sum(v['count']for v in f['removedFacts']) for r in C for f in r['files'])
state='fail' if lost or commandsLost else 'disputed' if siteLosses else 'pass'
outrow('regression',state,{'strictLost':lost,'strictChecked':sum(r['counts']['eligible']for r in strictRows),'completeCommandsLost':commandsLost,'changedRawFactRemovals':siteLosses},exit=int(state=='fail'),checks=sum(r['counts']['eligible']for r in strictRows)if state=='pass'else None,reason=None if state=='pass'else 'Strict reference/complete command loss.'if state=='fail'else 'Some prior native fact tuples were removed; require explicit source adjudication before claiming no unexplained loss.')
accepted=all(x['afterExit']in(0,2) and x['afterFailure'] is None and not x.get('readLoss') for x in C)
outrow('projection','pass' if accepted else 'fail',{'accepted':sum(x['afterExit']in(0,2) and x['afterFailure'] is None for x in C),'completeExit0':sum(x['afterExit']==0 for x in C)},exit=int(not accepted),checks=len(C)if accepted else None,reason='One or more original command receipts unaccepted or admitted read coverage lost.' if not accepted else None)
adapter('privacy',['canaries'])
adapter('scale',['plan','scale-state','disconnected'])
adapter('architecture',['index'])
adapter('compatibility',['recovery'],'Historical recovery contract and installed ConfigProof wrapper separate; retain nonpassing assertions.')
for g in ('security','focused','configproof','depth','release'):
 l=lane(g)
 if g=='release':id='strict'; data={'states':strict,**l}
 elif g=='depth':id=g;data={'states':count_gate('depth'),**l}
 else:id=g;data=l
 passed=l['exit']==0 and (g!='release' or set(strict)=={'pass'}) and (g!='depth' or set(data['states'])=={'pass'})
 outrow(id,'pass'if passed else 'fail',data,exit=l['exit'],checks=l['checks'] if passed else None,reason=None if passed else 'Original qualification non-green; preserve measured child states and missing dependencies.')
browser=[x for x in load(a.after/'installed.json')['results']if 'browser'in x['id']]
outrow('browser','skip',dict(Counter(x['state']for x in browser)),reason='Installed browser unavailable or skipped; no browser claim.')
adapter('schema',['schema','hmac'])
assert len(out)==26
selected=set(a.selected or [r['id']for r in out])
out=[x for x in out if x['id']in selected]
assert len(out)==len(selected)
if a.output:a.output.write_bytes(b''.join(json.dumps(x,sort_keys=True,separators=(',',':')).encode()+b'\n'for x in out))
print(json.dumps({'tests':{x['id']:x['status']for x in out}}))
raise SystemExit(int(any(x['status']!='pass'for x in out)))
