"""Reconcile actual frozen challenge replays with immutable kit rows. Never edits labels.
Pass proofs require an actual independently selected zero-exit replay. Raw rows remain external.
"""
import argparse, collections as C, hashlib, json, pathlib as P, sys
p=argparse.ArgumentParser()
for k in ('kit','candidate','receipts','output'):p.add_argument(k,type=P.Path)
p.add_argument('--kind',choices=('old','fresh'),required=True)
a=p.parse_args();kind=a.kind;a.output.mkdir(exist_ok=True)
sha=lambda b:hashlib.sha256(b).hexdigest()
canon=lambda x:json.dumps(x,sort_keys=True,separators=(',',':'),ensure_ascii=True).encode()
read=lambda f:json.loads(f.read_bytes())
rows=lambda f:[json.loads(s)for s in f.read_bytes().splitlines()if s]
def index(r,key='id'):
 d={x[key]:x for x in r};assert len(r)==len(d);return d
def outfile(n,rs):
 f=a.output/n;assert not f.exists();f.write_bytes(b''.join(canon(x)+b'\n'for x in rs))
B=index(rows(a.receipts/f'base-{kind}.jsonl'));Y=index(rows(a.receipts/f'final-{kind}.jsonl'));S=index(rows(a.receipts/f'pass-{kind}.jsonl'))
assert B.keys()==Y.keys() and len(B)==1024
assert S=={k:r for k,r in Y.items()if r['state']=='pass'}
assert int((a.receipts/f'pass-{kind}.exit').read_text())==0
full_exit=int((a.receipts/f'final-{kind}.exit').read_text())
assert full_exit==int(any(x['state']!='pass'for x in Y.values()))
if kind=='old':
 H={r['priorId']:r['candidate']for r in rows(a.kit/'history/detail-delta.jsonl')if r.get('receiptSet')=='detail-original-challenge'}
 suite='scripts/test-phase9-challenge.mjs';fixture='tests/xxl/phase9-challenge.json';seal='tests/xxl/phase9-challenge-seal.json';facet='detail-original-challenge';token='exact';prefix=range(8,24)
else:
 H={r['id']:r['final']for r in rows(a.kit/'history/detail-first.jsonl')if r.get('receiptSet')=='detail-first-fresh'}
 suite='scripts/test-phase10-fresh.mjs';fixture='tests/xxl/phase10-fresh.json';seal='tests/xxl/phase10-fresh-seal.json';facet='fixed truth';token='target';prefix=range(24,40)
assert H.keys()==B.keys()
T=[r for r in read(a.kit/'tasks.json')if int(r['id'][:2])in prefix]
assert len(T)==1024 and {r['subject']for r in T}==B.keys()
baseTree=read(a.kit/'base.json')['tree'] if 'tree' in read(a.kit/'base.json') else 'ed4e1c9c0e10876290a30f6d998f5ef22f4f4e8a72dca9cad101aa875bdf6b99'
# Original tool is authority; import no submitted code.
import runpy
kit=runpy.run_path(str((a.kit/'tools/accuracy.py').resolve()));tree=kit['digest'](kit['collect'](a.candidate))
command=f'node --disable-warning=MODULE_TYPELESS_PACKAGE_JSON --import ./scripts/test-phase1-writer-loader.mjs {suite} . {fixture} {seal} NEW_OUTPUT '
ids=','.join(S)
batches=[{'id':f'P11-{kind}-full','tree':tree,'command':command+'all','runtime':'Node 24.24.0','suite':suite,'suiteSha256':sha((a.candidate/suite).read_bytes()),'environment':'Linux, supplied offline parser loader; inert native source only','exit':full_exit,'tests':{k:'pass' if r['state']=='pass'else 'fail'if r['state']=='fail'else 'disputed'if r['state']=='partial'else 'skip' for k,r in Y.items()}},
 {'id':f'P11-{kind}-passing','tree':tree,'command':command+ids,'runtime':'Node 24.24.0','suite':suite,'suiteSha256':sha((a.candidate/suite).read_bytes()),'environment':'Linux, supplied offline parser loader; exact passing subgroup fresh native execution','exit':0,'tests':dict.fromkeys(S,'pass')}]
tasks=[];details=[]
for t in T:
 k=t['subject'];x,y=B[k],Y[k];assert x['caseDigest']==y['caseDigest']==H[k]['caseDigest'];assert x['truth']==y['truth']
 def summary(r):return dict(state=r['state'],projectTarget=r['project'].get(token,0),isolatedTarget=r['isolated'].get(token,0),projectSentinel=r['project'].get('sentinel'),isolatedSentinel=r['isolated'].get('sentinel'),projectStatus=r['project'].get('status'),isolatedStatus=r['isolated'].get('status'),wrong=r['project'].get('wrong',[]),ordinaryCallerWrong=r['ordinary'].get('callerWrong',0))
 st=y['state'];batch=f'P11-{kind}-passing'if st=='pass'else f'P11-{kind}-full'
 if st=='blocked':tasks.append({'id':t['id'],'state':'blocked','reason':'Native inventory did not parse or return this fixed synthetic input; see immutable replay evidence and next exact command.'})
 else:tasks.append(dict(id=t['id'],state=st,first=canon(summary(x)).decode(),expected='Frozen target tuple at exact geometry and unrelated sentinel; no adverse definite provider/family/role/caller. Original labels unchanged.',observed=canon(summary(y)).decode(),mode='native',batch=batch,test=k,**({'reason':y['reason']}if st!='pass'else{})))
 def compact(r):
  return {**summary(r),'projectFacts':r['project'].get('facts'),'isolatedFacts':r['isolated'].get('facts'),'projectReportDigest':r['project'].get('reportDigest'),'isolatedReportDigest':r['isolated'].get('reportDigest'),'projectRestrictedDigest':r['project'].get('restrictedDigest'),'isolatedRestrictedDigest':r['isolated'].get('restrictedDigest'),'ordinaryReportDigest':r['ordinary'].get('reportDigest'),'ordinaryBound':r['ordinary'].get('boundAt',r['ordinary'].get('bound')),'ordinaryDefiniteOwner':r['ordinary'].get('definiteOwner'),'reason':r['reason']}
 details.append(dict(id=t['id'],case=k,endpoint=kind,tree=tree,baseTree=baseTree,caseDigest=x['caseDigest'],truth=x['truth'],language=x['language'],role=x['role'],structure=x['structure'],historyExact=x==H[k],before=compact(x),after=compact(y)if x!=y else None,changed=x!=y,baselineRowSha256=sha(canon(x)),candidateRowSha256=sha(canon(y))))
def report(z):
 vv=list(z.values());pp=[r for r in vv if r['truth']=='positive'];adv=[r for r in vv if r['truth']!='positive'];eligible=[r for r in pp if kind=='old'or r.get('isolatedEligible')]
 return dict(cases=len(vv),states=dict(C.Counter(r['state']for r in vv)),projectExact=sum(r['project'].get(token)==1 for r in pp),projectEligible=len(pp),isolatedExact=sum(r['isolated'].get(token)==1 for r in eligible),isolatedEligible=len(eligible),sentinel=sum(r['project'].get('sentinel')==r['isolated'].get('sentinel')==1 for r in vv),adverseWrong=sum(bool(r['project'].get('wrong')or (kind=='fresh'and (r['isolated'].get('wrong')or r['ordinary'].get('wrongTarget'))))for r in adv),callerWrong=sum(bool(r['ordinary'].get('callerWrong'))for r in vv),byLanguage={l:{'eligible':sum(r['language']==l for r in pp),'exact':sum(r['language']==l and r['project'].get(token)==1 for r in pp)}for l in ('js','ts')})
res=dict(tree=tree,endpoint=kind,baseline=report(B),candidate=report(Y),historyExact=sum(B[k]==H[k]for k in B),gainIds=[k for k in B if B[k]['truth']=='positive' and B[k]['project'].get(token)!=1 and Y[k]['project'].get(token)==1],lossIds=[k for k in B if B[k]['truth']=='positive' and B[k]['project'].get(token)==1 and Y[k]['project'].get(token)!=1],fullExit=full_exit,passGroupExit=0)
outfile(kind+'-tasks.jsonl',tasks);outfile(kind+'-batches.jsonl',batches);outfile('detail-'+kind+'-frozen.jsonl',details);outfile('detail-'+kind+'-summary.jsonl',[res]);print(json.dumps(res,sort_keys=True))
