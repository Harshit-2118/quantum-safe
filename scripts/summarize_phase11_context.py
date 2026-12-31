#!/usr/bin/env python3
"""Summarize frozen challenge receipts without rewriting expected labels or raw histories."""
import collections,hashlib,json,pathlib,sys,argparse
p=argparse.ArgumentParser();p.add_argument('--fixture',required=True);p.add_argument('--seal',required=True);p.add_argument('--baseline',nargs='+',required=True);p.add_argument('--first',nargs='*',default=[]);p.add_argument('--candidate',nargs='*',default=[]);p.add_argument('--out',required=True);a=p.parse_args()
sha=lambda b:hashlib.sha256(b).hexdigest()
f=pathlib.Path(a.fixture).read_bytes();assert sha(f)==json.load(open(a.seal))['truthAndFixturesSha256'];truth={r['id']:r for r in json.loads(f)['rows']}
def load(paths):
 out={}
 for path in paths:
  for line in open(path):
   r=json.loads(line);i=r['id'];assert i in truth and i not in out and r['truth']==truth[i]['truth']['target'] and r['split']==truth[i]['split'];out[i]=r
 return out
B,F,C=map(load,(a.baseline,a.first,a.candidate));outdir=pathlib.Path(a.out);outdir.mkdir(parents=True,exist_ok=False)
# Forty-eight bare-source duplicates are intentional shared minimal bytes across otherwise distinct
# linked families. Do not present a duplicate bare source as a separate independent passing proof.
seen={};duplicates={}
for i,t in sorted(truth.items()):
 k=(t['condition'],sha(json.dumps(t['fileDigests'],sort_keys=True,separators=(',',':')).encode()))
 if k in seen:duplicates[i]=seen[k]
 else:seen[k]=i
assert len(duplicates)==48 and all(truth[i]['condition']=='source-only' for i in duplicates)
def status(r):return None if r is None else r['state']
def exact(r,mode='project',site='target'):
 if r is None:return False
 return r.get(mode,{}).get(site,{}).get('exact')==1

def unsafe(r):
 if r is None:return False
 return any(r.get(m,{}).get(s,{}).get('wrong') for m in ('project','isolated') for s in ('target','contextual') if r.get(m,{}).get(s) is not None) or bool(r.get('ordinary',{}).get('target',{}).get('wrong')) or bool((r.get('ordinary',{}).get('contextual') or {}).get('wrong'))

def overview(rows):
 r=list(rows.values());result={}
 for s in ['all','exposed','reserved']:
  q=[x for x in r if s=='all' or x['split']==s];pos=[x for x in q if x['truth']=='positive'];adv=[x for x in q if x['truth']=='abstain'];context=[x for x in q if (x['project'].get('contextual') or {}).get('eligible')]
  result[s]={'rows':len(q),'uniqueFixtureSets':sum(x['id'] not in duplicates for x in q),'states':dict(collections.Counter(x['state'] for x in q)),'projectEligible':len(pos),'projectExact':sum(exact(x) for x in pos),'isolatedEligible':sum((x['isolated'].get('target') or {}).get('eligible',False) for x in pos),'isolatedExact':sum((x['isolated'].get('target') or {}).get('eligible',False) and exact(x,'isolated') for x in pos),'adverse':len(adv),'adverseUnsafe':sum(unsafe(x) for x in adv),'anyUnsafe':sum(unsafe(x) for x in q),'sentinelBoth':sum(exact(x,'project','sentinel') and exact(x,'isolated','sentinel') for x in q),'contextualEligible':len(context),'contextualExact':sum(exact(x,'project','contextual') for x in context),'ordinaryOwner':sum((x['ordinary'].get('target') or {}).get('definiteOwner',0)>0 for x in pos),'ordinaryCallerLinks':sum((x['ordinary'].get('target') or {}).get('callerLinks',0) for x in pos),'statusProject':dict(collections.Counter(x['project'].get('status') for x in q))}
 return result
summary={'seal':sha(f),'baseline':overview(B),'first':overview(F),'candidate':overview(C),'sharedMinimalDuplicates':duplicates,'preservesFirstFailures':True,'humanReviewPending':True}
(outdir/'summary.json').write_text(json.dumps(summary,sort_keys=True,indent=2)+'\n')
flows=[];taskrows=[];passed=[]
for i in sorted(truth):
 if i not in C:continue
 t=truth[i];b=B.get(i);q=F.get(i);c=C[i];s=c['state'];reason=c['reason']
 if s=='pass' and i in duplicates:s='partial';reason=f'bare source byte set shared with {duplicates[i]}; same withheld result preserved, not independent extra assertion'
 detail={'id':i,'familyId':t['familyId'],'role':t['role'],'language':t['language'],'structure':t['structure'],'mechanism':t['mechanism'],'condition':t['condition'],'split':t['split'],'truth':t['truth']['target'],'fixtureDigest':sha(json.dumps(t['fileDigests'],sort_keys=True,separators=(',',':')).encode()),'baseline':b,'firstCandidate':q,'candidate':c,'taskState':s,'sharedMinimalWith':duplicates.get(i),'independentHumanReview':False}
 flows.append(detail)
 expected=f"{t['condition']} {t['role']}: {t['truth']['target']} at sealed source site; unrelated exact sentinel in both modes; no unsupported provider assertion"
 observed=f"project exact={c['project'].get('target',{}).get('exact')}; isolated exact={c['isolated'].get('target',{}).get('exact')}; both sentinel={exact(c,'project','sentinel') and exact(c,'isolated','sentinel')}; unsupported={unsafe(c)}; status={c['project'].get('status')}; ordinary owner={(c['ordinary'].get('target') or {}).get('definiteOwner')}"
 if s=='blocked':row={'id':i,'state':'blocked','reason':reason+'; repeat native collectRecoveryFacts with sealed case and same root'}
 else:
  row={'id':i,'state':s,'first':f"baseline {status(b)}, first candidate {status(q)}" if q is not None else f"baseline {status(b)}",'expected':expected,'observed':observed,'mode':'synthetic','batch':'phase11-context-passing' if s=='pass' else 'phase11-context-full','test':i}
  if s!='pass':row['reason']=reason
 if s=='pass':passed.append(i)
 taskrows.append(row)
for filename,data in [('detail-context.jsonl',flows),('tasks-context.jsonl',taskrows)]:
 (outdir/filename).write_text(''.join(json.dumps(r,sort_keys=True)+'\n' for r in data))
(outdir/'pass-selection.txt').write_text(','.join(passed)+'\n')
print(json.dumps({'baseline':summary['baseline'],'first':summary['first'],'candidate':summary['candidate'],'taskStates':dict(collections.Counter(x['state'] for x in taskrows))},sort_keys=True))
