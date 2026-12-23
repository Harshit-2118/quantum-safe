"""Independent deterministic metric/audit reference; synthetic controls, no runtime claims."""
import argparse,collections,hashlib,json,math,pathlib,random,statistics,sys
def sha(b):return hashlib.sha256(b).hexdigest()
def need(x,why):
 if not x:raise ValueError(why)
def validate(rows,kind):
 need(isinstance(rows,list) and len(rows)<=100000,'row-count')
 seen=set()
 for r in rows:
  need(isinstance(r,dict),'row-shape')
  need(isinstance(r.get('id'),str) and r['id'] and r['id'] not in seen,'duplicate-or-invalid-id')
  seen.add(r['id'])
  for k in ('sourceId','project','provider','family','role','context','state'):
   need(isinstance(r.get(k),str) and bool(r[k]),'invalid-row-field')
  need(type(r.get('line')) is int and r['line']>0 and type(r.get('column')) is int and r['column']>0,'invalid-coordinate')
  need(type(r.get('available')) is bool,'invalid-availability')
  need(r['state'] in ({'eligible','negative','unknown','unsupported','reference'} if kind=='label' else {'definite','abstain','unsupported'}),'invalid-state')
  if kind=='label':need(type(r.get('actionable',False)) is bool,'invalid-actionability')
 return rows
def site(r):return (r['sourceId'],r['line'],r['column'])
def identity(r):return (*site(r),r['provider'],r['family'])
def exact_key(r):return (*identity(r),r['role'])
def relaxed_key(r):return (r['sourceId'],r['line'],r['provider'],r['family'],r['role'])
def group(rows,key):
 out=collections.defaultdict(list)
 for r in rows:out[key(r)].append(r)
 return {k:sorted(v,key=lambda r:r['id']) for k,v in out.items()}
def confusion(tp,fp,fn):
 p=tp/(tp+fp) if tp+fp else None;r=tp/(tp+fn) if tp+fn else None
 f=2*tp/(2*tp+fp+fn) if 2*tp+fp+fn else None
 return {'tp':tp,'fp':fp,'fn':fn,'precision':p,'recall':r,'f1':f}
def match(expected,predicted,key):
 a=group(expected,key);b=group(predicted,key);pairs=[];missing=[];extra=[]
 for k in sorted(set(a)|set(b)):
  x=a.get(k,[]);y=b.get(k,[]);n=min(len(x),len(y))
  pairs.extend({'expectedId':x[i]['id'],'predictionId':y[i]['id']} for i in range(n))
  missing.extend(z['id'] for z in x[n:]);extra.extend(z['id'] for z in y[n:])
 result=confusion(len(pairs),len(extra),len(missing))
 result.update(matches=sorted(pairs,key=lambda x:(x['expectedId'],x['predictionId'])),missed=sorted(missing),extra=sorted(extra))
 return result
def compare(expected,predicted):
 expected=validate(expected,'label');predicted=validate(predicted,'prediction')
 # Duplicate expected cores need explicit source-span adjudication; never
 # manufacture independent denominator credit from identical anchor facts.
 keys=[exact_key(r) for r in expected if r['state']=='eligible']
 need(len(keys)==len(set(keys)),'duplicate-label-core')
 availability={}
 for r in expected:
  need(r['sourceId'] not in availability or availability[r['sourceId']]==r['available'],'contradictory-label-availability')
  availability[r['sourceId']]=r['available']
 source_projects={}
 for r in expected+predicted:
  k=r['sourceId']
  need(k not in source_projects or source_projects[k]==r['project'],'source-project-mismatch')
  source_projects[k]=r['project']
 eligible=[r for r in expected if r['state']=='eligible' and r['available']]
 unavailable=[r for r in expected if r['state']=='eligible' and not r['available']]
 scopes=group(expected,site)
 parsed_source={r['sourceId'] for r in expected if r['available']}
 unavailable_sources={r['sourceId'] for r in expected if not r['available']}-parsed_source
 scored=[];outside=[];abstentions=[];contradictory=[];false_certainty=[];negative_ids=[]
 for p in predicted:
  if not p['available'] or p['sourceId'] in unavailable_sources:
   if p['state']=='definite':contradictory.append(p['id'])
   continue
  if p['state']!='definite':
   abstentions.append({'predictionId':p['id'],'state':p['state'],'site':site(p)})
   continue
  local=scopes.get(site(p),[])
  if any(r['state']=='eligible' and r['available'] and exact_key(r)==exact_key(p) for r in local):
   scored.append(p);continue
  # A co-located source scope may include multiple semantic call roles.
  # Exact compatible unsupported family/role remains outside the denominator
  # even when another eligible semantic call shares the start coordinate.
  if any(r['state']=='unsupported' and exact_key(r)==exact_key(p) for r in local):
   outside.append(p['id']);continue
  if any(r['state']=='eligible' and r['available'] for r in local):
   scored.append(p);continue
  if local and any(r['state']=='negative' for r in local):
   negative_ids.append(p['id']);scored.append(p);continue
  if any(r['state']=='unknown' for r in local):
   false_certainty.append(p['id']);scored.append(p);continue
  scored.append(p)
 exact=match(eligible,scored,exact_key);relaxed=match(eligible,scored,relaxed_key)
 # Conditional role/context metric does not pair using role/context. Tied
 # same-site/provider/family rows are ambiguous and not arbitrarily chosen.
 a=group(eligible,identity);b=group(scored,identity)
 conditional={'roleCompared':0,'roleCorrect':0,'roleWrong':0,'purposeCompared':0,'purposeCorrect':0,'purposeWrong':0,'purposeUnknown':0,'ambiguousIdentitySites':0,'matchedIdentitySites':0}
 role_rows=[]
 for k in sorted(a.keys()&b.keys()):
  x,y=a[k],b[k]
  if len(x)!=1 or len(y)!=1:
   conditional['ambiguousIdentitySites']+=1
   role_rows.append({'expectedIds':[r['id'] for r in x],'predictionIds':[r['id'] for r in y],'state':'ambiguous-identity'})
   continue
  e,p=x[0],y[0];conditional['matchedIdentitySites']+=1;conditional['roleCompared']+=1
  rk='roleCorrect' if e['role']==p['role'] else 'roleWrong';conditional[rk]+=1
  if e['context'] in {'unknown','unreviewed','not-scored'} or p['context'] in {'unknown','unavailable'}:
   conditional['purposeUnknown']+=1;pk='unknown'
  else:
   conditional['purposeCompared']+=1;pk='purposeCorrect' if e['context']==p['context'] else 'purposeWrong';conditional[pk]+=1
  role_rows.append({'expectedId':e['id'],'predictionId':p['id'],'role':rk,'purpose':pk})
 conditional['roles']=role_rows
 # Actionable advice is evaluated per independently adjudicated site, not
 # per duplicate finding. Unknown/non-actionable direction recommendations
 # are separately overclaimed. No synthetic action result applied in reality.
 action_expected=group([r for r in eligible if r.get('actionable')],identity)
 action_prediction=group([p for p in predicted if p['available'] and p['state']=='definite'],identity)
 actions={'actionableSites':0,'correctSites':0,'wrongRecommendationSites':0,'missingRecommendationSites':0,'ambiguousExpectedSites':0,'nonActionableOverclaimSites':0}
 directed={'migrate','replace','enable','disable'}
 action_details=[]
 for k,rows in sorted(action_expected.items()):
  desired={r.get('recommendation','none') for r in rows}
  if len(desired)!=1 or 'unknown' in desired:
   actions['ambiguousExpectedSites']+=1;continue
  actions['actionableSites']+=1;v=next(iter(desired))
  pred=action_prediction.get(k,[])
  if not pred:
   actions['missingRecommendationSites']+=1;decision='missing'
  else:
   proposed={p.get('recommendation','none') for p in pred}
   if proposed=={v}:actions['correctSites']+=1;decision='correct'
   else:actions['wrongRecommendationSites']+=1;decision='wrong'
  action_details.append({'expectedIds':[r['id'] for r in rows],'predictionIds':[r['id'] for r in pred],'state':decision})
 overclaim=[]
 unavailable_action=0
 for k,rows in sorted(action_prediction.items()):
  if rows[0]['sourceId'] in unavailable_sources:
   unavailable_action+=1;continue
  if k not in action_expected and any(r.get('recommendation','none') in directed for r in rows):
   actions['nonActionableOverclaimSites']+=1;overclaim.append([r['id'] for r in rows])
 actions['details']=action_details;actions['overclaimPredictionIds']=overclaim;actions['unavailableActionSites']=unavailable_action
 return {'eligibleTotal':len(eligible)+len(unavailable),'eligibleParsed':len(eligible),'eligibleUnavailable':len(unavailable),'expectedStateCounts':dict(collections.Counter(r['state'] for r in expected)),'exact':exact,'relaxed':relaxed,'conditional':conditional,'actions':actions,'coverage':{'abstentions':abstentions,'compatibleOutsideScopeIds':sorted(outside),'falseCertaintyIds':sorted(false_certainty),'negativeSitePredictionIds':sorted(negative_ids),'contradictoryUnavailableIds':sorted(contradictory),'unavailableExpectedIds':sorted(r['id'] for r in unavailable)}}
def macro(expected,predicted):
 global_result=compare(expected,predicted)
 projects=sorted({r['project'] for r in expected+predicted})
 rows={}
 for p in projects:
  result=compare([r for r in expected if r['project']==p],[r for r in predicted if r['project']==p])
  rows[p]=result['exact']
 sums={k:sum(x[k] for x in rows.values()) for k in ('tp','fp','fn')}
 pooled=confusion(sums['tp'],sums['fp'],sums['fn'])
 need(all(pooled[k]==global_result['exact'][k] for k in ('tp','fp','fn')),'macro-pool-conflict')
 averaged={}
 for metric in ('precision','recall','f1'):
  vals=[r[metric] for r in rows.values() if r[metric] is not None]
  averaged[metric]=statistics.mean(vals) if vals else None
  averaged[metric+'Projects']=len(vals)
 return {'pooled':pooled,'macro':averaged,'projects':rows}
def bootstrap(project_confusions,seed=270,draws=1000):
 need(len(project_confusions)>=2 and 10<=draws<=10000,'bootstrap-bounds')
 r=random.Random(seed);values=[]
 for _ in range(draws):
  ids=[r.randrange(len(project_confusions)) for _ in project_confusions]
  sums=[sum(project_confusions[i][j] for i in ids) for j in range(3)]
  f=confusion(*sums)['f1']
  if f is not None:values.append(f)
 values.sort()
 def quantile(q):return values[round(q*(len(values)-1))]
 return {'mode':'synthetic-project-cluster-bootstrap-demonstration','seed':seed,'draws':draws,'definedDraws':len(values),'projectCount':len(project_confusions),'f1Percentile95':[quantile(.025),quantile(.975)] if values else None,'notPopulationEstimate':True}
def human_rehearsal():
 # Fictitious source-only records; deliberately independent reviewer outputs.
 a={'X01':'eligible','X02':'negative','X03':'unknown','X04':'eligible','X05':'unsupported','X06':'negative','X07':'eligible','X08':'unknown'}
 b={'X08':'unknown','X07':'unsupported','X06':'negative','X05':'unsupported','X04':'eligible','X03':'eligible','X02':'negative','X01':'eligible'}
 adjudication={'X03':'unknown','X07':'unresolved'}
 need(set(a)==set(b),'human-id-coverage')
 observed=sum(a[x]==b[x] for x in a)/len(a)
 pa=collections.Counter(a.values());pb=collections.Counter(b.values());chance=sum(pa[k]*pb[k] for k in pa.keys()|pb.keys())/len(a)**2
 out=[]
 for k in sorted(a):
  agree=a[k]==b[k]
  out.append({'id':k,'reviewerA':a[k],'reviewerB':b[k],'agreement':agree,'thirdDecision':None if agree else adjudication[k],'resolvedLabel':a[k] if agree else adjudication[k]})
 return {'mode':'fictitious-reconciliation-protocol-double','predictionExposure':False,'actualHumanReview':False,'records':out,'agreement':observed,'cohenKappa':(observed-chance)/(1-chance),'initialDisagreements':sum(not x['agreement'] for x in out),'resolvedLabels':sum(x['resolvedLabel']!='unresolved' for x in out),'unresolved':sum(x['resolvedLabel']=='unresolved' for x in out)}
def E(id,line,col=1,role='digest',state='eligible',available=True,source='s1',project='p1',family='SHA-256',provider='hashlib',context='library',actionable=False,recommendation='none'):
 return {'id':id,'sourceId':source,'project':project,'line':line,'column':col,'provider':provider,'family':family,'role':role,'context':context,'state':state,'available':available,'actionable':actionable,'recommendation':recommendation}
def P(id,line,col=1,role='digest',state='definite',available=True,source='s1',project='p1',family='SHA-256',provider='hashlib',context='library',recommendation='none'):
 return {'id':id,'sourceId':source,'project':project,'line':line,'column':col,'provider':provider,'family':family,'role':role,'context':context,'state':state,'available':available,'recommendation':recommendation}
def tests():
 results={}
 def check(k,expected,actual,fn):
  try:ok=bool(fn())
  except Exception:ok=False
  results[k]={'state':'pass' if ok else 'fail','expected':expected,'actual':actual}
 # Exact pairing invariant under permutations.
 e=[E('A',1),E('B',2)];p=[P('Y',2),P('X',1)]
 x=compare(e,p);y=compare(e[::-1],p[::-1])
 check('02-19','2 TP,0 FP/FN and byte-identical permutation replay',{'tp':x['exact']['tp'],'fp':x['exact']['fp'],'fn':x['exact']['fn'],'permutationEqual':x==y},lambda:x==y and (x['exact']['tp'],x['exact']['fp'],x['exact']['fn'])==(2,0,0))
 e=[E('A',1,role='digest'),E('B',1,role='verification')]
 p=[P('X',1,role='verification'),P('Y',1),P('Z',1)]
 x=compare(e,p)
 duplicate_rejected=False
 try:compare(e,[p[0],p[0]])
 except ValueError:duplicate_rejected=True
 check('02-20','2 TP,1 FP for tied distinct roles and duplicate prediction; duplicate ID rejected; context identity tie not scored',{'tp':x['exact']['tp'],'fp':x['exact']['fp'],'ambiguousIdentitySites':x['conditional']['ambiguousIdentitySites'],'duplicateIdRejected':duplicate_rejected},lambda:(x['exact']['tp'],x['exact']['fp'],x['conditional']['ambiguousIdentitySites'])==(2,1,1) and duplicate_rejected)
 x=compare([E('A',4,3)],[P('X',4,9)])
 check('02-21','exact TP0 FP1 FN1; relaxed TP1 FP0 FN0, distinct endpoints',{'exact':x['exact'],'relaxed':x['relaxed']},lambda:(x['exact']['tp'],x['exact']['fp'],x['exact']['fn'],x['relaxed']['tp'],x['relaxed']['fp'])==(0,1,1,1,0))
 e=[E('A',1,role='signing',context='test-body'),E('B',2,context='unknown'),E('C',3,context='library')]
 p=[P('X',1,role='verification',context='library'),P('Y',2,context='library'),P('Z',3,context='library')]
 x=compare(e,p)['conditional']
 check('02-22','three exact identities, role 2 correct/1 wrong, purpose 1 correct/1 wrong/1 unknown without role-assisted matching',x,lambda:(x['roleCorrect'],x['roleWrong'],x['purposeCorrect'],x['purposeWrong'],x['purposeUnknown'])==(2,1,1,1,1))
 e=[E('A',1),E('B',2,available=False,source='unavailable'),E('C',3,state='unsupported',family='AES-SIV'),E('D',4,state='unknown'),E('N',5,state='negative')]
 p=[P('X',1,state='abstain'),P('U',2,source='unavailable',available=False),P('O',3,family='AES-SIV'),P('F',4),P('N',5)]
 x=compare(e,p)
 c=x['coverage']
 check('02-23','eligible 2/parser available1; abstention distinct; unsupported compatible unscored; unavailable no FN; false certainty and negative FP explicit',{'eligible':x['eligibleTotal'],'parsed':x['eligibleParsed'],'unavailable':x['eligibleUnavailable'],'exact':x['exact'],'coverage':c},lambda:(x['eligibleTotal'],x['eligibleParsed'],x['eligibleUnavailable'],x['exact']['fn'],x['exact']['fp'])==(2,1,1,1,2) and c['compatibleOutsideScopeIds']==['O'] and c['falseCertaintyIds']==['F'] and c['negativeSitePredictionIds']==['N'] and c['contradictoryUnavailableIds']==['U'] and len(c['abstentions'])==1)
 e=[E('A',1,actionable=True,recommendation='migrate'),E('B',2,actionable=True,recommendation='review'),E('C',3),E('D',4,actionable=True,recommendation='review')]
 p=[P('X',1,recommendation='replace'),P('X2',1,recommendation='replace'),P('Y',2,recommendation='review'),P('Z',3,recommendation='enable')]
 x=compare(e,p)['actions']
 check('02-24','3 actionable sites, duplicate wrong recommendation counted once; one correct one missing and one nonactionable overclaim',x,lambda:(x['actionableSites'],x['wrongRecommendationSites'],x['correctSites'],x['missingRecommendationSites'],x['nonActionableOverclaimSites'])==(3,1,1,1,1))
 e=[E('A'+str(i),i+1,source='big',project='Pbig') for i in range(10)]+[E('B',1,source='small',project='Psmall')]
 p=[P('X'+str(i),i+1,source='big',project='Pbig') for i in range(10)]
 x=macro(e,p)
 check('02-25','pooled recall10/11 versus macro recall0.5, undefined precision for no-pred project not imputed',x,lambda:abs(x['pooled']['recall']-10/11)<1e-12 and x['macro']['recall']==.5 and x['macro']['precisionProjects']==1 and x['macro']['recallProjects']==2)
 x=bootstrap([(8,1,2),(2,1,6),(1,0,0),(5,0,1)]);y=bootstrap([(8,1,2),(2,1,6),(1,0,0),(5,0,1)])
 check('02-26','1,000 deterministic cluster bootstrap draws, bounded nonzero-width illustrative interval, no population inference',x,lambda:x==y and x['definedDraws']==1000 and 0<=x['f1Percentile95'][0]<x['f1Percentile95'][1]<=1 and x['notPopulationEstimate'])
 x=human_rehearsal()
 check('02-27','8 fictitious records, 2 disagreements retained; 1 unresolved, no real human review/prediction exposure',x,lambda:x['initialDisagreements']==2 and x['unresolved']==1 and x['resolvedLabels']==7 and x['agreement']==.75 and not x['actualHumanReview'] and not x['predictionExposure'])
 return {'version':1,'mode':'native-cpython-synthetic-metric-controls','python':sys.version.split()[0],'items':results,'pass':sum(x['state']=='pass' for x in results.values()),'fail':sum(x['state']=='fail' for x in results.values())}
def main():
 p=argparse.ArgumentParser();p.add_argument('--selftest',action='store_true');p.add_argument('--request',type=pathlib.Path);p.add_argument('--output',type=pathlib.Path);a=p.parse_args()
 if a.selftest:result=tests()
 elif a.request:
  q=json.loads(a.request.read_bytes());result=compare(q['expected'],q['predicted'])
 else:p.error('choose --selftest or --request')
 encoded=json.dumps(result,sort_keys=True,indent=2)+'\n'
 if a.output:a.output.write_text(encoded)
 else:print(encoded,end='')
 return int(result.get('fail',0)>0)
if __name__=='__main__':raise SystemExit(main())
