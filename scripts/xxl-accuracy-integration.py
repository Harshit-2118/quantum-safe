"""Independent integration audit of exposed approved development measurements.

Consumes existing frozen evaluator results, source index/labels and sanitized
internal challenge summaries. Never opens private challenge labels or rescans
source; never promotes old/historical or unavailable rows to current scores.
"""
import argparse,collections,hashlib,json,math,pathlib,re,sys
P=pathlib.Path
def need(ok,why):
 if not ok:raise ValueError(why)
def sha(b):return hashlib.sha256(b).hexdigest()
def read(p):
 raw=p.read_bytes();need(0<len(raw)<=16*1024*1024,'receipt budget')
 def unique(xs):
  x={}
  for k,v in xs:need(k not in x,'duplicate key');x[k]=v
  return x
 return json.loads(raw,object_pairs_hook=unique,parse_constant=lambda _:(_ for _ in ()).throw(ValueError('nonfinite')))
def sig(p):return sha(p.read_bytes())
LANGS=('python','javascript','typescript','java','go')
COUNT=('tp','fp','fn')
HEX=re.compile(r'[0-9a-f]{64}\Z')
def metric(a):
 t,p,n=[a[k] for k in COUNT];need(all(type(v)is int and v>=0 for v in (t,p,n)),'invalid confusion')
 return {'tp':t,'fp':p,'fn':n,'eligible':t+n,'precision':t/(t+p) if t+p else None,'recall':t/(t+n) if t+n else None,'f1':2*t/(2*t+p+n) if 2*t+p+n else None}
def check_metric(x):
 z=metric(x)
 if 'eligible' in x:need(x['eligible']==z['eligible'],'eligible denominator mismatch')
 for k in ('precision','recall','f1'):
  need(k not in x or (x[k] is None and z[k] is None or type(x[k]) in (int,float) and z[k] is not None and abs(x[k]-z[k])<=1e-7),'metric ratio mismatch')
 return z
def sums(rows):
 return {k:sum(x[k] for x in rows) for k in COUNT}
def bump(d,key,kind):
 d.setdefault(key,{k:0 for k in COUNT})[kind]+=1
def slices(d):
 return {k:metric(v) for k,v in sorted(d.items())}
def label_index(labels,rubric):
 out={}
 for x in labels['labels']+rubric['labels']:
  id=x['id']
  if id in out:need(all(x[k]==out[id][k] for k in ('entryId','family','role','line','column')),'conflicting exposed duplicate label')
  else:out[id]=x
 return out
def suffix_lang(path):
 if path.endswith(('.ts','.tsx','.mts','.cts')):return 'typescript'
 if path.endswith(('.js','.jsx','.mjs','.cjs')):return 'javascript'
 if path.endswith('.py'):return 'python'
 if path.endswith('.java'):return 'java'
 if path.endswith('.go'):return 'go'
 return 'unsupported'
def development_audit(metrics,native,index,labels,rubric):
 sources={r['id']:r for r in index['rows']};need(len(sources)==len(index['rows']),'duplicate exposed source id')
 known=label_index(labels,rubric);pred={};statuses={}
 for f in native['files']:
  id=f['id'];need(id in sources and id not in statuses and f['sha256']==sources[id]['sha256'],'native source identity mismatch')
  statuses[id]=f['status']
  for r in f['rows']:
   k=f"{id}:{r['ordinal']}";need(k not in pred,'duplicate prediction id');pred[k]=(id,r)
 family={};lang={};project={};role=collections.Counter();locations=collections.Counter();missing=[];extra=[];total={}
 for lane in ('python','javascript'):
  section=metrics[lane]['analyzerAnchorCore'];check_metric(section)
  matches=section['matches'];miss=section['missed'];extras=section['extra']
  need(len(matches)==section['tp'] and len(miss)==section['fn'] and len(extras)==section['fp'],'match partition count drift')
  eids=[r['expectedId'] for r in matches];pids=[r['predictionId'] for r in matches]
  need(len(set(eids+miss))==len(eids+miss) and len(set(pids+extras))==len(pids+extras),'reused anchor match')
  def add_expected(id,kind):
   r=known[id];src=sources[r['entryId']];bump(family,r['family'],kind);bump(lang,suffix_lang(src['path']),kind);bump(project,src['repo'],kind);return r
  for pair in matches:
   e=add_expected(pair['expectedId'],'tp');pid,a=pred[pair['predictionId']]
   need(pid==e['entryId'],'cross-source anchor match')
   role[(e['role'],a.get('operation') or 'untyped-bound')]+=1
   locations[(a['line']-e['line'],a['column']-e['column'])]+=1
  for id in miss:
   e=add_expected(id,'fn');missing.append({'id':id,'family':e['family'],'entry':e['entryId'],'reason':'frozen eligible anchor unmatched'})
  for id in extras:
   fid,r=pred[id];src=sources[fid]
   bump(family,r.get('rule') or 'unknown','fp');bump(lang,suffix_lang(src['path']),'fp');bump(project,src['repo'],'fp');extra.append({'id':id,'family':r.get('rule') or 'unknown','entry':fid,'reason':'extra bound prediction under frozen anchor scope'})
  total[lane]={**metric(section),'anchorScope':'frozen v2 exact anchor; matched expected family and extra observed family are separate taxonomy'}
 merged=sums(total.values())
 for group in (family,lang,project):need(sums(group.values())==merged,'slice conservation')
 return {'version':1,'laneTotals':total,'combined':metric(merged),'families':slices(family),'languages':slices(lang),'projects':slices(project),'roleMatchedTaxonomy':[{'expectedRole':a,'observedOperation':b,'count':v} for (a,b),v in sorted(role.items())],'roleScope':'exact matched sites only; untyped-bound is not evidence of semantic role equivalence','displayMinusAnchorDeltas':[{'lineDelta':a,'columnDelta':b,'count':v} for (a,b),v in sorted(locations.items())],'missing':missing,'extra':extra,'sourceStatuses':dict(collections.Counter(statuses.values())),'uniqueFiles':len(statuses),'labelConflicts':metrics['python']['duplicateLabelDisputes'],'narrowContext':metrics['context']['counts'],'contextEligible':metrics['context']['eligibleSourceContextLabels'],'fullPurposeAccuracy':metrics['context']['fullPurposeAccuracy']}
def rooted_audit(local,restricted,index,labels):
 ls=local['files'];rs=restricted['files'];unique={r['sha256'] for r in index['rows']};need(len(ls)==len(rs)==len(unique)==12,'rooted admitted roster mismatch')
 by={r['sha256']:r for r in ls};need(set(by)==unique,'rooted source hash mismatch')
 need(local['status']==restricted['status'] and local['coverage']==restricted['coverage'] and local['distribution']==restricted['distribution'] and local['score']==restricted['score']==None and local['readiness']==restricted['readiness']==None,'restricted projection parity')
 for a,b in zip(ls,rs):
  need(a['ordinal']==b['ordinal'] and a['language']==b['language'] and a['status']==b['status'] and a['parserParsed']==b['parserParsed'] and len(a['observations'])==b['observationCount'],'restricted file mismatch')
  need(not set(b)&{'sha256','path','source','observations','line','column'},'restricted per-site leakage')
 # Four historical project discrepancy anchors are part of exposed labels.
 historical=[x for x in labels['labels'] if x['entryId']=='requests-auth' and x['line'] in (179,187,195,203) and x['column']==24 and x.get('eligiblePositive')]
 need(len(historical)==4,'exposed four-anchor reference mismatch')
 rows=[]
 for x in historical:
  r=by[x['sha256']];matches=[o for o in r['observations'] if o.get('line')==x['line'] and o.get('column')==x['column'] and o['family']==x['family']]
  rows.append({'id':x['id'],'line':x['line'],'column':x['column'],'family':x['family'],'actualCount':len(matches),'state':'pass' if len(matches)==1 else 'fail'})
 return {'coverage':restricted['coverage'],'status':restricted['status'],'observations':restricted['observations'],'restrictedFileCount':len(rs),'parserParsed':sum(x['parserParsed'] for x in rs),'historicFourAnchors':rows,'restrictedPrivacy':'no per-file digest, path or coordinates; aggregate still visible'}
def gate_rows(doc):
 seen={}
 for r in doc['results']:
  k=r['id'];need(type(k)is str and k not in seen and r['state'] in ('pass','fail','skipped','historical-disagreement'),'gate identity/state')
  if r['state']=='pass':need(r['exit']==0,'gate success nonzero exit')
  out={'id':k,'state':r['state'],'exit':r.get('exit'),'reason':r.get('reason') or ('exit0' if r['state']=='pass' else 'raw nonpassing gate')}
  for n in ('fieldCounts','fieldMiniCounts','fieldVariantCounts','pqCounts','miniCounts','rootsCounts','rootsMiniCounts','counts'):
   if n in r and isinstance(r[n],dict):out[n]=r[n]
  seen[k]=out
 return seen
def gates(before,after=None):
 b=gate_rows(before);a=gate_rows(after) if after else {};all_ids=sorted(set(b)|set(a))
 rows=[{'id':k,'baseline':b.get(k),'final':a.get(k),'transition':(b[k]['state'] if k in b else 'not-listed')+'->'+(a[k]['state'] if k in a else 'not-measured')} for k in all_ids]
 return {'baselineCounts':dict(collections.Counter(r['state'] for r in b.values())),'finalCounts':dict(collections.Counter(r['state'] for r in a.values())) if after else None,'sameIds':set(a)==set(b) if after else None,'rows':rows,'historicalNarrativeOnly':{'installedPass':168,'installedSkipped':3,'historicalDisagreement':1,'registryPass':184,'registryDisputed':2,'note':'supplied BASELINE.md historical aggregate only; exact historic full installed gate-ID list not provided; no import into current score'}}
def challenge_audit(doc,breakdowns=None):
 need(doc['humanReview']=='pending' and doc['privateAnswersExported'] is False and doc['rawSourceExported'] is False,'private or review state mismatch')
 seal=doc['seal'];need(seal['humanReview']=='pending' and seal['cases']==seal['uniqueContentSets']==169 and seal['facts']==111,'fresh challenge identity')
 for k in ('labelSha256','planSha256'):need(HEX.fullmatch(seal[k]) is not None,'seal digest')
 events=doc['exposure']['events'];need(events[:4]==['labels-sealed','baseline-predictions-sealed','first-predictions-sealed','answers-opened'] and events[-1]=='human-review-pending','exposure ordering')
 expected_phases=['baseline','first']+(['post'] if 'post' in doc else [])
 if 'post' in doc:need('post-predictions-sealed' in events and events.index('post-predictions-sealed')>events.index('answers-opened'),'post provenance')
 for ph in expected_phases:need(HEX.fullmatch(doc[ph+'PredictionsSha256']) is not None,'prediction digest')
 out={}
 for ph in expected_phases:
  phase=doc[ph];scope={r['case']:r for r in phase['scope']};need(len(scope)==len(phase['scope'])==169,'challenge scope roster')
  need(sum(x['eligibleFacts'] for x in scope.values())==111,'eligibility drift')
  cases={};project=[];catalog=[]
  for c in phase['perCase']:
   key=(c['case'],c['mode']);need(c['case'] in scope and c['language']==scope[c['case']]['language'] and key not in cases,'case/split identity')
   need(c['eligible']==scope[c['case']]['eligibleFacts'],'case eligibility mismatch');check_metric(c)
   need(len(c['missingExpectedIds'])==c['fn'] and len(c['extraPredictionIds'])+c['unanchoredExtraCount']==c['fp'],'case discrepancy count mismatch')
   cases[key]=c;project.append({'case':c['case'],'language':c['language'],'match':c['mode'],**metric(c),'unavailable':c['unavailable'],'unknown':c['unknown']})
   if c['fn'] or c['fp'] or c['falseCertaintyIds']:
    catalog.append({'case':c['case'],'match':c['mode'],'language':c['language'],'missingExpectedIds':c['missingExpectedIds'],'extraPredictionIds':c['extraPredictionIds'],'falseCertaintyIds':c['falseCertaintyIds'],'wrongSpanIds':c['wrongSpanIds'],'unanchoredExtras':c['unanchoredExtraCount'],'unavailable':c['unavailable'],'scopeDisposition':scope[c['case']]['disposition']})
  need(len(cases)==338 and set(cases)=={(id,m) for id in scope for m in ('raw','normalized')},'challenge case mode roster')
  metrics={};curve=[];negative=[];unverified=[]
  for r in phase['metricRows']:
   lang=r['language'];mode=r['match'];key=lang+':'+mode;need(key not in metrics and lang in LANGS and mode in ('raw','normalized'),'metric roster')
   cs=[v for (id,m),v in cases.items() if m==mode and v['language']==lang];ss=[v for v in scope.values() if v['language']==lang]
   agg=sums(cs);u=sum(v['unavailable'] for v in cs);unk=sum(v['unknown'] for v in cs)
   if r.get('unmeasured'):
    need(lang=='go' and sum(v['availableFiles'] for v in ss)==0,'unexpected unmeasured executable language')
    unverified.append({'language':lang,'match':mode,'eligibleUnavailable':sum(v['eligibleFacts'] for v in ss),'reason':r['unmeasured']});metrics[key]=r
   else:
    check_metric(r);need(all(r[k]==agg[k] for k in COUNT) and r['unavailable']==u and r['unknown']==unk,'language case aggregation mismatch');metrics[key]={**metric(agg),'unknown':unk,'unavailable':u}
   requested=sum(v['requestedFiles'] for v in ss);avail=sum(v['availableFiles'] for v in ss)
   curve.append({'language':lang,'match':mode,'fileCoverage':avail/requested if requested else None,'requestedFiles':requested,'availableFiles':avail,'endToEndRecall':None if r.get('unmeasured') else r['recall'],'precision':None if r.get('unmeasured') else r['precision'],'conditionalParsedRecall':r.get('conditionalParsedRecall')})
   neg=[v for v in ss if v['disposition']=='negative'];parsed=[v for v in neg if v['availableFiles']==v['requestedFiles']]
   false=sum(bool(cases[(v['case'],mode)]['falseCertaintyIds']) for v in parsed)
   negative.append({'language':lang,'match':mode,'negativeCases':len(neg),'availableNegativeCases':len(parsed),'falseDefiniteCases':false,'falseDefiniteRate':false/len(parsed) if parsed else None})
  need(len(metrics)==10,'language+mode completeness')
  # Family/role/location are supplied as separate sanitized non-credit diagnostic
  # aggregates. Check conservation against exact language confusion before use.
  breakdown=[]
  if breakdowns:
   for r in breakdowns['rows']:
    if r['phase']!=ph:continue
    key=r['language']+':'+r['match'];metricrow=metrics[key]
    if not metricrow.get('unmeasured'):
     q=sums(r['families'].values());q['fp']+=r.get('unanchoredExtra',0)
     need(all(q[k]==metricrow[k] for k in COUNT),'family aggregate drift')
    breakdown.append(r)
   need(len(breakdown)==10,'aggregate roster')
  out[ph]={'language':metrics,'syntheticCaseSlices':project,'coverageCurve':curve,'negativeControlRate':negative,'unverified':unverified,'counterexampleCatalog':catalog,'nonCreditBreakdowns':breakdown,'mode':'source-first synthetic; not independent human population'}
 return {'seal':seal,'exposure':doc['exposure'],'predictionDigests':{ph:doc[ph+'PredictionsSha256'] for ph in expected_phases},'phases':out,'humanReview':'pending','privateAnswersExported':False}
def check_public_locks(doc,plan_path,prediction_paths):
 """Read only already-sealed PUBLIC plan and raw prediction artifacts.
 Answer hash is the quality lead's sealed value, not independently opened.
 """
 plan=read(plan_path);need(sig(plan_path)==doc['seal']['planSha256'],'public plan digest mismatch')
 cases={};content=set()
 for c in plan['cases']:
  need(set(c)=={'id','language','files','requirements'} and c['id'] not in cases,'public source membership or answer field')
  fs=[]
  for i,f in enumerate(c['files'],1):
   need(set(f)=={'path','source','sha256'} and sha(f['source'].encode('utf8'))==f['sha256'],'public fixture digest')
   fs.append([i,f['sha256']])
  dg=sha(json.dumps(fs,separators=(',',':')).encode())
  need(dg not in content,'duplicate public content set');content.add(dg);cases[c['id']]=(c['language'],dg)
 need(len(cases)==doc['seal']['cases']==169,'public case count')
 phases=['baseline','first']+(['post'] if 'post' in doc else [])
 need(set(prediction_paths)==set(phases),'complete locked prediction phases required')
 proof={}
 for ph in phases:
  path=prediction_paths[ph];need(sig(path)==doc[ph+'PredictionsSha256'],'prediction lock digest mismatch')
  raw=read(path);need(raw['publicPlanSha256']==doc['seal']['planSha256'] and raw['answersAccessed'] is False,'prediction provenance mismatch')
  by={r['id']:(r['language'],r['sourceDigest']) for r in raw['results']}
  need(len(by)==len(raw['results']) and by==cases,'prediction membership/source digest mismatch')
  proof[ph]={'sha256':sig(path),'cases':len(by),'statusCounts':raw['statusCounts'],'answersAccessed':False}
 return {'planSha256':sig(plan_path),'qualitySealedAnswerSha256':doc['seal']['labelSha256'],'privateAnswersNotOpenedByAudit':True,'phases':proof}
def main():
 p=argparse.ArgumentParser();p.add_argument('--reference',required=True,type=P);p.add_argument('--development',action='append',type=P,required=True);p.add_argument('--rooted-local',type=P,action='append',required=True);p.add_argument('--rooted-restricted',type=P,action='append',required=True);p.add_argument('--strict-before',required=True,type=P);p.add_argument('--strict-after',type=P);p.add_argument('--challenge',type=P);p.add_argument('--breakdowns',type=P);p.add_argument('--historic-public-plan',type=P,required=True);p.add_argument('--public-plan',type=P);p.add_argument('--baseline-predictions',type=P);p.add_argument('--first-predictions',type=P);p.add_argument('--post-predictions',type=P);p.add_argument('--output',required=True,type=P);a=p.parse_args()
 idx=read(a.reference/'source-index.json');labels=read(a.reference/'labels.json');rubric=read(a.reference/'rubric.json')
 need(len(a.development)==len(a.rooted_local)==len(a.rooted_restricted) and 1<=len(a.development)<=2,'paired measurement roster')
 stages=['baseline','final'][:len(a.development)];result={'version':1,'mode':'independent exposed development and sanitized first/post-score integration audit; no private answers','reference':{'sourceIndexSha256':sig(a.reference/'source-index.json'),'labelsSha256':sig(a.reference/'labels.json'),'rubricSha256':sig(a.reference/'rubric.json'),'historicalExtended192':'historical narrative only; expanded V3 source-only label ledger absent, frozen V2 denominator remains 153 Python +20 original JS/TS','historicalPublicPlan':{'cases':len(read(a.historic_public_plan)['cases']),'sha256':sig(a.historic_public_plan),'rawHistoricalPredictions':'not supplied'}},'stages':{}}
 for name,d,l,r in zip(stages,a.development,a.rooted_local,a.rooted_restricted):
  result['stages'][name]={'development':development_audit(read(d/'metrics-v2.json'),read(d/'native.json'),idx,labels,rubric),'rooted':rooted_audit(read(l),read(r),idx,labels),'receiptHashes':{'native':sig(d/'native.json'),'metrics':sig(d/'metrics-v2.json'),'localRooted':sig(l),'restrictedRooted':sig(r)}}
 result['gates']=gates(read(a.strict_before),read(a.strict_after) if a.strict_after else None)
 if a.challenge:
  ch=read(a.challenge);result['challenge']=challenge_audit(ch,read(a.breakdowns) if a.breakdowns else None)
  locks={k:v for k,v in [('baseline',a.baseline_predictions),('first',a.first_predictions),('post',a.post_predictions)] if v is not None}
  if a.public_plan:result['challenge']['publicLocks']=check_public_locks(ch,a.public_plan,locks)
 need(not a.output.exists(),'fresh evidence output required')
 a.output.write_text(json.dumps(result,sort_keys=True,separators=(',',':'))+'\n')
 print(json.dumps({'sha256':sig(a.output),'stages':{k:v['development']['combined'] for k,v in result['stages'].items()},'gateBaseline':result['gates']['baselineCounts'],'gateFinal':result['gates']['finalCounts'],'challengePhases':list(result.get('challenge',{}).get('phases',{}))},sort_keys=True))
if __name__=='__main__':main()
