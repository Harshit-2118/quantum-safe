"""Offline scorer for the sealed 240-case synthetic development plan.
No scanner execution; no private labels or source text in emitted score receipt.
Raw uses the display coordinate; normalized uses independently exposed source
anchor plus the existing explicit spelling crosswalk. Java native invocation
extent is separately compared with a pre-sealed lexical extent; absent span
is never certified. Scope is static source inventory, not runtime execution.
"""
import argparse,collections,hashlib,json,pathlib,sys
HERE=pathlib.Path(__file__).resolve().parent
sys.path.insert(0,str(HERE.parent/'xxl'))
from accuracy_score import score,confusion
from label_contract import sealed
H=lambda b:hashlib.sha256(b).hexdigest()
LANGS=('python','javascript','typescript','java','go')
PLAN_SHA='1757cf38bee350918c7658ace4c035cdd9168ccbdb43cc44f713ae6ef22e5e53'
LABEL_SHA='a09166e2bdb3dc2d08007b08a9c88c59e8a83fc655b7a14ffba3bb4c99593cc8'
SPAN_SHA='2ddfe1c8433164f3164d7b9fe6049bdb269849cc958855c6640e711c64bca325'
def need(x,msg):
 if not x:raise ValueError(msg)
def read_locked(p,digest):
 raw=p.read_bytes()
 need(len(raw)<=64*1024*1024 and H(raw)==digest,'digest mismatch')
 def unique(parts):
  out={}
  for k,v in parts:need(k not in out,'duplicate JSON key');out[k]=v
  return out
 return raw,json.loads(raw,object_pairs_hook=unique,parse_constant=lambda x:(_ for _ in ()).throw(ValueError('nonfinite')))
def source_key(c):
 return H(json.dumps([[n,f['sha256']] for n,f in enumerate(c['files'],1)],separators=(',',':')).encode())
def state(r):return {'definite':'definite-static','definite-static':'definite-static','possible':'possible','unknown':'unknown','unsupported':'unsupported'}.get(r.get('certainty'),'unknown')
def definite_row(r,available):
 return available and state(r) in ('definite-static','possible') and all(r.get(k) not in (None,'unknown') for k in ('family','provider','role')) and r.get('evidence') in ('bound-static','source-only')
def projection(plan,labels,pred,spans,mode):
 need(pred['publicPlanSha256']==PLAN_SHA and pred['answersAccessed'] is False and pred['scoring']=='not-run','prediction provenance')
 by={r['id']:r for r in pred['results']};labelby={r['id']:r for r in labels['labels']}
 need(len(by)==len(pred['results'])==len(labelby)==len(plan['cases'])==240 and set(by)==set(labelby)=={c['id'] for c in plan['cases']},'case roster')
 expected=[];observed=[];unanchored=[];scope=[];diagnostics=[]
 for c in plan['cases']:
  cid=c['id'];r=by[cid];l=labelby[cid];lang=c['language']
  need(r['language']==lang and r['sourceDigest']==source_key(c),'prediction source identity')
  fi={f['ordinal']:f for f in r['files']}
  need(len(fi)==len(r['files'])==len(c['files']),'file roster')
  av={}
  for i,file in enumerate(c['files'],1):
   f=fi[i];need(f['sha256']==file['sha256'] and type(f['parserParsed']) is bool,'file identity or parser status');av[i]=f['parserParsed']
   for j,x in enumerate(f['observations'],1):
    xy=(x.get('displayLine'),x.get('displayColumn')) if mode=='raw' and lang!='java' else (x.get('line'),x.get('column'))
    pid=f'{cid}:p:{i}:{j}'
    if any(type(z)is not int or z<1 for z in xy):
     unanchored.append({'case':cid,'language':lang,'id':pid,'countAsExtra':definite_row(x,av[i]),'state':state(x)})
     continue
    # Compiler full invocation span is a native observation; the JS/Python
    # display/anchor pair does not provide comparable end coordinates.
    end=(x.get('endLine'),x.get('endColumn')) if lang=='java' else (None,None)
    observed.append({'id':pid,'case':cid,'unit':i,'project':cid,'language':lang,'line':xy[0],'column':xy[1],'endLine':end[0],'endColumn':end[1],
      'provider':x.get('provider') or 'unknown','family':x.get('family') or 'unknown','role':x.get('role') or 'unknown','evidence':x.get('evidence') or 'unknown','state':state(x),'available':av[i],
      'context':x.get('purposeContext') or 'unknown','recommendation':x.get('advice',{}).get('recommendation','none')})
    if lang!='java' and (x.get('line'),x.get('column'))!=(x.get('displayLine'),x.get('displayColumn')):
     diagnostics.append({'case':cid,'id':pid,'kind':'display-anchor-different'})
  for j,x in enumerate(l['expectedFacts'],1):
   eid=f'{cid}:e:{j}';i=x['sourceOrdinal'];extent=spans.get(eid,{}) if lang=='java' else {}
   expected.append({'id':eid,'case':cid,'unit':i,'project':cid,'language':lang,'line':x['line'],'column':x['column'],'endLine':extent.get('endLine'),'endColumn':extent.get('endColumn'),
     'provider':x['provider'],'family':x['family'],'role':x['role'],'evidence':x['evidence'],'state':'eligible','available':av[i],'context':'unknown'})
  if not l['expectedFacts']:
   expected.append({'id':f'{cid}:scope','case':cid,'unit':1,'project':cid,'language':lang,'line':1,'column':1,'endLine':None,'endColumn':None,
     'provider':'unknown','family':'unknown','role':'unknown','evidence':'scope-marker','state':l['disposition'],'available':av[1],'context':'unknown'})
  scope.append({'case':cid,'language':lang,'status':r['status'],'eligibleFacts':len(l['expectedFacts']),'availableFiles':sum(av.values()),'requestedFiles':len(av),'disposition':l['disposition']})
 return expected,observed,unanchored,scope,diagnostics
def summarized(es,ps,us,normalized):
 s=score(es,ps,normalized=normalized)
 extras=sum(x['countAsExtra'] for x in us)
 return {**confusion(s['tp'],s['fp']+extras,s['fn']),'unknown':s['unknown'],'unavailable':s['unavailable'],'conditionalParsedRecall':s['conditionalParsedRecall'],
   'matches':s['matches'],'missed':s['missed'],'extras':s['extras']+[x['id'] for x in us if x['countAsExtra']],'falseCertainty':s['falseCertainty'],
   'unknownPredictions':s['unknownPredictions'],'contradictoryUnavailable':s['contradictoryUnavailable'],'unsupportedAdvice':s['unsupportedAdvice'],'spanUnavailable':s['spanUnavailable'],'wrongSpan':s['wrongSpan'],'context':s['context'],'normalization':s['normalization'],'unanchoredCount':len(us)}
def noncredit_location_audit(es,ps):
 # Diagnose zero raw matches due to taxonomy versus location, without
 # assigning operation credit. Pair only unique unmatched same-position
 # observations; compare half-open ends where both sides provide them.
 by_e=collections.defaultdict(list);by_p=collections.defaultdict(list)
 for r in es:
  if r['state']=='eligible' and r['available']:by_e[(r['case'],r['unit'],r['line'],r['column'])].append(r)
 for r in ps:
  if r['state'] in ('definite-static','possible') and r['available']:by_p[(r['case'],r['unit'],r['line'],r['column'])].append(r)
 results=collections.Counter();pairs=[]
 for k,el in by_e.items():
  pl=by_p.get(k,[])
  if len(el)!=1 or len(pl)!=1:results['nonunique-or-absent-position']+=len(el);continue
  e,p=el[0],pl[0];mismatch=[n for n in ('provider','family','role','evidence') if e[n]!=p[n]]
  if e.get('endLine') is not None and p.get('endLine') is not None and (e['endLine'],e['endColumn'])!=(p['endLine'],p['endColumn']):mismatch.append('span')
  if e.get('endLine') is None or p.get('endLine') is None:results['end-not-comparable']+=1
  tag='+'.join(mismatch) if mismatch else 'all-comparable-fields-equal'
  results[tag]+=1
  pairs.append({'expected':e['id'],'prediction':p['id'],'differingFields':mismatch})
 return {'uniquePositionPairs':len(pairs),'groups':dict(results),'pairs':pairs,'operationCredit':0}
def report(plan,labels,pred,spans,phase):
 rows=[];bycase=[];scope=None;novelty=[];normalization=[];family_slices=[];location=[]
 for mode in ('raw','normalized'):
  E,P,U,S,D=projection(plan,labels,pred,spans,mode);scope=S;loc_count=len(D)
  location.append({'phase':phase,'match':mode,'displayVsAnchorCount':loc_count})
  for lang in LANGS:
   es=[r for r in E if r['language']==lang];ps=[r for r in P if r['language']==lang];us=[r for r in U if r['language']==lang]
   z=summarized(es,ps,us,mode=='normalized')
   if all(x['availableFiles']==0 for x in S if x['language']==lang):
    rows.append({'language':lang,'split':phase,'match':mode,'unmeasured':'No available actual native parser for this language; eligible unavailable retained in scope and per-case counts.'})
   else:
    rows.append({'language':lang,'split':phase,'match':mode,**{k:z[k] for k in ('tp','fp','fn','eligible','unknown','unavailable','precision','recall','f1')},'scope':'fresh source-first internal synthetic development; independent human review pending'})
   normalization.append({'language':lang,'match':mode,'phase':phase,'noncreditLocation':noncredit_location_audit(es,ps),**{k:z[k] for k in ('normalization','context','conditionalParsedRecall')},'falseCertaintyCount':len(z['falseCertainty']),'unknownPredictionsCount':len(z['unknownPredictions']),'unsupportedAdviceCount':len(z['unsupportedAdvice']),'unanchoredCount':z['unanchoredCount'],'wrongSpanCount':len(z['wrongSpan']),'spanUnavailableCount':len(z['spanUnavailable'])})
   # Group scores by canonical source family only AFTER matching. No double
   # pairing or denominator adjustment to hide taxonomy mismatches.
   eb={x['id']:x for x in es};pb={x['id']:x for x in ps}
   groups=collections.defaultdict(collections.Counter)
   for m in z['matches']:groups[eb[m['expected']]['family']]['tp']+=1
   for i in z['missed']:groups[eb[i]['family']]['fn']+=1
   for i in z['extras']:groups[pb.get(i,{}).get('family','unanchored')]['fp']+=1
   for family,g in sorted(groups.items()):family_slices.append({'language':lang,'phase':phase,'match':mode,'family':family,**confusion(g['tp'],g['fp'],g['fn'])})
  for c in plan['cases']:
   cid=c['id'];z=summarized([r for r in E if r['case']==cid],[r for r in P if r['case']==cid],[r for r in U if r['case']==cid],mode=='normalized')
   bycase.append({'case':cid,'language':c['language'],'phase':phase,'match':mode,**z})
  # The CRLF equivalent Go positive remains canonical evidence; a novelty-only
  # sensitivity excludes only the SECOND member of the predeclared group.
  skipped={'XXL-D0204'}
  z=summarized([r for r in E if r['case'] not in skipped],[r for r in P if r['case'] not in skipped],[r for r in U if r['case'] not in skipped],mode=='normalized')
  novelty.append({'phase':phase,'match':mode,'excludedRelativeDuplicates':sorted(skipped),**{k:z[k] for k in ('tp','fp','fn','eligible','unknown','unavailable','precision','recall','f1')}})
 return {'metricRows':rows,'perCase':bycase,'scope':scope,'noveltyOnly':novelty,'normalizationAudit':normalization,'familySlices':family_slices,'locationAudit':location}
def main():
 p=argparse.ArgumentParser(description=__doc__);p.add_argument('--public',type=pathlib.Path,required=True);p.add_argument('--labels',type=pathlib.Path,required=True);p.add_argument('--java-spans',type=pathlib.Path,required=True)
 for phase in ('baseline','first','post'):
  p.add_argument('--'+phase,type=pathlib.Path,required=phase!='post');p.add_argument('--'+phase+'-sha',required=phase!='post')
 p.add_argument('--output',type=pathlib.Path,required=True);a=p.parse_args()
 pred={};locks={}
 for phase in ('baseline','first','post'):
  file=getattr(a,phase);digest=getattr(a,phase+'_sha')
  if file:
   need(isinstance(digest,str),'missing digest');raw,pred[phase]=read_locked(file,digest);locks[phase]=H(raw)
 # Both baseline AND pre-exposure candidate prediction locks verified before
 # opening private source-first labels.
 public,plan=read_locked(a.public,PLAN_SHA);private,labels=read_locked(a.labels,LABEL_SHA);raw_spans,spans=read_locked(a.java_spans,SPAN_SHA)
 receipt=sealed(public,private,PLAN_SHA,LABEL_SHA)
 need(receipt['cases']==240 and receipt['facts']==82,'challenge scope')
 events=['labels-sealed','baseline-predictions-sealed','first-predictions-sealed','answers-opened']+(['post-predictions-sealed'] if 'post' in pred else [])+['human-review-pending']
 out={'version':1,'seal':receipt,'javaInvocationExtentSha256':SPAN_SHA,'predictionsSha256':locks,'humanReview':'pending','privateAnswersExported':False,'rawSourceExported':False,'exposure':events}
 for phase,x in pred.items():out[phase]=report(plan,labels,x,spans,phase)
 with a.output.open('x',encoding='utf8') as f:json.dump(out,f,sort_keys=True,separators=(',',':'));f.write('\n')
 print(json.dumps({'sha256':H(a.output.read_bytes()),'phases':{phase:out[phase]['metricRows'] for phase in pred}},separators=(',',':')))
if __name__=='__main__':main()
