"""Quality lane only: open private labels only after exact baseline AND first seals."""
import argparse,collections,hashlib,json,pathlib,sys
sys.path.insert(0,str(pathlib.Path(__file__).resolve().parent))
from accuracy_score import score,confusion
from label_contract import sealed,exposure_log
P=pathlib.Path
SHA=lambda b:hashlib.sha256(b).hexdigest()
CAN=lambda o:json.dumps(o,sort_keys=True,separators=(',',':'),ensure_ascii=True).encode()
PUBLIC_SHA='c141cb77dc7a6c4eb2ae228e9fa64de41d941ebaa4bd8b2b0d68d1c46dda765f'
LABEL_SHA='5239901a4a0d7e91e06fa361758fffc427d7a24868f1986a54d050658a83a2ec'
def need(ok,msg):
 if not ok:raise ValueError(msg)
def read_lock(p,h):
 raw=p.read_bytes();need(SHA(raw)==h,'prediction-digest-mismatch')
 o=json.loads(raw);need(o['publicPlanSha256']==PUBLIC_SHA and o.get('answersAccessed') is False,'prediction-provenance-mismatch')
 return o
def source_key(c):
 # Previous trusted public runner uses JS/Python JSON compact arrays of ordinal+digest.
 return SHA(json.dumps([[n,f['sha256']] for n,f in enumerate(c['files'],1)],separators=(',',':')).encode())
def flatten(plan,labels,preds):
 PRED={r['id']:r for r in preds['results']};need(len(PRED)==len(preds['results'])==len(plan['cases'])==169,'prediction-case-count')
 by={r['id']:r for r in labels['labels']};need(set(PRED)==set(by)=={c['id'] for c in plan['cases']},'prediction-membership')
 actual=[];expected=[];statuses=[];invalid=[]
 for c in plan['cases']:
  id=c['id'];r=PRED[id];label=by[id];lang=c['language'];need(r['language']==lang and r['sourceDigest']==source_key(c),'prediction-source-identity')
  fi={f['ordinal']:f for f in r['files']};need(len(fi)==len(r['files'])==len(c['files']),'prediction-file-count')
  available={}
  for i,file in enumerate(c['files'],1):
   f=fi[i];need(f['sha256']==file['sha256'],'prediction-file-digest')
   available[i]=bool(f['parserParsed']);need(type(f['parserParsed'])is bool,'parser-status-type')
   for j,x in enumerate(f['observations']):
    # Missing observed positions are not scoreable anchor rows; record as
    # unanchored prediction, never silently score as TP.
    if type(x.get('line')) is not int or type(x.get('column')) is not int or x['line']<=0 or x['column']<=0:
     invalid.append({'case':id,'unit':i,'ordinal':j+1,'reason':'unanchored-observation','countAsExtra':bool(available[i] and x.get('certainty') in {'definite','definite-static','possible'} and x.get('family') not in (None,'unknown') and x.get('provider') not in (None,'unknown') and x.get('role') not in (None,'unknown') and x.get('evidence') in {'bound-static','source-only'})});continue
    state={'definite':'definite-static','definite-static':'definite-static','possible':'possible','unknown':'unknown','unsupported':'unsupported'}.get(x.get('certainty'),'unknown')
    actual.append({'id':id+':p:'+str(i)+':'+str(j+1),'case':id,'unit':i,'project':id,'language':lang,'line':x['line'],'column':x['column'],'endLine':x.get('endLine'),'endColumn':x.get('endColumn'),'provider':x.get('provider') or 'unknown','family':x.get('family') or 'unknown','role':x.get('role') or 'unknown','evidence':x.get('evidence') or 'unknown','state':state,'available':available[i],'context':x.get('purposeContext') or 'unknown','recommendation':x.get('advice',{}).get('recommendation','none')})
  if label['expectedFacts']:
   for j,x in enumerate(label['expectedFacts']):
    expected.append({'id':id+':e:'+str(j+1),'case':id,'unit':x['sourceOrdinal'],'project':id,'language':lang,'line':x['line'],'column':x['column'],'endLine':x.get('endLine'),'endColumn':x.get('endColumn'),'provider':x['provider'],'family':x['family'],'role':x['role'],'evidence':x['evidence'],'state':'eligible','available':available[x['sourceOrdinal']],'context':'unknown'})
  else:
   expected.append({'id':id+':e:status','case':id,'unit':1,'project':id,'language':lang,'line':1,'column':1,'endLine':None,'endColumn':None,'provider':'unknown','family':'unknown','role':'unknown','evidence':'scope-marker','state':label['disposition'],'available':available[1],'context':'unknown'})
  statuses.append({'case':id,'language':lang,'status':r['status'],'eligibleFacts':len(label['expectedFacts']),'availableFiles':sum(available.values()),'requestedFiles':len(available),'disposition':label['disposition']})
 return expected,actual,statuses,invalid
def summarize(plan,labels,preds,phase):
 E,P,S,I=flatten(plan,labels,preds)
 metricRows=[];perCase=[];normAudit={}
 for mode in ('raw','normalized'):
  normalized=mode=='normalized'
  for lang in ('python','javascript','typescript','java','go'):
   es=[r for r in E if r['language']==lang];ps=[r for r in P if r['language']==lang];s=score(es,ps,normalized=normalized)
   unanchored=[x for x in I if x['case'] in {r['case'] for r in es}]
   bits={**confusion(s['tp'],s['fp']+sum(x['countAsExtra'] for x in unanchored),s['fn']),'unknown':s['unknown'],'unavailable':s['unavailable']}
   if lang=='go' and all(x['availableFiles']==0 for x in S if x['language']==lang):
    metricRows.append({'language':lang,'split':phase,'match':mode,'unmeasured':'No actual Go compiler/native parser; separate eligible unavailable count in scope receipt.'})
   else:
    metricRows.append({'language':lang,'split':phase,'match':mode,**bits,'scope':'new source-first synthetic internal development; not holdout or population','unanchoredPredictionCount':len(unanchored),'unanchoredExtraCount':sum(x['countAsExtra'] for x in unanchored),'conditionalParsedRecall':s['conditionalParsedRecall'],'spanUnavailable':len(s['spanUnavailable'])})
   normAudit[lang+':'+mode]={'normalization':s['normalization'],'context':s['context'],'falseCertaintyCount':len(s['falseCertainty']),'unknownPredictions':len(s['unknownPredictions']),'wrongSpanCount':len(s['wrongSpan']),'contradictoryUnavailable':len(s['contradictoryUnavailable']),'unsupportedAdvice':len(s['unsupportedAdvice']),'eligibleUnavailable':s['unavailable']}
  for c in plan['cases']:
   id=c['id'];es=[r for r in E if r['case']==id];ps=[r for r in P if r['case']==id];s=score(es,ps,normalized=normalized)
   extraUnanchored=sum(x['case']==id and x['countAsExtra'] for x in I)
   perCase.append({'case':id,'mode':mode,'language':c['language'],**{k:s[k] for k in ('tp','fn','eligible','unavailable','unknown')},'fp':s['fp']+extraUnanchored,'unanchoredExtraCount':extraUnanchored,'missingExpectedIds':s['missed'],'extraPredictionIds':s['extras'],'falseCertaintyIds':s['falseCertainty'],'wrongSpanIds':s['wrongSpan'],'context':s['context'],'normalization':s['normalization']})
 return {'phase':phase,'metricRows':metricRows,'perCase':perCase,'scope':S,'unanchored':I,'normalizationAudit':normAudit}
def main():
 a=argparse.ArgumentParser();a.add_argument('--public',type=P,required=True);a.add_argument('--labels',type=P,required=True);a.add_argument('--baseline',type=P,required=True);a.add_argument('--baseline-sha',required=True);a.add_argument('--first',type=P,required=True);a.add_argument('--first-sha',required=True);a.add_argument('--post',type=P);a.add_argument('--post-sha');a.add_argument('--output',type=P,required=True);x=a.parse_args()
 # Explicit locks validated before reading sealed answers.
 base=read_lock(x.baseline,x.baseline_sha);first=read_lock(x.first,x.first_sha);post=read_lock(x.post,x.post_sha) if x.post else None
 public=x.public.read_bytes();need(SHA(public)==PUBLIC_SHA,'plan-digest-mismatch');answers=x.labels.read_bytes()
 receipt=sealed(public,answers,PUBLIC_SHA,LABEL_SHA);plan=json.loads(public);labels=json.loads(answers)
 out={'version':1,'seal':receipt,'baselinePredictionsSha256':x.baseline_sha,'firstPredictionsSha256':x.first_sha,'postPredictionsSha256':x.post_sha,'humanReview':'pending','privateAnswersExported':False,'rawSourceExported':False,'exposure':exposure_log(['labels-sealed','baseline-predictions-sealed','first-predictions-sealed','answers-opened']+(['post-predictions-sealed'] if post else [])+['human-review-pending']),'baseline':summarize(plan,labels,base,'baseline'),'first':summarize(plan,labels,first,'first')}
 if post:out['post']=summarize(plan,labels,post,'post')
 x.output.write_bytes(CAN(out)+b'\n');print(json.dumps({'sha256':SHA(x.output.read_bytes()),'baseline':out['baseline']['metricRows'],'first':out['first']['metricRows'],'post':out.get('post',{}).get('metricRows',[])},sort_keys=True))
if __name__=='__main__':main()
