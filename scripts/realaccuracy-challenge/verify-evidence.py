"""Verify RealAccuracy challenge result arithmetic from opaque rows, without scanner or private labels."""
import argparse,collections,hashlib,json,math,copy
from pathlib import Path
H=lambda b:hashlib.sha256(b).hexdigest()
def need(ok,why):
 if not ok:raise ValueError(why)
def load(path):
 def uniq(pairs):
  out={}
  for k,v in pairs:
   need(k not in out,'duplicate key');out[k]=v
  return out
 parse=lambda s:json.loads(s,object_pairs_hook=uniq,parse_constant=lambda _:(_ for _ in ()).throw(ValueError('nonfinite')))
 return parse(path.read_bytes())
def rows(path):
 return [json.loads(x) for x in path.read_text(encoding='utf8').splitlines()]
def summarize(rr):
 t=sum(len(r['matches']) for r in rr);f=sum(len(r['extras']) for r in rr);n=sum(len(r['missed']) for r in rr)
 return dict(tp=t,fp=f,fn=n,eligible=t+n,unknown=sum(r['disposition']=='unknown' for r in rr),unavailable=sum(len(r['unavailableLabels']) for r in rr),precision=t/(t+f) if t+f else None,recall=t/(t+n) if t+n else None,f1=2*t/(2*t+f+n) if 2*t+f+n else None)
def validate(plan,seal,score,rr):
 need(score['seal']==seal and score['humanReview']=='pending' and score['privateAnswersExported'] is False,'seal or review changed')
 cases=plan['cases'];by={x['id']:x for x in cases}
 need(len(cases)==len(by)==seal['cases']==150,'plan roster')
 need(set(score['predictionSha256']) in ({'baseline','first'},{'baseline','first','post'}),'phase set')
 need(all(len(x)==64 and all(c in '0123456789abcdef' for c in x) for x in score['predictionSha256'].values()),'prediction digest syntax')
 groups=collections.defaultdict(list);immutable={};siteSets={};langCounts=collections.Counter()
 for row in rr:
  group=(row['phase'],row['mode']);groups[group].append(row)
  cid=row['case'];c=by[cid]
  need(row['language']==c['language'] and row['files']==len(c['files']) and type(row['parsed']) is int and 0<=row['parsed']<=row['files'],'file roster')
  need(row['sourceDigest']==H(json.dumps([[i,f['sha256']] for i,f in enumerate(c['files'],1)],separators=(',',':')).encode()),'source identity')
  need(row['disposition'] in ('eligible','negative','unknown') and row['status'] in ('parsed','partial','unavailable','rejected'),'invalid scope')
  labels=[e for e,p in row['matches']]+row['missed'];preds=[p for e,p in row['matches']]+row['extras']
  need(len(labels)==len(set(labels))==row['eligibleFacts'] and len(preds)==len(set(preds)),'duplicate or missing endpoint')
  need(all(x.startswith(cid+':e:') for x in labels) and all(x.startswith(cid+':p:') for x in preds),'endpoint case mismatch')
  need(set(row['unavailableLabels'])<=set(row['missed']) and len(set(row['unavailableLabels']))==len(row['unavailableLabels']),'unavailable must be missed')
  need(set(row['falseCertainty'])<=set(row['extras']) and (not row['falseCertainty'] or row['disposition']!='eligible'),'false certainty subset')
  need(bool(labels)==(row['disposition']=='eligible'),'label scope mismatch')
  need(row['parsed'] or not row['matches'],'unavailable match')
  value=(tuple(sorted(labels)),row['disposition'],row['language'],row['files'],row['sourceDigest'])
  need(cid not in immutable or immutable[cid]==value,'changed labels or coverage denominator')
  immutable[cid]=value
  # Both match modes must represent identical denominator/prediction availability for each phase.
  v=(row['status'],row['files'],row['parsed'],tuple(sorted(preds)),tuple(sorted(row['unknownPredictions'])))
  k=(row['phase'],cid);need(k not in siteSets or siteSets[k]==v,'mode-dependent prediction or availability')
  siteSets[k]=v
 need(set(groups)=={(p,m) for p in score['predictionSha256'] for m in ('raw','normalized')},'missing phase or mode')
 for (phase,mode),group in groups.items():
  need(len(group)==150 and {r['case'] for r in group}==set(by),'missing or duplicate case')
  need(sum(r['eligibleFacts'] for r in group)==seal['facts'],'full eligible denominator')
  need(collections.Counter(r['disposition'] for r in group)==seal['byDisposition'],'disposition roster')
  for lang,n in seal['byLanguage'].items():
   subset=[r for r in group if r['language']==lang];need(len(subset)==n,'language coverage')
   matches=[x for x in score['metricRows'] if (x['split'],x['match'],x['language'])==(phase,mode,lang)]
   need(len(matches)==1,'metric cardinality')
   x=matches[0]
   if not sum(r['parsed'] for r in subset):need('unmeasured' in x and 'tp' not in x,'unavailable metric fabricated')
   else:
    want=summarize(subset)
    need(all(x.get(k)==v for k,v in want.items()),'language metric arithmetic')
  stats=score['diagnostics'][phase+':'+mode]
  need(stats['coverageInclusive']==summarize(group) and stats['nativeOnly']==summarize([x for x in group if x['parsed']>0]),'aggregate arithmetic')
  need(stats['filesRequested']==sum(r['files'] for r in group) and stats['filesParsed']==sum(r['parsed'] for r in group),'coverage arithmetic')
 return {'groups':len(groups),'rows':len(rr),'labels':seal['facts'],'cases':len(by)}
def main():
 p=argparse.ArgumentParser();p.add_argument('--plan',type=Path,required=True);p.add_argument('--seal',type=Path,required=True);p.add_argument('--scores',type=Path,required=True);p.add_argument('--rows',type=Path,required=True);a=p.parse_args();seal=load(a.seal);need(H(a.plan.read_bytes())==seal['planSha256'],'plan digest')
 plan=load(a.plan);score=load(a.scores);rr=rows(a.rows);report=validate(plan,seal,score,rr)
 tests={'receipt-roster-and-arithmetic':'pass'}
 def mutate(name,fn):
  a,b=copy.deepcopy(score),copy.deepcopy(rr);fn(a,b)
  try: validate(plan,seal,a,b)
  except (ValueError,KeyError):tests[name]='pass'
  else:tests[name]='fail'
 # Every mutation checked on actually exported evidence; deliberately wrong arithmetic rejected.
 mutate('reject-missing-case',lambda a,b:b.pop())
 mutate('reject-duplicate-case',lambda a,b:b.append(copy.deepcopy(b[0])))
 mutate('reject-claim-drift',lambda a,b:next(x for x in a['metricRows'] if 'tp' in x).__setitem__('tp',999))
 mutate('reject-denominator-drift',lambda a,b:b[0].__setitem__('eligibleFacts',999))
 mutate('reject-unavailable-credit',lambda a,b:next(x for x in a['metricRows'] if 'unmeasured' in x).__setitem__('tp',1))
 mutate('reject-file-identity-drift',lambda a,b:b[0].__setitem__('sourceDigest','0'*64))
 mutate('reject-altered-label',lambda a,b:next(x for x in b if x['missed'])['missed'].__setitem__(0,next(y for y in b if y['missed'])['case']+':e:999'))
 result={'verification':report,'tests':tests,'checks':len(tests),'failed':sum(x!='pass' for x in tests.values())}
 print(json.dumps(result,sort_keys=True,separators=(',',':')))
 return 1 if result['failed'] else 0
if __name__=='__main__':raise SystemExit(main())
