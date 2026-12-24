"""Post-seal aggregate diagnostics for the immutable XXL source-first score."""
import argparse,collections,json,pathlib,sys
sys.path.insert(0,str(pathlib.Path(__file__).resolve().parent))
from score_challenge import read_lock,flatten,PUBLIC_SHA,LABEL_SHA,SHA
from accuracy_score import score,normal
from label_contract import sealed
P=pathlib.Path
def collect(plan,labels,preds,phase):
 E,PRED,S,I=flatten(plan,labels,preds);out=[]
 for mode in ('raw','normalized'):
  normalize=mode=='normalized';delta=collections.Counter()
  Em={x['id']:(normal(x,delta) if normalize else x)for x in E};Pm={x['id']:(normal(x,delta) if normalize else x)for x in PRED}
  for language in ('python','javascript','typescript','java','go'):
   es=[e for e in E if e['language']==language];ps=[p for p in PRED if p['language']==language];r=score(es,ps,normalized=normalize)
   byfamily=collections.defaultdict(collections.Counter);role=collections.Counter();location=collections.Counter();evidence=collections.Counter()
   for m in r['matches']:byfamily[Em[m['expected']]['family']]['tp']+=1
   for id in r['missed']:byfamily[Em[id]['family']]['fn']+=1
   for id in r['extras']:byfamily[Pm[id]['family']]['fp']+=1
   # Unique unmatched pairing only: no diagnostic pair reused for role/location.
   esx={id:Em[id]for id in r['missed'] if Em[id]['available']};psx={id:Pm[id]for id in r['extras']}
   def pairs(k,consumer):
    a=collections.defaultdict(list);b=collections.defaultdict(list)
    for x in esx.values():a[k(x)].append(x)
    for x in psx.values():b[k(x)].append(x)
    for x in sorted(a.keys()&b.keys(),key=str):
     if len(a[x])==len(b[x])==1:
      l,p=a[x][0],b[x][0]
      if consumer(l,p):
       esx.pop(l['id'],None);psx.pop(p['id'],None)
   def ck(x,fields):return tuple(x[k] for k in fields)
   role_fields=('case','unit','line','column','provider','family','evidence')
   pairs(lambda x:ck(x,role_fields),lambda l,p:bool(l['role']!=p['role'] and not role.update([(l['role'],p['role'])])))
   loc_fields=('case','unit','provider','family','role','evidence')
   def loc(l,p):
    if (l['line'],l['column'])==(p['line'],p['column']):return False
    location['unique-same-fact-different-start']+=1;return True
   pairs(lambda x:ck(x,loc_fields),loc)
   ev_fields=('case','unit','line','column','provider','family','role')
   pairs(lambda x:ck(x,ev_fields),lambda l,p:bool(l['evidence']!=p['evidence'] and not evidence.update([(l['evidence'],p['evidence'])])))
   neg={x['case']for x in es if x['state']=='negative'};unk={x['case']for x in es if x['state']=='unknown'}
   fc={Pm[id]['case']for id in r['falseCertainty']}
   out.append({'phase':phase,'match':mode,'language':language,'families':{k:{v:n[v]for v in ('tp','fp','fn')}for k,n in sorted(byfamily.items())},'wrongRoleUniquePairs':[{'expectedRole':a,'predictedRole':b,'count':v}for (a,b),v in sorted(role.items())],'wrongLocationUniquePairs':dict(location),'evidenceTaxonomyPairs':[{'expectedEvidence':a,'predictedEvidence':b,'count':v}for (a,b),v in sorted(evidence.items())],'falseDefiniteNegativeCases':len(fc&neg),'falseDefiniteUnknownCases':len(fc&unk),'unknownPurposePairs':r['context'].get('unknown',0),'unanchoredExtra':sum(x['countAsExtra']for x in I if x['case'] in {i['case']for i in es}),'eligibleUnavailable':r['unavailable'],'noDiagnosticCredit':True,'scope':'synthetic source-first, Go counts coverage only if no native adapter'})
 return out
def main():
 p=argparse.ArgumentParser();p.add_argument('--public',type=P,required=True);p.add_argument('--labels',type=P,required=True)
 for phase in ('baseline','first','post'):
  p.add_argument('--'+phase,type=P,required=phase!='post');p.add_argument('--'+phase+'-sha',required=phase!='post')
 p.add_argument('--output',type=P,required=True);a=p.parse_args()
 predictions={k:read_lock(getattr(a,k),getattr(a,k+'_sha'))for k in ('baseline','first','post')if getattr(a,k)}
 public=a.public.read_bytes();labels=a.labels.read_bytes();seal=sealed(public,labels,PUBLIC_SHA,LABEL_SHA)
 plan=json.loads(public);labels=json.loads(labels)
 rows=[r for phase,x in predictions.items()for r in collect(plan,labels,x,phase)]
 meta={'version':1,'seal':seal,'predictionDigests':{k:getattr(a,k+'_sha')for k in predictions},'rows':rows,'privateAnswersExported':False,'humanReview':'pending'}
 a.output.write_text(json.dumps(meta,sort_keys=True,separators=(',',':'))+'\n')
 print(json.dumps({'rows':len(rows),'sha256':SHA(a.output.read_bytes())}))
if __name__=='__main__':main()
