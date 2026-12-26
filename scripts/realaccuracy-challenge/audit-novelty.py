"""Compare only admitted development source and publicly supplied authored plans.
No predictions/answers, private labels, or external holdout paths accepted."""
import argparse,pathlib,hashlib,json,collections,re
P=pathlib.Path
H=lambda b:hashlib.sha256(b).hexdigest()
TOKEN=re.compile(r'''(?:'(?:\\.|[^'\\])*'|"(?:\\.|[^"\\])*"|`(?:\\.|[^`\\])*`)|(?://[^\r\n]*|/\*[\s\S]*?\*/|\#[^\r\n]*)|(?:[A-Za-z_$][\w$]*|\d+(?:\.\d+)?|[^\s])''')
def lexical(src):
 return tuple(x.group(0) for x in TOKEN.finditer(src) if not x.group(0).startswith(('//','/*','#')))
def grams(t):return set(tuple(t[i:i+5]) for i in range(len(t)-4))
def index_known(scoped,index):
 files=[]
 ref=json.loads(index.read_bytes())
 for r in ref['rows']:
  p=scoped/r['path'];data=p.read_bytes()
  assert H(data)==r['sha256']
  files.append((r['id'],data.decode('utf8')))
 # Only these specifically named, exposed plans; no discover/search of reserved paths.
 names=('closure-challenge/challenge-public.json','xxl-challenge/challenge-public.json','fieldproof-challenge/challenge-public-v3.json','field-challenge-plan.json','field-closure-js-plan.json','fieldproof-js-authority-plan.json','fieldproof-js-flow-plan.json','fieldproof-package-authority-plan.json','fieldproof-webcrypto-plan.json','pq-challenge-plan.json','precision-challenge-plan.json','precision-js-plan.json','projectroots-challenge-plan.json','review-desk-challenge-plan.json','review-pair-challenge-plan.json','depth-framework-js-plan.json','depth-m2-js-behavior-plan.json','depth-random-plan.json','explanation-challenge-plan.json')
 plan_count=0
 def walk(obj,name):
  if isinstance(obj,dict):
   local_id=obj.get('id',name)
   for k,v in obj.items():
    if k in ('source','code') and isinstance(v,str) and '\n' in v:files.append((str(local_id),v))
    elif k=='files' and isinstance(v,dict):
     for file,src in v.items():
      if isinstance(src,str):files.append((str(local_id),src))
      else:walk(src,local_id)
    elif isinstance(v,(dict,list)):walk(v,local_id)
  elif isinstance(obj,list):
   for v in obj:walk(v,name)
 for fn in names:
  p=scoped/'scripts'/fn
  if p.is_file():
   plan_count+=1;walk(json.loads(p.read_bytes()),fn)
 return files,plan_count
def main():
 p=argparse.ArgumentParser();p.add_argument('--checkout',type=P,required=True);p.add_argument('--reference-index',type=P,required=True);p.add_argument('--output',type=P,required=True);a=p.parse_args()
 plan=json.loads(P(__file__).resolve().with_name('plan.json').read_bytes())
 known,count=index_known(a.checkout.resolve(),a.reference_index.resolve())
 knownexact={H(s.encode()) for _,s in known};knownlex={H(json.dumps(lexical(s)).encode()) for _,s in known}
 novel=[];for_compare=[]
 for c in plan['cases']:
  for i,f in enumerate(c['files'],1):
   parsed=lexical(f['source']);novel.append((c['id'],i,f['sha256'],H(json.dumps(parsed).encode())))
   if len(parsed)>=20:for_compare.append((c['id'],i,grams(parsed),len(parsed)))
 near=[]
 for i,(cid,fid,ng,nl) in enumerate(for_compare):
  for oid,ofid,og,ol in for_compare[i+1:]:
   if oid==cid or not ng or not og:continue
   if min(nl,ol)/max(nl,ol)<.9:continue
   sim=len(ng&og)/len(ng|og)
   if sim>=.9:near.append({'caseA':cid,'fileA':fid,'caseB':oid,'fileB':ofid,'token5gramJaccard':sim})
 # Compare exact and comment/whitespace normalized fingerprints to all known;
 # lexical 5gram near similarity is an exploratory within-new-suite diagnostic,
 # not a proof that every real semantic family is novel.
 ex=[(c,i) for c,i,h,t in novel if h in knownexact]
 lex=[(c,i) for c,i,h,t in novel if t in knownlex]
 digests=collections.Counter((h,t) for c,i,h,t in novel)
 result={'knownPublicPlans':count,'knownFilePlacements':len(known),'knownUniqueFileBytes':len(knownexact),'newFilePlacements':len(novel),'newCaseSets':len(plan['cases']),'newUniqueFileBytes':len({h for c,i,h,t in novel}),'exactKnownOverlap':ex,'commentWhitespaceKnownOverlap':lex,'newToken5GramNearPairs':near,'newDuplicateFileFingerprintGroups':sum(n>1 for n in digests.values()),'limitations':'Conservative lexical tokenizer; no clone proof. Paired scaffolds retained in coverage; no independent-project claim.'}
 a.output.write_text(json.dumps(result,sort_keys=True,separators=(',',':'))+'\n')
 print(json.dumps({k:v for k,v in result.items() if k!='newToken5GramNearPairs'}|{'newToken5GramNearPairCount':len(near)}))
 raise SystemExit(0 if not ex and not lex else 2)
if __name__=='__main__':main()
