"""Validate fresh public challenge novelty and native Node ownership roster.
Source-only public fixture scan; no access to private expected labels.
"""
import argparse,collections,hashlib,json,pathlib,re,sys
P=pathlib.Path;H=lambda b:hashlib.sha256(b).hexdigest()
p=argparse.ArgumentParser(description=__doc__);p.add_argument('--checkout',type=P,required=True);p.add_argument('--plan',type=P,required=True);p.add_argument('--predictions',type=P,required=True);p.add_argument('--predictions-sha256',required=True);p.add_argument('--approved-index',type=P,required=True);a=p.parse_args()
def need(x,msg):
 if not x:raise ValueError(msg)
def load(path):return json.loads(path.read_bytes())
public=a.plan.read_bytes();plan=load(a.plan);predbytes=a.predictions.read_bytes();pred=load(a.predictions)
need(H(public)=='1757cf38bee350918c7658ace4c035cdd9168ccbdb43cc44f713ae6ef22e5e53' and H(predbytes)==a.predictions_sha256,'sealed digest')
need(pred['publicPlanSha256']==H(public) and pred['answersAccessed'] is False and pred['scoring']=='not-run','prediction identity')
cases=plan['cases'];by={r['id']:r for r in pred['results']};need(len(cases)==len(by)==len(pred['results'])==240,'roster')
def shape(s):return re.sub(r'\s+','',re.sub(r'(?s)/\*.*?\*/|//[^\n]*|#[^\n]*',' ',s))
exact=set();norm=set();known=0
def add(s):
 if isinstance(s,str) and s and len(s)<=1024*1024:exact.add(H(s.encode()));norm.add(H(shape(s).encode()))
def walk(o):
 if isinstance(o,list):
  for v in o:walk(v)
 elif isinstance(o,dict):
  for k,v in o.items():
   if k in ('source','code','text','content','input','before','after') and isinstance(v,str) and ('\n' in v or ';' in v):add(v)
   elif isinstance(v,(list,dict)) and k not in ('labels','privateLabels','label','answers','expectations','expected','oracle'):walk(v)
root=a.checkout.resolve()
paths=[root/'scripts/xxl-challenge/challenge-public.json']+list((root/'scripts').glob('*plan.json'))+list((root/'scripts/fixtures').glob('*.json'))
for q in paths:
 if any(s in q.name.casefold() for s in ('label','rubric','receipt','holdout','freeze','reservation')):continue
 walk(load(q));known+=1
idx=a.approved_index.read_bytes();need(H(idx)=='143a612a77bafe3a8ce593bb6390947e8dfbb22baedbdf93dd1c6d4233216a4a','approved index digest')
index=json.loads(idx)
for r in index['rows']:
 q=root/r['path'];need(q.is_relative_to(root) and q.resolve()==q,'source path')
 raw=q.read_bytes();need(H(raw)==r['sha256'],'approved source digest');add(raw.decode())
js=[c for c in cases if c['language']=='javascript'];novel=[];parser_cases=[]
for c in js:
 r=by[c['id']];fs=c['files'];need(r['language']=='javascript' and r['sourceDigest']==H(json.dumps([[n,f['sha256']] for n,f in enumerate(fs,1)],separators=(',',':')).encode()),'source identity')
 need(len(r['files'])==len(fs) and all(f['sha256']==H(f['source'].encode())==rr['sha256'] for f,rr in zip(fs,r['files'])),'file roster')
 if all(f['sha256'] not in exact and H(shape(f['source']).encode()) not in norm for f in fs):novel.append(c['id'])
 if r['capabilities'].get('nativeNodeParser') and all(rr['parserParsed'] for rr in r['files']):parser_cases.append(c['id'])
all_novel=len(set(novel)&set(parser_cases))
ok=len(js)==48 and all_novel>=40 and len(set(c['id'] for c in js))==48
print(json.dumps({'version':1,'suite':'closure-challenge-receipt','planSha256':H(public),'predictionsSha256':H(predbytes),'publicSourcePlanFilesChecked':known,'priorPublicUniqueDigests':len(exact),'approvedSourceAliases':len(index['rows']),'results':[{'id':'02-20','state':'pass' if ok else 'fail','expected':'at least 40 source-first byte-novel and whitespace/comment-normalized-novel native Node ownership cases','observed':f'{all_novel}/{len(js)} novel actual native parser cases; {len(parser_cases)} native parsed and {len(novel)} novel'}]},separators=(',',':')))
sys.exit(0 if ok else 1)
