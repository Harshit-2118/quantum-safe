"""Independent V3 strict receipt arithmetic, no scorer or scanner imports.
Reads only explicitly supplied sanitized JSONL rows. No matching credit for text.
"""
import argparse,collections,copy,json,math,sys,re,pathlib,hashlib
HEX=re.compile(r'^[a-f0-9]{64}$')
FIELDS=('operation','provider','family','evidenceTier')
PHASES=('base','final')
def load(path):
 def unique(pairs):
  d={}
  for k,v in pairs:
   if k in d:raise ValueError('duplicate key')
   d[k]=v
  return d
 return [json.loads(line,object_pairs_hook=unique,parse_constant=lambda _:(_ for _ in ()).throw(ValueError('nonfinite'))) for line in pathlib.Path(path).read_text().splitlines() if line.strip()]
def index(rows,key='id'):
 d={}
 for r in rows:
  id=r[key]
  if not isinstance(id,str) or not id or id in d:raise ValueError('duplicate or empty identity')
  d[id]=r
 return d
def match(l,p):
 same=l['file']==p['file'] and all(l[k]==p[k] for k in FIELDS)
 if p.get('locationKind')=='point':return same and p['start'] is not None and p['start']==l['start']
 return same and (l['start'],l['end'])==(p['start'],p['end'])
def rowcheck(r,files,prediction):
 f=files[r['file']]
 if any(r.get(k,f[k])!=f[k] for k in ('sha256','repo','language') if k in f):raise ValueError('stale row identity')
 if r.get('locationKind','span') not in ('span','point') or (not prediction and r.get('locationKind')=='point'):raise ValueError('invalid location mode')
 s,e,a,b=(r[k] for k in ('start','end','anchorStart','anchorEnd'))
 if prediction and r.get('locationKind')=='point':
  if not ((s is None and e is None) or type(s)is int and type(e)is int and 0<=s==e<f['length']):raise ValueError('invalid point')
  if not ((a is None and b is None) or type(a)is int and type(b)is int and 0<=a==b<f['length']):raise ValueError('invalid anchor point')
 elif any(type(v)is not int for v in (s,e,a,b)) or not 0<=s<=a<b<=e<=f['length'] or s==e:raise ValueError('invalid span')
 if r['inclusion'] not in ('eligible','unknown','excluded','disputed'):raise ValueError('bad inclusion')
 if r['inclusion']=='eligible':
  if any(not isinstance(r[k],str) or not r[k] for k in FIELDS):raise ValueError('invalid fact')
  if not prediction and any(r[k].lower() in ('unknown','unavailable','disputed','not-applicable','n/a','ambiguous','excluded','unsupported','none') for k in FIELDS):raise ValueError('eligible ambiguous reference')
  if r['evidenceTier'] in ('text','textual','text-only','name-only','reference','declaration-only'):raise ValueError('text/name-only eligibility')
  if (f.get('path','').endswith('.d.ts') or r['evidenceTier']=='declaration') and (r['evidenceTier']!='declaration' or r.get('role')!='declaration' or r.get('reachability') in ('reachable','definite')):raise ValueError('contradictory declaration')
def counts(tp,fp,fn):
 return {'tp':tp,'fp':fp,'fn':fn,'eligible':tp+fn,'precision':tp/(tp+fp) if tp+fp else None,'recall':tp/(tp+fn) if tp+fn else None,'f1':2*tp/(2*tp+fp+fn) if 2*tp+fp+fn else None}
def check(files,labels,predictions,pairs):
 fs=index(files); ls=index(labels)
 if not fs:raise ValueError('empty file manifest')
 seen_paths=set()
 for f in fs.values():
  if 'path' in f:
   pair=(f['repo'],f['path'])
   if pair in seen_paths or any(x.startswith('/') or '\\' in x or any(p in ('','.','..') for p in x.split('/')) for x in pair):raise ValueError('invalid file path')
   seen_paths.add(pair)
  if f['split'] not in ('repair','replication') or type(f['length'])is not int or f['length']<0 or not HEX.fullmatch(f['sha256']):raise ValueError('invalid file manifest')
  if any(f[p] not in ('parsed','partial','unsupported','unavailable','rejected') for p in PHASES):raise ValueError('invalid coverage')
 if set(f['split'] for f in fs.values())!= {'repair','replication'}:raise ValueError('empty cohort')
 primary=set()
 for v in ls.values():
  rowcheck(v,fs,False)
  if v['inclusion']=='eligible':
   identity=tuple(v[k] for k in ('file','start','end',*FIELDS))
   if identity in primary:raise ValueError('duplicate reference primary identity')
   primary.add(identity)
 # Prediction rows include phase alongside canonical observation fields.
 byphase={ph:index([p for p in predictions if p['phase']==ph]) for ph in PHASES}
 if sum(len(x) for x in byphase.values())!=len(predictions):raise ValueError('unknown prediction phase')
 for ph,ps in byphase.items():
  if set(ps)&set(ls):raise ValueError('label/prediction overlap')
  for v in ps.values():
   rowcheck(v,fs,True)
   if v['inclusion']=='eligible' and fs[v['file']][ph] not in ('parsed','partial'):raise ValueError('prediction from unavailable source')
 eligible={k for k,v in ls.items() if v['inclusion']=='eligible'}
 for fid,f in fs.items():
  if not any(l['file']==fid for l in ls.values()) and not f.get('zeroEligibleReason'):raise ValueError('missing zero-file reason')
 if not eligible:raise ValueError('empty eligible manifest')
 result={}; bysplit={}; byfile={}
 for ph in PHASES:
  ps=byphase[ph]; predEligible={k for k,v in ps.items() if v['inclusion']=='eligible'}
  seenL=set();seenP=set();missL=[];missP=[];tot=[0,0,0];split=collections.defaultdict(lambda:[0,0,0]);fileslice=collections.defaultdict(lambda:[0,0,0])
  for r in (x for x in pairs if x['phase']==ph):
   fid,l,p=r['file'],r['label'],r['prediction']
   if fid not in fs or (l is None and p is None):raise ValueError('invalid pair')
   if l is not None:
    if l not in eligible or l in seenL or ls[l]['file']!=fid:raise ValueError('ineligible, reused or cross-file label')
    seenL.add(l)
   if p is not None:
    if p not in predEligible or p in seenP or ps[p]['file']!=fid:raise ValueError('ineligible, reused or cross-file prediction')
    seenP.add(p)
   if l is not None and p is not None:
    if not match(ls[l],ps[p]):raise ValueError('forged strict pair')
    bucket=0
   elif p is not None:bucket=1;missP.append(p)
   else:bucket=2;missL.append(l)
   tot[bucket]+=1;split[fs[fid]['split']][bucket]+=1;fileslice[fid][bucket]+=1
  if seenL!=eligible or seenP!=predEligible:raise ValueError('missing unmatched endpoint')
  # Equality relation under strict spans is transitive for normal rows.
  # For point rows, permit only the predeclared exact start accommodation.
  # Verify maximality independently by augmenting paths on the full eligible graph.
  adjacency={l:[p for p in sorted(predEligible) if match(ls[l],ps[p])] for l in sorted(eligible)}
  mapping={}
  def augment(l,seen):
   for p in adjacency[l]:
    if p in seen:continue
    seen.add(p)
    if p not in mapping or augment(mapping[p],seen):
     mapping[p]=l;return True
   return False
  for label in sorted(eligible):augment(label,set())
  if len(mapping)!=tot[0]:raise ValueError('nonmaximum strict matches')
  result[ph]=counts(*tot)
  bysplit[ph]={s:counts(*split[s]) for s in ('repair','replication')}
  byfile[ph]={f:counts(*fileslice[f]) for f in sorted(fs)}
 if any(x['phase'] not in PHASES for x in pairs):raise ValueError('unknown pair phase')
 return {'version':1,'strict':result,'splits':bysplit,'files':byfile,'independent':True}
def verify_claim(result,claim,phase,inputs=None):
 if claim.get('phase')!=phase or claim.get('schemaVersion')!=1 or claim.get('primary')!='strict':raise ValueError('bad declared score metadata')
 def rates(x,y):
  for k,v in x.items():
   w=y.get(k)
   if type(v)is int:
    if type(w)is not int or w!=v:raise ValueError('claimed integer arithmetic differs')
   elif v is None:
    if w is not None:raise ValueError('undefined rate differs')
   elif type(w) not in (int,float) or not math.isfinite(w) or abs(v-w)>1e-12:raise ValueError('claimed fractional arithmetic differs')
 rates(result['strict'][phase],claim['strict'])
 if inputs is not None:
  files,labels,predictions,_=inputs
  def sha_rows(rows):
   data=json.dumps(sorted(rows,key=lambda r:r['id']),sort_keys=True,separators=(',',':'),ensure_ascii=True,allow_nan=False).encode()
   return hashlib.sha256(data).hexdigest()
  d=claim['semanticInputSha256'];pr=[r for r in predictions if r['phase']==phase]
  # A phase envelope may be added by the ledger after independent scoring.
  if d['manifest']!=sha_rows(files) or d['labels']!=sha_rows(labels) or d['predictions'] not in {sha_rows(pr),sha_rows([{k:v for k,v in r.items() if k!='phase'} for r in pr])}:raise ValueError('claimed input digest differs')
 for split,val in result['splits'][phase].items():
  if split in claim['slices']['split']:rates(val,claim['slices']['split'][split])
  elif val['tp'] or val['fp'] or val['fn']:raise ValueError('claimed slice absent')
 return True
def selftest():
 files=[{'id':'f1','split':'repair','length':40,'sha256':'a'*64,'base':'parsed','final':'parsed'},{'id':'f2','split':'replication','length':40,'sha256':'b'*64,'base':'unavailable','final':'parsed'}]
 fact={'start':1,'end':9,'anchorStart':2,'anchorEnd':4,'operation':'digest','family':'SHA-256','provider':'stdlib','evidenceTier':'bound-call','inclusion':'eligible'}
 labels=[fact|{'id':'l1','file':'f1'},fact|{'id':'l2','file':'f2'}]
 preds=[fact|{'id':'p1','file':'f1','phase':ph} for ph in PHASES]+[fact|{'id':'p2','file':'f2','phase':'final'}]
 pairs=[{'file':'f1','label':'l1','prediction':'p1','phase':ph} for ph in PHASES]+[{'file':'f2','label':'l2','prediction':None,'phase':'base'},{'file':'f2','label':'l2','prediction':'p2','phase':'final'}]
 def reject(f=files,l=labels,p=preds,r=pairs):
  try:check(f,l,p,r);return False
  except (ValueError,KeyError,TypeError):return True
 tests={'paired-counts':check(files,labels,preds,pairs)['strict']['base']['fn']==1 and check(files,labels,preds,pairs)['strict']['final']['tp']==2,
 'duplicate-label':reject(l=labels+[labels[0]]),
 'duplicate-primary-identity':reject(l=labels+[labels[0]|{'id':'other'}]),
 'duplicate-match':reject(r=pairs+[pairs[0]]),
 'cross-file':reject(r=[pairs[0]|{'file':'f2'}]+pairs[1:]),
 'forged-attribute':reject(p=[preds[0]|{'family':'SHA-512'}]+preds[1:]),
 'forged-location':reject(p=[preds[0]|{'end':10}]+preds[1:]),
 'invalid-range':reject(l=[labels[0]|{'end':41}]+labels[1:]),
 'nonfinite':reject(l=[labels[0]|{'start':math.nan}]+labels[1:]),
 'missing-miss':reject(r=pairs[:-2]+pairs[-1:]),
 'unavailable-false-positive':reject(p=preds+[fact|{'id':'bad','file':'f2','phase':'base'}]),
 'nonmaximum-match':reject(r=[pairs[0]|{'prediction':None},{'file':'f1','label':None,'prediction':'p1','phase':'base'}]+pairs[1:]),
 'fake-empty-cohort':reject(f=[files[0]],l=labels[:1],p=preds[:2],r=pairs[:2])}
 result=check(files,labels,preds,pairs)
 claim={'schemaVersion':1,'phase':'base','primary':'strict','strict':result['strict']['base'],'slices':{'split':result['splits']['base']}}
 tests['correct-claimed-arithmetic']=verify_claim(result,claim,'base')
 def sh(rows):return hashlib.sha256(json.dumps(sorted(rows,key=lambda r:r['id']),sort_keys=True,separators=(',',':'),ensure_ascii=True,allow_nan=False).encode()).hexdigest()
 claim['semanticInputSha256']={'manifest':sh(files),'labels':sh(labels),'predictions':sh([r for r in preds if r['phase']=='base'])}
 tests['input-digest']=verify_claim(result,claim,'base',(files,labels,preds,pairs))
 try:verify_claim(result,claim|{'semanticInputSha256':claim['semanticInputSha256']|{'labels':'c'*64}},'base',(files,labels,preds,pairs));tests['stale-input-digest']=False
 except ValueError:tests['stale-input-digest']=True
 try:verify_claim(result,claim|{'strict':claim['strict']|{'tp':9}},'base');tests['forged-claimed-arithmetic']=False
 except ValueError:tests['forged-claimed-arithmetic']=True
 print(json.dumps({'version':1,'tests':{k:'pass' if v else 'fail' for k,v in tests.items()}}));return int(not all(tests.values()))
def main():
 ap=argparse.ArgumentParser();ap.add_argument('--files');ap.add_argument('--labels');ap.add_argument('--predictions');ap.add_argument('--pairs');ap.add_argument('--expected-base');ap.add_argument('--expected-final');ap.add_argument('--selftest',action='store_true');a=ap.parse_args()
 if a.selftest:return selftest()
 try:
  inputs=tuple(map(load,(a.files,a.labels,a.predictions,a.pairs)));result=check(*inputs)
  for ph in PHASES:
   claim=getattr(a,'expected_'+ph)
   if claim:verify_claim(result,json.loads(pathlib.Path(claim).read_text(),parse_constant=lambda _:(_ for _ in ()).throw(ValueError('nonfinite'))),ph,inputs)
  print(json.dumps(result,sort_keys=True,allow_nan=False))
 except (ValueError,KeyError,TypeError,OSError) as e:
  print(json.dumps({'error':str(e)}),file=sys.stderr);return 1
 return 0
if __name__=='__main__':sys.exit(main())
