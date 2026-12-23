"""Additive source-first full-file endpoint; frozen v1/v2 scores remain separate.
Consumes the sealed reviewed annotation and sanitized actual native receipt only.
No target execution, import, source code or project paths are needed.
"""
from collections import Counter,defaultdict,deque
from pathlib import Path
import argparse,hashlib,json,runpy,sys
R=Path(__file__).resolve().parent
OLD=runpy.run_path(str(R/'field-evaluation.py')); JS=runpy.run_path(str(R/'closure-evaluation.py')); TAX=runpy.run_path(str(R/'precision-js-taxonomy.py'))

def sha(b):return hashlib.sha256(b).hexdigest()
def unique(rows,key):
 d={}
 for r in rows:
  k=r[key]
  if k in d:raise ValueError('duplicate '+key)
  d[k]=r
 return d

def metrics(tp,fp,fn):
 p=tp/(tp+fp) if tp+fp else None;r=tp/(tp+fn) if tp+fn else None
 return {'tp':tp,'fp':fp,'fn':fn,'precision':p,'recall':r,'f1':2*p*r/(p+r) if p is not None and r is not None and p+r else 0.0 if p is not None and r is not None else None}

def alias_role(role,provider):
 # Source-first explicit taxonomy aliases in sealed extended rubric; raw source
 # and analyzer roles are retained separately. No runtime invocation inference.
 aliases={'hash':'digest','one-shot-digest':'digest','algorithm-constructor':'digest','digest-configuration':'digest','initialize-hash':'digest','create-hash':'digest','generate':'key-generation','derive':'key-derivation','encrypt-into':'encryption','decrypt-into':'decryption','encrypt':'encryption','decrypt':'decryption','sign':'signing','verify':'verification','initialize-sign':'signature-configuration','initialize-verify':'verification-configuration','mac-initialize':'mac','constructor':'aead-configuration' if provider=='cryptography.aead' else 'constructor','symmetric-key-generation':'key-generation' if provider=='cryptography.aead' else 'symmetric-key-generation'}
 return aliases.get(role,role)

def alias_provider(p):return {'crypto':'node:crypto','webcrypto':'webcrypto.subtle','WebCrypto':'webcrypto.subtle','node.crypto':'node:crypto'}.get(p,p)
def alias_family(f):return JS['canonical_family'](f) if isinstance(f,str) else 'unknown'

def label_unit(v):
 p=alias_provider(v.get('expectedProvider',v['provider'])); return {**v,'provider':p,'family':alias_family(v.get('expectedFamily',v['family'])),'role':alias_role(v.get('expectedRole',v['role']),p),'line':v['startLine'],'column':v['startColumn']}

def prediction(f,r,display=False):
 v=(OLD['observed_unit'] if f['language']=='python' else JS['js_prediction'])(f,r)
 p=alias_provider(v['provider']);callee=r.get('callee') or '';role=v['role'];family=alias_family(v['family'])
 if p=='cryptography':
  if '.ciphers.aead.' in callee:p='cryptography.aead'
  elif '.primitives.hashes.' in callee:p='cryptography.hashes'
  elif '.asymmetric.rsa.' in callee:p='cryptography.rsa'
  elif '.asymmetric.x448.' in callee:p='cryptography.x448'
 if f['language']!='python':
  t=TAX['exact_projection'](r)
  if t['status']=='mapped' and t.get('exactFamily') and t.get('exactRole') and t.get('exactProvider'):
   p=alias_provider(t['exactProvider']);family=alias_family(t['exactFamily']);role=t['exactRole']
 coord={'line':r['line'],'column':r['column']} if display else r.get('sourceAnchor')
 # Never silently turn a missing analyzer anchor into a display coordinate.
 return {**v,'provider':p,'rawProvider':v['provider'],'family':family,'rawRole':v['role'],'role':alias_role(role,p),'line':coord['line'] if coord else None,'column':coord['column'] if coord else None,'display':{'line':r['line'],'column':r['column']},'algorithmStatus':r.get('algorithmStatus'),'conditional':r.get('conditional',False),'context':r.get('context','unknown')}

def key(v,relaxed=False):
 return (v['sha256'],v['line'],None if relaxed else v['column'],v['provider'],v['family'],v['role'])
def consume(expected,predictions,relaxed=False):
 buckets=defaultdict(deque)
 for v in sorted(predictions,key=lambda x:x['id']):
  if v['line'] is not None and (relaxed or v['column'] is not None):buckets[key(v,relaxed)].append(v)
 pairs=[];miss=[]
 for e in sorted(expected,key=lambda x:x['id']):
  q=buckets[key(e,relaxed)]
  if q:pairs.append({'expectedId':e['id'],'predictionId':q.popleft()['id']})
  else:miss.append(e['id'])
 hit={v['predictionId'] for v in pairs};extra=[v['id'] for v in predictions if v['id'] not in hit]
 return {**metrics(len(pairs),len(extra),len(miss)),'matches':pairs,'missed':miss,'extra':sorted(extra)}

def measure(ledger,native,index=None):
 entries=ledger['entries'];labels=unique(ledger['labels'],'id');files=unique(native['files'],'sha256');known={v['sha256'] for v in entries}
 if known!=set(files):raise ValueError('source membership mismatch')
 # Exact canonical labels; identical source bytes counted once. Duplicate
 # coordinates at different semantic roles are retained, duplicate identical
 # labels across duplicate aliases must agree on disposition.
 dedup={};duplicate_ids=[]
 for raw in labels.values():
  v=label_unit(raw)
  if v['sha256'] not in known:raise ValueError('unreviewed digest')
  if not all(type(v[k]) is int and v[k]>0 for k in ('startLine','startColumn','endLine','endColumn')) or (v['endLine'],v['endColumn'])<(v['startLine'],v['startColumn']):raise ValueError('invalid span')
  sig=(*key(v),v["endLine"],v["endColumn"])
  if sig in dedup:
   prior=dedup[sig]
   if (prior['scope'],prior['state'])!=(v['scope'],v['state']):raise ValueError('duplicate disposition disagreement')
   duplicate_ids.append(v['id']);continue
  dedup[sig]=v
 all_labels=list(dedup.values());eligible=[v for v in all_labels if v['scope']=='eligible-supported'];parsed=[v for v in eligible if files[v['sha256']]['status']=='parsed'];unavailable=[v['id'] for v in eligible if files[v['sha256']]['status']!='parsed']
 noneligible=defaultdict(list)
 for v in all_labels:
  if v['scope'] in ('outside-contract','unknown'):noneligible[key(v)].append(v)
 accepted={key(e) for e in parsed};scoped=[];unscored=[];all_bound=[]
 for f in files.values():
  for r in f['rows']:
   if r['evidence']!='bound':continue
   v=prediction(f,r);all_bound.append(v)
   if f['status']!='parsed':unscored.append({'id':v['id'],'reason':'parser-unavailable'});continue
   candidates=noneligible.get(key(v),[]);a=candidates[0] if len(candidates)==1 else None;eligible_here=key(v) in accepted
   if a and not eligible_here and (a['scope']=='outside-contract' or a['scope']=='unknown' and (v['conditional'] or v['algorithmStatus'] in ('unresolved-key-type','unknown'))):unscored.append({'id':v['id'],'labelId':a['id'],'reason':'exact-compatible-source-reviewed-'+a['scope']});continue
   scoped.append(v)
 exact=consume(parsed,scoped);display=consume(parsed,[{**v,**v['display']} for v in scoped]);relaxed=consume(parsed,scoped,True)
 m_e={v['expectedId'] for v in exact['matches']};m_p={v['predictionId'] for v in exact['matches']};slices={}
 def lang(v):return next((e['language'] for e in entries if e['sha256']==v['sha256']),files[v['sha256']]['language'])
 groups=[('language',lang),('file',lambda v:v['sha256']),('family',lambda v:v['family'])]
 if index is not None:
  project_by_source={}
  for e in index['rows']:
   group='project-'+sha(e['repo'].encode())[:16];prior=project_by_source.setdefault(e['sha256'],group)
   if prior!=group:raise ValueError('duplicate source has conflicting project groups')
  if set(project_by_source)!=known:raise ValueError('project coverage mismatch')
  groups.append(('project',lambda v:project_by_source[v['sha256']]))
 for dimension,group in groups:
  tables={}
  for k in sorted({group(v) for v in all_labels+scoped}):
   le=[v for v in parsed if group(v)==k];lp=[v for v in scoped if group(v)==k];lu=[v for v in eligible if group(v)==k and v['id'] in unavailable];n=sum(group(v)==k for v in all_labels);tp=sum(v['id'] in m_e for v in le)
   tables[k]={**metrics(tp,sum(v['id'] not in m_p for v in lp),len(le)-tp),'labels':n,'eligible':len(le)+len(lu),'parsedEligible':len(le),'unavailable':len(lu),'coverage':len(le)/(len(le)+len(lu)) if le or lu else None}
  slices[dimension]=tables
 return {'version':3,'sourceLabelDisposition':dict(Counter(v['scope'] for v in all_labels)),'labelCount':len(all_labels),'duplicateLabelIds':duplicate_ids,'uniqueSources':len(known),'parserStatus':dict(Counter(v['status'] for v in files.values())),'eligible':len(eligible),'parsedEligible':len(parsed),'unavailableLabelIds':unavailable,'anchorExact':exact,'displayExact':display,'anchorRelaxedFamilyRoleLine':relaxed,'boundPredictionCount':len(all_bound),'unscoredBound':unscored,'perSlice':slices,'purpose':{'measurement':'unavailable: source-context labels sealed separately and full purpose not asserted by bound scanner output','precision':None,'recall':None,'f1':None},'humanReview':'pending'}

def main():
 p=argparse.ArgumentParser();p.add_argument('--ledger',required=True,type=Path);p.add_argument('--ledger-sha256',required=True);p.add_argument('--native',required=True,type=Path);p.add_argument('--index',type=Path);args=p.parse_args();b=args.ledger.read_bytes();
 if sha(b)!=args.ledger_sha256:raise ValueError('source ledger digest')
 n=args.native.read_bytes();ledger=json.loads(b);index=None
 if args.index:
  ib=args.index.read_bytes()
  if sha(ib)!=ledger.get('sourceIndexSha256'):raise ValueError('source index digest')
  index=json.loads(ib)
 out=measure(ledger,json.loads(n),index);out.update({'ledgerSha256':sha(b),'nativeSha256':sha(n)})
 print(json.dumps(out,sort_keys=True,ensure_ascii=False));return 2 if out['unavailableLabelIds'] else 0
if __name__=='__main__':sys.exit(main())
