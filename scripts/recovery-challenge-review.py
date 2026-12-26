"""Read only sealed data and predictions; does not supply expectations to scanner."""
import json,pathlib,hashlib,re,sys
root=pathlib.Path(__file__).parent
plan=json.loads((root/'recovery-challenge-plan.json').read_bytes())
assert hashlib.sha256(plan['manifest'].encode()).hexdigest()==plan['manifestSha256']
cases=json.loads(plan['manifest'])
assert set(plan['sources'])=={c['path'] for c in cases}
for c in cases:
 assert hashlib.sha256(plan['sources'][c['path']].encode()).hexdigest()==c['sha256']
def normalize_family(x):
 return re.sub(r'[^a-z0-9]','',x.lower().removesuffix(' API').removesuffix(' api'))
def family_equiv(x,y):
 if normalize_family(x)==normalize_family(y):return True
 # Common source-only structural categories; separately flag normalization.
 if y=='constant-time-comparison':return normalize_family(x) in {'constanttimecompare','constanttimecomparison','timingsafeequal','constanttime'}
 if y=='CSPRNG':return normalize_family(x) in {'csprng','cryptographicrandomness','securerandom','randomness','random'}
 if y=='TLS':return normalize_family(x) in {'tls','tlsconfiguration','tlspolicy','ssl'}
 if y=='Signature API':return normalize_family(x) in {'signature','signatureapi','signing'}
 return False
def op_equiv(x,y):
 if x==y:return True
 groups=[{'kdf','key-derivation','derivation'},{'comparison','constant-time-comparison','constant-time-compare'},{'randomness','random','random-generation','randomness-generation'},{'digest','hash','digest-configuration'},{'mac','hmac','mac-configuration','mac-signing'},{'tls-policy','configuration','tls-configuration'},{'verification','verification-configuration','signature-verification'},{'signing','signature-configuration','signature'},{'key-generation','mac-key-generation'}]
 return any(x in g and y in g for g in groups)
def provider_equiv(x,y):
 if x==y or x.startswith(y+'.'):return True
 return y=='node:crypto' and x=='crypto' or y=='webcrypto' and x in ('node:crypto.webcrypto','node:crypto','crypto.webcrypto') or y=='OpenSSL' and x.lower().startswith('openssl')
def is_generic(p):
 val=normalize_family(p.get('family','unknown'))
 return val in ('unknown','signature','signatureapi','kdf','hash','digest','hmac','mac','jwt','tls','tlsconfiguration','webcrypto','cryptography','unresolved') or not val
def same_site(p,t):
 return p.get('start')==t['start'] or isinstance(p.get('anchorStart'),int) and t['start']<=p['anchorStart']<t['end']
def run(receipt,phase):
 if 'predictions' in receipt:
  files={x['id']:x for x in receipt['files']}
  by={c['id']:[p for p in receipt['predictions'] if p['file']==c['id'] and p['evidenceTier']!='text'] for c in cases}
 else:
  files={pathlib.Path(x['path']).name.split('.')[0]:x for x in receipt['files']}
  by={k:x['facts'] for k,x in files.items()}
 assert set(files)=={x['id'] for x in cases},(len(files),len(cases))
 rows=[]
 for c in cases:
  facts=by[c['id']]; used=set()
  for i,t in enumerate(c['targets']):
   op,fam,provider=t['expected']
   found=[(j,p) for j,p in enumerate(facts) if j not in used and same_site(p,t) and op_equiv(p.get('operation','unknown'),op) and family_equiv(p.get('family','unknown'),fam) and provider_equiv(p.get('provider','unknown'),provider)]
   if found:
    j,p=min(found,key=lambda v:(v[1].get('start')!=t['start'],v[0]));used.add(j)
    strict=p.get('start')==t['start'] and p.get('family')==fam and p.get('operation')==op and p.get('provider')==provider
    rows.append(dict(case=c['id'],site=i,language=c['language'],phase=phase,type='positive',passSemantic=True,passExact=strict,foundTier=p['evidenceTier'],status=files[c['id']]['status'],expected=t,observed={k:p.get(k) for k in ('start','end','anchorStart','anchorEnd','provider','family','operation','role','evidenceTier','origin','uncertainty')}))
   else:
    near=[p for p in facts if same_site(p,t)]
    rows.append(dict(case=c['id'],site=i,language=c['language'],phase=phase,type='positive',passSemantic=False,passExact=False,foundTier=None,status=files[c['id']]['status'],expected=t,observed=[{k:p.get(k) for k in ('start','end','anchorStart','anchorEnd','provider','family','operation','evidenceTier')} for p in near]))
  for key in ('forbid','uncertain'):
   for i,t in enumerate(c[key]):
    near=[p for p in facts if same_site(p,t)]
    bad=near if key=='forbid' else [p for p in near if not is_generic(p)]
    rows.append(dict(case=c['id'],site=i,language=c['language'],phase=phase,type=key,passSemantic=not bad,passExact=not bad,status=files[c['id']]['status'],expected=t,observed=[{k:p.get(k) for k in ('start','end','anchorStart','anchorEnd','provider','family','operation','evidenceTier','uncertainty')} for p in near]))
  # All extra observations remain visible but not scored as FP on partial positive census.
  rows.append(dict(case=c['id'],language=c['language'],phase=phase,type='coverage',status=files[c['id']]['status'],reasons=files[c['id']]['reasons'],facts=len(facts),unmatched=len(facts)-len(used)))
 return rows

def main():
 import argparse,subprocess,shutil,time
 p=argparse.ArgumentParser()
 p.add_argument('--checkout',type=pathlib.Path,required=True)
 p.add_argument('--mode',choices=['isolated','project'],required=True)
 p.add_argument('--phase',required=True)
 p.add_argument('--output-dir',type=pathlib.Path,required=True)
 p.add_argument('--legacy',action='store_true')
 args=p.parse_args()
 checkout=args.checkout.resolve(); out=args.output_dir.resolve()
 if out==checkout or checkout in out.parents:raise SystemExit('use external output directory')
 out.mkdir(parents=True,exist_ok=False)
 fixtures=out/'fixtures';fixtures.mkdir()
 files=[]; splits=[]
 for c in cases:
  # Legacy V3 admits synthetic input using dummy all-zero provenance (not a real commit).
  dest=fixtures/('expansion/authored-challenge' if args.legacy else '')/c['path']
  dest.parent.mkdir(parents=True,exist_ok=True)
  b=plan['sources'][c['path']].encode();dest.write_bytes(b)
  files.append(dict(id=c['id'],path='expansion/authored-challenge/'+c['path'],repo='synthetic/author-challenge',sha256=c['sha256'],commit='0'*40,blob=hashlib.sha1(b'blob '+str(len(b)).encode()+b'\0'+b).hexdigest(),role='declaration' if c['path'].endswith('.d.ts') else 'source',license='synthetic internal challenge'))
  splits.append(dict(id=c['id'],sha256=c['sha256'],repo='synthetic/author-challenge',split='repair'))
 output=out/'predictions.json'
 python=str(pathlib.Path(sys.executable).resolve())
 if args.legacy:
  (out/'files.json').write_text(json.dumps(files));(out/'split.json').write_text(json.dumps(splits))
  cmd=['node','--disable-warning=MODULE_TYPELESS_PACKAGE_JSON','--import','./scripts/pq-test-register.mjs','scripts/benchmark-v3-scan.mjs','--checkout',str(checkout),'--manifest',str(out/'files.json'),'--fixtures',str(fixtures),'--split-map',str(out/'split.json'),'--split','repair','--mode',args.mode,'--output',str(output),'--python',python]
 else:
  cmd=['node','scripts/recovery-inventory.mjs','--root',str(fixtures),'--python',python,'--mode',args.mode,'--output',str(output)]
  for c in cases:cmd+=['--file',c['path']]
 t=time.monotonic();proc=subprocess.run(cmd,cwd=checkout,capture_output=True,timeout=180)
 if proc.returncode not in (0,2) or not output.is_file():
  raise SystemExit('scanner failed to create a receipt: '+str(proc.returncode))
 elapsed=time.monotonic()-t
 rows=run(json.loads(output.read_bytes()),args.phase)
 with (out/'scored.jsonl').open('x') as f:
  for r in rows:f.write(json.dumps(r,sort_keys=True)+'\n')
 receipt=dict(phase=args.phase,mode=args.mode,legacy=args.legacy,scannerExit=proc.returncode,durationSeconds=round(elapsed,4),predictionSha256=hashlib.sha256(output.read_bytes()).hexdigest(),scoreSha256=hashlib.sha256((out/'scored.jsonl').read_bytes()).hexdigest())
 for typ in ('positive','forbid','uncertain'):
  rr=[r for r in rows if r['type']==typ]
  receipt[typ]=dict(total=len(rr),semantic=sum(r['passSemantic'] for r in rr),exact=sum(r['passExact'] for r in rr))
 (out/'summary.json').write_text(json.dumps(receipt,sort_keys=True)+'\n')
 print(json.dumps(receipt,sort_keys=True))
if __name__=='__main__':main()
