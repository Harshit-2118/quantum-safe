"""Independent intake assertions over the supplied local handoff and two
disposable trees. Only original trusted input tools and explicit development
source paths are read. No target execution, network, or evaluation inputs."""
import argparse, collections, hashlib, json, pathlib, runpy, subprocess, sys, tempfile
P=pathlib.Path
sha=lambda b:hashlib.sha256(b).hexdigest()
def j(p):return json.loads(p.read_bytes())
def jl(p):return [json.loads(x) for x in p.read_bytes().splitlines() if x.strip()]
def main():
 p=argparse.ArgumentParser();p.add_argument('--handoff',type=P,required=True);p.add_argument('--base',type=P,required=True);p.add_argument('--candidate',type=P,required=True);a=p.parse_args();h,b,c=(x.resolve() for x in (a.handoff,a.base,a.candidate))
 x=runpy.run_path(str(h/'tools/xxl.py'));tests={};observations={}
 x['verify']();source=x['source']();expected=x['base']['files'];tree=x['digest'](source)
 assert len(source)==981 and {k:sha(v) for k,v in source.items()}==expected and x['digest'](x['collect'](b))==tree
 with tempfile.TemporaryDirectory(prefix='qs-extract-intake-') as d:
  dest=P(d)/'fresh';x['writecopy'](source,dest);assert x['digest'](x['collect'](dest))==tree
 tests['scope-two-exact-baselines']='pass';observations['baseline']={'files':len(source),'tree':tree,'copies':2}
 files=j(h/'expansion.json');checks={}
 sums={n:d for d,n in (line.split('  ',1) for line in (h/'SHA256SUMS').read_text().splitlines())}
 for f in files:
  p=h/f['path'];l=h/f['license'];raw=p.read_bytes()
  assert sha(raw)==f['sha256']==sums[f['path']] and sha(l.read_bytes())==sums[f['license']]
  assert hashlib.sha1(f'blob {len(raw)}\0'.encode()+raw).hexdigest()==f['blob']
  checks[f['id']]=dict(sourceSha256=f['sha256'],licenseSha256=sums[f['license']],blob=f['blob'])
 assert len(checks)==31;tests['scope-31-source-licenses']='pass';observations['files']=checks
 split=j(h/'split.json')
 if isinstance(split,list):split={r['id']:r for r in split}
 # Normalize only the handoff's documented object shape, never reassign.
 if 'files' in split:
  split={r['id']:r for r in split['files']} if isinstance(split['files'],list) else split['files']
 def cohort(fid):
  v=split[fid]; return v['split'] if isinstance(v,dict) else v
 labels=jl(h/'history/detail-v3-labels.jsonl');eligible=[r for r in labels if r['inclusion']=='eligible']
 assert len(labels)==479 and len({r['id'] for r in labels})==479 and len(eligible)==315 and len({r['id'] for r in eligible})==315
 assert {r['file'] for r in labels}<=set(checks)
 s=collections.Counter(cohort(r['file']) for r in eligible);assert s=={'repair':170,'replication':145}
 tests['scope-315-frozen-labels']='pass';observations['labels']={'all':len(labels),'eligible':len(eligible),'splits':dict(s),'inclusions':dict(collections.Counter(r['inclusion'] for r in labels)),'splitSha256':sha((h/'split.json').read_bytes()),'labelSha256':sha((h/'history/detail-v3-labels.jsonl').read_bytes())}
 candidate=x['collect'](c);diff=x['delta'](candidate)
 allowed_existing={'src/lib/recovery-python.py','src/lib/recovery-javascript.mjs','src/lib/recovery-inventory.mjs','src/lib/recovery-precision.mjs','scripts/recovery-inventory.mjs','docs/source-recovery-v1.md','docs/source-precision-v2.md'}
 for row in diff:
  n=row['path'];assert row['after'] is not None
  if row['before'] is not None:assert n in allowed_existing,n
  else:assert n in {'src/lib/recovery-authority.mjs','schemas/recovery-authority-v3.schema.json'} or n.startswith(('scripts/jsproof-','scripts/test-jsproof-','docs/jsproof-','tests/xxl/jsproof-')),n
 tests['scope-narrow-change-allowlist']='pass'
 observations['candidate']={'tree':x['digest'](candidate),'files':len(candidate),'changes':diff}
 protected=['scripts/benchmark-v3-score.py','scripts/benchmark-v3-scan.mjs','scripts/benchmark-recovery-evaluate.py','scripts/benchmark-recovery-scan.mjs','scripts/benchmark-precision-project.mjs','scripts/run-release-gates.py','scripts/run-depth-gates.py','schemas/recovery-source-v1.schema.json','schemas/recovery-precision-v2.schema.json','scripts/precision-recovery-xxl-challenge-plan.json','scripts/precision-challenge-plan.json','scripts/extraction-challenge-plan.json','scripts/extraction-evaluate.py','scripts/extraction-replay.py','scripts/extraction-challenge-runner.py']
 for n in protected:assert candidate[n]==source[n],n
 tests['scope-protected-bytes']='pass';observations['protected']={n:sha(source[n]) for n in protected}
 print(json.dumps({'tests':tests,'observations':observations},sort_keys=True))
if __name__=='__main__':main()
