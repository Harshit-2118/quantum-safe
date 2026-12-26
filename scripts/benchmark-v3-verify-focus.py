"""Offline focused plan; explicit complete scoped manifest required. Never a release gate.
Local iteration reuse keys bind complete admitted transitive source, oracle, fixture,
schema, runtime and tool hashes. Exclusive suite changes are the only narrow case.
"""
import argparse, hashlib, json, pathlib, platform, re, sys, copy, math, subprocess, shutil, time
P=pathlib.Path
SUITES={
 'cli':'scripts/xxl/test_advanced_cli.py',
 'graph':'scripts/xxl/test_closure_crypto_graph.py',
 'review':'scripts/xxl/test_closure_review_comparison.py',
 'uncertainty':'scripts/xxl/test_closure_uncertainty.py',
 'viewer':'scripts/xxl/test_closure_viewer_privacy.py',
 'toolchain':'scripts/benchmark-v3-verify-toolchain.mjs',
 'warm':'scripts/benchmark-v3-verify-warm.mjs',
 'privacy':'scripts/xxl/test_closure_privacy_cli.py',
}
MODES=('iteration','first-look','privacy','replication','final','clean','release')
HEX=re.compile(r'^[0-9a-f]{64}$')
def digest(obj):
 return hashlib.sha256(json.dumps(obj,sort_keys=True,separators=(',',':'),allow_nan=False).encode()).hexdigest()
def parse(p):
 def unique(pairs):
  out={}
  for k,v in pairs:
   if k in out:raise ValueError('duplicate JSON member')
   out[k]=v
  return out
 return json.loads(P(p).read_text(),object_pairs_hook=unique,parse_constant=lambda v:(_ for _ in ()).throw(ValueError('nonfinite')))
def pathok(x):
 if not isinstance(x,str) or len(x)>400 or '\\' in x or ':' in x or re.search(r'[\x00-\x1f]',x):return False
 return (x in ('README.md','package.json','package-lock.json','tsconfig.json','.gitattributes','LICENSE','next.config.ts','tailwind.config.ts','eslint.config.mjs','postcss.config.mjs') or x.startswith(('src/','scripts/','schemas/','docs/','tests/','recipes/','public/'))) and not any(not p or p.startswith('.') or p.lower() in ('node_modules','__pycache__','evaluation') or re.match(r'^(holdout|freeze|reservation|reserved|human-labels)(?:[-_.]|$)',p,re.I) for p in x.split('/') if x!='.gitattributes')
def validate(s):
 if set(s)!={'version','files','tools','flags','complete'} or s['version']!=1 or s['complete'] is not True:raise ValueError('not an explicit complete snapshot')
 f=s['files']
 if not isinstance(f,dict) or not f or len({k.casefold() for k in f})!=len(f) or any(not pathok(k) or not isinstance(v,str) or not HEX.fullmatch(v) for k,v in f.items()):raise ValueError('invalid file table')
 t=s['tools']
 if set(t)!={'python','node','typescript','ajv','platform','parserDependencies'} or any(not isinstance(x,str) or not x for x in t.values()) or not isinstance(s['flags'],list) or not all(isinstance(x,str) for x in s['flags']):raise ValueError('invalid tool table')
 return s
def key(s,suite):
 # All shared admitted files participate. The exclusive test harness files
 # are peers, and neither executed nor imported by another selected suite.
 f={k:v for k,v in s['files'].items() if k not in SUITES.values() or k==SUITES[suite]}
 return digest({'version':1,'files':f,'tools':s['tools'],'flags':s['flags'],'suite':suite,'map':SUITES})
def plan(before,after,mode):
 a,b=validate(before),validate(after)
 if mode not in MODES:raise ValueError('bad mode')
 changes=sorted(k for k in set(a['files'])|set(b['files']) if a['files'].get(k)!=b['files'].get(k))
 reasons=[]; selected={'privacy'}
 if mode!='iteration':reasons.append('uncached-'+mode)
 if not set(SUITES.values())<=set(a['files'])&set(b['files']):reasons.append('incomplete-suite-membership')
 if set(a['files'])!=set(b['files']):reasons.append('membership-changed')
 if a['tools']!=b['tools'] or a['flags']!=b['flags']:reasons.append('toolchain-or-options-changed')
 if 'unavailable' in b['tools'].values():reasons.append('missing-toolchain')
 if any(k not in SUITES.values() for k in changes):reasons.append('unknown-or-shared-transitive-change')
 for k in changes:
  selected.update(s for s,v in SUITES.items() if v==k)
 if reasons:selected=set(SUITES)
 keys={s:key(b,s) for s in SUITES}
 return {'version':1,'before':digest(a),'after':digest(b),'mode':mode,'changes':changes,'selected':sorted(selected),'reusable':sorted(set(SUITES)-selected),'keys':keys,'reasons':reasons or ['exclusive-suites-only','privacy-always-uncached'],'releaseGates':'not-covered'}
def verify_reuse(a,b,p,receipt):
 if p!=plan(a,b,p['mode']):raise ValueError('stale plan')
 if set(receipt)!={'version','suite','key','exit','state','durationMs','outputSha256','tests'} or receipt['version']!=1:raise ValueError('malformed receipt')
 suite=receipt['suite']
 if suite not in p['reusable'] or p['mode']!='iteration' or receipt['key']!=p['keys'][suite] or key(a,suite)!=receipt['key']:raise ValueError('stale/uncacheable receipt')
 if type(receipt['exit']) is not int or receipt['exit']!=0 or receipt['state']!='pass' or not isinstance(receipt['outputSha256'],str) or not HEX.fullmatch(receipt['outputSha256']) or type(receipt['durationMs']) not in (int,float) or not math.isfinite(receipt['durationMs']) or receipt['durationMs']<0 or not isinstance(receipt['tests'],dict) or not receipt['tests'] or any(v!='pass' for v in receipt['tests'].values()):raise ValueError('receipt not reusable')
 return True

def snapshot(root,paths,flags):
 root=P(root).resolve(strict=True)
 if not isinstance(paths,list) or len(paths)!=len(set(paths)):raise ValueError('explicit unique manifest list required')
 files={}
 for path in sorted(paths):
  if not pathok(path):raise ValueError('unsafe scope member')
  q=root/path
  for parent in [q,*q.parents]:
   if parent==root:break
   if parent.is_symlink():raise ValueError('linked scope member')
  if not q.is_file() or q.stat().st_size>24*1024*1024:raise ValueError('missing or oversized scope member')
  files[path]=hashlib.sha256(q.read_bytes()).hexdigest()
 node=shutil.which('node')
 def executable(tool):
  return hashlib.sha256(P(tool).resolve().read_bytes()).hexdigest()
 tools={'python':platform.python_version()+':'+executable(sys.executable),'node':'unavailable','typescript':'unavailable','ajv':'unavailable','parserDependencies':'unavailable','platform':platform.system()+':'+platform.machine()}
 if node:
  q=subprocess.run([node,'--version'],capture_output=True,timeout=5)
  if q.returncode==0:tools['node']=q.stdout.decode().strip()+':'+executable(node)
  script=ROOT/'scripts/benchmark-v3-verify-toolchain.mjs'
  # Trusted verification code resolves package dependencies from selected root.
  if script.is_file():
   q=subprocess.run([node,str(script),str(root)],cwd=root,capture_output=True,timeout=30)
   if q.returncode==0:
    dep=json.loads(q.stdout)['dependencies']
    tools['typescript']=dep['typescript']['sha256'];tools['ajv']=dep['ajv']['sha256'];tools['parserDependencies']=digest(dep)
 return validate({'version':1,'files':files,'tools':tools,'flags':flags,'complete':True})
ROOT=P(__file__).resolve().parents[1]
def run_plan(root,before,after,mode,out):
 root=P(root).resolve(strict=True);out=P(out).resolve()
 if out.exists() or out.is_relative_to(root):raise ValueError('fresh external output required')
 if snapshot(root,list(after['files']),after['flags'])!=after:raise ValueError('stale current snapshot')
 p=plan(before,after,mode);out.mkdir(mode=0o700)
 rows=[]
 for suite in p['selected']:
  f=SUITES[suite];py=[sys.executable,'-I','-B'];node=['node']
  argv=(node+[f] if suite=='toolchain' else node+['--disable-warning=MODULE_TYPELESS_PACKAGE_JSON','--import','./scripts/pq-test-register.mjs',f,str(root),sys.executable] if suite=='warm' else py+[f])
  t=time.monotonic()
  try:
   q=subprocess.run(argv,cwd=root,capture_output=True,timeout=240);code=q.returncode;raw=q.stdout;err=q.stderr
  except subprocess.TimeoutExpired as ex:code=None;raw=ex.stdout or b'';err=ex.stderr or b''
  except OSError:code=None;raw=b'';err=b''
  (out/(suite+'.stdout')).write_bytes(raw);(out/(suite+'.stderr')).write_bytes(err)
  try:
   j=json.loads(raw);tests=j.get('tests')
   if not isinstance(tests,dict):tests={r['id']:r['state'] for r in j.get('rows',j.get('results',[]))}
  except (ValueError,TypeError,KeyError):tests={}
  state='pass' if code==0 and tests and all(x=='pass' for x in tests.values()) else 'skip' if code==2 and tests and all(x=='skip' for x in tests.values()) else 'fail'
  rows.append({'version':1,'suite':suite,'key':p['keys'][suite],'exit':code,'state':state,'tests':tests,'durationMs':round((time.monotonic()-t)*1000,2),'outputSha256':hashlib.sha256(raw).hexdigest()})
 if snapshot(root,list(after['files']),after['flags'])!=after:raise ValueError('scope changed while running')
 result={'plan':p,'receipts':rows,'launches':len(rows),'durationMs':sum(r['durationMs'] for r in rows),'candidateReusable':len(p['reusable']),'releaseGates':'not-covered'}
 (out/'summary.json').write_text(json.dumps(result,sort_keys=True)+'\n')
 print(json.dumps(result));return int(any(r['state']!='pass' for r in rows))

def selftest():
 h='0'*64;i='1'*64
 a={'version':1,'complete':True,'files':{k:h for k in list(SUITES.values())+['src/lib/scanner.ts','schemas/advanced-cbom-v1.schema.json','scripts/fixtures/foo.json']},'tools':{'python':'3.12','node':'24','typescript':h,'ajv':h,'platform':'linux','parserDependencies':h},'flags':['offline']}
 def edit(k=None,tool=None):
  b=copy.deepcopy(a)
  if k:b['files'][k]=i
  if tool:b['tools'][tool]=i
  return b
 p=plan(a,edit(SUITES['graph']),'iteration')
 receipt={'version':1,'suite':'review','key':p['keys']['review'],'exit':0,'state':'pass','durationMs':1.0,'outputSha256':h,'tests':{'case':'pass'}}
 def reject(fn):
  try:fn();return False
  except (ValueError,KeyError,TypeError):return True
 tests={
 'exclusive-graph':p['selected']==['graph','privacy'],
 'source-invalidates':len(plan(a,edit('src/lib/scanner.ts'),'iteration')['selected'])==len(SUITES),
 'oracle-invalidates':len(plan(a,edit('scripts/fixtures/foo.json'),'iteration')['selected'])==len(SUITES),
 'schema-invalidates':len(plan(a,edit('schemas/advanced-cbom-v1.schema.json'),'iteration')['selected'])==len(SUITES),
 'tool-invalidates':len(plan(a,edit(tool='typescript'),'iteration')['selected'])==len(SUITES),
 'fresh-required':all(not plan(a,a,m)['reusable'] for m in MODES if m!='iteration'),
 'valid-local-reuse':verify_reuse(a,edit(SUITES['graph']),p,receipt),
 'stale-key':reject(lambda:verify_reuse(a,edit(SUITES['graph']),p,receipt|{'key':i})),
 'forged-plan':reject(lambda:verify_reuse(a,edit(SUITES['graph']),p|{'selected':[]},receipt)),
 'failed-receipt':reject(lambda:verify_reuse(a,edit(SUITES['graph']),p,receipt|{'exit':1})),
 'privacy-not-reused':reject(lambda:verify_reuse(a,edit(SUITES['graph']),p,receipt|{'suite':'privacy'})),
 'unknown-member':not plan(a,edit('scripts/other-new.py'),'iteration')['reusable'],
 }
 print(json.dumps({'version':1,'tests':{k:'pass' if v else 'fail' for k,v in tests.items()}}));return int(not all(tests.values()))
def main():
 ap=argparse.ArgumentParser(description=__doc__);ap.add_argument('--before');ap.add_argument('--after');ap.add_argument('--mode',choices=MODES,default='iteration');ap.add_argument('--receipt');ap.add_argument('--selftest',action='store_true');ap.add_argument('--snapshot-manifest');ap.add_argument('--root');ap.add_argument('--run-output');a=ap.parse_args()
 if a.selftest:return selftest()
 if a.snapshot_manifest:
  m=parse(a.snapshot_manifest);paths=list(m['files']) if isinstance(m,dict) else m
  print(json.dumps(snapshot(a.root,paths,['offline','cpython:-I,-B','node:warm-resolver']),sort_keys=True));return 0
 b,c=parse(a.before),parse(a.after);p=plan(b,c,a.mode)
 if a.run_output:return run_plan(a.root,b,c,a.mode,a.run_output)
 if a.receipt:p['receiptAccepted']=verify_reuse(b,c,p,parse(a.receipt))
 print(json.dumps(p,sort_keys=True))
 return 0
if __name__=='__main__':sys.exit(main())
