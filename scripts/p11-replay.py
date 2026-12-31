"""One-command offline source-only replay. Use the original handoff verifier
before this script; inspect changes before executing trusted scanner tests.
No installation, network, target program execution, or evaluation access.
Outputs and all sensitive raw data stay in a fresh external directory.
"""
import argparse,hashlib,json,os,pathlib as P,runpy,subprocess,sys
p=argparse.ArgumentParser()
for k in ('kit','baseline','candidate','reference','pinned','out'):p.add_argument(k,type=P.Path)
p.add_argument('--lane',choices=('smoke','native','full'),default='smoke');a=p.parse_args()
kit,base,root,ref,pinned,out=[getattr(a,k).resolve()for k in ('kit','baseline','candidate','reference','pinned','out')]
assert out!=root and all(not out.is_relative_to(x)for x in (kit,base,root,ref,pinned));out.mkdir()
K=runpy.run_path(str(kit/'tools/accuracy.py'));K['verify']();bt=K['digest'](K['collect'](base));ct=K['digest'](K['collect'](root))
py=[sys.executable,'-I','-B'];node=['node','--disable-warning=MODULE_TYPELESS_PACKAGE_JSON','--import','./scripts/test-phase1-writer-loader.mjs'];rows=[]
def exec(name,args,cwd=root,allowed=(0,),timeout=7200):
 env=dict(os.environ,QS_PHASE1_RUNTIME=str(cwd),QS_PHASE1_SOURCE_ROOT=str(cwd),QS_PHASE1_PYTHON=sys.executable,GOPROXY='off',GOSUMDB='off',GOTOOLCHAIN='local',npm_config_offline='true',NEXT_TELEMETRY_DISABLED='1',PYTHONDONTWRITEBYTECODE='1',TZ='UTC',LANG='C.UTF-8')
 args=list(map(str,args));log=out/(name+'.log')
 try:
  with log.open('xb')as f:r=subprocess.run(args,cwd=cwd,env=env,stdin=subprocess.DEVNULL,stdout=f,stderr=subprocess.STDOUT,timeout=timeout)
  rc=r.returncode
 except subprocess.TimeoutExpired:rc=124
 except OSError:rc=127
 rows.append({'id':name,'exit':rc,'expectedExitSet':list(allowed),'accepted':rc in allowed,'logSha256':hashlib.sha256(log.read_bytes()).hexdigest()if log.exists()else None})
 (out/'receipts.json').write_text(json.dumps({'baselineTree':bt,'candidateTree':ct,'rows':rows},sort_keys=True)+'\n');print(name,rc,flush=True)
 return rc
# Small, deterministic native boundary sample. A full suite deliberately retains
# its nonpassing cases; a successful smoke is not a release qualification.
exec('smoke-boundary',node+['scripts/test-phase11-boundary-review.mjs','.',out/'smoke-boundaries.jsonl','table-overwrite,table-opaque-escape,facade-direct,facade-transitive,facade-missing,cjs-rebound-export'])
exec('smoke-project',node+['scripts/test-phase11-project-perf-seam.mjs','.'])
if a.lane in ('native','full'):
 for name,script,args in [
  ('boundaries','test-phase11-boundary-review.mjs',['.',out/'boundaries.jsonl']),
  ('adversary','test-phase11-boundary-adversary.mjs',['.',out/'adversary.jsonl']),
  ('private-tables','test-phase11-private-callable-tables.mjs',['.']),
  ('private-snapshots','test-phase11-private-snapshots.mjs',['.']),
  ('container-budget','test-phase11-private-container-budget.mjs',['.']),
  ('cap-reservation','test-phase11-private-cap-reservation.mjs',['.']),
  ('service-factory','test-phase11-private-factory-records.mjs',['.']),
  ('module-context','test-phase11-project-context.mjs',['.']),
  ('cjs-context','test-phase11-cjs-context.mjs',['.']),
  ('record-destructure','test-phase11-record-destructure.mjs',['.']),
  ('closed-cjs','test-phase11-project-default-cjs.mjs',['.']),
  ('optional-factory','test-phase11-service-factory.mjs',['.']),
  ('context-neighbors','test-phase11-context-neighbors.mjs',['.']),
  ('context-limits','test-phase11-context-limits.mjs',['.'])]:
  if (root/'scripts'/script).is_file():exec(name,node+['scripts/'+script,*args],allowed=(0,1,2))
 for kind,script,fixture,seal in [('old','test-phase9-challenge.mjs','phase9-challenge.json','phase9-challenge-seal.json'),('fresh','test-phase10-fresh.mjs','phase10-fresh.json','phase10-fresh-seal.json')]:
  command=node+['scripts/'+script,'.','tests/xxl/'+fixture,'tests/xxl/'+seal];full=out/(kind+'-all.jsonl');rc=exec(kind+'-all',command+[full,'all'],allowed=(0,1));
  if rc in (0,1)and full.exists():
   selected=','.join(r['id']for r in map(json.loads,full.read_text().splitlines())if r['state']=='pass')
   if selected:exec(kind+'-passing',command+[out/(kind+'-passing.jsonl'),selected])
 if (root/'tests/xxl/phase11-context.json').is_file():
  exec('context-seal',['node','scripts/test-phase11-context-seal.mjs','tests/xxl/phase11-context.json','tests/xxl/phase11-context.seal.json','scripts/generate_phase11_context.py'])
  exec('context-all',node+['scripts/test-phase11-context.mjs','.','tests/xxl/phase11-context.json','tests/xxl/phase11-context.seal.json',out/'context-all.jsonl','all','all'],allowed=(0,1,2))
  exec('context-audit',node+['scripts/test-phase11-context-audit.mjs','.','tests/xxl/phase11-context.json','tests/xxl/phase11-context.seal.json',out/'context-audit.jsonl','all'],allowed=(0,1,2))
  exec('context-cli',py+['scripts/test-phase11-context-cli.py','.','tests/xxl/phase11-context.json','tests/xxl/phase11-context.seal.json',out/'context-cli'],allowed=(0,1,2))
  exec('context-skeptic',node+['scripts/test-phase11-context-skeptic.mjs','.','tests/xxl/context-skeptic.json','tests/xxl/context-skeptic.seal.json',out/'context-skeptic.jsonl'],allowed=(0,1,2))
 exec('consumer',py+['scripts/test-phase11-project-consumers.py','--root','.', '--output',out/'consumer.jsonl'],allowed=(0,1,2))
if a.lane=='full':
 # Both exact roots are required. These remain separate from the smoke and
 # original historical gate qualification. The command-local limits are unchanged.
 for name,cwd,phase in [('base',base,'base'),('final',root,'final')]:
  exec(name+'-gates',py+['scripts/run-unified-gates.py','--lane','all','--out',out/(name+'-gates')],cwd,allowed=(0,1))
  exec(name+'-native',['bash','scripts/p9-legacy-suites.txt',cwd,out/(name+'-native'),kit,pinned],cwd,allowed=(0,1,2))
  exec(name+'-legacy',py+[root/'scripts/p11-legacy-diagnostics.py',cwd,ref,kit,out/(name+'-diagnostics'),'--capture',out/(name+'-legacy'),'--workers','2'],cwd)
  exec(name+'-context',py+[root/'scripts/p11-context-compare.py',cwd,ref,kit,out/(name+'-context.jsonl')],cwd)
  exec(name+'-v3',py+['scripts/extraction-replay.py','--handoff',ref,'--base',base,'--tree',cwd,'--phase',phase,'--out',out/(name+'-v3'),'--python',sys.executable],cwd)
  exec(name+'-v2',py+['scripts/p10-legacy-v2.py',kit,ref/'reference',cwd,out/(name+'-v2')],cwd)
 exec('source-first-field-truth',['node','scripts/p10-census-seal.mjs',kit,root,pinned,out/'truth'])
 for name,cwd in [('base',base),('final',root)]:
  if not (out/(name+'-field')).exists():exec(name+'-field',node+['scripts/phase8-field-capture.mjs',cwd,out/'truth/manifest.json',out/(name+'-field')],cwd,allowed=(0,1,2))
 exec('closure-manifest',py+['scripts/p11-legacy-closure-manifest.py',root,ref,out/'legacy-private-manifest.json'])
 exec('closure',['node','scripts/p10-census-closure.mjs',root,out/'legacy-private-manifest.json',out/'legacy-closure.json'])
 exec('legacy-reconcile',py+['scripts/p11-legacy-evidence.py',root,kit,out/'base-legacy',out/'final-legacy',out/'truth',out/'base-field',out/'final-field',out/'legacy-closure.json',out/'base-context.jsonl',out/'final-context.jsonl',out/'legacy-evidence','--base-diagnostics',out/'base-diagnostics/diagnostics.jsonl','--final-diagnostics',out/'final-diagnostics/diagnostics.jsonl','--write'],allowed=(0,1,2))
 exec('v3-compare',py+['scripts/p11-v3-compare.py',kit,ref,base,root,out/'base-v3',out/'final-v3',out/'v3-compare'])
 exec('v2-compare',py+['scripts/p10-legacy-v2.py',kit,ref/'reference',root,out/'v2-compare','--baseline',base,'--baseline-receipt',out/'base-v2','--candidate-receipt',out/'final-v2'])
 exec('transfer-seal',['bash','scripts/phase8-transfer/generate.txt',out/'transfer-sealed'])
 for name,cwd in [('base',base),('final',root)]:exec(name+'-transfer',py+['scripts/phase9-transfer-shards.py',cwd,out/'transfer-sealed',out/(name+'-transfer')],cwd)
 exec('transfer-compare',py+['scripts/p11-transfer-delta.py',kit,root,out/'base-transfer',out/'final-transfer',out/'transfer-compare'])
 # Timing must be the only heavy process on the machine.
 exec('performance',py+['scripts/test-phase11-performance-shards.py','--baseline',base,'--candidate',root,'--base-tree',bt,'--tree',ct,'--out',out/'performance'],allowed=(0,1,2))
assert bt==K['digest'](K['collect'](base)) and ct==K['digest'](K['collect'](root))
sys.exit(int(any(not r['accepted'] for r in rows)))
