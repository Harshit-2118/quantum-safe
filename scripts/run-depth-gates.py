"""Uncached new depth verification lanes, independent of the immutable legacy strict runner."""
from pathlib import Path
import argparse,collections,hashlib,json,os,shutil,subprocess,sys,time
R=Path(__file__).resolve().parents[1];P=[sys.executable,'-I','-S','-B'];N=['node','--disable-warning=MODULE_TYPELESS_PACKAGE_JSON','--import',(R/'scripts/pq-test-register.mjs').as_uri()]
def sha(p):return hashlib.sha256(p.read_bytes()).hexdigest()
def snapshot():
 ignore={'node_modules','__pycache__','.git','.next','evaluation','holdout'}
 parts=[[str(p.relative_to(R)).replace('\\','/'),sha(p)] for p in sorted(R.rglob('*')) if p.is_file() and not set(p.relative_to(R).parts)&ignore];return {'paths':len(parts),'sha256':hashlib.sha256(json.dumps(parts,separators=(',',':')).encode()).hexdigest()}
def receipt_info(p):
 try:
  if p.stat().st_size>16*1024*1024:return {'unusable':'output-budget'}
  x=json.loads(p.read_bytes());info={}
  for k in ('counts','summary','pass','fail','passed','failed','state','status','fidelity','version','semantic','frameworkSummary','byLanguage','elapsedSeconds'):
   v=x.get(k) if isinstance(x,dict) else None
   if isinstance(v,(dict,str,int,float)) or v is None and k in x:info[k]=v
  return info
 except (OSError,ValueError,TypeError):return {'unusable':'not-json'}
def main():
 p=argparse.ArgumentParser();p.add_argument('--phase',choices=['focused','blind','java','all'],default='all');p.add_argument('--output-dir',type=Path,required=True);a=p.parse_args();out=a.output_dir.resolve()
 if out.exists() or out.is_relative_to(R):raise ValueError('fresh external output directory required')
 out.mkdir(mode=0o700);rows=[];before=snapshot()
 def run(id,argv,timeout=120,receipt=None,parser_lane=False):
  raw=out/(id+'.stdout');err=out/(id+'.stderr');st=time.monotonic();rc=None
  try:
   with raw.open('wb') as so,err.open('wb') as se:q=subprocess.run(argv,cwd=R,stdout=so,stderr=se,timeout=timeout)
   rc=q.returncode;state='pass' if rc==0 else 'skip' if rc==2 else 'fail'
  except (OSError,subprocess.TimeoutExpired):state='timeout-or-unavailable'
  file=receipt or raw;data=receipt_info(file) if file.exists() else {'unusable':'missing-receipt'}
  # Java controllers also return 2 for a failed assertion. Check rows
  # before classifying that exit as an unavailable runtime.
  if receipt and state in ('skip','pass'):
   if 'unusable' in data:state='fail'
   else:
    cases=json.loads(file.read_bytes()).get('results')
    if not cases or any(r.get('state') not in ('pass','skip') for r in cases):state='fail'
    elif any(r['state']=='skip' for r in cases):state='skip'
  if parser_lane and state=='pass':
   c=data.get('summary',data.get('counts',{}))
   if isinstance(c,dict) and (c.get('skip',0) or c.get('skipped',0)) and not c.get('pass',0):state='skip'
  rows.append({'id':id,'state':state,'exit':rc,'ms':round((time.monotonic()-st)*1000,2),'receiptSha256':sha(file) if file.exists() else None,'receiptBytes':file.stat().st_size if file.exists() else 0,'summary':data})
  print(json.dumps({'id':id,'state':state,'exit':rc,'ms':rows[-1]['ms']},separators=(',',':')),flush=True)
 if a.phase in ('focused','all'):
  for f in ('branches','exceptions','branch-adversarial','nested-direct','nested-adversarial','nested-transitive','digest-dictionaries','project-digest-dictionaries'):
   run('python-'+f,P+[f'scripts/test-depth-python-{f}.py'])
  for f in ('test-depth-settings.py','test-depth-settings-challenge.py','test-depth-inventory-adversarial.py','test-depth-transport-adversarial.py','test-depth-synthetic-human-protocol.py'):
   run(f[:-3],([sys.executable,'-I','-B'] if f in ('test-depth-settings.py','test-depth-settings-challenge.py') else P)+['scripts/'+f],timeout=180)
  # Actual alternate Python validator if locally available; not installed Ajv credit.
  run('depth-inventory',[sys.executable,'-I','-B','scripts/test-depth-inventory.py'],timeout=180)
  for f in ('test-depth-python-context-batch.mjs','test-depth-python-batch-caps.mjs'):
   run(f[:-4],N+['scripts/'+f,sys.executable])
  for f in ('test-depth-m2-js-resolver.mjs','test-depth-m2-js.mjs','test-depth-m2-js-export-guard.mjs','test-depth-framework-js.mjs'):
   run(f[:-4],N+['scripts/'+f],parser_lane=f!='test-depth-m2-js-resolver.mjs')
  for f in ('test-depth-closure-context.py','test-depth-closure-context-adversarial.py','test-depth-random-inventory.py','test-depth-random-boundaries.py','test-depth-random-aggregate-adversarial.py'):
   if (R/'scripts'/f).is_file():run(f[:-3],P+['scripts/'+f])
 if a.phase in ('blind','all'):
  run('native-replay-controls',P+['scripts/test-depth-native-replay.py'])
  run('sealed-depth-challenge',N+['scripts/depth-controls/depth-blind-runner.mjs',str(R),sys.executable],timeout=360)
 if a.phase in ('java','all'):
  for f in ('test-java-depth.py','test-java-depth-boundary.py','test-java-depth-hardening.py','test-java-depth-coverage.py'):
   target=out/(f[:-3]+'.json');args=P+['scripts/'+f,'--output',str(target)]+(['--workers','1'] if f=='test-java-depth.py' else []);run(f[:-3],args,timeout=360,receipt=target)
 after=snapshot();summary={'version':1,'phase':a.phase,'before':before,'after':after,'sameScopeBytes':before==after,'results':rows,'counts':dict(collections.Counter(x['state'] for x in rows)),'nativeInstalledStack':'separate legacy run-release-gates.py --require-installed-stack --scoped-build; no alternate credit'}
 (out/'summary.json').write_text(json.dumps(summary,indent=2,sort_keys=True)+'\n');print(json.dumps(summary['counts'],sort_keys=True));return 1 if before!=after or any(r['state'] in ('fail','timeout-or-unavailable') for r in rows) else 2 if any(r['state']=='skip' for r in rows) else 0
if __name__=='__main__':sys.exit(main())
