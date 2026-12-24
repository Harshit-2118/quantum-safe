"""Pinned authorized CLI revision, tested without changing the historical byte oracle.
The old CLOSURE-ENTRYPOINT-01 harness remains byte-identical; this specifically
binds the spill change and checks real over-limit behavior.
"""
import hashlib,json,pathlib,runpy,shutil,sys,tempfile
R=pathlib.Path(__file__).resolve().parents[1]
BEFORE='279f52501beb463e03d50862f666537186f7d6b1e20e4532b97f6c4f5d68644b'
CURRENT='3bcf62165d49eb56333f577336f7bbf38c83a59741e9bfdcd3b2b3c0c1e5dfbe'
actual=hashlib.sha256((R/'scripts/cli.ts').read_bytes()).hexdigest()
row={'id':'CLOSURE-ENTRYPOINT-02','priorSha256':BEFORE,'currentSha256':actual,'state':'fail','scope':'approved-spill-revision-and-real-cli-isolation'}
if not shutil.which('node') or not (R/'node_modules/typescript/package.json').is_file() or not (R/'node_modules/ajv/package.json').is_file():
 row.update(state='skip',reason='native Node parser or Ajv unavailable');code=2
else:
  proc=runpy.run_path(str(R/'scripts/depth-inventory.py'))['bounded_process']
  def call(args):
    return proc(['node','--disable-warning=MODULE_TYPELESS_PACKAGE_JSON','--import',(R/'scripts/pq-test-register.mjs').as_uri(),str(R/'scripts/systems-cli-runner.mjs'),str(R),*args],timeout=30,output_limit=16*1024*1024)
  try:
    with tempfile.TemporaryDirectory(prefix='qs-v2-entrypoint-') as folder:
      d=pathlib.Path(folder)
      for i in range(128):(d/f'a{i:03}.py').write_text('x=1\n')
      (d/'b.py').write_text('from hashlib import sha512 as h\nh(data)\n')
      (d/'c.py').write_text('from b import h\nh(data)\n')
      raw,exit=call([str(d),'--format','json','--python-syntax',sys.executable]);x=json.loads(raw)
      sites={q['path']:q for q in x['syntaxAnalysis']['files']}
      # Partial Python project deliberately protects local source provenance.
      calls=sites['file-0129']['flow']['resolvedCalls'];cross=sites['file-0130']['flow']['resolvedCalls']
      row.update(scanExit=exit,scanned=x['summary']['totalFilesScanned'],projectStatus=x['syntaxAnalysis']['pythonProject']['status'],directBound=calls,falseCrossBound=cross,optInHelpPresent=False,optInHelpExit=None)
      # Separate opt-in PQ entrypoint previously tested.
      helpraw,helpexit=proc(['node','--disable-warning=MODULE_TYPELESS_PACKAGE_JSON','--import',(R/'scripts/pq-test-register.mjs').as_uri(),str(R/'scripts/pq-inventory.ts'),'--help'],timeout=30)
      row.update(optInHelpPresent=b'scan <project>' in helpraw,optInHelpExit=helpexit)
      ok=(actual==CURRENT and actual!=BEFORE and row['scanned']==130 and row['projectStatus']=='project-size-limit' and row['directBound']==1 and not row['falseCrossBound'] and helpexit==0 and row['optInHelpPresent'] and exit==2)
      row['state']='pass' if ok else 'fail';code=0 if ok else 1
  except (ValueError,KeyError,OSError,TypeError) as e:row['reason']=type(e).__name__;code=1
print(json.dumps({'results':[row]},sort_keys=True));sys.exit(code)
