"""Actual general rooted CLI benchmark under explicit timeout/output caps.
Node type-strip loader with real installed TS/Ajv; no installed tsx claim.
"""
import argparse,hashlib,json,os,pathlib,resource,runpy,subprocess,sys,tempfile,time
P=pathlib.Path
p=argparse.ArgumentParser();p.add_argument('--checkout',type=P,required=True);p.add_argument('--sizes',default='100,1000,10000');p.add_argument('--timeout',type=int,default=60);p.add_argument('--runs',type=int,default=1);a=p.parse_args()
root=a.checkout.resolve();sizes=[int(x) for x in a.sizes.split(',')]
assert all(0<n<=10000 for n in sizes) and 1<=a.runs<=2 and 1<=a.timeout<=90
if not all((root/'node_modules'/m/'package.json').is_file() for m in ('typescript','ajv')):print(json.dumps({'status':'unavailable','reason':'real TS/Ajv absent'}));sys.exit(2)
ns=runpy.run_path(str(root/'scripts/depth-inventory.py'),run_name='trusted_bounded_process')
bounded=ns['bounded_process'];runner=P(__file__).resolve().with_name('systems-cli-runner.mjs')
rows=[]
for n in sizes:
 with tempfile.TemporaryDirectory(prefix='qs-systems-general-') as td:
  td=P(td);tree=td/'repo Ω';tree.mkdir();total=0;h=hashlib.sha256()
  for i in range(n):
   path=f'pkg{i//20:05d}/nested/item{i%20:02d}.py';data=('import hashlib\ndef digest(data):\n    return hashlib.sha256(data).digest()\n' if i%5==0 else 'def fixture(value):\n    return value\n').encode()
   total+=len(data);assert total<=32*1024*1024
   dest=tree/path;dest.parent.mkdir(parents=True,exist_ok=True);dest.write_bytes(data);h.update(path.encode()+b'\0'+data)
  runs=[]
  for i in range(a.runs):
   start=time.monotonic()
   try:
    raw,rc=bounded(['node','--disable-warning=MODULE_TYPELESS_PACKAGE_JSON','--import',(root/'scripts/pq-test-register.mjs').resolve().as_uri(),str(runner),str(root),str(tree.resolve()),'--format','json','--redact','--python-syntax',sys.executable],timeout=a.timeout,output_limit=16*1024*1024)
    r=json.loads(raw);s=r['summary'];proj={'totalFiles':s.get('totalFilesScanned'),'totalFindings':s.get('totalFindings'),'incomplete':s.get('incomplete'),'inventory':r.get('inventory')}
    elapsed=round((time.monotonic()-start)*1000,3)
    runs.append({'run':i+1,'mode':'cold-process' if i==0 else 'repeat-cold-process-warm-host','exit':rc,'ms':elapsed,'totalFilesScanned':s.get('totalFilesScanned'),'findings':s.get('totalFindings'),'incomplete':s.get('incomplete'),'projectionSha256':hashlib.sha256(json.dumps(proj,sort_keys=True).encode()).hexdigest(),'reportBytes':len(raw),'childHighWaterRssKiB':resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss if os.name!='nt' else None})
   except subprocess.TimeoutExpired:
    runs.append({'run':i+1,'state':'timeout-process-group-killed','ms':round((time.monotonic()-start)*1000,3)});break
   except (OSError,ValueError,KeyError,TypeError):
    runs.append({'run':i+1,'state':'unusable-or-output-limit','ms':round((time.monotonic()-start)*1000,3)});break
  rows.append({'files':n,'fixtureSha256':h.hexdigest(),'fixtureBytes':total,'runs':runs})
print(json.dumps({'version':1,'fidelity':'actual scanner CLI, real installed TS/Ajv, native Node type-strip harness; tsx absent','caps':{'timeoutSeconds':a.timeout,'outputBytes':16*1024*1024,'fixtureBytes':32*1024*1024,'maxFiles':10000},'results':rows,'memory':'cumulative child high-water, not isolated per-run peak','warmMeaning':'new process on same host; no scanner cache claim'},indent=2))
