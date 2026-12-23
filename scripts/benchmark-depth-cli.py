"""Repeatable development-only scanner benchmark. Never execute fixtures."""
import argparse,hashlib,json,os,pathlib,resource,statistics,subprocess,sys,tempfile,time
P=pathlib.Path
p=argparse.ArgumentParser();p.add_argument('--checkout',required=True,type=P);p.add_argument('--sizes',default='100,1000');p.add_argument('--runs',type=int,default=3);p.add_argument('--timeout',type=int,default=120);p.add_argument('--alternate-loader',type=P);a=p.parse_args();root=a.checkout.resolve();sizes=list(map(int,a.sizes.split(',')));assert all(0<n<=10000 for n in sizes) and 1<=a.runs<=5
node='node';runner=[node,'--disable-warning=MODULE_TYPELESS_PACKAGE_JSON']+([str(a.alternate_loader.resolve()),'py-cli-draft7'] if a.alternate_loader else [str(root/'node_modules/tsx/dist/cli.mjs')]);results=[]
if not a.alternate_loader and not (root/'node_modules/tsx/dist/cli.mjs').is_file():print(json.dumps({'status':'unavailable','reason':'installed tsx missing'}));sys.exit(2)
for n in sizes:
 with tempfile.TemporaryDirectory(prefix='qs-benchmark-') as td:
  base=P(td)/'repo Ω';base.mkdir();h=hashlib.sha256()
  for i in range(n):
   relative=f'pkg{i//20:05d}/nested/item{i%20:02d}.py';data=('import hashlib\n'+'def digest(data):\n    return hashlib.sha256(data).digest()\n' if i%5==0 else 'def fixture(value):\n    return value\n').encode();f=base/relative;f.parent.mkdir(parents=True,exist_ok=True);f.write_bytes(data);h.update(relative.encode()+b'\0'+data)
  hidden=base/'node_modules'/'not-admitted.py';hidden.parent.mkdir();hidden.write_text('import hashlib\nassert hashlib.md5(b"x")\n'); (base/'repeat').symlink_to(base/'pkg00000',target_is_directory=True)
  runs=[];norm=None
  for j in range(a.runs):
   start=time.monotonic();out=P(td)/'out.json'
   try:
    with out.open('wb') as o: q=subprocess.run(runner+[str(root/'scripts/cli.ts'),str(base),'--format','json','--redact','--python-syntax',sys.executable],cwd=root,stdout=o,stderr=subprocess.DEVNULL,timeout=a.timeout)
    elapsed=round((time.monotonic()-start)*1000,3);r=json.loads(out.read_bytes());s=r['summary'];inv=[(x.get('algorithm'),x.get('count',x.get('occurrences'))) for x in r['inventory']];projection={'totalFindings':s['totalFindings'],'incomplete':s['incomplete'],'inventory':sorted(inv)};b=hashlib.sha256(json.dumps(projection,sort_keys=True).encode()).hexdigest();runs.append({'run':j+1,'ms':elapsed,'exit':q.returncode,'findings':s['totalFindings'],'incomplete':s['incomplete'],'projectionSha256':b,'reportBytes':out.stat().st_size,'peakChildRssKiBHighWater':resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss})
   except (subprocess.TimeoutExpired,ValueError,KeyError,OSError):runs.append({'run':j+1,'state':'timeout-or-unusable','ms':round((time.monotonic()-start)*1000,3)});break
  times=[x['ms'] for x in runs if 'exit' in x];results.append({'files':n,'fixtureSha256':h.hexdigest(),'runs':runs,'medianMs':statistics.median(times) if times else None,'rangeMs':[min(times),max(times)] if times else None,'deterministic':len({x['projectionSha256'] for x in runs if 'exit' in x})==1,'throughputFilesPerSecond':round(n*1000/statistics.median(times),2) if times else None})
  if len(times)<a.runs:break
print(json.dumps({'version':1,'fidelity':'actual CLI with alternate validator/seam, non-installed JS' if a.alternate_loader else 'installed CLI','limits':{'maxFiles':10000,'timeoutSecondsPerRun':a.timeout,'runsPerSize':a.runs},'coldProcesses':True,'warmCacheMeaning':'subsequent OS-cache runs only, no scanner cache claim','peakRss':'child processes cumulative high-water, not per-run peak','results':results},sort_keys=True))
