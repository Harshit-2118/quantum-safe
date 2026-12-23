"""Disposable rooted native depth-inventory benchmark. Stop on admission cap."""
import argparse,hashlib,json,pathlib,resource,subprocess,sys,tempfile,time,statistics,os
P=pathlib.Path
p=argparse.ArgumentParser();p.add_argument('--checkout',type=P,required=True);p.add_argument('--sizes',default='100,1000,10000');p.add_argument('--runs',type=int,default=2);a=p.parse_args()
root=a.checkout.resolve();sizes=[int(x) for x in a.sizes.split(',')]
assert 1<=a.runs<=3 and all(0<n<=10000 for n in sizes)
script=root/'scripts/depth-inventory.py';rows=[]
for n in sizes:
 with tempfile.TemporaryDirectory(prefix='qs-systems-rooted-') as td:
  td=P(td);tree=td/'repo Ω';tree.mkdir();files=[];h=hashlib.sha256();total=0
  for i in range(n):
   path=f'pkg{i//20:05d}/nested/item{i%20:02d}.py'
   data=('import hashlib\ndef digest(data):\n    return hashlib.sha256(data).digest()\n' if i%5==0 else 'def fixture(value):\n    return value\n').encode()
   total+=len(data);assert total<=32*1024*1024
   dest=tree/path;dest.parent.mkdir(parents=True,exist_ok=True);dest.write_bytes(data)
   files.append({'path':path,'sha256':hashlib.sha256(data).hexdigest()});h.update(path.encode()+b'\0'+data)
  manifest=td/'manifest.json';manifest.write_text(json.dumps({'version':1,'files':files}))
  runs=[]
  for i in range(a.runs):
   out=td/f'out-{i}.json';start=time.monotonic()
   try:
    q=subprocess.run([sys.executable,'-I','-S','-B',str(script),'--manifest',str(manifest),'--data-root',str(tree.resolve()),'--output',str(out),'--enable-python-source','--python',sys.executable,'--redact'],capture_output=True,timeout=90)
    ms=round((time.monotonic()-start)*1000,3)
    o=json.loads(out.read_bytes()) if out.is_file() else {}
    projection={k:o.get(k) for k in ('status','coverage','files')}
    runs.append({'run':i+1,'mode':'first-cold-process' if i==0 else 'repeat-cold-process-warm-host','ms':ms,'exit':q.returncode,'status':o.get('status'),'coverage':o.get('coverage'),'fileRows':len(o.get('files',[])),'projectionSha256':hashlib.sha256(json.dumps(projection,sort_keys=True,separators=(',',':')).encode()).hexdigest(),'reportBytes':out.stat().st_size if out.exists() else 0,'childHighWaterRssKiB':resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss if os.name!='nt' else None})
    if n>128 and q.returncode==2 and not o.get('files'):break
   except (subprocess.TimeoutExpired,OSError,ValueError):
    runs.append({'run':i+1,'state':'timeout-or-unusable','ms':round((time.monotonic()-start)*1000,3)});break
  valid=[r for r in runs if r.get('exit') in (0,2)];complete=[r for r in valid if r.get('status')=='complete']
  rows.append({'requestedFiles':n,'fixtureSha256':h.hexdigest(),'fixtureBytes':total,'runs':runs,'medianMs':statistics.median(r['ms'] for r in valid) if valid else None,'completeRuns':len(complete),'throughputFilesPerSecond':n*1000/statistics.median(r['ms'] for r in complete) if complete else None,'stop':'manifest-admission-count-cap' if n>128 and valid and not valid[0]['fileRows'] else None})
print(json.dumps({'version':1,'mode':'actual native rooted depth CLI; no fixture execution','caps':{'maxFixtureBytes':32*1024*1024,'maxFiles':10000,'timeoutSecondsPerRun':90,'scannerAdmissionFiles':128},'runs':rows,'rss':'cumulative child high-water, not per-run or process-tree peak','warmMeaning':'new process on same host, OS cache not cleared; no scanner cache'},indent=2))
