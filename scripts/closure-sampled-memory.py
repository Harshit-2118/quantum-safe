"""Scanner-only disposable synthetic memory sampling. Linux /proc descendants
of the started scanner only. A sampled RSS sum double-counts shared pages and
can miss peaks or short-lived descendants; this is not a hard aggregate cap.
"""
import argparse,hashlib,json,os,pathlib,signal,subprocess,sys,tempfile,time
P=pathlib.Path;p=argparse.ArgumentParser();p.add_argument('--checkout',required=True,type=P);p.add_argument('--sizes',default='100,1000');p.add_argument('--samples-ms',type=int,default=25);p.add_argument('--rss-stop-mib',type=int,default=512);p.add_argument('--seconds',type=int,default=30);a=p.parse_args()
root=a.checkout.resolve();sizes=list(map(int,a.sizes.split(',')))
if not sys.platform.startswith('linux') or not P('/proc/self/task').is_dir():print(json.dumps({'status':'unavailable','reason':'Linux process-descendant sampler unavailable'}));sys.exit(2)
if not sizes or len(sizes)>3 or any(n not in (100,1000,10000) for n in sizes) or not 10<=a.samples_ms<=100 or not 64<=a.rss_stop_mib<=1024 or not 1<=a.seconds<=60:raise ValueError('invalid sampler budget')
def descendants(pid):
 seen=set();todo=[pid];total=0;missing=0
 while todo:
  n=todo.pop()
  if n in seen:continue
  if len(seen)>=256:raise ValueError('process budget')
  seen.add(n);proc=P('/proc')/str(n)
  try:total+=int((proc/'statm').read_text().split()[1])*os.sysconf('SC_PAGE_SIZE')
  except (OSError,ValueError,IndexError):missing+=1
  try:
   for thread in (proc/'task').iterdir():
    try:todo.extend(map(int,(thread/'children').read_text().split()))
    except (OSError,ValueError):missing+=1
  except OSError:missing+=1
 return total,len(seen),missing
rows=[]
for n in sizes:
 with tempfile.TemporaryDirectory(prefix='qs-closure-memory-') as folder:
  d=P(folder);tree=d/'synthetic';tree.mkdir()
  h=hashlib.sha256()
  for i in range(n):
   name=f'item{i:05}.py';data=b'import hashlib\nhashlib.sha256(data)\n' if i%5==0 else b'x=1\n'
   (tree/name).write_bytes(data);h.update(name.encode()+b'\0'+data)
  argv=['node','--disable-warning=MODULE_TYPELESS_PACKAGE_JSON','--import',(root/'scripts/pq-test-register.mjs').as_uri(),str(root/'scripts/systems-cli-runner.mjs'),str(root),str(tree),'--format','json','--redact','--python-syntax',sys.executable]
  start=time.monotonic();peak=0;count=0;maxproc=0;missing=0;stop=None;rc=None
  with tempfile.TemporaryFile() as stdout,tempfile.TemporaryFile() as stderr:
   q=subprocess.Popen(argv,cwd=root,stdout=stdout,stderr=stderr,start_new_session=True)
   while q.poll() is None:
    try:rss,num,miss=descendants(q.pid);peak=max(peak,rss);maxproc=max(maxproc,num);count+=1;missing+=miss
    except ValueError:stop='process-sample-limit';break
    if peak>a.rss_stop_mib*1024*1024:stop='sampled-rss-limit';break
    if time.monotonic()-start>a.seconds:stop='deadline';break
    if stdout.tell()>16*1024*1024 or stderr.tell()>4*1024*1024:stop='output-limit';break
    time.sleep(a.samples_ms/1000)
   if stop:
    try:os.killpg(q.pid,signal.SIGKILL)
    except ProcessLookupError:pass
   try:rc=q.wait(timeout=3)
   except subprocess.TimeoutExpired:rc=None;stop='cleanup-timeout'
   row={'files':n,'fixtureSha256':h.hexdigest(),'exit':rc,'sampledRssBytes':peak,'samples':count,'maxProcessesObserved':maxproc,'samplingRaces':missing,'elapsedMs':round((time.monotonic()-start)*1000,2),'stop':stop}
   if stop is None and stdout.tell()<=16*1024*1024:
    try:
     stdout.seek(0);r=json.load(stdout);row.update(scanned=r['summary']['totalFilesScanned'],findings=r['summary']['totalFindings'],incomplete=r['summary']['incomplete'])
    except (ValueError,KeyError,TypeError):row['stop']='unusable-report'
   rows.append(row)
print(json.dumps({'version':1,'sampleMs':a.samples_ms,'sampledStopMiB':a.rss_stop_mib,'deadlineSeconds':a.seconds,'scope':'sampled aggregate RSS of live descendant tree, not exact peak/hard cap; shared pages may be counted more than once','results':rows},sort_keys=True,separators=(',',':')))
raise SystemExit(2 if any(x['stop'] for x in rows) else 0)
