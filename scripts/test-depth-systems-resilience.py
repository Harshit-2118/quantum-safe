"""Native admission/transport controls. Only generated scratch data and trusted stubs."""
import argparse,hashlib,json,os,pathlib,runpy,signal,subprocess,sys,tempfile,time,unicodedata
P=pathlib.Path
p=argparse.ArgumentParser();p.add_argument('--checkout',type=P,required=True);a=p.parse_args();root=a.checkout.resolve()
ns=runpy.run_path(str(root/'scripts/depth-inventory.py'),run_name='trusted_depth_inventory')
rows=[]
def sha(b):return hashlib.sha256(b).hexdigest()
def add(id,ok,actual,mode='actual-native-admission'):
 rows.append({'id':id,'state':'pass' if ok else 'fail','mode':mode,'actual':actual})
with tempfile.TemporaryDirectory(prefix='qs-systems-resilience-') as tmp:
 td=P(tmp).resolve();tree=td/'root';tree.mkdir();valid=b'import hashlib\nhashlib.sha256(payload)\n';(tree/'good.py').write_bytes(valid)
 def run(name,manifest,hraw=False):
  m=td/(name+'.manifest.json');o=td/(name+'.report.json')
  m.write_bytes(manifest if hraw else json.dumps(manifest).encode())
  q=subprocess.run([sys.executable,'-I','-S','-B',str(root/'scripts/depth-inventory.py'),'--manifest',str(m),'--data-root',str(tree),'--output',str(o),'--enable-python-source','--python',sys.executable,'--redact'],capture_output=True,timeout=30)
  r=json.loads(o.read_bytes());ns['validate_report'](r)
  return q.returncode,r
 def manifest(files):return {'version':1,'files':[{'path':path,'sha256':digest} for path,digest in files]}
 def reject(name,doc,hraw=False):
  rc,r=run(name,doc,hraw)
  return rc==2 and r['status']=='rejected' and not r['files'] and r['observations']==0,{'exit':rc,'status':r['status'],'rows':len(r['files'])}
 ok,actual=reject('truncated',b'{"version":1,"files":[',True);add('09-19-truncated',ok,actual)
 ok,actual=reject('oversized-manifest',b' '*((1024*1024)+1),True);add('09-19-oversize-manifest',ok,actual)
 big=b'#'+b'x'*(1024*1024+1);(tree/'big.py').write_bytes(big)
 ok,actual=reject('oversized-source',manifest([('big.py',sha(big))]));add('09-19-oversize-file',ok,actual)
 invalid=b'import hashlib\n#\xff\n';(tree/'invalid.py').write_bytes(invalid)
 ok,actual=reject('invalid-utf8',manifest([('invalid.py',sha(invalid))]));add('09-20-invalid-input-utf8',ok,actual)
 # Host Unicode normalization: two canonically equivalent spellings are
 # distinct POSIX filenames here. Report behavior, no macOS/Windows claim.
 nfc='caf\u00e9.py';nfd=unicodedata.normalize('NFD',nfc)
 try:
  (tree/nfc).write_bytes(valid);(tree/nfd).write_bytes(valid)
  distinct=(tree/nfc).stat().st_ino!=(tree/nfd).stat().st_ino
  rc,r=run('unicode-normalization',manifest([(nfc,sha(valid)),(nfd,sha(valid))]))
  rows.append({'id':'09-20-unicode-normalization','state':'partial','mode':'actual-posix-path-behavior','actual':{'nfcNfdDistinctOnHost':distinct,'exit':rc,'status':r['status'],'rows':len(r['files']),'note':'No cross-platform normalization equivalence asserted; scanner may admit distinct POSIX names.'}})
 except OSError:rows.append({'id':'09-20-unicode-normalization','state':'skip','mode':'host-filesystem','actual':{'reason':'filesystem cannot represent both forms'}})
 # Explicit traversal, absolute and Windows-style input names must reject.
 for name,path in [('traversal','../good.py'),('absolute',str(tree/'good.py')),('windows','C:\\fixture.py'),('dot','./good.py')]:
  ok,actual=reject(name,manifest([(path,sha(valid))]));add('09-24-'+name,ok,actual)
 (tree/'link.py').symlink_to(tree/'good.py')
 ok,actual=reject('symlink',manifest([('link.py',sha(valid))]));add('09-24-symlink',ok,actual)
 (tree/'Foo.py').write_bytes(valid);(tree/'foo.py').write_bytes(valid)
 distinct=(tree/'Foo.py').stat().st_ino!=(tree/'foo.py').stat().st_ino
 if distinct:
  ok,actual=reject('case-collision',manifest([('Foo.py',sha(valid)),('foo.py',sha(valid))]));add('09-27-case-collision',ok,actual)
 else:rows.append({'id':'09-27-case-collision','state':'skip','mode':'host-filesystem','actual':{'reason':'host case-insensitive'}})
 rc,r=run('healthy-recovery',manifest([('good.py',sha(valid))]));add('09-25-admission-recovery',rc==0 and r['status']=='complete' and r['observations']>0,{'exit':rc,'status':r['status'],'observations':r['observations']})
 # Existing bounded process transport: generated oversized request and output,
 # plus actual process-group timeout with a trusted sleeping child.
 bounded=ns['bounded_process']
 try:bounded([sys.executable,'-c','pass'],request={'x':'a'*(12*1024*1024+1)},timeout=2);bad=False
 except ValueError:bad=True
 add('09-19-worker-input-budget',bad,{'requestBytesAbove':12*1024*1024},'actual-bounded-transport-control')
 try:bounded([sys.executable,'-c','import sys;sys.stdout.write("x"*100000)'],timeout=2,output_limit=1024);bad=False
 except ValueError:bad=True
 add('09-19-worker-output-budget',bad,{'maxOutput':1024,'generatedOutput':100000},'actual-bounded-transport-control')
 pidfile=td/'childpid'
 cmd='import subprocess,sys,time; p=subprocess.Popen([sys.executable,"-c","import time;time.sleep(60)"]);open(sys.argv[1],"w").write(str(p.pid));time.sleep(60)'
 timed=False;t=time.monotonic()
 try:bounded([sys.executable,'-c',cmd,str(pidfile)],timeout=1,output_limit=1024)
 except subprocess.TimeoutExpired:timed=True
 elapsed=round((time.monotonic()-t)*1000,3)
 childStopped=None
 if os.name!='nt' and pidfile.is_file():
  pid=int(pidfile.read_text());state=P(f'/proc/{pid}/stat')
  for i in range(20):
   if not state.exists():childStopped=True;break
   try:
    code=state.read_text().split(') ',1)[1][0]
    if code=='Z':childStopped=True;break
   except (OSError,IndexError):childStopped=True;break
   time.sleep(.05)
  if childStopped is None:childStopped=False
 add('09-22-timeout-cleanup',timed and childStopped is not False,{'timeoutRaised':timed,'elapsedMs':elapsed,'childNoLongerRunning':childStopped,'note':'timeout cleanup measured; external user cancellation signal not exercised'},'actual-trusted-process-group-control')
 print(json.dumps({'version':1,'platform':sys.platform,'results':rows,'counts':{s:sum(r['state']==s for r in rows) for s in ('pass','fail','partial','skip')}},indent=2))
sys.exit(1 if any(r['state']=='fail' for r in rows) else 2 if any(r['state'] in ('partial','skip') for r in rows) else 0)
