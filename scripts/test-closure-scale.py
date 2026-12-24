"""Named scale/transport controls and actual benchmark receipt interpretation.
No target source executed; exact generated corpus only. A rooted partial result
is not a complete project graph and a segmented scan is never a rooted scan.
"""
import argparse,concurrent.futures,hashlib,json,pathlib,runpy,subprocess,sys,tempfile,threading,time
P=pathlib.Path;p=argparse.ArgumentParser();p.add_argument('--checkout',required=True,type=P);p.add_argument('--scale-receipt',required=True,type=P);p.add_argument('--warm-receipt',required=True,type=P);a=p.parse_args()
root=a.checkout.resolve();ns=runpy.run_path(str(root/'scripts/depth-inventory.py'));proc=ns['bounded_process'];rows=[]
s=json.loads(a.scale_receipt.read_bytes());w=json.loads(a.warm_receipt.read_bytes())
def add(id,expected,actual,ok=None,reason=None):
 rows.append({'id':id,'state':('pass' if ok else 'fail') if ok is not None else 'disputed','expected':expected,'observed':actual,**({'reason':reason} if reason else {})})
def py(code):return [sys.executable,'-I','-S','-B','-c',code]
def scanner(src,timeout=6):
 # Trusted worker AST parsing only; source supplied as inert string JSON.
 code='import ast,json,runpy,sys;src=json.load(sys.stdin);m=runpy.run_path(sys.argv[1]);r=m["analyze_flow"](ast.parse(src),src,"fixture.py");print(json.dumps([x["algorithm"] for x in r["calls"]]))'
 raw,rc=proc(py(code)+[str(root/'src/lib/python-flow.py')],src,timeout=timeout);return rc,json.loads(raw)
def attempt(f,cls):
 try:f();return False
 except cls:return True
A='import hashlib\nhashlib.sha256(data)\n';B='import hashlib\nhashlib.sha512(data)\n';C='import hashlib\nhashlib.sha384(data)\n'
r=scanner(A);add('73-01','fresh trusted CPython AST worker returns exact SHA256 operation',r,r==(0,['SHA-256']))
r=scanner(B);add('73-02','different cold source yields SHA512 without stale SHA256',r,r==(0,['SHA-512']))
timed=attempt(lambda:proc(py('import time;time.sleep(2)'),timeout=.1),subprocess.TimeoutExpired);r=scanner(C);add('73-03','actual process deadline and subsequent healthy parser',{'timeout':timed,'healthy':r},timed and r==(0,['SHA-384']))
for r in w['results']:rows.append(r)
by={r['files']:r['runs'] for r in s['rooted']['results']}
def exact(r,n):return r.get('totalFilesScanned')==n and r.get('findings')==n//5 and r.get('exit') in (0,2)
def complete(r,n):return exact(r,n) and r.get('exit')==0 and r.get('incomplete') is False
a100=by[100];a1000=by[1000];a10k=by[10000];seg=s['segmented'].get('samples',[])
add('73-07','rooted 100-file actual CLI complete exact 20 findings',a100[0],complete(a100[0],100))
add('73-08','repeated cold-process 100-file projections deterministic',{'samples':a100},len(a100)>=2 and all(complete(x,100) for x in a100) and len({x['projectionSha256'] for x in a100})==1)
# Force actual scanner process to hit budget before input admission; recovery
# is a distinct fresh 100-member measured invocation from the same harness.
with tempfile.TemporaryDirectory(prefix='closure-scale-deadline-') as tmp:
 tree=P(tmp)
 for i in range(100):(tree/f'{i:03}.py').write_text(A if i%5==0 else 'x=1\n')
 argv=['node','--disable-warning=MODULE_TYPELESS_PACKAGE_JSON','--import',(root/'scripts/pq-test-register.mjs').as_uri(),str(root/'scripts/systems-cli-runner.mjs'),str(root),str(tree),'--format','json','--redact','--python-syntax',sys.executable]
 stopped=attempt(lambda:proc(argv,timeout=.01),subprocess.TimeoutExpired)
 raw,rc=proc(argv,timeout=30);out=json.loads(raw);q=out['summary']
 add('73-09','100-file actual scan stopped then fresh same fixture succeeds',{'stopped':stopped,'recoveryExit':rc,'files':q.get('totalFilesScanned'),'findings':q.get('totalFindings')},stopped and rc==0 and q.get('totalFilesScanned')==100 and q.get('totalFindings')==20)
add('73-10','rooted 1000 all files and 200 findings, explicit partial allowed',a1000[0],exact(a1000[0],1000))
add('73-11','rooted 1000 repeated projected report equality; no false completeness',{'samples':a1000},len(a1000)>=2 and all(exact(x,1000) for x in a1000) and len({x['projectionSha256'] for x in a1000})==1)
add('73-12','1000-file spill graph partial explicit, never report clean when graph limited',a1000[0],exact(a1000[0],1000) and a1000[0].get('exit')==2 and a1000[0].get('incomplete') is True)
seg0=seg[0] if seg else {}
add('73-13','10000 segmented input rows exact, never rooted equivalence',seg0,seg0.get('files')==seg0.get('parsed')==10000 and seg0.get('findings')==2000 and seg0.get('partial') is True)
add('73-14','segmented benchmark labels partition scope, one sample is not a distribution',s['segmented'].get('workload',{}),s['segmented'].get('workload',{}).get('scope','').startswith('partitioned') and len(seg)==1)
add('73-15','10000 rooted budget stop explicit; separate segmented recovery',{'rooted':a10k[0],'segmentedParsed':seg0.get('parsed')},a10k[0].get('state')=='timeout-process-group-killed' and seg0.get('parsed')==10000 or exact(a10k[0],10000))
with tempfile.TemporaryDirectory(prefix='closure-scale-admit-') as tmp:
 t=P(tmp);data=t/'data';data.mkdir();f=data/'large.py';healthy=data/'healthy.py';healthy.write_text(A)
 def admitted(name,contents):
  q=data/name;q.write_bytes(contents);man=t/'manifest.json';man.write_text(json.dumps({'version':1,'files':[{'path':name,'sha256':hashlib.sha256(contents).hexdigest()}]}))
  return man
 exact_bytes=('#a\n'*(1024*1024//3)).encode();exact_bytes+=b' '*(1024*1024-len(exact_bytes))
 m=admitted('large.py',exact_bytes);x=ns['admit'](m,data)
 add('73-16','exact 1MiB source admitted by manifest bound',{'rows':len(x[1]),'bytes':len(exact_bytes)},len(x[1])==1)
 m=admitted('large.py',exact_bytes+b' ');bad=attempt(lambda:ns['admit'](m,data),ValueError)
 add('73-17','one byte above source admission budget explicitly rejected',{'rejected':bad,'bytes':len(exact_bytes)+1},bad)
 m=admitted('healthy.py',A.encode());x=ns['admit'](m,data);r=scanner(x[1][0]['source'])
 add('73-18','healthy independent admission succeeds after oversized rejection',{'rows':len(x[1]),'native':r},r==(0,['SHA-256']) and len(x[1])==1)
with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
 f=pool.submit(scanner,A);g=pool.submit(scanner,B);ar=f.result();br=g.result()
 add('73-19','two actual scanner processes concurrently preserve distinct algorithms',{'first':ar,'second':br},ar==(0,['SHA-256']) and br==(0,['SHA-512']))
 f=pool.submit(scanner,'def broken(\n');g=pool.submit(scanner,C)
 try:f.result();failed=False
 except (ValueError,TypeError):failed=True
 h=g.result();add('73-20','parser failure in one parallel session does not contaminate neighbor',{'failed':failed,'healthy':h},failed and h==(0,['SHA-384']))
 ev=threading.Event();timer=threading.Timer(.12,ev.set);timer.start()
 f=pool.submit(lambda:attempt(lambda:proc(py('import time;time.sleep(2)'),timeout=3,cancel_event=ev),ns['ProcessCancelled']));g=pool.submit(scanner,B)
 cancelled=f.result();h=g.result();timer.join()
 add('73-21','parallel cancellation does not cancel distinct native scan',{'cancelled':cancelled,'healthy':h},cancelled and h==(0,['SHA-512']))
ev=threading.Event();ev.set();blocked=attempt(lambda:proc(py('print("must-not-run")'),cancel_event=ev),ns['ProcessCancelled'])
add('73-22','pre-cancelled worker returns explicit cancellation before child startup',{'cancelled':blocked},blocked)
ev=threading.Event();timer=threading.Timer(.1,ev.set);timer.start();blocked=attempt(lambda:proc(py('import time;time.sleep(3)'),timeout=4,cancel_event=ev),ns['ProcessCancelled']);timer.join()
add('73-23','in-flight cancellation observed without successful receipt',{'cancelled':blocked},blocked)
r=scanner(A);add('73-24','fresh scanner after cancellation exact recovery; no stale success',r,r==(0,['SHA-256']))
with tempfile.TemporaryDirectory(prefix='closure-scale-roots-') as tmp:
 t=P(tmp);cache=runpy.run_path(str(root/'scripts/depth-systems-cache.py'));dig=lambda s:hashlib.sha256(s.encode()).hexdigest()
 for n in ('a','b'):(t/n).mkdir();(t/n/'same.py').write_text(A)
 def key(n):
  return cache['verified_key'](project_root=t/n,project_nonce='synthetic-closure',files=[{'path':'same.py','sha256':dig(A)}],options={},config_digest=dig('config'),scanner_digest=dig('scanner'),parser_digest=dig('parser'),toolchain={})
 ka,kb=key('a'),key('b');add('73-25','identical source and nonce in distinct roots yield distinct verified cache scope',{'distinct':ka!=kb},ka!=kb)
 (t/'b'/'same.py').write_text(B);x=attempt(lambda:key('b'),ValueError);add('73-26','changed bytes invalidate old digest in only affected root',{'staleRejected':x,'neighborSame':key('a')==ka},x and key('a')==ka)
 (t/'b'/'same.py').unlink();x=attempt(lambda:key('b'),ValueError);r=scanner((t/'a'/'same.py').read_text())
 add('73-27','missing root member rejects stale scope while admitted neighbor scans',{'missingRejected':x,'neighbor':r},x and r==(0,['SHA-256']))
print(json.dumps({'version':1,'results':rows,'counts':{k:sum(x['state']==k for x in rows) for k in ('pass','fail','disputed')},'scope':'actual source-only scanner controls; benchmark record supplied from separate scanner-owned runner, not whole process tree RSS'},sort_keys=True,separators=(',',':')))
raise SystemExit(1 if any(x['state']=='fail' for x in rows) else 2 if any(x['state']=='disputed' for x in rows) else 0)
