"""Native XXL synthetic systems controls, no fixture execution.
Run on either baseline or candidate with --checkout. Output contains only counts/state.
"""
import argparse, hashlib, json, os, pathlib, runpy, shutil, subprocess, sys, tempfile, threading, time
P=pathlib.Path
p=argparse.ArgumentParser();p.add_argument('--checkout',required=True,type=P);p.add_argument('--skip-cli',action='store_true');a=p.parse_args();root=a.checkout.resolve()
depth=runpy.run_path(str(root/'scripts/depth-inventory.py'),run_name='xxl_depth')
cache=runpy.run_path(str(root/'scripts/depth-systems-cache.py'),run_name='xxl_cache')
sha=lambda b:hashlib.sha256(b).hexdigest()
rows=[]
def add(id,expected,ok,actual,mode='native'):
 rows.append({'id':id,'state':'pass' if ok else 'fail','expected':expected,'observed':str(actual),'mode':mode})
def skip(id,reason):
 rows.append({'id':id,'state':'skip','expected':'native evidence','observed':reason,'mode':'native'})
def throws(f,kind=Exception):
 try:f();return False
 except kind:return True
def command(code,*args):return [sys.executable,'-I','-S','-B','-c',code,*args]
with tempfile.TemporaryDirectory(prefix='xxl-systems-') as tmp:
 td=P(tmp).resolve();tree=td/'synthetic-root';tree.mkdir();store=td/'cache';store.mkdir()
 contents={'app/a.py':b'import hashlib\nhashlib.sha256(value)\n','worker/b.py':b'import hashlib\nhashlib.sha512(value)\n','app/nested/main.py':b'import hashlib\nhashlib.md5(value)\n','vendor/no.py':b'import hashlib\nhashlib.sha1(value)\n','build/no.py':b'import hashlib\nhashlib.sha1(value)\n','custom/ignore/no.py':b'import hashlib\nhashlib.sha1(value)\n'}
 for name,b in contents.items():
  f=tree/name;f.parent.mkdir(parents=True,exist_ok=True);f.write_bytes(b)
 def manifest(names):
  return {'version':1,'files':[{'path':n,'sha256':sha((tree/n).read_bytes())} for n in names]}
 def scan(names):
  m=td/'manifest.json';out=td/'report.json'
  if out.exists():out.unlink()
  m.write_text(json.dumps(manifest(names)))
  q=subprocess.run([sys.executable,'-I','-S','-B',str(root/'scripts/depth-inventory.py'),'--manifest',str(m),'--data-root',str(tree),'--output',str(out),'--enable-python-source','--python',sys.executable,'--redact'],capture_output=True,timeout=45)
  x=json.loads(out.read_bytes());depth['validate_report'](x);return q.returncode,x
 if not a.skip_cli and shutil.which('node') and (root/'node_modules/typescript/package.json').is_file():
  q=subprocess.run(['node','--disable-warning=MODULE_TYPELESS_PACKAGE_JSON','--import',(root/'scripts/pq-test-register.mjs').as_uri(),str(root/'scripts/systems-cli-runner.mjs'),str(root),str(tree),'--format','json','--exclude','custom/ignore','--python-syntax',sys.executable],capture_output=True,timeout=30)
  x=json.loads(q.stdout); names={r['path'] for r in x['coverage']['skipped']}; inventory={r['algorithm']:r for r in x['inventory']}; found=set(inventory)
  add('19-01','both independently rooted workspaces scanned',{'SHA-256','SHA-512'}<=found,sorted(found))
  add('19-02','vendor subtree pruned','vendor' in names and 'SHA-1' not in found,{'vendorExcluded':'vendor' in names,'sha1Observed':'SHA-1' in found})
  add('19-03','build generated mirror excluded','build' in names,{'buildExcluded':'build' in names})
  add('19-04','nested application operation retained','MD5' in found,sorted(found))
  add('19-09','explicit exclusion wins over recursive discovery','custom/ignore' in names,{'customExcluded':'custom/ignore' in names})
 else:
  for id in ('19-01','19-02','19-03','19-04','19-09'):skip(id,'actual CLI parser kit unavailable')
 rc,report=scan(['app/a.py','worker/b.py'])
 add('19-05','explicit distinct source roots yield two independent rows',len(report['files'])==2 and report['observations']==2,{'exit':rc,'files':len(report['files']),'observations':report['observations']})
 # Same provider module basename under different packages must not join: each direct call retained, no package-level inference.
 for n,b in {'one/__init__.py':b'','one/provider.py':b'from hashlib import sha256 as digest\n','two/__init__.py':b'','two/provider.py':b'from hashlib import sha512 as digest\n','main.py':b'from one.provider import digest as a\nfrom two.provider import digest as b\na(value)\nb(value)\n'}.items():
  f=tree/n;f.parent.mkdir(parents=True,exist_ok=True);f.write_bytes(b)
 rc,r=scan(['one/__init__.py','one/provider.py','two/__init__.py','two/provider.py','main.py'])
 fam={x['family'] for x in r['distribution']};add('19-06','two independent package providers yield both distinct digest families',{'SHA-256','SHA-512'}<=fam,{'exit':rc,'families':sorted(fam),'observations':r['observations']})
 for n in ('Case.py','case.py'):(tree/n).write_bytes(contents['app/a.py'])
 if (tree/'Case.py').stat().st_ino!=(tree/'case.py').stat().st_ino:
  # direct admission rather than broad rooted walk; portable conservative manifest collision guard
  m=td/'collision.json';m.write_text(json.dumps(manifest(['Case.py','case.py'])))
  add('19-07','explicit admitted manifest rejects case-fold collision',throws(lambda:depth['admit'](m,tree),ValueError),'case-fold manifest rejected' if throws(lambda:depth['admit'](m,tree),ValueError) else 'accepted')
 else:skip('19-07','host cannot represent case-distinct members')
 (tree/'outside.py').write_text('from omitted_provider import digest\ndigest(value)\n')
 (td/'omitted_provider.py').write_text('from hashlib import sha256 as digest\n')
 rc,r=scan(['outside.py'])
 add('19-08','provider outside approved root cannot establish bound crypto operation',r['observations']==0,{'exit':rc,'observations':r['observations'],'status':r['status']})
 # Cache key contract: actual synthetic files, explicit caller-owned membership.
 dig=lambda s:sha(s.encode())
 def key(names,**kw):
  opts={'project_root':tree,'project_nonce':'synthetic-xxl-systems','files':manifest(names)['files'],'options':{'redact':True},'config_digest':dig('config-a'),'scanner_digest':dig('scanner-a'),'parser_digest':dig('parser-a'),'toolchain':{'python':sys.version.split()[0]}}
  opts.update(kw);return cache['build_key'](**opts)
 k0=key(['app/a.py','worker/b.py']);C=cache['SyntheticReceiptCache'](store,depth['validate_report'])
 did=C.put(k0,report);old=C.get(k0)
 (tree/'app/a.py').write_text('import hashlib\nhashlib.sha384(value)\n')
 k1=key(['app/a.py','worker/b.py'])
 add('19-10','leaf content edit invalidates cache identity',did and old==report and k1!=k0 and C.get(k1) is None,{'stored':did,'identityChanged':k0!=k1,'miss':C.get(k1)is None})
 oldkey=key(['one/provider.py','main.py']);(tree/'one/provider.py').write_text('from hashlib import sha384 as digest\n');newkey=key(['one/provider.py','main.py'])
 add('19-11','shared-provider edit changes whole project key',oldkey!=newkey and C.get(newkey)is None,{'changed':oldkey!=newkey})
 before=key(['main.py']);(tree/'main.py').write_text('value=1\n');after=key(['main.py'])
 add('19-12','removing import invalidates caller identity',before!=after,{'changed':before!=after})
 old=key(['worker/b.py']);(tree/'worker/b.py').rename(tree/'worker/renamed.py');renamed=key(['worker/renamed.py'])
 add('19-13','rename changes project key at equal bytes',old!=renamed,{'changed':old!=renamed})
 add('19-14','root config digest participates in cache identity',key(['main.py'])!=key(['main.py'],config_digest=dig('config-b')),'config changes identity')
 add('19-15','parser version digest participates in cache identity',key(['main.py'])!=key(['main.py'],parser_digest=dig('parser-b')),'controlled parser fingerprint mutation','synthetic')
 add('19-16','removed generated member invalidates membership',key(['main.py','build/no.py'])!=key(['main.py']),'membership change invalidates')
 add('19-17','ignore option changes identity',key(['main.py'],options={'exclude':['a']})!=key(['main.py'],options={'exclude':['b']}),'option change invalidates')
 corrupt=store/(k0+'.json');corrupt.write_bytes(b'{"unfinished":')
 add('19-18','corrupt entry is miss; verified report replaces it',C.get(k0)is None and C.put(k0,report) and C.get(k0)==report,'miss then replace')
 # Separate new verified membership contract rejects stale caller hash; absent in baseline.
 stale=manifest(['main.py'])['files'];(tree/'main.py').write_text('value=2\n')
 verify=cache.get('verified_key')
 try:
  if verify is None:valid=False
  else:
   opts={'project_root':tree,'project_nonce':'synthetic-xxl-systems','files':stale,'options':{},'config_digest':dig('config-a'),'scanner_digest':dig('scanner-a'),'parser_digest':dig('parser-a'),'toolchain':{}}
   valid=throws(lambda:verify(**opts),ValueError)
  add('20-09','verified cache-key input rejects stale digest',valid,{'verifiedKeyPresent':verify is not None,'staleRejected':valid})
  if verify is not None:
   opts['files']=manifest(['main.py'])['files']
   add('AUX-verified-positive','current explicit member verifies and derives identical key',verify(**opts)==cache['build_key'](**opts),'valid exact member')
   (tree/'link-key.py').symlink_to(tree/'main.py')
   opts['files']=manifest(['link-key.py'])['files']
   add('AUX-verified-link','symlink member is rejected even when target bytes match digest',throws(lambda:verify(**opts),ValueError),'symlink rejected')

 except Exception: add('20-09','verified cache-key input rejects stale digest',False,'unexpected validation failure')
 # transport control: trusted host only, scanner code not target snippets
 bounded=depth['bounded'];proc=depth['bounded_process']
 add('20-02','oversized request rejected before child startup',throws(lambda:proc(command('pass'),{'large':'x'*(12*1024*1024)},timeout=1),ValueError),'12 MiB + envelope rejected')
 add('20-03','truncated response rejected by actual JSON parser',throws(lambda:bounded(command('print("{")'),timeout=2),ValueError),'truncated rejected')
 add('20-04','duplicate JSON keys rejected',throws(lambda:bounded(command('print(\'{"version":1,"version":2}\')'),timeout=2),ValueError),'duplicate key rejected')
 add('20-06','invalid UTF8 response rejected',throws(lambda:bounded(command('import sys;sys.stdout.buffer.write(b"\\xff")'),timeout=2),UnicodeError),'invalid bytes rejected')
 m=td/'outside.json';m.write_text(json.dumps({'version':1,'files':[{'path':'../omitted_provider.py','sha256':dig('bad')}]}))
 add('20-08','explicit path escape rejected before parsing',throws(lambda:depth['admit'](m,tree),ValueError),'path traversal rejected')
 add('20-10','startup failure remains observable, no synthetic response',throws(lambda:proc([str(td/'absent-executable')],timeout=1),OSError),'missing executable')
 start=time.monotonic();timed=throws(lambda:proc(command('import time;time.sleep(5)'),timeout=.2),subprocess.TimeoutExpired)
 add('20-11','actual sleeping trusted child hits deadline',timed and time.monotonic()-start<4,{'deadline':timed,'ms':round((time.monotonic()-start)*1000)})
 ev=threading.Event();timer=threading.Timer(.15,ev.set);timer.start();started=time.monotonic()
 try:
  c=proc(command('import time;time.sleep(5)'),timeout=2,cancel_event=ev);cancelled=False
 except TypeError:cancelled=False
 except Exception as e:cancelled=type(e).__name__=='ProcessCancelled'
 timer.join()
 add('20-12','actual explicit cancellation event stops the child promptly',cancelled and time.monotonic()-started<1.5,{'cancelled':cancelled,'ms':round((time.monotonic()-started)*1000)})
 pidfile=td/'child.pid';childspawn='import subprocess,sys,time; p=subprocess.Popen([sys.executable,"-c","import time;time.sleep(30)"]);open(sys.argv[1],"w").write(str(p.pid));time.sleep(30)'
 def stopped(f):
  if not f.is_file() or os.name=='nt':return None
  pid=int(f.read_text())
  for i in range(20):
   try:
    if (P('/proc')/str(pid)/'stat').read_text().split(') ',1)[1][0]=='Z':return True
   except FileNotFoundError:return True
   time.sleep(.03)
  return False
 timed=throws(lambda:proc(command(childspawn,str(pidfile)),timeout=.5),subprocess.TimeoutExpired)
 clean=stopped(pidfile)
 add('20-13','timeout kills in-group descendant as well as parent',timed and clean is True,{'deadline':timed,'childStopped':clean})
 raw,rc=proc(command('print("healthy")'),timeout=2)
 add('20-14','fresh process after fault returns exact successful output',rc==0 and raw==b'healthy\n',{'exit':rc,'exact':raw==b'healthy\n'})
 answers=[]
 def concurrent(i):
  raw,rc=proc(command('import sys;print(sys.argv[1])',str(i)),timeout=3);answers.append((i,raw,rc))
 ts=[threading.Thread(target=concurrent,args=(i,)) for i in (1,2)]
 for t in ts:t.start()
 for t in ts:t.join()
 add('20-15','parallel independent child output identities cannot cross',sorted(answers)==[(1,b'1\n',0),(2,b'2\n',0)],{'matched':sum(raw==f'{i}\n'.encode() and rc==0 for i,raw,rc in answers)})
 add('20-16','stdout over cap stops child, no partial success',throws(lambda:proc(command('import sys;sys.stdout.write("x"*100000)'),timeout=2,output_limit=256),ValueError),'overflow rejected')
 # parent exits successfully, descendant keeps stdout open: never report success.
 orphan=td/'orphan.pid';cmd='import subprocess,sys; p=subprocess.Popen([sys.executable,"-c","import time;time.sleep(30)"]);open(sys.argv[1],"w").write(str(p.pid));print("{}")'
 bad=throws(lambda:proc(command(cmd,str(orphan)),timeout=1),ValueError)
 add('20-18','successful parent with live in-group stdout descendant is rejected and cleaned',bad and stopped(orphan) is True,{'rejected':bad,'childStopped':stopped(orphan)})
 add('20-21','nonzero non-incomplete child status cannot be consumed as JSON success',throws(lambda:bounded(command('import sys;print("{}");sys.exit(1)'),timeout=2),ValueError),'exit 1 rejected')
 # report partial source in same admitted input; direct score remains null.
 (tree/'invalid.py').write_text('def broken(:\n')
 rc,part=scan(['invalid.py','worker/renamed.py'])
 add('20-19','bad source sibling preserves valid unrelated observation and partial status',rc==2 and part['status']=='partial' and part['observations']>=1,{'exit':rc,'status':part['status'],'observations':part['observations']})
 add('20-27','degraded inventory cannot receive score or readiness',part['score'] is None and part['readiness'] is None,{'score':part['score'],'readiness':part['readiness']})
print(json.dumps({'version':1,'results':rows,'counts':{x:sum(r['state']==x for r in rows) for x in ('pass','fail','skip')}},sort_keys=True))
sys.exit(1 if any(r['state']=='fail' for r in rows) else 2 if any(r['state']=='skip' for r in rows) else 0)
