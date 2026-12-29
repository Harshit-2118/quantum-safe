#!/usr/bin/env python3
"""Inert actual scanner fault probes. Generated worker doubles are fault injectors
only; real scanner-owned Python worker is forwarded unchanged for wire mutations.
No target code executed, no TTY fabrication, no external services.
"""
import argparse, hashlib, importlib.util, json, os, pathlib, shutil, subprocess, sys, tempfile
ROOT=pathlib.Path(__file__).resolve().parents[1]
spec=importlib.util.spec_from_file_location('measure',ROOT/'scripts/test-phase6-scale-measure.py')
m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
P=pathlib.Path
PY=str(P(sys.executable).resolve())
def main():
 p=argparse.ArgumentParser();p.add_argument('--source-root',type=P,required=True);p.add_argument('--case',action='append');p.add_argument('--output',type=P,required=True);a=p.parse_args()
 root=a.source_root.resolve();out=a.output.resolve();assert root not in out.parents
 cases={};cache={}
 def add(id,expected,fn):cases[id]=(expected,fn)
 def scope(d,n):return d and d['totals']['discovered']==n
 with tempfile.TemporaryDirectory(prefix='qs-p6-fault-') as td:
  t=P(td); fixture=t/'inert';fixture.mkdir()
  files=m.workload('python-129');m.stage(fixture,files)
  def stub(mode):
   path=t/('worker-'+mode); marker=path.with_suffix('.started'); mut=path.with_suffix('.mutated')
   begin=f'#!{PY}\nimport os,sys,time,json,subprocess,pathlib\np=pathlib.Path({str(marker)!r})\nwith p.open("a") as h:h.write(str(os.getpid())+"\\n")\n'
   bodies={
    'nonzero':'sys.exit(17)\n',
    'nonzero-valid':'sys.stdout.write("{}");sys.exit(17)\n',
    'timeout':'time.sleep(25)\n',
    'truncated':'sys.stdout.buffer.write(b"{\\\"version\\\":1,\\\"files\\\":[")\n',
    'invalid-utf8':'sys.stdout.buffer.write(b"{\\\"x\\\":\\\"\\xff\\\"}")\n',
    'overflow':'sys.stdout.buffer.write(b"x"*(13*1024*1024))\n'}
   if mode in ('wrong-id','extra-member','missing-member'):
    mutate={'wrong-id':'d["files"]["unexpected-member.py"]=d["files"].pop(k)',
            'extra-member':'d["files"]["unexpected-member.py"]=d["files"][k]',
            'missing-member':'d["files"].pop(k)'}[mode]
    body=f'''raw=sys.stdin.buffer.read(24*1024*1024+1)
if len(raw)>24*1024*1024:sys.exit(1)
r=subprocess.run([sys.executable,*sys.argv[1:]],input=raw,capture_output=True,timeout=14)
if r.returncode:sys.exit(r.returncode)
d=json.loads(r.stdout)
if isinstance(d,dict) and isinstance(d.get("files"),dict) and d["files"] and isinstance(d.get("calls"),list):
    k=next(iter(d["files"]))
    {mutate}
    pathlib.Path({str(mut)!r}).write_text("1")
sys.stdout.write(json.dumps(d))
'''
   else:body=bodies[mode]
   path.write_text(begin+body);path.chmod(0o700);return path,marker,mut
  def probe(mode,mixed=False):
   key=(mode,mixed)
   if key in cache:return cache[key]
   if mode=='missing':exe=t/'nonexistent-parser';marker=mut=None
   else:exe,marker,mut=stub(mode)
   f=files;d=fixture
   if mixed:
    f={'a.py':b'import hashlib\nhashlib.sha512(b"x")\n','valid.js':b'import {createHash} from "node:crypto"; createHash("sha512");\n'}
    d=t/('mixed-'+mode);d.mkdir();m.stage(d,f)
   rec=m.invoke(root,d,f,'fault-'+mode,'aggregate',0,'probe',t,python_exe=exe)
   started=[int(x) for x in marker.read_text().splitlines()] if marker and marker.exists() else []
   alive=0
   for pid in set(started):
    try:os.kill(pid,0);alive+=1
    except ProcessLookupError:pass
    except PermissionError:alive+=1
   r={'exit':rec['measurement']['exit'],'stop':rec['measurement']['stop'],'seconds':rec['measurement']['elapsedSeconds'],'started':len(started),'liveAfter':alive,'actualWireMutation':bool(mut and mut.exists()),'data':rec['reduced'],'inputDigest':rec['inputDigest'],'stdoutSha256':rec['measurement']['stdoutSha256'],'stderrSha256':rec['measurement']['stderrSha256']}
   cache[key]=r;return r
  def reject(mode,mutate=False):
   r=probe(mode);d=r['data'];assert r['exit']==2 and not r['stop'] and d and d['incomplete'];assert d['totals']['graphAnalyzed']==0
   if mode!='missing':assert r['started']>0
   if mutate:assert r['actualWireMutation']
   return r
  # Native direct source collector in a parser-less disposable module copy.
  # Only three explicit scanner-owned files staged, no package installation.
  def parserless():
   if 'parserless' in cache:return cache['parserless']
   d=t/'parserless';d.mkdir()
   for name in ('recovery-inventory.mjs','recovery-javascript.mjs','recovery-python.py'):
    shutil.copyfile(root/'src/lib'/name,d/name)
   # Ensure the actual parser is absent in the isolated directory.
   (d/'probe.mjs').write_text('''import {collectRecoveryFacts,restrictRecoveryReport} from "./recovery-inventory.mjs";
const r=await collectRecoveryFacts([
{id:"inert-a",path:"entry.js",source:'import {createHash} from "node:crypto"; createHash("sha512"); // PRIVATE_P6_MARKER',language:"javascript"},
{id:"inert-b",path:"entry.py",source:'import hashlib\\nhashlib.sha512(b"x")\\n',language:"python"}],{python:process.argv[2]});
const restricted=restrictRecoveryReport(r);
console.log(JSON.stringify({jsStatus:r.files[0].status,jsFacts:r.files[0].facts.length,jsReasons:r.files[0].reasons,pyFacts:r.files[1].facts.length,restrictedPrivate:JSON.stringify(restricted).includes("PRIVATE_P6_MARKER")||JSON.stringify(restricted).includes("entry.js")}));
''')
   rr=subprocess.run([m.NODE,str(d/'probe.mjs'),PY],cwd=d,capture_output=True,timeout=25,env=m.environment(root,t))
   assert rr.returncode==0
   x=json.loads(rr.stdout);x['exit']=rr.returncode;cache['parserless']=x;return x
  def parser_unavailable():
   x=parserless();assert x['jsStatus']=='unavailable' and 'native-typescript-parser-unavailable-or-failed' in x['jsReasons'];return x
  def parser_safe():
   x=parserless();assert x['jsFacts']==0 and x['pyFacts']>0 and not x['restrictedPrivate'];return x
  add('37-01','missing TypeScript parser yields explicit unavailable source row (not empty success)',parser_unavailable)
  add('37-02','parser-less JS yields no provider facts while native Python sibling remains, restricted output no canary',parser_safe)
  add('37-05','unavailable explicit Python worker yields incomplete graph and no inferred graph coverage',lambda:reject('missing'))
  def mixed_fault():
   r=probe('missing',True);d=r['data'];assert r['exit']==2 and d and d['incomplete'] and d['languages']['python']['graphAnalyzed']==0 and d['languages']['javascript']['graphAnalyzed']==1;return r
  add('37-06','missing Python worker preserves separate valid native JS sibling',mixed_fault)
  add('37-07','actual timeout worker cannot publish authoritative graph',lambda:reject('timeout'))
  def timed_cleanup():
   r=reject('timeout');assert r['liveAfter']==0 and r['seconds']<90;return {'started':r['started'],'liveAfter':r['liveAfter'],'seconds':r['seconds']}
  add('37-08','timed-out actual worker no longer alive after bounded scanner exit',timed_cleanup)
  add('37-09','actual nonzero worker refused',lambda:reject('nonzero'))
  add('37-10','actual nonzero worker returning valid-looking JSON refused',lambda:reject('nonzero-valid'))
  add('37-11','truncated worker response cannot become authoritative graph',lambda:reject('truncated'))
  add('37-12','worker response with invalid UTF-8 rejected rather than replacement-character parsing',lambda:reject('invalid-utf8'))
  add('37-13','changed real graph response member ID rejected',lambda:reject('wrong-id',True))
  def wrong_member_partition():
   r=reject('wrong-id',True);d=r['data'];assert d['totals']['discovered']==129 and d['totals']['read']==129 and 'unexpected-member.py' not in json.dumps(d)
   assert d['languages']['python']['graphAnalyzed']==0 and d['totals']['withheld']==129
   return {'originalMembership':129,'unexpectedMemberAbsent':True,'withheld':129}
  add('37-14','wrong response ID neither adds member nor associates opaque public evidence to unexpected path',wrong_member_partition)
  add('37-15','extra real graph response member rejected',lambda:reject('extra-member',True))
  add('37-16','missing real graph response member rejected',lambda:reject('missing-member',True))
  add('37-19','oversized actual worker stdout refused without graph credit',lambda:reject('overflow'))
  def restart():
   failed=reject('nonzero');r=m.invoke(root,fixture,files,'restart','aggregate',0,'probe',t)
   x=r['reduced'];assert r['measurement']['exit']==0 and x and x['totals']['graphAnalyzed']==129 and not x['incomplete']
   return {'initialExit':failed['exit'],'restartExit':0,'graph':x['totals']['graphAnalyzed']}
  add('37-23','valid clean process after actual worker failure recovers full scope',restart)
  def stale_restart():
   failed=reject('truncated');r=m.invoke(root,fixture,files,'restart','inventory',1,'probe',t)
   x=r['reduced'];assert r['measurement']['exit']==0 and x and x['bound']==0 and x['withheld']>0
   return {'initialExit':failed['exit'],'restartExit':0,'publicWithheld':x['withheld'],'publicBound':0}
  add('37-24','restart above cap retains public withholding after truncated worker',stale_restart)
  # Distinct real redirected CLI guard: no invented positive TTY.
  def privacy():
   if 'privacy' in cache:return cache['privacy']
   d=t/'privacy';d.mkdir();ff={f'f{i:02}.js':b'export const x=1;\n' for i in range(64)};ff['PRIVATE-P6-PATH.js']=b'import {createHash} from "node:crypto";createHash("sha512"); // PRIVATE-P6-VALUE\n';m.stage(d,ff)
   args=[m.NODE,'--disable-warning=MODULE_TYPELESS_PACKAGE_JSON','--import','./scripts/test-phase1-writer-loader.mjs','scripts/cli.ts',str(d),'--scale-project']
   env=m.environment(root,t);rr=subprocess.run(args+['--format','json'],cwd=root,env=env,stdin=subprocess.DEVNULL,capture_output=True,timeout=30)
   assert rr.returncode==0 and b'PRIVATE-P6' not in rr.stdout+rr.stderr
   dct=json.loads(rr.stdout);loc=[x for row in dct['inventory'] for x in row['locations']];assert len(loc)==1 and loc[0]['evidenceScope']=='metadata-only'
   selector=loc[0]['id']
   states=[]
   for extra,e in [([],env),([],dict(env,CI='1')),(['--lookup-private-site',selector],env)]:
    q=subprocess.run(args+['--lookup-private-site',selector,*extra],cwd=root,env=e,stdin=subprocess.DEVNULL,capture_output=True,timeout=30)
    assert q.returncode==2 and not q.stdout and b'PRIVATE-P6' not in q.stderr and selector.encode() not in q.stderr
    states.append(q.returncode)
   result={'guardExits':states,'publicWithheld':1,'canaryAbsent':True,'actualRedirected':True,'noTTYFabricated':True}
   cache['privacy']=result;return result
  add('42-12','actual CLI redirected, CI and repeated selector refuse without path or ID disclosure',privacy)
  selected=a.case or list(cases);assert len(set(selected))==len(selected) and set(selected)<=set(cases)
  failures=0
  with out.open('x') as h:
   for id in selected:
    expected,fn=cases[id]
    try:observed=fn();state='pass'
    except (AssertionError,ValueError,TypeError,OSError,KeyError,subprocess.SubprocessError) as e:observed={'error':type(e).__name__};state='fail';failures+=1
    m.emit(h,{'id':id,'expected':expected,'state':state,'observed':observed})
  return int(bool(failures))
if __name__=='__main__':sys.exit(main())
