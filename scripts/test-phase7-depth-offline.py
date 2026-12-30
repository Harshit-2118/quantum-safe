"""Supplemental original sealed development replay with an allowlisted PATH.
The host advertises a wrong executable named go. Exclude it, never fabricate
Go results. Preserve original depth failure separately; actual Node/Python/Java.
"""
import argparse,hashlib,json,os,pathlib,shutil,subprocess,sys,tempfile
P=pathlib.Path
p=argparse.ArgumentParser();p.add_argument('root',type=P);p.add_argument('out',type=P);a=p.parse_args();r=a.root.resolve();out=a.out.resolve();out.mkdir()
n=shutil.which('node');j=shutil.which('java');assert n
with tempfile.TemporaryDirectory(prefix='p7-allowlisted-tools-') as t:
 b=P(t)
 for name,path in [('node',n),('python3',sys.executable),('python',sys.executable),('java',j)]:
  if path:(b/name).symlink_to(P(path).resolve())
 env=dict(os.environ,PATH=str(b),GOPROXY='off',GOSUMDB='off',GOTOOLCHAIN='local',GOENV='off',PYTHONDONTWRITEBYTECODE='1',QS_PHASE1_RUNTIME=str(r),QS_PHASE1_SOURCE_ROOT=str(r))
 assert shutil.which('go',path=env['PATH']) is None
 cmd=[n,'--disable-warning=MODULE_TYPELESS_PACKAGE_JSON','--import',(r/'scripts/pq-test-register.mjs').as_uri(),'scripts/depth-controls/depth-blind-runner.mjs',str(r),sys.executable]
 try:
  q=subprocess.run(cmd,cwd=r,env=env,capture_output=True,timeout=360);rc=q.returncode;so=q.stdout;se=q.stderr
 except subprocess.TimeoutExpired as e:rc=124;so=e.stdout or b'';se=e.stderr or b''
 (out/'stdout').write_bytes(so);(out/'stderr').write_bytes(se)
 result={'exit':rc,'mode':'alternate-path-filtered-Go-unavailable','stdoutSha256':hashlib.sha256(so).hexdigest(),'stderrSha256':hashlib.sha256(se).hexdigest(),'stdoutBytes':len(so),'stderrBytes':len(se),'go':'unavailable','javaExecutablePresent':bool(j)}
 try:
  x=json.loads(so);result['summary']=x.get('summary',{});result['counts']=x.get('counts',{});result['caseCount']=len(x.get('results',[]));result['byLanguage']=x.get('byLanguage',{})
 except ValueError:result['summary']='missing or invalid receipt'
 (out/'summary.json').write_text(json.dumps(result,sort_keys=True)+'\n');print(json.dumps(result,sort_keys=True))
sys.exit(rc)
