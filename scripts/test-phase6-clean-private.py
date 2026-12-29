#!/usr/bin/env python3
"""Independent local scanner privacy replay using supplied loader and genuine Linux PTY.
Never change product terminal checks. Source fixture is generated inert data.
"""
import argparse, hashlib, json, os, pathlib, subprocess, tempfile, sys, shutil, pty, errno
P=pathlib.Path
sha=lambda b:hashlib.sha256(b).hexdigest()
def main():
 p=argparse.ArgumentParser();p.add_argument('candidate',type=P);p.add_argument('new_output',type=P);a=p.parse_args()
 root=a.candidate.resolve();out=a.new_output.resolve();out.mkdir()
 node=shutil.which('node');fixture=out/'fixture';fixture.mkdir();home=out/'home';home.mkdir()
 sentinel='private-canary-clean-1109';name='owner-only-clean-name.js'
 for i in range(64):(fixture/f'inert{i}.js').write_text('export const inert=1;\n')
 (fixture/name).write_text("import crypto from 'node:crypto'; crypto.createHash('sha256'); // "+sentinel)
 common=[node,'--disable-warning=MODULE_TYPELESS_PACKAGE_JSON','--import','./scripts/test-phase1-writer-loader.mjs','scripts/cli.ts',str(fixture),'--scale-project']
 env={'PATH':os.pathsep.join([str(P(node).resolve().parent),str(P(sys.executable).resolve().parent),os.defpath]),'HOME':str(home),'TMPDIR':str(home),'TZ':'UTC','NO_COLOR':'1','QS_PHASE1_RUNTIME':str(root),'QS_PHASE1_SOURCE_ROOT':str(root),'PYTHONDONTWRITEBYTECODE':'1','GIT_CONFIG_NOSYSTEM':'1','GIT_CONFIG_GLOBAL':os.devnull}
 checks=[]
 def check(id,ok,observed):checks.append(dict(id=id,ok=bool(ok),observed=observed))
 def pipe(args,over=None):return subprocess.run(common+args,cwd=root,env=env|(over or {}),capture_output=True,stdin=subprocess.DEVNULL,timeout=90)
 def term(args,over=None):
  # Real operating-system terminal device, not process property patching.
  master,slave=pty.openpty()
  try:
   r=subprocess.run(common+args,cwd=root,env=env|(over or {}),stdin=slave,stdout=slave,stderr=slave,timeout=90)
   os.close(slave);slave=None
   data=bytearray()
   while len(data)<4096:
    try:
     b=os.read(master,4096-len(data))
     if not b:break
     data.extend(b)
    except OSError as e:
     if e.errno==errno.EIO:break
     raise
   return r.returncode,bytes(data).strip()
  finally:
   os.close(master)
   if slave is not None:os.close(slave)
 public=pipe(['--format','json']);report=json.loads(public.stdout)
 sites=[l for item in report['inventory'] for l in item['locations']]
 check('public-protected-locations',public.returncode==0 and len(sites)==1 and sites[0]['evidenceScope']=='metadata-only' and not report['provenance']['sourceFiles'],'protected public item has anonymous site and no source provenance')
 site=sites[0]
 for id,flags in [('protected',[]),('redact',['--redact']),('aggregate',['--scale-summary'])]:
  q=pipe(['--format','json',*flags]);check('public-'+id,q.returncode==0 and all(t.encode() not in q.stdout+q.stderr for t in (name,sentinel,str(fixture))),f'actual CLI exit {q.returncode}; synthetic private source marker, absolute path and filename absent')
 lookup=['--lookup-private-site',site['id']]
 refused=b'quantumsafe: Private scan or lookup refused or incomplete.'
 target=out/'forbidden.json'
 for id,flags in [('redirected',[]),('output',['--output',str(target)]),('summary',['--scale-summary']),('format',['--format','json']),('duplicate-selector',lookup),('duplicate-mode',['--scale-project']),('redact',['--redact'])]:
  q=pipe(lookup+flags);check('lookup-'+id,q.returncode==2 and not q.stdout and q.stderr.strip()==refused and not target.exists(),f'actual CLI exit {q.returncode}; safe diagnostic and no unauthorized output')
 code,data=term(lookup);check('lookup-tty-positive',code==0 and data.decode()==f'Current protected site (relative to scan root): "{name}", line 1, column {site["column"]}','genuine OS terminal exact current-run relative site disclosure only')
 for id,argv,extra in [('ci',lookup,{'CI':'1'}),('tty-repeat-mode',lookup+['--scale-project'],{}),('tty-ordinal',['--lookup-private-site','file-0001'],{}),('tty-unknown',['--lookup-private-site','qs1-'+'0'*64],{})]:
  code,data=term(argv,extra);check('lookup-'+id,code==2 and data==refused,f'actual terminal exit {code}; safe diagnostic')
 (fixture/'malformed.js').write_bytes(b'\xff')
 code,data=term(lookup);check('lookup-incomplete',code==2 and data==refused,'malformed input invalidates lookup')
 with (out/'checks.jsonl').open('x') as f:
  for x in checks:f.write(json.dumps(x,sort_keys=True)+'\n')
 print('critical privacy',sum(x['ok'] for x in checks),'/',len(checks))
 return int(not all(x['ok'] for x in checks))
if __name__=='__main__':raise SystemExit(main())
