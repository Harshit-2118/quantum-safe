"""Explicit supplied offline adapter, not installed tsx/Next/browser qualification.
Original unified and historical qualification scripts remain unchanged; correct
wrong interpreter selection for historical Python rows and use original Phase1
test-only Next Request/Response shim for direct transport checks.
"""
import argparse, hashlib, json, os, pathlib, subprocess, sys
P=pathlib.Path
a=argparse.ArgumentParser();a.add_argument('--source-root',type=P,required=True);a.add_argument('--baseline',type=P,required=True);a.add_argument('--out',type=P,required=True);x=a.parse_args()
root=x.source_root.resolve();baseline=x.baseline.resolve();out=x.out.resolve();out.mkdir()
env=dict(os.environ,QS_PHASE1_RUNTIME=str(root),QS_PHASE1_SOURCE_ROOT=str(root),QS_PHASE1_PYTHON=sys.executable,PHASE1_SOURCE_ROOT=str(root),PHASE1_TYPESCRIPT=str(root/'node_modules/typescript/lib/typescript.js'),GOPROXY='off',GOSUMDB='off',GOTOOLCHAIN='local',npm_config_offline='true',NEXT_TELEMETRY_DISABLED='1',PYTHONDONTWRITEBYTECODE='1',TZ='UTC',LANG='C.UTF-8')
PYC=[sys.executable,'-I','-B']; NODE=['node','--disable-warning=MODULE_TYPELESS_PACKAGE_JSON']
LOADER=NODE+['--import','./scripts/test-phase1-writer-loader.mjs']
WEB=NODE+['--import','./scripts/test-phase1-upload-register.mjs']
jobs=[('comparison-cli',PYC+['scripts/test-report-comparison-cli.py','--runner',json.dumps(LOADER)],'adapter-actual-cli')]
for id,f in [('upload','test-phase1-upload.mjs'),('integration','test-phase1-integration.mjs'),('web','test-web-scan-coverage.ts'),('schema-web','test-web-coverage-schema.ts')]:
 jobs.append((id,WEB+['scripts/'+f],'adapter-native-request-response-shim' if id!='schema-web' else 'adapter-supplied-schema'))
jobs.append(('integration-web',WEB+['scripts/test-phase1-integration.mjs','--subset=web'],'adapter-native-request-response-shim'))
jobs.append(('integration-ui',WEB+['scripts/test-phase1-integration.mjs','--subset=ui'],'adapter-static-ui-state-no-browser'))
jobs.append(('schema-web-exact-loader',WEB+['--import','./scripts/test-phase7-web-schema-register.mjs','scripts/test-web-coverage-schema.ts'],'adapter-actual-supplied-ajv'))
jobs.append(('original-phase4-full',PYC+['scripts/test-scale-cli.py','--baseline',str(baseline),'--output',str(out/'phase4.jsonl')],'adapter-actual-cli'))
rows=[]
for id,cmd,mode in jobs:
 try:
  q=subprocess.run(cmd,cwd=root,env=env,stdin=subprocess.DEVNULL,capture_output=True,timeout=900)
  stdout,stderr,rc=q.stdout,q.stderr,q.returncode
 except subprocess.TimeoutExpired as e:stdout,stderr,rc=e.stdout or b'',e.stderr or b'',124
 except OSError:stdout,stderr,rc=b'',b'',127
 (out/(id+'.stdout')).write_bytes(stdout);(out/(id+'.stderr')).write_bytes(stderr)
 port=[v.replace(str(root),'<scope>').replace(str(baseline),'<baseline>').replace(str(out),'<output>').replace(sys.executable,'<python>') for v in cmd]
 rows.append(dict(id=id,mode=mode,exit=rc,command=port,stdoutSha256=hashlib.sha256(stdout).hexdigest(),stderrSha256=hashlib.sha256(stderr).hexdigest(),stdoutBytes=len(stdout),stderrBytes=len(stderr)))
 (out/'rows.jsonl').write_text(''.join(json.dumps(r,sort_keys=True)+'\n' for r in rows))
 print(id,rc,flush=True)
sys.exit(any(r['exit']!=0 for r in rows))
