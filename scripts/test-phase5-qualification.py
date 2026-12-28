#!/usr/bin/env python3
"""Supplemental scanner-owned Phase 5 gates, separate from original unified gate.

Use only pinned approved development tests. No installation/network; runtime
loader lanes are explicitly labelled as adapters, not installed tsx evidence.
Capture full logs outside the checkout; report compact child exit/state counts.
"""
from pathlib import Path
import argparse, collections, hashlib, json, os, shutil, signal, subprocess, sys, tempfile, time

def sha(b):return hashlib.sha256(b).hexdigest()
def canonical(x):return json.dumps(x,sort_keys=True,separators=(',',':')).encode()
def plan(root,python,lane):
    py=[str(python),'-I','-B']
    node=['node','--disable-warning=MODULE_TYPELESS_PACKAGE_JSON','--import','./scripts/test-phase1-writer-loader.mjs']
    if os.name=='nt':node=['node','--import','./node_modules/tsx/dist/loader.mjs']
    def direct(f,*args):return (f, py+['scripts/'+f,*args], 'native Python')
    def adapter(f,*args):return (f, node+['scripts/'+f,*args], 'installed tsx' if os.name=='nt' else 'offline Node type-strip resolver + native Python where applicable')
    def web(f,*args):return (f+('/'+args[0] if args else ''), node+['--import','./scripts/test-phase1-upload-register.mjs','scripts/'+f,*args], 'actual standard Web Request/Response + offline resolver; mock external providers only')
    worker='src/lib/python-flow.py'
    if lane=='family':
        yield from (
            direct('test-xxl-python-flow.py',worker),direct('test-xxl-python-adversarial.py'),
            direct('test-xxl-python-namespace-scope.py',worker),direct('test-xxl-python-postexposure.py',worker),
            direct('test-xxl-python-settings.py'),direct('test-xxl-python-post-bridge.py'),
            direct('test-realaccuracy-python-independent.py',worker),direct('test-realaccuracy-python-project-authority.py',worker),
            direct('test-realaccuracy-python-purpose.py',worker),
            direct('test-fieldproof-python-direct-await.py',worker),direct('test-fieldproof-python-await-adversarial.py',worker),
            direct('test-fieldproof-python-context-setup.py'),direct('test-fieldproof-python-context-setup-adversarial.py'),
            direct('test-fieldproof-python-returned-closures.py',worker),direct('test-fieldproof-python-returned-closure-adversarial.py',worker),
            direct('test-fieldproof-python-project-declarations.py',worker),direct('test-fieldproof-python-hmac-sidecar.py'),
            direct('test-fieldproof-python-typed-cli.py'),direct('test-closure-python-frameworks.py'),
            direct('test-closure-python-semantic.py'),direct('test-closure-python-postseal.py'),direct('test-closure-python-purpose.py'),
            adapter('test-fieldproof08-secret-review.mjs','.',str(python)),
        )
        for f in ('test-python.ts','test-python-context.ts','test-python-flow.ts','test-python-classes.ts','test-python-dynamic.ts','test-python-getattr.ts','test-python-inheritance.ts','test-python-interprocedural.ts','test-python-modules.ts','test-python-providers.ts','test-python-reachability.ts','test-private-review-identities.ts','test-private-flow.ts','test-cross-aes-disclosure.ts'):
            yield adapter(f)
    elif lane=='security':
        yield web('test-phase1-upload.mjs')
        yield adapter('test-phase1-analyst.mjs')
        yield adapter('test-phase1-writer-core.mjs')
        yield adapter('test-phase1-writer-permissions.mjs')
        yield web('test-phase1-integration.mjs','--subset=web')
        yield web('test-phase1-integration.mjs','--subset=ui')
    elif lane=='coordinate':
        yield adapter('test-precision-python-coordinates.mjs',str(python))
    else:
        yield direct('test-xxl-python-flow.py',worker)
        yield direct('test-xxl-python-adversarial.py')
        yield direct('test-xxl-python-namespace-scope.py',worker)
        yield direct('test-realaccuracy-python-purpose.py',worker)
        yield direct('test-fieldproof-python-direct-await.py',worker)
        yield adapter('test-python-flow.ts')
        yield adapter('test-python-classes.ts')
        yield adapter('test-fieldproof08-secret-review.mjs','.',str(python))

def summarize(raw):
    # Explicit structured rows only. Don't infer counts from arbitrary prose.
    text=raw.decode('utf8',errors='strict')
    try:obj=json.loads(text)
    except ValueError:
        try:obj=[json.loads(line) for line in text.splitlines() if line.strip()]
        except ValueError:return {'kind':'text'}
    rows=None
    if isinstance(obj,dict):
        rows=next((obj[k] for k in ('results','rows','tests') if isinstance(obj.get(k),list)),None)
        if rows is None and isinstance(obj.get('tests'),dict):
            values=obj['tests']
            if all(isinstance(k,str) and v in ('pass','fail','skip','disputed') for k,v in values.items()):
                return {'kind':'named-map','states':dict(collections.Counter(values.values())),'rowStatesSha256':sha(canonical(values)),'checks':len(values)}
    elif isinstance(obj,list):rows=obj
    if rows is not None and len(rows)>0:
        state_rows=[]
        for i,r in enumerate(rows):
            if not isinstance(r,dict):break
            state=r.get('state',r.get('status'))
            if state is None and type(r.get('pass')) is bool:state='pass' if r['pass'] else 'fail'
            if state not in ('pass','fail','skip','skipped','partial','disputed'):break
            id=r.get('id',r.get('name',str(i+1)))
            if not isinstance(id,str):break
            state_rows.append([id,state])
        if len(state_rows)==len(rows):
            return {'kind':'named-rows','states':dict(collections.Counter(x[1] for x in state_rows)),'rowStatesSha256':sha(canonical(state_rows)),'checks':len(state_rows),'nonpassRows':[{'id':name,'state':state,'rowSha256':sha(canonical(row))} for (name,state),row in zip(state_rows,rows) if state!='pass']}
    return {'kind':'json'}

def main():
    p=argparse.ArgumentParser();p.add_argument('--source',type=Path,required=True);p.add_argument('--python',type=Path,default=Path(sys.executable));p.add_argument('--lane',choices=('family','security','coordinate','alternate'),required=True);p.add_argument('--out',type=Path,required=True);p.add_argument('--only',action='append');a=p.parse_args()
    root=a.source.resolve();dest=a.out.resolve();python=a.python.resolve();assert not dest.is_relative_to(root) and not dest.exists()
    dest.mkdir(mode=0o700);(dest/'raw').mkdir(mode=0o700)
    rows=[]
    with tempfile.TemporaryDirectory(prefix='qs-p5-qual-') as tmp:
        work=Path(tmp);(work/'tmp').mkdir();(work/'home').mkdir();(work/'go').mkdir()
        env={'PATH':os.environ.get('PATH',os.defpath),'HOME':str(work/'home'),'TMPDIR':str(work/'tmp'),'TEMP':str(work/'tmp'),'TMP':str(work/'tmp'),
             'LANG':'C.UTF-8','TZ':'UTC','QS_PHASE1_RUNTIME':str(root),'QS_PHASE1_SOURCE_ROOT':str(root),'PHASE1_SOURCE_ROOT':str(root),
             'PHASE1_TYPESCRIPT':str(root/'node_modules/typescript/lib/typescript.js'),'QS_PHASE1_PYTHON':str(python),'QS_TEST_PYTHON':str(python),'TSX_DISABLE_CACHE':'1',
             'GIT_CONFIG_NOSYSTEM':'1','GIT_CONFIG_GLOBAL':os.devnull,'NEXT_TELEMETRY_DISABLED':'1','GOPROXY':'off','GOSUMDB':'off','GOTOOLCHAIN':'local','GOCACHE':str(work/'go')}
        env.update({k:os.environ[k] for k in ('SYSTEMROOT','WINDIR','COMSPEC') if k in os.environ})
        tasks=list(plan(root,python,a.lane));assert len({r[0] for r in tasks})==len(tasks)
        if a.only:
            assert len(set(a.only))==len(a.only) and set(a.only)<={r[0] for r in tasks}
            tasks=[r for r in tasks if r[0] in a.only]
        for i,(id,cmd,mode) in enumerate(tasks,1):
            print('RUN',id,flush=True)
            so=dest/'raw'/f'{i:03}.stdout';se=dest/'raw'/f'{i:03}.stderr';st=time.monotonic()
            code=None;timed=False
            with so.open('xb') as fo,se.open('xb') as fe:
                child=subprocess.Popen(cmd,cwd=root,env=env,stdout=fo,stderr=fe,start_new_session=os.name=='posix')
                try:code=child.wait(timeout=180)
                except subprocess.TimeoutExpired:
                    timed=True
                    if os.name=='posix':os.killpg(child.pid,signal.SIGKILL)
                    else:child.kill()
                    code=child.wait(timeout=10)
            valid=so.stat().st_size<=16*1024*1024 and se.stat().st_size<=2*1024*1024
            info=summarize(so.read_bytes()) if valid and so.stat().st_size else {'kind':'missing-or-too-large'}
            bad=any(info.get('states',{}).get(s,0) for s in ('fail','disputed'))
            state='pass' if code==0 and valid and not bad and info['kind']!='missing-or-too-large' else 'fail'
            row={'id':id,'mode':mode,'exit':code,'state':state,'timedOut':timed,'seconds':round(time.monotonic()-st,3),'stdoutSha256':sha(so.read_bytes()),'stderrSha256':sha(se.read_bytes()),'stdoutBytes':so.stat().st_size,'stderrBytes':se.stat().st_size,'child':info}
            rows.append(row)
            with (dest/'progress.jsonl').open('a') as fp:fp.write(json.dumps(row,separators=(',',':'))+'\n')
    counts=dict(collections.Counter(x['state'] for x in rows))
    result={'version':1,'lane':a.lane,'runtime':subprocess.run([str(python),'--version'],capture_output=True,check=True,text=True,timeout=5).stdout.strip(),'platform':sys.platform,'workerSha256':sha((root/'src/lib/python-flow.py').read_bytes()),'counts':counts,'results':rows}
    (dest/'summary.json').write_text(json.dumps(result,separators=(',',':'))+'\n')
    print(json.dumps({'counts':counts,'failures':[r['id'] for r in rows if r['state']!='pass']}))
    return int(counts.get('fail',0)>0)
if __name__=='__main__':raise SystemExit(main())
