#!/usr/bin/env python3
"""Bounded scanner transport and privacy checks. All targets are inert fixtures.

The test wrapper observes the real stdin bootstrap and optionally mutates the
request/response of the actual Python worker. It does not parse or execute a
target program. Compact rows deliberately omit every source, path, PID,
secret and raw payload. Run each root in an independent disposable directory.
"""
import argparse, hashlib, json, os, pathlib, shutil, subprocess, sys, tempfile

ROOT=pathlib.Path(__file__).resolve().parents[1]
PROBE=ROOT/'scripts/phase5-worker-safety-probe.mjs'
NODE=shutil.which('node')
CASES=[f'15-{i:02}' for i in range(1,13)]+[f'19-{i:02}' for i in range(1,13)]+['22-02','22-09']
SECRET='P5SYNTHETIC_A_PRIVATE_271'
NAME='P5SYNTH_PATH_CANARY_271'

def sha(x):return hashlib.sha256(x).hexdigest()
def canonical(x):return json.dumps(x,separators=(',',':'),ensure_ascii=False).encode()
def checked_json(raw):
    def unique(pairs):
        out={}
        for key,value in pairs:
            if key in out:raise ValueError('duplicate field')
            out[key]=value
        return out
    return json.loads(raw.decode('utf8'),object_pairs_hook=unique)
def run(root, python, cases, fixtures):
    if not NODE or os.name!='posix':raise RuntimeError('requires local Node and POSIX process controls')
    checks={}; invocation_receipts=[]
    scratch_context=tempfile.TemporaryDirectory(prefix='qs-p5-safety-',dir=os.environ.get('TMPDIR'))
    with scratch_context as work:
        d=pathlib.Path(work);target=fixtures/'target';pub=fixtures/'public';tmp=d/'tmp';tmp.mkdir();home=d/'home';home.mkdir()
        env={'PATH':os.environ.get('PATH',os.defpath),'HOME':str(home),'TMPDIR':str(tmp),'TEMP':str(tmp),'TMP':str(tmp),'LANG':'C.UTF-8','TZ':'UTC','QS_PHASE1_RUNTIME':str(root),'QS_PHASE1_SOURCE_ROOT':str(root),'GIT_CONFIG_NOSYSTEM':'1','GIT_CONFIG_GLOBAL':os.devnull,'TSX_DISABLE_CACHE':'1','QS_WRAP_ROOT':str(d),'QS_WRAP_PY':str(python),'QS_WRAP_FLOW_SHA':sha((root/'src/lib/python-flow.py').read_bytes()),'QS_WRAP_FLOW_SIZE':str((root/'src/lib/python-flow.py').stat().st_size)}
        # This code is a scanner test wrapper, not a target file.
        wrapper=r"""import hashlib,json,os,pathlib,subprocess,sys,time
mode=pathlib.Path(sys.argv[0]).name
root=pathlib.Path(os.environ['QS_WRAP_ROOT'])
raw=sys.stdin.buffer.read(16*1024*1024)
p=json.loads(raw)
program=p['program'].encode('utf8')
request=p['request']
row={'isolatedFlags':sys.argv[1:4]==['-I','-S','-c'],'bootstrapOnlyArg':len(sys.argv)==5 and 'compile(payload["program"]' in sys.argv[4],'privateArg':any('P5SYNTHETIC_' in x for x in sys.argv),'cwdIsOwnedTemp':pathlib.Path.cwd()==root/'tmp','trustedProgramPrefix':hashlib.sha256(program[:int(os.environ['QS_WRAP_FLOW_SIZE'])]).hexdigest()==os.environ['QS_WRAP_FLOW_SHA'],'pid':os.getpid()}
def save():
    with (root/('witness-'+mode+'.jsonl')).open('a',encoding='utf8') as f: f.write(json.dumps(row)+'\n')
if mode=='timeout':
    save()
    time.sleep(30)
    sys.exit(99)
if mode=='bad-request' and isinstance(request,dict) and 'items' in request:
    request['items'][0]['requestSha256']='0'*64
    row['mutatedRequest']=True
    raw=json.dumps(p).encode()
c=subprocess.run([os.environ['QS_WRAP_PY'],*sys.argv[1:]],input=raw,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=18)
data=c.stdout
row['childExit']=c.returncode
if mode=='wrong-id' and c.returncode==0 and isinstance(request,dict) and 'items' in request:
    x=json.loads(data)
    row['batchItems']=len(x['items'])
    x['items'][0]['ordinal']=999
    data=json.dumps(x).encode()
    row['mutatedResponse']=True
if c.returncode==0 and mode=='extra':
    data+=b'EXTRA-OUTPUT'
    row['mutatedResponse']=True
if c.returncode==0 and mode=='truncated':
    data=data[:max(1,len(data)//2)]
    row['mutatedResponse']=True
save()
sys.stdout.buffer.write(data)
# Avoid forwarding child stderr: it may contain a traceback/source payload.
sys.exit(c.returncode)
"""
        for mode in ('observe','bad-request','wrong-id','extra','truncated','timeout'):
            f=d/mode;f.write_text('#!'+str(python)+'\n'+wrapper);f.chmod(0o700)
        # Positive source plus would-be side effects. The tests only parse these
        # files; never import or execute them. Marker checks are negative controls.
        fixture_bytes={
            'target/import-canary.py':'import hashlib\nimport inert_module\nopen("EXECUTED-IMPORT","w")\nhashlib.sha512(b"x")\n',
            'target/inert_module.py':'open("EXECUTED-MODULE","w")\nraise RuntimeError("inert target must never execute")\n',
            'target/hashlib.py':'open("EXECUTED-MODULE","w")\nraise RuntimeError("target shadow")\n',
            'target/sitecustomize.py':'open("EXECUTED-SITE","w")\nraise RuntimeError("target startup")\n',
            ('public/'+NAME+'.py'):'import hashlib\nhashlib.md5(b"'+SECRET+'")\n# PRIVATE_SOURCE_LITERAL_271\n',
            'public/setup.py':'open("EXECUTED-SETUP","w")\nraise RuntimeError("inert target config")\n',
            'public/pyproject.toml':'[build-system]\nrequires=[]\nbuild-backend="never.execute.this"\n',
            'malformed/invalid.py':'def invalid(\n',
            'cli-probe/single.py':'import hashlib\nhashlib.sha384(b"x")\n',
        }
        expected={k:sha(v.encode()) for k,v in fixture_bytes.items()}
        if not fixtures.exists():
            fixtures.mkdir(mode=0o700)
            for rel,source in fixture_bytes.items():
                p=fixtures/rel;p.parent.mkdir(exist_ok=True);p.write_text(source,encoding='utf8')
        def fixture_digests():
            return {p.relative_to(fixtures).as_posix():sha(p.read_bytes()) for p in fixtures.rglob('*') if p.is_file()}
        before=fixture_digests()
        if before!=expected:raise ValueError('fixture manifest mismatch')
        node=[NODE,'--disable-warning=MODULE_TYPELESS_PACKAGE_JSON','--import',(root/'scripts/test-phase1-writer-loader.mjs').as_uri()]
        def invoke(cmd,cwd=target,timeout=75):
            q=subprocess.run(cmd,cwd=cwd,env=env,capture_output=True,timeout=timeout)
            if len(q.stdout)>16*1024*1024 or len(q.stderr)>2*1024*1024:raise ValueError('test process output limit')
            return q
        probe_cases=[x for x in cases if x not in ('15-12','19-02','19-04','19-05','22-02','22-09')]
        if probe_cases:
            q=invoke(node+[str(PROBE),str(root),str(python),str(d),str(target),*probe_cases],timeout=180)
            invocation_receipts.append({'id':'native-worker-probe','exit':q.returncode,'rawStdoutSha256':sha(q.stdout),'rawStderrSha256':sha(q.stderr),'stdoutBytes':len(q.stdout),'stderrBytes':len(q.stderr)})
            raw=[checked_json(line) for line in q.stdout.splitlines()]
            if set(x['id'] for x in raw)!=set(probe_cases):raise ValueError('bad probe receipt')
            checks.update((r['id'],r) for r in raw)
            if q.returncode not in (0,1) or (q.returncode==0)!=all(x['state']=='pass' for x in raw):raise ValueError('probe exit contradiction')
        cache={}
        def cli(key,path,extra):
            if key not in cache:
                q=invoke(node+[str(root/'scripts/cli.ts'),str(path),'--format','json',*extra])
                value=checked_json(q.stdout)
                semantic=dict(value);generated=semantic.pop('generatedAt',None)
                invocation_receipts.append({'id':key,'exit':q.returncode,'rawStdoutSha256':sha(q.stdout),'rawStderrSha256':sha(q.stderr),'stdoutBytes':len(q.stdout),'stderrBytes':len(q.stderr),'semanticSha256':sha(canonical(semantic)),'generatedAtPresent':generated is not None,'generatedAtSha256':sha(canonical(generated)) if generated is not None else None})
                cache[key]=(q,value,{'exit':q.returncode,'semanticSha256':sha(canonical(semantic)),'rawSha256':sha(q.stdout),'stdoutBytes':len(q.stdout)})
            return cache[key]
        def safe_output(raw):
            return not any(x.encode() in raw for x in (SECRET,NAME,'PRIVATE_SOURCE_LITERAL_271',str(d),str(fixtures),'EXECUTED-SETUP'))
        def check(id,fn):
            if id not in cases:return
            try:checks[id]={'id':id,'state':'pass','observed':fn()}
            except (AssertionError,ValueError,KeyError,TypeError,OSError,subprocess.SubprocessError) as e:
                checks[id]={'id':id,'state':'fail','observed':{'exception':type(e).__name__}}
        py=['--python-syntax',str(python)]
        def reasons():
            malformed=fixtures/'malformed'
            q,x,m=cli('parse-error',malformed,py)
            q2,y,m2=cli('missing',malformed,['--python-syntax',str(d/'missing-exe')])
            a=[row['status'] for row in x['syntaxAnalysis']['files']]
            b=[row['status'] for row in y['syntaxAnalysis']['files']]
            assert q.returncode==2 and q2.returncode==2 and a==['parse-error'] and b==['parser-unavailable']
            return {'exits':[q.returncode,q2.returncode],'parseStatuses':a,'missingStatuses':b,'semanticDigests':[m['semanticSha256'],m2['semanticSha256']]}
        check('15-12',reasons)
        def config():
            q,x,m=cli('ordinary',pub,py)
            assert q.returncode in (0,2) and x['summary']['totalFilesScanned']>=2
            assert not (target/'EXECUTED-SETUP').exists() and not (pub/'EXECUTED-SETUP').exists() and not (tmp/'EXECUTED-SETUP').exists()
            return {'exit':q.returncode,'sourceFiles':x['summary']['totalFilesScanned'],'noConfigMarker':True,'semanticSha256':m['semanticSha256']}
        check('19-02',config)
        def privacy():
            q,x,m=cli('redact',pub,py+['--redact'])
            q2,y,m2=cli('aggregate',pub,py+['--scale-project','--scale-summary'])
            assert q.returncode in (0,2) and q2.returncode in (0,2)
            assert x['format']=='quantumsafe-redacted' and y['kind']=='scale-coverage'
            assert safe_output(q.stdout+q.stderr) and safe_output(q2.stdout+q2.stderr)
            return {'restrictedExit':q.returncode,'aggregateExit':q2.returncode,'restrictedSchema':x['schemaVersion'],'aggregateKind':y['kind'],'privateCanariesAbsent':True,'semanticDigests':[m['semanticSha256'],m2['semanticSha256']]}
        check('19-04',privacy)
        def evidence():
            review=d/'reviews.json';action=d/'actions.json'
            q,x,m=cli('template',pub,py+['--export-reviews',str(review),'--export-actions',str(action)])
            assert q.returncode in (0,2) and review.is_file() and action.is_file()
            assert safe_output(review.read_bytes()) and safe_output(action.read_bytes())
            r=checked_json(review.read_bytes());a=checked_json(action.read_bytes())
            assert isinstance(r.get('records'),list) and isinstance(a.get('records'),list)
            assert len(r['records'])>0 and len(a['records'])>0
            assert (review.stat().st_mode&0o777)==0o600 and (action.stat().st_mode&0o777)==0o600
            return {'reviewRecords':len(r['records']),'actionRecords':len(a['records']),'privateCanariesAbsent':True,'posixFileMode':'0600','exit':q.returncode}
        check('19-05',evidence)
        def cli_regression():
            f=fixtures/'cli-probe'
            q,x,m=cli('single',f,py)
            got=[(a['algorithm'],len(a['locations'])) for a in x['inventory']]
            assert q.returncode==0 and x['schemaVersion']=='1.13' and any(a[0]=='SHA-384' and a[1]>0 for a in got)
            return {'exit':q.returncode,'schema':x['schemaVersion'],'semanticSha256':m['semanticSha256'],'findings':x['summary']['totalFindings']}
        check('22-02',cli_regression)
        def linux():
            assert sys.platform.startswith('linux')
            after=fixture_digests()
            assert before==after and list(tmp.iterdir())==[]
            return {'platform':'linux','fixtureBytesUntouched':True,'ownedTempEmpty':True,'fixtureFileCount':len(before)}
        check('22-09',linux)
        if fixture_digests()!=expected:raise ValueError('fixture mutated')
        return [checks[id] for id in cases],invocation_receipts,sha(canonical(expected))

def main():
    p=argparse.ArgumentParser();p.add_argument('--source',type=pathlib.Path,required=True);p.add_argument('--python',type=pathlib.Path,default=pathlib.Path(sys.executable));p.add_argument('--baseline',type=pathlib.Path);p.add_argument('--fixtures',required=True,type=pathlib.Path);p.add_argument('--output',type=pathlib.Path,required=True);p.add_argument('--case',action='append',choices=CASES);a=p.parse_args()
    root=a.source.resolve();python=a.python.resolve();cases=a.case or CASES
    assert not a.output.resolve().is_relative_to(root) and not a.output.exists()
    fixtures=a.fixtures.resolve();assert not fixtures.is_relative_to(root) and not root.is_relative_to(fixtures)
    observed,invocations,fixture_sha=run(root,python,cases,fixtures)
    if a.baseline:
        previous=checked_json(a.baseline.read_bytes())
        if previous['fixtureManifestSha256']!=fixture_sha:raise ValueError('baseline fixture digest mismatch')
        ref={x['id']:x for x in previous['results']}
        for row in observed:
            old=ref[row['id']]
            # All returned observations deliberately omit paths, raw volatile time,
            # pids, and generatedAt. No semantic field is normalized in this receipt.
            row['baselineState']=old['state']
            row['baselineObserved']=old['observed']
            row['equivalent']=old['observed']==row['observed'] and old['state']==row['state']=='pass'
            if not row['equivalent']:row['state']='fail'
    out={'version':1,'runtime':subprocess.run([str(python),'--version'],capture_output=True,check=True,text=True,timeout=5).stdout.strip(),'platform':sys.platform,'workerSha256':sha((root/'src/lib/python-flow.py').read_bytes()),'fixtureManifestSha256':fixture_sha,'invocations':invocations,'results':observed,'counts':{s:sum(x['state']==s for x in observed) for s in ('pass','fail')}}
    a.output.write_text(json.dumps(out,separators=(',',':'))+'\n')
    print(json.dumps({'counts':out['counts'],'failed':[x['id'] for x in observed if x['state']!='pass']}))
    return int(out['counts']['fail']>0)
if __name__=='__main__':raise SystemExit(main())
