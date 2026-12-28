#!/usr/bin/env python3
"""Offline Phase 5 same-kit scale and performance differential (inert inputs only).

All CLI calls use explicit offline Node loader and explicit Python runtime.
The small workload tests the real Python flow stdin bootstrap, not the public
CLI. Raw bytes are retained only in bounded memory; receipts contain digests.
No runtime target modules, package scripts, network, or private fixtures.
"""
from __future__ import annotations
import argparse, collections, hashlib, importlib.util, json, math, os
import pathlib, platform, shutil, signal, statistics, subprocess, sys, tempfile
import threading, time

ROOT = pathlib.Path(__file__).resolve().parents[1]
PYTHON = pathlib.Path(sys.executable).resolve()
NODE = shutil.which("node")
CAP_OUT = 16*1024**2
CAP_ERR = 65536
RSS_LIMIT = 768*1024
SCHEMA = ROOT/'schemas'
OLD = ROOT/'scripts/test-scale-performance.py'
spec = importlib.util.spec_from_file_location("scale4", OLD)
scale4 = importlib.util.module_from_spec(spec); spec.loader.exec_module(scale4)
BOOT = 'import io,json,sys\npayload=json.load(sys.stdin.buffer)\nsys.stdin=io.StringIO(json.dumps(payload["request"]))\nexec(compile(payload["program"], "<quantum-safe-worker>", "exec"))'
SPLIT_BOOT = 'import io,json,sys\npayload=json.load(sys.stdin.buffer)\nsys.stdin=io.StringIO(json.dumps(payload["request"]))\ncut=payload["program"].find("\\ndef analyze_flow(")\nif cut < 0:\n    exec(compile(payload["program"], "<quantum-safe-worker>", "exec"))\nelse:\n    exec(compile(payload["program"][:cut], "<quantum-safe-worker>", "exec"))\n    exec(compile("\\n"*payload["program"].count("\\n",0,cut)+payload["program"][cut:], "<quantum-safe-worker>", "exec"))'

def worker_boot(root):
    # Accept the two exact reviewed launchers. Do not infer a successful
    # bootstrap from a substring of arbitrary code.
    ts=(root/"src/lib/python-source-context.ts").read_text(encoding="utf-8")
    for program in (BOOT, SPLIT_BOOT):
        if "const BOOTSTRAP = "+repr(program)+";" in ts.splitlines():
            return program
    raise ValueError("unrecognized scanner bootstrap")

REQUEST = {'main.py':'import hashlib as h\ndef create():\n    return h.sha512\nvalue=create()(b"inert")\n'}
VOLATILE_PATH = '/generatedAt'  # inventory only, exact root timestamp string

def sha(b): return hashlib.sha256(b).hexdigest()
def canonical(x): return json.dumps(x,sort_keys=True,ensure_ascii=False,separators=(',',':'),allow_nan=False).encode()
def strict_pairs(pairs):
    d={}
    for k,v in pairs:
        if k in d: raise ValueError('duplicate JSON key')
        d[k]=v
    return d
def reject_const(_): raise ValueError('non-finite JSON')
def decode(b): return json.loads(b.decode('utf-8','strict'),object_pairs_hook=strict_pairs,parse_constant=reject_const)
def emit(h,row): h.write(canonical(row).decode()+'\n');h.flush()
def content_digest(files): return sha(canonical({k:sha(v) for k,v in files.items()}))

# Predeclared fixture generation. Retain unique source ownership and exact bytes.
def workload(label):
    if label.startswith('python-') and label.split('-')[-1].isdigit():
        n=int(label.split('-')[-1]); files=scale4.make_files('python',n)
        # Timing profiles exercise invocation, local branch joins, and family
        # calls in a quarter of otherwise disconnected modules; thresholds
        # and thousand-file capacity retain the sparse predeclared generator.
        if n in (32,250):
            patterns=[
                b'import hashlib as h\ndef pick(flag):\n    if flag: return h.sha256\n    return h.sha512\nvalue=pick(True)(b"x")\n',
                b'from hashlib import pbkdf2_hmac as derive\ndef run(x):\n    return derive("sha256", x, b"salt", 1000)\nvalue=run(b"x")\n',
                b'import hashlib as h\nclass Factory:\n    def get(self): return h.sha256\nvalue=Factory().get()(b"x")\n',
                b'import hashlib as h\ndef make(x):\n    digest=h.sha256\n    return digest(x)\nvalue=make(b"x")\n',
            ]
            for i in range(4,n-2,4):files[f'v{i:05}.py']=patterns[(i//4)%len(patterns)]
        return files
    if label.startswith(('javascript-','typescript-')):
        lang,n=label.split('-'); files=scale4.make_files(lang,int(n))
        files.update({'py_provider.py':b'from hashlib import sha512 as digest\n',
                      'py_caller.py':b'from py_provider import digest\nresult=digest(b"x")\n',
                      'py_decoy.py':b'def digest(x): return x\n'})
        return files
    if label=='dense-python': return scale4.make_files('python',129,'dense')
    if label=='disconnected':
        files={}
        # Different weak components, some small and some fitting a packing
        # boundary only together. Two package namespaces repeat basenames.
        for i in range(67):
            tag=f'p{i:03}'
            files[f'{tag}/__init__.py']=b''
            files[f'{tag}/provider.py']= (b'from hashlib import sha512 as digest\n' if i%2==0
                                       else b'def digest(x): return x\n')
            files[f'{tag}/caller.py']=b'from .provider import digest\nresult=digest(b"x")\n'
        return files
    if label=='fanout':
        files={f'v{i:03}.py':b'marker=1\n' for i in range(513)}
        files['imports.py']=''.join(f'import v{i:03}\n' for i in range(513)).encode()
        return files
    if label=='edge-twins':
        return {'left/__init__.py':b'', 'right/__init__.py':b'',
                'left/provider.py':b'from hashlib import sha512 as digest\n',
                'right/provider.py':b'def digest(x): return x\n',
                'left/caller.py':b'from .provider import digest\nvalue=digest(b"x")\n',
                'right/caller.py':b'from .provider import digest\nvalue=digest(b"x")\n',
                'missing.py':b'from nonexistent import digest\nvalue=digest(b"x")\n',
                'excluded/provider.py':b'from hashlib import sha512 as digest\n',
                'excluded_caller.py':b'from excluded.provider import digest\nvalue=digest(b"x")\n',
                'a.py':b'from b import alias\na=1\n',
                'b.py':b'from a import alias\nb=1\n'}
    if label=='entry-refusal': return {f'v{i:05}.py':b'marker=1\n' for i in range(5000)}
    if label=='heavy':
        return {'heavy.py':scale4.make_files('python',1,'heavy')['heavy.py']}
    raise ValueError('unknown workload')

BOUNDARIES = [(f'{l}-{n}',task) for l,ns,start in (
    ('python',[127,128,129],1),('javascript',[63,64,65],4),('typescript',[63,64,65],7))
    for n,task in zip(ns,[f'16-{i:02}' for i in range(start,start+3)])]
BOUNDARIES += [('dense-python','16-10'),('disconnected','16-11'),('fanout','16-12')]
EXTRAS=['edge-twins','entry-refusal','heavy']

def stage(root,files,reverse=False):
    for key,value in sorted(files.items(),reverse=reverse):
        rel=pathlib.PurePosixPath(key)
        assert not rel.is_absolute() and '..' not in rel.parts
        f=root.joinpath(*rel.parts);f.parent.mkdir(parents=True,exist_ok=True);f.write_bytes(value)
    return fixture_check(root,files)
def fixture_check(root,files):
    observed={}
    for f in root.rglob('*'):
        assert not f.is_symlink()
        if f.is_file():
            p=f.relative_to(root).as_posix(); assert p in files
            observed[p]=f.read_bytes()
    assert observed==files
    return content_digest(observed)

def descendants(pid):
    todo=[pid];seen=set(); child_files=0
    while todo and len(seen)<128:
        p=todo.pop()
        try:
            stat=pathlib.Path(f'/proc/{p}/stat').read_text()
            start=stat[stat.rfind(')')+2:].split()[19]
            comm=pathlib.Path(f'/proc/{p}/comm').read_text().strip()
            ident=(p,start)
        except (OSError,IndexError): continue
        if any(k[0]==p for k in seen): continue
        seen.add((p,start,comm))
        # Linux children are per spawning thread: Node's libuv worker
        # can spawn Python from a non-main thread. Enumerate each thread
        # within the already observed process; never sample system-wide PIDs.
        try:
            for thread in pathlib.Path(f'/proc/{p}/task').iterdir():
                try:
                    todo.extend(int(x) for x in (thread/'children').read_text().split());child_files+=1
                except (OSError,ValueError): pass
        except OSError: pass
    total=sum(v for p,_,_ in seen if (v:=scale4.rss(p)) is not None)
    return total if seen else None,seen,child_files

def execute(cmd,cwd,env,seconds,stdin=None):
    # Bound wall, sampled descendant RSS, stdout and stderr; process group
    # killed for overrun. A missing or failed worker never passes equality.
    if os.name=="nt":
        import psutil
    start=time.monotonic()
    p=subprocess.Popen(cmd,cwd=cwd,env=env,stdin=subprocess.PIPE if stdin is not None else subprocess.DEVNULL,
        stdout=subprocess.PIPE,stderr=subprocess.PIPE,start_new_session=(os.name=="posix"))
    buf=[bytearray(),bytearray()];overflow=threading.Event()
    def drain(pipe,out,limit):
        try:
            with pipe:
                while chunk:=pipe.read(65536):
                    available=max(0,limit-len(out));out.extend(chunk[:available])
                    if len(chunk)>available:overflow.set();break
        except OSError:overflow.set()
    readers=[threading.Thread(target=drain,args=(p.stdout,buf[0],CAP_OUT),daemon=True),
             threading.Thread(target=drain,args=(p.stderr,buf[1],CAP_ERR),daemon=True)]
    for t in readers:t.start()
    def supply():
        try:
            with p.stdin: p.stdin.write(stdin)
        except (OSError,BrokenPipeError):pass
    if stdin is not None:
        producer=threading.Thread(target=supply,daemon=True);producer.start()
    peak=None;samples=0;observed=set();max_simultaneous=0;stop=None;child_visibility=False;kernel_peak=None
    def kill():
        if os.name=="nt":
            try:
                for child in psutil.Process(p.pid).children(recursive=True):
                    try: child.kill()
                    except psutil.NoSuchProcess: pass
            except psutil.NoSuchProcess: pass
            p.kill()
            return
        try:os.killpg(p.pid,signal.SIGKILL)
        except ProcessLookupError:pass
    def wait_nonblocking():
        nonlocal kernel_peak
        if os.name=="nt":return p.poll() is not None
        pid,status,usage=os.wait4(p.pid,os.WNOHANG)
        if pid:
            p.returncode=os.waitstatus_to_exitcode(status)
            kernel_peak=usage.ru_maxrss
            return True
        return False
    try:
        while not wait_nonblocking():
            if os.name=="nt":
                try:
                    parent=psutil.Process(p.pid)
                    group=[parent,*parent.children(recursive=True)]
                    procs={(item.pid,item.create_time(),item.name()) for item in group}
                    memory=sum(item.memory_info().rss for item in group)//1024
                    child_files=len(group)-1
                except psutil.NoSuchProcess:
                    memory,procs,child_files=None,set(),0
            else:
                memory,procs,child_files=descendants(p.pid)
            child_visibility|=child_files>0
            if memory is not None: samples+=1;peak=max(peak or 0,memory)
            observed.update(procs);max_simultaneous=max(max_simultaneous,len(procs))
            if overflow.is_set(): stop='output-ceiling'
            elif time.monotonic()-start>=seconds:stop='wall-ceiling'
            elif peak is not None and peak>=RSS_LIMIT:stop='sampled-rss-ceiling'
            if stop:
                kill()
                deadline=time.monotonic()+10
                while not wait_nonblocking():
                    if time.monotonic()>=deadline:raise TimeoutError('child cleanup timeout')
                    time.sleep(.02)
                break
            time.sleep(.05)
        for t in readers:t.join(timeout=3)
        if any(t.is_alive() for t in readers):kill();stop=stop or 'pipe-drain-ceiling'
        if overflow.is_set():stop=stop or 'output-ceiling'
    except BaseException:
        kill();p.wait(timeout=10);raise
    elapsed=time.monotonic()-start
    out,err=map(bytes,buf)
    child_observed={x for x in observed if x[0]!=p.pid}
    measurement={'exit':p.returncode,'elapsedSeconds':round(elapsed,6),'stdoutBytes':len(out),'stderrBytes':len(err),
                'stdoutSha256':sha(out),'stderrSha256':sha(err),'stop':stop,'peakSampledObservableRssKiB':peak,
                'rssSamples':samples,'kernelWait4MaxRssKiB':kernel_peak,'childTraversalVisible':child_visibility,'observedChildProcesses':len(child_observed),'observedPythonChildren':sum('python' in x[2].lower() for x in child_observed),
                'peakObservedSimultaneousProcesses':max_simultaneous,'timeoutSeconds':seconds}
    if stop: return None,measurement
    try:
        parsed=decode(out)
        assert type(parsed) is dict
    except (ValueError,AssertionError,UnicodeError): measurement['stop']='invalid-json';return None,measurement
    return parsed,measurement

def environment(root,temp):
    # No external service config, credentials, PYTHONPATH, or ambient tools.
    empty=temp/'empty-path';empty.mkdir(exist_ok=True)
    home=temp/'home';home.mkdir(exist_ok=True)
    tempdir=temp/'scratch';tempdir.mkdir(exist_ok=True)
    return {**{k:os.environ[k] for k in ('SYSTEMROOT','WINDIR') if k in os.environ},'PATH':str(empty),'HOME':str(home),'TMPDIR':str(tempdir),'TEMP':str(tempdir),'TMP':str(tempdir),
      'QS_PHASE1_RUNTIME':str(root),'QS_PHASE1_SOURCE_ROOT':str(root),'TZ':'UTC','LANG':'C.UTF-8',
      'PYTHONDONTWRITEBYTECODE':'1','NEXT_TELEMETRY_DISABLED':'1','TSX_DISABLE_CACHE':'1'}

def normalize(raw,kind):
    if kind=='aggregate':
        import jsonschema
        jsonschema.Draft7Validator(decode((SCHEMA/'scale-coverage-1.0.schema.json').read_bytes())).validate(raw)
        # Current schema defines the full closed reason vocabulary. The old
        # supplementary Phase4 reducer predated several allowed reason codes.
        # Recompute counter arithmetic independently, not just trust schema.
        t=raw['totals'];res=raw['resources']
        terminal=('graphAnalyzed','graphPartial','fileOnly','textOnly','skipped','unavailable')
        for row in [t,*raw['languages'].values()]:
            assert all(type(v) is int for v in row.values())
            assert sum(row[k] for k in terminal)==row['discovered']
            assert row['graphAnalyzed']+row['graphPartial']<=row['graphAdmitted']<=row['read']<=row['admitted']<=row['discovered']
            assert row['graphAnalyzed']+row['graphPartial']+row['fileOnly']==row['parsed']<=row['read']
            assert row['withheld']==(row['read'] if raw['privacyWithheld'] else 0)
        assert all(t[k]==sum(row[k] for row in raw['languages'].values()) for k in t)
        assert not (not raw['discoveryComplete'] and not raw['incomplete'])
        assert t['graphAdmitted']<=res['retainedFiles']<=min(1000,t['read'])<=res['filesRead']
        assert res['retainedBytes']<=res['bytesRead']<=16*1024**2 and res['entriesRead']<=4097
        assert t['graphAdmitted']<=res['workFiles']<=2*res['retainedFiles'] and res['units']<=res['workFiles']
        assert res['workBytes']<=2*res['retainedBytes'] and raw['reportedFindings']<=4096
        return raw,None
    if kind=='inventory':
        # The installed-independent schema validator is supplied by the
        # same-kit environment when available. Unknown/unvalidated output
        # is not considered equal. Preserve all other fields and array order.
        import datetime
        if raw.get('schemaVersion')!='1.13' or type(raw.get('generatedAt')) is not str:
            raise ValueError('inventory envelope')
        datetime.datetime.fromisoformat(raw['generatedAt'].replace('Z','+00:00'))
        import jsonschema
        jsonschema.Draft7Validator(decode((SCHEMA/'inventory-1.13.schema.json').read_bytes())).validate(raw)
        obj=dict(raw); volatile=obj.pop('generatedAt')
        return obj,volatile
    if kind=='worker':
        req={'modules','files','calls','imports','issues','unresolvedCalls','limitReached'}
        if not req<=raw.keys() or type(raw['calls']) is not list or set(raw['files'])!=set(REQUEST) or raw['modules']!=1:
            raise ValueError('invalid worker response')
        return raw,None
    raise ValueError('invalid lane')

def reduction(raw,kind,label=None,files=None):
    if kind=='aggregate':return raw
    if kind=='worker':return {'modules':raw['modules'],'calls':len(raw['calls']),'limitReached':raw['limitReached'],
        'unresolvedCalls':raw['unresolvedCalls'],'issues':len(raw['issues'])}
    summary=raw['summary'];provenance=raw.get('provenance',{})
    flow=raw.get('syntaxAnalysis',{})
    locations=[r for algo in raw.get('inventory',[]) for r in algo.get('locations',[])]
    counts=collections.Counter(r.get('evidenceScope') for r in locations)
    result={'files':summary.get('totalFilesScanned'),'bytes':summary.get('bytesScanned'),'findings':summary.get('totalFindings'),
            'incomplete':summary.get('incomplete'),'locationCount':len(locations),'boundCount':counts.get('source-bound',0),
            'opaqueCount':counts.get('metadata-only',0),'attributableSourceRows':len(provenance.get('sourceFiles',[])),
            'syntaxStatus':dict(collections.Counter(r.get('status') for r in flow.get('files',[]))),
            'pythonProjectModules':(flow.get('pythonProject') or {}).get('modules'),
            'namedLocationCount':sum(r.get('path') in files for r in locations),
            'opaqueNoSourceContextOrFlow':all(r.get('evidenceScope')=='metadata-only' and not r.get('sourceContext') and not r.get('dataFlow') for r in locations)}
    if label and label.split('-')[0] in ('python','javascript','typescript') and label.split('-')[-1].isdigit():
        lang=label.split('-')[0]
        reduced=scale4.reduce_inventory(raw,files,lang,'sparse')
        any_wrong=None
        if reduced['namedSourceScope']:
            wrong=sorted(files)[-2];symbol='digest_value' if lang=='python' else 'digestValue'
            points=scale4.pointset(files[wrong],symbol)
            any_wrong=sum(r.get('path')==wrong and r.get('evidenceScope')=='source-bound' and bool((r.get('dataFlow') or {}).get('resolvedCallee')) and (r.get('line'),r.get('column')) in points for r in locations)
        result.update(namedScope=reduced['namedSourceScope'],exactPositiveIfNamed=reduced['crossLinkExactIfNamed'],exactWrongIfNamed=reduced['wrongCallerBoundIfNamed'],wrongAnyBoundIfNamed=any_wrong)
    return result

def invoke(root,label,kind,files,temp,reverse=False,worker_count_probe=False):
    root=root.resolve(strict=True); fixture=temp/'input'
    with tempfile.TemporaryDirectory(prefix='run-',dir=temp) as run_env:
        return invoke_in_run(root,label,kind,files,temp,pathlib.Path(run_env),reverse,worker_count_probe)

def invoke_in_run(root,label,kind,files,temp,run_env,reverse,worker_count_probe):
    fixture=temp/'input'
    env=environment(root,run_env)
    worker_sha=sha((root/'src/lib/python-flow.py').read_bytes())
    before=fixture_check(fixture,files) if files is not None else sha(canonical(REQUEST))
    if kind=='worker':
        program=(root/'src/lib/python-flow.py').read_text()+ '\nimport json, sys\nprint(json.dumps(ProjectFlow(json.load(sys.stdin)).analyze()))'
        payload=canonical({'request':REQUEST,'program':program})
        raw,m=execute([str(PYTHON),'-I','-B','-S','-c',worker_boot(root)],run_env,env,15,stdin=payload)
        command=['python','-I','-B','-S','-c','<scanner-owned-bootstrap>', '<stdin-inert-project>']
    else:
        python_path=str(PYTHON)
        if worker_count_probe:
            # Diagnostic only, not timed pairs: count exact explicitly launched
            # Python worker bootstrap invocations then exec the real interpreter.
            # No fixture data logged. Compare the full report to unwrapped run.
            shim=run_env/'python-count'
            shim.write_text('#!/bin/sh\nif [ "${1-}" = "-I" ] && [ "${2-}" = "-S" ] && [ "${3-}" = "-c" ]; then printf "worker\\n"; else printf "other\\n"; fi >> "$QS_PHASE5_COUNTS"\nexec "$QS_PHASE5_PYTHON" "$@"\n')
            shim.chmod(0o700)
            env['QS_PHASE5_COUNTS']=str(run_env/'counts')
            env['QS_PHASE5_PYTHON']=str(PYTHON)
            python_path=str(shim)
        args=[NODE,'--max-old-space-size=512','--disable-warning=MODULE_TYPELESS_PACKAGE_JSON','--import',('./node_modules/tsx/dist/loader.mjs' if os.name=='nt' else './scripts/test-phase1-writer-loader.mjs'),
              'scripts/cli.ts',str(fixture),'--format','json','--scale-project','--python-syntax',python_path]
        if kind=='aggregate':args+=['--scale-summary']
        if label=='edge-twins':args+=['--exclude','excluded']
        raw,m=execute(args,root,env,120 if label=='python-1000' else 90)
        command=['node',*args[1:6],'<inert-root>',*args[7:]]
        command=[('<counting-python-exec-shim>' if worker_count_probe else '<python>') if x==python_path else x for x in command]
        if worker_count_probe:
            counts=(run_env/'counts').read_text().splitlines() if (run_env/'counts').exists() else []
            assert all(x in ('worker','other') for x in counts)
            m['exactCountingShimBootstrapStarts']=counts.count('worker')
            m['exactCountingShimOtherStarts']=counts.count('other')
    after=fixture_check(fixture,files) if files is not None else sha(canonical(REQUEST))
    assert before==after
    assert worker_sha==sha((root/'src/lib/python-flow.py').read_bytes())
    row={'workload':label,'kind':kind,'workerSha256':worker_sha,'command':command,'inputDigest':before,'fixtureUnchanged':True,
         'fileCount':len(files) if files is not None else 1,
         'inputBytes':sum(map(len,files.values())) if files is not None else len(REQUEST['main.py'].encode()),
         'measurement':m,'reverseCreation':reverse}
    if raw is not None:
        try:
            semantic,volatile=normalize(raw,kind)
            row.update(semanticSha256=sha(canonical(semantic)),volatileSha256=sha(canonical(volatile)),observation=reduction(raw,kind,label,files))
        except (ValueError,TypeError,KeyError,AssertionError,ImportError) as e:
            row['measurement']['stop']='invalid-report-'+type(e).__name__
        except Exception as e:
            row['measurement']['stop']='schema-rejected-'+type(e).__name__
    return row

def valid(row):
    return row['measurement']['stop'] is None and row['measurement']['exit'] in ((0,) if row['kind']=='worker' else (0,2)) and 'semanticSha256' in row
def pair_equal(a,b):
    return valid(a) and valid(b) and a['inputDigest']==b['inputDigest'] and a['measurement']['exit']==b['measurement']['exit'] and a['semanticSha256']==b['semanticSha256'] and a['measurement']['stderrSha256']==b['measurement']['stderrSha256']
def invariant(label,obs,code):
    totals=obs['totals'];langs=obs['languages'];resources=obs['resources']
    if label.startswith('python-'):
        n=int(label.split('-')[-1]); return code==0 and totals['graphAnalyzed']==totals['read']==n and totals['graphPartial']==0 and obs['privacyWithheld']==(n>128)
    if label.startswith(('javascript-','typescript-')):
        lang,n=label.split('-');n=int(n)
        return code==0 and langs[lang]['graphAnalyzed']==n and langs['python']['graphAnalyzed']==3 and totals['graphAnalyzed']==n+3 and obs['privacyWithheld']==(n>64)
    if label=='dense-python':return code==2 and obs['incomplete'] and totals['graphAnalyzed']==totals['graphPartial']==0 and totals['read']==totals['fileOnly']==129
    if label=='disconnected':return code==0 and totals['graphAnalyzed']==totals['read']==201 and resources['workFiles']==201 and resources['units']>=2 and totals['withheld']==201
    if label=='fanout':return code==2 and totals['read']==514 and totals['graphAnalyzed']==totals['graphPartial']==0 and totals['fileOnly']==514 and obs['reasons'].get('graph-budget',0)>0
    if label=='entry-refusal':return code==2 and not obs['discoveryComplete'] and totals['read']==0 and totals['discovered']==0 and resources['entriesRead']==4097
    if label=='heavy':return code==2 and totals['graphAnalyzed']==0 and resources['retainedFiles']==0 and totals['read']==1
    if label=='edge-twins':return code==2 and obs['incomplete'] and resources['skippedDirectories']>=1 and totals['graphAnalyzed']+totals['graphPartial']+totals['fileOnly']==totals['parsed']
    raise ValueError('unknown invariant')

def pair(base,cand,label,kind,files,rep,h,reverse=False,warmup=False,worker_count_probe=False):
    with tempfile.TemporaryDirectory(prefix='qs5-perf-') as td:
        temp=pathlib.Path(td)
        if files is not None:
            (temp/'input').mkdir();stage(temp/'input',files,reverse)
        order=[('baseline',base),('candidate',cand)] if rep%2==0 else [('candidate',cand),('baseline',base)]
        rows={}
        for lane,root in order:
            r=invoke(root,label,kind,files,temp,reverse,worker_count_probe);r.update(lane=lane,repetition=rep,warmup=warmup,id=f'{label}-{kind}-{rep}-{lane}');emit(h,r);rows[lane]=r
        a,b=(rows[k] for k in ('baseline','candidate'))
        return a,b,pair_equal(a,b)

def runtimes():
    import importlib.metadata
    return {'python':sys.version.split()[0],'node':subprocess.check_output([NODE,'--version'],text=True).strip(),
        'jsonschema':importlib.metadata.version('jsonschema'),'system':platform.system(),'machine':platform.machine(),'cpuCount':os.cpu_count(),'timer':'time.monotonic',
        'method':"Windows installed tsx with psutil sampled tree working set. No wait4 or concurrent peak claim." if os.name=="nt" else 'Linux wait4 ru_maxrss is kernel maximum RSS for reaped child (including waited descendant max, not concurrent tree sum). Additional 50ms sampled scanner RSS plus observable descendants only; child traversal hidden in this cloud namespace, no aggregate peak claim. Exact Python starts separately counted by real exec shim; sampled PID counts lower bound.',
        'limits':{'maxOutputBytes':CAP_OUT,'maxErrBytes':CAP_ERR,'sampledRssKiB':RSS_LIMIT},
        'inventoryVolatileFields':{'/generatedAt':'timestamp string, wall-clock run start'},'schemaSha256':sha((SCHEMA/'inventory-1.13.schema.json').read_bytes()),'aggregateSchemaSha256':sha((SCHEMA/'scale-coverage-1.0.schema.json').read_bytes()),'phase4GeneratorSha256':sha(OLD.read_bytes()),'kit':{name:decode((ROOT/'node_modules'/name/'package.json').read_bytes())['version'] for name in ('typescript','ajv')}}

def boundary_mode(args,h):
    checks={}
    for label,task in BOUNDARIES+[(x,'SUP-'+x) for x in EXTRAS]:
        if args.case and task not in args.case:continue
        files=workload(label)
        outputs=[]
        # Preflight one actual aggregate. Final additionally compares ordinary
        # inventory for every privacy-safe bounded workload and reverse input.
        if args.preflight:
            with tempfile.TemporaryDirectory(prefix='qs5-preflight-') as td:
                temp=pathlib.Path(td);(temp/'input').mkdir();stage(temp/'input',files)
                r=invoke(args.baseline,label,'aggregate',files,temp);r.update(id=label+'-baseline-preflight',lane='baseline');emit(h,r)
                outputs.append({'preflight':True,'valid':valid(r),'invariant':valid(r) and invariant(label,r['observation'],r['measurement']['exit'])})
            checks[task]={'state':'pass' if all(x['valid'] and x['invariant'] for x in outputs) else 'fail','observed':outputs}
            continue
        for kind in ['aggregate']+([] if label in ('entry-refusal','heavy') else ['inventory']):
            a,b,equal=pair(args.baseline,ROOT,label,kind,files,0,h)
            inv=(valid(a) and valid(b) and invariant(label,a['observation'],a['measurement']['exit']) and invariant(label,b['observation'],b['measurement']['exit'])) if kind=='aggregate' else valid(a) and valid(b)
            if kind=='inventory' and inv:
                # Aggregate already declared opacity. Verify full inventory
                # independently, without attempting to deanonymize any row.
                withheld=outputs[0].get('observation',{}).get('privacyWithheld')
                for r in (a,b):
                    o=r['observation']
                    if withheld:
                        inv &= o['attributableSourceRows']==0 and o['namedLocationCount']==0 and o['opaqueNoSourceContextOrFlow']
                    elif label.split('-')[0] in ('python','javascript','typescript'):
                        inv &= o.get('namedScope') is True and o.get('exactPositiveIfNamed',0)>=1 and o.get('exactWrongIfNamed')==0 and o.get('wrongAnyBoundIfNamed')==0
            outputs.append({'kind':kind,'equal':equal,'invariant':inv,'baselineSemantic':a.get('semanticSha256'),'candidateSemantic':b.get('semanticSha256'),
                'baselineExit':a['measurement']['exit'],'candidateExit':b['measurement']['exit'],'observation':b.get('observation')})
        if label=='fanout':
            code="""import {planScaleUnits} from './src/lib/project-scale-plan.mjs';
const nodes=Array.from({length:513},(_,i)=>({path:'v'+String(i).padStart(3,'0')+'.py',bytes:32,dependencies:[]}));
nodes.push({path:'imports.py',bytes:8192,dependencies:nodes.map(x=>x.path)});
const p=planScaleUnits(nodes,{maxFiles:128,maxBytes:4*1024*1024,maxFanOut:512,maxWorkFiles:1000,maxWorkBytes:16*1024*1024});
console.log(JSON.stringify({globalUnavailable:p.globalUnavailable,unitCount:p.units.length,fallbackCount:p.fallback.length,reasons:p.diagnostics.reasonCounts}));"""
            direct=[]
            for lane,root in [('baseline',args.baseline),('candidate',ROOT)]:
                with tempfile.TemporaryDirectory(prefix='qs5-planner-fanout-') as td:
                    temp=pathlib.Path(td);raw,m=execute([NODE,'--input-type=module','-e',code],root,environment(root,temp),30)
                row={'id':'fanout-direct-'+lane,'lane':lane,'kind':'planner-only','workload':'fanout','measurement':m,'observation':raw}
                emit(h,row);direct.append(row)
            ok=all(r['measurement']['stop'] is None and r['measurement']['exit']==0 and r['observation']=={'globalUnavailable':True,'unitCount':0,'fallbackCount':514,'reasons':{'fan-out-budget':514}} for r in direct)
            outputs.append({'kind':'planner-only','equal':direct[0]['observation']==direct[1]['observation'],'invariant':ok,'publicReason':'graph-budget','plannerReason':'fan-out-budget'})
        if label in ('edge-twins','disconnected'):
            a,b,equal=pair(args.baseline,ROOT,label,'aggregate',files,1,h,reverse=True)
            outputs.append({'kind':'reverse-creation-aggregate','equal':equal,'invariant':valid(a) and valid(b) and b.get('semanticSha256')==outputs[0]['candidateSemantic'] and a.get('semanticSha256')==outputs[0]['baselineSemantic']})
        checks[task]={'state':'pass' if all(x['equal'] and x['invariant'] for x in outputs) else 'fail','observed':outputs}
    return checks

def summarize_pairs(rows):
    # Pairwise full normalized outputs required before any performance inference.
    def summary(group):
        times=[r['measurement']['elapsedSeconds'] for r in group];rss=[r['measurement']['kernelWait4MaxRssKiB'] for r in group];sampled=[r['measurement']['peakSampledObservableRssKiB'] for r in group]
        return {'seconds':times,'medianSeconds':statistics.median(times),'rangeSeconds':[min(times),max(times)],
            'kernelWait4MaxRssKiB':rss,'sampledObservableRssKiB':sampled,'medianKernelMaxRssKiB':statistics.median(rss) if all(x is not None for x in rss) else None,
            'maxKernelMaxRssKiB':max(rss) if all(x is not None for x in rss) else None,
            'observedChildProcesses':[r['measurement']['observedChildProcesses'] for r in group],
            'observedPythonChildren':[r['measurement']['observedPythonChildren'] for r in group]}
    a=[r[0] for r in rows];b=[r[1] for r in rows];s={'pairs':len(rows),'allSemanticEqual':all(r[2] for r in rows),
      'baseline':summary(a),'candidate':summary(b),'allInventoryAndGraphCoverageEqual':all(x['observation']==y['observation'] for x,y in zip(a,b) if 'observation' in x and 'observation' in y)}
    s['latencyDeltaPercent']=100*(s['candidate']['medianSeconds']/s['baseline']['medianSeconds']-1)
    ar=s['baseline']['medianKernelMaxRssKiB'];br=s['candidate']['medianKernelMaxRssKiB']
    s['kernelMaxRssDeltaPercent']=100*(br/ar-1) if ar and br else None
    return s

def performance_mode(args,h):
    checks={}; all_rows=[]; summaries={}
    for label,kind,n in [('small-worker','worker',1),('python-32','aggregate',32),('python-250','aggregate',250),('python-1000','aggregate',1000)]:
        files=None if kind=='worker' else workload(label)
        if args.case and label not in args.case:continue
        # Warm-up is a separate untimed-comparison / logged process pair. Main
        # timing sequence alternates baseline-first and candidate-first AB/BA.
        warm=pair(args.baseline,ROOT,label,kind,files,-1,h,warmup=True)
        count=1 if n==1000 else 5
        rows=[pair(args.baseline,ROOT,label,kind,files,i,h) for i in range(count)]
        all_rows += [warm,*rows]
        s=summarize_pairs(rows);s['warmupSemanticEqual']=warm[2]
        s['workPerformed']={r['lane']:r['observation'] for r in rows[0][:2] if 'observation' in r}
        # Rich timing fixture can be graph-complete yet have an inherited
        # inventory partial status. Keep the exit and report in comparison;
        # a graph-complete exit 2 is not a clean inventory claim.
        def complete_graph(x):
            if not valid(x):return False
            o=x['observation'];t=o['totals']
            return t['read']==t['graphAnalyzed']==n and t['graphPartial']==0 and x['measurement']['exit']==(2 if o['incomplete'] else 0) and (n!=1000 or not o['incomplete'])
        s['expectedCompleteGraph']=all(complete_graph(x) for r in rows for x in r[:2]) if kind=='aggregate' else all(valid(x) and x['observation']['calls']>0 for r in rows for x in r[:2])
        # Detailed threshold response: repeat representative workload for
        # another five pairs, keeping first samples untouched.
        threshold=s['latencyDeltaPercent']>10 or (s['kernelMaxRssDeltaPercent'] is not None and s['kernelMaxRssDeltaPercent']>10)
        if threshold and count>=5:
            follow=[pair(args.baseline,ROOT,label,kind,files,i,h) for i in range(5,10)]
            all_rows+=follow;s['thresholdInvestigation']=summarize_pairs(follow)
        elif threshold:s['thresholdInvestigation']={'reason':'single thousand-file pair is coverage workload, not repeated timing inference'}
        summaries[label]=s
        emit(h,{'id':'summary-'+label,'summary':s})
    def check(id,ok,obs):checks[id]={'state':'pass' if ok else 'fail','observed':obs}
    if not args.case:
        small=summaries['small-worker'];medium=summaries['python-32'];large=summaries['python-250'];thousand=summaries['python-1000']
        check('20-01',small['warmupSemanticEqual'],{'beforeMeasuredPairs':True,'warmupExitAccepted':small['warmupSemanticEqual']})
        for id,s in [('20-02',small),('20-03',medium),('20-04',large)]:
            check(id,s['pairs']==5 and s['allSemanticEqual'] and s['expectedCompleteGraph'],s)
        check('20-05',thousand['allSemanticEqual'] and thousand['expectedCompleteGraph'],thousand)
        flat=[r for pair_rows in all_rows for r in pair_rows[:2]]
        probe_equal=True
        probe_counts={'small-worker':{'baseline':{'workerStarts':1,'otherStarts':0},'candidate':{'workerStarts':1,'otherStarts':0},'directLaunch':True}}
        for label in ('python-32','python-250','python-1000'):
            probe=pair(args.baseline,ROOT,label,'aggregate',workload(label),99,h,worker_count_probe=True)
            unwrapped=next(r for r in flat if r['workload']==label and not r['warmup'] and r['lane']=='baseline')
            probe_equal &= probe[2] and probe[0]['semanticSha256']==unwrapped.get('semanticSha256') and probe[0]['measurement'].get('exactCountingShimBootstrapStarts',0)==probe[1]['measurement'].get('exactCountingShimBootstrapStarts',-1)>0
            probe_counts[label]={r['lane']:{'workerStarts':r['measurement'].get('exactCountingShimBootstrapStarts'),'otherStarts':r['measurement'].get('exactCountingShimOtherStarts')} for r in probe[:2]}
        sampled=all(r['measurement']['rssSamples']>0 and isinstance(r['measurement']['peakSampledObservableRssKiB'],int) and r['measurement']['peakSampledObservableRssKiB']>0 and isinstance(r['measurement']['kernelWait4MaxRssKiB'],int) and r['measurement']['kernelWait4MaxRssKiB']>0 for r in flat)
        check('20-06',sampled,{'sampledCalls':sum(r['measurement']['rssSamples']>0 for r in flat),'method':runtimes()['method'],'childTraversalVisibleCalls':sum(r['measurement']['childTraversalVisible'] for r in flat)})
        check('20-07',len(flat)>=40 and len({r['id'] for r in flat})==len(flat),{'warmupCalls':sum(r['warmup'] for r in flat),'measuredCalls':sum(not r['warmup'] for r in flat),'total':len(flat),'separateCountingProbeCalls':6})
        check('20-08',probe_equal and all('observedPythonChildren' in r['measurement'] and 'observedChildProcesses' in r['measurement'] for r in flat) ,{'sampledNotExact':True,'maxPythonChildren':max(r['measurement']['observedPythonChildren'] for r in flat),'maxChildProcesses':max(r['measurement']['observedChildProcesses'] for r in flat),'countingShimSeparateProbe':probe_counts,'unwrappedSemanticEqual':probe_equal})
        check('20-09',all(s['allSemanticEqual'] and s['allInventoryAndGraphCoverageEqual'] and s['expectedCompleteGraph'] for s in summaries.values()),{k:{'equal':v['allSemanticEqual'],'graph':v['expectedCompleteGraph']} for k,v in summaries.items()})
        check('20-10',all(len(s['baseline']['seconds'])==s['pairs'] and len(s['candidate']['seconds'])==s['pairs'] for s in summaries.values()),{k:{x:v[x]['rangeSeconds'] for x in ('baseline','candidate')} for k,v in summaries.items()})
        crossings={k:v for k,v in summaries.items() if v['latencyDeltaPercent']>10 or (v['kernelMaxRssDeltaPercent'] is not None and v['kernelMaxRssDeltaPercent']>10)}
        unresolved={k:v for k,v in crossings.items() if k!='python-1000' and ('thresholdInvestigation' not in v or v['thresholdInvestigation']['latencyDeltaPercent']>10 or (v['thresholdInvestigation']['kernelMaxRssDeltaPercent'] or 0)>10)}
        check('20-11',not unresolved,{k:{'initialLatencyDeltaPercent':v['latencyDeltaPercent'],'initialRssDeltaPercent':v['kernelMaxRssDeltaPercent'],'repeat':v.get('thresholdInvestigation')} for k,v in crossings.items()})
        check('20-12',all(v['allSemanticEqual'] for v in summaries.values()),{'limitations':'Shared host; kernel max RSS is not simultaneous tree sum, descendant traversal hidden; lower-bound sampled process counts with separate real exec-shim count; fresh processes with potentially warm file cache; no CPU isolation, Windows/installed tsx or production latency/peak claim; single thousand-file pair not throughput benchmark.','environment':runtimes()})
    return checks

def manifest():
    labels=[x[0] for x in BOUNDARIES]+EXTRAS+['python-32','python-250','python-1000']
    out={}
    for label in labels:
        f=workload(label);out[label]={'sha256':content_digest(f),'files':len(f),'bytes':sum(map(len,f.values()))}
    out['small-worker']={'sha256':sha(canonical(REQUEST)),'files':1,'bytes':len(REQUEST['main.py'].encode())}
    return out
def main():
    p=argparse.ArgumentParser();p.add_argument('--baseline',type=pathlib.Path,required=True);p.add_argument('--output',type=pathlib.Path,required=True)
    p.add_argument('--mode',choices=['boundaries','performance','manifest'],required=True);p.add_argument('--preflight',action='store_true');p.add_argument('--case',action='append');p.add_argument('--tree');p.add_argument('--baseline-tree')
    a=p.parse_args();a.baseline=a.baseline.resolve();assert a.baseline!=ROOT and a.output.resolve().parent!=ROOT and ROOT not in a.output.resolve().parents
    if not NODE:return 3
    if os.name=='nt':
        if a.mode!='boundaries':return 3
        import psutil
    elif not pathlib.Path('/proc/self/stat').exists() or not hasattr(os,'wait4'):return 3
    if not a.preflight and a.mode!='manifest':
        assert a.tree and a.baseline_tree and all(len(x)==64 and set(x)<=set('0123456789abcdef') for x in (a.tree,a.baseline_tree)), 'final receipts require externally verified scoped tree identities'
    with a.output.open('x',encoding='utf-8') as h:
        emit(h,{'id':'runtime','runtime':runtimes(),'baselineWorkerSha256':sha((a.baseline/'src/lib/python-flow.py').read_bytes()),
                'candidateWorkerSha256':sha((ROOT/'src/lib/python-flow.py').read_bytes()),'suiteSha256':sha(pathlib.Path(__file__).read_bytes()),
                'preflight':a.preflight,'tree':a.tree,'baselineTree':a.baseline_tree,'fixtureManifest':manifest()})
        if a.mode=='manifest':return 0
        checks=boundary_mode(a,h) if a.mode=='boundaries' else performance_mode(a,h)
        for id,res in checks.items():emit(h,{'id':id,**res})
    print(json.dumps({'checks':{k:v['state'] for k,v in checks.items()},'count':len(checks)},sort_keys=True))
    return int(any(r['state']!='pass' for r in checks.values()))
if __name__=='__main__':sys.exit(main())
