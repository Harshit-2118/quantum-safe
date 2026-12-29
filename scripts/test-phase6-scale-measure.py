#!/usr/bin/env python3
"""Phase6 generated scale CLI and paired same-host performance. No target execution.
Raw stdout is bounded in memory; only digests, counters and fixed assertions persist.
All runs use explicit supplied parser loader; installed qualification is separate.
"""
from __future__ import annotations
import argparse, concurrent.futures, collections, hashlib, importlib.util, json, os, pathlib, platform, shutil, signal, statistics, subprocess, sys, tempfile, threading, time
ROOT=pathlib.Path(__file__).resolve().parents[1]
PYTHON=pathlib.Path(sys.executable).resolve()
NODE=shutil.which("node")
CAP_OUT=16*1024**2
CAP_ERR=65536
RSS_LIMIT=768*1024
spec=importlib.util.spec_from_file_location("scale4",ROOT/"scripts/test-scale-performance.py")
scale4=importlib.util.module_from_spec(spec);spec.loader.exec_module(scale4)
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

def execute(cmd,cwd,env,seconds,stdin=None,help_only=False):
    # Bound wall, sampled descendant RSS, stdout and stderr; process group
    # killed for overrun. A missing or failed worker never passes equality.
    start=time.monotonic()
    p=subprocess.Popen(cmd,cwd=cwd,env=env,stdin=subprocess.PIPE if stdin is not None else subprocess.DEVNULL,
        stdout=subprocess.PIPE,stderr=subprocess.PIPE,start_new_session=True)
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
    peak=None;samples=0;observed=set();max_simultaneous=0;stop=None;child_visibility=False;kernel_peak=None;cpu_user=None;cpu_system=None;parent_peak=None
    def kill():
        try:os.killpg(p.pid,signal.SIGKILL)
        except ProcessLookupError:pass
    def wait_nonblocking():
        nonlocal kernel_peak,cpu_user,cpu_system
        pid,status,usage=os.wait4(p.pid,os.WNOHANG)
        if pid:
            p.returncode=os.waitstatus_to_exitcode(status)
            kernel_peak=usage.ru_maxrss;cpu_user=usage.ru_utime;cpu_system=usage.ru_stime
            return True
        return False
    try:
        while not wait_nonblocking():
            memory,procs,child_files=descendants(p.pid)
            child_visibility|=child_files>0
            parent_rss=scale4.rss(p.pid)
            if parent_rss is not None:parent_peak=max(parent_peak or 0,parent_rss)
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
                'rssSamples':samples,'peakSampledParentRssKiB':parent_peak,'wait4UserCpuSeconds':cpu_user,'wait4SystemCpuSeconds':cpu_system,'kernelWait4MaxRssKiB':kernel_peak,'childTraversalVisible':child_visibility,'observedChildProcesses':len(child_observed),'observedPythonChildren':sum('python' in x[2].lower() for x in child_observed),
                'peakObservedSimultaneousProcesses':max_simultaneous,'timeoutSeconds':seconds}
    if stop: return None,measurement
    if help_only:return {"helpRecognized": b"Usage:" in out and b"--python-syntax" in out},measurement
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
    return {'PATH':str(empty),'HOME':str(home),'TMPDIR':str(tempdir),'TEMP':str(tempdir),'TMP':str(tempdir),
      'QS_PHASE1_RUNTIME':str(root),'QS_PHASE1_SOURCE_ROOT':str(root),'TZ':'UTC','LANG':'C.UTF-8',
      'PYTHONDONTWRITEBYTECODE':'1','NEXT_TELEMETRY_DISABLED':'1','TSX_DISABLE_CACHE':'1'}

# Distinct opaque synthetic components, stateful parser patterns in TS/JS.
def workload(label):
    n=int(label.rsplit('-',1)[-1]) if label.rsplit('-',1)[-1].isdigit() else None
    if label.startswith(('javascript-','typescript-','python-')) and n:
        return scale4.make_files(label.rsplit('-',1)[0],n)
    if label=='small-js':
        return {'sample.js':b'import {createHash as digest} from "node:crypto";\nconst output=digest("sha512");\n'}
    if label=='small-ts':
        return {'sample.ts':b'import {createHash as digest} from "node:crypto";\nconst algo: string="sha512";\nconst output=digest(algo);\n'}
    if label=='medium-mixed':
        f={};f.update(scale4.make_files('javascript',24));f.update(scale4.make_files('typescript',24));f.update(scale4.make_files('python',24))
        # Use unique stems across languages rather than ambiguous emitted JS/TS twins.
        f={('ts_'+k if k.endswith('.ts') else k):(v.replace(b'./v',b'./ts_v') if k.endswith('.ts') else v) for k,v in f.items()}
        return f
    if label=='near-cap':
        return scale4.make_files('javascript',64)
    if label=='large-disconnected':
        f={}
        for i in range(125):
            p=f'p{i:03}'
            f[p+'/provider.js']=b'export {createHash as digest} from "node:crypto";\n' if i%2==0 else b'export function digest(x){return x;}\n'
            f[p+'/caller.js']=b'import {digest} from "./provider.js";\ndigest("sha512");\n'
        return f
    if label=='ts-heavy':
        f=scale4.make_files('typescript',63)
        for i in range(3,59,4):
            k=f'v{i:05}.ts';v=f.pop(k);f[k+'x']=b'import {createHash as digest} from "node:crypto";\ninterface Item { value:string }\nconst value: Item={value:"sha512"};\nconst rendered=<span/>;\ndigest(value.value);\n'
        return f
    if label=='entry-refusal':
        return {f'f{i:05}.js':b'export const inert=1;\n' for i in range(5000)}
    if label=='mixed-partial':
        return {'ok.js':b'import {createHash} from "node:crypto"; createHash("sha512");\n','broken.py':b'not valid !!\n','valid.ts':b'export const inert:number=3;\n'}
    if label=='long-line':
        return {'long.js':('//'+'a'*2100+'\n').encode(),'ok.js':b'import {createHash} from "node:crypto"; createHash("sha512");'}
    if label=='heavy-file':
        return scale4.make_files('javascript',1,'heavy')
    if label=='encoding':
        return {'bad.js':b'\xff','valid.js':b'\xef\xbb\xbfimport {createHash} from "node:crypto";\r\nconst \xcf\x80="\xf0\x9f\x98\x80"; createHash("sha512");\r\n','dist/excluded.js':b'import {createHash} from "node:crypto"; createHash("sha512");'}
    if label=='isolation':
        return {'provider.js':b'export {createHash as digest} from "node:crypto";\n','caller.js':b'import {digest} from "./provider.js";\ndigest("sha512");\n'}
    if label=='decoy':
        return {'provider.js':b'export function digest(v){return v;}\n','caller.js':b'import {digest} from "./provider.js";\ndigest("sha512");\n'}
    raise ValueError('unknown workload '+label)

def normalize(x):
    x=json.loads(canonical(x))
    # Only known volatile top-level timestamp; no evidence fields removed.
    if isinstance(x.get('generatedAt'),str):del x['generatedAt']
    return x

def reduce_aggregate(report):
    # Independent closed aggregate projection. Reject malformed input rather
    # than forwarding arbitrary string values (including paths or source).
    if report is None:return None
    keys={"version","kind","scope","discoveryComplete","incomplete","privacyWithheld","languages","totals","resources","reasons","reportedFindings"}
    languages={"python","javascript","typescript","other"}
    counters={"discovered","admitted","read","parsed","graphAdmitted","graphAnalyzed","graphPartial","fileOnly","textOnly","skipped","unavailable","withheld"}
    resources={"entriesRead","bytesRead","filesRead","retainedFiles","retainedBytes","skippedDirectories","units","workFiles","workBytes"}
    reasons=set("""admission-incomplete ambient-shared-scope ambiguous-local-module ambiguous-path component-limit cross-unit-authority-uncertain declaration-only dependency-or-worker-fallback depth-limit directory-changed directory-unreadable dynamic-dependency dynamic-scope edge-budget entry-limit excluded fan-out-budget file-byte-limit file-changed file-unreadable global-scope-incomplete graph-budget graph-partial index-node-budget index-resolution-budget index-unavailable invalid-encoding inventory-byte-limit legacy-incomplete legacy-privacy-retained line-limit missing-or-unsupported-module opaque-mutation other-bounded-limit parse-error parser-unavailable parser-unavailable-or-limited pending-result-limit requirements-limit reserved-output result-budget result-limit retention-limit scope-incomplete source-privacy special-file symbolic-link syntax-incomplete text-only unavailable-local-import unit-incomplete unplanned-file unresolved-import unsafe-path unsupported unsupported-dynamic-import unsupported-dynamic-require unsupported-import-equals unsupported-path-alias unsupported-specifier user-exclusion vertex-budget work-budget worker-incomplete worker-unavailable""".split())
    integer=lambda n:type(n) is int and 0<=n<2**53
    def require(ok):
        if not ok:raise ValueError('aggregate-contract-invalid')
    require(set(report)==keys and report['version']==1 and report['kind']=='scale-coverage' and report['scope']=='opt-in-bounded-static')
    require(all(type(report[k]) is bool for k in ('discoveryComplete','incomplete','privacyWithheld')))
    require(report['discoveryComplete'] or report['incomplete'])
    require(set(report['languages'])==languages and set(report['resources'])==resources and integer(report['reportedFindings']) and report['reportedFindings']<=4096)
    require(all(integer(v) for v in report['resources'].values()))
    require(set(report['reasons'])<=reasons and all(integer(v) and v>0 for v in report['reasons'].values()))
    for row in list(report['languages'].values())+[report['totals']]:
        require(set(row)==counters and all(integer(v) for v in row.values()))
        require(sum(row[k] for k in ('graphAnalyzed','graphPartial','fileOnly','textOnly','skipped','unavailable'))==row['discovered'])
        require(row['graphAnalyzed']+row['graphPartial']<=row['graphAdmitted']<=row['read']<=row['admitted']<=row['discovered'])
        require(row['graphAnalyzed']+row['graphPartial']+row['fileOnly']==row['parsed'] and row['parsed']<=row['read'])
        require(row['withheld']==(row['read'] if report['privacyWithheld'] else 0))
    require(all(report['totals'][k]==sum(v[k] for v in report['languages'].values()) for k in counters))
    res=report['resources'];t=report['totals']
    require(res["retainedFiles"]<=1000 and res["retainedBytes"]<=16*1024**2 and res["bytesRead"]<=16*1024**2 and res["entriesRead"]<=4097)
    require(t["read"]<=res["filesRead"] and t["graphAdmitted"]<=res["retainedFiles"])
    require(res['retainedFiles']<=t['read'] and res['retainedBytes']<=res['bytesRead'] and t['graphAdmitted']<=res['workFiles'] and res['units']<=res['workFiles'])
    require(res['workFiles']<=2*res['retainedFiles'] and res['workBytes']<=2*res['retainedBytes'])
    return report


def relocated_digest(x):
    # Independent comparison axis only: projectIdentity deliberately changes
    # with relocated root. Keep full nonvolatile hash and identity-presence bit
    # alongside digest excluding precisely this known provenance member.
    y=normalize(x);v=y.get('provenance')
    if isinstance(v,dict) and isinstance(v.get('projectIdentity'),str):
        root_identity=v.pop('projectIdentity')
        return sha(canonical(y)),sha(root_identity.encode())
    return None,None

def reduce(raw,kind):
    if raw is None:return None
    if kind=='help':return raw
    if kind=='aggregate':return reduce_aggregate(raw)
    inv=raw.get('inventory',[]);syn=raw.get('syntaxAnalysis',{});summary=raw.get('summary',{})
    locations=[l for a in inv for l in a.get('locations',[])]
    findings=summary.get('totalFindings')
    if findings!=len(locations):raise ValueError('malformed finding count')
    bound=[x for x in locations if x.get('dataFlow',{}).get('resolvedCallee') and x.get('evidenceScope')=='source-bound']
    return {'files':summary.get('totalFilesScanned'),'bytes':summary.get('bytesScanned'),'findings':findings,
        'incomplete':summary.get('incomplete'),'status':dict(collections.Counter(f.get('status') for f in syn.get('files',[]))),
        'bound':len(bound),'withheld':sum(x.get('evidenceScope')=='metadata-only' for x in locations),
        'crossBound':sum((x.get('dataFlow') or {}).get('method')=='bounded-javascript-cross-module-flow' for x in bound),
        'coverageErrorCount':len(raw.get('coverage',{}).get('errors',[]))}

def invoke(root,fixture,files,label,kind,rep,side,home,*,explicit_python=True,legacy=False,isolated=False,group=1,warmup=False,python_exe=None):
    before=fixture_check(fixture,files);args=[NODE,'--max-old-space-size=512','--disable-warning=MODULE_TYPELESS_PACKAGE_JSON','--import','./scripts/test-phase1-writer-loader.mjs','scripts/cli.ts']
    portable=['node',*args[1:]]
    if kind=='help':args+=['--help'];portable+=['--help']
    else:
        target=fixture
        args += [str(target),'--format','json'];portable+=['<inert-scope>','--format','json']
        if not legacy:args+=['--scale-project'];portable+=['--scale-project']
        if kind=='aggregate':args+=['--scale-summary'];portable+=['--scale-summary']
        if explicit_python and any(k.endswith('.py') for k in files):args+=['--python-syntax',str(python_exe or PYTHON)];portable+=['--python-syntax','<instrumented-python>' if python_exe else '<explicit-python>']
    raw,measure=execute(args,root,environment(root,home),180 if len(files)>=1000 else 90,help_only=kind=='help')
    if fixture_check(fixture,files)!=before:raise AssertionError('changed input')
    try:safe=reduce(raw,kind)
    except (ValueError,TypeError,KeyError,AssertionError,AttributeError):safe=None;measure['stop']='invalid-report-contract'
    relocated_digest_value,root_identity_digest=relocated_digest(raw) if raw is not None and kind=='inventory' else (None,None)
    return {'id':f'{side}-{label}-{kind}-{group}-{rep}'+('-warmup' if warmup else ''), 'side':side,'label':label,'kind':kind,
         'repetition':rep,'group':group,'warmup':warmup,'inputFiles':len(files),'inputBytes':sum(map(len,files.values())),
         'inputDigest':before,'command':portable,'normalizedSha256':sha(canonical(normalize(raw))) if raw is not None else None,
         'measurement':measure,'reduced':safe,'inputUnchanged':True,'relocationComparableSha256':relocated_digest_value,'projectIdentityDigest':root_identity_digest}

def valid(r):
    return r['measurement']['stop'] is None and r['reduced'] is not None and r['measurement']['exit'] in (0,2)
def pair_equivalent(a,b):
    return valid(a) and valid(b) and a['inputDigest']==b['inputDigest'] and a['measurement']['exit']==b['measurement']['exit'] and a['normalizedSha256']==b['normalizedSha256'] and a['reduced']==b['reduced']
def metrics(pairs):
    eligible=[(a,b) for a,b in pairs if pair_equivalent(a,b)]
    def med(side,k):
        vals=[p[side]['measurement'][k] for p in eligible];return statistics.median(vals) if vals and all(v is not None for v in vals) else None
    wall_a,wall_b=med(0,'elapsedSeconds'),med(1,'elapsedSeconds')
    return {'pairs':len(pairs),'equivalentPairs':len(eligible),
     'baselineMedianSeconds':wall_a,'candidateMedianSeconds':wall_b,
     'relativeElapsedMedian':wall_b/wall_a-1 if wall_a and wall_b else None,
      'baselineMedianParentRssKiB':med(0,'peakSampledParentRssKiB'),'candidateMedianParentRssKiB':med(1,'peakSampledParentRssKiB'),
     'relativeParentRssMedian':med(1,'peakSampledParentRssKiB')/med(0,'peakSampledParentRssKiB')-1 if med(0,'peakSampledParentRssKiB') and med(1,'peakSampledParentRssKiB') else None,
     'baselineMedianKernelWait4RssKiB':med(0,'kernelWait4MaxRssKiB'),'candidateMedianKernelWait4RssKiB':med(1,'kernelWait4MaxRssKiB'),
     'baselineMedianCpuUserSeconds':med(0,'wait4UserCpuSeconds'),'candidateMedianCpuUserSeconds':med(1,'wait4UserCpuSeconds')}

def main():
    p=argparse.ArgumentParser();p.add_argument('--baseline',required=True,type=pathlib.Path);p.add_argument('--candidate',required=True,type=pathlib.Path)
    p.add_argument('--mode',required=True,choices=['controls','thousand','performance','launch-count','determinism']);p.add_argument('--side',choices=['baseline','candidate','both'],default='both')
    p.add_argument('--label',action='append');p.add_argument('--output',required=True,type=pathlib.Path);a=p.parse_args()
    base=a.baseline.resolve();cand=a.candidate.resolve();o=a.output.resolve();assert base not in o.parents and cand not in o.parents
    roots={'baseline':base,'candidate':cand}
    sides=['baseline','candidate'] if a.side=='both' else [a.side]
    with o.open('x') as h,tempfile.TemporaryDirectory(prefix='p6-scale-measure-') as td:
        temp=pathlib.Path(td)
        emit(h,{'id':'runtime','mode':a.mode,'node':subprocess.check_output([NODE,'--version'],text=True).strip(),'python':sys.version.split()[0],
                'platform':platform.system(),'parser':{k:json.loads((v/'node_modules/typescript/package.json').read_bytes())['version'] for k,v in roots.items()},
                'method':'50ms requested sampled parent and observable descendants; Linux wait4 RSS is kernel high-water for waited process/descendants, not sum; wait4 CPU as reaped by kernel; actual scanner invocations one per row, hidden child starts not measurable; same stage path. No target code execution.'})
        if a.mode=='determinism':
            f=workload('isolation');g=workload('decoy')
            # Distinct roots, identical filenames. All target sources inert.
            for side in sides:
                dirs={}
                for key,files,rev in [('forward',f,False),('relocated',f,False),('wrong',g,False)]:
                    d=temp/(side+'-'+key);d.mkdir();stage(d,files,reverse=rev);dirs[key]=(d,files)
                def call(key,rep):
                    d,fs=dirs[key]
                    rec=invoke(roots[side],d,fs,'det-'+key,'inventory',rep,side,temp)
                    return rec
                emit(h,call('forward',0))
                # Same root, same input bytes; reverse creation only.
                d,fs=dirs['forward'];shutil.rmtree(d);d.mkdir();stage(d,fs,reverse=True)
                emit(h,call('forward',3))
                for key,rep in [('relocated',0),('wrong',0),('forward',1)]:
                    emit(h,call(key,rep))
                with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
                    jobs=[pool.submit(call,key,2) for key in ('forward','wrong')]
                    for job in jobs:emit(h,job.result())
                for d,_ in dirs.values():shutil.rmtree(d)
        elif a.mode=='launch-count':
            f=workload('medium-mixed');stage_root=temp/'inert';stage_root.mkdir();stage(stage_root,f)
            for side in sides:
                marker=temp/('worker-starts-'+side);shim=temp/('explicit-python-'+side)
                # Scanner-owned Python worker program is forwarded unchanged.
                # Fixed execution marker only, never argv/payload/source.
                shim.write_text('#!'+str(PYTHON)+'\nimport os,sys\nwith open('+repr(str(marker))+', "ab") as f: f.write(b"1\\n")\nos.execv('+repr(str(PYTHON))+',['+repr(str(PYTHON))+', *sys.argv[1:]])\n')
                shim.chmod(0o700)
                r=invoke(roots[side],stage_root,f,'medium-mixed','aggregate',0,side,temp,python_exe=shim)
                r['id']=side+'-launch-count';r['actualPythonInterpreterLaunches']=len(marker.read_bytes().splitlines()) if marker.exists() else 0
                r['notTimingComparable']=True
                emit(h,r)
        elif a.mode=='performance':
            assert a.side=='both'
            labels=a.label or ['cold-launch','small-js','small-ts','medium-mixed','near-cap','large-disconnected','ts-heavy']
            for label in labels:
                f={} if label=='cold-launch' else workload(label);stage_root=temp/'inert';stage_root.mkdir();stage(stage_root,f)
                kind='help' if label=='cold-launch' else 'aggregate'
                for side in sides:
                    emit(h,invoke(roots[side],stage_root,f,label,kind,-1,side,temp,warmup=True))
                summaries=[]
                for group in (1,2):
                    pairs=[]
                    for rep in range(5):
                        rec={}
                        for side in sides if (rep+group)%2 else sides[::-1]:
                            rec[side]=invoke(roots[side],stage_root,f,label,kind,rep,side,temp,group=group);emit(h,rec[side])
                        pairs.append((rec['baseline'],rec['candidate']))
                    summary=metrics(pairs)
                    emit(h,{'id':f'{label}-group-{group}-summary','label':label,'group':group,**summary});summaries.append(summary)
                    if group==1 and all(summary[k] is not None and abs(summary[k])<=0.10 for k in ('relativeElapsedMedian','relativeParentRssMedian')):break
                shutil.rmtree(stage_root)
        else:
            labels=a.label or (['javascript-1000','typescript-1000','python-1000','entry-refusal'] if a.mode=='thousand' else [
                'javascript-63','javascript-64','javascript-65','typescript-63','typescript-64','typescript-65',
                'python-127','python-128','python-129','mixed-partial','long-line','heavy-file','encoding','isolation','decoy'])
            for label in labels:
                f=workload(label);stage_root=temp/'inert';stage_root.mkdir();stage(stage_root,f)
                for side in sides:
                    emit(h,invoke(roots[side],stage_root,f,label,'aggregate',0,side,temp))
                    if label in ('javascript-65','typescript-65','python-129','javascript-1000','typescript-1000','python-1000','entry-refusal','isolation','decoy'):
                        emit(h,invoke(roots[side],stage_root,f,label,'inventory',0,side,temp))
                    if label=='isolation':
                        isolated_root=temp/'isolated';isolated_root.mkdir();isolated_files={'caller.js':f['caller.js']};stage(isolated_root,isolated_files)
                        emit(h,invoke(roots[side],isolated_root,isolated_files,label,'inventory',1,side,temp,legacy=True,isolated=True));shutil.rmtree(isolated_root)
                shutil.rmtree(stage_root)
    return 0
if __name__=='__main__':sys.exit(main())
