#!/usr/bin/env python3
"""Independent inert workload performance harness; no target code executed.

Only explicit generated roots are enumerated, and only descendants of the launched
scanner process are sampled. RSS is sampled, not an instantaneous hard bound.
"""
from __future__ import annotations
import argparse, collections, hashlib, json, os, signal, shutil, subprocess, sys, tempfile, threading, time
from contextlib import nullcontext
from pathlib import Path

ROOT=Path(__file__).resolve().parents[1]
NODE=shutil.which('node')
PYTHON=str(Path(sys.executable).resolve())
OUT_LIMIT=16*1024*1024
ERR_LIMIT=65536
RSS_CEILING_KIB=768*1024
LANG_SUFFIX={'python':'.py','javascript':'.js','typescript':'.ts'}
COUNTS={'python':[127,128,129,250,500,1000],'javascript':[63,64,65,250,500,1000],'typescript':[63,64,65,250,500,1000]}
POINT_FAMILIES={'SHA-256','SHA-512','SHA-1','SHA-384','MD5'}

def sha(b):return hashlib.sha256(b).hexdigest()
def canon(x):return json.dumps(x,sort_keys=True,ensure_ascii=False,separators=(',',':')).encode()
def digest(xs):return sha(canon({k:sha(v) for k,v in sorted(xs.items())}))
def load_unique(pairs):
    d={}
    for k,v in pairs:
        if k in d: raise ValueError('duplicate-key')
        d[k]=v
    return d

def make_files(language,n,shape='sparse'):
    ext=LANG_SUFFIX[language]
    if shape=='heavy':
        # A bounded, one-line-at-a-time source of 1MiB+1024: no huge single line.
        return {'heavy'+ext:(b'# inert\n' if language=='python' else b'// inert\n')*(1_049_600//(8 if language=='python' else 9)+1)}
    if shape=='dense':
        # A single component larger than the legacy JS/TS or Python file cap.
        out={}
        for i in range(n):
            peers=sorted({(i+j)%n for j in range(1,5)})
            if language=='python':
                text=''.join(f'import v{v:05}\n' for v in peers)+'marker=1\n'
            else:
                text=''.join(f"import './v{v:05}.{'js' if language=='typescript' else 'js'}';\n" for v in peers)+'export const marker=1;\n'
            out[f'v{i:05}'+ext]=text.encode()
        return out
    if n<5: raise ValueError('sparse requires at least five files')
    name=lambda i:f'v{i:05}'+ext
    if language=='python':
        files={name(i):b'marker=1\n' for i in range(n)}
        files[name(0)]=b'from hashlib import sha512 as digest_value\n'
        files[name(1)]=b'def digest_value(value):\n    return value\n'
        files[name(n-2)]=b'from v00001 import digest_value\ndef wrong(value):\n    return digest_value(value)\n'
        files[name(n-1)]=b'from v00000 import digest_value\ndef right(value):\n    return digest_value(value)\n'
        files[name(2)]=b'import hashlib\ndef local(value):\n    return hashlib.sha256(value)\n'
    else:
        files={name(i):b'export const marker=1;\n' for i in range(n)}
        files[name(0)]=b"export {createHash as digestValue} from 'node:crypto';\n"
        files[name(1)]=b'export function digestValue(value){return value;}\n'
        files[name(n-2)]=b"import {digestValue} from './v00001.js';\nexport function wrong(){return digestValue('sha512');}\n"
        files[name(n-1)]=b"import {digestValue} from './v00000.js';\nexport function right(){return digestValue('sha512');}\n"
        files[name(2)]=b"import {createHash} from 'node:crypto';\nexport function local(){return createHash('sha256');}\n"
    return files

def stage(path,files):
    for name,value in sorted(files.items()):
        assert '/' not in name and '\\' not in name
        (path/name).write_bytes(value)
    return observed_tree(path,files)
def observed_tree(path,files):
    entries=sorted(path.iterdir())
    assert [x.name for x in entries]==sorted(files)
    actual={}
    for x in entries:
        assert not x.is_symlink() and x.is_file()
        actual[x.name]=x.read_bytes()
    return digest(actual)

def rss(pid):
    try:
        for line in Path(f'/proc/{pid}/status').read_text().splitlines():
            if line.startswith('VmRSS:'):return int(line.split()[1])
    except (OSError,ValueError):pass
    return None
def tree_rss(pid):
    todo=[pid]; seen=set();total=0;sampled=0
    while todo and len(seen)<128:
        current=todo.pop()
        if current in seen:continue
        seen.add(current)
        value=rss(current)
        if value is not None:total+=value;sampled+=1
        try:todo.extend(int(x) for x in Path(f'/proc/{current}/task/{current}/children').read_text().split())
        except (OSError,ValueError):pass
    return total if sampled else None

def execute(cmd,source_root,temp,timeout,help_output=False):
    env={'PATH':str(temp/'empty-path'),'HOME':str(temp),'TMPDIR':str(temp),'TMP':str(temp),'TEMP':str(temp),
         'QS_PHASE1_RUNTIME':str(source_root),'QS_PHASE1_SOURCE_ROOT':str(source_root),
         'TZ':'UTC','LANG':'C.UTF-8','PYTHONDONTWRITEBYTECODE':'1'}
    for k in ('SYSTEMROOT','SystemRoot','WINDIR'):
        if k in os.environ:env[k]=os.environ[k]
    start=time.monotonic()
    p=subprocess.Popen(cmd,cwd=source_root,env=env,stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,
                       stderr=subprocess.PIPE,start_new_session=(os.name=='posix'))
    retained=[bytearray(),bytearray()];overflow=threading.Event()
    def drain(s,out,cap):
        with s:
            while True:
                b=s.read(65536)
                if not b:break
                available=max(0,cap-len(out))
                out.extend(b[:available])
                if len(b)>available:overflow.set();break
    threads=[threading.Thread(target=drain,args=(p.stdout,retained[0],OUT_LIMIT),daemon=True),
             threading.Thread(target=drain,args=(p.stderr,retained[1],ERR_LIMIT),daemon=True)]
    for t in threads:t.start()
    peak=None;hpeak=rss(os.getpid());samples=0;stop=None
    def kill():
        try:
            if os.name=='posix':os.killpg(p.pid,signal.SIGKILL)
            else:p.kill()
        except ProcessLookupError:pass
    try:
        while p.poll() is None:
            v=tree_rss(p.pid);h=rss(os.getpid())
            if v is not None:peak=max(peak or 0,v);samples+=1
            if h is not None:hpeak=max(hpeak or 0,h)
            if overflow.is_set():stop='output-ceiling'
            elif time.monotonic()-start>=timeout:stop='wall-ceiling'
            elif peak is not None and peak>=RSS_CEILING_KIB:stop='sampled-rss-ceiling'
            if stop:kill();break
            time.sleep(.05)
    except KeyboardInterrupt:
        kill();p.wait(timeout=10)
        for t in threads:t.join(timeout=3)
        raise
    p.wait(timeout=10)
    for t in threads:t.join(timeout=3)
    if any(t.is_alive() for t in threads):kill();stop=stop or 'pipe-drain-ceiling'
    if overflow.is_set():stop=stop or 'output-ceiling'
    out,err=map(bytes,retained)
    rec={'exit':p.returncode,'elapsedSeconds':round(time.monotonic()-start,4),'stdoutBytes':len(out),'stderrBytes':len(err),
         'stdoutSha256':sha(out),'stderrSha256':sha(err),'childPeakSampledRssKiB':peak,'harnessPeakSampledRssKiB':hpeak,
         'rssSamples':samples,'stop':stop,'wallCeilingSeconds':timeout,'sampledRssCeilingKiB':RSS_CEILING_KIB,'stdoutCeilingBytes':OUT_LIMIT}
    if stop:return None,rec
    if help_output:
        rec['helpRecognized']=b'Usage:' in out and b'--python-syntax' in out
        if not rec['helpRecognized']:rec['stop']='invalid-help-output'
        return None,rec
    try:
        parsed=json.loads(out,object_pairs_hook=load_unique)
        if type(parsed) is not dict:raise ValueError('object required')
        return parsed,rec
    except (UnicodeError,ValueError):rec['stop']='no-valid-json';return None,rec

def pointset(source,target):
    s=source.decode();start=s.rfind(target+'(');assert start>=0
    i=start+len(target)+1
    idx=[start,i,i+1] if i<len(s) and s[i] in ('"',"'") else [start,i]
    return {(s[:v].count('\n')+1,len(s[:v].split('\n')[-1].encode('utf-16-le'))//2+1) for v in idx}

def reduce_inventory(report,files,language,shape):
    if report is None:return None
    synt=report.get('syntaxAnalysis',{});rows=synt.get('files',[])
    py=synt.get('pythonProject')
    modules=sorted({p['modules'] for row in rows if isinstance(row,dict)
                    and isinstance((p:=(row.get('flow') or {}).get('project')),dict) and type(p.get('modules')) is int})
    source=report.get('provenance',{}).get('sourceFiles',[])
    scope={x.get('path') for x in source}==set(files)
    expected_provider='hashlib.' if language=='python' else 'node:crypto.'
    positive=negative=None
    if shape=='sparse' and scope:
        caller=sorted(files)[-1];wrong=sorted(files)[-2]
        target='digest_value' if language=='python' else 'digestValue'
        pos=pointset(files[caller],target);neg=pointset(files[wrong],target)
        positive=negative=0
    tiers=collections.Counter();count=0;explicit_bound=0;opaque=0
    for group in report.get('inventory',[]):
        for loc in group.get('locations',[]):
            count+=1
            flow=loc.get('dataFlow') or {}
            scope_value=loc.get('evidenceScope')
            bound=(scope_value=='source-bound' and bool(flow.get('resolvedCallee')))
            if bound:explicit_bound+=1
            if scope_value=='metadata-only':opaque+=1
            tiers['source-bound-flow' if bound else 'metadata-only' if scope_value=='metadata-only' else 'other']+=1
            if positive is not None and bound and group.get('algorithm')=='SHA-512' and (flow.get('resolvedCallee','').startswith(expected_provider) or (language!='python' and flow.get('resolvedCallee','').startswith('crypto.'))):
                p=(loc.get('line'),loc.get('column'))
                if loc.get('path')==caller and p in pos:positive+=1
                if loc.get('path')==wrong and p in neg:negative+=1
    summ=report.get('summary',{});cov=report.get('coverage',{})
    return {'schemaVersion':report.get('schemaVersion'),'scanned':summ.get('totalFilesScanned'),'bytes':summ.get('bytesScanned'),
            'findings':summ.get('totalFindings'),'countedFindingLocations':count,'incomplete':summ.get('incomplete'),
            'statuses':dict(collections.Counter(x.get('status','unknown') for x in rows)),'legacyJsModuleCountValues':modules,
            'legacyPythonModules':py.get('modules') if isinstance(py,dict) else None,
            'namedSourceScope':scope,'explicitSourceBoundFlowCount':explicit_bound,'metadataOnlyCount':opaque,
            'tiers':dict(tiers),'crossLinkExactIfNamed':positive,'wrongCallerBoundIfNamed':negative,
            'skips':len(cov.get('skipped',[])),'errors':len(cov.get('errors',[])),'longLines':len(cov.get('longLines',[]))}

def reduce_aggregate(report):
    # Independent closed aggregate projection. Reject malformed input rather
    # than forwarding arbitrary string values (including paths or source).
    if report is None:return None
    keys={"version","kind","scope","discoveryComplete","incomplete","privacyWithheld","languages","totals","resources","reasons","reportedFindings"}
    languages={"python","javascript","typescript","other"}
    counters={"discovered","admitted","read","parsed","graphAdmitted","graphAnalyzed","graphPartial","fileOnly","textOnly","skipped","unavailable","withheld"}
    resources={"entriesRead","bytesRead","filesRead","retainedFiles","retainedBytes","skippedDirectories","units","workFiles","workBytes"}
    reasons=set("""excluded unsupported reserved-output symbolic-link special-file file-byte-limit inventory-byte-limit invalid-encoding unsafe-path directory-changed directory-unreadable depth-limit entry-limit file-changed file-unreadable retention-limit line-limit parser-unavailable syntax-incomplete dependency-or-worker-fallback worker-incomplete result-limit requirements-limit user-exclusion legacy-privacy-retained source-privacy text-only other-bounded-limit ambiguous-path unresolved-import vertex-budget fan-out-budget edge-budget component-limit work-budget global-scope-incomplete""".split())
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
    require(res['retainedFiles']<=t['read'] and res['retainedBytes']<=res['bytesRead'] and t['graphAdmitted']<=res['workFiles'] and res['units']<=res['workFiles'])
    require(res['workFiles']<=2*res['retainedFiles'] and res['workBytes']<=2*res['retainedBytes'])
    return report

def emit(h,row):h.write(canon(row).decode()+'\n');h.flush()
def invoke(source_root,files,language,shape,mode,repetition,timeout,aggregate=False,py=True,prepared=None):
    if not NODE:raise SystemExit('node unavailable')
    with (nullcontext(str(prepared)) if prepared is not None else tempfile.TemporaryDirectory(prefix='qs-scale-perf-')) as td:
        temp=Path(td);fixture=temp/'input'
        if prepared is None:
            fixture.mkdir();(temp/'empty-path').mkdir();before=stage(fixture,files)
        else:before=observed_tree(fixture,files)
        assert before==digest(files)
        args=[NODE,'--max-old-space-size=512','--disable-warning=MODULE_TYPELESS_PACKAGE_JSON','--import','./scripts/test-phase1-writer-loader.mjs','scripts/cli.ts',str(fixture),'--format','json']
        clean=['node','--max-old-space-size=512','--disable-warning=MODULE_TYPELESS_PACKAGE_JSON','--import','./scripts/test-phase1-writer-loader.mjs','scripts/cli.ts','<synthetic-root>','--format','json']
        if language=='python' and py:args+=['--python-syntax',PYTHON];clean+=['--python-syntax','<explicit-python>']
        if mode=='enabled':args+=['--scale-project'];clean+=['--scale-project']
        if aggregate:args+=['--scale-summary'];clean+=['--scale-summary']
        raw,rec=execute(args,source_root,temp,timeout)
        assert observed_tree(fixture,files)==before
        try:reduced=reduce_aggregate(raw) if aggregate else reduce_inventory(raw,files,language,shape)
        except (ValueError,TypeError,AttributeError,KeyError):
            rec['stop']='invalid-reduced-contract';reduced=None
        return {'command':clean,'lane':'Node-TypeScript-loader-adapter','mode':mode,'reportKind':'aggregate' if aggregate else 'inventory',
                'language':language,'shape':shape,'files':len(files),'bytes':sum(map(len,files.values())),
                'inputDigest':before,'unchangedAfter':True,'repetition':repetition,'parserRequested':language=='python' and py,
                'measurement':rec,'reduced':reduced,'stagingPolicy':'same-disposable-root' if prepared is not None else 'fresh-disposable-root'}

def cells(phase,profile):
    if profile=='boundaries':
        for lang,ns in COUNTS.items():
            for n in ns[:3]:
                for rep in range(2):yield lang,n,'sparse',rep,False,True,90
                if phase=='candidate':yield lang,n,'sparse',0,True,True,90
        yield 'python',129,'sparse',0,False,False,90
        if phase=='candidate':yield 'python',129,'sparse',0,True,False,90
    elif profile=='large':
        for lang,ns in COUNTS.items():
            for n in ns[3:]:
                for rep in range(2 if n==1000 else 1):yield lang,n,'sparse',rep,False,True,120
                if phase=='candidate':yield lang,n,'sparse',0,True,True,120
    elif profile=='adversarial' and phase=='candidate':
        # No unbounded baseline 5k. Existing baseline whole-directory reads are not compared.
        yield 'javascript',5000,'sparse',0,False,True,75
        yield 'javascript',5000,'sparse',0,True,True,75
        for lang,n in [('javascript',65),('python',129),('typescript',65)]:
            yield lang,n,'dense',0,True,True,90
        yield 'javascript',1,'heavy',0,True,True,90
    elif profile=='smoke':
        yield 'javascript',5,'sparse',0,False,True,40

def main():
    p=argparse.ArgumentParser();p.add_argument('--source-root',type=Path,required=True);p.add_argument('--phase',choices=['baseline','candidate'],required=True)
    p.add_argument('--profile',choices=['boundaries','large','adversarial','smoke','warm','startup'],required=True);p.add_argument('--output',type=Path,required=True)
    a=p.parse_args();root=a.source_root.resolve(strict=True);out=a.output.resolve()
    assert root!=out and root not in out.parents
    if not NODE:raise SystemExit(2)
    runtime=subprocess.check_output([NODE,'--version'],text=True).strip()
    seen=[]
    with out.open('x',encoding='utf-8') as h:
        emit(h,{'id':'runtime-'+a.phase+'-'+a.profile,'runtime':runtime,'python':sys.version.split()[0],
                'kit':{'typescript':json.loads((root/'node_modules/typescript/package.json').read_bytes())['version'],'ajv':json.loads((root/'node_modules/ajv/package.json').read_bytes())['version']},
                'limits':{'childSampledRssKiB':RSS_CEILING_KIB,'stdoutBytes':OUT_LIMIT,'stderrBytes':ERR_LIMIT,'nodeHeapMb':512},
                'memoryMethod':'50ms sampled process tree RSS sum of launched descendants; shared pages not deduplicated; no enforced instantaneous RSS bound',
                'timingMethod':'each invocation cold process startup, repetition may have warm filesystem caches; concurrent host activity uncontrolled; no speedup claims'})
        if a.profile=='startup':
            with tempfile.TemporaryDirectory(prefix='qs-scale-startup-') as td:
                temp=Path(td);(temp/'empty-path').mkdir()
                args=[NODE,'--max-old-space-size=512','--disable-warning=MODULE_TYPELESS_PACKAGE_JSON','--import','./scripts/test-phase1-writer-loader.mjs','scripts/cli.ts','--help']
                safe=['node',*args[1:]]
                for rep in range(3):
                    _,rec=execute(args,root,temp,60,help_output=True)
                    row={'id':f'{a.phase}-startup-{rep}','command':safe,'mode':'help-no-scan','sourceRevision':a.phase,
                         'reportKind':'help-text-no-source','repetition':rep,'measurement':rec}
                    emit(h,row);seen.append(row)
        if a.profile=='warm':
            for lang,n in [('javascript',65),('typescript',65),('python',129)]:
                files=make_files(lang,n)
                with tempfile.TemporaryDirectory(prefix='qs-scale-warm-') as td:
                    temp=Path(td);fixture=temp/'input';fixture.mkdir();(temp/'empty-path').mkdir()
                    assert stage(fixture,files)==digest(files)
                    for rep in range(3):
                        row=invoke(root,files,lang,'sparse','legacy' if a.phase=='baseline' else 'enabled',rep,120,prepared=temp)
                        row['id']=f'{a.phase}-{lang}-{n}-same-root-{rep}';emit(h,row);seen.append(row)
        for lang,n,shape,rep,aggregate,py,timeout in cells(a.phase,a.profile):
            files=make_files(lang,n,shape)
            row=invoke(root,files,lang,shape,'legacy' if a.phase=='baseline' else 'enabled',rep,timeout,aggregate,py)
            ident=f'{a.phase}-{lang}-{shape}-{n}-{rep}-'+('aggregate' if aggregate else 'inventory')+('-auto' if not py else '')
            row['id']=ident;emit(h,row);seen.append(row)
            # Bounded failures preserved; do not retry endlessly. Other cells remain useful.
    print(json.dumps({'invocations':len(seen),'censored':sum(s['measurement']['stop'] is not None for s in seen),'profile':a.profile,'phase':a.phase}))
if __name__=='__main__':main()
