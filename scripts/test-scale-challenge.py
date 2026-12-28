#!/usr/bin/env python3
"""Independent sealed synthetic context challenge. No target fixture is executed."""
from __future__ import annotations
import argparse, collections, hashlib, importlib.util, json, os, pathlib
import shutil, subprocess, sys, tempfile, concurrent.futures

ROOT=pathlib.Path(__file__).resolve().parent.parent
ORACLE=ROOT/'tests/xxl/scale-oracle.json'
ORACLE_SHA='75770cf1ad5ff7ade2d05eaa22ef397043382643208d88741c9e33873120dbf4'
spec=importlib.util.spec_from_file_location('capacity',ROOT/'scripts/parity_capacity.py')
cap=importlib.util.module_from_spec(spec);spec.loader.exec_module(cap)
LOADER='scripts/test-phase1-writer-loader.mjs'
NODE=shutil.which('node')
LANG={'python':'PY','javascript':'JS','typescript':'TS'}
FAMILY='SHA-512'
def sha(b): return hashlib.sha256(b).hexdigest()
def canonical(x): return json.dumps(x,sort_keys=True,ensure_ascii=False,separators=(',',':')).encode()
def load():
    data=ORACLE.read_bytes()
    assert sha(data)==ORACLE_SHA,'sealed oracle changed'
    return json.loads(data)
O=load()
def digest_files(files):return sha(canonical({k:sha(v) for k,v in sorted(files.items())}))
def base(language,n=None,variant='positive', prefix=''):
    a=O['languages'][language]; n=n or a['count']; assert n>=3
    x=a['extension']
    names={f'{prefix}a_provider.{x}':a['provider'].encode(),
           f'{prefix}m_decoy.{x}':a['decoy'].encode(),
           f'{prefix}z_consumer.{x}':(a['consumer'] if variant=='positive' else a['negatives'][variant]).encode()}
    names.update({f'{prefix}b{i:04}.{x}':a['filler'].encode() for i in range(n-3)})
    return names,f'{prefix}z_consumer.{x}'
def point_positions(src,target):
    # exact callee and first argument at a known fixture anchor, never fuzzy overlap
    s=src.decode('utf-8-sig')
    call=s.rfind(target+'('); assert call>=0
    arg=call+len(target)+1
    while s[arg].isspace():arg+=1
    points=[call,arg]
    if s[arg] in ('"',"'"):points.append(arg+1)
    def geom(i):
        p=s[:i];return (p.count('\n')+1,len(p.rsplit('\n',1)[-1].encode('utf-16-le'))//2+1)
    return set(map(geom,points))
def summarize(report,files,anchors):
    if not report:return None
    complete_copy=dict(report);complete_copy.pop('generatedAt',None)
    s=report.get('summary',{})
    synopsis=report.get('syntaxAnalysis',{})
    status=collections.Counter(x.get('status','unknown') for x in synopsis.get('files',[]))
    paths={r.get('path') for r in report.get('provenance',{}).get('sourceFiles',[])}
    named=paths==set(files) or (paths<=set(files) and bool(paths) and all(x[0] in paths for x in anchors))
    rows=[]
    for algo in report.get('inventory',[]):
      for loc in algo.get('locations',[]):
        f=loc.get('dataFlow') or {}
        callee=f.get('resolvedCallee','')
        provider='hashlib' if callee.startswith('hashlib.') else 'node:crypto' if callee.startswith(('node:crypto.','crypto.')) else None
        rows.append({'file':loc.get('path') if named and loc.get('path') in paths else None,
          'family':algo.get('algorithm') if algo.get('algorithm') in ('SHA-256','SHA-512','SHA-1','MD5','SHA-384') else 'other',
          'line':loc.get('line'),'column':loc.get('column'),'provider':provider,'hasFlow':bool(f.get('resolvedCallee')),
          'scope':loc.get('evidenceScope'), 'id':loc.get('id') if named else None})
    found=[]
    for path,language,expected in anchors:
        target='external_digest' if language=='python' else 'externalDigest'
        points=point_positions(files[path],target);provider='hashlib' if language=='python' else 'node:crypto'
        exact=None if not named or path not in paths else sum(x['file']==path and x['family']==FAMILY and x['provider']==provider
                         and x['scope']=='source-bound' and (x['line'],x['column']) in points for x in rows)
        any_bound=None if not named or path not in paths else sum(x['file']==path and x['hasFlow']
                         and x['scope']=='source-bound' and (x['line'],x['column']) in points for x in rows)
        found.append({'language':language,'fixtureId':path,'expectation':expected,'points':sorted(points),'exactBoundSha512':exact,'exactAnyBoundProvider':any_bound})
    py=synopsis.get('pythonProject') or {}
    projects=[(f.get('flow') or {}).get('project') or {} for f in synopsis.get('files',[])]
    return {'schema':report.get('schemaVersion'),'reportedFiles':s.get('totalFilesScanned'),'bytes':s.get('bytesScanned'),
            'findings':s.get('totalFindings'),'incomplete':s.get('incomplete'),
            'syntaxStatuses':dict(status),'namedSourceScope':named,'reportedSourceRows':len(paths),
            'pythonProjectModules':py.get('modules'),'jsProjectModules':sorted({v.get('modules') for v in projects if type(v.get('modules')) is int}),
            'rangeEvidence':found,'aggregateBoundSha512':sum(x['family']==FAMILY and x['scope']=='source-bound' and x['provider'] is not None for x in rows),
            'publicReducedRowDigest':sha(canonical(rows)),'nonvolatileFullReportDigest':sha(canonical(complete_copy))}

def closed_summary(raw):
    # The aggregate report is allowed only closed scalar/counter fields, never source.
    if not isinstance(raw,dict) or raw.get('kind')!='scale-coverage':return None
    expected={'version','kind','scope','discoveryComplete','incomplete','privacyWithheld','languages','totals','resources','reasons','reportedFindings'}
    if set(raw)!=expected:return None
    counts={'discovered','admitted','read','parsed','graphAdmitted','graphAnalyzed','graphPartial','fileOnly','textOnly','skipped','unavailable','withheld'}
    for c in [raw['totals'],*raw['languages'].values()]:
      if set(c)!=counts or not all(type(v) is int and v>=0 for v in c.values()):return None
    if set(raw['languages'])!={'python','javascript','typescript','other'}:return None
    if not all(type(v) is int and v>=0 for v in raw['resources'].values()):return None
    # The reason strings are closed product codes; reject arbitrary long/free-form text.
    import re
    if not all(re.fullmatch(r'[a-z][a-z-]{0,63}',k) and type(v) is int and v>=0 for k,v in raw['reasons'].items()):return None
    if raw['scope']!='opt-in-bounded-static' or raw['version']!=1:return None
    return raw

def graph_complete(r,n,lang=None):
    a=r.get('observation') or {}
    c=a.get('totals',{}) if lang is None else a.get('languages',{}).get(lang,{})
    return r['receipt'].get('exit')==0 and a.get('incomplete') is False and c.get('graphAnalyzed')==c.get('read')==n and c.get('graphPartial')==0

def graph_incomplete(r):
    a=r.get('observation') or {};c=a.get('totals',{})
    return r['receipt'].get('exit')==2 and a.get('incomplete') is True and bool(a.get('reasons')) and c.get('graphAnalyzed',0)<c.get('discovered',0)

def invoke(source_root,fixture,files,anchors,scale,timeout,reverse=False,python=True,python_exe=None,summary=False):
    assert fixture.is_dir()
    cap.stage(fixture,files,reverse)
    before=cap.observed_tree(fixture,files)
    env={k:os.environ[k] for k in ('PATH','SYSTEMROOT','SystemRoot','WINDIR') if k in os.environ}
    env.update({'TSX_DISABLE_CACHE':'1','TEMP':tempfile.gettempdir(),'TMP':tempfile.gettempdir(),'QS_PHASE1_RUNTIME':str(source_root.resolve()),'QS_PHASE1_SOURCE_ROOT':str(source_root.resolve()),
                'NEXT_TELEMETRY_DISABLED':'1','PYTHONDONTWRITEBYTECODE':'1','PYTHONNOUSERSITE':'1'})
    argv=[NODE,'--disable-warning=MODULE_TYPELESS_PACKAGE_JSON','--import',(source_root/LOADER).resolve().as_uri(),str(source_root/'scripts/cli.ts'),str(fixture),'--format','json']
    sanitized=['node','--disable-warning=MODULE_TYPELESS_PACKAGE_JSON','--import',LOADER,'scripts/cli.ts','<synthetic-root>','--format','json']
    if scale:argv+=['--scale-project'];sanitized+=['--scale-project']
    if summary:argv+=['--scale-summary'];sanitized+=['--scale-summary']
    if python:argv+=['--python-syntax',python_exe or sys.executable];sanitized+=['--python-syntax','<synthetic-worker>' if python_exe else '<python>']
    raw,meta=cap.execute(argv,timeout,env)
    after=cap.observed_tree(fixture,files)
    assert before==after==digest_files(files),'target bytes mutated'
    for p in sorted(files): (fixture/p).unlink()
    return {'sourceTree':before,'sourceFiles':len(files),'sourceBytes':sum(map(len,files.values())),
      'mode':'scaled' if scale else 'ordinary','tier':'node-type-stripping-adapter',
      'command':sanitized,'receipt':meta,'observation':closed_summary(raw) if summary else summarize(raw,files,anchors)}
def run_case(source,case,files,anchors,scale,timeout,**kw):
    with tempfile.TemporaryDirectory(prefix='qs-scale-oracle-') as tmp:
        rr=invoke(source,pathlib.Path(tmp),files,anchors,scale,timeout,**kw)
    return {'id':case,**rr}
def yes(row):
    obs=row.get('observation')
    return obs is not None and bool(obs['rangeEvidence']) and all(x['exactBoundSha512'] is not None and (x['exactBoundSha512']>=1 if x['expectation']=='positive' else x['exactAnyBoundProvider']==0) for x in obs['rangeEvidence'])
def emit(handle,data):
    handle.write(canonical(data)+b'\n');handle.flush()
def baseline(a,h):
    for lang,code in LANG.items():
      for n in (4,O['languages'][lang]['count']):
        f,p=base(lang,n)
        rr=run_case(a.source,f'POS-{code}-'+('OVER' if n>4 else 'SMALL'),f,[(p,lang,'positive')],False,a.timeout,python=lang=='python')
        emit(h,rr)
    return 0
def main():
    p=argparse.ArgumentParser()
    p.add_argument('--installed',action='store_true');p.add_argument('--source',type=pathlib.Path,default=ROOT)
    p.add_argument('--output',type=pathlib.Path,required=True)
    p.add_argument('--mode',choices=('baseline','candidate'),required=True)
    p.add_argument('--timeout',type=int,default=90)
    a=p.parse_args();a.source=a.source.resolve()
    global LOADER
    if a.installed: LOADER="node_modules/tsx/dist/loader.mjs"
    assert NODE and 1<=a.timeout<=180 and not a.output.resolve().is_relative_to(ROOT)
    with a.output.open('xb') as h:
      emit(h,{'id':'ORACLE-SEAL','sha256':ORACLE_SHA,'mode':a.mode,'runtime':{'python':sys.version.split()[0]}})
      return baseline(a,h) if a.mode=='baseline' else candidate(a,h)

def internal(source,runlist,timeout):
    """Direct analyzer-only probe on our presealed synthetic source; separate tier."""
    req={'version':1,'python':sys.executable,'runs':[]}
    for key,lang,files,anchor in runlist:
      req['runs'].append({'id':key,'language':lang,'files':[{'path':p,'source':b.decode('utf8')} for p,b in files.items()]})
    with tempfile.TemporaryDirectory(prefix='qs-scale-test-helper-') as tmp:
      inp=pathlib.Path(tmp)/'input.json';inp.write_bytes(canonical(req))
      env={k:os.environ[k] for k in ('PATH','SYSTEMROOT','SystemRoot','WINDIR') if k in os.environ}
      env.update({'TSX_DISABLE_CACHE':'1','TEMP':tempfile.gettempdir(),'TMP':tempfile.gettempdir(),'QS_PHASE1_RUNTIME':str(source),'QS_PHASE1_SOURCE_ROOT':str(source),'PYTHONDONTWRITEBYTECODE':'1','PYTHONNOUSERSITE':'1'})
      args=[NODE,'--disable-warning=MODULE_TYPELESS_PACKAGE_JSON','--import',(source/LOADER).resolve().as_uri(),str(source/'scripts/test-scale-challenge-helper.mjs'),str(inp)]
      raw,meta=cap.execute(args,timeout,env)
    out={}
    rr=(raw or {}).get('runs',[])
    if not isinstance(rr,list) or len(rr)!=len(runlist) or {r.get('id') for r in rr}!={r[0] for r in runlist}:
      return {'tier':'internal-synthetic-type-stripping-adapter','receipt':meta,'observations':{},'rejected':'incomplete-or-unexpected-run-membership'}
    for row in rr:
      key,lang,files,anchor=next(x for x in runlist if x[0]==row['id'])
      target='external_digest' if lang=='python' else 'externalDigest'
      provider='hashlib' if lang=='python' else 'node:crypto'
      pts=point_positions(files[anchor],target)
      matches=[x for x in row['files'] if x['path']==anchor]
      admitted=len(row['files'])==len(files) and {x['path'] for x in row['files']}==set(files) and len(matches)==1
      candidates=[z for f in matches for z in f['bound'] if (z['line'],z['column']) in pts]
      out[key]={'exactBoundSha512':sum(z['family']==FAMILY and z['provider']==provider for z in candidates) if admitted else None,
                'exactAnyBoundProvider':len(candidates) if admitted else None,
                'nativeMethodKinds':sorted({z.get('method') for z in candidates if z.get('method')}) if admitted else [],
                'sourceMembershipVerified':admitted,
                'callerStatus':matches[0]['status'] if len(matches)==1 else None,
                'scaleState':matches[0]['scaleState'] if len(matches)==1 else None,
                'scopeCounts':dict(collections.Counter((x.get('scaleState') or 'unknown') for x in row['files'])),
                'rowCount':len(row['files']),'reducedRowsDigest':sha(canonical(sorted(row['files'],key=lambda x:x['path'])))}
    return {'tier':'internal-synthetic-type-stripping-adapter','receipt':meta,'observations':out}
def windows_worker(tmp, mode):
    """Compile one local test stub. Windows cannot directly spawn shebang scripts."""
    stub=tmp.parent/'stub.exe'
    if not stub.exists():
        go=shutil.which('go')
        if not go: raise RuntimeError('Windows scale fault probes need a local Go compiler')
        src=tmp.parent/'stub.go'
        src.write_text(r"""package main
import ("os"; "path/filepath"; "os/exec"; "time"; "fmt")
func main() {
 exe,err:=os.Executable()
 if err!=nil { panic(err) }
 dir:=filepath.Dir(exe)
 if err:=os.WriteFile(filepath.Join(dir,"started"),[]byte("1"),0600);err!=nil {panic(err)}
 switch filepath.Base(dir) {
 case "WORKER-FAILURE": os.Exit(17)
 case "WORKER-TIMEOUT": time.Sleep(25*time.Second)
 case "WORKER-TRUNCATED": fmt.Print("{")
 case "WORKER-WRONG-ID":
  py,err:=os.ReadFile(filepath.Join(dir,"python-path"))
  if err!=nil {panic(err)}
  args:=append([]string{"-I","-B",filepath.Join(dir,"worker")},os.Args[1:]...)
  cmd:=exec.Command(string(py),args...)
  cmd.Stdin,cmd.Stdout,cmd.Stderr=os.Stdin,os.Stdout,os.Stderr
  if cmd.Run()!=nil {os.Exit(1)}
 default: os.Exit(2)
 }
}
""", encoding="ascii")
        env=dict(os.environ,GOCACHE=str(tmp.parent/'go-cache'),GOTOOLCHAIN="local",GOWORK="off",GOPROXY="off",GOFLAGS="",CGO_ENABLED="0")
        subprocess.run([go,"build","-o",str(stub),str(src)],cwd=tmp.parent,env=env,timeout=120,check=True)
    if mode=='wrong-id':
        (tmp/'python-path').write_text(sys.executable,encoding='utf-8')
    return shutil.copyfile(stub,tmp/'worker.exe').as_posix()

def synthetic_worker(tmp,mode):
    p=tmp/'worker'
    if mode=='wrong-id':
      # Forward the actual scanner-owned worker program unchanged and alter ONLY a
      # graph response's file ID, preserving size/count and every other field.
      p.write_text('#!'+sys.executable+'\n'+'''import json,sys,subprocess,pathlib
raw=sys.stdin.buffer.read(24*1024*1024+1)
if len(raw)>24*1024*1024:sys.exit(1)
p=subprocess.run([sys.executable,*sys.argv[1:]],input=raw,capture_output=True,timeout=14)
if p.returncode:sys.exit(p.returncode)
d=json.loads(p.stdout)
if isinstance(d,dict) and isinstance(d.get("files"),dict) and d["files"] and isinstance(d.get("calls"),list):
    k=next(iter(d["files"]))
    d["files"]["synthetic-unexpected-id.py"]=d["files"].pop(k)
    pathlib.Path(__file__).with_name("mutated").write_text("1")
sys.stdout.write(json.dumps(d))
''')
      p.chmod(0o700);return windows_worker(tmp,mode) if os.name=='nt' else str(p)
    if os.name=='nt': return windows_worker(tmp,mode)
    body={'failure':'exit 17','truncated':"printf '{\"version\":1,\"items\":['",
          'timeout':'sleep 25'}[mode]
    p.write_text('#!/bin/sh\n'+body+'\n');p.chmod(0o700)
    return str(p)
def no_exact(row):
    obs=row.get('observation')
    return bool(obs and obs.get('rangeEvidence') and all(x.get('exactAnyBoundProvider')==0 for x in obs['rangeEvidence']))
def incomplete(row):
    return row['receipt'].get('exit')==2 and bool(row.get('observation')) and row['observation'].get('incomplete') is True
def exact_or_unknown(row):
    obs=row.get('observation')
    return obs.get('rangeEvidence',[{}])[0].get('exactBoundSha512') if obs else None
def exact_any_or_unknown(row):
    obs=row.get('observation')
    return obs.get('rangeEvidence',[{}])[0].get('exactAnyBoundProvider') if obs else None
def summary_numeric(row):
    """Only consumer-independent summary values. Retain closed aggregate schema as returned."""
    obs=row.get('observation')
    return obs if isinstance(obs,dict) else {}
def candidate(a,h):
    checks={}; seen={}; source=a.source;t=a.timeout
    def reg(id,ok,expected,observed,mode='adapter',reason=None):
      # False known assertion = fail; missing public/internal evidence = partial.
      checks[id]={'state':'pass' if ok is True else 'partial' if ok is None else 'fail',
                  'expected':expected,'observed':observed,'mode':mode}
      if ok is not True:checks[id]['reason']=reason or 'Required behavior not established by actual scoped observation.'
    def perform(case,files,anchors,**kw):
      r=run_case(source,case,files,anchors,True,t,**kw);seen[case]=r;emit(h,r);return r
    def anchor_ok(row,kind,inner=None):
      n=exact_or_unknown(row)
      if n is not None:
        return n>=1 if kind=='positive' else no_exact(row)
      if inner is not None:return inner>=1 if kind=='positive' else inner==0
      return None
    # Independent primary positives & negatives above thresholds, public CLI.
    for lang,code in LANG.items():
      for variant in ('positive','wrong','missing'):
        f,p=base(lang,variant=variant)
        case=f'POS-{code}-OVER' if variant=='positive' else f'NEG-{code}-{variant}'
        perform(case,f,[(p,lang,'positive' if variant=='positive' else 'negative')],python=lang=='python')
    aggregate={}
    for lang,code in LANG.items():
      f,p=base(lang)
      aggregate[code]=perform(f'POS-{code}-SUMMARY',f,[],python=lang=='python',summary=True)
    # Direct helper exact anchors, in separate lane; same source-only cases.
    inner={}
    for lang,code in LANG.items():
      batch=[]
      for variant in ('positive','wrong','missing'):
        f,p=base(lang,variant=variant)
        case=f'POS-{code}-OVER' if variant=='positive' else f'NEG-{code}-{variant}'
        batch.append((case,lang,f,p))
      rr=internal(source,batch,t);emit(h,{'id':'INTERNAL-'+code,**rr});inner.update(rr['observations'])
    for id,lang in [('07-01','python'),('07-02','javascript'),('07-03','typescript')]:
      code=LANG[lang];k=f'POS-{code}-OVER';row=seen[k];n=exact_or_unknown(row);inn=inner.get(k,{}).get('exactBoundSha512')
      negatives={v:(seen[f'NEG-{code}-{v}'].get('observation') or {}).get('rangeEvidence',[{}])[0].get('exactAnyBoundProvider') for v in ('wrong','missing')}
      innerneg={v:inner.get(f'NEG-{code}-{v}',{}).get('exactAnyBoundProvider') for v in ('wrong','missing')}
      known=all(negatives[v]==0 or negatives[v] is None and innerneg[v]==0 for v in negatives)
      scope=aggregate[code]
      observed={'cliExit':row['receipt']['exit'],'cliExact':n,'internalExact':inn,'negativeCLI':negatives,'negativeInternal':innerneg,
                'aggregateGraphAnalyzed':(scope.get('observation') or {}).get('totals',{}).get('graphAnalyzed')}
      # Actual product aggregate coverage and independent internal exact proof combine
      # under PASTE's explicit allowance for withheld public source attribution.
      exact=(n>=1) if n is not None else (inn>=1 if inn is not None else None)
      ok=bool(exact and known and graph_complete(scope,O['languages'][lang]['count'],lang)) if exact is not None else None
      reg(id,ok,'Above-cap actual CLI graph-analyzes all admitted files; separate synthetic analyzer proves exact link and wrong/missing absence, never infer opaque public sites',observed,
          reason='Either actual aggregate graph coverage or separate exact synthetic proof/negative is not established.')
    # Mixed root, 129 Python plus 65 JS+65 TS independent roots within one scan.
    files={};anchors=[]
    for l,pref in [('python',''),('javascript','js/'),('typescript','ts/')]:
      f,p=base(l,prefix=pref);files.update(f);anchors.append((p,l,'positive'))
    r=perform('MIXED',files,anchors)
    m=perform('MIXED-SUMMARY',files,[],summary=True)
    reg('07-04',True if graph_complete(m,len(files)) and all(m['observation']['languages'][l]['graphAnalyzed']==O['languages'][l]['count'] for l in LANG) else None,
       'Mixed independent extension counts all graph-analyzed (exact sites separately withheld when private)',{'public':r.get('observation'),'aggregate':m.get('observation')})
    # Cross-component unresolved negative all languages: separate from primary positive assertions.
    negvals=[(exact_any_or_unknown(seen[f'NEG-{c}-missing']),inner.get(f'NEG-{c}-missing',{}).get('exactAnyBoundProvider')) for c in LANG.values()]
    f,p=base('javascript',65);f[p]=f[p].replace(b'./a_provider.js',b'./m_decoy.js')
    de=perform('DECOY-EXPLICIT',f,[(p,'javascript','negative')],python=False)
    di=internal(source,[('decoy-explicit','javascript',f,p)],t)
    emit(h,{'id':'INTERNAL-DECOY-EXPLICIT',**di})
    dn=di['observations'].get('decoy-explicit',{}).get('exactAnyBoundProvider')
    reg('07-05',all(x==0 or x is None and y==0 for x,y in negvals) and anchor_ok(de,'negative',dn) is True if all(x is not None or y is not None for x,y in negvals) else None,
        'Missing imports or an explicit same-name noncrypto decoy never resolve to real provider in another component',{'missing':negvals,'decoyPublic':exact_any_or_unknown(de),'decoyInternal':dn})
    good,bp=base('javascript',4);bad,mp=base('javascript',4,'missing')
    with tempfile.TemporaryDirectory(prefix='qs-scale-roots-') as tmp:
      for key,f,p in [('ROOT-A',good,bp),('ROOT-B',bad,mp)]:
        q=pathlib.Path(tmp)/key;q.mkdir()
        rr=invoke(source,q,f,[(p,'javascript','positive' if key.endswith('A') else 'negative')],True,t,python=False)
        rr={'id':key,**rr};seen[key]=rr;emit(h,rr)
    separate=internal(source,[('separate-missing','javascript',bad,mp)],t)
    emit(h,{'id':'INTERNAL-SEPARATE-ROOT',**separate})
    second=separate['observations'].get('separate-missing',{}).get('exactAnyBoundProvider')
    reg('07-06',True if yes(seen['ROOT-A']) and seen['ROOT-B']['receipt']['exit']==2 and anchor_ok(seen['ROOT-B'],'negative',second) else None,
       'Distinct actual roots with repeated paths, first exact public link and separate synthetic missing-root no binding; private second receipt never attributed',{'first':exact_or_unknown(seen['ROOT-A']),'secondPublic':exact_or_unknown(seen['ROOT-B']),'secondInternal':second})
    f,p=base('javascript',4);f['dist/a_provider.js']=f.pop('a_provider.js')
    rr=perform('UNREACHABLE',f,[(p,'javascript','negative')],python=False)
    only_admitted={k:v for k,v in f.items() if not k.startswith('dist/')}
    ri=internal(source,[('excluded-provider','javascript',only_admitted,p)],t)
    emit(h,{'id':'INTERNAL-UNREACHABLE',**ri});n=ri['observations'].get('excluded-provider',{}).get('exactAnyBoundProvider')
    reg('07-07',True if rr.get('observation') and rr['observation']['reportedFiles']==len(only_admitted) and anchor_ok(rr,'negative',n) else None,
       'Actual CLI excludes dist provider and separately admitted-only synthetic analyzer has no bound caller',{'public':rr.get('observation'),'internal':n})
    # Provider mutation and sealed conditional and shadow variants.
    # All three shadowing twins preserved without assigning unknown source to another symbol.
    for lang,code in LANG.items():
      f,p=base(lang,4,'shadow')
      r=perform('SHADOW-'+code,f,[(p,lang,'negative')],python=lang=='python')
      z=internal(source,[('SHADOW-'+code,lang,f,p)],t);emit(h,{'id':'INTERNAL-SHADOW-'+code,**z})
      if anchor_ok(r,'negative',z['observations'].get('SHADOW-'+code,{}).get('exactAnyBoundProvider')) is not True:
        emit(h,{'id':'SHADOW-UNRESOLVED-'+code,'state':'unresolved','reason':'Named native/synthetic absence not established or false binding observed'})
    for variant,tid in [('mutation','07-08'),('conditional','07-09')]:
      f,p=base('python',4,variant)
      rr=perform('SEAL-'+variant.upper(),f,[(p,'python','negative')])
      ri=internal(source,[('SEAL-'+variant.upper(),'python',f,p)],t);emit(h,{'id':'INTERNAL-'+variant,**ri})
      n=ri['observations'].get('SEAL-'+variant.upper(),{}).get('exactAnyBoundProvider')
      reg(tid,anchor_ok(rr,'negative',n),'Opaque or conditionally assigned source never promotes SHA512 authority',{'public':exact_or_unknown(rr),'internal':n})
    f,p=base('javascript',4);f['a_provider.js']=b"import {createHash} from 'node:crypto';\nexport let externalDigest=createHash;\nexternalDigest=unknown;\n"
    rr=perform('PROVIDER-LATE-MUTATION',f,[(p,'javascript','negative')],python=False)
    ri=internal(source,[('PROVIDER-LATE-MUTATION','javascript',f,p)],t);emit(h,{'id':'INTERNAL-PROVIDER-LATE-MUTATION',**ri})
    n=ri['observations'].get('PROVIDER-LATE-MUTATION',{}).get('exactAnyBoundProvider')
    if anchor_ok(rr,'negative',n) is not True:
      reg('07-08',anchor_ok(rr,'negative',n),'Both consumer escape/mutation and late provider mutation cannot promote authority',{'public':exact_or_unknown(rr),'internal':n})
    f,p=base('javascript',4);f[p]=f[p].replace(b'function cross',b'async function cross')
    rr=perform('ASYNC',f,[(p,'javascript','positive')],python=False)
    reg('07-10',True if yes(rr) else None,'Supported asynchronous wrapper retains exact static provider call or remains explicitly unknown',rr.get('observation'))
    def chain(cycle=False):
      files={}
      for i in range(65):
        target=f'./n{(i+1)%65:03}.js'
        # one dependency chain; cyclic variant includes final back-edge.
        files[f'n{i:03}.js']=(f"import {{x as y}} from '{target}';\nexport const x=y;\n" if cycle or i<64 else "export const x=1;\n").encode()
      return files
    rr=perform('LARGE-COMPONENT',chain(),[],python=False)
    rc=perform('OVERSIZED-CYCLE',chain(True),[],python=False)
    # Use actual aggregate report under same config to disambiguate graph/fallback counters.
    sr=perform('LARGE-COMPONENT-SUMMARY',chain(),[],python=False,summary=True)
    sc=perform('OVERSIZED-CYCLE-SUMMARY',chain(True),[],python=False,summary=True)
    # Explicit nonzero incomplete CLI plus aggregate reason cannot stand in for verified authority.
    reg('07-11',True if incomplete(rr) and graph_incomplete(sr) and 'component-limit' in sr['observation']['reasons'] else None,
        'An oversized connected component reports incomplete graph fallback, never silent arbitrary cut',{'public':rr.get('observation'),'aggregate':sr.get('observation')})
    reg('07-12',True if graph_incomplete(sr) and sr['observation']['totals']['graphAnalyzed']==0 else None,'Single >64-member connected component stays explicitly incomplete',rr.get('observation'))
    reg('08-01',True if incomplete(rc) and graph_incomplete(sc) and sc['observation']['totals']['graphAnalyzed']==0 else None,
        'Indivisible oversized cycle remains incomplete and reports bounded fallback',{'public':rc.get('observation'),'aggregate':sc.get('observation')})
    # Fault controls: fake interpreter EXECUTABLE outside the target root, never execute scanned text.
    f,p=base('python',3)
    with tempfile.TemporaryDirectory(prefix='qs-test-workers-') as tmp:
      root=pathlib.Path(tmp)
      wrk=[('08-02','LOST-PARSER',str(root/'missing-executable')),('08-03','WORKER-FAILURE','failure'),
          ('08-04','WORKER-TIMEOUT','timeout'),('08-05','WORKER-TRUNCATED','truncated'),('08-06','WORKER-WRONG-ID','wrong-id')]
      for tid,name,mode in wrk:
        w=root/name;w.mkdir();exe=mode if tid=='08-02' else synthetic_worker(w,mode)
        row=perform(name,f,[],python_exe=exe,summary=True)
        obs=row.get('observation') or {}
        # Explicit aggregate scope, not an inferred absence from withheld findings.
        if os.name=='nt' and tid!='08-02':
            assert (w/'started').is_file(), 'Windows worker simulation did not start'
        witness=(w/'mutated').exists() if mode=='wrong-id' else None
        if mode=='wrong-id':emit(h,{'id':'WORKER-WRONG-ID-WITNESS','changedOnlyRealGraphFileID':witness})
        ok=True if graph_incomplete(row) and obs['totals']['graphAnalyzed']==0 and (mode!='wrong-id' or witness) else None
        reg(tid,ok,'Synthetic unavailable/invalid interpreter never publishes authoritative partial graph; explicit incomplete exit',{'exit':row['receipt'].get('exit'),'observation':obs,'timeout':row['receipt'].get('timeout'),'changedRealGraphIDWitness':witness})
    f,p=base('javascript',4);f['b0000.js']=b'export function {\n'
    rr=perform('PARTIAL-PARSE',f,[(p,'javascript','positive')],python=False)
    reg('08-07',True if incomplete(rr) else None,'Syntax-invalid input cannot masquerade as all parsed graph coverage',rr.get('observation'))
    f,p=base('javascript',4);f['b0000.js']=b'//'+b'x'*5000+b'\n'
    rr=perform('OVERSIZED-LINE',f,[(p,'javascript','positive')],python=False)
    reg('08-08',True if incomplete(rr) else None,'Oversized logical line produces explicitly incomplete status',rr.get('observation'))
    # Actual aggregate-only limit controls bounded to 1,001 trivial files and 513 dependency edges.
    f={f'x{i:04}.js':b'export const x=1;\n' for i in range(1001)}
    rr=perform('GLOBAL-BUDGET',f,[],python=False,summary=True)
    reg('08-09',True if graph_incomplete(rr) and 'retention-limit' in rr['observation']['reasons'] else None,
       'Global work/file ceiling stops or degrades 1,001 trivial files with explicit incomplete exit',{'exit':rr['receipt'].get('exit'),'aggregate':rr.get('observation')})
    f={f'x{i:03}.js':b'export const x=1;\n' for i in range(513)}
    f['fan.js']=''.join(f"import {{x as v{i}}} from './x{i:03}.js';\n" for i in range(513)).encode()
    rr=perform('DEPENDENCY-CAP',f,[],python=False,summary=True)
    reg('08-10',True if graph_incomplete(rr) and 'fan-out-budget' in rr['observation']['reasons'] else None,
       'Oversized fan-out is explicitly limited rather than accepted as complete',{'exit':rr['receipt'].get('exit'),'aggregate':rr.get('observation')})
    f,p=base('javascript',65)
    rr=run_case(source,'CANCELLED',f,[(p,'javascript','positive')],True,0.02,python=False);emit(h,rr)
    reg('08-11',bool(rr['receipt'].get('timeout') and rr.get('observation') is None),'Bounded child interrupted with no authoritative partial JSON receipt',rr['receipt'],'adapter')
    reg('08-12',True if seen['POS-JS-OVER']['receipt']['exit']==0 and incomplete(rc) else None,
       'Successful graph-preserved case exit0; incomplete cycle exit2',{'positive':seen['POS-JS-OVER']['receipt']['exit'],'incomplete':rc['receipt']['exit']})
    # deterministic creation order, repetitions, rename unrelated file; exact source anchor plus digest.
    f,p=base('javascript',65)
    repeats=[]
    with tempfile.TemporaryDirectory(prefix='qs-scale-repeat-') as tmp:
      for i in range(3):
        rr=invoke(source,pathlib.Path(tmp),f,[(p,'javascript','positive')],True,t,reverse=bool(i%2),python=False)
        rr={'id':f'REPEAT-{i}',**rr};repeats.append(rr);emit(h,rr)
    scopes=[x.get('observation') for x in repeats]
    reg('12-01',scopes[0]==scopes[1] if all(scopes) else None,
       'Reverse creation order retains every reduced public evidence field and digest',{'equal':scopes[0]==scopes[1],'digests':[(r or {}).get('publicReducedRowDigest') for r in scopes]})
    reg('12-04',all(x==scopes[0] for x in scopes) if all(scopes) else None,
       'Three independent repeated process runs identical nonvolatile reduced evidence',{'three':len(scopes),'equal':all(x==scopes[0] for x in scopes)})
    f,p=base('javascript',65);f['zz_independent.js']=f.pop('b0000.js')
    rr=perform('RENAMED-INDEPENDENT',f,[(p,'javascript','positive')],python=False)
    g,q=base('javascript',65)
    ri=internal(source,[('original','javascript',g,q),('renamed','javascript',f,p)],t)
    emit(h,{'id':'INTERNAL-RENAME',**ri})
    vv=ri['observations']
    reg('12-02',True if len(vv)==2 and all(x['exactBoundSha512']>=1 for x in vv.values()) and rr.get('observation') and scopes[0] and rr['observation']['findings']==scopes[0]['findings'] else None,
      'Renaming a disconnected filler preserves actual CLI finding count and separate internal synthetic exact link',{'public':rr.get('observation'),'internal':vv})
    f,p=base('javascript',65)
    reversed_files=dict(reversed(list(f.items())))
    ri=internal(source,[('forward','javascript',f,p),('reverse','javascript',reversed_files,p)],t)
    emit(h,{'id':'INTERNAL-SHUFFLE',**ri});iv=ri['observations']
    reg('12-03',iv.get('forward')==iv.get('reverse') if len(iv)==2 else None,
        'Identical graph in opposite API input order yields identical internal synthetic row digest',iv,'adapter')
    for kind,id in [('BOM','12-05'),('CRLF','12-06'),('ASTRAL','12-07')]:
      f,p=base('typescript',4)
      if kind=='BOM':f[p]=b'\xef\xbb\xbf'+f[p]
      elif kind=='CRLF':f[p]=f[p].replace(b'\n',b'\r\n')
      else:f[p]=f[p].replace(b'{return',b'{const label="\xf0\x9f\x98\x80"; return')
      rr=perform(kind,f,[(p,'typescript','positive')],python=False)
      reg(id,True if yes(rr) else None,'Native exact caller retained under '+kind+' with one-based UTF-16 point geometry',rr.get('observation'))
    f,p=base('javascript',4,prefix='space folder/')
    rr=perform('SPACE-PATH',f,[(p,'javascript','positive')],python=False)
    reg('12-08',True if yes(rr) else None,'Admitted project-relative paths containing a space retain local import authority',rr.get('observation'))
    f,p=base('javascript',4,prefix='/'.join('d'+str(i) for i in range(12))+'/')
    rr=perform('DEEP-PATH',f,[(p,'javascript','positive')],python=False)
    reg('12-09',True if yes(rr) else None,'Bounded deep project-relative path retains same-directory source link',rr.get('observation'))
    f,p=base('javascript',4,prefix='pkg/')
    g,q=base('javascript',4,'missing',prefix='pkg-extra/');f.update(g)
    rr=perform('PREFIX-SIBLINGS',f,[(p,'javascript','positive'),(q,'javascript','negative')],python=False)
    agg=perform('PREFIX-SIBLINGS-SUMMARY',f,[],python=False,summary=True)
    iv=internal(source,[('prefix-positive','javascript',f,p),('prefix-negative','javascript',f,q)],t)
    emit(h,{'id':'INTERNAL-PREFIX',**iv});vv=iv['observations'];cov=(agg.get('observation') or {}).get('totals',{})
    reg('12-10',True if rr.get('observation') and len(vv)==2 and vv['prefix-positive']['exactBoundSha512']>=1 and vv['prefix-positive']['scaleState'] in ('graph-partial','graph-analyzed') and vv['prefix-negative']['exactAnyBoundProvider']==0 and (cov.get('graphPartial',0)+cov.get('graphAnalyzed',0)>0) else None,
       'Prefix sibling directory names neither alias nor share failed provider resolution; retained graph evidence is not labeled file-only',{'public':rr.get('observation'),'aggregate':agg.get('observation'),'internal':vv})
    f,p=base('javascript',4);g,q=base('javascript',4,'missing')
    with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
      futs=[pool.submit(run_case,source,'PARALLEL-'+k,r,[(x,'javascript',expect)],True,t,python=False) for k,r,x,expect in [('POS',f,p,'positive'),('NEG',g,q,'negative')]]
      par=[job.result() for job in futs]
    for rr in par:emit(h,rr)
    def scope_match(x,y):
      a=x.get('observation');b=y.get('observation')
      fields=('reportedFiles','bytes','findings','incomplete','syntaxStatuses','rangeEvidence')
      return bool(a and b and x['receipt']['exit']==y['receipt']['exit'] and all(a.get(k)==b.get(k) for k in fields))
    reg('12-11',True if scope_match(par[0],seen['ROOT-A']) and scope_match(par[1],seen['ROOT-B']) else None,
      'Parallel independent roots reproduce earlier sequential status, counts and visible exact point outcomes; opaque remains unknown',
      {'positive':exact_or_unknown(par[0]),'negative':exact_or_unknown(par[1]),'sameSequentialScope':[scope_match(par[0],seen['ROOT-A']),scope_match(par[1],seen['ROOT-B'])]})
    # Reuse actual analyzer in one process; candidate helper must not carry source state across invocations.
    ri=internal(source,[('first','javascript',f,p),('next','javascript',g,q),('again','javascript',f,p)],t)
    emit(h,{'id':'INTERNAL-RESET',**ri});iv=ri['observations']
    reg('12-12',True if len(iv)==3 and iv['first']==iv['again'] and iv['first']['exactBoundSha512']>=1 and iv['next']['exactAnyBoundProvider']==0 else None,
      'Same process sequential analyzer calls reset root state; missing twin does not inherit binding',iv,'adapter')
    assert len(checks)==36,checks.keys()
    emit(h,{'id':'TASKS','tests':checks})
    return int(any(x['state']!='pass' for x in checks.values()))

if __name__=='__main__':sys.exit(main())
