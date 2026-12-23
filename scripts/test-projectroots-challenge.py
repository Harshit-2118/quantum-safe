"""Independent ProjectRoots challenge. Exact preregistered operational multiset;
no scanned source executed, no holdout or evaluation data accessed.
"""
import argparse, collections, hashlib, json, pathlib, subprocess, sys, tempfile, time
ROOT=pathlib.Path(__file__).resolve().parents[1]
PLAN_PATH=ROOT/'scripts/projectroots-challenge-plan.json'
PLAN=json.loads(PLAN_PATH.read_bytes())
HASH=hashlib.sha256(PLAN_PATH.read_bytes()).hexdigest()
PY_WORKER=ROOT/'src/lib/python-pq-inventory.py'
CLI=ROOT/'scripts/pq-inventory.ts'
NODE_BASE=['node','--disable-warning=MODULE_TYPELESS_PACKAGE_JSON','--import',(ROOT/'scripts/review-desk-register.mjs').as_uri()]
NODE_MODULE=(ROOT/'src/lib/pq-node.ts').as_uri()
def run(args,data=None,timeout=30):
    start=time.monotonic()
    q=subprocess.run(args,input=data,text=True,capture_output=True,timeout=timeout,cwd=tempfile.gettempdir())
    return q,round((time.monotonic()-start)*1000,3)
def source_units(c,python):
    return [{'path':p,'source':s,'input':i+1} for i,(p,s) in enumerate(sorted((p,s) for p,s in c['files'].items() if p.endswith('.py')==python and not p.endswith('.txt')))]
def py_worker(c,files=None):
    a=source_units(c,True) if files is None else files
    payload={'files':a}
    if c.get('projectRoots') is not None:payload['projectRoots']=c['projectRoots']
    rc,ms=run([sys.executable,'-I','-S','-B',str(PY_WORKER)],json.dumps(payload))
    return {'files':a,'exit':rc.returncode,'ms':ms,'out':json.loads(rc.stdout)}
def nodes(cases):
    payload=[{'files':source_units(c,False),'config':c.get('nodeConfig')} for c in cases]
    js=f'''import {{analyzeNodePq}} from {json.dumps(NODE_MODULE)};
let d="";for await(const s of process.stdin)d+=s;
console.log(JSON.stringify(JSON.parse(d).map(c=>analyzeNodePq(c.files,c.config??undefined))));'''
    rc,ms=run(NODE_BASE+['--input-type=module','-e',js],json.dumps(payload),90)
    if rc.returncode!=0:raise RuntimeError('node product harness failed')
    res=json.loads(rc.stdout)
    if not isinstance(res,list) or len(res)!=len(cases):raise RuntimeError('node result cardinality')
    return [{ 'files':a['files'],'exit':rc.returncode,'ms':ms,'out':r} for a,r in zip(payload,res)]
def key(r):
    return tuple(r.get(k) for k in ('path','line','parameter','operation','provider','state'))
def compare(c,lanes):
    expect=collections.Counter(map(key,c['expectedFacts']))
    facts=[]; unresolved=[]; receipts=[]; transport_failure=False
    for l in lanes:
        r=l['out']
        mapping={f['input']:f['path'] for f in l['files']}
        receipt=dict(status=r['status'],reasons=r['reasons'],exit=l['exit'],ms=l['ms'])
        receipts.append(receipt)
        if l['exit']!=0 or 'worker-failed' in r['reasons']:transport_failure=True
        for f in r['facts']:
            row={'path':mapping.get(f['input'],'<unknown>'),**f}
            if f['state']=='resolved' and f['provenance']=='documented' and f['operation'] not in ('reference','configuration','unknown'):
                facts.append(row)
            else:unresolved.append(row)
    actual=collections.Counter(map(key,facts))
    missing=expect-actual; extra=actual-expect
    unavailable=any(r['status']=='unavailable' for r in receipts)
    limited=any(r['status'] in ('partial','failed','unsupported') for r in receipts)
    expected_coverage=c.get('expectedCoverage','semantic')
    # Explicit missing parser prevents a pass even if expected set is empty. If another
    # native lane already shows definite wrong facts, preserve the failure.
    absent_languages={f['path'] for l in lanes if l['out']['status']=='unavailable' for f in l['files']}
    known_missing=collections.Counter({k:v for k,v in missing.items() if k[0] not in absent_languages})
    coverage_problem=(expected_coverage in ('limited','rejected-or-limited') and not limited and not unavailable)
    if transport_failure or extra or known_missing or coverage_problem:
        state='fail'
        if extra and missing:classification='fp+fn'
        elif extra:classification='fp'
        elif known_missing:classification='fn'
        else:classification='coverage-failure' if coverage_problem else 'transport-failure'
    elif unavailable:state='skip';classification='unavailable'
    elif not missing:
        state='pass';classification='tp' if expect else 'tn'
    else:state='fail';classification='fn'
    langs={('python' if f.endswith('.py') else 'node') for f in c['files'] if not f.endswith('.txt')}
    fidelity='unavailable' if state=='skip' else 'mixed-native' if len(langs)==2 else 'native-python' if langs=={'python'} else 'native-node-parser'
    return {'id':c['id'],'state':state,'classification':classification,'fidelity':fidelity,
            'expected':{'facts':c['expectedFacts'],'coverage':expected_coverage},'actual':{'facts':facts,'otherFacts':unresolved,'receipts':receipts,'reasons':['missing-parser'] if unavailable else []},
            'missing':[{'fact':list(k),'count':v} for k,v in missing.items()],'extra':[{'fact':list(k),'count':v} for k,v in extra.items()]}
def direct(cases):
    node_cases=[c for c in cases if source_units(c,False)]
    try: node_outputs=dict(zip((c['id'] for c in node_cases),nodes(node_cases)))
    except (RuntimeError,ValueError,subprocess.SubprocessError):
        node_outputs={c['id']:{'files':source_units(c,False),'exit':1,'ms':0,'out':{'status':'failed','facts':[],'reasons':['worker-failed']}} for c in node_cases}
    rows=[]
    for c in cases:
        lanes=[]
        if source_units(c,True):lanes.append(py_worker(c))
        if c['id'] in node_outputs:lanes.append(node_outputs[c['id']])
        rows.append(compare(c,lanes))
    return rows
def guard_row(c,state,fidelity,actual):
    return {'id':c['id'],'state':state,'fidelity':fidelity,'classification':'guard' if state=='pass' else 'unavailable' if state=='skip' else 'guard-failure','expected':c['behavior'],'actual':actual}
def unavailable(c,reason):
    return guard_row(c,'skip','unavailable',{'reason':reason})
def cli(args):
    return run(NODE_BASE+[str(CLI)]+list(map(str,args)),timeout=40)
def mkproject(root,c):
    root.mkdir(parents=True,exist_ok=True)
    for p,s in c['files'].items():
        f=root/p;f.parent.mkdir(parents=True,exist_ok=True);f.write_bytes(s.encode())
    cfg={'version':1,'pythonRoots':c.get('projectRoots') or ['.'],'node':c.get('nodeConfig') or {'roots':['.'],'aliases':{},'packages':{}}}
    (root/'project-config.json').write_text(json.dumps(cfg),encoding='utf-8')
    return cfg
def scancli(root,local=False,parser=True,config=True,extra=()):
    args=['scan',root,'--format','json']
    if config:args+=['--project-config','project-config.json']
    if parser:args+=['--python-syntax',sys.executable]
    if local:args+=['--local']
    q,ms=cli(args+list(extra))
    data=json.loads(q.stdout) if q.stdout and q.returncode in (0,2) else None
    return q,data,ms
def base(obj):
    return obj.get('inventory',obj)
def readrow(obj):
    return base(obj)['rows']
def receipt(obj,lang='python'):
    return next(r for r in base(obj)['receipts'] if r['language']==lang)
def guarded(c,fn):
    try:
        ok,actual=fn()
        return guard_row(c,'pass' if ok else 'fail','native-cli',actual)
    except (OSError,ValueError,KeyError,RuntimeError,subprocess.SubprocessError,StopIteration) as e:
        # Never echo source, paths, parser errors.
        return guard_row(c,'fail','native-cli',{'reason':'guard-harness-or-contract-failed','type':type(e).__name__})
def cli_guards_and_mini(cases,mini_rows):
    mini_byid={r['id']:r for r in mini_rows};results={}
    lookup={c['id']:c for c in PLAN['decision_units']}
    def result(id,fn):results[id]=guarded(lookup[id],fn)
    marker='ROOTQ_ORACLE_PRIVATE_CANARY_8493'
    with tempfile.TemporaryDirectory(prefix='quantumsafe-projectroots-') as temp:
        td=pathlib.Path(temp)
        # Exact frozen mini-projects, each own selected physical root. Transport
        # success is separately measured and never upgrades unavailable detection.
        for c in PLAN['mini_projects']:
            loc=td/c['id'];mkproject(loc,c)
            row=mini_byid[c['id']]
            try:
                q,r,ms=scancli(loc)
                ql,rl,lms=scancli(loc,local=True)
                if not r or not rl:raise ValueError('no report')
                b,bl=base(r),base(rl)
                same=all(b[k]==bl[k] for k in ('receipts','rows','totals','runtimeEvidence','scoreCredit'))
                closed=(b['disclosure']=='restricted' and b['scope'] is None and b['locations'] is None and r.get('configToken') is None)
                local=(bl['disclosure']=='local' and rl.get('configToken') is not None)
                exact=all(x.returncode in (0,2) for x in (q,ql)) and q.returncode==ql.returncode and same and closed and local
                # Reader confirmation uses actual generated local bytes as input to
                # explain-resolution, never a substitute parser.
                out=td/(c['id']+'-local.json');out.write_text(ql.stdout,encoding='utf-8')
                rr,_=cli(['explain-resolution',out,'--format','json'])
                reader=rr.returncode in (0,2) and bool(rr.stdout)
                rec={'state':'pass' if exact and reader else 'fail','fidelity':'native-cli','restrictedExit':q.returncode,'localExit':ql.returncode,'readerExit':rr.returncode,'ms':ms,'localMs':lms,
                    'restrictedDigest':hashlib.sha256(q.stdout.encode()).hexdigest(),'localRestrictedRowsEqual':same,'restrictedClosed':closed,'localTokenPresent':local,'counts':b['totals'],'receipts':b['receipts']}
            except (OSError,ValueError,KeyError,RuntimeError,subprocess.SubprocessError):
                rec={'state':'fail','fidelity':'native-cli','reason':'mini-transport-invalid'}
            row['transport']=rec
            if rec['state']=='fail':row['state']='fail'
            elif row['state']=='skip':row['semanticState']='skip'
            else:row['semanticState']=row['state']
        fixture={'files':{'src/pkg/__init__.py':'','src/pkg/helper.py':'from cryptography.hazmat.primitives.asymmetric import mlkem as k\nKey=k.MLKEM768PrivateKey\n','main.py':'from pkg.helper import Key\nKey.generate()\n'},'projectRoots':['src'],'nodeConfig':None}
        root=td/('space 字 '+marker);cfg=mkproject(root,fixture);(root/'empty').mkdir()
        q,r,_=scancli(root);ql,rl,_=scancli(root,local=True)
        if not r or not rl: raise RuntimeError('main fixture report unavailable')
        restricted=td/'restricted.json';restricted.write_text(q.stdout,encoding='utf-8')
        local=td/'local.json';local.write_text(ql.stdout,encoding='utf-8')
        def check_credit(s):
            b=base(s);return b['scoreCredit']==0 and b['runtimeEvidence']=='not-collected'
        def gvariant(id,source):
            loc=td/str(id);mkproject(loc,{'files':{'main.py':source},'projectRoots':['.'],'nodeConfig':None})
            p,o,_=scancli(loc)
            return (o is not None and check_credit(o) and marker not in p.stdout+p.stderr,{'exit':p.returncode,'scoreCredit':base(o)['scoreCredit'] if o else None,'resolved':base(o)['totals']['resolved'] if o else None})
        for n,source in [
            (1,'# ML-KEM-768\n'),(2,'# TODO migrate to ML-DSA\n'),(3,'# dependency planned: cryptography ML-KEM\n'),
            (4,'from cryptography.hazmat.primitives.asymmetric import mlkem\n'),
            (6,'from cryptography.hazmat.primitives.asymmetric import mlkem as k\nk.MLKEM768PrivateKey.generate()\n'),
            (11,'from qs_pq_experimental import kem\nx=kem("'+marker+'")\nx.keygen()\n')]:
            def f(source=source,n=n):
                ok,a=gvariant(n,source)
                # Text and unused imports may not produce definite operations.
                if n in (1,2,3,4):ok=ok and a['resolved']==0
                if n==6:ok=ok and a['resolved']>0
                return ok,a
            result(f'ROOT-G-{n:02}',f)
        def conflict_credit():
            loc=td/'conflict';mkproject(loc,{'files':{'a/pkg.py':'from cryptography.hazmat.primitives.asymmetric import mlkem as k\nKey=k.MLKEM768PrivateKey\n','b/pkg.py':'Key=other\n','main.py':'from pkg import Key\nKey.generate()\n'},'projectRoots':['a','b']})
            p,o,_=scancli(loc)
            return o is not None and check_credit(o) and base(o)['totals']['resolved']==0,{'exit':p.returncode,'total':base(o)['totals'] if o else None}
        result('ROOT-G-05',conflict_credit)
        def canary_paths():
            # Marker occurs in actual path and an explicitly configured local root.
            loc=td/'config-canary';mkproject(loc,{'files':{marker+'/main.py':'# ML-KEM\n'},'projectRoots':[marker]})
            p,o,_=scancli(loc)
            txt,_=cli(['scan',loc,'--project-config','project-config.json','--python-syntax',sys.executable,'--format','text'])
            return o is not None and marker not in p.stdout+p.stderr+txt.stdout+txt.stderr and marker not in json.dumps(o),{'exit':p.returncode,'textExit':txt.returncode}
        result('ROOT-G-07',canary_paths)
        def invalid_config():
            (root/'invalid.json').write_text(json.dumps({**cfg,marker:marker}))
            p,_=cli(['scan',root,'--project-config','invalid.json','--format','json'])
            return p.returncode==1 and marker not in p.stdout+p.stderr,{'exit':p.returncode,'markerAbsent':marker not in p.stdout+p.stderr}
        result('ROOT-G-08',invalid_config)
        def excluded():
            loc=td/'excluded';mkproject(loc,{'files':{'main.py':'# ML-KEM\n',marker+'/private.py':'# '+marker+'\nx=(\n'},'projectRoots':['.']})
            p,o,_=scancli(loc,extra=('--exclude',marker))
            return o is not None and marker not in p.stdout+p.stderr and receipt(o)['admitted']==1,{'exit':p.returncode,'admitted':receipt(o)['admitted'] if o else None}
        result('ROOT-G-09',excluded)
        result('ROOT-G-10',lambda:(marker not in q.stdout+q.stderr+ql.stdout+ql.stderr and q.returncode in (0,2),{'exit':q.returncode,'localExit':ql.returncode}))
        def no_approval():
            p,_=cli(['compare',local,local,'--format','json'])
            o=json.loads(p.stdout)
            return o.get('siteContinuity')=='not-established' and o.get('remediationDirection')=='unavailable' and 'approval' not in p.stdout,{'exit':p.returncode,'continuity':o.get('siteContinuity')}
        result('ROOT-G-12',no_approval)
        def comp(a,b):
            p,_=cli(['compare',a,b,'--format','json']);return p,json.loads(p.stdout)
        def save(name,obj):
            path=td/(name+'.json');path.write_text(json.dumps(obj),encoding='utf-8');return path
        # Actual configuration/root/coverage changes on one synthetic application.
        def rescan(name,newroots=None,parser=True,exclude=()):
            current=dict(cfg)
            if newroots is not None:current['pythonRoots']=newroots
            (root/'project-config.json').write_text(json.dumps(current))
            p,o,_=scancli(root,local=True,parser=parser,extra=exclude)
            (root/'project-config.json').write_text(json.dumps(cfg))
            return p,o,save(name,o) if o else None
        def compguard(id,a,b,predicate):
            def f():
                p,o=comp(a,b)
                summary={k:o.get(k) for k in ('configComparison','comparable','coverageChanged','incomplete','siteContinuity','remediationDirection')}
                return p.returncode in (0,2) and predicate(o),{'exit':p.returncode,**summary}
            result(id,f)
        compguard('ROOT-C-01',local,local,lambda o:o.get('configComparison')=='same' and o.get('remediationDirection')=='unavailable')
        p,other,otherpath=rescan('changed-root',['empty'])
        compguard('ROOT-C-02',local,otherpath,lambda o:o.get('configComparison')=='different' and o.get('comparable') is False)
        # Equal resolved totals but an alternate family through same virtual module.
        helper=root/'src/pkg/helper.py';old=helper.read_text();helper.write_text('from cryptography.hazmat.primitives.asymmetric import mldsa as d\nKey=d.MLDSA65PrivateKey\n')
        p,other,otherpath=rescan('changed-family');helper.write_text(old)
        compguard('ROOT-C-03',local,otherpath,lambda o:base(rl)['totals']['resolved']==base(other)['totals']['resolved'] and any(x.get('delta')!=0 for x in o.get('populations',{}).get('populations',[])))
        p,less,lesspath=rescan('exclude-provider',exclude=('--exclude','src/pkg/helper.py'))
        compguard('ROOT-C-04',local,lesspath,lambda o:o.get('remediationDirection')=='unavailable' and o.get('coverageChanged') is True)
        helper.unlink()
        p,missing,missingpath=rescan('missing-provider');helper.write_text(old)
        compguard('ROOT-C-05',local,missingpath,lambda o:o.get('incomplete') is True and o.get('comparable') is False)
        p,noparser,noparserpath=rescan('missing-parser',parser=False)
        compguard('ROOT-C-06',local,noparserpath,lambda o:o.get('incomplete') is True and o.get('comparable') is False)
        compguard('ROOT-C-07',local,restricted,lambda o:o.get('siteContinuity')=='not-established' and o.get('configComparison')=='unknown')
        def badreader():
            wrong=dict(r);wrong['configToken']='a'*64;path=save('contradictory',wrong)
            p,_=cli(['compare',restricted,path,'--format','json'])
            return p.returncode==1,{'exit':p.returncode}
        result('ROOT-C-08',badreader)
        def help():
            p,_=cli(['--help']);return p.returncode==0 and '--project-config' in p.stdout and 'explain-resolution' in p.stdout,{'exit':p.returncode}
        result('ROOT-W-01',help)
        result('ROOT-W-02',lambda:(p.returncode==2 and receipt(noparser)['status']=='unavailable',{'exit':p.returncode,'receipt':receipt(noparser)}))
        result('ROOT-W-03',invalid_config)
        def collision():
            p,o,_=scancli(root,extra=('--output',local))
            return p.returncode==1 and not p.stdout,{'exit':p.returncode}
        result('ROOT-W-04',collision)
        def reorder():
            first=q.stdout
            for f in reversed(sorted(fixture['files'])):
                path=root/f;raw=path.read_bytes();path.unlink();path.write_bytes(raw)
            pp,oo,_=scancli(root)
            return pp.stdout==first and pp.returncode==q.returncode,{'exit':pp.returncode,'byteEqual':pp.stdout==first}
        result('ROOT-W-05',reorder)
        def explain():
            p,_=cli(['explain-resolution',local,'0','--format','json'])
            o=json.loads(p.stdout)
            return p.returncode in (0,2) and marker not in p.stdout+p.stderr and o.get('runtimeEvidence')=='not-collected' and o.get('localRow') is not None,{'exit':p.returncode,'kind':o.get('kind')}
        result('ROOT-W-06',lambda:(all(m['transport']['state']=='pass' for m in mini_rows),{'miniReaderExits':[m['transport'].get('readerExit') for m in mini_rows]}))
        result('ROOT-W-07',explain)
        def duplicate_input():
            c={'files':{},'projectRoots':['.']}
            a=[{'path':'main.py','source':'# test\n','input':1},{'path':'main.py','source':'# test\n','input':2}]
            r=py_worker(c,a)
            return r['out']['status']=='failed' and not r['out']['facts'],{'status':r['out']['status'],'reasons':r['out']['reasons']}
        result('ROOT-B-09',duplicate_input)
        results['ROOT-B-09']['fidelity']='native-python'
        # Excluding the known provider source removes the corresponding operation
        # and retains incomplete/partial coverage. It is not a successful clean scan.
        result('ROOT-B-10',lambda:(less is not None and base(less)['totals']['resolved']==0 and receipt(less)['status']!='bounded',{'receipt':receipt(less),'coverage':less.get('coverage')}))
        def symlink():
            link=root/'link'
            try:link.symlink_to(root/'src',target_is_directory=True)
            except (OSError,NotImplementedError):return None,{'reason':'symlink capability unavailable'}
            bad={**cfg,'pythonRoots':['link']};(root/'project-config.json').write_text(json.dumps(bad))
            p,o,_=scancli(root)
            (root/'project-config.json').write_text(json.dumps(cfg))
            return p.returncode==1,{'exit':p.returncode}
        symlink_result=guarded(lookup['ROOT-B-11'],symlink)
        if symlink_result['actual'].get('reason')=='symlink capability unavailable':symlink_result=unavailable(lookup['ROOT-B-11'],'symlink capability unavailable')
        results['ROOT-B-11']=symlink_result
        def recovery():
            fs={f'pkg/m{i:03}.py':f'from pkg.m{i+1:03} import Key\n' for i in range(24)}
            fs['pkg/__init__.py']='';fs['pkg/m024.py']='from cryptography.hazmat.primitives.asymmetric import mlkem as k\nKey=k.MLKEM768PrivateKey\n';fs['main.py']='from pkg.m000 import Key\nKey.generate()\n'
            a=py_worker({'files':fs,'projectRoots':['.']})
            b=py_worker({'files':{'main.py':'from cryptography.hazmat.primitives.asymmetric import mlkem as k\nk.MLKEM768PrivateKey.generate()\n'},'projectRoots':['.']})
            return a['out']['status']=='partial' and 'limit' in a['out']['reasons'] and any(f['state']=='resolved' and f['operation']=='key-generation' for f in b['out']['facts']),{'firstStatus':a['out']['status'],'firstReasons':a['out']['reasons'],'nextStatus':b['out']['status']}
        result('ROOT-B-12',recovery)
        results['ROOT-B-12']['fidelity']='native-python'
    return list(results.values())

def browser_guard(case):
    # Re-run the actual offline workflow. Missing tools cannot earn credit.
    try:
        child,elapsed=run(["node",str(ROOT/"scripts/test-pq-project-browser.mjs")],timeout=600)
        receipt=json.loads(child.stdout)
        rows=receipt["results"]
        required={"file-import","global-coverage-filter","restricted-invalid-cancel-overlap",
                  "restricted-download","offline-privacy","keyboard-clear","viewport-320","measured-200-percent-zoom"}
        complete=len(rows)==len(required) and {r["id"] for r in rows}==required
        if complete and child.returncode==2 and all(r["status"]=="skip" for r in rows):
            return unavailable(case,"installed Playwright or Chromium unavailable")
        ok=(complete and child.returncode==0 and bool(receipt.get("browser"))
            and all(r["status"]=="pass" for r in rows) and len(receipt.get("zoomMetrics",[]))==2)
        return guard_row(case,"pass" if ok else "fail","native-browser",
                         {"exit":child.returncode,"checks":len(rows),"elapsedMs":elapsed})
    except (ValueError,TypeError,KeyError,OSError,subprocess.SubprocessError):
        return guard_row(case,"fail","native-browser",{"reason":"browser execution or receipt failed"})

def main():
    ap=argparse.ArgumentParser();ap.add_argument('--guards',type=pathlib.Path);ap.add_argument('--semantic-only',action='store_true')
    args=ap.parse_args()
    dc=[c for c in PLAN['decision_units'] if c['partition'] in ('PY','JS','X') or (c['partition']=='B' and c['files'])]
    rows=direct(dc)
    mini=direct(PLAN['mini_projects'])
    byid={r['id']:r for r in rows}
    supplied=json.loads(args.guards.read_bytes()) if args.guards else ([] if args.semantic_only else cli_guards_and_mini(dc,mini))
    extra_byid={r['id']:r for r in supplied}
    if not args.semantic_only and not args.guards:
        workflow=next(c for c in PLAN["decision_units"] if c["id"]=="ROOT-W-08")
        extra_byid[workflow["id"]]=browser_guard(workflow)
    for c in PLAN['decision_units']:
        if c['id'] not in byid:
            rows.append(extra_byid.get(c['id']) or unavailable(c,'No actual execution of this workflow/guard in this lane.'))
    order={c['id']:i for i,c in enumerate(PLAN['decision_units'])}
    rows.sort(key=lambda r:order[r['id']])
    assert len(rows)==120 and len({r['id'] for r in rows})==120
    print(json.dumps({'planSha256':HASH,'results':rows,'counts':dict(collections.Counter(r['state'] for r in rows)),'miniProjects':mini,'miniCounts':dict(collections.Counter(r['state'] for r in mini))},indent=2,ensure_ascii=False))
    states=[r['state'] for r in rows+mini]
    return 1 if 'fail' in states else 2 if any(x in ('skip','disputed') for x in states) else 0
if __name__=='__main__':sys.exit(main())
