"""Frozen independent synthetic challenge; never read real corpus, labels or reserved material."""
import argparse, collections, hashlib, json, os, pathlib, subprocess, sys, tempfile, time
ROOT=pathlib.Path(__file__).resolve().parents[1]
PLAN_PATH=ROOT/'scripts/field-challenge-plan.json'
PLAN=json.loads(PLAN_PATH.read_bytes())
PLAN_SHA=hashlib.sha256(PLAN_PATH.read_bytes()).hexdigest()
NODE=['node','--disable-warning=MODULE_TYPELESS_PACKAGE_JSON','--import',(ROOT/'scripts/pq-test-register.mjs').as_uri()]
CLI=ROOT/'scripts/pq-inventory.ts'
PROCESS_COUNT=0
def proc(args,data=None,env=None,timeout=60):
    global PROCESS_COUNT
    PROCESS_COUNT+=1
    t=time.monotonic()
    q=subprocess.run(args,input=data,text=True,capture_output=True,cwd=tempfile.gettempdir(),env=env,timeout=timeout)
    return q,round((time.monotonic()-t)*1000,3)
def row(c,state,fidelity,actual,classification='guard'):
    return {'id':c['id'],'state':state,'fidelity':fidelity,'classification':classification if state!='skip' else 'unavailable','expected':c['expectedFacts'],'expectedCardinality':c['cardinality'],'expectedBehavior':c['behavior'],'expectedRequirements':c['requirements'],'actual':actual}
def skip(c,reason):return row(c,'skip','unavailable',{'reason':reason,'reasons':[reason]})
def check(c,fn,fidelity='native-cli'):
    try:
        success,actual=fn()
        return row(c,'pass' if success else 'fail',fidelity,actual)
    except (ValueError,KeyError,OSError,subprocess.SubprocessError,RuntimeError,TypeError,StopIteration) as e:
        return row(c,'fail',fidelity,{'reason':'controlled-harness-or-product-error','type':type(e).__name__})
def inventory_control(case):
    runner=ROOT/"node_modules/tsx/dist/cli.mjs"
    if not runner.is_file():
        return skip(case,"installed tsx unavailable")
    def scan():
        with tempfile.TemporaryDirectory(prefix="field-cli-") as td:
            base=pathlib.Path(td)
            for name,source in case["files"].items():
                path=(base/name).resolve()
                if not path.is_relative_to(base.resolve()):
                    raise ValueError("unsafe fixture path")
                path.parent.mkdir(parents=True,exist_ok=True)
                path.write_text(source,encoding="utf8")
            cmd=["node",str(runner),str(ROOT/"scripts/cli.ts"),td,"--format","json","--python-syntax",sys.executable]
            req=case["requirements"]
            for excluded in req.get("exclude",[]):
                cmd+=["--exclude",excluded]
            result,_=proc(cmd)
            report=json.loads(result.stdout)
            facts=[]
            for item in report["inventory"]:
                for loc in item["locations"]:
                    if any(loc["path"].startswith(d+"/") for d in req.get("exclude",[])):
                        raise ValueError("excluded path was admitted")
                    flow=loc.get("dataFlow")
                    if flow:
                        callee=flow["resolvedCallee"]
                        facts.append(dict(path=loc["path"],line=loc["line"],algorithm=item["algorithm"],
                            callee=callee,role=flow.get("operation") or ("digest" if callee.startswith("hashlib.") else "unknown"),
                            evidence="bound-static"))
            partial=req.get("coverage")=="partial"
            valid=(facts==case["expectedFacts"] and len(facts)==case["cardinality"]
                   and report["summary"]["incomplete"] is partial and result.returncode==(2 if partial else 0))
            return valid,dict(facts=facts,exit=result.returncode,incomplete=report["summary"]["incomplete"])
    return check(case,scan,"installed-cli")

def guards(cases):
    by={c['id']:c for c in cases};out={}
    marker='FA_SYNTHETIC_PRIVATE_74319'
    source_path=ROOT/'scripts/field-source-scan.mjs'
    def add(id,fn,lane='native-cli'):out[id]=check(by[id],fn,lane)
    def field_scan(source,language='python',exe=sys.executable,id='synthetic'):
        s={'id':id,'language':language,'source':source,'sha256':hashlib.sha256(source.encode()).hexdigest()}
        q,ms=proc(NODE+[str(source_path),str(ROOT),str(exe)],json.dumps([s]))
        result=json.loads(q.stdout) if q.returncode==0 and q.stdout else None
        return q,result,ms
    def field_canary():
        p,o,_=field_scan('from hashlib import sha256 as '+marker+'\n'+marker+'(payload)\n# '+marker)
        return o is not None and marker not in p.stdout+p.stderr and any(r.get('callee')=='hashlib.sha256' for r in o['files'][0]['rows']),{'exit':p.returncode,'markerAbsent':marker not in p.stdout+p.stderr}
    add('FIELD-C-01',field_canary,'native-type-strip')
    def malformed():
        p,o,_=field_scan('import hashlib\n'+marker+'=(\n')
        return o is not None and o['files'][0]['status']=='parse-error' and marker not in p.stdout+p.stderr,{'exit':p.returncode,'status':o['files'][0]['status'] if o else None}
    add('FIELD-C-04',malformed,'native-type-strip')
    def unknown():
        p,o,_=field_scan('from unrelated import '+marker+'\n'+marker+'("sha256")\n')
        return o is not None and marker not in p.stdout+p.stderr and not any(r.get('evidence')=='bound' for r in o['files'][0]['rows']),{'exit':p.returncode,'bound':sum(r.get('evidence')=='bound' for r in o['files'][0]['rows']) if o else None}
    add('FIELD-C-03',unknown,'native-type-strip')
    with tempfile.TemporaryDirectory(prefix='quantumsafe-field-challenge-') as td:
        td=pathlib.Path(td)
        def missing_python():
            p,o,_=field_scan('import hashlib\nhashlib.sha256(payload)',exe=td/'missing-python')
            return o is not None and o['files'][0]['status']=='parser-unavailable' and str(td) not in p.stdout+p.stderr,{'exit':p.returncode,'status':o['files'][0]['status'] if o else None}
        add('FIELD-C-05',missing_python,'native-type-strip')
        def missing_js():
            p,o,_=field_scan('import {createHash} from "node:crypto";\ncreateHash("sha256");','javascript-typescript')
            if not o:return False,{'exit':p.returncode}
            native=o.get('nodeParser');status=o['files'][0]['status']
            return (status=='parser-unavailable' if not native else status=='parsed'),{'exit':p.returncode,'status':status,'nodeParser':native}
        add('FIELD-C-06',missing_js,'native-type-strip')
        # Opt-in old restricted sidecar uses the same actual runner, report reader
        # and comparison code. Scope these as CLI/privacy, not classical detection.
        root=td/('workspace 字 '+marker);root.mkdir()
        src=root/'src';src.mkdir();f=src/(marker+'.py')
        f.write_text('from cryptography.hazmat.primitives.asymmetric import mlkem as k\n'+marker+'=k.MLKEM768PrivateKey.generate()\n# '+marker+'\n',encoding='utf-8')
        excluded=root/'ignored';excluded.mkdir();(excluded/'private.py').write_text('# '+marker+'\nx=(\n',encoding='utf-8')
        cfg={'version':1,'pythonRoots':['src'],'node':{'roots':['.'],'aliases':{},'packages':{}}};(root/'project.json').write_text(json.dumps(cfg),encoding='utf-8')
        def scan(extra=(),local=False):
            a=['scan',str(root),'--project-config','project.json','--python-syntax',sys.executable,'--format','json','--exclude','ignored']+list(extra)
            if local:a+=['--local']
            p,ms=proc(NODE+[str(CLI)]+a)
            return p,json.loads(p.stdout) if p.returncode in (0,2) and p.stdout else None,ms
        p,o,ms=scan()
        pl,ol,lms=scan(local=True)
        add('FIELD-C-02',lambda:(o is not None and marker not in p.stdout+p.stderr and o['inventory']['locations'] is None,{'exit':p.returncode,'restricted':o['inventory']['disclosure'] if o else None}))
        add('FIELD-C-08',lambda:(o is not None and marker not in p.stdout+p.stderr and next(r for r in o['inventory']['receipts'] if r['language']=='python')['admitted']==1,{'exit':p.returncode,'pythonAdmitted':next(r for r in o['inventory']['receipts'] if r['language']=='python')['admitted'] if o else None}))
        add('FIELD-C-09',lambda:(o is not None and ol is not None and pl.returncode==p.returncode and marker not in p.stdout+p.stderr+pl.stdout+pl.stderr,{'exit':p.returncode,'localExit':pl.returncode,'spacesUnicode':True}))
        def determinism():
            q2,o2,_=scan()
            return p.stdout==q2.stdout and q2.returncode==p.returncode and o2 is not None,{'exit':q2.returncode,'equal':p.stdout==q2.stdout}
        add('FIELD-C-10',determinism)
        def collision():
            q,_,_=scan(extra=('--output',str(f)))
            return q.returncode==1 and not q.stdout and marker not in q.stderr,{'exit':q.returncode}
        add('FIELD-C-11',collision)
        def comparison():
            if not o or not ol:return False,{'reason':'missing-valid-inventory'}
            a,b=td/'restricted.json',td/'local.json';a.write_text(p.stdout);b.write_text(pl.stdout)
            q,_=proc(NODE+[str(CLI),'compare',str(b),str(a),'--format','json'])
            result=json.loads(q.stdout) if q.stdout else {}
            return q.returncode in (0,2) and result.get('siteContinuity')=='not-established' and result.get('remediationDirection')=='unavailable' and marker not in q.stdout+q.stderr,{'exit':q.returncode,'siteContinuity':result.get('siteContinuity'),'direction':result.get('remediationDirection')}
        add('FIELD-C-12',comparison)
        def loss():
            if not ol:return False,{'reason':'missing-local-report'}
            before=td/'before.json';before.write_text(pl.stdout)
            old=f.read_bytes();f.unlink()
            try:q,after,_=scan(local=True)
            finally:f.write_bytes(old)
            if not after:return False,{'exit':q.returncode}
            later=td/'after.json';later.write_text(q.stdout)
            r,_=proc(NODE+[str(CLI),'compare',str(before),str(later),'--format','json'])
            obj=json.loads(r.stdout) if r.stdout else {}
            return r.returncode in (0,2) and obj.get('remediationDirection')=='unavailable' and obj.get('comparable') is False and after['inventory']['scoreCredit']==0,{'exit':r.returncode,'comparable':obj.get('comparable'),'scoreCredit':after['inventory']['scoreCredit']}
        add('FIELD-C-07',loss)
    return list(out.values())
def evaluator_controls(cases):
    import runpy,copy
    evaluator=runpy.run_path(str(ROOT/'scripts/field-evaluation.py'),run_name='trusted_field_evaluator')
    reviewer=runpy.run_path(str(ROOT/'scripts/review-explain.py'),run_name='trusted_field_reviewer')
    enc=reviewer['canonical'];sha=reviewer['sha']
    by={c['id']:c for c in cases};out=[]
    def add(id,fn):out.append(check(by[id],fn,'native-evaluator'))
    digest=hashlib.sha256(b'import hashlib\nhashlib.sha256(data)\n').hexdigest()
    fake={'sha256':digest,'line':2,'column':1,'family':'SHA-256','role':'hash','provider':'hashlib','context':'application','evidence':'call'}
    def unit(id,**kw):return {'id':id,**fake,**kw}
    def label(id,entry):
        return {**unit(id),'entryId':entry,'eligiblePositive':True,'purpose':'unknown','certainty':'definite','reason':'binding'}
    def observed(entry,status='parsed'):
        return {'id':entry,'sha256':digest,'language':'python','status':status,'rows':[{'ordinal':1,'line':2,'column':1,'rule':'SHA-256','operation':None,'evidence':'bound','callee':'hashlib.sha256'}] if status=='parsed' else []}
    idx={'rev':evaluator['REV'],'files':{},'rows':[{'id':'project-A','path':'a.py','repo':'synthetic/a','commit':'1'*40,'sha256':digest,'lines':2},{'id':'project-B','path':'b.py','repo':'synthetic/b','commit':'2'*40,'sha256':digest,'lines':2}]}
    def dup_digest():
        labels=[label('L-A','project-A'),label('L-B','project-B')]
        rec={'files':[observed('project-A')]}
        m=evaluator['measure'](labels,rec,idx)
        duplicateRejected=False
        try:evaluator['measure'](labels,{'files':[observed('project-A'),observed('project-B')]},idx)
        except ValueError:duplicateRejected=True
        ok=m['broadUniquePositives']==1 and m['eligibleSupported']==1 and m['boundRows']==1
        r=m['exactCoreWithoutPurposeContext'];ok=ok and r['tp']==1 and r['fp']==0 and r['fn']==0
        return ok and duplicateRejected,{'broadUniquePositives':m['broadUniquePositives'],'eligibleSupported':m['eligibleSupported'],'boundRows':m['boundRows'],'tp':r['tp'],'fp':r['fp'],'fn':r['fn'],'duplicateReceiptRejected':duplicateRejected}
    add('FIELD-E-01',dup_digest)
    q=[{'candidateId':'case-001','caseId':'project-A','lines':2,'line':2}]
    records=[{'candidateId':'case-001','label':'correct','recommendation':'none','evidenceLine':2,'reason':'binding','after':'retained'}]
    notes={'case-001':{'entryId':'project-A','sourceLabelIds':['L-A'],'after':'retained'}}
    labels=[label('L-A','project-A'),label('L-B','project-B')]
    def review(q1=q,r1=records,n1=notes,l1=labels):
        return evaluator['validate_reviews'](q1,r1,n1,idx,l1)
    def rejects(fn):
        try:fn()
        except (ValueError,reviewer['ReviewError'],KeyError,TypeError):return True
        return False
    valid=review()['valid']
    add('FIELD-E-02',lambda:(valid and rejects(lambda:review(r1=records+records)),{'positiveControl':valid,'duplicateRejected':rejects(lambda:review(r1=records+records))}))
    def one_to_one():
        r=evaluator['match_sites']([unit('a'),unit('b')],[unit('p')])
        return r['tp']==1 and r['fn']==1 and r['fp']==0 and len({x['predictionId'] for x in r['matches']})==1,{k:r[k] for k in ('tp','fp','fn','matches')}
    add('FIELD-E-03',one_to_one)
    add('FIELD-E-04',lambda:(valid and rejects(lambda:review(q1=[],r1=[],n1={})),{'positiveControl':valid,'emptyQueueRejected':rejects(lambda:review(q1=[],r1=[],n1={}))}))
    add('FIELD-E-05',lambda:(valid and rejects(lambda:review(r1=[])) and rejects(lambda:review(l1=[])),{'positiveControl':valid,'missingReviewRejected':rejects(lambda:review(r1=[])),'missingReferencedLabelRejected':rejects(lambda:review(l1=[]))}))
    def exact_relaxed():
        a=[unit('a')];b=[unit('b',column=8,provider='other')]
        strict=evaluator['match_sites'](a,b);relaxed=evaluator['match_sites'](a,b,True)
        # Distinct metrics must not be collapsed: exact fails, relaxed line+role succeeds.
        # A contradictory pass receipt with nested skip is rejected by actual reviewer.
        invalid={'results':[{'id':'field-exact','state':'pass','exit':0,'fieldCounts':{'pass':1,'skip':1}}]}
        return strict['tp']==0 and relaxed['tp']==1 and rejects(lambda:reviewer['rows_from'](invalid)),{'strict':{k:strict[k] for k in ('tp','fp','fn')},'relaxed':{k:relaxed[k] for k in ('tp','fp','fn')},'contradictoryReceiptRejected':rejects(lambda:reviewer['rows_from'](invalid))}
    add('FIELD-E-06',exact_relaxed)
    def wrong_project():
        n=copy.deepcopy(notes);n['case-001']['entryId']='project-B';n['case-001']['sourceLabelIds']=['L-B']
        return valid and rejects(lambda:review(n1=n)),{'positiveControl':valid,'wrongProjectRejected':rejects(lambda:review(n1=n))}
    add('FIELD-E-07',wrong_project)
    def stale_digest():
        raw=b'import hashlib\nhashlib.sha256(data)\n'
        with tempfile.TemporaryDirectory(prefix='field-index-check-') as td:
            root=pathlib.Path(td).resolve();(root/'a.py').write_bytes(raw)
            i={'rev':evaluator['REV'],'files':{'a.py':digest},'rows':[idx['rows'][0]]}
            ok=len(evaluator['validate_index'](root,i))==1
            (root/'a.py').write_bytes(raw+b'# changed\n')
            bad=rejects(lambda:evaluator['validate_index'](root,i))
            return ok and bad,{'positiveControl':ok,'staleDigestRejected':bad}
    add('FIELD-E-08',stale_digest)
    def unavailable_measure():
        m=evaluator['measure']([label('L-A','project-A')],{'files':[observed('project-A','parser-unavailable')]},idx)
        r=m['exactCoreWithoutPurposeContext']
        return m['broadUnavailable']==1 and m['eligibleSupported']==0 and r['precision'] is None and r['recall'] is None,{'broadUnavailable':m['broadUnavailable'],'eligibleSupported':m['eligibleSupported'],'precision':r['precision'],'recall':r['recall']}
    add('FIELD-E-09',unavailable_measure)
    def zero_exit_partial():
        invalid={'results':[{'id':'field-evaluator','state':'pass','exit':0,'fieldCounts':{'pass':1,'skip':1}}]}
        honest={'results':[{'id':'field-evaluator','state':'skipped','exit':0,'fieldCounts':{'pass':1,'skip':1}}]}
        accepted=reviewer['rows_from'](honest)[1]==1
        return accepted and rejects(lambda:reviewer['rows_from'](invalid)),{'honestSkipAccepted':accepted,'zeroExitFalsePassRejected':rejects(lambda:reviewer['rows_from'](invalid))}
    add('FIELD-E-10',zero_exit_partial)
    def changed_reference():
        # Minimal sealed synthetic reference, no access to real source-first labels.
        plan={'version':1,'synthetic':True};pd=sha(enc(plan))
        labs={'planSha256':pd,'humanReview':'pending','independentInternal':True,'labels':[label('L-A','project-A')],'regions':[{'entryId':'project-A','sha256':digest,'lines':2}],'duplicateMapping':[]}
        ld=sha(enc(labs))
        pins=(pd,pd,ld,ld)
        envelope={'planSha256':pd,'labelsSha256':ld,'plan':plan,'frozenLabels':labs}
        identity={'project-A':{'sha256':digest,'lines':2}}
        pos=len(reviewer['validate_field_source_first'](envelope,identity,pins))==1
        altered=copy.deepcopy(envelope);altered['plan']['synthetic']=False
        neg=rejects(lambda:reviewer['validate_field_source_first'](altered,identity,pins))
        data={'reference.json':b'original synthetic reference'};pins2={'reference.json':sha(data['reference.json'])}
        reviewer['validate_field_baseline_members'](data,pins2)
        refRejected=rejects(lambda:reviewer['validate_field_baseline_members']({'reference.json':b'changed'},pins2))
        return pos and neg and refRejected,{'positiveControl':pos,'changedReferenceRejected':neg,'changedMemberRejected':refRejected}
    add('FIELD-E-11',changed_reference)
    def duplicate_extra():
        r=evaluator['match_sites']([unit('e')],[unit('p1'),unit('p2')])
        return r['tp']==1 and r['fp']==1 and r['fn']==0 and len(r['extra'])==1,{'tp':r['tp'],'fp':r['fp'],'fn':r['fn'],'extra':r['extra']}
    add('FIELD-E-12',duplicate_extra)
    return out

def main():
    ap=argparse.ArgumentParser();ap.add_argument('--semantic-only',action='store_true');args=ap.parse_args()
    env={**os.environ,'QS_TEST_PYTHON':sys.executable}
    q,elapsed=proc(NODE+[str(ROOT/'scripts/test-field-synthetic.mjs')],env=env,timeout=150)
    if q.returncode!=0:raise SystemExit(1)
    semantic=json.loads(q.stdout)
    rows=semantic['results']
    if not args.semantic_only:
        cli_cases={c["id"]:c for c in PLAN["decision_units"] if c["requirements"].get("analyzer")=="cli"}
        rows=[r for r in rows if r["id"] not in cli_cases]
        rows.extend(inventory_control(c) for c in cli_cases.values())
        rows+=guards(PLAN['decision_units'])
        rows+=evaluator_controls(PLAN['decision_units'])
    byid={r['id']:r for r in rows}
    rows=[byid.get(c['id']) or skip(c,'not-run-actual-consumer') for c in PLAN['decision_units']]
    assert len(rows)==120 and len({r['id'] for r in rows})==120
    mini=semantic['miniProjects'];variants=semantic['variants']
    out={'planSha256':PLAN_SHA,'results':rows,'counts':dict(collections.Counter(r['state'] for r in rows)),'miniProjects':mini,'miniCounts':dict(collections.Counter(r['state'] for r in mini)),'variants':variants,'variantCounts':dict(collections.Counter(r['state'] for r in variants)),'runtime':{'nodeParser':semantic['parser'],'semanticElapsedMs':elapsed,'semanticReceiptBytes':len(q.stdout.encode()),'supervisorSubprocesses':PROCESS_COUNT,'analyzerInvocations':semantic.get('invocations',{}),'reusedTests':0}}
    print(json.dumps(out,indent=2,ensure_ascii=False))
    states=[r['state'] for r in rows+mini+variants]
    return 1 if 'fail' in states else 2 if any(x in ('skip','disputed') for x in states) else 0
if __name__=='__main__':sys.exit(main())
