"""Source-first nine four-state pilot services through real offline product/legacy CLI.
Current output is synthetic development evidence; no framework or service executes.
"""
import argparse,collections,concurrent.futures,hashlib,json,pathlib,runpy,shutil,subprocess,sys,tempfile
P=pathlib.Path
HERE=P(__file__).resolve().parent
PLAN=runpy.run_path(str(HERE/'service_pilot_plan.py'))
C=PLAN['C']
CASES=PLAN['plan']()
PLAN_SHA=hashlib.sha256(json.dumps(CASES,sort_keys=True,separators=(',',':')).encode()).hexdigest()
assert PLAN_SHA=='4d6ae39e547aae7493eeaca96e73af000d806b099e04724bfc79e05b6d0d6b9b'
def sha(b):return hashlib.sha256(b).hexdigest()
def prep(parent,name,sources):
    base=parent/name;base.mkdir()
    sourcesdir=base/'source';sourcesdir.mkdir()
    rows=[]
    for p,s in sources.items():
        file=sourcesdir/p;file.parent.mkdir(parents=True,exist_ok=True);raw=s.encode('utf8');file.write_bytes(raw);rows.append({'path':p,'sha256':sha(raw)})
    manifest=base/'manifest.json';manifest.write_text(json.dumps({'version':1,'files':rows}))
    return base,sourcesdir,manifest
def run(cli,args,out,root,timeout=90):
    try:p=subprocess.run(cli+args+['--output',str(out)],cwd=root,capture_output=True,timeout=timeout)
    except subprocess.TimeoutExpired:return None,None,{'reason':'timeout'}
    if not out.exists():return p.returncode,None,{'reason':'no-report'}
    try:
        raw=out.read_bytes();return p.returncode,json.loads(raw),{'sha256':sha(raw),'bytes':len(raw)}
    except (OSError,ValueError):return p.returncode,None,{'reason':'invalid-json'}
def legacy_pipeline(root,state,base,src,manifest):
    cli=[sys.executable,'-I','-S','-B',str(root/'scripts/depth-inventory.py')]
    return run(cli,['--manifest',str(manifest),'--data-root',str(src),'--enable-python-source','--enable-js-source','--enable-java-source','--python',sys.executable,'--redact'],base/'local.json',root)
def adv_pipeline(root,state,base,src,manifest):
    cli=[sys.executable,'-I','-S','-B',str(root/'scripts/advanced-inventory.py')]
    return run(cli,['scan','--manifest',str(manifest),'--data-root',str(src),'--local','--cbom'],base/'local.json',root)
def inv(x):return x['inventory'] if x and isinstance(x.get('inventory'),dict) else x
def inspect_report(report,mode,case,sources):
    x=inv(report)
    if not isinstance(x,dict):
        return {'status':'unavailable','operations':[],'counts':[],'privacy':False,'graphClosed':False}
    count=collections.Counter()
    if mode=='advanced':
        rows=x.get('components',[]);ids={z.get('id') for z in rows}
        closed=len(ids)==len(rows) and all(e.get('from') in ids and e.get('to') in ids for e in x.get('relationships',[]))
        for z in rows:
            if z.get('kind')!='operation':continue
            # Java generic importer is intentionally conservative: retain its
            # observed family/role only as a native unknown-owner fact.
            if z.get('evidence') in ('bound-call','conditional-call') or (z.get('language')=='java' and z.get('evidence')=='unknown'):
                count[(z.get('language'),z.get('family'),z.get('operation'))]+=1
        complete=x.get('deploymentEvidence')=='not-collected' and x.get('humanReview')=='pending' and x.get('score') is None and closed
        privacy=C not in json.dumps(x) and all(p not in json.dumps(x) for p in sources)
        return {'status':x.get('status'),'counts':[[*k,v] for k,v in sorted(count.items())],'componentCount':len(rows),'edgeCount':len(x.get('relationships',[])),'graphClosed':closed,'privacy':privacy,'boundary':complete,'coverage':[(r.get('language'),r.get('status')) for r in x.get('coverage',[])]}
    for z in x.get('distribution',[]):
        if z.get('certainty') in ('possible','definite-static','unknown') and (z.get('certainty')!='unknown' or z.get('language')=='java'):
            count[(z.get('language'),z.get('family'),z.get('role'))]+=z.get('count',0)
    return {'status':x.get('status'),'counts':[[*k,v] for k,v in sorted(count.items())],'privacy':C not in json.dumps(x),'graphClosed':False,'boundary':x.get('deploymentEvidence')=='not-collected' and x.get('humanReview')=='pending' and x.get('score') is None,'coverage':[(k,v['parsed'],v['partial'],v['unavailable']) for k,v in sorted(x.get('coverage',{}).items())]}
def framework_batch(root,cases):
    # Keep each synthetic graph isolated in a single real parser process.
    py=runpy.run_path(str(root/'src/lib/python-settings-context.py'))
    pyout={};jsreq=[]
    for c in cases:
        fw=c['framework']
        if fw is None:continue
        for s,files in c['states'].items():
            id=c['id']+'-'+s
            if fw['mode']=='python':
                req={'version':1,'files':[{'path':p,'source':v} for p,v in files.items()]}
                try:
                    r=py['run'](req);pyout[id]={'status':r['status'],'facts':[{'role':z['framework']+':'+z['role'],'detail':z['detail'],'certainty':z['certainty']} for z in r['frameworks']],'runtime':'unverified','privacy':C not in json.dumps(r)}
                except (ValueError,TypeError,py['Reject']):pyout[id]={'status':'unavailable','facts':[],'runtime':'unverified','privacy':True}
            elif fw['mode']=='js':
                jsreq.append({'id':id,'files':[{'path':p,'source':v} for p,v in files.items()]})
    try:
        p=subprocess.run(['node',str(HERE/'service_pilot_js.mjs'),str(root)],input=json.dumps(jsreq).encode(),capture_output=True,timeout=70,cwd=root)
        jsrows=json.loads(p.stdout)
        for r in jsrows:
            pyout[r['id']]={'status':r['status'],'facts':r['facts'],'runtime':'unverified' if r['deploymentEvidence']=='not-collected' and all(z['activation']=='unknown' for z in r['facts']) else 'contradictory','privacy':C not in json.dumps(r)}
    except (OSError,ValueError,subprocess.TimeoutExpired):
        for r in jsreq:pyout[r['id']]={'status':'unavailable','facts':[],'privacy':False,'runtime':'unverified'}
    # Java sidecar actual native source declaration facts, separate from
    # unknown-owner generic product projection.
    java=runpy.run_path(str(root/'scripts/java-depth-scan.py'));exe=shutil.which('java')
    c=next((c for c in cases if c['id']=='42-07'),None)
    if c is None:return pyout
    for s,files in c['states'].items():
        id=c['id']+'-'+s
        try:
            parsed=java['scan']([(sha(v.encode()),v.encode(),v) for _,v in files.items()],[],{},exe)
            val=[{'role':z['role'],'context':z.get('context'),'certainty':z['certainty'],'family':z['family']} for f in parsed['files'] for z in f['observations']]
            pyout[id]={'status':parsed['status'],'facts':val,'privacy':C not in json.dumps(parsed),'runtime':'unverified'}
        except (ValueError,TypeError,KeyError,OSError):
            pyout[id]={'status':'unavailable','facts':[],'privacy':False,'runtime':'unverified'}
    return pyout
def framework_project(c,state,batch):
    spec=c['framework']
    if not spec:return {'required':False,'pass':True}
    a=batch.get(c['id']+'-'+state,{'facts':[],'runtime':'unverified','privacy':False,'status':'unavailable'})
    matches=[z for z in a['facts'] if z['role']==spec['role']]
    if spec['mode']=='java':
        # Require a real source parser observation in a configuration scope;
        # no assertion that Spring instantiated/invoked a runtime bean.
        vals=[True for z in matches if z.get('context')=='framework-configuration' and z['certainty'] in ('definite','possible','unknown')]
    elif spec['detail'] is None:vals=[True for _ in matches]
    else:vals=[(z.get('detail') or {}).get(spec['detail']) for z in matches]
    want=spec['base'] if state in ('baseline','misleading') else spec['intended']
    return {'required':True,'role':spec['role'],'expected':want,'observed':vals,'status':a['status'],'privacy':a['privacy'],'runtimeEvidence':a['runtime'],'pass':want in vals and a['privacy'] and a['runtime']=='unverified'}
def comparisons(root,mode,states,parent):
    rows={}
    pairs=[('intended','baseline','intended'),('reverse','intended','baseline'),('misleading','baseline','misleading'),('partial','intended','partial')]
    for id,a,b in pairs:
        if not states[a][0].exists() or not states[b][0].exists():rows[id]={'available':False};continue
        out=parent/('compare-'+id+'.json')
        if mode=='advanced':
            cli=[sys.executable,'-I','-S','-B',str(root/'scripts/advanced-inventory.py')]
            rc,r,receipt=run(cli,['compare',str(states[a][0]),str(states[b][0])],out,root)
            facts=r.get('changes',[]) if r else []
        else:
            cli=[sys.executable,'-I','-S','-B',str(root/'scripts/depth-inventory.py')]
            rc,r,receipt=run(cli,['--compare',str(states[a][0]),str(states[b][0])],out,root)
            facts=r.get('rows',[]) if r else []
        rows[id]={'available':bool(r),'exit':rc,'comparable':r.get('coverageComparable') if r else False,'allDeltasWithheld':all(z.get('delta') is None for z in facts),'changes':[{'family':z['family'],'language':z['language'],'operation':z.get('operation',z.get('role')),'delta':z.get('delta'),'before':z.get('before'),'after':z.get('after')} for z in facts if z.get('before')!=z.get('after')],**receipt}
    return rows
def one(root,mode,c,parent,fw):
    service=parent/c['id'];service.mkdir()
    states={};receipt={};scan=adv_pipeline if mode=='advanced' else legacy_pipeline
    for state,sources in c['states'].items():
        base,src,m=prep(service,state,sources);rc,x,rawreceipt=scan(root,state,base,src,m)
        facts=inspect_report(x,mode,c,sources)
        expected=c['baselineOperations'] if state in ('baseline','misleading') else c['intendedOperations']
        got=collections.Counter({tuple(row[:3]):row[-1] for row in facts['counts']})
        exp=collections.Counter(map(tuple,expected));other=set(map(tuple,c['baselineOperations']+c['intendedOperations']))-set(exp)
        # Exact selected family/role and cardinality. Distinct unrelated
        # observations preserved without counting them as selected target.
        op_ok=all(got[k]==n for k,n in exp.items()) and not any(got[k] for k in other)
        fwp=framework_project(c,state,fw)
        receipt[state]={'exit':rc,'expectedOperations':expected,'operationPass':op_ok,'framework':fwp,'observation':facts,**rawreceipt}
        states[state]=(base/'local.json',x)
    cmp=comparisons(root,mode,states,service)
    base=intent=receipt['baseline'];intended=receipt['intended'];misleading=receipt['misleading'];partial=receipt['partial']
    normal=[base,intended,misleading]
    partial_ok=partial['observation']['status']!='complete' and partial['operationPass'] and cmp.get('partial',{}).get('available') and not cmp['partial']['comparable'] and cmp['partial']['allDeltasWithheld']
    framework_ok=all(x['framework']['pass'] for x in normal)
    operations_ok=all(x['operationPass'] for x in normal)
    intended_comparable=cmp.get('intended',{}).get('comparable') is True
    oldset={tuple(z) for z in c['baselineOperations']};newset={tuple(z) for z in c['intendedOperations']}
    changed=oldset!=newset
    misleading_comparison=cmp.get('misleading',{})
    # An annotation or wrong-owner lookalike cannot change the selected
    # source operation bins. Incomparable scans must withhold direction.
    misleading_ok=misleading_comparison.get('available') and not any(
        (z['language'],z['family'],z['operation']) in oldset|newset
        for z in misleading_comparison.get('changes',[])) and (
        misleading_comparison.get('comparable') or misleading_comparison.get('allDeltasWithheld'))
    operations_ok=operations_ok and bool(misleading_ok)
    forwards=cmp.get('intended',{}).get('changes',[]);backwards=cmp.get('reverse',{}).get('changes',[])
    def changed_set(rows,positive):
        return {(r['language'],r['family'],r['operation']) for r in rows if isinstance(r['delta'],int) and (r['delta']>0 if positive else r['delta']<0)}
    reversal_ok=(not changed) or (intended_comparable and cmp.get('reverse',{}).get('comparable') and
        newset-oldset<=changed_set(forwards,True) and oldset-newset<=changed_set(forwards,False) and
        oldset-newset<=changed_set(backwards,True) and newset-oldset<=changed_set(backwards,False))
    privacy=all(x['observation']['privacy'] for x in receipt.values())
    restricted=None
    if mode=='advanced' and states['intended'][0].exists():
        cli=[sys.executable,'-I','-S','-B',str(root/'scripts/advanced-inventory.py')]
        rc,obj,h=run(cli,['export',str(states['intended'][0])],service/'restricted.json',root)
        ri=inv(obj);restricted={'exit':rc,'pass':bool(ri and ri.get('disclosure')=='restricted' and C not in json.dumps(ri) and all(z.get('position') is None for z in ri.get('components',[]) if 'position' in z) and all(z.get('ordinal') is None for z in ri.get('components',[]) if z.get('kind')=='service')),**h}
        privacy=privacy and restricted['pass']
    boundary=all(x['observation'].get('boundary',False) for x in receipt.values())
    product_ok=mode=='advanced' and all(x['observation']['graphClosed'] for x in receipt.values()) and restricted is not None and restricted['pass']
    if c['language']=='go':
        state='skip';why='native Go parser unavailable; configured controls authored, no native accuracy.'
    elif operations_ok and framework_ok and partial_ok and reversal_ok and privacy and boundary and product_ok:
        state='pass';why=''
    else:
        state='fail';why='; '.join(k for k,v in [('selected source operations',operations_ok),('framework declarations',framework_ok),('partial comparison withheld',partial_ok),('comparable intended/reverse change',reversal_ok),('restricted privacy',privacy),('source-only boundary',boundary),('actual advanced graph/export',product_ok)] if not v)
    return {'id':c['id'],'name':c['name'],'state':state,'reason':why,'states':receipt,'comparisons':cmp,'restricted':restricted,'operationsPass':operations_ok,'frameworkPass':framework_ok,'partialPass':bool(partial_ok),'reversalPass':bool(reversal_ok),'privacyPass':privacy,'boundaryPass':boundary,'productPass':product_ok,'mode':mode}
def main():
    a=argparse.ArgumentParser();a.add_argument('--scanner',type=P,required=True);a.add_argument('--mode',choices=('advanced','legacy'),default='advanced');a.add_argument('--only');opts=a.parse_args()
    root=opts.scanner.resolve()
    cases=[c for c in CASES if not opts.only or c['id']==opts.only]
    fw=framework_batch(root,cases)
    with tempfile.TemporaryDirectory(prefix='xxl-service-pilots-') as d:
        parent=P(d)
        with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
            out=list(pool.map(lambda c:one(root,opts.mode,c,parent,fw),cases))
    print(json.dumps({'version':1,'planSha256':PLAN_SHA,'mode':opts.mode,'results':out,'counts':dict(collections.Counter(r['state'] for r in out))},sort_keys=True))
    return 1 if any(r['state']=='fail' for r in out) else 2 if any(r['state']=='skip' for r in out) else 0
if __name__=='__main__':raise SystemExit(main())
