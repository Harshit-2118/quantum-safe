"""Source-first named controls for the focused affected-test selector.
The deliberate oracle mutation happens only in a new disposable copy.
"""
import argparse,copy,hashlib,json,pathlib,runpy,shutil,sys,tempfile
P=pathlib.Path
a=argparse.ArgumentParser();a.add_argument('--checkout',required=True,type=P);a.add_argument('--real',action='store_true');args=a.parse_args()
root=args.checkout.resolve();path=root/'scripts/closure-affected.py'
if not path.is_file():
    print(json.dumps({'version':1,'status':'unavailable','reason':'selector absent from baseline'}));raise SystemExit(2)
m=runpy.run_path(str(path));sel=m['select'];verify=m['verify_plan'];S=list(m['SUITES']);H='0'*64;I='1'*64
paths=sorted({p for v in m['load_map']()['suites'].values() for p in v['narrow']}|{'src/lib/python-flow.py','schemas/advanced-cbom-v1.schema.json','scripts/unknown-support.py'})
tools={'python':'3.12','node':'24','typescript':H,'ajv':H,'platform':'offline-test','scopeFlags':'offline-focused-v1'}
base={'version':1,'files':{p:H for p in paths},'tools':tools,'mapSha256':m['sha'](m['MAP'].read_bytes())}
rows=[]
def add(id,expect,fn):
    try:ok,detail=fn()
    except Exception as exc:ok,detail=False,{'exception':type(exc).__name__}
    rows.append({'id':id,'state':'pass' if ok else 'fail','expected':expect,'observed':detail})
def mod(path,value=I):
    x=copy.deepcopy(base);x['files'][path]=value;return x
def tool(name,value):
    x=copy.deepcopy(base);x['tools'][name]=value;return x
def plan(x,want,reason=None,b=base):
    r=sel(b,x);ok=r['selected']==want and (reason is None or any(v.startswith(reason) for v in r['reasons']))
    return ok,{'selected':r['selected'],'reasons':r['reasons'],'omitted':r['omitted']}
def rejection(fn):
    try:fn();return False,{'rejected':False}
    except (ValueError,TypeError,KeyError):return True,{'rejected':True}
def tamper_plan(x):
    p=sel(base,x);p['selected']=[];return rejection(lambda:verify(base,x,p))
add('72-01','shared production edit expands all focused consumers',lambda:plan(mod('src/lib/python-flow.py'),S,'shared-or-unknown'))
add('72-02','changed production bytes cannot reuse a narrower stale plan',lambda:tamper_plan(mod('src/lib/python-flow.py')))
add('72-03','unavailable source member cannot retain a narrow or green selection',lambda:plan(mod('src/lib/python-flow.py',None),S,'membership-or-deletion'))
add('72-04','schema change expands every consumer in focused map',lambda:plan(mod('schemas/advanced-cbom-v1.schema.json'),S,'shared-or-unknown'))
add('72-05','schema stale plan is rejected against new bytes',lambda:tamper_plan(mod('schemas/advanced-cbom-v1.schema.json')))
add('72-06','deleted schema expands independently of other files',lambda:plan(mod('schemas/advanced-cbom-v1.schema.json',None),S,'membership-or-deletion'))
fixture='scripts/fixtures/python-evidence-truth.json'
add('72-07','exclusive known fixture edit selects truth suite only',lambda:plan(mod(fixture),['python-truth'],'exact-narrow'))
add('72-08','edited fixture plus another source selects all consumers',lambda:plan({**mod(fixture),'files':{**mod(fixture)['files'],'src/lib/python-flow.py':I}},S,'shared-or-unknown'))
add('72-09','fixture absence prevents cached success selection',lambda:plan(mod(fixture,None),S,'membership-or-deletion'))
test='scripts/test-python-evidence-truth.py'
add('72-10','oracle harness edit selects its sole focused consumer',lambda:plan(mod(test),['python-truth'],'exact-narrow'))
add('72-11','unchanged fixture cannot hide changed oracle harness',lambda:tamper_plan(mod(test)))
add('72-12','missing oracle harness expands all and cannot run green',lambda:plan(mod(test,None),S,'membership-or-deletion'))
add('72-13','changed declared scanner flags expand all',lambda:plan(tool('scopeFlags','offline-focused-v1-python-only'),S,'toolchain-or-flags'))
add('72-14','platform difference invalidates identical source',lambda:plan(tool('platform','other-local'),S,'toolchain-or-flags'))
add('72-15','unavailable Node expands even identical snapshots',lambda:plan(tool('node','unavailable'),S,'unavailable-dependency',tool('node','unavailable')))
add('72-16','Python compiler version change expands all',lambda:plan(tool('python','3.13'),S,'toolchain-or-flags'))
add('72-17','TypeScript package hash change expands all',lambda:plan(tool('typescript',I),S,'toolchain-or-flags'))
add('72-18','missing actual Ajv availability expands all',lambda:plan(tool('ajv','unavailable'),S,'unavailable-dependency'))
def delete():
    x=copy.deepcopy(base);del x['files'][fixture];return plan(x,S,'membership-or-deletion')
add('72-19','removed membership expands all even absent null sentinel',delete)
add('72-20','case collision in admitted files rejected',lambda:rejection(lambda:sel(base,mod(fixture.upper()))))
add('72-21','reintroduced fixture invalidates prior deleted snapshot',lambda:plan(base,S,'membership-or-deletion',mod(fixture,None)))
add('72-22','unknown dependency changed expands focused lanes',lambda:plan(mod('scripts/unknown-support.py'),S,'shared-or-unknown'))
add('72-23','new dependency membership expands focused lanes',lambda:plan(mod('scripts/new-helper.py'),S,'membership-or-deletion'))
def incomplete():
    x=copy.deepcopy(base);del x['files'][test];return plan(x,S,'incomplete-map-scope',x)
add('72-24','incomplete map scope fails conservative even unchanged',incomplete)
def recv(snapshot,ids,states=None):
    return {'version':1,'snapshot':m['hash_obj'](snapshot),'processCount':len(ids),'ms':0,'results':[{'id':i,'state':(states or {}).get(i,'pass'),'exit':1 if (states or {}).get(i)=='fail' else 0,'subtests':{'one':(states or {}).get(i,'pass')}} for i in ids]}
x=mod(fixture);p=sel(base,x)
add('72-25','stale worker snapshot rejected before comparison',lambda:rejection(lambda:m['compare'](base,x,p,recv(base,S),recv(base,p['selected']),recv(x,S))))
add('72-26','missing selected suite receipt rejected',lambda:rejection(lambda:m['compare'](base,x,p,recv(base,S),recv(x,[]),recv(x,S))))
def missed():
    r=m['compare'](base,x,p,recv(base,S),recv(x,p['selected']),recv(x,S,{'graph':'fail'}))
    return r['missedImpactedTests']==['graph'] and not r['selectedVsFullEqual'],r
add('72-27','clean-run contradiction detects silently missed affected suite',missed)
cost=None
if args.real:
    # The runtime test verifies one real changed oracle and one unchanged
    # baseline, preserving the supplied historical fixture unchanged.
    with tempfile.TemporaryDirectory(prefix='qs-selector-') as tmp:
        scratch=P(tmp)/'candidate'
        # Only the five registered suites and their tracked offline tools are
        # needed. Never recursively clone a whole installed dependency tree.
        scratch.mkdir()
        for name in ('src','scripts','schemas'):
            shutil.copytree(root/name,scratch/name,ignore=shutil.ignore_patterns(
                '__pycache__','.git','.next','*.pyc','*.tsbuildinfo','node_modules'))
        for name in ('package.json','package-lock.json','tsconfig.json'):
            shutil.copyfile(root/name,scratch/name)
        for name in ('typescript','ajv','fast-deep-equal','fast-json-stable-stringify',
                     'json-schema-traverse','uri-js','punycode'):
            package=root/'node_modules'/name
            if package.is_dir():
                shutil.copytree(package,scratch/'node_modules'/name)
        # Explicit map scope includes every admitted scanner-owned file in
        # these directories (no external input folders or target traversal).
        pathset=set(paths)
        for dr in ('src','scripts','schemas'):
            for q in (scratch/dr).rglob('*'):
                if q.is_file() and not q.is_symlink():
                    rp=q.relative_to(scratch).as_posix()
                    if m['valid_path'](rp) and q.suffix not in ('.pyc','.tsbuildinfo'):pathset.add(rp)
        pathset.discard('scripts/unknown-support.py') # synthetic only
        pathset.update(['package.json','tsconfig.json'])
        b=m['snapshot'](scratch,sorted(pathset),'offline-focused-v1')
        old=m['run'](scratch,b,S,120)
        q=scratch/fixture;original=q.read_bytes();f=json.loads(original);f[0]['expected']['count']+=1;q.write_text(json.dumps(f))
        after=m['snapshot'](scratch,sorted(pathset),'offline-focused-v1')
        plan2=sel(b,after);affected=m['run'](scratch,after,plan2['selected'],120);full=m['run'](scratch,after,S,120)
        cost=m['compare'](b,after,plan2,old,affected,full)
        before_truth=next(r for r in old['results'] if r['id']=='python-truth')
        after_truth=next(r for r in affected['results'] if r['id']=='python-truth')
        cost['oldTruth']=before_truth['state'];cost['mutatedTruth']=after_truth['state']
        cost['originalPreserved']=(root/fixture).read_bytes()==original
        cost['beforeNamedStates']={r['id']:r['subtests'] for r in old['results']}
        cost['fullNamedStates']={r['id']:r['subtests'] for r in full['results']}
        cost['actualProof']=plan2['selected']==['python-truth'] and before_truth['state']=='pass' and after_truth['state']=='fail' and cost['selectedVsFullEqual'] and cost['originalPreserved']
        # Independent process check is not substituted for the 27 contract controls.
report={'version':1,'results':rows,'counts':{k:sum(r['state']==k for r in rows) for k in ('pass','fail')},'measuredCleanComparison':cost}
print(json.dumps(report,sort_keys=True,separators=(',',':')))
raise SystemExit(1 if any(r['state']=='fail' for r in rows) or args.real and not cost['actualProof'] else 0)
