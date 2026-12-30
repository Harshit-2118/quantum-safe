"""Distinct final-gate assertions against actual original runner receipts.
This reader does not replace installed tests or infer missing outcomes.
"""
import argparse,collections,hashlib,json,pathlib,re
P=pathlib.Path
p=argparse.ArgumentParser();p.add_argument('root');p.add_argument('before');p.add_argument('after');p.add_argument('--only',nargs='*');a=p.parse_args()
root,base,final=map(lambda s:P(s).resolve(),(a.root,a.before,a.after))
sel=set(a.only or [])
def read(path):return json.loads(path.read_bytes())
def progress(folder):return [json.loads(v) for v in (folder/'progress.jsonl').read_text().splitlines() if v]
def lane(folder,l):return [r for r in progress(folder) if r['lane']==l]
def strict(folder):return read(folder/'installed.json')['results']
def depth(folder):return read(folder/'depth/summary.json')
def counts(rs,key):return dict(collections.Counter(r[key] for r in rs))
def status_map(rs,key='id'):return {r[key]:(r.get('state'),r['exit']) for r in rs}
def exit_map(rs):return {r['suite']:r['exit'] for r in rs}
def by_id(rs,k):return next(r for r in rs if r['id']==k)
def state_counts(rs):
    return dict(collections.Counter(r['state'] for r in rs))
def test_gate(rs,expected):
    ids=[r['suite'] for r in rs];return len(ids)==len(expected)==len(set(ids)) and set(ids)==expected and all(type(r['exit']) is int for r in rs)
focused_plan={r['script'] for r in read(root/'scripts/jsproof-targeted-plan.json')}
security_plan={'upload','analyst','writer-core','integration','writer-permissions','web'}
def typecheck(folder):
    return by_id(strict(folder),'typecheck')
def diag(folder):
    log=(folder/'release-installed.log').read_text(errors='replace')
    section=re.split(r'(?m)^RUN\s+typecheck\s*$',log)[-1]
    lines=re.split(r'(?m)^(?:RUN|SKIP)\s+',section)[0].splitlines()
    ds=[]
    for line in lines:
        m=re.match(r'^(.+?)\(\d+,\d+\): (error TS\d+: .+)$',line)
        if m:ds.append(m.group(1)+': '+m.group(2))
        elif re.match(r'^error TS\d+:',line):ds.append(line)
    return len(ds),hashlib.sha256(json.dumps(sorted(ds),ensure_ascii=False,separators=(',',':')).encode()).hexdigest()
tests={}
def add(i,expected,fn):tests[i]=(expected,fn)
def res(ok,**obs):return ('pass' if ok else 'fail',obs)
def direct_type():
    x=typecheck(final);return ('pass' if x['state']=='pass' and x['exit']==0 else 'fail',{'state':x['state'],'exit':x['exit']})
add('40-11','original scoped TypeScript compile green',direct_type)
def negative_type():
    x=dict(typecheck(final));x['state']='pass';x['exit']=1
    valid=lambda y:y['state']=='pass' and y['exit']==0
    return res(not valid(x),mutantExit=1,mutantClaim='pass',rejected=True)
add('40-13','compiler report claiming success despite observed nonzero exit rejected',negative_type)
def missing_build():
    rows=[by_id(strict(final),k) for k in ('lint','webpack')];ok=all(x['state']=='skipped' and x['exit'] is None and x.get('reason')=='local dependency required' for x in rows)
    return res(ok,skipped=sum(x['state']=='skipped' for x in rows),required=len(rows),typecheckExit=typecheck(final)['exit'])
add('40-14','missing local build tools explicitly skip instead of claiming compile success',missing_build)
def inv_type():
    x=diag(base);y=diag(final);return res(x==y and x[0]>0,baselineDiagnostics=x[0],candidateDiagnostics=y[0],baselineMultisetSha=x[1],candidateMultisetSha=y[1],same=x==y)
add('40-15','compiler diagnostic multiset invariant after normalizing only positions',inv_type)
def direct_focused():
    rs=lane(final,'focused');ok=test_gate(rs,focused_plan) and all(r['exit']==0 for r in rs)
    return res(ok,suites=len(rs),exits=counts(rs,'exit'))
add('40-16','original focused suite all 33 commands green',direct_focused)
def neg_focused():
    rs=lane(final,'focused');assert test_gate(rs,focused_plan)
    mutant=rs[:-1];return res(not test_gate(mutant,focused_plan),original=len(rs),mutant=len(mutant),missingRejected=True)
add('40-18','receipt missing one pinned focused command is rejected',neg_focused)
def focused_unc():
    key='scripts/test-precision-python-coordinates.mjs'
    r=next(r for r in lane(final,'focused') if r['suite']==key)
    content=(final/'focused-test-precision-python-coordinates.mjs.log').read_text(errors='replace')
    missing=r['exit']!=0 and 'ERR_MODULE_NOT_FOUND' in content and 'tsx' in content
    return res(missing,exit=r['exit'],missingTsx=missing)
add('40-19','focused unavailable installed loader failure explicitly detected',focused_unc)
def focused_inv():
    x=lane(base,'focused');y=lane(final,'focused');ok=test_gate(x,focused_plan) and test_gate(y,focused_plan) and exit_map(x)==exit_map(y)
    return res(ok,baseline=counts(x,'exit'),candidate=counts(y,'exit'),sameExitMap=exit_map(x)==exit_map(y))
add('40-20','all actual focused suite exit states retained',focused_inv)
def security_direct():
    rs=lane(final,'security');ok=test_gate(rs,security_plan) and all(r['exit']==0 for r in rs);return res(ok,suites=len(rs),exits=counts(rs,'exit'))
add('40-21','original installed security suite all six commands green',security_direct)
def security_neg():
    rs=lane(final,'security');assert test_gate(rs,security_plan)
    mutant=rs[:-1]+[dict(rs[0])]
    return res(not test_gate(mutant,security_plan),sameCardinality=len(mutant)==len(rs),duplicateRejected=True)
add('40-23','security receipt duplicate child replacing another child rejected',security_neg)
def security_unc():
    rs=lane(final,'security');ob=[]
    for r in rs:
        s=(final/f"security-{r['suite']}.log").read_text(errors='replace');ob.append(r['exit']!=0 and 'ERR_MODULE_NOT_FOUND' in s and 'tsx' in s)
    return res(test_gate(rs,security_plan) and all(ob),total=len(rs),tsxMissing=sum(ob))
add('40-24','installed security child failures due missing loader distinguished from assertion results',security_unc)
def security_inv():
    x=lane(base,'security');y=lane(final,'security');ok=test_gate(x,security_plan) and test_gate(y,security_plan) and exit_map(x)==exit_map(y)
    return res(ok,baseline=counts(x,'exit'),candidate=counts(y,'exit'),sameExitMap=exit_map(x)==exit_map(y))
add('40-25','all actual security suite exit states retained',security_inv)
def valid_depth(d):
    rs=d['results'];return d['sameScopeBytes'] is True and len(rs)==31 and len({r['id'] for r in rs})==31 and d['counts']==state_counts(rs)
def depth_direct():
    d=depth(final);ok=valid_depth(d) and all(r['state']=='pass' and r['exit']==0 for r in d['results'])
    if ok:s='pass'
    elif valid_depth(d) and {'pass','skip'}>=set(d['counts']):s='partial'
    else:s='fail'
    return s,{'validReceipt':valid_depth(d),'counts':d['counts'],'exit':lane(final,'depth')[0]['exit']}
add('40-26','original depth suite fully green',depth_direct)
def depth_neg():
    d=depth(final);assert valid_depth(d);d['sameScopeBytes']=False
    return res(not valid_depth(d),changedScopeReceiptRejected=True,checks=len(d['results']))
add('40-28','depth report with changed source scope cannot be accepted',depth_neg)
def depth_unc():
    d=depth(final);skips=[r for r in d['results'] if r['state']=='skip']
    censored=[r for r in d['results'] if r.get('summary',{}).get('unusable')=='not-json' and not r.get('receiptBytes') and r['exit']!=0]
    # A zero-byte or unusable actual receipt must not be counted as a pass
    # merely because the parent process completed. A real failed child is
    # retained as fail, not converted into a skip.
    ok=valid_depth(d) and bool(skips or censored) and all(r['exit'] in (0,2) and r.get('receiptSha256') for r in skips) and all(r['state']!='pass' and r.get('receiptSha256')==hashlib.sha256(b'').hexdigest() for r in censored)
    return res(ok,skipCount=len(skips),skipExits=[r['exit'] for r in skips],skipIds=[r['id'] for r in skips],censoredCount=len(censored),censoredStates=[r['state'] for r in censored],censoredExits=[r['exit'] for r in censored])
add('40-29','unavailable or zero-byte depth receipt retained truthfully as nonpass',depth_unc)
def depth_inv():
    x=depth(base);y=depth(final);ok=valid_depth(x) and valid_depth(y) and status_map(x['results'])==status_map(y['results'])
    return res(ok,baseline=x['counts'],candidate=y['counts'],sameExitMap=status_map(x['results'])==status_map(y['results']))
add('40-30','depth gate statuses and exits invariant on original commands',depth_inv)
def valid_strict(rs):
    ids=[r['id'] for r in rs]
    return len(ids)==len(set(ids)) and len(ids)>100 and all(r['state'] in ('pass','fail','skipped','historical-disagreement') for r in rs)
def strict_direct():
    rs=strict(final);ok=valid_strict(rs) and all(r['state']=='pass' for r in rs) and lane(final,'release')[0]['exit']==0
    return res(ok,counts=state_counts(rs),exit=lane(final,'release')[0]['exit'])
add('40-31','original strict installed release all gates green',strict_direct)
def strict_neg():
    rs=strict(final);assert valid_strict(rs)
    # A falsely claimed all-pass summary cannot agree with actual child states.
    mutant={'pass':len(rs)}
    return res(mutant!=state_counts(rs),contradictionRejected=True,gateCount=len(rs),actualCounts=state_counts(rs))
add('40-33','false-green strict aggregate contradicting actual child states rejected',strict_neg)
def strict_unc():
    rs=strict(final);skips=[r for r in rs if r['state']=='skipped'];by={r['id']:r for r in rs}
    # Three original summary rows share a measured workflow. Resolve their
    # reason only through the actual linked nonpass receipt, not a guess.
    def justified(r):
        if r.get('reason'):return True
        origin=by.get(r.get('sharedExecution'))
        return bool(origin and origin['state']=='skipped' and origin['exit']==r['exit'] and origin.get('reason'))
    ok=valid_strict(rs) and bool(skips) and all(justified(r) and (r['exit'] in (None,0,2) or r['exit']==1 and r['id']=='combined-development' and 'historical RWT11 exit 1 retained' in r.get('reason','')) for r in skips) and all(not(r['state']=='pass' and r.get('reason')=='local dependency required') for r in rs)
    return res(ok,explicitSkips=sum(bool(r.get('reason')) for r in skips),linkedSkips=sum(not r.get('reason') and justified(r) for r in skips),totalSkips=len(skips),allReasonsResolved=all(justified(r) for r in skips))
add('40-34','strict unavailability has reason and no installed-green promotion',strict_unc)
def strict_inv():
    x=strict(base);y=strict(final)
    return res(valid_strict(x) and valid_strict(y) and status_map(x)==status_map(y),baseline=state_counts(x),candidate=state_counts(y),sameExitMap=status_map(x)==status_map(y))
add('40-35','strict original status and exit map invariant',strict_inv)
if sel-set(tests):raise SystemExit('unknown ids')
failed=False
for id,(expected,fn) in tests.items():
    if sel and id not in sel:continue
    try:state,obs=fn()
    except Exception as e:state,obs='fail',{'error':type(e).__name__}
    print(json.dumps({'id':id,'expected':expected,'state':state,'observed':obs},sort_keys=True))
    failed|=state!='pass'
raise SystemExit(int(failed))
