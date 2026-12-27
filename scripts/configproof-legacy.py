"""Reproduce unchanged V2/V3 and JSBench from the supplied ConfigProof handoff.

The historical runner expects its earlier 1025-file ancestor manifest and a
different directory layout. Verify the actual supplied handoff, derive the
hash-pinned subset as a *new* compatibility manifest, and call the unchanged
legacy scorer. JSBench's obsolete top-level archive gate is explicitly
replaced at runtime by the verified current handoff gate (not a fake previous
checksum list); its adapter body, review pins, proof checks and matcher stay
byte-for-byte unchanged. No target code execution or network.
"""
from pathlib import Path
from collections import Counter
import argparse, hashlib, json, os, runpy, shutil, subprocess, sys, time
PIN='dab7a58596bf1ea9139d76b537a7cdc4dd3d7ec8469d7ef7f8d7f23acdc3aabf'
CURRENT='e70b6442a80838b395413fb6479d35e4551a649e60f839e21ff11598474ec852'
ANCESTOR='f15f42adc50873ec9a948c49392a2baa09d1e41e6dc6ea94150ec4e0d8c2750c'
OLD_BASELINE='68fdadcd368f664ae679d4b62c76ba345c4253a09e473c17983ccc02f126b627'
OLD_DUAL='497db6fde2629bb03b113867f2d45c4729ac1673edcf4e08d330f8cda830f4b4'
# Only pre-existing path permitted to differ for explicit new CLI integration.
CLI_EDIT_PATHS={'scripts/recovery-inventory.mjs'}
MODES=('project','isolated')
def need(v,msg):
    if not v:raise ValueError(msg)
def sha(b):return hashlib.sha256(b).hexdigest()
def fsha(p):return sha(p.read_bytes())
def canon(v):return json.dumps(v,sort_keys=True,ensure_ascii=False,separators=(',',':'),allow_nan=False).encode('utf8')
def unique(pairs):
    d={}
    for k,v in pairs:
        need(k not in d,'duplicate JSON key')
        d[k]=v
    return d
def load(b):return json.loads(b,object_pairs_hook=unique,parse_constant=lambda _:(_ for _ in ()).throw(ValueError('nonfinite JSON')))
def read(p):return load(p.read_bytes())
def rows(p):return [load(l) for l in p.read_bytes().splitlines() if l.strip()]
def jsonl(p,rs):
    with p.open('xb') as f:
        for r in rs:f.write(canon(r)+b'\n')
def safe(root,n):
    q=Path(n)
    need(not q.is_absolute() and q.as_posix()==n and '\\' not in n and ':' not in n and all(k not in ('.','..') for k in q.parts),'invalid relative file')
    p=root
    for k in q.parts:
        p=p/k;need(not p.is_symlink(),'linked input')
    need(p.is_file() and p.resolve()==p,'not a regular scoped file')
    return p
def verify_current(h,b,t):
    need(fsha(h/'SHA256SUMS')==PIN,'wrong current handoff pin')
    tool=runpy.run_path(str(h/'tools/xxl.py'));tool['verify']()
    base=read(h/'base.json')['files'];need(len(base)==1063 and sha(canon(base))==CURRENT,'unexpected current baseline')
    need(all(fsha(safe(b,n))==d for n,d in base.items()),'pristine base drift')
    diff=[n for n,d in base.items() if fsha(safe(t,n))!=d]
    need(set(diff)<=CLI_EDIT_PATHS,'legacy source changed outside explicit new CLI switch')
    old={n:d for n,d in base.items() if 'jsbench' not in n.lower()}
    need(len(old)==1025 and sha(canon(old))==ANCESTOR,'historical subset cannot be reconstructed')
    return base,old,diff
def compatibility(h,b,t,o):
    base,old,diff=verify_current(h,b,t)
    legacy=runpy.run_path(str(b/'scripts/jsbench-baseline.py'))
    need(fsha(b/'scripts/jsbench-baseline.py')==OLD_BASELINE and fsha(b/'scripts/jsbench-dual.py')==OLD_DUAL,'legacy entrypoint changed')
    o.mkdir()
    # Data-only compatibility view. No synthetic historical SHA256SUMS.
    names=set(legacy['IMMUTABLE'])|{'history/detail-v3-agreement.jsonl','history/detail-v3-transforms.jsonl','prior/detail-jsproof-authority-native-proof.jsonl'}
    for f in read(h/'expansion.json'):names.update((f['path'],f['license']))
    member={}
    for n in sorted(names):
        src=('jsproof-history/'+n.removeprefix('prior/')) if n.startswith('prior/') else n
        data=safe(h,src).read_bytes()
        p=o/n;p.parent.mkdir(parents=True,exist_ok=True);p.write_bytes(data)
        member[n]={'currentMember':src,'sha256':sha(data)}
    (o/'base.json').write_bytes(canon({'commit':'derived-ancestor-'+ANCESTOR,'files':old})+b'\n')
    _,_,scope,_=legacy['verify_baseline'](o,b)
    report={'currentPin':PIN,'currentTree':CURRENT,'currentFiles':len(base),'derivedAncestor':ANCESTOR,'ancestorFiles':len(old),'ancestorManifestSha256':fsha(o/'base.json'),'memberCount':len(member),'members':member,'changedPreexistingPaths':diff,'historicalChecksumList':'not-supplied-not-reconstructed','verifiedCurrentHandoff':True,'licenseGroups':len({f['repo'] for f in scope}),'files':len(scope)}
    return legacy,report

def subprocess_receipt(cmd,base,name,timeout=1800):
    st=time.monotonic()
    with (base/(name+'.stdout')).open('xb') as stdout,(base/(name+'.stderr')).open('xb') as stderr:
        p=subprocess.run(cmd,stdout=stdout,stderr=stderr,timeout=timeout,env={**os.environ,'GOPROXY':'off','GOSUMDB':'off','GOTOOLCHAIN':'local','npm_config_offline':'true','NEXT_TELEMETRY_DISABLED':'1'})
    r={'stage':name,'exit':p.returncode,'ms':round((time.monotonic()-st)*1000,2),'stdoutSha256':fsha(base/(name+'.stdout')),'stderrSha256':fsha(base/(name+'.stderr'))}
    print(json.dumps(r,separators=(',',':')),flush=True)
    need(p.returncode==0,'legacy native stage failed: '+name);return r

def replay_dual(h,b,view,score,authority,out,phase,pin_report):
    # Explicitly adapt only archive intake: the historical checksum list was
    # pinned for a different handoff and is not part of this handoff.
    import inspect
    mod=runpy.run_path(str(b/'scripts/jsbench-dual.py'))
    g=mod['run'].__globals__;src=inspect.getsource(mod['run'])
    old="need(file_sha(h/'SHA256SUMS')==PINNED_INPUT,'wrong immutable handoff checksum list'); handoff_tool=runpy.run_path(str(h/'tools/xxl.py'));handoff_tool['verify']()"
    new="need(verified_current_handoff(h),'wrong verified compatibility view')"
    need(src.count(old)==1,'incompatible historical archive guard')
    def current(v):
        return v==view.resolve() and pin_report['currentPin']==PIN and pin_report['verifiedCurrentHandoff'] and all(fsha(safe(v,n))==x['sha256'] for n,x in pin_report['members'].items())
    g['verified_current_handoff']=current
    adapted=src.replace(old,new)
    exec(compile(adapted,'<configproof-current-handoff-gate>','exec'),g)
    g['run'](view,score,authority,h/'prior',out,phase)
    return {'originalAdapterSha256':OLD_DUAL,'originalRunSha256':sha(src.encode()),'adaptedRunSha256':sha(adapted.encode()),'adaptedArchiveGuardOnly':True,'legacySourceFilesEdited':False}

def stage(h,b,t,o,phase,py,node,reuse_scan=None):
    need(not o.exists(),'fresh output required')
    o.mkdir(parents=True);st=time.monotonic()
    legacy,vr=compatibility(h,b,t,o/'view');jsonl(o/'scope.jsonl',[vr]);rs=[]
    if reuse_scan:
        # Caller reuses a single fresh native replay from this assignment, never
        # historic evidence. The existing verified replay seal is still checked.
        scan=reuse_scan.resolve(strict=True)
    else:
        scan=o/'scan';scan.mkdir()
        rs.append(subprocess_receipt([py,'-I','-B',str(b/'scripts/jsproof-replay.py'),'--handoff',str(h),'--base',str(b),'--tree',str(t),'--phase',phase,'--out',str(scan/('v3-'+phase)),'--python',py],o,'v3'))
        rs.append(subprocess_receipt([py,'-I','-B',str(t/'scripts/test-realaccuracy-replay.py'),'--reference',str(h/'reference'),'--candidate',str(t),'--output',str(scan/('v2-'+phase)),'--scan-only'],o,'v2'))
    v3=scan/('v3-'+phase)
    seal=legacy['verify_replay'](o/'view',b,v3,phase)
    jsonl(o/'native-seal.jsonl',[seal])
    d=legacy['score_replay'](o/'view',b,v3,phase)
    ddir=o/'score';ddir.mkdir()
    for name in ('summary','raw','projected','pairs','files','scope','newjs','unmatched','cost','seals','typescript','suppression'):legacy['jl'](ddir/f'{name}.jsonl',d[name])
    ar,runs=legacy['authority'](o/'view',b,t,v3,phase,py,node)
    adir=o/'authority';adir.mkdir();legacy['jl'](adir/'proofs.jsonl',ar);legacy['jl'](adir/'runs.jsonl',runs)
    receipt=replay_dual(h,b,o/'view',ddir,adir,o/'dual',phase,vr)
    rs.append(subprocess_receipt([node,str(b/'scripts/test-jsbench-dual-schema.mjs'),str(o/'dual')],o,'dual-schema'))
    checks={**d['tests']}
    for n in ('detail-jsbench-contract-inputs','detail-jsbench-contract-reports','detail-jsbench-site-ledger','detail-jsbench-prediction-ledger'):
        need((o/'dual'/(n+'.jsonl')).read_bytes()==(h/'prior'/(n+'.jsonl')).read_bytes(),'historical diagnostic identity drift: '+n);checks['prior-byte-exact-'+n]='pass'
    # Summary includes no phase field. All legacy matches and unsupported
    # configuration/caller endpoints remain independently recomputed.
    need((o/'dual'/'detail-jsbench-summary.jsonl').read_bytes()==(h/'prior'/'detail-jsbench-summary.jsonl').read_bytes(),'historical diagnostic counts drift');checks['prior-byte-exact-summary']='pass'
    # Historical virtual authority IDs may vary with disposable root. Verify
    # entire sealed redacted semantics using original adapter; ignore only
    # projection-specific ID and phase in this additional direct comparison.
    def ak(x):return (x['mode'],x['file'], x['nativeId'])
    old={ak(x):{k:v for k,v in x.items() if k not in ('phase','cliId')} for x in rows(h/'prior/detail-jsbench-authority-proofs.jsonl')}
    now={ak(x):{k:v for k,v in x.items() if k not in ('phase','cliId')} for x in ar}
    need(len(old)==len(now)==484 and old==now,'prior static authority proof changed');checks['all-484-prior-static-authority-proofs']='pass'
    quals=Counter((a['mode'],a['proof']['qualification']) for a in ar)
    summary={'phase':phase,'tests':checks,'authorityRows':len(ar),'authorityQualifications':[dict(mode=m,qualification=q,count=n) for (m,q),n in sorted(quals.items())],'authorityRuns':len(runs),'semanticParity':True,'receipt':receipt,'scanRootKind':'fresh-assignment-reuse' if reuse_scan else 'fresh-this-command','ms':round((time.monotonic()-st)*1000,2),'nativeCommands':rs}
    jsonl(o/'summary.jsonl',[summary])
    # Keep a portable scan-pointer for the local assembly command. It is not
    # sent as evidence; it only references the live disjoint scratch folder.
    (o/'scan-path.local').write_text(str(scan),encoding='utf8')
    print(json.dumps(summary,separators=(',',':')),flush=True)

def assemble(h,b,t,base,final,o,py):
    need(not o.exists(),'fresh output required');o.mkdir()
    v,vr=compatibility(h,b,t,o/'view')
    br=Path((base/'scan-path.local').read_text());fr=Path((final/'scan-path.local').read_text())
    tests=v['export'](o/'view',b,br/'v3-base',fr/'v3-final',o/'evidence')
    r=subprocess_receipt([py,'-I','-B',str(t/'scripts/test-realaccuracy-replay.py'),'--reference',str(h/'reference'),'--baseline',str(b),'--candidate',str(t),'--baseline-receipt',str(br/'v2-base'),'--candidate-receipt',str(fr/'v2-final'),'--output',str(o/'v2-compare')],o,'v2-compare')
    summary=read(o/'v2-compare'/'controls.json');need(all(x=='pass' for x in summary.values()),'V2 control fail')
    pairs=o/'v2-compare'/'evidence'/'detail-v2.jsonl'
    need(pairs.read_bytes()==(h/'prior'/'detail-v2.jsonl').read_bytes(),'V2 exact pairing identities drift')
    checks={**tests,**{'V2-'+k:x for k,x in summary.items()},'V2-byte-exact-758-pair-identities':'pass'}
    for n in ('detail-jsbench-contract-inputs','detail-jsbench-contract-reports','detail-jsbench-summary','detail-jsbench-site-ledger','detail-jsbench-prediction-ledger'):
        need((base/'dual'/(n+'.jsonl')).read_bytes()==(final/'dual'/(n+'.jsonl')).read_bytes(),'legacy diagnostic base-final mismatch');checks['legacy-dual-base-final-'+n]='pass'
    v2=read(o/'v2-compare.stdout')
    jsonl(o/'summary.jsonl',[{'tests':checks,'v2':v2,'command':r,'scope':{'currentTree':CURRENT,'derivedAncestor':ANCESTOR,'modifiedPaths':vr['changedPreexistingPaths']}}])
    print(json.dumps({'tests':checks,'v2':v2},separators=(',',':')))
def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('command',choices=('stage','assemble'))
    for k in ('handoff','baseline','candidate','out','reuse-scan','base-replay','final-replay'):p.add_argument('--'+k,type=Path)
    p.add_argument('--phase',choices=('base','final'));p.add_argument('--python',required=True);p.add_argument('--node',required=True)
    a=p.parse_args();h,b,t,o=map(lambda p:p.resolve(),(a.handoff,a.baseline,a.candidate,a.out))
    need(all(not o.is_relative_to(x) and not x.is_relative_to(o) for x in (h,b,t)),'disjoint scratch output required')
    need(Path(a.python).is_absolute() and Path(a.node).is_absolute(),'absolute interpreters required')
    if any(not Path(x).is_file() for x in (a.python,a.node)):
        print('{"status":"unavailable","reason":"missing-native-interpreter"}');return 2
    os.environ.update(GOPROXY='off',GOSUMDB='off',GOTOOLCHAIN='local',npm_config_offline='true',NEXT_TELEMETRY_DISABLED='1',PATH=str(Path(a.node).parent)+os.pathsep+os.getenv('PATH',''))
    if a.command=='stage':stage(h,b,t,o,a.phase,a.python,a.node,a.reuse_scan)
    else:assemble(h,b,t,a.base_replay.resolve(),a.final_replay.resolve(),o,a.python)
    return 0
if __name__=='__main__':sys.exit(main())
