"""One offline baseline command and one fresh dual replay command.
The baseline is a separately reconstructed pristine handoff scope. The candidate
may contain only new benchmark code. Existing scorer/scanner are unchanged.
"""
from pathlib import Path
import argparse,hashlib,json,os,subprocess,sys,time
HERE=Path(__file__).resolve().parent

def need(x,msg):
    if not x:raise ValueError(msg)
def call(cmd,out,expected=(0,),timeout=1800):
    st=time.monotonic()
    with out.with_suffix('.stdout').open('xb') as stdout,out.with_suffix('.stderr').open('xb') as stderr:
        p=subprocess.run(cmd,stdout=stdout,stderr=stderr,timeout=timeout,env={**os.environ,'GOPROXY':'off','GOSUMDB':'off','GOTOOLCHAIN':'local','npm_config_offline':'true','NEXT_TELEMETRY_DISABLED':'1'})
    r={'stage':out.name,'exit':p.returncode,'ms':round((time.monotonic()-st)*1000,2),'stdoutSha256':hashlib.sha256(out.with_suffix('.stdout').read_bytes()).hexdigest(),'stderrSha256':hashlib.sha256(out.with_suffix('.stderr').read_bytes()).hexdigest()}
    print(json.dumps(r,separators=(',',':')),flush=True);need(p.returncode in expected,'native stage failed: '+out.name);return r

def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('command',choices=['baseline','dual','intake']);
    for k in ('handoff','baseline','candidate','out'):p.add_argument('--'+k,type=Path,required=True)
    p.add_argument('--reference-replay',type=Path);p.add_argument('--review',type=Path);p.add_argument('--python',required=True);p.add_argument('--node',required=True);a=p.parse_args()
    h,b,c,o=(getattr(a,k).resolve() for k in ('handoff','baseline','candidate','out'))
    need(h.is_dir() and b.is_dir() and c.is_dir() and not o.exists() and all(not o.is_relative_to(x) and not x.is_relative_to(o) for x in (h,b,c)),'explicit disjoint output required')
    py=a.python;node=a.node;need(Path(py).is_absolute() and Path(node).is_absolute(),'absolute interpreter paths required')
    unavailable=[kind for kind,path in [('python',py),('node',node)] if not Path(path).is_file()]
    if unavailable:
        print(json.dumps({'status':'unavailable','missing':unavailable,'noNativeClaims':True},separators=(',',':')));return 2
    o.mkdir(mode=0o700,parents=True)
    baseline=[py,'-I','-B',str(HERE/'jsbench-baseline.py')];common=['--handoff',str(h),'--baseline',str(b),'--python',py,'--node',node];results=[]
    results.append(call(baseline+['verify',*common,'--tree',str(c),'--out',str(o/'scope')],o/'intake'))
    if a.command=='intake':return 0
    phase='base' if a.command=='baseline' else 'final';tree=b if phase=='base' else c
    results.append(call(baseline+['scan',*common,'--tree',str(tree),'--phase',phase,'--out',str(o/'scan')],o/'scan'))
    replay=o/'scan'/('v3-'+phase)
    results.append(call(baseline+['score',*common,'--tree',str(tree),'--phase',phase,'--replay',str(replay),'--out',str(o/'score')],o/'score'))
    results.append(call(baseline+['authority',*common,'--tree',str(tree),'--phase',phase,'--replay',str(replay),'--out',str(o/'authority')],o/'authority'))
    if phase=='final':
        need(a.reference_replay is not None and a.review is not None,'dual requires sealed baseline replay and source-first reviewer records')
        old=a.reference_replay.resolve(strict=True);review=a.review.resolve(strict=True)
        need(not o.is_relative_to(old) and not o.is_relative_to(review),'dual output overlaps reviewed inputs')
        results.append(call(baseline+['assemble',*common,'--tree',str(c),'--base-replay',str(old/'scan'/'v3-base'),'--final-replay',str(replay),'--out',str(o/'legacy')],o/'legacy'))
        for label,folder in [('base',old),('final',o)]:
            results.append(call([py,'-I','-B',str(HERE/'jsbench-dual.py'),'--handoff',str(h),'--score',str(folder/'score'),'--authority',str(folder/'authority'),'--review',str(review),'--phase',label,'--out',str(o/('dual-'+label))],o/('dual-'+label)))
        for name in ('detail-jsbench-contract-inputs.jsonl','detail-jsbench-contract-reports.jsonl','detail-jsbench-summary.jsonl','detail-jsbench-site-ledger.jsonl','detail-jsbench-prediction-ledger.jsonl'):
            need((o/'dual-base'/name).read_bytes()==(o/'dual-final'/name).read_bytes(),'revised view changed on identical observations')
        results.append(call([node,str(HERE/'test-jsbench-dual-schema.mjs'),str(o/'dual-final')],o/'schema'))
        # Actual frozen V2 measurement and pair comparison, not inferred counts.
        results.append(call([py,'-I','-B',str(c/'scripts/test-realaccuracy-replay.py'),'--reference',str(h/'reference'),'--baseline',str(b),'--candidate',str(c),'--baseline-receipt',str(old/'scan'/'v2-base'),'--candidate-receipt',str(o/'scan'/'v2-final'),'--output',str(o/'v2-compare')],o/'v2-compare'))
    (o/'commands.jsonl').write_text(''.join(json.dumps(r,separators=(',',':'))+'\n' for r in results),encoding='utf8');return 0
if __name__=='__main__':
    try:sys.exit(main())
    except (ValueError,OSError,subprocess.TimeoutExpired) as e:sys.exit('STOP '+str(e)[:160])
