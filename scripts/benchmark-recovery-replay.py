"""Offline recovery phase runner: label-free prediction then strict evaluation."""
import argparse,hashlib,json,pathlib,shutil,subprocess,sys,time,concurrent.futures
P=pathlib.Path
def run(argv,receipt):
    t=time.monotonic();r=subprocess.run(argv,capture_output=True,timeout=600)
    result={'exit':r.returncode,'elapsedMs':round((time.monotonic()-t)*1000,2),'stdoutSha256':hashlib.sha256(r.stdout).hexdigest(),'stderrSha256':hashlib.sha256(r.stderr).hexdigest()}
    receipt.write_text(json.dumps(result,sort_keys=True)+'\n')
    if r.returncode:
        print(r.stderr.decode('utf8','replace')[:1000],file=sys.stderr)
        raise RuntimeError('prediction failed')
def main():
    p=argparse.ArgumentParser(description=__doc__)
    for x in ('handoff','base','candidate','out'):p.add_argument('--'+x,type=P,required=True)
    p.add_argument('--workers',type=int,default=2,choices=[1,2]);p.add_argument('--python',default=sys.executable)
    p.add_argument('--reuse-baseline-receipts',type=P)
    a=p.parse_args();h,b,c,o=(getattr(a,x).resolve() for x in ('handoff','base','candidate','out'))
    assert b!=c and not any(o.is_relative_to(x) for x in (h,b,c))
    o.mkdir(parents=True,exist_ok=False)
    admitted=o/'admitted';admitted.mkdir()
    for name in ('expansion.json','split.json'):shutil.copy2(h/name,admitted/name)
    src=json.loads((admitted/'expansion.json').read_bytes())
    for f in src:
        for pth in [f['path'],f['license']]:
            p=P(pth);assert not p.is_absolute() and '..' not in p.parts
            origin=h/p;assert origin.is_file() and all(not (h.joinpath(*p.parts[:i])).is_symlink() for i in range(1,len(p.parts)+1))
            dest=admitted/p;dest.parent.mkdir(parents=True,exist_ok=True);shutil.copy2(origin,dest)
        assert hashlib.sha256((admitted/f['path']).read_bytes()).hexdigest()==f['sha256']
    def pair(phase,tree,split,mode):
        old=o/f'{phase}-old-{split}-{mode}.json';new=o/f'{phase}-new-{split}-{mode}.json'
        args=['--checkout',str(tree),'--manifest',str(admitted/'expansion.json'),'--fixtures',str(admitted),'--split-map',str(admitted/'split.json'),'--split',split,'--mode',mode,'--python',a.python]
        reg=['node','--disable-warning=MODULE_TYPELESS_PACKAGE_JSON','--import',(tree/'scripts/pq-test-register.mjs').as_uri()]
        if phase=='base' and a.reuse_baseline_receipts:
            # Already measured immutable baseline raw receipt; independent
            # final reviewer uses no reuse and predicts from a clean root.
            src=a.reuse_baseline_receipts/old.name;shutil.copy2(src,old)
        else:
            run(reg+[str(tree/'scripts/benchmark-v3-scan.mjs'),*args,'--output',str(old)],old.with_suffix('.run.json'))
        run(reg+[str(c/'scripts/benchmark-recovery-scan.mjs'),*args,'--output',str(new),'--legacy-receipt',str(old)],new.with_suffix('.run.json'))
        return (phase,split,mode)
    tasks=[(phase,tree,split,mode) for phase,tree in [('base',b),('final',c)] for split in ('repair','replication') for mode in ('project','isolated')]
    with concurrent.futures.ThreadPoolExecutor(max_workers=a.workers) as pool:
        pending=[pool.submit(pair,*t) for t in tasks]
        for f in concurrent.futures.as_completed(pending):print('sealed',*f.result(),flush=True)
    # No labels existed in the prediction fixture tree. Evaluator runs separately.
    print('prediction receipts sealed; ready for separate evaluation',flush=True)
if __name__=='__main__':main()
