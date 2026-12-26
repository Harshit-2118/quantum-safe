"""Label-free V3 extraction replay using frozen Precision projection on both sides.

Requires a verified input and pristine, parser-kit-equipped baseline.
Write only to a new sibling output. No target imports/execution or network.
"""
import argparse, hashlib, json, pathlib, shutil, subprocess, sys, time, os
P=pathlib.Path
PROTECTED=('benchmark-v3-scan.mjs','benchmark-recovery-scan.mjs','benchmark-precision-project.mjs','benchmark-v3-score.py','benchmark-recovery-evaluate.py','benchmark-recovery-v2.py','test-realaccuracy-replay.py','precision-product-replay.mjs')
def sha(p): return hashlib.sha256(p.read_bytes()).hexdigest()
def run(cmd, out):
    t=time.monotonic()
    try:
        proc=subprocess.run(cmd,capture_output=True,timeout=600)
    except subprocess.TimeoutExpired:
        out.write_text(json.dumps({'exit':None,'timedOut':True,'elapsedMs':round((time.monotonic()-t)*1000,2)})+'\n')
        raise
    out.write_text(json.dumps({'exit':proc.returncode,'elapsedMs':round((time.monotonic()-t)*1000,2),'stdoutSha256':hashlib.sha256(proc.stdout).hexdigest(),'stderrSha256':hashlib.sha256(proc.stderr).hexdigest()},sort_keys=True)+'\n')
    if proc.returncode:
        sys.stderr.write(proc.stderr.decode('utf8','replace')[:500]);raise RuntimeError('prediction command failed')
def main():
    p=argparse.ArgumentParser(description=__doc__)
    for name in ('handoff','base','tree','out'): p.add_argument('--'+name,required=True,type=P)
    p.add_argument('--phase',choices=['base','final'],required=True)
    p.add_argument('--python',default=sys.executable)
    p.add_argument('--mode',choices=['all','isolated','project'],default='all')
    p.add_argument('--split',choices=['all','repair','replication'],default='all')
    a=p.parse_args();h,b,t,o=[getattr(a,k).resolve() for k in ('handoff','base','tree','out')]
    assert not any(o.is_relative_to(x) for x in (h,b,t))
    assert all(sha(b/'scripts'/s)==sha(t/'scripts'/s) for s in PROTECTED), 'frozen script bytes changed'
    assert P(a.python).is_absolute()
    o.mkdir(parents=True,exist_ok=False);admitted=o/'admitted';admitted.mkdir()
    for n in ('expansion.json','split.json'): shutil.copyfile(h/n,admitted/n)
    for f in json.loads((admitted/'expansion.json').read_bytes()):
        for n in (f['path'],f['license']):
            rel=P(n);assert not rel.is_absolute() and '..' not in rel.parts and rel.parts[0]=='expansion'
            assert all(not h.joinpath(*rel.parts[:i]).is_symlink() for i in range(1,len(rel.parts)+1))
            dst=admitted/rel;dst.parent.mkdir(parents=True,exist_ok=True);shutil.copyfile(h/rel,dst)
        assert sha(admitted/f['path'])==f['sha256']
    modes=('project','isolated') if a.mode=='all' else (a.mode,)
    splits=('repair','replication') if a.split=='all' else (a.split,)
    for mode in modes:
        for split in splits:
            suffix=f'{a.phase}-{split}-{mode}'
            legacy=o/f'legacy-{suffix}.json';unprojected=o/f'recovery-{suffix}.json';projected=o/f'{suffix}.json'
            args=['--checkout',str(t),'--manifest',str(admitted/'expansion.json'),'--fixtures',str(admitted),'--split-map',str(admitted/'split.json'),'--split',split,'--mode',mode,'--python',a.python]
            reg=['node','--disable-warning=MODULE_TYPELESS_PACKAGE_JSON','--import',(t/'scripts/pq-test-register.mjs').as_uri()]
            run(reg+[str(b/'scripts/benchmark-v3-scan.mjs'),*args,'--output',str(legacy)],legacy.with_suffix('.run.json'))
            run(reg+[str(b/'scripts/benchmark-recovery-scan.mjs'),*args,'--legacy-receipt',str(legacy),'--output',str(unprojected)],unprojected.with_suffix('.run.json'))
            run(['node',str(b/'scripts/benchmark-precision-project.mjs'),str(unprojected),str(projected)],projected.with_suffix('.run.json'))
            print('sealed',a.phase,split,mode,sha(projected),flush=True)
        raw=o/f'raw-{a.phase}-{mode}.jsonl'
        run(['node',str(b/'scripts/precision-product-replay.mjs'),'--tree',str(t),'--input',str(admitted),'--python',a.python,'--mode',mode,'--output',str(raw)],raw.with_suffix('.run.json'))
        print('sealed-raw',a.phase,mode,sha(raw),flush=True)
    receipt={'phase':a.phase,'protected':{s:sha(b/'scripts'/s) for s in PROTECTED},'manifestSha256':sha(admitted/'expansion.json'),'splitSha256':sha(admitted/'split.json'),'outputs':{p.name:sha(p) for p in sorted(o.iterdir()) if p.is_file()}}
    (o/'seal.json').write_text(json.dumps(receipt,sort_keys=True)+'\n')
if __name__=='__main__':main()
