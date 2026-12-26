"""Run both scanner revisions with both projection revisions; labels never read here."""
import argparse,hashlib,json,pathlib,shutil,subprocess,sys,time,concurrent.futures
P=pathlib.Path
def run(args,receipt):
 t=time.monotonic()
 r=subprocess.run(args,capture_output=True,timeout=600)
 receipt.write_text(json.dumps(dict(exit=r.returncode,elapsedMs=round((time.monotonic()-t)*1000,2),stdoutSha256=hashlib.sha256(r.stdout).hexdigest(),stderrSha256=hashlib.sha256(r.stderr).hexdigest()),sort_keys=True)+'\n')
 if r.returncode:raise RuntimeError(f"prediction failed exit {r.returncode}: "+r.stderr.decode('utf8','replace')[:250])
def main():
 p=argparse.ArgumentParser(description=__doc__)
 for x in ('handoff','base','candidate','out'):p.add_argument('--'+x,type=P,required=True)
 p.add_argument('--workers',type=int,default=2,choices=[1,2]);p.add_argument('--python',default=sys.executable)
 p.add_argument('--reuse-baseline-receipts',type=P)
 a=p.parse_args();h,b,c,o=(getattr(a,x).resolve() for x in ('handoff','base','candidate','out'))
 assert b!=c and not any(o.is_relative_to(x) for x in (h,b,c))
 o.mkdir(parents=True,exist_ok=False);admitted=o/'admitted';admitted.mkdir()
 for name in ('expansion.json','split.json'):shutil.copyfile(h/name,admitted/name)
 for f in json.loads((admitted/'expansion.json').read_bytes()):
  for n in (f['path'],f['license']):
   rel=P(n);assert not rel.is_absolute() and '..' not in rel.parts
   assert all(not (h.joinpath(*rel.parts[:i])).is_symlink() for i in range(1,len(rel.parts)+1))
   dst=admitted/rel;dst.parent.mkdir(parents=True,exist_ok=True);shutil.copyfile(h/rel,dst)
  assert hashlib.sha256((admitted/f['path']).read_bytes()).hexdigest()==f['sha256']
 def pair(phase,tree,split,mode):
  legacy=o/f'legacy-{phase}-{split}-{mode}.json'
  old=o/f'{phase}-old-{split}-{mode}.json';new=o/f'{phase}-new-{split}-{mode}.json'
  args=['--checkout',str(tree),'--manifest',str(admitted/'expansion.json'),'--fixtures',str(admitted),'--split-map',str(admitted/'split.json'),'--split',split,'--mode',mode,'--python',a.python]
  reg=['node','--disable-warning=MODULE_TYPELESS_PACKAGE_JSON','--import',(tree/'scripts/pq-test-register.mjs').as_uri()]
  if phase=='base' and a.reuse_baseline_receipts:
   # Independently run baseline once; clean replay must omit reuse.
   for f in (legacy,old):shutil.copyfile(a.reuse_baseline_receipts/f.name,f)
  else:
   run(reg+[str(tree/'scripts/benchmark-v3-scan.mjs'),*args,'--output',str(legacy)],legacy.with_suffix('.run.json'))
   run(reg+[str(tree/'scripts/benchmark-recovery-scan.mjs'),*args,'--legacy-receipt',str(legacy),'--output',str(old)],old.with_suffix('.run.json'))
  # New projection transforms the exact same old-projection receipt.
  run(['node',str(c/'scripts/benchmark-precision-project.mjs'),str(old),str(new)],new.with_suffix('.run.json'))
  return phase,split,mode
 tasks=[(phase,tree,split,mode) for phase,tree in [('base',b),('final',c)] for split in ('repair','replication') for mode in ('project','isolated')]
 with concurrent.futures.ThreadPoolExecutor(max_workers=a.workers) as pool:
  for f in concurrent.futures.as_completed([pool.submit(pair,*t) for t in tasks]):print('sealed',*f.result(),flush=True)
 print('label-free exact receipts sealed',flush=True)
if __name__=='__main__':main()
