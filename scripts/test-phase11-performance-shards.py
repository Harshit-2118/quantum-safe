#!/usr/bin/env python3
"""Run original same-work benchmark groups serially, preserving every attempt."""
import argparse,hashlib,json,pathlib,subprocess,sys
P=pathlib.Path
LABELS=['small-module','small-ts','large-module','wide-graph','deep-graph','deep-refusal','barrel-hub','alias-fanout','duplicate-subtree','js-ts-mix','mixed-python','javascript-129','typescript-129','javascript-1000','typescript-1000']
def sha(path):return hashlib.sha256(path.read_bytes()).hexdigest()
def read(path):return [json.loads(x) for x in path.read_text().splitlines() if x]
def dump(path,v):
 with path.open('x') as f:json.dump(v,f,separators=(',',':'),sort_keys=True);f.write('\n')
def main():
 p=argparse.ArgumentParser();p.add_argument('--baseline',type=P,required=True);p.add_argument('--candidate',type=P,required=True);p.add_argument('--base-tree',required=True);p.add_argument('--tree',required=True);p.add_argument('--out',type=P,required=True);p.add_argument('--resume',action='store_true');a=p.parse_args()
 baseline,candidate,out=[v.resolve() for v in (a.baseline,a.candidate,a.out)]
 assert out!=baseline and out!=candidate and not any(r in out.parents for r in (baseline,candidate))
 if a.resume:assert out.is_dir()
 else:out.mkdir()
 runner=candidate/'scripts/test-phase9-performance.py';recount=candidate/'scripts/test-phase9-performance-receipt.py'
 cfg={'baseTree':a.base_tree,'tree':a.tree,'runnerSha256':sha(runner),'recountSha256':sha(recount),'labels':LABELS}
 manifest=out/'manifest.json'
 if a.resume:assert json.loads(manifest.read_text())==cfg
 else:dump(manifest,cfg)
 shards=[]
 for i,label in enumerate(LABELS):
  d=out/label;d.mkdir(exist_ok=True)
  attempts=sorted(d.glob('attempt-*.jsonl'))
  completed=[(x,x.with_suffix('.done.json')) for x in attempts if x.with_suffix('.done.json').is_file()]
  # A fully written attempt may have exit 1 because performance or controls
  # failed; that is an outcome, never a reason to replace the measurement.
  if not completed:
   allocated=[int(x.name.split('.')[0].split('-')[1]) for x in d.glob('attempt-*')]
   name=f'attempt-{max(allocated,default=0)+1:03d}'
   path=d/(name+'.jsonl');terminal=d/(name+'.terminal.json')
   cmd=[sys.executable,'-I','-B',str(runner),'--baseline',str(baseline),'--candidate',str(candidate),'--out',str(path),'--mode','final','--tree',a.tree,'--base-tree',a.base_tree,'--label',label]+(['--controls'] if i==len(LABELS)-1 else [])
   try:q=subprocess.run(cmd,cwd=candidate,capture_output=True,timeout=1800)
   except subprocess.TimeoutExpired as exc:
    dump(terminal,{'exit':None,'timeoutSeconds':1800,'stdoutSha256':hashlib.sha256(exc.stdout or b'').hexdigest(),'stderrSha256':hashlib.sha256(exc.stderr or b'').hexdigest(),'stdoutBytes':len(exc.stdout or b''),'stderrBytes':len(exc.stderr or b'')});return 2
   dump(terminal,{'exit':q.returncode,'stdoutSha256':hashlib.sha256(q.stdout).hexdigest(),'stderrSha256':hashlib.sha256(q.stderr).hexdigest(),'stdoutBytes':len(q.stdout),'stderrBytes':len(q.stderr)})
   rows=read(path) if path.is_file() else []
   if not rows or not any(r.get('id')==label+'-decision' for r in rows) or not any(r.get('id')==label+'-inventory-transfer' for r in rows) or (i==len(LABELS)-1 and sum(r.get('kind')=='assertion' for r in rows)!=10):
    print(json.dumps({'label':label,'retainedAttemptIncomplete':True,'exit':q.returncode}),flush=True);return 2
   done=path.with_suffix('.done.json');dump(done,{'exit':q.returncode,'receiptSha256':sha(path)})
   completed=[(path,done)]
  assert len(completed)==1
  path,done=completed[0];receipt=json.loads(done.read_text());assert sha(path)==receipt['receiptSha256']
  shards.append(path)
  print(json.dumps({'label':label,'completed':True,'exit':receipt['exit']}),flush=True)
 combined=out/'detail-performance.jsonl'
 allrows=[read(path) for path in shards]
 assert all(r[0]==allrows[0][0] for r in allrows)
 assert allrows[0][0]['tree']==a.tree and allrows[0][0]['baselineTree']==a.base_tree
 rows=[allrows[0][0]]+[row for group in allrows for row in group[1:]]
 assert len({r['id'] for r in rows})==len(rows)
 if combined.exists():assert read(combined)==rows
 else:
  with combined.open('x') as h:
   for r in rows:h.write(json.dumps(r,separators=(',',':'),sort_keys=True)+'\n')
 interrupted=[]
 for label,path in zip(LABELS,shards):
  for abandoned in sorted((out/label).glob('attempt-*.jsonl')):
   if abandoned==path:continue
   for raw in abandoned.read_text().splitlines():
    try:row=json.loads(raw)
    except json.JSONDecodeError:row={'truncatedLineSha256':hashlib.sha256(raw.encode()).hexdigest(),'truncatedBytes':len(raw.encode())}
    interrupted.append({'label':label,'attempt':abandoned.name,'disposition':'retained-interrupted-attempt','row':row})
 if interrupted:
  file=out/'detail-performance-interrupted.jsonl'
  if file.exists():assert read(file)==interrupted
  else:
   with file.open('x') as h:
    for r in interrupted:h.write(json.dumps(r,separators=(',',':'),sort_keys=True)+'\n')
 q=subprocess.run([sys.executable,'-I','-B',str(recount),str(combined),a.tree],cwd=candidate,capture_output=True,timeout=90)
 result=out/'recount.json'
 if result.exists():assert json.loads(result.read_text())==json.loads(q.stdout)
 else:dump(result,json.loads(q.stdout))
 print(json.dumps({'recountExit':q.returncode,'combinedSha256':sha(combined)}),flush=True)
 return q.returncode
if __name__=='__main__':sys.exit(main())
