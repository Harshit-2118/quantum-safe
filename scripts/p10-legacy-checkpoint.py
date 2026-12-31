"""Original ordinary and opt-in scanner calls, durable per-command receipts.

Runs only authorized inert development inputs through unchanged product commands.
Original validators and matcher are used; one checkpoint per genuine child run.
"""
import argparse,collections,concurrent.futures,hashlib,json,os,runpy,sys,tempfile
from pathlib import Path
p=argparse.ArgumentParser()
for k in ('scanner','reference','outer','output'):p.add_argument(k,type=Path)
p.add_argument('--lane',choices=('ordinary','scale','both'),default='both')
p.add_argument('--workers',type=int,choices=(1,2,3,4),default=2)
a=p.parse_args();root,h,outer,dest=[getattr(a,k).resolve()for k in ('scanner','reference','outer','output')]
assert not any(dest.is_relative_to(x)for x in (root,h,outer))
kit=runpy.run_path(str(outer/'tools/accuracy.py'));kit['verify']()
digest=lambda:kit['digest'](kit['collect'](root));tree=digest()
sys.path.insert(0,str(root/'scripts'))
import parity_runner as runner,parity_matching as matching,parity_provenance as provenance
scale=runpy.run_path(str(root/'scripts/scale-real-replay.py'))
manifest=provenance.validate_manifest(h);assert len(manifest)==31
manifest_sha=runner.sha(runner.canonical(manifest))
with tempfile.TemporaryDirectory(prefix='p10-legacy-runtime-') as t:node,python,identity=runner.local_tools(root,root,Path(t))
pinned=runner.kit_identity(h,root);assert all(identity[k]==pinned[k]for k in ('typescript','ajv'));identity.update(pinned)
groups=collections.defaultdict(list)
for r in manifest:groups[r['repo']].append(r)
lanes=('ordinary','scale')if a.lane=='both'else(a.lane,)
dest.mkdir(parents=True,exist_ok=True)
work=[]
for lane in lanes:
 d=dest/lane;d.mkdir(exist_ok=True);d.joinpath('checkpoints').mkdir(exist_ok=True)
 commands=runner.COMMANDS if lane=='ordinary'else scale['SCALE_COMMANDS']
 js=[(cmd,mode,rows)for cmd in commands for mode in runner.MODES for rows in (([r]for r in manifest)if mode=='isolated'else(groups[k]for k in sorted(groups)))]
 assert len(js)==(111 if lane=='ordinary'else 74)
 for i,(cmd,mode,rows)in enumerate(js,1):work.append((lane,i,cmd,mode,rows))
def executed(j):
 lane,i,cmd,mode,rows=j
 path=dest/lane/'checkpoints'/f'C{i:03}.json'
 key=rows[0]['id']if mode=='isolated'else rows[0]['repo']
 if path.exists():
  r=runner.unique_json(path.read_bytes())
  assert r['benchmarkTree']==tree
  assert r['command']==cmd and r['mode']==mode and r['group']==key and r['runtime']==identity
  return (j,r,False)
 kw=dict(source_root=root,node=node,python=python,identity=identity,tree=tree,manifest_sha=manifest_sha,timeout=120)
 r=runner.run_one(h,rows,cmd,mode,runtime_root=root,**kw) if lane=='ordinary'else scale['run_scaled'](h,rows,cmd,mode,**kw)
 # Atomic rename of fully written child receipt; immutable fresh result, no overwrite.
 with tempfile.NamedTemporaryFile(dir=path.parent,prefix=path.stem+'.pending-',delete=False)as f:
  tmp=Path(f.name);f.write(runner.canonical(r)+b'\n');f.flush();os.fsync(f.fileno())
 assert not path.exists();tmp.rename(path)
 return (j,r,True)
receipts=collections.defaultdict(list)
with concurrent.futures.ThreadPoolExecutor(max_workers=a.workers)as pool:
 for j,row,fresh in pool.map(executed,work):
  lane,i,cmd,mode,_=j;receipts[lane].append(row)
  print(lane,i,row['exit'],row['failure'],int(fresh),flush=True)
for lane in lanes:
 d=dest/lane;rows=receipts[lane]
 if lane=='ordinary':
  runner.validate_receipts(h,rows,tree=tree);report=matching.build_report(h,rows)
 else:
  scale['validate_scaled'](rows,manifest,tree=tree,identity=identity);report=scale['summarize_scale'](h,rows)
 for name,data in [('receipts.jsonl',b''.join(runner.canonical(x)+b'\n'for x in rows)),('analysis.json',kit['canon'](report))]:
  f=d/name
  if f.exists():assert f.read_bytes()==data
  else:
   with tempfile.NamedTemporaryFile(dir=d,prefix=name+'.pending-',delete=False)as o:
    tmp=Path(o.name);o.write(data);o.flush();os.fsync(o.fileno())
   assert not f.exists();tmp.rename(f)
 print(json.dumps({'lane':lane,'tree':tree,'rows':len(rows),'exit':collections.Counter(r['exit']for r in rows),'failure':collections.Counter(r['failure']for r in rows)},sort_keys=True),flush=True)
 assert all(r['failure']is None for r in rows)
assert digest()==tree
