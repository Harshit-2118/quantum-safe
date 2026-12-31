#!/usr/bin/env python3
"""Replay only the original generated transfer seal in disjoint command shards.
Uses unchanged generator manifest, capture, and exact scorer. Target specimens
are static input; never execute, import or discover other source directories.
Usage: python3 scripts/phase9-transfer-shards.py SCANNER_ROOT SEALED NEW_OUTPUT
"""
import json,subprocess,concurrent.futures,pathlib,sys,os
root=pathlib.Path(sys.argv[1]).resolve();sealed=pathlib.Path(sys.argv[2]).resolve();out=pathlib.Path(sys.argv[3]).resolve()
out.mkdir()
env=os.environ.copy();env.update(QS_PHASE1_RUNTIME=str(root),QS_PHASE1_SOURCE_ROOT=str(root))
subprocess.run(['python',str(root/'scripts/phase8-transfer/make_manifest.py'),str(sealed),str(out/'manifest-private.json')],check=True)
m=json.loads((out/'manifest-private.json').read_text())
groups=sorted(set(x['group'] for x in m))
assert groups==[f'T{i:02d}' for i in range(1,25)] and len(m)==55
assert len({x['id'] for x in m})==55
jobs=[];partition=[]
for i in range(4):
 shard=set(groups[i*6:(i+1)*6]);mf=out/f'shard-{i}.json';subset=[x for x in m if x['group'] in shard];mf.write_text(json.dumps(subset));partition.extend(x['id'] for x in subset)
 for lane in ('ordinary','optional'):jobs.append((i,lane,mf,out/f'{lane}-{i}'))
assert len(partition)==55 and len(set(partition))==55 and set(partition)=={x['id'] for x in m}
def run(job):
 i,lane,mf,d=job;cmd=['node','--disable-warning=MODULE_TYPELESS_PACKAGE_JSON','--import','./scripts/pq-test-register.mjs','scripts/phase8-field-capture.mjs',str(root),str(mf),str(d),lane]
 with (out/f'{lane}-{i}.log').open('wb') as f:p=subprocess.run(cmd,cwd=root,env=env,stdout=f,stderr=subprocess.STDOUT)
 return i,lane,p.returncode
with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:results=list(pool.map(run,jobs))
(out/'shard-exits.json').write_text(json.dumps(results))
for lane in ('ordinary','optional'):
 dest=out/lane;dest.mkdir()
 for n in ('predictions.json','coverage.json','runs.json','ordinary-private.json'):
  data=[]
  for i in range(4):data.extend(json.loads((out/f'{lane}-{i}'/n).read_text()))
  (dest/n).write_text(json.dumps(data,separators=(',',':')))
 runs=json.loads((dest/'runs.json').read_text())
 expected={(lane+'-project-'+next(e['id'] for e in m if e['group']==g)) for g in groups}|{lane+'-isolated-'+e['id'] for e in m}
 assert len(runs)==79 and len({r['id'] for r in runs})==79 and {r['id'] for r in runs}==expected
 coverage=json.loads((dest/'coverage.json').read_text());assert len(coverage)==110
 assert {(r['fileId'],r['mode']) for r in coverage}=={(e['id'],mode) for e in m for mode in ('project','isolated')}
 predictions=json.loads((dest/'predictions.json').read_text());assert len({r['predId'] for r in predictions})==len(predictions)
subprocess.run(['python',str(root/'scripts/phase8-transfer/score_transfer.py'),'--sealed',str(sealed),'--manifest',str(out/'manifest-private.json'),'--capture-ordinary',str(out/'ordinary'),'--capture-optional',str(out/'optional'),'--scorer',str(root/'scripts/phase8-field-score.py'),'--out',str(out/'scored')],check=True)
sys.exit(1 if any(code!=0 for _,_,code in results) else 0)
