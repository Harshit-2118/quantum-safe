"""Replay disjoint Phase7 residual cases using frozen original suites."""
import argparse,json,subprocess,os,hashlib
from pathlib import Path
p=argparse.ArgumentParser();p.add_argument('root',type=Path);p.add_argument('outer',type=Path);p.add_argument('dest',type=Path);a=p.parse_args()
root=a.root.resolve();dest=a.dest.resolve();dest.mkdir()
hist=[json.loads(x) for x in (a.outer/'history/remaining.jsonl').read_text().splitlines()]
env=dict(os.environ,QS_PHASE1_SOURCE_ROOT=str(root),QS_PHASE1_RUNTIME=str(root),PYTHONDONTWRITEBYTECODE='1')
loader=['node','--disable-warning=MODULE_TYPELESS_PACKAGE_JSON','--import','./scripts/test-phase1-writer-loader.mjs']
results=[]
def run(name,args,ids,readrows):
 c=subprocess.run(loader+args,cwd=root,env=env,capture_output=True,timeout=600)
 (dest/(name+'.stdout')).write_bytes(c.stdout);(dest/(name+'.stderr')).write_bytes(c.stderr)
 rows=readrows(c.stdout)
 assert set(v['id'] for v in rows)==set(ids)
 for v in rows:
  results.append({'id':v['id'],'state':v['state'],'reason':v.get('reason'),'suite':name,'observed':v.get('observed'),'fixtureSha256':v.get('fixtureSha256',v.get('fixtureDigest')),'exit':c.returncode})
 print(name,c.returncode,len(rows),flush=True)
ids=lambda tracks:[x['id'] for x in hist if x['id'].split('-')[0] in tracks]
i=ids(['07']);out=dest/'binding.jsonl'
run('binding',['scripts/test-phase7-bindflow-matrix.mjs','--only',','.join(i),'--out',str(out)],i,lambda _:[json.loads(x) for x in out.read_text().splitlines()])
i=ids(['25','27','28','29','30','31'])
run('library',['scripts/test-phase7-library-matrix.mjs',str(root),','.join(i)],i,lambda b:json.loads(b)['rows'])
i=['19-03','19-26']
run('nodeweb',['scripts/test-phase7-nodeweb.mjs','--ids='+','.join(i)],i,lambda b:json.loads(b)['rows'])
(dest/'history-actual.jsonl').write_text(''.join(json.dumps(v,sort_keys=True)+'\n' for v in results))
