"""Merge complete, disjoint whole-project field-capture shards, preserving original order."""
import json,pathlib,sys,collections
shards,manifest,out=map(pathlib.Path,sys.argv[1:4])
m=json.loads(manifest.read_text()); groups=list(dict.fromkeys(x['group'] for x in m))
# The source manifest order is stable: first party, JOSE, jsonwebtoken, Node.
assert groups==['first-party','jose-keygen','jsonwebtoken-rsa','node-crypto-workload']
out.mkdir()
for name in ('runs','predictions','coverage','ordinary-private'):
 combined=[]
 for group in groups:
  raw=json.loads((shards/group/(name+'.json')).read_text())
  combined.extend(raw)
 if name=='runs':
  assert len(combined)==87 and len({r['id'] for r in combined})==87
  for r in combined:assert set(r['files']) and set(r['files'])<=set(x['id'] for x in m)
  print('runs',len(combined),'accepted',sum(r['accepted'] for r in combined),'exit',dict(collections.Counter(str(r['exit']) for r in combined)))
 if name=='coverage':assert len(combined)==150 and len({(r['fileId'],r['command'],r['mode']) for r in combined})==150
 if name=='predictions':assert len(combined)==len({r['predId'] for r in combined})
 (out/(name+'.json')).write_text(json.dumps(combined,separators=(',',':')))
exits={g:int((shards/(g+'.exit')).read_text()) for g in groups}
(out/'shard-exits.json').write_text(json.dumps(exits,separators=(',',':'))+'\n')
