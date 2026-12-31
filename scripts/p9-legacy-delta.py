#!/usr/bin/env python3
"""Compare legacy audit and raw native facts at exact private geometry; output only opaque deltas."""
import argparse,runpy,json,hashlib
from collections import Counter
from pathlib import Path
p=argparse.ArgumentParser()
for n in ('root','outer','reference','before','after','output'):p.add_argument(n,type=Path)
a=p.parse_args()
m=runpy.run_path(str(a.root/'scripts/test-phase7-real-delta.py'))
r=runpy.run_path(str(a.root/'scripts/test-phase7-real-replay.py'))['Replay'](a.root,a.reference,a.outer)
base=r.kit['base']['tree']
B=m['audit'](a.before/'audit.jsonl',base)
C=m['audit'](a.after/'audit.jsonl',r.tree)
out=m['site_delta'](B,C)+m['command_delta'](a.before/'ordinary',a.after/'ordinary')+m['command_delta'](a.before/'scale',a.after/'scale',True)
def sha(x):return hashlib.sha256(m['canon'](x)).hexdigest()
for mode in ('project','isolated'):
 before=m['index'](m['load'](a.before/'v3'/('raw-final-'+mode+'.jsonl')),lambda x:x['file'])
 after=m['index'](m['load'](a.after/'v3'/('raw-final-'+mode+'.jsonl')),lambda x:x['file'])
 assert before.keys()==after.keys()==r.files.keys()
 groups={}
 for fid in before:
  x,y=before[fid],after[fid];f=r.files[fid]
  assert x['sha256']==y['sha256']==f['sha256']
  group=(f['language'],f['split']);c=groups.setdefault(group,Counter());c['files']+=1
  # Compare by exact source geometry and all semantic fields included in raw receipt.
  X=Counter(m['canon'](z) for z in x['facts']);Y=Counter(m['canon'](z) for z in y['facts'])
  c['beforeFacts']+=sum(X.values());c['afterFacts']+=sum(Y.values());c['retained']+=sum((X&Y).values())
  c['removed']+=sum((X-Y).values());c['added']+=sum((Y-X).values())
  if X!=Y or x['status']!=y['status']:
   for kind,F in [('removed',X-Y),('added',Y-X)]:
    for v,n in sorted(F.items()):
     z=json.loads(v)
     # No actual coordinates or raw source excerpts exported.
     out.append(dict(kind='raw-native-'+kind,mode=mode,opaqueFile=fid,sourceSha256=x['sha256'],
      family=z['family'],operation=z['operation'],role=z['role'],provider=z['provider'],evidenceTier=z['evidenceTier'],origin=z['origin'],
      geometrySha256=sha([z[k]for k in('start','end','anchorStart','anchorEnd')]),factSha256=hashlib.sha256(v).hexdigest(),count=n))
   if x['status']!=y['status']:out.append(dict(kind='parser-status-transition',mode=mode,opaqueFile=fid,before=x['status'],after=y['status']))
 for (language,split),counts in sorted(groups.items()):out.append(dict(kind='raw-native-aggregate',mode=mode,language=language,split=split,counts=counts))
for i,x in enumerate(out,1):x.update(id='P9L-delta-'+str(i).zfill(4),tree=r.tree,baseTree=base)
assert r.digest()==r.tree
a.output.write_bytes(b''.join(m['canon'](x)+b'\n' for x in out))
print(json.dumps({'rows':len(out),'tree':r.tree,'changedOpaqueSiteRows':sum(x['kind']=='opaque-site-transition'for x in out),'rawAdded':sum(x.get('count',0)for x in out if x['kind']=='raw-native-added'),'rawRemoved':sum(x.get('count',0)for x in out if x['kind']=='raw-native-removed'),'strictLost':sum(x['counts'].get('lost',0)for x in out if x['kind']=='site-delta-aggregate' and x['lane'][0]=='v3-strict'and x['language']=='all')}))
