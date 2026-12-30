#!/usr/bin/env python3
"""Secondary overlap diagnostic, never strict-score or exact-FP credit."""
import argparse,json,hashlib
from pathlib import Path
a=argparse.ArgumentParser();a.add_argument('--manifest',type=Path,required=True);a.add_argument('--normalized',type=Path,required=True);a.add_argument('--ordinary',type=Path,required=True);a.add_argument('--optional',type=Path,required=True);a.add_argument('--out',type=Path,required=True);x=a.parse_args()
m={(r['group'],r['relativePath']):r['id'] for r in json.loads(x.manifest.read_text())}
t=[json.loads(l) for l in x.normalized.read_text().splitlines()]; assert len(t)==240
rows=[]
for cmd,fp in [('ordinary',x.ordinary),('optional',x.optional)]:
 ps=json.loads((fp/'predictions.json').read_text())
 for mode in ['project','isolated']:
  for row in t:
   state=row['state']
   if state=='positive':continue
   f=m[(row['project'],row['file'].split('/',1)[1])];s=row['endpoint']['start_utf16'];e=row['endpoint']['end_utf16_exclusive']
   found=[]
   for p in ps:
    family=p.get('family') or ''
    if p['mode']!=mode or p['fileId']!=f or type(p.get('start')) is not int or not s<=p['start']<e:continue
    if state=='negative' and family.startswith('HMAC') or state=='uncertain' and family.startswith('HMAC-'):
      found.append({'predId':p['predId'],'family':family,'role':p.get('role'),'relativeStart':p['start']-s,'publicMatch':p.get('publicMatch'),'claimTier':p.get('claimTier')})
   rows.append({'command':cmd,'mode':mode,'assertionId':row['assertion_id'],'state':state,'overlappingClaims':found})
assert len(rows)==576
out={'schema':'phase8-transfer-safety-overlap-v1','strictCredit':False,'notes':'Start-inside-span diagnostic, covers generic HMAC on negative, concrete HMAC-SHA family on uncertain; not a complete truth adjudication and not exact geometry match.','rows':rows,'overlappingAssertions':sum(bool(r['overlappingClaims']) for r in rows)}
with x.out.open('x') as f:json.dump(out,f,sort_keys=True,separators=(',',':'));f.write('\n')
print(json.dumps({'rows':len(rows),'overlappingAssertions':out['overlappingAssertions'],'sha256':hashlib.sha256(x.out.read_bytes()).hexdigest()}))
