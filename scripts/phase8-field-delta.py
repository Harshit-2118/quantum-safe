#!/usr/bin/env python3
"""Compare private scored field tables, return opaque unit dispositions only."""
import argparse,collections,json,hashlib
from pathlib import Path
def load(p):return json.loads(p.read_bytes())
def main():
 p=argparse.ArgumentParser();p.add_argument('before');p.add_argument('after');p.add_argument('output');a=p.parse_args()
 b,c=Path(a.before),Path(a.after)
 x,y=load(b/'outcomes.json'),load(c/'outcomes.json')
 def index(data):
  out={}
  for r in data:
   if r['kind']!='label':continue
   k=(r['fileId'],r['id'],r['command'],r['mode'],r['endpoint']);assert k not in out;out[k]=r
  return out
 A,B=index(x),index(y);assert A.keys()==B.keys()
 rows=[];counts=collections.Counter()
 for k in sorted(A):
  old,new=A[k],B[k]
  if old['state']==new['state']:continue
  state='gain' if old['state']!='tp' and new['state']=='tp' else 'loss' if old['state']=='tp' and new['state']!='tp' else 'changed'
  counts[(k[2],k[3],k[4],state)]+=1
  rows.append(dict(id=hashlib.sha256(json.dumps(k,separators=(',',':')).encode()).hexdigest()[:24],fileId=k[0],labelId=k[1],command=k[2],mode=k[3],endpoint=k[4],state=state,before=old['state'],after=new['state'],reason=new['reason']))
 def keys(p):
  values=load(p/'predictions.json');return collections.Counter(tuple(r.get(k) for k in ('fileId','command','mode','start','end','origin','operation','role','provider','family','category','setting','settingState','settingStart','settingEnd','nativeBound','publicMatch','purpose','recommendation'))for r in values)
 a1,b1=keys(b),keys(c);add=b1-a1;remove=a1-b1
 # private geometry remains in input. Aggregate semantic add/withdraw by unit only.
 for direction,delta in [('added',add),('withdrawn',remove)]:
  group=collections.Counter()
  for k,n in delta.items():group[k[:3]]+=n
  for (fileId,command,mode),n in sorted(group.items()):
   rows.append(dict(id=hashlib.sha256(json.dumps([direction,fileId,command,mode]).encode()).hexdigest()[:24],fileId=fileId,command=command,mode=mode,endpoint='raw-semantic-delta',state=direction,count=n,reason='native-claim-key-change-not-necessarily-new-operation'))
 with open(a.output,'x') as f:
  for r in rows:f.write(json.dumps(r,separators=(',',':'),sort_keys=True)+'\n')
 print(json.dumps({'labelTransitions':sum(counts.values()),'byEndpoint':[dict(command=k[0],mode=k[1],endpoint=k[2],state=k[3],count=n)for k,n in sorted(counts.items())],'semanticAdded':sum(add.values()),'semanticWithdrawn':sum(remove.values())}))
if __name__=='__main__':main()
