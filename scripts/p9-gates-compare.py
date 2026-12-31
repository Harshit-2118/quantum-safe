#!/usr/bin/env python3
"""Compact before/after receipt comparison, never retag old results as final.
Reads fresh gate/corpus output directories; no target source or external access.
"""
import argparse,hashlib,json,re
from pathlib import Path
from collections import Counter
p=argparse.ArgumentParser()
p.add_argument('tree');p.add_argument('baselineTree');p.add_argument('baseline',type=Path);p.add_argument('candidate',type=Path);p.add_argument('output',type=Path)
a=p.parse_args()
def load(p):return json.loads(p.read_bytes())
def rows(p):return [json.loads(x)for x in p.read_bytes().splitlines()if x]
def canon(x):return json.dumps(x,sort_keys=True,separators=(',',':'),ensure_ascii=True).encode()
def sha(b):return hashlib.sha256(b).hexdigest()
def digest(x):return sha(canon(x))
def hashfile(p):return sha(p.read_bytes())
B,C=a.baseline,a.candidate
out=[]
def emit(kind,id,**kw):
 out.append(dict(id=id,kind=kind,baseTree=a.baselineTree,tree=a.tree,**kw))
def index(rs,key):
 d={key(r):r for r in rs};assert len(d)==len(rs);return d
# Original installed and original depth receipts separated from alternative execution.
for kind,name in [('installed','installed.json'),('depth','depth/summary.json')]:
 X=load(B/name);Y=load(C/name);x=index(X['results'],lambda r:r['id']);y=index(Y['results'],lambda r:r['id'])
 assert x.keys()==y.keys()
 for id in sorted(x):
  b,c=x[id],y[id]
  emit(kind,f'{kind}-{id}',baselineState=b['state'],candidateState=c['state'],baselineExit=b['exit'],candidateExit=c['exit'],
   baselineReceiptSha256=digest(b),candidateReceiptSha256=digest(c),sameStateAndExit=(b['state'],b['exit'])==(c['state'],c['exit']),
   candidateReason=c.get('reason') or ('artifact unavailable' if c.get('exit') is None else 'actual child result'))
 emit(kind,f'{kind}-aggregate',before=Counter(r['state']for r in x.values()),after=Counter(r['state']for r in y.values()),
  beforeReceiptSha256=hashfile(B/name),afterReceiptSha256=hashfile(C/name))
# Unified parent child actual exit map. Hash raw logs; retain no raw machine paths.
x=index(rows(B/'progress.jsonl'),lambda r:(r['lane'],r['suite']));y=index(rows(C/'progress.jsonl'),lambda r:(r['lane'],r['suite']))
assert x.keys()==y.keys()
for k in sorted(x):
 b,c=x[k],y[k]
 emit('unified',f'unified-{k[0]}-{k[1].split("/")[-1]}',lane=k[0],suite=k[1],baselineExit=b['exit'],candidateExit=c['exit'],
  baselineLogSha256=b.get('sha256'),candidateLogSha256=c.get('sha256'),sameExit=b['exit']==c['exit'])
# Normalize diagnostic positions only; no filtering of messages.
def diagnostics(folder):
 log=(folder/'release-installed.log').read_text(errors='replace')
 sec=re.split(r'(?m)^RUN\s+typecheck\s*$',log)[-1]
 lines=re.split(r'(?m)^(?:RUN|SKIP)\s+',sec)[0].splitlines();ds=[]
 for line in lines:
  m=re.match(r'^(.+?)\(\d+,\d+\): (error TS\d+: .+)$',line)
  if m:ds.append(m.group(1)+': '+m.group(2))
  elif re.match(r'^error TS\d+:',line):ds.append(line)
 return Counter(ds)
x,y=diagnostics(B),diagnostics(C)
emit('typecheck','diagnostic-multiset',before=sum(x.values()),after=sum(y.values()),same=x==y,baselineDigest=digest(sorted(x.items())),candidateDigest=digest(sorted(y.items())),
 removed=[{'diagnosticSha256':sha(s.encode()),'count':n}for s,n in sorted((x-y).items())],added=[{'diagnosticSha256':sha(s.encode()),'count':n}for s,n in sorted((y-x).items())])
a.output.write_bytes(b''.join(canon(x)+b'\n' for x in out))
print(json.dumps({'rows':len(out),'typecheckBefore':sum(x.values()),'typecheckAfter':sum(y.values()),'typecheckParity':x==y,'gateChanges':sum(not r['sameStateAndExit']for r in out if 'sameStateAndExit'in r)}))
