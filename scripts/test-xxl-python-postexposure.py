"""Generalized post-exposure source controls, not unseen challenge credit."""
import ast,json,hashlib,runpy,sys
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
H='import hashlib as h\n'
M='import hmac as m\n'
CASE=[
 ('POST-NS-P',H+'alias=h\nalias.sha384(data)\n',[(3,'SHA-384','hashlib.sha384')]),
 ('POST-NS-N',H+'alias=h\nopaque(alias)\nh.sha384(data)\n',[]),
 ('POST-NS-U',H+'alias=h\nif flag: opaque(alias)\nalias.sha384(data)\n',[]),
 ('POST-NS-PRIOR',H+'h.sha1(data)\nopaque(h)\nh.sha384(data)\n',[(2,'SHA-1','hashlib.sha1')]),
 ('POST-NS-CONTAINER',H+'opaque([h])\nh.sha384(data)\n',[]),
 ('POST-NS-MAP',H+'opaque({"namespace":h})\nh.sha384(data)\n',[]),
 ('POST-NS-DIRECT',H+'def identity(value):return value\nother=identity(h)\nother.sha384(data)\n',[(4,'SHA-384','hashlib.sha384')]),
 ('POST-NS-UNRELATED',H+'opaque(other)\nh.sha384(data)\n',[(3,'SHA-384','hashlib.sha384')]),
 ('POST-NS-LOCAL',{'provider.py':'from hashlib import sha384 as f\n','main.py':'import provider\nopaque(provider)\nprovider.f(data)\n'},[]),
 ('POST-MAC-P',M+'m.digest(key,msg,"sha256")\n',[(2,'HMAC-SHA256','hmac.digest')]),
 ('POST-MAC-ALIAS','from hmac import digest as authenticate\nauthenticate(key=key,msg=msg,digest="sha1")\n',[(2,'HMAC-SHA1','hmac.digest')]),
 ('POST-MAC-SELECTOR',M+H+'m.digest(key,msg,h.sha256)\n',[(3,'HMAC-SHA256','hmac.digest')]),
 ('POST-MAC-N',M+'m=custom\nm.digest(key,msg,"sha256")\n',[]),
 ('POST-MAC-U',M+'m.digest(key,msg,selector)\n',[]),
 ('POST-MAC-DUP',M+'m.digest(key,msg,"sha256",digest="sha1")\n',[]),
 ('POST-MAC-SPREAD',M+'m.digest(key,msg,"sha256",**opaque)\n',[]),
 ('POST-MAC-MISSING',M+'m.digest(key=key,digest="sha256")\n',[]),
 ('POST-MAC-FOREIGN',M+'m.digest(key,msg,"sha256",unknown=True)\n',[]),
 ('POST-MAC-ESCAPE',M+'opaque(m)\nm.digest(key,msg,"sha256")\n',[]),
 ('POST-MAC-UNSUPPORTED',M+'m.digest(key,msg,"unsupported")\n',[]),
 ('POST-TUPLE-P',H+'selector=("sha384","sha256")[0]\nh.new(selector,payload)\n',[(3,'SHA-384','hashlib.new')]),
 ('POST-TUPLE-NEGIDX',H+'h.new(("sha1","sha384")[-1],payload)\n',[(2,'SHA-384','hashlib.new')]),
 ('POST-TUPLE-N',H+'h.new(("sha1","sha384")[10],payload)\n',[]),
 ('POST-TUPLE-U',H+'h.new(("sha1","sha384")[idx],payload)\n',[]),
 ('POST-TUPLE-MUTABLE',H+'a=["sha384","sha1"]\na[0]=opaque\nh.new(a[0],payload)\n',[]),
 ('POST-TUPLE-STAR',H+'h.new(("sha384",*opaque)[0],payload)\n',[]),
 ('POST-TUPLE-DYNAMIC',H+'h.new(("sha384",opaque())[0],payload)\n',[]),
 ('POST-TUPLE-SHADOW',H+'h=local\nh.new(("sha384","sha1")[0],payload)\n',[]),
]
def run(worker):
 ns=runpy.run_path(str(worker));rows=[]
 for id,source,expected in CASE:
  if isinstance(source,dict): x=ns['ProjectFlow'](source).analyze()
  else:x=ns['analyze_flow'](ast.parse(source),source,'main.py')
  actual=sorted((f['start']['line'],f['algorithm'],f['resolvedCallee']) for f in x['calls'] if not isinstance(source,dict) or f['path']=='main.py')
  ok=actual==sorted(expected) and not x['limitReached']
  rows.append({'id':id,'state':'pass' if ok else 'fail','expected':expected,'actual':actual,'skipped':x['skippedCalls'],'issues':sorted({v['reason'] for v in x.get('issues',[])})})
 print(json.dumps({'version':1,'mode':'post-exposure-general synthetic; no first-score rewrite','workerSha256':hashlib.sha256(worker.read_bytes()).hexdigest(),'counts':{k:sum(r['state']==k for r in rows) for k in ('pass','fail')},'results':rows},sort_keys=True))
 return int(any(r['state']=='fail' for r in rows))
if __name__=='__main__':raise SystemExit(run(Path(sys.argv[1]).resolve() if len(sys.argv)>1 else ROOT/'src/lib/python-flow.py'))
