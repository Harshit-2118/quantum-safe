"""Source-only post-regression controls: namespace receivers, explicit escapes and component isolation."""
import ast,json,hashlib,runpy,sys
from pathlib import Path
H='import hashlib as h\n'
R='from cryptography.hazmat.primitives.asymmetric import rsa\n'
RGEN='rsa.generate_private_key(public_exponent=65537,key_size=2048)\n'
P=[('scope-receiver-hash',{'a.py':H+'h.unmodeled()\nh.sha384(data)\n'},[('a.py',3,'SHA-384')]),
   ('scope-receiver-rsa',{'a.py':R+'rsa.RSAPublicNumbers(e,n)\n'+RGEN},[('a.py',3,'RSA-2048')]),
   ('scope-escape-direct',{'a.py':H+'opaque(h)\nh.sha384(data)\n'},[]),
   ('scope-escape-container',{'a.py':H+'opaque({"ns":[h]})\nh.sha384(data)\n'},[]),
   ('scope-escape-receiver-other',{'a.py':H+'opaque(h.unknown())\nh.sha384(data)\n'},[('a.py',3,'SHA-384')]),
   ('scope-independent-files',{'a.py':H+'opaque(h)\nh.sha384(data)\n','z.py':H+'h.sha384(data)\n'},[('z.py',2,'SHA-384')]),
   ('scope-linked-files',{'a.py':H+'import helper\nopaque(h)\nhelper.f(data)\n','helper.py':H+'def f(data): return h.sha384(data)\n'},[]),
   ('scope-project-namespace',{'a.py':'import provider\nopaque(provider)\nprovider.f(data)\n','provider.py':'from hashlib import sha384 as f\n','z.py':H+'h.sha384(data)\n'},[('z.py',2,'SHA-384')]),
   ('scope-project-receiver',{'a.py':'import provider\nprovider.unmodeled()\nprovider.f(data)\n','provider.py':'from hashlib import sha384 as f\n'},[('a.py',3,'SHA-384')]),
   ('scope-large-container',{'a.py':H+'opaque(['+','.join('0' for _ in range(600))+'])\nh.sha384(data)\n','z.py':H+'h.sha384(data)\n'},[('z.py',2,'SHA-384')])]
def main(worker):
 ns=runpy.run_path(str(worker));rows=[]
 for id,src,expected in P:
  x=ns['ProjectFlow'](src).analyze()
  out=sorted((c['path'],c['start']['line'],c['algorithm']) for c in x['calls'])
  rows.append({'id':id,'state':'pass' if sorted(expected)==out and not x['limitReached'] else 'fail','expected':expected,'observed':out,'issues':x.get('issues',[]),'limitReached':x['limitReached']})
 print(json.dumps({'version':1,'workerSha256':hashlib.sha256(worker.read_bytes()).hexdigest(),'counts':{k:sum(r['state']==k for r in rows) for k in ('pass','fail')},'results':rows},sort_keys=True))
 return int(any(r['state']=='fail' for r in rows))
if __name__=='__main__':raise SystemExit(main(Path(sys.argv[1]).resolve()))
