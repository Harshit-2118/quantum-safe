"""Native inert AST tests for general Precision Python behavior."""
import json,runpy,sys,pathlib,hashlib
ROOT=pathlib.Path(__file__).resolve().parents[1]
WORKER=ROOT/'src/lib/recovery-python.py'
if len(sys.argv)>1:WORKER=pathlib.Path(sys.argv[1]).resolve()
extract=runpy.run_path(str(WORKER))['extract']
cases=[
 ('literal-hmac',"import hmac\nhmac.new(k,m,'sha256')",lambda f:len(f)==1 and f[0]['family']=='HMAC-SHA256'),
 ('imported-hmac',"from hmac import new as h\nfrom hashlib import sha512 as sel\nh(k,m,sel)",lambda f:len(f)==1 and f[0]['family']=='HMAC-SHA512'),
 ('shadow-hmac',"import hmac\nfrom hashlib import sha256 as s\ndef f(s):return hmac.new(k,m,s)",lambda f:len(f)==1 and f[0]['family']=='HMAC'),
 ('ambiguous-hmac',"import hmac\nhmac.new(k,m,'sha256',digestmod='sha512')",lambda f:len(f)==1 and f[0]['family']=='HMAC'),
 ('opaque-hmac',"import hmac\nhmac.new(k,m,**opts)",lambda f:len(f)==1 and f[0]['family']=='HMAC'),
 ('dynamic-hmac',"import hmac\nhmac.new(k,m,alg)",lambda f:len(f)==1 and f[0]['family']=='HMAC'),
 ('hashlib-name',"import hashlib\nhashlib.new('sha256',b)",lambda f:len(f)==1 and f[0]['family']=='SHA-256'),
 ('hashlib-finalizer',"import hashlib\nhashlib.sha256(b).hexdigest()",lambda f:len(f)==2 and {x['role'] for x in f}=={'digest-configuration','finalization'}),
 ('hashlib-receiver-alias',"import hashlib\nx=hashlib.sha256(b)\ny=x\ny.update(z)\nx.digest()",lambda f:len(f)==3 and {x['role'] for x in f}=={'digest-configuration','update','finalization'}),
 ('hashlib-escaped',"import hashlib\nx=hashlib.sha256(b)\ny=x\nopaque(y)\nx.digest()",lambda f:len(f)==1),
 ('hashlib-shadowed',"import hashlib\nx=hashlib.sha256(b)\nx=other()\nx.digest()",lambda f:len(f)==1),
 ('hashlib-lookalike',"from nothashlib import sha256\nsha256(b).hexdigest()",lambda f:not f),
 ('x509-load',"from cryptography import x509 as cert\ncert.load_pem_x509_certificates(data)",lambda f:len(f)==1 and f[0]['provider']=='cryptography.x509' and f[0]['family']=='X.509'),
 ('x509-config',"from cryptography.x509 import DNSName as name\nname(data)",lambda f:len(f)==1 and f[0]['operation']=='configuration'),
 ('x509-lookalike',"from other import x509\nx509.load_pem_x509_certificate(data)",lambda f:not f),
 ('x509-shadow',"from cryptography import x509\ndef f(x509):return x509.load_der_x509_certificate(data)",lambda f:not f),
 ('closure-import',"def outer():\n import hashlib as h\n def inner():return h.sha256(b)\n return inner",lambda f:len(f)==1 and f[0]['family']=='SHA-256'),
 ('closure-mutated',"def outer():\n import hashlib as h\n def inner():\n  h.sha256=foreign\n  return h.sha256(b)\n return inner",lambda f:not f),
 ('closure-escaped',"def outer():\n import hashlib as h\n def inner():\n  opaque(h)\n  return h.sha256(b)\n return inner",lambda f:not f),
 ('bom-astral-crlf',"\ufeffimport hashlib\r\n# 😀\r\nhashlib.sha256(\r\n b\r\n).digest()",lambda f:len(f)==2),
]
results=[]
for name,s,check in cases:
 result=extract(s);f=result['facts']
 good=check(f) and all(x['evidenceTier']=='source-only' and 0<=x['start']<=x['anchorStart']<x['anchorEnd']<=x['end']<=len(s) for x in f)
 if name=='bom-astral-crlf' and good:
  good=s[f[0]['anchorStart']:f[0]['anchorEnd']]=='hashlib.sha256' and any(s[x['end']-9:x['end']]=='.digest()' for x in f)
 results.append({'id':name,'status':'pass' if good else 'fail','facts':len(f)})
print(json.dumps({'workerSha256':hashlib.sha256(WORKER.read_bytes()).hexdigest(),'tests':results,'pass':sum(x['status']=='pass' for x in results)}))
sys.exit(any(x['status']=='fail' for x in results))
