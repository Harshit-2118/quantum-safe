"""Native CPython + actual scanner TS projection under the supplied Node resolver.
Purpose markers assert static consumer evidence, never runtime protection.
"""
import hashlib,json,subprocess,sys
from pathlib import Path
R=Path(__file__).resolve().parents[1]
CASES=[]
def c(n,s,callee,reason,mark=None,forbid=None):
 CASES.append((f"44-{n:02}",s,callee,reason,mark,forbid))
# Password hashing API does not identify storage; check the bounded role, and leave
# the storage-specific positives partial in the task ledger.
c(1,"import bcrypt\nd=bcrypt.hashpw(word,salt)\nstore(d)\n","bcrypt.hashpw","derivation-purpose")
c(2,"from fake import hashpw\nd=hashpw(word,salt)\nstore(d)\n",None,None)
c(3,"import bcrypt\nfn=opaque\nfn(word,salt)\nbcrypt.hashpw(word,salt)\n","bcrypt.hashpw","derivation-purpose",forbid="storage established")
c(4,"import hashlib\nhashlib.file_digest(stream,'sha384')\n","hashlib.file_digest","digest-purpose","bound stream digest API")
c(5,"from fake import file_digest\nfile_digest(stream,'sha384')\n",None,None)
c(6,"import hashlib\nhashlib.file_digest(stream,choice)\nhashlib.sha256(data)\n","hashlib.sha256","digest-purpose",forbid="bound stream digest API")
# Signature prehash: the digest constructor alone is configuration, not signing.
c(7,"from cryptography.hazmat.primitives import hashes\nfrom cryptography.hazmat.primitives.asymmetric import utils\nutils.Prehashed(hashes.SHA256())\n","cryptography.hazmat.primitives.hashes.SHA256","digest-purpose")
c(8,"from pretend import hashes\nhashes.SHA256()\n",None,None)
c(9,"import hashlib\nvalue=hashlib.sha256(data).digest()\nkey.sign(value,unknown)\n","hashlib.sha256","digest-purpose",forbid="signature key identity")
c(10,"import hmac\nok=hmac.compare_digest(hmac.digest(key,msg,'sha256'),expected)\n","hmac.digest","authentication-purpose","constant-time comparison API")
c(11,"import hmac\nok=fake.compare_digest(hmac.digest(key,msg,'sha256'),expected)\n","hmac.digest","authentication-purpose",forbid="constant-time comparison API")
c(12,"import hmac\nverify=hmac.compare_digest if flag else unknown\nverify(hmac.digest(key,msg,'sha256'),expected)\n","hmac.digest","authentication-purpose",forbid="constant-time comparison API")
# Names and dictionary consumers are insufficient to establish cache semantics.
c(13,"import hashlib\ncache[hashlib.sha1(data).digest()]=value\n","hashlib.sha1","digest-purpose",forbid="cache key established")
c(14,"from fake import sha1\ncache[sha1(data)]=value\n",None,None)
c(15,"import hashlib\ncache_key=hashlib.sha1(data)\nunknown(cache_key)\n","hashlib.sha1","digest-purpose",forbid="cache key established")
# Random token and session consumers not implemented; adjacent hash remains visible.
c(16,"import secrets\ntoken=secrets.token_urlsafe(16)\nstore(token)\n",None,None)
c(17,"from fake import token_urlsafe\ntoken_urlsafe(16)\n",None,None)
c(18,"import secrets,hashlib\ntoken=secrets.token_urlsafe(external)\nhashlib.sha512(data)\n","hashlib.sha512","digest-purpose",forbid="token purpose established")
c(19,"import hashlib\nsession['id']=hashlib.sha256(data).digest()\n","hashlib.sha256","digest-purpose",forbid="session binding established")
c(20,"from fake import sha256\nsession['id']=sha256(data)\n",None,None)
c(21,"import hashlib\nstore=unknown\nstore(hashlib.sha256(data).digest())\n","hashlib.sha256","digest-purpose",forbid="session binding established")
c(22,"import hashlib\nfrom cryptography.hazmat.primitives.ciphers.aead import AESGCM\nc=AESGCM(hashlib.pbkdf2_hmac('sha256',word,salt,200000))\n","hashlib.pbkdf2_hmac","derivation-purpose","passed directly to a bound AEAD key constructor")
c(23,"import hashlib\nfrom fake import AESGCM\nc=AESGCM(hashlib.pbkdf2_hmac('sha256',word,salt,200000))\n","hashlib.pbkdf2_hmac","derivation-purpose",forbid="passed directly to a bound AEAD key constructor")
c(24,"import hashlib\nfrom cryptography.hazmat.primitives.ciphers.aead import AESGCM\nc=AESGCM(hashlib.pbkdf2_hmac('sha256',word,salt,unknown),**extra)\n","hashlib.pbkdf2_hmac","derivation-purpose",forbid="passed directly to a bound AEAD key constructor")
c(25,"import hashlib\nok=hashlib.sha256(data).digest()==expected\n","hashlib.sha256","digest-purpose",forbid="integrity established")
c(26,"from fake import sha256\nok=sha256(data).digest()==expected\n",None,None)
c(27,"import hashlib\nverify(unknown,hashlib.sha256(data).digest())\n","hashlib.sha256","digest-purpose",forbid="integrity established")
def execute(root):
 inputs=[dict(id=i,source=s,language="python",sha256=hashlib.sha256(s.encode()).hexdigest()) for i,s,*_ in CASES]
 cmd=["node","--disable-warning=MODULE_TYPELESS_PACKAGE_JSON","--import",(root/"scripts/pq-test-register.mjs").as_uri(),str(root/"scripts/field-source-scan.mjs"),str(root),sys.executable]
 p=subprocess.run(cmd,input=json.dumps(inputs).encode(),stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=100,cwd=root)
 if p.returncode!=0:raise RuntimeError("typed projection unavailable: "+str(p.returncode))
 rows=[]
 outputs=json.loads(p.stdout)["files"]
 for (id,s,callee,reason,mark,forbid),o in zip(CASES,outputs):
  bound=[q for q in o["rows"] if q["evidence"]=="bound"]
  selected=[q for q in bound if q["callee"]==callee]
  if callee is None:ok=not bound
  else:
   ok=len(selected)==1 and selected[0]["fieldAdvice"]["reason"]==reason
   if ok:
    guide=selected[0]["fieldAdvice"]["guidance"]
    ok=(mark is None or mark in guide) and (forbid is None or forbid not in guide)
    ok=ok and selected[0]["fieldAdvice"]["runtimeEvidence"]=="not-collected" and selected[0]["fieldAdvice"]["scoreCredit"]==0
  if id=="44-06":ok=ok and len(bound)==1
  rows.append({'id':id,'state':'pass' if ok and o['status']=='parsed' else 'fail','expected':{'callee':callee,'reason':reason,'marker':mark,'withhold':forbid},'observed':[(q['callee'],q['fieldAdvice']['reason'],q['fieldAdvice']['guidance'],q['sourceAnchor']) for q in bound],'parser':o['status']})
 return rows
if __name__=="__main__":
 root=Path(sys.argv[1]).resolve() if len(sys.argv)>1 else R
 rows=execute(root);print(json.dumps({"version":1,"results":rows,"counts":{x:sum(r["state"]==x for r in rows) for x in ("pass","fail")}},sort_keys=True));raise SystemExit(int(any(r["state"]=="fail" for r in rows)))
