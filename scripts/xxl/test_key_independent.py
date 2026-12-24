"""Independent defensive source-inventory adversarial cases. No keys or calls execute."""
import json,sys,subprocess,hashlib
from pathlib import Path
CASES=[
 ('KREV01','from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey\nk=X25519PrivateKey.generate()\nk.sign(data)\n',('sign',),('key-generation',)),
 ('KREV02','from cryptography.hazmat.primitives.asymmetric.rsa import generate_private_key as gen\nk=gen()\nk.sign(payload)\n',('key-generation','sign'),()),
 ('KREV03','import boto3\nc=boto3.client("kms")\nc.encrypt(KeyId=key,Plaintext=data,UnexpectedKeyword=True)\n',('encrypt',),('client-construction',)),
 ('KREV04','import boto3\nc=boto3.client("kms")\nflag and (c:=fake)\nc.encrypt(KeyId=key,Plaintext=data)\n',('encrypt',),('client-construction',)),
 ('KREV05','import boto3\nc=boto3.client("kms")\n(flag and (c:=fake)) or other\nc.sign(KeyId=key,Message=data,SigningAlgorithm="RSASSA_PSS_SHA_256")\n',('sign',),('client-construction',)),
 ('KREV06','import boto3\nc=boto3.client("kms")\ndef f():\n if True:return None\n c.encrypt(KeyId=key,Plaintext=data)\n',('encrypt',),('client-construction',)),
 ('KREV07','import boto3\nc=boto3.client("kms")\ndef f():\n if flag:return None\n else:return None\n c.encrypt(KeyId=key,Plaintext=data)\n',('encrypt',),('client-construction',)),
 ('KREV08','import boto3\nc=boto3.client("kms")\nflag and (c:=None)\nc.decrypt(CiphertextBlob=data)\n',('decrypt',),('client-construction',)),
 ('KREV09','from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey\nk=Ed25519PrivateKey.generate()\nk.sign=other\nk.sign(data)\n',('sign',),('key-generation',)),
 ('KREV10','from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey\nk=Ed25519PrivateKey.generate()\nk.sign(payload)\n',(),('key-generation','sign')),
 ('KREV11','import boto3\nc=boto3.client("kms")\nc.encrypt(KeyId=key,Plaintext=data)\n',(),('client-construction','encrypt')),
 ('KREV12','import boto3\nc=boto3.client("kms")\ndef f():\n if False:return None\n c.encrypt(KeyId=key,Plaintext=data)\n',(),('client-construction','encrypt')),
]
def main():
 worker=Path(sys.argv[1]).resolve()
 files=[{'ordinal':i,'path':id+'/main.py','source':src,'language':'python','sha256':hashlib.sha256(src.encode()).hexdigest()} for i,(id,src,_,__) in enumerate(CASES,1)]
 p=subprocess.run([sys.executable,'-I','-B',str(worker)],input=json.dumps({'version':1,'files':files}).encode(),capture_output=True,timeout=25)
 x=json.loads(p.stdout);rows=[]
 for (id,src,forbid,require),r in zip(CASES,x['rows']):
  facts=[(f['operation'],f['family'],f['evidence']) for f in r['facts']]
  bound={a for a,b,c in facts if c in ('bound-call','conditional-call')}
  okay=not bound.intersection(forbid) and set(require)<=bound
  rows.append({'id':id,'expected':{'forbidBound':forbid,'requireBound':require},'actual':facts,'status':r['status'],'state':'pass' if okay else 'fail'})
 print(json.dumps({'version':1,'workerSha256':hashlib.sha256(worker.read_bytes()).hexdigest(),'workerExit':p.returncode,'counts':{'pass':sum(r['state']=='pass' for r in rows),'fail':sum(r['state']=='fail' for r in rows)},'results':rows},sort_keys=True))
 return int(any(r['state']=='fail' for r in rows))
if __name__=='__main__':raise SystemExit(main())
