"""Inert synthetic source-first controls for key provenance/managed SDK roles.
Actual Python AST worker and optional root graph contract; no SDK/target execution.
"""
from __future__ import annotations
import argparse,ast,collections,hashlib,json,runpy,sys,time
from pathlib import Path
R=Path(__file__).resolve().parents[1]
BOTO='import boto3\nk=boto3.client("kms")\n'
RSA='from cryptography.hazmat.primitives.asymmetric import rsa\n'
AEAD='from cryptography.hazmat.primitives.ciphers.aead import AESGCM\n'
SER='from cryptography.hazmat.primitives import serialization\n'
GEN='key=RSA_PLACEHOLDER\n'.replace('RSA_PLACEHOLDER','rsa.generate_private_key(public_exponent=65537,key_size=2048)')
KMS='python-boto3-kms'; CRYPTO='python-cryptography'
CASES=[]
def c(i,desc,source,ops,keys=(),checks=(),*,other=(),status=None):
    CASES.append(dict(id=i,description=desc,source=source,ops=ops,keys=keys,checks=checks,other=other,status=status))
def key(op,origin,role="unknown",occ=0):
    return (op,occ,origin,role)
def shared(*refs):return ("shared",refs)
def distinct(*refs):return ("distinct",refs)
def origin(op,i=0):return (op,i)
def ev(op,state,i=0):return ("evidence",(op,i),state)
def ctx(op,state,i=0):return ("context",(op,i),state)
def site(op,marker,i=0):return ("site",(op,i),marker)
def provider(op,p,i=0):return ("provider",(op,i),p)
def fam(op,f,i=0):return ("family",(op,i),f)
def noclaim(*ops):return ("absent",ops)
c('29-01','RSA generation makes private source key identity',RSA+GEN,['key-generation'],[key('key-generation','generated','private')],[fam('key-generation','RSA'),site('key-generation','rsa.generate_private_key(')])
c('29-02','KMS CreateKey metadata result preserves provider-managed handle',BOTO+'r=k.create_key()\nh=r["KeyMetadata"]["KeyId"]\nk.encrypt(KeyId=h,Plaintext=data)\n',['client-construction','create','key-selection','encrypt'],[key('create','provider-managed'),key('encrypt','provider-managed')],[shared(origin('create'),origin('encrypt')),provider('encrypt',KMS)])
c('29-03','environment reference is synthetic source site, name/value never exported',BOTO+'import os as o\nh=o.getenv("PRIVATE_ENV_KEY")\nk.encrypt(KeyId=h,Plaintext=data)\n',['client-construction','key-selection','encrypt'],[key('encrypt','environment-reference')],[site('encrypt','k.encrypt(')])
c('29-04','Path.read_bytes source reference, no actual filesystem read',SER+'from pathlib import Path\nb=Path("PRIVATE_KEY_PATH").read_bytes()\nkey=serialization.load_pem_private_key(b,password=None)\n',['private-key-import'],[key('private-key-import','file-reference','private')],[fam('private-key-import','key')])
c('29-05','synthetic literal marker not key value',AEAD+'enc=AESGCM(b"PRIVATE_KEY_LITERAL")\n',['constructor'],[key('constructor','literal-marker','symmetric')])
c('29-06','user supplied parameter origin, declaration conditional',AEAD+'def run(key):\n    return AESGCM(key)\n',['constructor'],[key('constructor','user-supplied','symmetric')],[ev('constructor','conditional-call')])
c('29-07','exact HKDF derived source key reused',AEAD+'from cryptography.hazmat.primitives.kdf.hkdf import HKDF\nh=HKDF(algorithm=a,length=32,salt=s,info=i)\nk=h.derive(data)\ne=AESGCM(k)\n',['key-derivation','constructor'],[key('key-derivation','derived','symmetric'),key('constructor','derived','symmetric')],[shared(origin('key-derivation'),origin('constructor'))])
c('29-08','imported public key not private or inferred RSA',SER+'pub=serialization.load_pem_public_key(raw)\n',['public-key-import'],[key('public-key-import','imported','public')],[fam('public-key-import','key')])
c('29-09','opaque callback source remains unknown key origin',AEAD+'k=source()\ne=AESGCM(k)\n',['constructor'],[key('constructor','unknown','symmetric')])
c('29-10','direct one-field constructor capture preserves source identity',AEAD+'class Holder:\n    def __init__(self,key):\n        self.key=key\nk=AESGCM.generate_key(bit_length=256)\nh=Holder(k)\ne=AESGCM(h.key)\n',['key-generation','constructor'],[key('constructor','generated','symmetric')],[shared(origin('key-generation'),origin('constructor'))])
c('29-11','simple no-arg factory returned identity reanchored to caller',AEAD+'def make():\n    return AESGCM.generate_key(bit_length=256)\na=make()\nb=make()\nx=AESGCM(a)\ny=AESGCM(b)\n',['constructor','constructor','key-generation'],[key('constructor','generated','symmetric',0),key('constructor','generated','symmetric',1)],[distinct(origin('constructor',0),origin('constructor',1)),ev('key-generation','conditional-call')])
c('29-12','tuple destructuring exact positions, no same-value conflation',AEAD+'a,b=(AESGCM.generate_key(bit_length=128),AESGCM.generate_key(bit_length=256))\nx=AESGCM(a)\ny=AESGCM(b)\n',['key-generation','key-generation','constructor','constructor'],[key('constructor','generated','symmetric',0),key('constructor','generated','symmetric',1)],[shared(origin('key-generation',0),origin('constructor',0)),shared(origin('key-generation',1),origin('constructor',1)),distinct(origin('constructor',0),origin('constructor',1))])
c('29-13','literal dictionary field retains key origin',AEAD+'k=AESGCM.generate_key(bit_length=256)\nd={"PRIVATE_FIELD":k}\ne=AESGCM(d["PRIVATE_FIELD"])\n',['key-generation','constructor'],[key('constructor','generated','symmetric')],[shared(origin('key-generation'),origin('constructor'))])
c('29-14','opaque dispatcher result cannot manufacture provider/key lineage',AEAD+'def run(dispatch):\n    key=dispatch()\n    return AESGCM(key)\n',['constructor'],[key('constructor','unknown','symmetric')],[ev('constructor','conditional-call')])
c('29-15','unverified injection annotation/parameter not active provider selection',AEAD+'def inject(key=Depends(provider)):\n    return AESGCM(key)\n',['constructor'],[key('constructor','user-supplied','symmetric')],[ev('constructor','conditional-call')])
c('29-16','literal mapping selection only; dynamic selector unknown',AEAD+'a=AESGCM.generate_key(bit_length=256)\nb=AESGCM.generate_key(bit_length=256)\nd={"one":a,"two":b}\nx=AESGCM(d["one"])\ny=AESGCM(d[choice])\n',['key-generation','key-generation','constructor','constructor'],[key('constructor','generated','symmetric',0),key('constructor','unknown','symmetric',1)],[shared(origin('key-generation',0),origin('constructor',0)),distinct(origin('constructor',0),origin('constructor',1))])
c('29-17','unmodeled cross-module transfer does not infer same key',AEAD+'from peer import key\ne=AESGCM(key)\n',['constructor'],[key('constructor','unknown','symmetric')],other=(('peer.py',AEAD+'key=AESGCM.generate_key(bit_length=256)\n'),))
c('29-18','conflicting branch origins withheld',AEAD+'import os\nif flag:\n    k=os.getenv("PRIVATE_ENV")\nelse:\n    k=AESGCM.generate_key(bit_length=256)\ne=AESGCM(k)\n',['key-generation','constructor'],[key('constructor','unknown','symmetric')],[ev('key-generation','conditional-call')])
c('29-19','opaque identity repeated consumption preserves first source site',BOTO+'h=k.create_key()["KeyMetadata"]["KeyId"]\nk.encrypt(KeyId=h,Plaintext=x)\nk.decrypt(KeyId=h,CiphertextBlob=y)\n',['client-construction','create','key-selection','encrypt','key-selection','decrypt'],[key('encrypt','provider-managed'),key('decrypt','provider-managed')],[shared(origin('create'),origin('encrypt'),origin('decrypt'))])
c('29-20','private export call inventoried, material/literals suppressed',RSA+GEN+'key.private_bytes(encoding=enc,format=fmt,encryption_algorithm=alg)\n',['key-generation','key-export'],[key('key-export','generated','private')],[shared(origin('key-generation'),origin('key-export'))])
c('29-21','serialized key loader family unspecified, no algorithm inference',SER+'k=serialization.load_der_private_key(data,password=None)\n',['private-key-import'],[key('private-key-import','imported','private')],[fam('private-key-import','key')])
c('29-22','public key cannot imply signing role; wrong purpose explicitly unknown',RSA+GEN+'pub=key.public_key()\npub.sign(data)\n',['key-generation','public-key','sign'],[key('public-key','derived','public')],[ev('sign','unknown'),distinct(origin('key-generation'),origin('public-key'))],status='partial')
c('29-23','test handle context separate from application source',AEAD+'def test_handle():\n    k=AESGCM.generate_key(bit_length=256)\n    return AESGCM(k)\n',['key-generation','constructor'],[key('constructor','generated','symmetric')],[ctx('key-generation','test'),ctx('constructor','test')])
c('29-24','source generated local vs provider-managed key; persistence not observed',AEAD+BOTO+'a=AESGCM.generate_key(bit_length=256)\nb=k.create_key()\n',['client-construction','key-generation','create'],[key('key-generation','generated','symmetric'),key('create','provider-managed')],[distinct(origin('key-generation'),origin('create'))])
c('29-25','public projection has distinct source role and identity',RSA+GEN+'p=key.public_key()\np.verify(sig,data,pad,alg)\n',['key-generation','public-key','verify'],[key('public-key','derived','public'),key('verify','derived','public')],[shared(origin('public-key'),origin('verify')),distinct(origin('key-generation'),origin('verify'))])
c('29-26','equal literal markers at distinct sites must not merge',AEAD+'x=AESGCM(b"PRIVATE_SAME")\ny=AESGCM(b"PRIVATE_SAME")\n',['constructor','constructor'],[key('constructor','literal-marker','symmetric',0),key('constructor','literal-marker','symmetric',1)],[distinct(origin('constructor',0),origin('constructor',1))])
c('29-27','recursive local factory bounded, result unknown',AEAD+'def make():\n    return make()\na=make()\nx=AESGCM(a)\n',['constructor'],[key('constructor','unknown','symmetric')],status='partial')
# Lifecycle source requests (never state transitions or successful execution).
P='KeyId="alias/PRIVATE_HANDLE"'
def lifecycle(i,desc,call,op,extra=(),checks=(),status=None):
    c(i,desc,BOTO+call+'\n',['client-construction','key-alias-selection',op,*extra],checks=checks,status=status)
c('30-01','provision source API generates opaque managed handle request',BOTO+'x=k.create_key()\n',['client-construction','create'],[key('create','provider-managed')],[provider('create',KMS)])
lifecycle('30-02','enable request only','k.enable_key('+P+')','activate')
lifecycle('30-03','on-demand rotation source request (version not verified)','k.rotate_key_on_demand('+P+')','rotate')
lifecycle('30-04','disable request only','k.disable_key('+P+')','deactivate')
c('30-05','grant revocation not key revocation',BOTO+'k.revoke_grant(KeyId="alias/PRIVATE_HANDLE",GrantId=g)\n',['client-construction'],checks=[noclaim('revoke','destroy')],status='partial')
lifecycle('30-07','cancel deletion request, not restored state','k.cancel_key_deletion('+P+')','cancel-delete-request',checks=[noclaim('restore','activate')])
lifecycle('30-08','schedule deletion request only','k.schedule_key_deletion('+P+',PendingWindowInDays=7)','delete-request',checks=[noclaim('destroy')])
lifecycle('30-09','scheduled deletion is not destruction evidence','k.schedule_key_deletion('+P+')','delete-request',checks=[noclaim('destroy')])
lifecycle('30-10','rotation policy declared, interval and active policy not asserted','k.enable_key_rotation('+P+',RotationPeriodInDays=180)','rotation-policy',checks=[ev('rotation-policy','configured'),noclaim('rotate')])
c('30-13','alias switching source request records selected target, no identity comparison',BOTO+'k.update_alias(AliasName="alias/PRIVATE_ALIAS",TargetKeyId="PRIVATE_ID")\n',['client-construction','key-selection','key-alias-selection'],[key('key-alias-selection','literal-marker')],[ev('key-alias-selection','configured')])
lifecycle('30-14','pending deletion declaration only, no observed state','k.schedule_key_deletion('+P+',PendingWindowInDays=14)','delete-request',checks=[noclaim('destroy')])
lifecycle('30-15','retention window evidence is source request only; days not exported','k.schedule_key_deletion('+P+',PendingWindowInDays=30)','delete-request')
lifecycle('30-18','source actor/operator identity unknown; no credentials or account linkage','k.enable_key('+P+')','activate',checks=[provider('activate',KMS)])
c('30-19','old/new handles remain separate, no inferred supersession',BOTO+'old=k.create_key()["KeyMetadata"]["KeyId"]\nnew=k.create_key()["KeyMetadata"]["KeyId"]\nk.update_alias(AliasName="alias/PRIVATE_ALIAS",TargetKeyId=new)\n',['client-construction','create','create','key-selection','key-alias-selection'],[key('key-alias-selection','provider-managed')],[distinct(origin('create',0),origin('create',1)),shared(origin('create',1),origin('key-alias-selection'))])
c('30-21','reader fallback branches remain conditional source requests',BOTO+'if flag:\n    k.decrypt(KeyId="alias/PRIVATE_A",CiphertextBlob=data)\nelse:\n    k.decrypt(KeyId="alias/PRIVATE_B",CiphertextBlob=data)\n',['client-construction','key-alias-selection','decrypt','key-alias-selection','decrypt'],checks=[ev('decrypt','conditional-call',0),ev('decrypt','conditional-call',1),distinct(origin('decrypt',0),origin('decrypt',1))])
c('30-22','identical alias strings at independent sites do not prove stale or same handle',BOTO+'k.encrypt(KeyId="alias/PRIVATE_SAME",Plaintext=x)\nk.encrypt(KeyId="alias/PRIVATE_SAME",Plaintext=y)\n',['client-construction','key-alias-selection','encrypt','key-alias-selection','encrypt'],checks=[distinct(origin('encrypt',0),origin('encrypt',1))])
lifecycle('30-23','disable rotation policy declaration is not deactivate key','k.disable_key_rotation('+P+')','rotation-policy-disable',checks=[ev('rotation-policy-disable','configured'),noclaim('deactivate')])
c('30-24','conflicting rotation declarations preserved, effective setting unknown',BOTO+'k.enable_key_rotation('+P+')\nk.disable_key_rotation('+P+')\n',['client-construction','key-alias-selection','rotation-policy','key-alias-selection','rotation-policy-disable'],checks=[ev('rotation-policy','configured'),ev('rotation-policy-disable','configured')])
c('30-25','source SDK and operation do not prove service owner',BOTO+'k.describe_key(KeyId="PRIVATE_ARN")\n',['client-construction','key-selection','key-read'],checks=[provider('key-read',KMS)])
c('30-26','separate regional clients and source references stay distinct', 'import boto3\na=boto3.client("kms",region_name="PRIVATE_REGION_A")\nb=boto3.client("kms",region_name="PRIVATE_REGION_B")\na.encrypt(KeyId="alias/PRIVATE_SAME",Plaintext=x)\nb.encrypt(KeyId="alias/PRIVATE_SAME",Plaintext=y)\n',['client-construction','client-construction','key-alias-selection','encrypt','key-alias-selection','encrypt'],checks=[distinct(origin('encrypt',0),origin('encrypt',1))])
lifecycle('30-27','source-only activation request no runtime confirmation','k.enable_key('+P+')','activate',checks=[ev('activate','bound-call')])
# Managed providers: source API roles, not runtime service execution.
c('31-01','aliased boto3 exact service constructor','from boto3 import client as make\nk=make(service_name="kms")\n',['client-construction'],checks=[provider('client-construction',KMS),site('client-construction','make(service_name=')])
lifecycle('31-02','GenerateDataKey result distinct from KMS wrapper key reference','k.generate_data_key('+P+',KeySpec="AES_256")','key-generation')
lifecycle('31-03','Encrypt bound call role','k.encrypt('+P+',Plaintext=data)','encrypt')
c('31-04','Decrypt may omit KeyId; no selected key identity invented',BOTO+'k.decrypt(CiphertextBlob=data)\n',['client-construction','decrypt'],checks=[('no-key',('decrypt',0))])
lifecycle('31-05','Sign source role','k.sign('+P+',Message=m,SigningAlgorithm="RSASSA_PKCS1_V1_5_SHA_256")','sign')
lifecycle('31-06','Verify source role not verification result','k.verify('+P+',Message=m,Signature=s,SigningAlgorithm="RSASSA_PKCS1_V1_5_SHA_256")','verify')
c('31-07','Alias selection is configured source reference, not selected key identity',BOTO+'k.describe_key(KeyId="alias/PRIVATE_ALIAS")\n',['client-construction','key-alias-selection','key-read'],checks=[ev('key-alias-selection','configured'),provider('key-alias-selection',KMS)])
c('31-08','Multi-region reference shape not actual region/account linkage',BOTO+'k.encrypt(KeyId="arn:aws:kms:PRIVATE_REGION:PRIVATE_ACCOUNT:key/mrk-PRIVATE_HANDLE",Plaintext=x)\n',['client-construction','multi-region-key-reference','encrypt'],checks=[ev('multi-region-key-reference','configured')])
c('31-09','lookalike module in admitted local source defeats AWS ownership',BOTO+'k.encrypt(KeyId="PRIVATE_ID",Plaintext=x)\n',[],other=(('boto3.py','def client(name):\n    return object()\n'),),status='partial')
c('31-24','envelope data-key handle exact source reused by AESGCM',AEAD+BOTO+'r=k.generate_data_key(KeyId="PRIVATE_MASTER",NumberOfBytes=32)\nkey=r["Plaintext"]\na=AESGCM(key)\na.encrypt(nonce,data,aad)\n',['client-construction','key-selection','key-generation','constructor','encrypt'],[key('key-generation','generated','symmetric'),key('constructor','generated','symmetric'),key('encrypt','generated','symmetric')],[shared(origin('key-generation'),origin('constructor'),origin('encrypt'))])
c('31-25','provider-neutral abstraction not source authority for arbitrary method', 'class KMS:\n    def encrypt(self,KeyId,Plaintext):\n        return None\nk=KMS()\nk.encrypt(KeyId="PRIVATE_ID",Plaintext=x)\n',[],checks=[noclaim('encrypt')])
c('31-26','region/account/endpoint strings never exported','import boto3\nk=boto3.client("kms",region_name="PRIVATE_REGION",endpoint_url="PRIVATE_ENDPOINT")\nk.encrypt(KeyId="PRIVATE_ACCOUNT",Plaintext=data)\n',['client-construction','key-selection','encrypt'],checks=[ev('client-construction','conditional-call'),ev('encrypt','conditional-call')])
c('31-27','explicit custom endpoint never confirms deployed service owner','import boto3\nk=boto3.client("kms",endpoint_url=url)\nk.describe_key(KeyId=key)\n',['client-construction','key-selection','key-read'],checks=[ev('key-read','conditional-call')])
# Additional independent authority, uncertainty and malformed controls.
c('KNEG-01','lexically shadowed boto3 local name cannot use imported outer authority',BOTO+'def f():\n    boto3.client("kms")\n    boto3=fake\n',['client-construction'])
c('KNEG-02','unknown service name not KMS', 'import boto3\nk=boto3.client(service)\nk.encrypt(KeyId="PRIVATE_ID",Plaintext=data)\n',[],status='partial')
c('KNEG-03','known KMS method with duplicate expanded kwargs withheld',BOTO+'k.encrypt(KeyId="PRIVATE_ID",Plaintext=data,**kw)\n',['client-construction','encrypt'],checks=[ev('encrypt','unknown')],status='partial')
c('KNEG-04','literal data-key response ciphertext not symmetric generated key proof',AEAD+BOTO+'r=k.generate_data_key(KeyId="PRIVATE_ID",KeySpec="AES_256")\na=AESGCM(r["CiphertextBlob"])\n',['client-construction','key-selection','key-generation','constructor'],checks=[ev('constructor','unknown')],status='partial')
c('KNEG-05','dict mutation invalidates propagated key identity',AEAD+'k=AESGCM.generate_key(bit_length=256)\nd={"k":k}\nd["k"]=other\nx=AESGCM(d["k"])\n',['key-generation','constructor'],[key('constructor','unknown','symmetric')],status='partial')
c('KNEG-06','qualified fake package is not external boto3', 'from fixture import boto3\nk=boto3.client("kms")\nk.encrypt(KeyId="PRIVATE_ID",Plaintext=x)\n',[])
c('KNEG-07','wrong arity/purpose remains uncertainty rather than role credit',BOTO+'k.sign(KeyId="PRIVATE_ID",Message=m)\n',['client-construction','sign'],checks=[ev('sign','unknown')],status='partial')
c('KNEG-08','module attribute mutation invalidates exact authority', 'import boto3\nboto3.client=fake\nk=boto3.client("kms")\nk.encrypt(KeyId="PRIVATE_ID",Plaintext=x)\n',[],status='partial')
c('KNEG-09','equal dictionary aliases cannot survive opaque mutation',AEAD+'k=AESGCM.generate_key(bit_length=256)\nd={"k":k}\nf(d)\nx=AESGCM(d["k"])\n',['key-generation','constructor'],[key('constructor','unknown','symmetric')],status='partial')
c('KNEG-10','provider source call under unreachable False branch withheld',BOTO+'if False:\n    k.sign(KeyId="PRIVATE_ID",Message=m,SigningAlgorithm=a)\n',['client-construction'])
c('KNEG-11','ambiguous generated data key parameters withheld',BOTO+'k.generate_data_key(KeyId="PRIVATE_ID",KeySpec="AES_256",NumberOfBytes=32)\n',['client-construction','key-generation'],checks=[ev('key-generation','unknown')],status='partial')

c('KNEG-12','X25519 private key is not a signing provider','from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey\nk=X25519PrivateKey.generate()\nk.sign(data)\n',['key-generation', 'sign'],checks=[ev('sign','unknown')],status='partial')
c('KNEG-13','RSA generation missing required arguments cannot establish key',RSA+'k=rsa.generate_private_key()\nk.sign(data)\n',['key-generation'],checks=[ev('key-generation','unknown')],status='partial')
c('KNEG-14','unknown KMS operation keyword cannot establish valid call',BOTO+'k.encrypt(KeyId="PRIVATE_ID",Plaintext=data,UnexpectedKeyword=True)\n',['client-construction', 'encrypt'],checks=[ev('encrypt','unknown')],status='partial')
c('KNEG-15','unmodeled boolean expression walrus invalidates client ownership',BOTO+'flag and (k:=fake)\nk.encrypt(KeyId="PRIVATE_ID",Plaintext=data)\n',['client-construction'],status='partial')
c('KNEG-16','return in constant branch stops subsequent source-only body',BOTO+'def f():\n    if True:return None\n    k.encrypt(KeyId="PRIVATE_ID",Plaintext=data)\n',['client-construction'])
c('KNEG-17','both branch returns stop subsequent source-only body',BOTO+'def f():\n    if flag:return None\n    else:return None\n    k.encrypt(KeyId="PRIVATE_ID",Plaintext=data)\n',['client-construction'])
c('KNEG-18','explicit key member mutation invalidates later crypto authority','from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey\nk=Ed25519PrivateKey.generate()\nk.sign=other\nk.sign(data)\n',['key-generation'],status='partial')
c('KNEG-19','source op wrong arity is explicitly uncertain',RSA+GEN+'key.sign(data)\n',['key-generation', 'sign'],checks=[ev('sign','unknown')],status='partial')
c('KNEG-20','known public output requires direct no-argument call',RSA+GEN+'key.public_key(extra)\n',['key-generation', 'public-key'],checks=[ev('public-key','unknown')],status='partial')
c('KNEG-21','arbitrary unknown AESGCM keyword withheld',AEAD+'key=AESGCM.generate_key(bit_length=256)\na=AESGCM(key,unknown=True)\n',['key-generation', 'constructor'],checks=[ev('constructor','unknown')],status='partial')
c('KNEG-22','opaque function receiving private key withholds later receiver authority',RSA+GEN+'f(key)\nkey.sign(data,pad,alg)\n',['key-generation'],status='partial')

c('KNEG-23','nested callbacks cannot inherit outer module over lexical shadow','import boto3\ndef outer():\n    boto3=fake\n    def inner():\n        c=boto3.client("kms")\n        c.encrypt(KeyId="PRIVATE_ID",Plaintext=x)\n    return inner\n',[])
c('KNEG-24','arbitrary boto3 client keyword cannot establish SDK constructor','import boto3\nk=boto3.client("kms",UnknownKeyword=True)\nk.encrypt(KeyId="PRIVATE_ID",Plaintext=x)\n',[],status='partial')
c('KNEG-25','unsupported-loop module attribute write invalidates later authority','import boto3\nfor x in seq:\n    boto3.client=fake\nk=boto3.client("kms")\nk.encrypt(KeyId="PRIVATE_ID",Plaintext=x)\n',[],status='partial')
c('KNEG-26','class descriptor mutation prevents constructor-capture authority','from cryptography.hazmat.primitives.ciphers.aead import AESGCM\nclass Holder:\n    def __init__(self,key):self.key=key\nk=AESGCM.generate_key(bit_length=256)\nHolder.__init__=fake\nh=Holder(k)\na=AESGCM(h.key)\n',['key-generation', 'constructor'],keys=[key('constructor','unknown','symmetric')],status='partial')
c('KNEG-27','custom botocore session is not a verified external KMS client','import boto3\ns=boto3.Session(botocore_session=mock)\nk=s.client("kms")\nk.encrypt(KeyId="PRIVATE_ID",Plaintext=x)\n',[],status='partial')

c('32-07','PEM path hint remains source-only loader role','from pathlib import Path\nfrom cryptography.hazmat.primitives import serialization\nk=serialization.load_pem_private_key(Path("PRIVATE_PEM_PATH").read_bytes(),password=None)\n',['private-key-import'],keys=[key('private-key-import','file-reference','private')])
c('32-16','remote signing source API explicit but endpoint/provider deployment unknown','import boto3\nk=boto3.client("kms",endpoint_url=url)\nk.sign(KeyId="PRIVATE_REMOTE",Message=data,SigningAlgorithm=alg)\n',['client-construction', 'key-selection', 'sign'],checks=[ev('sign','conditional-call'),provider('sign',KMS)])
c('32-19','private export request does not prove exportability setting','from cryptography.hazmat.primitives.asymmetric import rsa\nk=rsa.generate_private_key(public_exponent=65537,key_size=2048)\nk.private_bytes(encoding=enc,format=fmt,encryption_algorithm=alg)\n',['key-generation', 'key-export'],keys=[key('key-export','generated','private')])
c('32-20','KeyUsage declaration no enforced policy proof','import boto3\nk=boto3.client("kms")\nk.create_key(KeyUsage="SIGN_VERIFY",KeySpec="RSA_2048")\n',['client-construction', 'create'],checks=[noclaim('sign','verify','encrypt')])
c('32-27','custom endpoint and regional reference are never in local/restricted graph','import boto3\nk=boto3.client("kms",endpoint_url="PRIVATE_ENDPOINT_27",region_name="PRIVATE_REGION_27")\nk.encrypt(KeyId="arn:aws:kms:PRIVATE_REGION_27:PRIVATE_ACCOUNT_27:key/mrk-PRIVATE_KEY_27",Plaintext=x)\n',['client-construction', 'multi-region-key-reference', 'encrypt'],checks=[ev('encrypt','conditional-call')])

def input_file(i,path,s):
    return {"ordinal":i,"sha256":hashlib.sha256(s.encode()).hexdigest(),"path":path,"language":"python","source":s}
def ref(facts,reference):
    op,i=reference;return [f for f in facts if f["operation"]==op][i]
def pos(f):
    k=f.get("key")
    return (k["ordinal"],k["line"],k["column"]) if k else None
def point(s,marker):
    n=s.index(marker);p=s[:n]
    return p.count("\n")+1,len(p.rsplit("\n",1)[-1].encode("utf-16-le"))//2+1
def verify(case,rows):
    row=rows[0];f=row["facts"]
    try:
        ok=collections.Counter(x["operation"] for x in f)==collections.Counter(case["ops"])
        for op,occ,origin,role in case["keys"]:
            k=ref(f,(op,occ)).get("key",{});ok=ok and k.get("origin")==origin and k.get("role")==role
        for typ,*x in case["checks"]:
            if typ in ("shared","distinct"):
                ps=[pos(ref(f,r)) for r in x[0]];ok=ok and None not in ps and (len(set(ps))==1 if typ=="shared" else len(set(ps))==len(ps))
            elif typ=="absent":ok=ok and not(set(x[0])&{r["operation"] for r in f})
            elif typ=="no-key":ok=ok and "key" not in ref(f,x[0])
            elif typ=="site":
                r=ref(f,x[0]);ok=ok and (r["line"],r["column"])==point(case["source"],x[1])
            else:ok=ok and ref(f,x[0]).get(typ)==x[1]
        if case["status"]:ok=ok and row["status"]==case["status"]
    except (KeyError,IndexError,TypeError):ok=False
    raw=json.dumps(rows,ensure_ascii=True,sort_keys=True)
    privacy="PRIVATE_" not in raw and not any("path" in x or "source" in x for x in f)
    return {"id":case["id"],"state":"pass" if ok and privacy else "fail","status":row["status"],"reason":row["reason"],"privacy":privacy,"facts":f,"expectedOperations":case["ops"]}
def main():
    p=argparse.ArgumentParser();p.add_argument('--output',type=Path,required=True);p.add_argument('--baseline-scanner',type=Path);p.add_argument('--model',type=Path);p.add_argument('--case',action='append',default=[]);a=p.parse_args()
    start=time.monotonic();results=[]
    if a.baseline_scanner:
        W=runpy.run_path(str(a.baseline_scanner/'src/lib/python-flow.py'))
        for case in CASES:
            if a.case and case["id"] not in a.case:continue
            s=case["source"];out=W["analyze_flow"](ast.parse(s),s,"case.py")
            # Actual legacy transport lacked this structured handle graph.
            # Keep legacy call counts (not converted into imagined facts).
            r={"id":case["id"],"legacyBoundCalls":len(out["calls"]),"legacyUnresolved":out["unresolvedCalls"],"structuredKeyFacts":0}
            results.append(r)
        out={"version":1,"mode":"native legacy AST flow, no structured key adapter","tests":results}
    else:
        W=runpy.run_path(str(R/'scripts/xxl/key_inventory.py'));M=runpy.run_path(str(a.model)) if a.model else None
        for case in CASES:
            if a.case and case["id"] not in a.case:continue
            src=[input_file(1,"case.py",case["source"])]+[input_file(i+2,p,s) for i,(p,s) in enumerate(case["other"])]
            rows=W["analyze"](src);r=verify(case,rows)
            if M is not None:
                try:
                    facts=[f for row in rows for f in row["facts"]];cov=[{"ordinal":row["ordinal"],"language":"python","status":row["status"],"reason":row["reason"]} for row in rows]
                    local=M["build"](facts,cov);restricted=M["restrict"](local);M["validate"](restricted)
                    safe="PRIVATE_" not in json.dumps(local)+json.dumps(restricted) and all(x.get("position") is None for x in restricted["components"] if "position" in x)
                    r["graphValidation"]=safe
                    if case["id"]=="30-27":
                        r["runtimeAbsence"]=local["deploymentEvidence"]=="not-collected" and local["humanReview"]=="pending" and local["score"] is None
                        if not r["runtimeAbsence"]:r["state"]="fail"
                    if not safe:r["state"]="fail"
                except (ValueError,TypeError,KeyError):
                    r["graphValidation"]=False;r["state"]="fail"
            results.append(r)
        out={"version":1,"mode":"native CPython AST source-only; synthetic fixtures; no installed SDK claim","tests":results,"pass":sum(r["state"]=="pass" for r in results),"fail":sum(r["state"]=="fail" for r in results)}
    out["elapsedSeconds"]=round(time.monotonic()-start,3)
    with a.output.open("x") as f:json.dump(out,f,sort_keys=True,indent=2);f.write("\n")
    print(json.dumps({"cases":len(results),"failIds":[r["id"] for r in results if r.get("state")=="fail"]}))
    return int(out.get("fail",0)!=0)
if __name__=="__main__":raise SystemExit(main())
