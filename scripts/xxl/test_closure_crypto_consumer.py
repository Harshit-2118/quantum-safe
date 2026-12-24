"""Inert source-first product CLI cases for TLS, PQC, key provenance & KDF.
One admitted local scan per language group. No scanned code is executed.
"""
import argparse,hashlib,json,subprocess,sys,tempfile
from pathlib import Path
p=argparse.ArgumentParser();p.add_argument('--root',type=Path,default=Path(__file__).resolve().parents[2]);a=p.parse_args();R=a.root.resolve()
A=[sys.executable,'-I','-S','-B',str(R/'scripts/advanced-inventory.py')]
P='import requests as r\n';H='import httpx as h\n';U='import ssl as s\nfrom urllib import request as u\n';N='import * as https from "node:https";\n';C='import * as c from "node:crypto";\n'
K='from cryptography.hazmat.primitives.asymmetric.mlkem import MLKEM768PrivateKey as K\n';S='from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PrivateKey as K\n'
B='import boto3\nk=boto3.client("kms")\n';E='from cryptography.hazmat.primitives.ciphers.aead import AESGCM\n';RSA='from cryptography.hazmat.primitives.asymmetric import rsa\n';SER='from cryptography.hazmat.primitives import serialization as s\n'
BC='import bcrypt as b\n';AR='from argon2 import low_level as a\n';HASH='import hashlib as h\n'
cases=[]
def t(id,ext,s,expected,fn):cases.append((id,ext,s,expected,fn))
def pol(ops,consumer,setting,value=None):return [o for o in ops if (o['policy'] or {}).get('consumer')==consumer and (o['policy'] or {}).get('setting')==setting and (value is None or o['policy']['value']==value)]
def contains(ops,operation,family,parameter=None,ev=None):return any(o['operation']==operation and o['family']==family and (parameter is None or o['parameter']==parameter) and (ev is None or o['evidence']==ev) for o in ops)
def definite(ops,families):return [o for o in ops if o['family'] in families and o['evidence'] in ('bound-call','conditional-call')]
def d(ops,kind):return [o['detail'] for o in ops if (o['detail'] or {}).get('kind')==kind]
def par(ops,kind,k,v):return any(r.get('parameters',{}).get(k)==v for r in d(ops,kind))
def unk(ops,kind,k):return any(k in r.get('unknownParameters',[]) or k not in r.get('parameters',{}) for r in d(ops,kind))
def pq(ops):return [o for o in ops if o['family'] in ('ML-KEM','ML-DSA','SLH-DSA')]
def src(v,o):return [r for r in v if r['operation']==o]
def keys(g,op):
 by={r['id']:r for r in g['components']}
 ids={r['id'] for r in g['components'] if r['kind']=='operation' and r['operation']==op}
 return [by[e['to']] for e in g['relationships'] if e['from'] in ids and by[e['to']]['kind']=='key']
# TLS consumer source cases exact role + configured vs unresolved.
t('63-01','py',P+'client=r.Session()\nclient.verify=False\nclient.get(endpoint)\n','requests session trust disabled at concrete get',lambda o,g,c:bool(pol(o,'python.requests.request','trust-chain','disabled')))
t('63-02','py','r=opaque\nclient=r.Session()\nclient.verify=False\nclient.get(endpoint)\n','local Session lookalike does not establish requests trust',lambda o,g,c:not pol(o,'python.requests.request','trust-chain'))
t('63-03','py',P+'client=r.Session()\nclient.verify=flag\nclient.get(endpoint)\n','dynamic session verify retained as unknown',lambda o,g,c:bool(pol(o,'python.requests.request','trust-chain','unknown')))
t('63-04','py',H+'client=h.Client(verify=False)\nclient.post(endpoint)\n','httpx concrete client request trust policy',lambda o,g,c:bool(pol(o,'python.httpx.request','trust-chain','disabled')))
t('63-05','py',H+'client=h.Client(verify=False)\nclient=other\nclient.get(endpoint)\n','rebound client receiver cannot carry stale TLS policy',lambda o,g,c:not pol(o,'python.httpx.request','trust-chain'))
t('63-06','py',H+'client=h.Client(verify=unknown)\nclient.get(endpoint)\n','opaque httpx verify remains unknown',lambda o,g,c:bool(pol(o,'python.httpx.request','trust-chain','unknown')))
t('63-07','py',U+'ctx=s.create_default_context()\nu.urlopen(endpoint,context=ctx)\n','urllib receives explicit SSL context',lambda o,g,c:bool(pol(o,'python.urllib.urlopen','context','supplied')))
t('63-08','py',U+'ctx=s.create_default_context()\nu=local\nu.urlopen(endpoint,context=ctx)\n','urllib name rebound no context credit',lambda o,g,c:not pol(o,'python.urllib.urlopen','context'))
t('63-09','py',U+'ctx=runtime()\nu.urlopen(endpoint,context=ctx)\n','opaque urllib context cannot prove trust',lambda o,g,c:bool(pol(o,'python.urllib.urlopen','trust-chain','unknown')) or bool(pol(o,'python.urllib.urlopen','context','unknown')))
t('63-10','ts',N+'const agent=new https.Agent({rejectUnauthorized:false});https.get({agent});','Node Agent reaches get consumer',lambda o,g,c:bool(pol(o,'node.https.get','agent','supplied')))
t('63-11','ts','const https=fake;const agent=new https.Agent({rejectUnauthorized:false});https.get({agent});','local Agent lookalike no trusted provider',lambda o,g,c:not pol(o,'node.https.get','agent'))
t('63-12','ts',N+'const agent=runtime;https.request({agent});','opaque agent selection unknown',lambda o,g,c:bool(pol(o,'node.https.request','agent','unknown')))
# No verified dispatcher support. Negative and uncertainty checks remain useful;
# positive 63-13 intentionally unresolved, not credited by absent support.
t('63-14','ts','const fetch=fake;fetch(url,{dispatcher:local});','lookalike dispatcher has no Node TLS policy credit',lambda o,g,c:not any(v['family']=='TLS' for v in o))
t('63-15','ts','fetch(url,{dispatcher:opaque});','opaque dispatcher explicitly partial, no fabricated TLS',lambda o,g,c:c['status']=='partial' and not any(v['family']=='TLS' for v in o))
def protocol(records):return json.dumps(dict(version=1,kind='quantumsafe-protocol-declaration',records=records))
def policy(**kw):return dict(kind='policy',role='server',groupMode='explicit',groups=['X25519MLKEM768','X25519'],disabledGroups=[],minVersion='TLS1.3',maxVersion='TLS1.3',override='none',scope='service-default')|kw
def hop(fr,to,typ):return {'kind':'hop','from':fr,'to':to,'transport':typ}
def detail(ops,kind):return [r['protocolDetail'] for r in ops if (r['protocolDetail'] or {}).get('kind')==kind]
t('63-25','qs-protocol.json',protocol([hop('ingress','origin','TLS')]),'explicit reverse-proxy hop configured only; no observed deployment',lambda o,g,c:any(x['from']=='ingress' and x['to']=='origin' and x['transport']=='TLS' and not x['observed'] for x in detail(o,'hop-declaration')))
t('63-26','qs-protocol.json',protocol([hop('ingress','origin','HTTP')]),'explicit clear hop not promoted to TLS',lambda o,g,c:any(x['transport']=='HTTP' for x in detail(o,'hop-declaration')) and not any(x['family']=='TLS' for x in o))
t('63-27','qs-protocol.json',protocol([hop('ingress','unknown','TLS')]),'missing hop endpoint remains partial and unobserved',lambda o,g,c:c['status']=='partial' and any(x['state']=='partial' and not x['observed'] for x in detail(o,'hop-declaration')))
# PQC source calls distinguish family, parameter, role, ownership and uncertain state.
t('64-01','py',K+'pub=K.generate().public_key()\nct,secret=pub.encapsulate()\n','ML-KEM-768 encapsulation requires public receiver',lambda o,g,c:contains(o,'encapsulation','ML-KEM','ML-KEM-768','bound-call'))
t('64-02','py',K+'priv=K.generate()\npriv.encapsulate()\n','private receiver not definite encapsulation',lambda o,g,c:not contains(o,'encapsulation','ML-KEM','ML-KEM-768','bound-call'))
t('64-03','py',K+'pub=K.generate().public_key()\nopaque(pub)\npub.encapsulate()\n','escaped key receiver withholds definite encapsulation',lambda o,g,c:contains(o,'key-generation','ML-KEM','ML-KEM-768','bound-call') and not contains(o,'encapsulation','ML-KEM','ML-KEM-768','bound-call'))
t('64-04','py',K+'priv=K.generate()\npriv.decapsulate(ciphertext)\n','ML-KEM known private decapsulation',lambda o,g,c:contains(o,'decapsulation','ML-KEM','ML-KEM-768','bound-call'))
t('64-05','py',K+'pub=K.generate().public_key()\npub.decapsulate(ciphertext)\n','public receiver cannot establish private decapsulation',lambda o,g,c:not contains(o,'decapsulation','ML-KEM','ML-KEM-768','bound-call'))
t('64-06','py',K+'priv=K.generate()\nif flag:priv=opaque\npriv.decapsulate(ciphertext)\n','merged opaque receiver cannot retain stale decapsulation certainty',lambda o,g,c:contains(o,'key-generation','ML-KEM','ML-KEM-768','bound-call') and not contains(o,'decapsulation','ML-KEM','ML-KEM-768','bound-call'))
t('64-07','py',S+'priv=K.generate()\npriv.sign(data)\n','ML-DSA sign known private key',lambda o,g,c:contains(o,'sign','ML-DSA','ML-DSA-65','bound-call'))
t('64-08','py',S+'pub=K.generate().public_key()\npub.sign(data)\n','ML-DSA public key sign withheld',lambda o,g,c:not contains(o,'sign','ML-DSA','ML-DSA-65','bound-call'))
t('64-09','py',S+'priv=K.generate()\npriv=callback(priv)\npriv.sign(data)\n','opaque callback return not known signing key',lambda o,g,c:contains(o,'key-generation','ML-DSA','ML-DSA-65','bound-call') and not contains(o,'sign','ML-DSA','ML-DSA-65','bound-call'))
t('64-10','py',S+'pub=K.generate().public_key()\npub.verify(sig,data)\n','ML-DSA public key verification source call',lambda o,g,c:contains(o,'verify','ML-DSA','ML-DSA-65','bound-call'))
t('64-11','py',S+'priv=K.generate()\npriv.verify(sig,data)\n','ML-DSA private key verification not definite',lambda o,g,c:not contains(o,'verify','ML-DSA','ML-DSA-65','bound-call'))
t('64-12','py',S+'pub=K.generate().public_key()\npub=unknown\npub.verify(sig,data)\n','rebound verifier unknown; original generation retained',lambda o,g,c:contains(o,'key-generation','ML-DSA','ML-DSA-65','bound-call') and not contains(o,'verify','ML-DSA','ML-DSA-65','bound-call'))
t('64-13','ts',C+'c.generateKeyPairSync("slh-dsa-sha2-192f");','exact standardized SLH parameter set in Node declaration',lambda o,g,c:contains(o,'key-generation','SLH-DSA','SLH-DSA-SHA2-192f','bound-call'))
t('64-14','ts',C+'c.generateKeyPairSync("sphincs-sha2-192f");','historical name not silently standardized',lambda o,g,c:not definite(o,('SLH-DSA',)))
t('64-15','ts',C+'let family=flag?"slh-dsa-shake-192f":"slh-dsa-sha2-192f";c.generateKeyPairSync(family);','dynamic contradictory parameter selection not resolved',lambda o,g,c:not definite(o,('SLH-DSA',)))
t('64-16','qs-protocol.json',protocol([policy(role='client')]),'hybrid group configured not negotiated or observed',lambda o,g,c:any('X25519MLKEM768' in q['configuredGroups'] and q['negotiatedGroup'] is None and not q['observed'] for q in detail(o,'policy-declaration')))
t('64-17','qs-protocol.json',protocol([policy(groups=['X25519'])]),'classical-only configured group does not imply hybrid',lambda o,g,c:all('X25519MLKEM768' not in q['configuredGroups'] for q in detail(o,'policy-declaration')) and bool(detail(o,'policy-declaration')))
t('64-18','qs-protocol.json',protocol([policy(groups=['X25519MLKEM768'],disabledGroups=['X25519MLKEM768'])]),'contradictory configured hybrid selection remains conflicting',lambda o,g,c:c['status']=='partial' and any(x['state']=='conflicting' and x['negotiatedGroup'] is None for x in detail(o,'policy-declaration')))
t('64-19','ts',C+'c.generateKeyPairSync("ml-kem-1024");','current standardized identifier resolved',lambda o,g,c:contains(o,'key-generation','ML-KEM','ML-KEM-1024','bound-call'))
t('64-20','ts',C+'c.generateKeyPairSync("kyber1024");','legacy Kyber name not inferred to be ML-KEM',lambda o,g,c:not definite(o,('ML-KEM',)))
t('64-21','ts',C+'c.generateKeyPairSync(runtimeInput);','runtime selected name not definite standardized algorithm',lambda o,g,c:not definite(o,('ML-KEM','ML-DSA','SLH-DSA')))
t('64-22','ts',C+'c.generateKeyPairSync("ml-kem-512");','documented Node provider source evidence not installed version proof',lambda o,g,c:any(x['provider']=='node-crypto' and x['parameter']=='ML-KEM-512' and x['evidence']=='bound-call' for x in o) and all(x['version'] is None for x in g['components'] if x['kind']=='library'))
t('64-23','py','from cryptography.hazmat.primitives.asymmetric.mlkem import MLKEM512PrivateKey\nMLKEM512PrivateKey.generate()\n','unsupported pinned Python declaration not resolved',lambda o,g,c:not definite(o,('ML-KEM',)))
t('64-24','py','import oqs\noqs.KeyEncapsulation("ML-KEM-768")\n','unverified provider withheld',lambda o,g,c:not definite(o,('ML-KEM',)))
# Negotiated evidence belongs to no source declaration. Positive means configured only;
# unsupported negotiation field is rejected by the graph, not counted as verified.
t('64-26','qs-protocol.json',protocol([policy()|{'negotiatedGroup':'X25519MLKEM768'}]),'injected negotiatedGroup rejected by closed declaration',lambda o,g,c:c['status'] in ('partial','rejected','unsupported') and not o)
t('64-27','qs-protocol.json',protocol([policy(override='environment-reference')]),'unresolved override retains no negotiated result',lambda o,g,c:c['status']=='partial' and any(q['state']=='partial' and not q['observed'] and q['negotiatedGroup'] is None for q in detail(o,'policy-declaration')))
# Key and provenance real CLI cases; inspect typed graph edges.
def kkey(g,o):return keys(g,o)
def origin(g,o,v):return any(x['origin']==v for x in kkey(g,o))
t('65-01','py',RSA+'x=rsa.generate_private_key(public_exponent=65537,key_size=2048)\n','exact generated private key source node',lambda o,g,c:origin(g,'key-generation','generated') and any(k['role']=='private' for k in kkey(g,'key-generation')))
t('65-02','py','rsa=fake\nx=rsa.generate_private_key(public_exponent=65537,key_size=2048)\n','mock generator no generated key claim',lambda o,g,c:not origin(g,'key-generation','generated'))
t('65-03','py',RSA+'x=rsa.generate_private_key(public_exponent=65537)\n','incomplete constructor cannot produce generated key',lambda o,g,c:not origin(g,'key-generation','generated') and c['status']=='partial')
t('65-04','py',SER+'x=s.load_pem_private_key(blob,password=None)\n','bound importer private opaque reference',lambda o,g,c:origin(g,'private-key-import','imported'))
t('65-05','py',SER+'s=fake\nx=s.load_pem_private_key(blob,password=None)\n','rebound serialization receiver no import claim',lambda o,g,c:not kkey(g,'private-key-import'))
t('65-06','py',SER+'x=s.load_pem_private_key(blob)\n','missing required password arg unresolved import',lambda o,g,c:not kkey(g,'private-key-import') and c['status']=='partial')
t('65-10','py',B+'k.rotate_key_on_demand(KeyId=alias)\n','rotation source request distinct from destruction',lambda o,g,c:contains(o,'rotate','KMS') and not contains(o,'destroy','KMS'))
t('65-11','py','k=fake\nk.rotate_key_on_demand(KeyId=alias)\n','mock rotate call no provider authority',lambda o,g,c:not contains(o,'rotate','KMS'))
t('65-12','py',B+'k.rotate_key_on_demand()\n','missing KeyId cannot establish rotation target',lambda o,g,c:any(r['operation']=='rotate' and r['evidence']=='unknown' for r in o) and c['status']=='partial')
t('65-13','py',B+'k.disable_key(KeyId=alias)\n','retirement source disable request distinct from destruction',lambda o,g,c:contains(o,'deactivate','KMS') and not contains(o,'destroy','KMS'))
t('65-14','py',B+'k.disable_key_rotation(KeyId=alias)\n','rotation-policy disable not retirement',lambda o,g,c:contains(o,'rotation-policy-disable','KMS') and not contains(o,'deactivate','KMS'))
t('65-15','py',B+'k.disable_key(opaque)\n','invalid positional key request unknown',lambda o,g,c:any(r['operation']=='deactivate' and r['evidence']=='unknown' for r in o))
t('65-16','py',B+'k.describe_key(KeyId="alias/PRIVATE_FIXTURE")\n','explicit configured alias source reference with no key bytes',lambda o,g,c:any(r['operation']=='key-alias-selection' and r['evidence']=='configured' for r in o))
t('65-17','py',B+'k.describe_key(KeyId="not-alias")\n','ordinary key reference not classified as alias',lambda o,g,c:contains(o,'key-selection','KMS') and not contains(o,'key-alias-selection','KMS'))
t('65-18','py',B+'k.describe_key(KeyId=unknown)\n','dynamic identifier source reference without inferred alias',lambda o,g,c:contains(o,'key-selection','KMS') and not contains(o,'key-alias-selection','KMS'))
# KDF actual bound details from consumer projection, not manual policy assertion.
t('66-01','py',BC+'cost=14\nb.gensalt(rounds=cost)\n','bcrypt configured cost through constant binding',lambda o,g,c:par(o,'password','rounds',14))
t('66-02','py',BC+'b=local\nb.gensalt(rounds=14)\n','mock bcrypt no cost detail',lambda o,g,c:not d(o,'password'))
t('66-03','py',BC+'cost=flag and 14\nb.gensalt(rounds=cost)\n','unresolved cost not promoted to literal',lambda o,g,c:unk(o,'password','rounds') and not par(o,'password','rounds',14))
t('66-04','py',AR+'memory=49152\na.hash_secret(p,s,3,memory,2,32,a.Type.ID)\n','Argon2 memory expressed in KiB through constant',lambda o,g,c:par(o,'password','memoryKiB',49152))
t('66-05','py',AR+'a=local\na.hash_secret(p,s,3,49152,2,32,a.Type.ID)\n','lookalike argon2 no memory detail',lambda o,g,c:not d(o,'password'))
t('66-06','py',AR+'memory=runtime\na.hash_secret(p,s,3,memory,2,32,a.Type.ID)\n','opaque memory absent from literal parameter evidence',lambda o,g,c:unk(o,'password','memoryKiB'))
t('66-07','py',AR+'parallel=4\na.hash_secret_raw(p,s,2,32768,parallel,24,a.Type.ID)\n','Argon2 parallelism through constant alias',lambda o,g,c:par(o,'password','parallelism',4))
t('66-08','py',AR+'a=other\na.hash_secret_raw(p,s,2,32768,4,24,a.Type.ID)\n','shadowed Argon2 no concurrency claim',lambda o,g,c:not d(o,'password'))
t('66-09','py',AR+'a.hash_secret_raw(p,s,2,32768,opaque,24,a.Type.ID)\n','dynamic parallelism not known',lambda o,g,c:unk(o,'password','parallelism'))
t('66-10','py',HASH+'rounds=187001\nh.pbkdf2_hmac("sha256",p,s,rounds,24)\n','PBKDF2 bound iterations exact',lambda o,g,c:par(o,'kdf','iterations',187001))
t('66-11','py',HASH+'h=mock\nh.pbkdf2_hmac("sha256",p,s,187001,24)\n','rebound hashlib no PBKDF2 detail',lambda o,g,c:not d(o,'kdf'))
t('66-12','py',HASH+'h.pbkdf2_hmac("sha256",p,s,cost,24)\n','dynamic PBKDF2 rounds explicit unknown',lambda o,g,c:unk(o,'kdf','iterations'))
t('66-13','ts',C+'const rounds=8192;c.scryptSync(p,s,32,{N:rounds,r:8,p:2});','scrypt N bound literal',lambda o,g,c:par(o,'kdf','N',8192))
t('66-14','ts','const c=fake;c.scryptSync(p,s,32,{N:8192,r:8,p:2});','lookalike scrypt no KDF detail',lambda o,g,c:not d(o,'kdf'))
t('66-15','ts',C+'c.scryptSync(p,s,32,{N:8192,...opaque});','opaque spread after N withholds effective N',lambda o,g,c:unk(o,'kdf','N') and not par(o,'kdf','N',8192))
t('66-16','py',HASH+'h.pbkdf2_hmac("sha256",p,b"PRIVATE_FIXTURE_SALT",1000,16)\n','literal salt source classification without salt bytes',lambda o,g,c:par(o,'kdf','saltLiteral',True) and 'PRIVATE_FIXTURE' not in json.dumps(g))
t('66-17','py',HASH+'h.pbkdf2_hmac("sha256",p,actualSalt,1000,16)\n','nonliteral salt not asserted known literal',lambda o,g,c:d(o,'kdf') and not par(o,'kdf','saltLiteral',True))
t('66-18','ts',C+'c.pbkdf2Sync(p,opaqueSalt,1100,32,"sha256");','unresolved salt source not promoted to known literal',lambda o,g,c:bool(d(o,'kdf')) and not par(o,'kdf','saltLiteral',True))
# HKDF info source not explicitly represented; 66-19 through 66-21
# stay partial rather than repurpose outputBytes as info evidence.
t('66-22','py','from argon2 import PasswordHasher\nh=PasswordHasher()\nh.check_needs_rehash(record)\n','actual rehash check role, not realized rehash',lambda o,g,c:any(v['purpose']=='rehash-policy' for v in d(o,'password')))
t('66-23','py','h=local\nh.check_needs_rehash(record)\n','lookalike rehash check no password evidence',lambda o,g,c:not d(o,'password'))
t('66-24','py','from argon2 import PasswordHasher\nh=PasswordHasher()\nh=runtime\nh.check_needs_rehash(record)\n','rebound hasher no definite rehash check',lambda o,g,c:not any(v['purpose']=='rehash-policy' for v in d(o,'password')))
t('66-25','ts',C+'c.scryptSync(p,s,24,{N:8192,...opaque,N:16384});','explicit last override restores N only where no cost alias conflict',lambda o,g,c:par(o,'kdf','N',16384))
t('KDF-OVERRIDE-RECOVERY','ts',C+'c.scryptSync(p,s,24,{N:8192,...{r:8,p:1},N:16384});','closed known-key spread permits last literal override',lambda o,g,c:par(o,'kdf','N',16384))
t('66-26','ts',C+'c.scryptSync(p,s,24,{...opaque,N:16384});','opaque prior alias cannot prove effective N',lambda o,g,c:unk(o,'kdf','N'))
t('66-27','ts',C+'c.scryptSync(p,s,24,{N:8192,...opaque,N:16384,cost:opaque});','competing dynamic cost alias withholds effective N',lambda o,g,c:unk(o,'kdf','N'))
# Run language cohorts separately to avoid cross-language project state/scope.
rows=[]
with tempfile.TemporaryDirectory(prefix='qs-crypto-source-') as td:
 T=Path(td);base=T/'data';base.mkdir()
 for ext in ('py','ts','qs-protocol.json'):
  subset=[x for x in cases if x[1]==ext];files=[]
  for i,c in enumerate(subset):
   name=f'case_{i+1:03d}.{ext}';raw=c[2].encode();(base/name).write_bytes(raw)
   files.append(dict(path=name,sha256=hashlib.sha256(raw).hexdigest()))
  manifest=T/f'{ext}.manifest';out=T/f'{ext}.out'
  manifest.write_text(json.dumps(dict(version=1,files=files)))
  res=subprocess.run(A+['scan','--manifest',str(manifest),'--data-root',str(base),'--output',str(out),'--local'],capture_output=True,timeout=180)
  g=json.loads(out.read_bytes()) if out.is_file() else None
  for i,(id,_,s,expected,fn) in enumerate(subset,1):
   if g is None:rows.append(dict(id=id,state='skip',expected=expected,observed='CLI returned no report',exit=res.returncode));continue
   o=[r for r in g['components'] if r['kind']=='operation' and r['position']['ordinal']==i]
   ids={r['id'] for r in g['components'] if r.get('position') and r['position']['ordinal']==i}
   # All key sites in these single-file cases belong to this ordinal.
   gg=dict(components=[r for r in g['components'] if r['id'] in ids or r['kind'] in ('algorithm','provider','library','protocol')],relationships=[e for e in g['relationships'] if e['from'] in ids])
   gg['relationships']=[e for e in gg['relationships'] if any(v['id']==e['to'] for v in gg['components'])]
   cov=g['coverage'][i-1]
   try:ok=bool(fn(o,gg,cov));observed='verified' if ok else 'contrary assertion'
   except Exception as e:ok=False;observed=type(e).__name__
   # Compact operation observations aid honest root cause analysis without source.
   if not ok:observed+=' '+json.dumps([(r['family'],r['parameter'],r['operation'],r['evidence'],r['policy'],r['detail']) for r in o],separators=(',',':'))[:500]
   # Cannot credit a negative absent parser/invalid batch as support.
   if cov['status'] in ('unavailable','rejected') and ok and id!='64-26':ok=False;observed='unavailable source evidence'
   rows.append(dict(id=id,state='pass' if ok else 'fail',expected=expected,observed=observed,coverage=cov['status'],exit=res.returncode,sourceSha256=hashlib.sha256(s.encode()).hexdigest()))
print(json.dumps(dict(rows=rows,counts={s:sum(r['state']==s for r in rows) for s in ('pass','fail','skip')})))
sys.exit(any(r['state']!='pass' for r in rows))
