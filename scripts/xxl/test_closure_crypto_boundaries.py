"""Fault injection against native advanced scan adapter boundary, and Python key worker.
Injected response envelopes are synthetic; actual production reader and worker run.
"""
import argparse,hashlib,json,runpy,sys
from pathlib import Path
p=argparse.ArgumentParser();p.add_argument('--root',type=Path,default=Path(__file__).resolve().parents[2]);a=p.parse_args();R=a.root.resolve()
A=runpy.run_path(str(R/'scripts/advanced-inventory.py'));K=runpy.run_path(str(R/'scripts/xxl/key_inventory.py'));M=A['M'];D=A['D'];real=D['bounded']
def file(s,i=1,path='main.py',lang='python'):
 return dict(ordinal=i,path=path,sha256=hashlib.sha256(s.encode()).hexdigest(),language=lang,source=s)
def fact(i=1,line=2,column=1,**kw):
 return dict(ordinal=i,line=line,column=column,language='python',family='SHA-256',parameter=None,provider='python-stdlib',operation='digest',evidence='bound-call',reason=None)|kw
def row(f,fs,status='parsed',reason=None):
 return dict(ordinal=f['ordinal'],sha256=f['sha256'],facts=fs,status=status,reason=reason)
def scan(fs,adapter):
 # Leave the real Python PQ worker and independent supplemental adapters in
 # place; inject only the initial child response when testing malformed wire.
 def bounded(argv,request=None,timeout=45):
  if 'advanced-source-driver.mjs' in ' '.join(map(str,argv)):return adapter,0
  return real(argv,request,timeout)
 D['bounded']=bounded
 try:return A['scan'](fs,None,R)
 finally:D['bounded']=real
def inv(s,rows,**kw):
 f=file(s);return scan([f],dict(version=1,rows=rows(f),nodePq=None)|kw)
def op(g):return [x for x in g['components'] if x['kind']=='operation']
def result(s):return K['analyze']([file(s)])[0]
BOTO='import boto3\nk=boto3.client("kms")\n'
AES='from cryptography.hazmat.primitives.ciphers.aead import AESGCM\n'
def source(expr):
 p=result(BOTO+AES+expr);return p['facts'],p['status']
def field(facts,operation):
 return next(x for x in facts if x['operation']==operation)
cases=[]
def t(i,expected,fn):cases.append((i,expected,fn))
t('BOUND-01','real source line and UTF-16 anchor accepted',lambda:len(op(inv('import hashlib\nhashlib.sha256(b"x")\n',lambda f:[row(f,[fact()])])))==1)
t('BOUND-02','line outside admitted source rejected rather than fake operation',lambda:(lambda g:g['status']=='partial' and not op(g))(inv('x=1\n',lambda f:[row(f,[fact(line=7)])])))
t('BOUND-03','column past line end rejected',lambda:(lambda g:g['status']=='partial' and not op(g))(inv('x=1\nx=2\n',lambda f:[row(f,[fact(column=90)])])))
t('BOUND-04','UTF-16 boundary inside surrogate pair rejected',lambda:(lambda g:g['status']=='partial' and not op(g))(inv('x=1\n"🐱";x=2\n',lambda f:[row(f,[fact(column=3)])])))
t('BOUND-05','UTF-16 boundary following astral text admitted',lambda:len(op(inv('x=1\n"🐱";x=2\n',lambda f:[row(f,[fact(column=6)])])))==1)
t('BOUND-06','boolean version must not masquerade as protocol version integer',lambda:(lambda g:g['status']=='partial' and not op(g))(inv('x=1\nx=2\n',lambda f:[row(f,[fact()])],version=True)))
t('BOUND-07','boolean ordinal not accepted as integer member identity',lambda:(lambda g:g['status']=='partial' and not op(g))(inv('x=1\nx=2\n',lambda f:[row(f,[fact()])|dict(ordinal=True)])))
t('BOUND-08','malformed child key origin site cannot be admitted outside file span',lambda:(lambda g:g['status']=='partial' and not op(g))(inv('x=1\nx=2\n',lambda f:[row(f,[fact(key=dict(ordinal=1,line=200,column=1,role='unknown',origin='unknown'))])])))
# Cross-lane recovery must preserve unrelated valid evidence.
def recovery():
 f1=file('x=1\nx=2\n',1,'first.py');f2=file('a=1\na=2\n',2,'second.py')
 g=scan([f1,f2],dict(version=1,rows=[row(f1,[fact()]),row(f2,[fact(2,line=500)])],nodePq=None))
 return g['status']=='partial' and len(op(g))==1 and op(g)[0]['position']['ordinal']==1
t('BOUND-09','invalid fact row isolated from unrelated valid source row',recovery)
# Contradicted native envelope cannot resurrect authority via a plausible PQ subreply.
def bad_pq_envelope():
 f=file('const x=1;\n',1,'case.ts','typescript')
 fact=dict(input=1,line=1,column=1,provider='node-crypto',provenance='documented',family='ML-KEM',parameter='ML-KEM-768',operation='key-generation',state='resolved',reason='none')
 g=scan([f],dict(version=1,rows=[dict(ordinal=2,sha256=f['sha256'],status='parsed',reason=None,facts=[])],nodePq=dict(status='bounded',facts=[fact],reasons=[])))
 return not any(x['family']=='ML-KEM' and x['evidence']=='bound-call' for x in op(g)) and g['status']=='partial'
t('BOUND-PQ-01','malformed native membership cannot preserve a plausible PQ child claim',bad_pq_envelope)
def bad_pq_row():
 f1=file('const x=1;\n',1,'first.ts','typescript');f2=file('const y=2;\n',2,'second.ts','typescript')
 def pf(i):return dict(input=i,line=1,column=1,provider='node-crypto',provenance='documented',family='ML-KEM',parameter='ML-KEM-768',operation='key-generation',state='resolved',reason='none')
 g=scan([f1,f2],dict(version=1,rows=[row(f1,[],status='parsed',reason='unsupported-form'),row(f2,[])],nodePq=dict(status='bounded',facts=[pf(1),pf(2)],reasons=[])))
 return [x['position']['ordinal'] for x in op(g) if x['family']=='ML-KEM' and x['evidence']=='bound-call']==[2]
t('BOUND-PQ-02','contradicted native member row drops its PQ claims only, preserves unrelated valid member',bad_pq_row)
# A valid-looking child payload with a nonzero exit is not a successful
# protocol response; independently verified other adapters remain usable.
def inject_exit(fs,which,response):
 def bounded(argv,request=None,timeout=45):
  if any(Path(str(arg)).as_posix().endswith('/'+which) for arg in argv):return response,2
  return real(argv,request,timeout)
 D['bounded']=bounded
 try:return A['scan'](fs,None,R)
 finally:D['bounded']=real
def native_exit():
 f=file('from cryptography.hazmat.primitives.asymmetric.mlkem import MLKEM768PrivateKey as K\nK.generate()\n')
 forged=fact(line=2)
 g=inject_exit([f],'advanced-source-driver.mjs',dict(version=1,rows=[row(f,[forged])],nodePq=None))
 return g['status']=='partial' and not any(x['family']=='SHA-256' for x in op(g)) and any(x['family']=='ML-KEM' and x['operation']=='key-generation' for x in op(g))
t('BOUND-EXIT-01','native worker exit2 with plausible row rejected, independently parsed PQ retained',native_exit)
def pq_exit():
 f=file('import hashlib\nhashlib.sha256(data)\n')
 forged=dict(input=1,line=2,column=1,provider='python-cryptography',provenance='documented',family='ML-KEM',parameter='ML-KEM-768',operation='key-generation',state='resolved',reason='none')
 g=inject_exit([f],'python-pq-inventory.py',dict(status='bounded',facts=[forged],reasons=[]))
 return g['status']=='partial' and not any(x['family']=='ML-KEM' for x in op(g)) and any(x['family']=='SHA-256' for x in op(g))
t('BOUND-EXIT-02','Python PQ worker exit2 with plausible resolved fact rejected, native digest retained',pq_exit)
def supplement_exit():
 f=file('import hashlib\nhashlib.sha256(data)\n')
 forged=fact(line=2,provider='python-boto3-kms',family='KMS',operation='encrypt')
 g=inject_exit([f],'xxl/key_inventory.py',dict(version=1,rows=[row(f,[forged])]))
 return g['status']=='partial' and not any(x['family']=='KMS' for x in op(g)) and any(x['family']=='SHA-256' for x in op(g))
t('BOUND-EXIT-03','key supplement exit2 plausible KMS row rejected, independent native digest retained',supplement_exit)
# Keys: expected distinctions based on pinned source signatures, not live KMS calls.
t('KEY-DRY-01','literal false dry run remains bound encrypt source operation',lambda:field(source('k.encrypt(KeyId=alias,Plaintext=data,DryRun=False)\n')[0],'encrypt')['evidence']=='bound-call')
t('KEY-DRY-02','literal true dry run is unknown request, not actual encryption claim',lambda:(lambda r:field(r[0],'encrypt')['evidence']=='unknown' and r[1]=='partial')(source('k.encrypt(KeyId=alias,Plaintext=data,DryRun=True)\n')))
t('KEY-DRY-03','dynamic dry run does not prove actual operation and leaves following bound call',lambda:(lambda r:[x['evidence'] for x in r[0] if x['operation']=='encrypt']==['unknown','bound-call'] and r[1]=='partial')(source('k.encrypt(KeyId=alias,Plaintext=data,DryRun=flag)\nk.encrypt(KeyId=alias,Plaintext=data)\n')))
t('KEY-DRY-04','dry run data-key generation does not produce plaintext key provenance',lambda:(lambda r:field(r[0],'key-generation')['evidence']=='unknown' and 'key' not in field(r[0],'key-generation') and field(r[0],'constructor')['key']['origin']=='unknown')(source('a=k.generate_data_key(KeyId=alias,KeySpec="AES_256",DryRun=True)\nAESGCM(a["Plaintext"])\n')))
t('KEY-RECIPIENT-01','ordinary returned plaintext data-key has exact generated origin',lambda:field(source('a=k.generate_data_key(KeyId=alias,KeySpec="AES_256")\nAESGCM(a["Plaintext"])\n')[0],'constructor')['key']['origin']=='generated')
t('KEY-RECIPIENT-02','recipient-encrypted response does not supply plaintext key to AES consumer',lambda:(lambda r:field(r[0],'constructor')['key']['origin']=='unknown' and r[1]=='partial')(source('a=k.generate_data_key(KeyId=alias,KeySpec="AES_256",Recipient={"AttestationDocument":opaque})\nAESGCM(a["Plaintext"])\n')))
t('KEY-RECIPIENT-03','unknown recipient response does not transfer generated plain key identity',lambda:(lambda r:field(r[0],'constructor')['key']['origin']=='unknown' and r[1]=='partial')(source('a=k.generate_data_key(KeyId=alias,KeySpec="AES_256",Recipient=opaque)\nAESGCM(a["Plaintext"])\n')))
t('KEY-REPLICA-01','replica metadata response references new managed handle without assuming same source identity',lambda:(lambda fs:field(fs,'encrypt')['key']==field(fs,'create')['key'] and field(fs,'create')['key']['origin']=='provider-managed')(source('r=k.replicate_key(KeyId=alias,ReplicaRegion=region)\nk.encrypt(KeyId=r["ReplicaKeyMetadata"]["KeyId"],Plaintext=data)\n')[0]))
t('KEY-REPLICA-02','lookalike replica response metadata does not infer managed identity',lambda:field(source('r=k.replicate_key(KeyId=alias,ReplicaRegion=region)\nk.encrypt(KeyId=r["KeyMetadata"]["KeyId"],Plaintext=data)\n')[0],'encrypt')['key']['origin']=='unknown')
t('KEY-COORD-01','U+2028 in literal does not split Python source coordinates',lambda:(lambda fs:field(fs,'encrypt')['line']==3 and field(fs,'encrypt')['column']==1)(result(BOTO+'k.encrypt(KeyId="a\u2028b",Plaintext=data)\n')['facts']))
# U+2028 occurs in preceding physical line, so the actual next call is line 4.
t('KEY-COORD-02','U+2028 preceding call must preserve physical line and exact column',lambda:(lambda fs:field(fs,'encrypt')['line']==4 and field(fs,'encrypt')['column']==3)(result(BOTO+'label="a\u2028b"\nx=k.encrypt(KeyId=alias,Plaintext=data)\n')['facts']))
rows=[]
for id,expected,fn in cases:
 try:ok=bool(fn());observed='verified' if ok else 'contrary assertion'
 except Exception as e:ok=False;observed=type(e).__name__
 rows.append(dict(id=id,state='pass' if ok else 'fail',expected=expected,observed=observed))
print(json.dumps(dict(rows=rows,counts=dict(pass_=sum(x['state']=='pass' for x in rows),fail=sum(x['state']=='fail' for x in rows)))))
sys.exit(any(x['state']=='fail' for x in rows))
