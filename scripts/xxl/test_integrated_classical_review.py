"""Supplemental independent classical-detail product controls, no task credit reuse."""
import hashlib,json,pathlib,subprocess,sys,tempfile
R=pathlib.Path(__file__).resolve().parents[2];CMD=[sys.executable,'-I','-S','-B',str(R/'scripts/advanced-inventory.py')]
rows=[]
def check(id,ok,actual):rows.append({'id':id,'state':'pass' if ok else 'fail','observed':actual})
def operations(x):return [a for a in (x or {}).get('components',[]) if a.get('kind')=='operation']
def details(x,kind):return [a for a in operations(x) if (a.get('detail') or {}).get('kind')==kind]
with tempfile.TemporaryDirectory(prefix='qs-classical-review-') as td:
 t=pathlib.Path(td).resolve();root=t/'source';root.mkdir();manifest=t/'manifest.json'
 def scan(name,files):
  for path,text in files.items():(root/path).write_text(text)
  manifest.write_text(json.dumps({'version':1,'files':[{'path':p,'sha256':hashlib.sha256((root/p).read_bytes()).hexdigest()} for p in files]}))
  out=t/name;q=subprocess.run(CMD+['scan','--manifest',str(manifest),'--data-root',str(root),'--output',str(out),'--local'],cwd=R,capture_output=True,timeout=120)
  if not out.exists():return q.returncode,None,''
  raw=out.read_text();return q.returncode,json.loads(raw),raw
 files={
  'symmetric.ts':"import * as c from 'node:crypto';\nconst x=c.createCipheriv('aes-256-gcm', key, nonce);x.update('PRIVATE_CLASSICAL_CANARY'); x.final();x.getAuthTag();\nc.createHmac('sha256','PRIVATE_CLASSICAL_CANARY');",
  'kdf.py':"import hashlib\nhashlib.pbkdf2_hmac('sha256',password,b'PRIVATE_CLASSICAL_CANARY',100_000,32)\n",
  'claims.py':"import jwt\njwt.decode(token,key,algorithms=['HS256'],options={'verify_signature':False},issuer='PRIVATE_CLASSICAL_CANARY')\n",
  'jose.ts':"import {SignJWT,jwtVerify,createRemoteJWKSet} from 'jose';\nnew SignJWT(payload).setProtectedHeader({alg:'HS256',kid:'PRIVATE_CLASSICAL_CANARY'}).sign(key);\njwtVerify(token,key,{algorithms:['HS256'],issuer:'PRIVATE_CLASSICAL_CANARY'});\ncreateRemoteJWKSet(new URL('https://PRIVATE_CLASSICAL_CANARY.invalid'),{cacheMaxAge:1000});",
 }
 rc,x,raw=scan('mixed.json',files)
 coverage=(x or {}).get('coverage')
 check('CR01-AES-roles',{'configuration','update','finalize','tag-generate'}<={a['detail']['role'] for a in details(x,'aes') if a['detail']['mode']=='GCM' and a['detail']['direction']=='encrypt'},{'exit':rc,'coverage':coverage,'aes':[a['detail'] for a in details(x,'aes')]})
 check('CR02-KDF-parameters',any(a['detail'].get('parameters',{}).get('iterations')==100000 for a in details(x,'kdf')),{'details':[a['detail'] for a in details(x,'kdf')]})
 check('CR03-JWT-policy',any(a['detail'].get('verifySignature')=='disabled' and a['detail'].get('claimArguments',{}).get('issuer')=='supplied' for a in details(x,'jwt')),{'details':[a['detail'] for a in details(x,'jwt')]})
 check('CR04-HMAC-role',any(a['detail']['family']=='HMAC-SHA256' and a['detail']['role']=='mac' for a in details(x,'digest')),{'details':[a['detail'] for a in details(x,'digest')]})
 check('CR05-JOSE-declarations',{'jwt-signing','jwt-verification','jwks-resolver'}<={a['detail']['role'] for a in details(x,'jose')}, {'details':[a['detail'] for a in details(x,'jose')]})
 check('CR06-private-canaries',x is not None and 'PRIVATE_CLASSICAL_CANARY' not in raw and 'symmetric.ts' not in raw and str(root) not in raw,{'exit':rc,'redacted': 'PRIVATE_CLASSICAL_CANARY' not in raw})
 # A statically false branch should not appear as a bound or conditional potential call.
 rc,y,_=scan('dead.json',{'jose.ts':"import {jwtVerify} from 'jose';if(false){jwtVerify(token,key,{algorithms:['HS256']})} if(flag){jwtVerify(token,key,{algorithms:['RS256']})}"})
 got=[a for a in details(y,'jose') if a['detail']['role']=='jwt-verification']
 check('CR07-dead-vs-conditional',len(got)==1 and got[0]['detail']['algorithms']==['RS256'] and got[0]['evidence']=='conditional-call',{'exit':rc,'observed':[{'algorithms':a['detail']['algorithms'],'evidence':a['evidence']} for a in got]})
 # Unknown array expansion must not falsely mark HS256-only verification.
 rc,y,_=scan('unknown.json',{'jose.ts':"import {jwtVerify} from 'jose';jwtVerify(token,key,{algorithms:['HS256',...opaque]})"})
 got=details(y,'jose')
 check('CR08-unknown-algorithm-set',len(got)==1 and got[0]['detail']['algorithmState']=='unknown',{'exit':rc,'detail':[a['detail'] for a in got]})
 # Lexically shadowed names and local mock must not resolve provider.
 rc,y,_=scan('shadow.json',{'jose.ts':"import {jwtVerify} from 'jose';function verify(jwtVerify){jwtVerify(token,key,{algorithms:['HS256']})} verify(fake)"})
 check('CR09-local-shadow',not details(y,'jose'),{'exit':rc,'count':len(details(y,'jose'))})
print(json.dumps({'version':1,'counts':{'pass':sum(r['state']=='pass' for r in rows),'fail':sum(r['state']=='fail' for r in rows)},'mode':'actual CLI + native parser, supplemental synthetic controls','rows':rows},sort_keys=True))
sys.exit(any(r['state']=='fail' for r in rows))
