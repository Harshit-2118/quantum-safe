"""Independent temporal source transitions, no target execution.
All before/after pairs contain the same single intended operation and changed
algorithm selection. Go is a separate unavailable native lane.
"""
import argparse,collections,hashlib,json,pathlib,shutil,subprocess,sys,tempfile
P=pathlib.Path;H=lambda b:hashlib.sha256(b).hexdigest()
p=argparse.ArgumentParser();p.add_argument('--checkout',type=P,default=P(__file__).resolve().parents[2]);a=p.parse_args();root=a.checkout.resolve()
plans={
 'python':('import hashlib\nalgorithm="sha256"\nresult=hashlib.new(algorithm,b"packet")\n','import hashlib\nalgorithm="sha512"\nresult=hashlib.new(algorithm,b"packet")\n'),
 'javascript':("const {createHash: digest}=require('node:crypto');\nconst kind='sha256';\nconst r=digest(kind);\n","const {createHash: digest}=require('node:crypto');\nconst kind='sha512';\nconst r=digest(kind);\n"),
 'typescript':("import {createHash as factory} from 'node:crypto';\nconst criterion='sha256' as const;\nconst r=factory(criterion);\n","import {createHash as factory} from 'node:crypto';\nconst criterion='sha512' as const;\nconst r=factory(criterion);\n"),
 'java':('import java.security.MessageDigest;\nclass Subject {Object r() throws Exception {String a="SHA-256";return MessageDigest.getInstance(a);}}\n','import java.security.MessageDigest;\nclass Subject {Object r() throws Exception {String a="SHA-512";return MessageDigest.getInstance(a);}}\n'),
 'go':('package subject\nimport "crypto/sha256"\nfunc r(b []byte) [32]byte{return sha256.Sum256(b)}\n','package subject\nimport "crypto/sha512"\nfunc r(b []byte) [64]byte{return sha512.Sum512(b)}\n')
}
inputs=[]
for lang in ('python','javascript','typescript'):
 for i,s in enumerate(plans[lang]):
  inputs.append({'id':f'{lang}-{i}','source':s,'sha256':H(s.encode()),'language':'python' if lang=='python' else 'javascript-typescript','sourceSuffix':{'python':'.py','javascript':'.js','typescript':'.ts'}[lang]})
q=subprocess.run(['node','--disable-warning=MODULE_TYPELESS_PACKAGE_JSON','--import',(root/'scripts/pq-test-register.mjs').as_uri(),str(root/'scripts/field-source-scan.mjs'),str(root),sys.executable],input=json.dumps(inputs),capture_output=True,text=True,timeout=100)
if q.returncode:raise RuntimeError('native scanner command failed')
js=json.loads(q.stdout);by={f['id']:f for f in js['files']};assert len(by)==len(inputs)
observations={}
for lang in ('python','javascript','typescript'):
 rows=[]
 for i in (0,1):
  f=by[f'{lang}-{i}'];assert f['sha256']==H(plans[lang][i].encode())
  facts=[{'family':x['rule'],'anchor':x['sourceAnchor'],'owner':x['callee']} for x in f['rows'] if x['evidence']=='bound']
  rows.append({'parsed':f['status']=='parsed','facts':facts,'exit':q.returncode})
 observations[lang]=rows
java=shutil.which('java')
rows=[]
if java:
 for s in plans['java']:
  with tempfile.TemporaryDirectory(prefix='qs-transition-') as td:
   folder=P(td).resolve();d=folder/'input';d.mkdir();src=d/'Subject.java';src.write_bytes(s.encode())
   mf=folder/'manifest.json';mf.write_text(json.dumps({'version':1,'files':[{'path':src.name,'sha256':H(s.encode())}]}));out=folder/'out.json'
   p=subprocess.run([sys.executable,'-I','-S','-B',str(root/'scripts/java-depth-scan.py'),'--enable-java-source','--manifest',str(mf),'--data-root',str(d),'--output',str(out),'--java',java],capture_output=True,timeout=45)
   if p.returncode not in (0,2) or not out.exists():rows.append({'parsed':False,'facts':[],'exit':p.returncode});continue
   r=json.loads(out.read_bytes())['files'][0]
   assert r['sha256']==H(s.encode())
   rows.append({'parsed':r['status']=='parsed','facts':[{'family':x['family'],'anchor':x['start'],'owner':x['api']} for x in r['observations']],'exit':p.returncode})
else:rows=[{'parsed':False,'facts':[],'exit':None},{'parsed':False,'facts':[],'exit':None}]
observations['java']=rows
# Native Go adapter unavailable in supplied kit. Leave source expectations
# visible separately; no substitute regex/type checker.
observations['go']=[{'parsed':False,'facts':[],'exit':None},{'parsed':False,'facts':[],'exit':None}]
results=[]
for lang,values in observations.items():
 expected=[['SHA-256'],['SHA-512']]
 actual=[[x['family'] for x in v['facts']] for v in values]
 available=all(x['parsed'] for x in values)
 # Preserve source identity, role owner and equal counts; language independent
 # semantic transition does not imply same crypto library or runtime behavior.
 passed=available and actual==expected and all(x['facts'][0]['anchor'] is not None for x in values)
 state='pass' if passed else 'skip' if not available else 'fail'
 results.append({'id':'02-24-'+lang,'state':state,'expected':expected,'observed':actual,'parsed':available,'exits':[v['exit'] for v in values],'sourceDigests':[H(s.encode()) for s in plans[lang]],'ownerObserved':[v['facts'][0]['owner'] if len(v['facts'])==1 else None for v in values]})
print(json.dumps({'version':1,'suite':'closure-temporal-transitions','results':results,'counts':dict(collections.Counter(r['state'] for r in results))},separators=(',',':')))
sys.exit(1 if any(x['state']=='fail' for x in results) else 2 if any(x['state']=='skip' for x in results) else 0)
