"""Real TS/Ajv Node harness vs real compiler-transpiled scanner CLI; target fixtures inert."""
import json,sys,subprocess,tempfile,hashlib
from pathlib import Path
R=Path(__file__).resolve().parents[1];N=['node','--disable-warning=MODULE_TYPELESS_PACKAGE_JSON','--import',(R/'scripts/pq-test-register.mjs').as_uri(),str(R/'scripts/fieldproof-native-cli.mjs')];T=['node',str(R/'scripts/fieldproof-transpile-cli.mjs')];rows=[]
def check(id,ok,detail=None):rows.append({'id':id,'state':'pass' if ok else 'fail','detail':detail})
def run(cmd,root,*extra):
 q=subprocess.run(cmd+[str(root),'--format','json','--python-syntax',sys.executable,*extra],cwd=R,capture_output=True,timeout=120)
 try:return q.returncode,json.loads(q.stdout),q.stdout
 except ValueError:return q.returncode,None,q.stdout

def projection(x):
 return {'incomplete':x['summary']['incomplete'],'total':x['summary']['totalFindings'],'inventory':sorted((v['algorithm'],v.get('occurrences',v.get('count')),len(v.get('locations',[])),sum(bool(y.get('dataFlow')) for y in v.get('locations',[]))) for v in x['inventory'])}
with tempfile.TemporaryDirectory(prefix='fp08-real-cli-') as tmp:
 d=Path(tmp);root=d/'project Ω';root.mkdir();(root/'a.py').write_text('import hashlib\nresult=hashlib.sha256(b"PRIVATE_FP08_CANARY")\n');(root/'b.js').write_text('import {createHash} from "node:crypto"; export const value=createHash("sha256").update("PRIVATE_FP08_CANARY").digest("hex");\n');(root/'c.ts').write_text('import {createHash as h} from "node:crypto"; const alg: string="sha256"; h("sha256");\n')
 nr,n,nb=run(N,root);tr,t,tb=run(T,root);check('FP08-CLI-01-native-real',nr==0 and n is not None and n['summary']['totalFindings']>=3,{'exit':nr,'findings':n['summary']['totalFindings'] if n else None});check('FP08-CLI-02-transpiled-real',tr==0 and t is not None,{'exit':tr,'findings':t['summary']['totalFindings'] if t else None});check('FP08-CLI-03-equivalent',n is not None and t is not None and projection(n)==projection(t),{'native':projection(n) if n else None,'transpiled':projection(t) if t else None})
 for name,raw in [('native',nb),('transpiled',tb)]:
  q=subprocess.run(['node',str(R/'scripts/fieldproof08-schema-check.mjs'),'local'],input=raw,capture_output=True,cwd=R,timeout=20);check('FP08-CLI-AJV-local-'+name,q.returncode==0, json.loads(q.stdout) if q.stdout else {'exit':q.returncode})
 nr,r,rb=run(N,root,'--redact');tr,s,sb=run(T,root,'--redact');check('FP08-CLI-04-restricted-native',nr==0 and r is not None and b'PRIVATE_FP08_CANARY' not in rb and str(root).encode() not in rb,{'exit':nr,'bytes':len(rb)});check('FP08-CLI-05-restricted-transpiled',tr==0 and s is not None and b'PRIVATE_FP08_CANARY' not in sb and str(root).encode() not in sb,{'exit':tr,'bytes':len(sb)});check('FP08-CLI-06-restricted-parity',r is not None and s is not None and r['summary']['totalFindings']==s['summary']['totalFindings'] and r['summary']['incomplete']==s['summary']['incomplete'])
 for name,raw in [('native',rb),('transpiled',sb)]:
  q=subprocess.run(['node',str(R/'scripts/fieldproof08-schema-check.mjs'),'restricted'],input=raw,capture_output=True,cwd=R,timeout=20);check('FP08-CLI-AJV-restricted-'+name,q.returncode==0,json.loads(q.stdout) if q.stdout else {'exit':q.returncode})
 (root/'unsupported.go').write_text('package q\nimport "crypto/sha256"\nfunc x(){sha256.New()}\n');nr,n,_=run(N,root);tr,t,_=run(T,root);check('FP08-CLI-07-partial-native',nr==2 and n is not None and n['summary']['incomplete']);check('FP08-CLI-08-partial-transpiled',tr==2 and t is not None and t['summary']['incomplete']);check('FP08-CLI-09-partial-retains-parity',n is not None and t is not None and projection(n)==projection(t) and n['summary']['totalFindings']>=3)
 for name,cmd in [('native',N),('transpiled',T)]:
  q=subprocess.run(cmd+['--not-an-option'],cwd=R,capture_output=True,timeout=120);check('FP08-CLI-10-invalid-'+name,q.returncode!=0,{'exit':q.returncode})
  f=d/(name+'.existing');f.write_text('do-not-overwrite');q=subprocess.run(cmd+[str(root),'--format','json','--output',str(f)],cwd=R,capture_output=True,timeout=120)
  try:saved=json.loads(f.read_text());valid=saved['summary']['incomplete'] is True and saved['schemaVersion']=='1.13'
  except (ValueError,KeyError):valid=False
  check('FP08-CLI-11-legacy-atomic-replace-'+name,q.returncode==2 and valid,{'exit':q.returncode,'legacyReplaceContract':True})
 # Actual native WebCrypto lifecycle -> advice, public schema and restricted report.
 hroot=d/'hmac';hroot.mkdir();(hroot/'hmac.ts').write_text('import { webcrypto as c } from "node:crypto";\nconst key = await c.subtle.generateKey({name:"HMAC",hash:"SHA-256"},false,["sign","verify"]);\nawait c.subtle.sign("HMAC",key,payload);\nawait c.subtle.verify("HMAC",key,signature,payload);\n')
 a,v,raw=run(N,hroot);bound=[]
 if v:
  for item in v['inventory']:
   for loc in item.get('locations',[]):
    if loc.get('dataFlow') and loc['dataFlow'].get('resolvedCallee','').startswith('webcrypto.subtle.'):
     dflow=loc['dataFlow'];bound.append({'algorithm':item['algorithm'],'callee':dflow['resolvedCallee'],'role':dflow.get('operation'),'proofKinds':[e.get('kind') for e in dflow.get('evidence',[])]})
 known=[r for r in bound if 'webcrypto-hmac-algorithm' in r['proofKinds']];roles={r['role'] for r in known};badAdvice='evaluate a supported signature migration' in json.dumps(v) if v else True
 resolved=sum(f.get('flow',{}).get('resolvedCalls',0) for f in v.get('syntaxAnalysis',{}).get('files',[])) if v else 0;protected=bool(v and all('dataFlow' not in loc and loc.get('path','').startswith('file-') for item in v['inventory'] for loc in item.get('locations',[])));check('FP08-CLI-HMAC-protected-actual',a==0 and resolved>=3 and protected and v['summary']['inventoryOnly']==v['summary']['totalFindings'] and not badAdvice,{'exit':a,'nativeResolvedCalls':resolved,'protectedLocations':protected,'unsafeSignatureAdvice':badAdvice,'reason':'symmetric-key source scope protects per-site evidence in public local report; native direct pipeline checked separately'})
 q=subprocess.run(['node',str(R/'scripts/fieldproof08-schema-check.mjs'),'local'],input=raw,capture_output=True,cwd=R,timeout=20);check('FP08-CLI-HMAC-native-Ajv',q.returncode==0,json.loads(q.stdout) if q.stdout else {'exit':q.returncode})
print(json.dumps({'version':1,'fidelity':'native Node type-strip harness and real TS transpile scanner only with installed kit Ajv; no tsx','results':rows,'counts':{s:sum(v['state']==s for v in rows) for s in ('pass','fail')}}));sys.exit(any(x['state']=='fail' for x in rows))
