"""Actual native TS source-only inventory to closed Depth report+Ajv; inert fixtures."""
import json,hashlib,subprocess,tempfile,sys
from pathlib import Path
R=Path(__file__).resolve().parents[1];rows=[]
def check(i,ok,detail):rows.append({'id':i,'state':'pass' if ok else 'fail','detail':detail})
with tempfile.TemporaryDirectory(prefix='fp08-depth-hmac-') as tmp:
 d=Path(tmp);root=d/'sources';root.mkdir();src={'mac.ts':'import {webcrypto as c} from "node:crypto";\nconst key=await c.subtle.generateKey({name:"HMAC",hash:"SHA-256"},false,["sign","verify"]);\nawait c.subtle.sign("HMAC",key,data);\nawait c.subtle.verify("HMAC",key,signature,data);\n','digest.js':'import {createHash} from "node:crypto"; createHash("sha384");\n'}
 for n,s in src.items():(root/n).write_bytes(s.encode("utf-8"))
 m=d/'manifest.json';m.write_text(json.dumps({'version':1,'files':[{'path':n,'sha256':hashlib.sha256(s.encode()).hexdigest()} for n,s in src.items()]}));
 for mode in ('local','restricted'):
  out=d/(mode+'.json');cmd=[sys.executable,'-I','-S','-B',str(R/'scripts/depth-inventory.py'),'--manifest',str(m),'--data-root',str(root),'--output',str(out),'--enable-js-source']+(['--redact'] if mode=='restricted' else []);p=subprocess.run(cmd,capture_output=True,cwd=R,timeout=60);x=json.loads(out.read_bytes());dist={(v['family'],v['role']):v['count'] for v in x['distribution']};expected={('HMAC-SHA256','mac-key-generation'),('HMAC-SHA256','mac-signing'),('HMAC-SHA256','mac-verification'),('SHA-384','digest')};check('FP08-DEPTH-HMAC-'+mode,p.returncode==0 and x['status']=='complete' and expected<=set(dist) and x['score'] is None and x['readiness'] is None,{'exit':p.returncode,'status':x['status'],'distribution':x['distribution'],'score':x['score'],'readiness':x['readiness']});q=subprocess.run(['node',str(R/'scripts/fieldproof08-schema-check.mjs'),'depth'],input=out.read_bytes(),capture_output=True,cwd=R);check('FP08-DEPTH-AJV-'+mode,q.returncode==0,json.loads(q.stdout) if q.stdout else {'exit':q.returncode});
  if mode=='restricted':check('FP08-DEPTH-PRIVACY',all('sha256' not in v and 'observations' not in v for v in x['files']) and str(root) not in json.dumps(x),{'restricted':True})
print(json.dumps({'version':1,'results':rows,'counts':{s:sum(v['state']==s for v in rows) for s in ('pass','fail')}}));sys.exit(any(x['state']=='fail' for x in rows))
