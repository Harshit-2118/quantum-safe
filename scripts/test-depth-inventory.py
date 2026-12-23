"""End-to-end opt-in sidecar controls. All synthetic fixtures inert; test scanner only."""
import hashlib,json,os,subprocess,sys,tempfile
from pathlib import Path
R=Path(__file__).resolve().parents[1];S=R/'scripts/depth-inventory.py';rows=[]
def check(id,v):rows.append({'id':id,'state':'pass' if v else 'fail'})
def sh(b):return hashlib.sha256(b).hexdigest()
with tempfile.TemporaryDirectory(prefix='qs-depth-e2e-') as t:
 d=Path(t);root=d/'source Ω';root.mkdir();runner=[sys.executable,'-I','-S','-B',str(S)]
 fixtures={'a.py':'import hashlib\nsha = hashlib.sha256(b"PRIVATE_CANARY")\n','shadow.py':'def md5(x): return x\nmd5(b"PRIVATE_CANARY")\n','bad.py':'def broken(\n','x.js':'import {createHash} from "node:crypto"; createHash("sha256");','x.ts':'import {createHash} from "node:crypto"; const x:string="sha256"; createHash(x);','x.go':'package q\nimport "crypto/sha256"\nfunc f(){sha256.New()}','x.java':'import java.security.MessageDigest; class A {void f() throws Exception { MessageDigest.getInstance("SHA-256"); }}','cfg.json':'{"notSecret":"PRIVATE_CANARY"}'}
 for n,s in fixtures.items():(root/n).write_bytes(s.encode())
 def rec(n):return {'path':n,'sha256':sh((root/n).read_bytes())}
 def call(id,files=None,opts=(),obj=None,raw=None,out=None):
  m=d/(id+'.manifest.json');out=out or d/(id+'.out.json');m.write_bytes(raw if raw is not None else json.dumps(obj if obj is not None else {'version':1,'files':[rec(n) for n in files]}).encode());q=subprocess.run(runner+['--manifest',str(m),'--data-root',str(root),'--output',str(out),*opts],capture_output=True,timeout=120);return q.returncode,json.loads(out.read_bytes()) if out.is_file() else None,out
 a,b,_=call('01',['a.py','shadow.py'],['--enable-python-source']);check('DINV-01-python-native',a==0 and b['status']=='complete' and b['coverage']['python']['parserParsed']==2 and b['observations']==1 and b['readiness'] is None)
 a,c,_=call('02',['a.py','bad.py'],['--enable-python-source']);check('DINV-02-malformed-retains-unrelated',a==2 and c['status']=='partial' and len(c['files'])==2 and c['observations']>=1)
 a,e,_=call('03',['a.py','x.go','x.js','x.ts','x.java','cfg.json'],['--enable-python-source','--enable-js-source']);check('DINV-03-mixed-accounting',a==2 and len(e['files'])==6 and e['coverage']['go']['unavailable']+e['coverage']['go']['unsupported']==1 and e['coverage']['java']['disabled']==1 and e['readiness'] is None)
 a,r,_=call('04',['a.py','x.go','x.js'],['--enable-python-source','--enable-js-source','--redact']);text=json.dumps(r);check('DINV-04-restricted',a==2 and 'PRIVATE_CANARY' not in text and '"sha256"' not in text.lower() and rec('a.py')['sha256'] not in text and 'column' not in text and str(root) not in text and len(r['files'])==3)
 a,v,_=call('05',['a.py']);check('DINV-05-opt-in',a==2 and v['files'][0]['status']=='disabled' and v['observations']==0)
 a,v,_=call('06',obj={'version':1,'files':[{'path':'../bad.py','sha256':'a'*64}]});check('DINV-06-escape',a==2 and v['status']=='rejected')
 a,v,_=call('07',obj={'version':1,'files':[{'path':'a.py','sha256':'0'*64}]});check('DINV-07-hash',a==2 and v['status']=='rejected')
 a,v,_=call('08',obj={'version':1,'files':[rec('a.py'),rec('a.py')]});check('DINV-08-duplicate',a==2 and v['status']=='rejected')
 a,v,_=call('09',obj={'version':1,'files':[{'path':'absent.py','sha256':'0'*64}]});check('DINV-09-missing',a==2 and v['status']=='rejected')
 a,v,_=call('10',raw=b'{"version":1,"version":1,"files":[]}');check('DINV-10-duplicate-key',a==2 and v['status']=='rejected')
 a,v,_=call('11',raw=b'{');check('DINV-11-malformed-manifest',a==2 and v['status']=='rejected')
 a,v,_=call('12',obj={'version':1,'files':[rec('a.py')]*129});check('DINV-12-budget',a==2 and v['status']=='rejected')
 if os.name!='nt':
  (root/'link.py').symlink_to(root/'a.py');a,v,_=call('13',obj={'version':1,'files':[{'path':'link.py','sha256':rec('a.py')['sha256']}]});check('DINV-13-symlink',a==2 and v['status']=='rejected')
 else:rows.append({'id':'DINV-13-symlink','state':'skip','reason':'Windows symlink support not assumed'})
 exists=d/'already.json';exists.write_text('{"unchanged":true}');a,v,_=call('14',['a.py'],out=exists);check('DINV-14-output-collision',a==2 and v=={'unchanged':True})
 a,v,_=call('15',['a.py'],out=root/'forbidden.json');check('DINV-15-output-root',a==2 and v is None)
 p0=d/'01.out.json';p1=d/'03.out.json';out=d/'compare.json';a=subprocess.run(runner+['--compare',str(p0),str(p1),'--output',str(out)],capture_output=True);v=json.loads(out.read_bytes());check('DINV-16-incomparable',a.returncode==2 and not v['coverageComparable'] and v['direction']=='not-assessed' and all(x['delta'] is None for x in v['rows']))
 out=d/'self.json';a=subprocess.run(runner+['--compare',str(p0),str(p0),'--output',str(out)],capture_output=True);v=json.loads(out.read_bytes());check('DINV-17-self',a.returncode==0 and v['coverageComparable'] and all(x['delta']==0 for x in v['rows']))
 # Java/Spring and settings sidecars are explicit opt-ins; retain missing tool honestly.
 a,v,_=call('19',['x.java'],['--enable-java-source']);check('DINV-19-java-native-or-explicit-unavailable',(a==0 and v['coverage']['java']['parsed']==1 and v['observations']>=1) or (a==2 and v['coverage']['java']['unavailable']==1 and v['observations']==0))
 a,v,_=call('20',['x.java','a.py'],['--enable-java-source','--java','/nonexistent/quantumsafe-java','--enable-python-source']);check('DINV-20-java-unavailable-retains-python',a==2 and v['coverage']['java']['unavailable']==1 and v['coverage']['python']['parsed']==1 and v['readiness'] is None)
 (root/'framework.py').write_text('from flask import Flask\napp = Flask(__name__)\n@app.route("/allowed")\ndef index(): return "PRIVATE_CANARY"\n')
 a,v,_=call('21',['framework.py'],['--enable-python-source','--enable-python-settings','--redact']);check('DINV-21-settings-native-composition',v is not None and v['settings']['status'] in ('complete','partial') and sum(v['settings']['frameworkCounts'].values())>=1 and 'PRIVATE_CANARY' not in json.dumps(v))
 (root/'randoms.py').write_text('import secrets as s\nfrom os import urandom as rand\ns.token_bytes(32)\nrand(16)\n')
 a,v,_=call('22',['randoms.py'],['--enable-python-source','--enable-python-random','--redact']);check('DINV-22-random-native',v is not None and v['random']['status']=='complete' and v['random']['resolved']==2 and v['random']['unresolved']==0 and v['readiness'] is None and 'randoms.py' not in json.dumps(v))
 a,v,_=call('23',['a.py','shadow.py'],['--enable-python-source','--enable-python-random']);out=d/'mode-diff.json';z=subprocess.run(runner+['--compare',str(p0),str(d/'23.out.json'),'--output',str(out)],capture_output=True);mode=json.loads(out.read_bytes());check('DINV-23-mode-comparison-withheld',z.returncode==2 and not mode['coverageComparable'] and mode['direction']=='not-assessed')
 # Installed Ajv is intentionally not simulated. Optional alternate validator
 # is explicitly labeled and never installed-stack credit.
 try:
  import jsonschema
  schema=json.loads((R/'schemas/depth-inventory-1.0.schema.json').read_bytes()); jsonschema.Draft7Validator(schema).validate(b);jsonschema.Draft7Validator(schema).validate(r);check('DINV-18-alternate-schema',True)
 except ImportError:rows.append({'id':'DINV-18-alternate-schema','state':'skip','reason':'JSON Schema validator unavailable'})
 except Exception:check('DINV-18-alternate-schema',False)
print(json.dumps({'version':1,'results':rows,'counts':{s:sum(v['state']==s for v in rows) for s in ('pass','fail','skip')}}));sys.exit(any(x['state']=='fail' for x in rows))
