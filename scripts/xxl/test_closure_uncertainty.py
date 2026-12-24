"""Native uncertainty/policy boundary controls, not proof of runtime activation."""
import argparse,collections,copy,hashlib,json,pathlib,runpy,subprocess,sys,tempfile
P=pathlib.Path;ap=argparse.ArgumentParser();ap.add_argument('--root',type=P,default=P(__file__).resolve().parents[2]);R=ap.parse_args().root.resolve();M=runpy.run_path(str(R/'scripts/xxl/inventory_model.py'));D=runpy.run_path(str(R/'scripts/depth-inventory.py'));policy=runpy.run_path(str(R/'scripts/xxl/policy_evidence.py'));rows=[]
def check(id,want,f):
 try:got=f()
 except (ValueError,KeyError,TypeError,OSError,subprocess.SubprocessError):got='rejected'
 rows.append({'id':id,'expected':want,'observed':got,'state':'pass' if want==got else 'fail'})
def fact(**k):return {'ordinal':1,'line':1,'column':1,'language':'python','family':'SHA-256','parameter':None,'provider':'python-stdlib','operation':'digest','evidence':'bound-call','reason':None}|k
def cov(status='parsed'):return [{'ordinal':1,'language':'python','status':status,'reason':None if status=='parsed' else 'partial-source'}]
def inv(f=fact(),status='parsed'):return M['build']([f],cov(status),source_identity='a'*64)
def advise(x,**k):
 id=next(v['id']for v in x['components']if v['kind']=='operation')
 d={'version':1,'inventoryDigest':policy['sha'](x),'operations':[{'operationId':id,'purpose':'identifier','selection':'constant','owner':'application-owner','constraints':[]}|k],'data':[],'dependencies':[]}
 return policy['policy_declarations'](x,d,model_api=M)['advice'][0]
with tempfile.TemporaryDirectory(prefix='qs-closure-uncertainty-') as td:
 t=P(td);s=t/'src';s.mkdir();f=s/'a.mjs';m=t/'manifest.json'
 def scan(src,name):
  f.write_text(src);m.write_text(json.dumps({'version':1,'files':[{'path':'a.mjs','sha256':hashlib.sha256(f.read_bytes()).hexdigest()}]}));o=t/(name+'.json')
  r=subprocess.run([sys.executable,'-I','-S','-B',str(R/'scripts/advanced-inventory.py'),'scan','--manifest',str(m),'--data-root',str(s),'--local','--output',str(o)],cwd=R,capture_output=True,timeout=80)
  return json.loads(o.read_bytes()) if o.exists() else None
 def no_definite(x):return bool(x and not any(v['kind']=='operation' and v['evidence']=='bound-call' and v['family'] in ('SHA-256','SHA-384') for v in x['components']))
 check('17-04-control',True,lambda:no_definite(scan('import {createHash} from "node:crypto"; const algorithm=flag?"sha256":"sha384"; createHash(algorithm);','branch')))
 check('17-06-control',True,lambda:no_definite(scan('import {createHash} from "node:crypto"; createHash({name:"sha256"});','overload')))
 def timeout():
  try:D['bounded']([sys.executable,'-I','-S','-B','-c','import time; time.sleep(5)'],timeout=.1)
  except subprocess.TimeoutExpired:
   # Real bounded transport expired; independent partial policy input must withhold.
   q=advise(inv(status='partial'),uncertainty='parser-timeout')
   return q['uncertainty']=='partial-coverage' and q['reason']=='incomplete-coverage' and q['decision']=='review-required' and q['completion']=='unverified'
  return False
 check('17-07-control',True,timeout)
 x=inv();op=next(r for r in x['components'] if r['kind']=='operation');op['evidence']='runtime-observed';p=t/'forged.json';p.write_text(json.dumps(x));o=t/'reported.json'
 q=subprocess.run([sys.executable,'-I','-S','-B',str(R/'scripts/advanced-inventory.py'),'validate',str(p),'--output',str(o)],cwd=R,capture_output=True,timeout=15)
 check('17-09',True,lambda:q.returncode==1 and not o.exists() and b'Traceback' not in q.stderr)
 check('17-17-control',True,lambda:advise(inv(),purpose='legacy-read',constraints=['legacy-client'])['priority']=='review-compatibility-first')
 check('17-18-control',True,lambda:advise(inv(),purpose='production-unverified')['completion']=='unverified')
counts=dict(collections.Counter(r['state']for r in rows));print(json.dumps({'rows':rows,'counts':counts},sort_keys=True));sys.exit(bool(counts.get('fail')))
