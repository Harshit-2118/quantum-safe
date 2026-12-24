"""27 distinct source-first controls, actual opt-in config/validate CLI. All
input values are synthetic, no environment lookup and no config execution.
"""
import argparse,copy,hashlib,json,os,pathlib,subprocess,sys,tempfile,collections
P=pathlib.Path;p=argparse.ArgumentParser();p.add_argument('--checkout',required=True,type=P);a=p.parse_args();root=a.checkout.resolve()
rows=[];canary='SYNTHETIC-CONFIG-SENSITIVE-DO-NOT-EXPORT'
with tempfile.TemporaryDirectory(prefix='qs-config-') as d:
 t=P(d);data=t/'data';data.mkdir();entries=[];services=[];spec=[]
 def file(obj,fmt='json',raw=False):
  n=f'item{len(entries)+1:02d}.{fmt}';b=(obj if raw else json.dumps(obj)).encode();(data/n).write_bytes(b);entries.append({'path':n,'sha256':hashlib.sha256(b).hexdigest()});return len(entries)
 def layer(i,scope=(),rank='base'):return {'input':i,'scope':list(scope),'precedence':rank}
 def case(id,field,ls,st,val,reason,winners,svcstatus=None,check=None):
  services.append({'fields':[field],'layers':ls});spec.append((id,field,st,val,reason,winners,svcstatus,check))
 # Exactly labeled native configuration behavior. No labels depend on actual output.
 i=file({'tls_minimum':{'env':canary,'default':'TLS1.2'}})
 case('62-01','tls_minimum',[layer(i)],'conditional-default','TLS1.2','environment-reference',[1],'partial')
 i=file({'tls_minimum':{'env':canary,'default':canary}})
 case('62-02','tls_minimum',[layer(i)],'unknown',None,'invalid-default',[1],'partial')
 i=file({'tls_minimum':{'env':canary}});j=file({'tls_minimum':'TLS1.3'})
 case('62-03','tls_minimum',[layer(i),layer(j,rank='cli')],'declared','TLS1.3','literal',[2],'complete')
 i=file({'tls_minimum':'TLS1.2'});j=file({'production':{'tls_minimum':'TLS1.3'},'test':{'tls_minimum':'TLS1.0'}})
 case('62-04','tls_minimum',[layer(i),layer(j,['production'],'profile')],'declared','TLS1.3','literal',[2],'complete')
 case('62-05','tls_minimum',[layer(i),layer(j,['test'],'profile')],'declared','TLS1.0','literal',[2],'complete')
 case('62-06','tls_minimum',[layer(i),layer(j,['missing'],'profile')],'unknown',None,'layer-scope-missing',[2],'partial')
 i=file({'server':{'TLS':{'verify_peer':True}},'client':{'TLS':{'verify_peer':False}}})
 case('62-07','verify_peer',[layer(i,['server','TLS'])],'declared',True,'literal',[1],'complete')
 case('62-08','verify_peer',[layer(i,['client','TLS'])],'declared',False,'literal',[1],'complete')
 j=file('{"server":{"TLS":{"verify_peer":true,"verify_peer":false}}}',raw=True)
 case('62-09','verify_peer',[layer(j,['server','TLS'])],'unknown',None,'layer-rejected',[1],'partial')
 i=file('[application.security]\nkdf_iterations = 300000\n','toml',True)
 case('62-10','kdf_iterations',[layer(i,['application','security'])],'declared',300000,'literal',[1],'complete')
 j=file('[application.security]\nkdf_iterations = "300000"\n','toml',True)
 case('62-11','kdf_iterations',[layer(j,['application','security'])],'unknown',None,'unsupported-value',[1],'partial')
 k=file('[application.security]\nkdf_iterations=1\nkdf_iterations=2\n','toml',True)
 case('62-12','kdf_iterations',[layer(k,['application','security']),layer(i,['application','security'],'profile')],'declared',300000,'literal',[2],'partial')
 i=file('server:\n  verify_peer: true\n','yaml',True)
 case('62-13','verify_peer',[layer(i,['server'])],'declared',True,'literal',[1],'complete',lambda s:s['layers'][0]['parser']=='yaml-safe')
 i2=file('server:\n  verify_peer: "true"\n','yaml',True)
 case('62-14','verify_peer',[layer(i2,['server'])],'unknown',None,'unsupported-value',[1],'partial')
 i3=file('server: &fake\n  verify_peer: true\nother: *fake\n','yaml',True)
 case('62-15','verify_peer',[layer(i3,['other'])],'unknown',None,'layer-rejected',[1],'partial')
 i=file({'kdf_iterations':100000});j=file({'kdf_iterations':300000});k=file({'kdf_iterations':500000})
 case('62-16','kdf_iterations',[layer(i),layer(j,rank='profile'),layer(k,rank='cli')],'declared',500000,'literal',[3],'complete')
 case('62-17','kdf_iterations',[layer(i),layer(j,rank='profile')],'declared',300000,'literal',[2],'complete')
 case('62-18','kdf_iterations',[layer(j,rank='cli'),layer(k,rank='cli')],'unknown',None,'same-precedence-conflict',[1,2],'partial')
 i=file({'services':{'one':{'tls_minimum':'TLS1.2'},'two':{'tls_minimum':'TLS1.3'}}})
 case('62-19','tls_minimum',[layer(i,['services','one'])],'declared','TLS1.2','literal',[1],'complete')
 case('62-20','tls_minimum',[layer(i,['services','two'])],'declared','TLS1.3','literal',[1],'complete')
 case('62-21','tls_minimum',[layer(i,['services','unbound'])],'unknown',None,'layer-scope-missing',[1],'partial')
 i=file({'key_reference':{'secretRef':canary}})
 case('62-22','key_reference',[layer(i)],'reference-only',None,'secret-reference',[1],'complete')
 j=file({'key_reference':canary})
 case('62-23','key_reference',[layer(j)],'unknown',None,'literal-or-invalid-reference-withheld',[1],'partial')
 k=file({'key_reference':{'secretRef':canary+'OTHER'}})
 case('62-24','key_reference',[layer(i),layer(k)],'unknown',None,'same-precedence-conflict',[1,2],'partial')
 i=file({'tls_minimum':'TLS1.2','TLS_MINIMUM':'TLS1.3'})
 case('62-25','tls_minimum',[layer(i)],'declared','TLS1.2','literal',[1],'complete')
 j=file({'TLS_MINIMUM':'TLS1.3'})
 case('62-26','tls_minimum',[layer(j)],'unknown',None,'missing-field',[],'partial')
 k=file({'tls_minimum':'TLS1.3'})
 case('62-27','tls_minimum',[layer(j),layer(k,rank='profile')],'declared','TLS1.3','literal',[2],'complete')
 manifest=t/'manifest.json';manifest.write_text(json.dumps({'version':1,'files':entries}));plan=t/'plan.json';plan.write_text(json.dumps({'version':1,'services':services}))
 report=t/'report.json';cli=[sys.executable,'-I','-B',str(root/'scripts/advanced-inventory.py')]
 env={'PATH':os.defpath,canary:'TLS1.0'}
 proc=subprocess.run(cli+['config','--manifest',str(manifest),'--data-root',str(data),'--plan',str(plan),'--output',str(report)],capture_output=True,timeout=60,env=env)
 if not report.is_file():
  print(json.dumps({'version':1,'status':'unavailable','exit':proc.returncode,'reason':'configuration consumer unavailable','results':[]}));raise SystemExit(2)
 raw=report.read_bytes();x=json.loads(raw)
 validation=t/'verified.json';vp=subprocess.run(cli+['config-validate',str(report),'--output',str(validation)],capture_output=True,timeout=60,env=env)
 safe=canary.encode() not in raw+proc.stdout+proc.stderr+vp.stdout+vp.stderr and str(t).encode() not in raw+proc.stdout+proc.stderr and x['consumerBound'] is False and x['deploymentEvidence']=='not-collected'
 validated=vp.returncode==2 and validation.is_file() and json.loads(validation.read_bytes())['valid'] is True
 for n,(id,field,st,val,reason,winners,svcstatus,check) in enumerate(spec,1):
  svc=x['services'][n-1];f=svc['facts'][0];actual=[f['field'],f['state'],f['value'],f['reason'],f['layers'],svc['status']];expect=[field,st,val,reason,winners,svcstatus]
  skip=id in ('62-13','62-14','62-15') and svc['layers'][0]['status']=='unavailable'
  ok=actual==expect and svc['service']==n and safe and validated and (check is None or check(svc))
  rows.append({'id':id,'state':'skip' if skip else 'pass' if ok else 'fail','expected':expect,'observed':actual,'mode':'native','reason':'native YAML parser unavailable' if skip else None})
 # Actual closed Ajv schema and typed cross-reference adversarial checks.
 schema=root/'schemas/closure-config-v1.schema.json'
 node=subprocess.run(['node','-e','const Ajv=require("ajv");const fs=require("fs");const schema=JSON.parse(fs.readFileSync(process.argv[1]));const x=JSON.parse(fs.readFileSync(process.argv[2]));const v=new Ajv().compile(schema);if(!v(x))process.exit(1);x.services[0].facts[0].value="SECRET";if(v(x))process.exit(2);',str(schema),str(report)],cwd=root,capture_output=True,timeout=20)
 rows.append({'id':'config-ajv-positive-negative','state':'pass' if node.returncode==0 else 'fail','expected':'actual Ajv validates genuine and rejects forged literal','observed':node.returncode})
 forged=copy.deepcopy(x);forged['services'][0]['facts'][0]['layers']=[8];bad=t/'forged.json';bad.write_text(json.dumps(forged));q=subprocess.run(cli+['config-validate',str(bad),'--output',str(t/'bad-out.json')],capture_output=True,timeout=20)
 rows.append({'id':'config-typed-dangling','state':'pass' if q.returncode==1 and not (t/'bad-out.json').exists() else 'fail','expected':'unknown provenance ordinal rejected','observed':q.returncode})
 # Forged contradictory declared range is a structurally plausible but
 # invalid typed report; actual CLI validates and rejects it.
 forged=copy.deepcopy(x);svc=forged['services'][0];svc['status']='complete';svc['facts']=[
  {'field':'tls_minimum','state':'declared','value':'TLS1.3','reason':'literal','layers':[1]},
  {'field':'tls_maximum','state':'declared','value':'TLS1.2','reason':'literal','layers':[1]}]
 bad2=t/'forged-range.json';bad2.write_text(json.dumps(forged));q=subprocess.run(cli+['config-validate',str(bad2),'--output',str(t/'bad-range-out.json')],capture_output=True,timeout=20)
 rows.append({'id':'config-typed-conflict-range','state':'pass' if q.returncode==1 and not (t/'bad-range-out.json').exists() else 'fail','expected':'declared inverted TLS bounds rejected','observed':q.returncode})
 print(json.dumps({'version':1,'results':rows,'counts':dict(collections.Counter(r['state'] for r in rows)),'scanExit':proc.returncode,'validateExit':vp.returncode,'privacy':safe,'scope':'declared-only; not provider-bound or runtime configuration'},sort_keys=True,separators=(',',':')))
raise SystemExit(1 if any(r['state']=='fail' for r in rows) else 2 if any(r['state']=='skip' for r in rows) else 0)
