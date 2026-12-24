"""Post-exposure narrow JCA signature selector and forged receipt controls."""
import argparse,hashlib,importlib.util,json,shutil
from pathlib import Path
R=Path(__file__).resolve().parents[1];SG='java.security.Signature'
P='import java.security.Signature; class Case {void f(){'
cases=[
 ('JPOST-384-01',P+'Signature.getInstance("SHA384withECDSA");}}',[(SG+'.getInstance','ECDSA','factory','definite',{'digest':'SHA-384'})]),
 ('JPOST-384-02',P+'Signature s=Signature.getInstance("SHA384withECDSA");s.initSign(key);s.sign();}}',[(SG+'.getInstance','ECDSA','factory','definite',{'digest':'SHA-384'}),(SG+'.initSign','ECDSA','initialize','definite',{'purpose':'sign'}),(SG+'.sign','ECDSA','signing','definite',{})]),
 ('JPOST-384-03',P+'Signature s=Signature.getInstance("SHA384withECDSA");s.initVerify(key);s.verify(sig);}}',[(SG+'.getInstance','ECDSA','factory','definite',{'digest':'SHA-384'}),(SG+'.initVerify','ECDSA','initialize','definite',{'purpose':'verify'}),(SG+'.verify','ECDSA','verification','definite',{})]),
 ('JPOST-384-04',P+'Signature.getInstance("SHA384ECDSA");}}',[(SG+'.getInstance','unknown','factory','unknown',{'algorithmStatus':'unrecognized'})]),
 ('JPOST-384-05',P+'Signature.getInstance(algorithm);}}',[(SG+'.getInstance','unknown','factory','unknown',{'algorithmStatus':'dynamic'})]),
 ('JPOST-384-06','class Signature {static Object getInstance(String s){return null;}} class Case {void f(){Signature.getInstance("SHA384withECDSA");}}',[]),
 ('JPOST-384-07',P+'Signature.getInstance("SHA384withECDSA",7);}}',[(SG+'.getInstance','unknown','factory','unknown',{'algorithmStatus':'unresolved-overload'})]),
 ('JPOST-384-08',P+'Signature.getInstance("SHA256withECDSA");}}',[(SG+'.getInstance','ECDSA','factory','definite',{'digest':'SHA-256'})]),
]
def run(a):
 spec=importlib.util.spec_from_file_location('adapter',a.scanner/'scripts/java-depth-scan.py');w=importlib.util.module_from_spec(spec);spec.loader.exec_module(w)
 inp=[]
 for i,(_,s,__) in enumerate(cases):
  s=f'package sigcase{i}; '+s;r=s.encode();inp.append((hashlib.sha256(r).hexdigest(),r,s))
 result=w.scan(inp,[],{},shutil.which('java'));rows=[]
 for (i,_,exp),f in zip(cases,result['files']):
  got=[(v['api'],v['family'],v['role'],v['certainty'],v['configuration']) for v in f['observations']]
  rows.append({'id':i,'state':'pass' if got==exp and f['status']=='parsed' else 'fail','observed':got,'expected':exp,'status':f['status']})
 # Forge digest configuration on unrelated owner: host must reject without
 # modifying target data. A valid existing response is used only as trusted shape.
 f=result['files'][7]; forged={'version':1,'status':'parsed','files':[json.loads(json.dumps(f))]};forged['files'][0]['ordinal']=1
 forged['files'][0]['observations'][0]['configuration']['digest']='SHA-384'
 forged['files'][0]['observations'][0]['family']='RSA'
 rejected=False
 try:w.validate_response(forged,[inp[7]])
 except (ValueError,TypeError,KeyError):rejected=True
 rows.append({'id':'JPOST-384-09','state':'pass' if rejected else 'fail','expected':'wrong RSA digest receipt rejected','observed':rejected})
 out={'version':1,'mode':'native JDK source-only; post-exposure general regression','tests':rows,'pass':sum(r['state']=='pass' for r in rows),'fail':sum(r['state']=='fail' for r in rows)}
 with a.output.open('x') as stream:json.dump(out,stream,sort_keys=True,indent=2);stream.write('\n')
 print(json.dumps({'pass':out['pass'],'fail':out['fail'],'ids':[r['id'] for r in rows if r['state']!='pass']}));return int(out['fail']!=0)
if __name__=='__main__':
 p=argparse.ArgumentParser();p.add_argument('--scanner',type=Path,default=R);p.add_argument('--output',type=Path,required=True);raise SystemExit(run(p.parse_args()))
