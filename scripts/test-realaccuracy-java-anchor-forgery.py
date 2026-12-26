"""Native v2 Java coordinate receipt integrity; expose same-token forgery.

This negative suite targets the existing trusted response boundary without
changing Java protocol compatibility tests. A rejected forgery is required
for a pass. Source snippets are not emitted.
"""
import argparse,copy,hashlib,importlib.util,json,shutil,time
from pathlib import Path
def main():
 p=argparse.ArgumentParser();p.add_argument('--scanner',type=Path,default=Path(__file__).resolve().parents[1]);p.add_argument('--output',type=Path,required=True);a=p.parse_args()
 spec=importlib.util.spec_from_file_location('java_adapter',a.scanner/'scripts/java-depth-scan.py');m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
 src='import java.security.MessageDigest; class Probe { void f() throws Exception { MessageDigest.getInstance("SHA-256" /* getInstance */); }}'
 raw=src.encode();files=[(hashlib.sha256(raw).hexdigest(),raw,src)]
 st=time.monotonic();r=m.scan(files,[],{},shutil.which('java'),canonical_anchors=True);obj={k:r[k] for k in ('version','status','files')};rows=r['files'][0]['observations'];results=[]
 def record(i,ok,expected,observed):results.append({'id':i,'state':'pass' if ok else 'fail','expected':expected,'observed':observed})
 anchor={'line':1,'column':src.index('getInstance')+1};comment={'line':1,'column':src.rindex('getInstance')+1}
 ready=r['status']=='parsed' and len(rows)==1
 record('JFORGE-NATIVE-SELECTOR',ready and rows[0]['canonicalAnchor']==anchor,anchor,rows[0]['canonicalAnchor'] if ready else {'status':r['status']})
 # The end of the outer call must select its own token, even when
 # the same name occurs inside its arguments or as trivia before '('.
 for label,expr in [('nested','getInstance(getInstance(x))'),
                    ('quoted','getInstance("getInstance()")'),
                    ('trivia','getInstance /* getInstance */ ("x")'),
                    ('line','getInstance(// getInstance()'+chr(92)+'u000a x)')]:
  got=m.invocation_selectors(expr).get((1,len(expr)+1))
  record('JFORGE-PAIR-'+label,got==((1,1),'getInstance'),'outer selector',got)
 if ready:
  for i,location in [('JFORGE-REPEATED-TOKEN-COMMENT',comment),('JFORGE-MID-TOKEN',{'line':1,'column':comment['column']+1}),('JFORGE-OUTSIDE-INVOCATION',{'line':1,'column':1})]:
   o=copy.deepcopy(obj);o['files'][0]['observations'][0]['canonicalAnchor']=location
   try:m.validate_response(o,files,canonical_anchors=True);accepted=True
   except (m.Invalid,ValueError,TypeError,KeyError):accepted=False
   record(i,not accepted,'reject forged canonical anchor',{'forged':location,'accepted':accepted})
 else:
  for i in ('JFORGE-REPEATED-TOKEN-COMMENT','JFORGE-MID-TOKEN','JFORGE-OUTSIDE-INVOCATION'):results.append({'id':i,'state':'skip','expected':'reject forged canonical anchor','observed':'native prerequisite no observation'})
 receipt={'version':1,'mode':'native JDK plus forged response validation','sourceSha256':files[0][0],'duration':round(time.monotonic()-st,3),'results':results,**{s:sum(x['state']==s for x in results) for s in ('pass','fail','skip')}}
 a.output.write_text(json.dumps(receipt,sort_keys=True,separators=(',',':'))+'\n')
 print(json.dumps({k:v for k,v in receipt.items() if k!='results'}|{'failIds':[x['id'] for x in results if x['state']=='fail']}))
 return 1 if receipt['fail'] else 2 if receipt['skip'] else 0
if __name__=='__main__':raise SystemExit(main())
