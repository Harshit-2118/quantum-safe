"""Post-exposure bounded Java ternary and finally controls. Synthetic only."""
import argparse,hashlib,importlib.util,json,shutil,time
from pathlib import Path
R=Path(__file__).resolve().parents[1];MD='java.security.MessageDigest'
CASES=[]
def add(i,body,expected,params='',ret='void'):
 s='import java.security.MessageDigest; class C'+i+'{'+ret+' f('+params+')throws Exception{'+body+'}}'
 CASES.append((i,s,expected))
E='MessageDigest.getInstance("SHA-512")'
F='MessageDigest.getInstance("SHA-256")'
def o(span,family,certainty='definite'):return (span,family,certainty)
add('JEX01','MessageDigest.getInstance(false?"SHA-1":"SHA-512");',[o('MessageDigest.getInstance(false?"SHA-1":"SHA-512")','SHA-512')])
add('JEX02','MessageDigest.getInstance(flag?"SHA-1":"SHA-512");',[o('MessageDigest.getInstance(flag?"SHA-1":"SHA-512")','unknown','unknown')],params='boolean flag')
add('JEX03','MessageDigest.getInstance(flag?"SHA-384":"SHA-384");',[o('MessageDigest.getInstance(flag?"SHA-384":"SHA-384")','SHA-384')],params='boolean flag')
add('JEX04','Object x=true?'+E+':'+F+';',[o(E,'SHA-512')])
add('JEX05','try{return "stop";} finally{'+F+';} ',[o(F,'SHA-256')],ret='String')
add('JEX06','try{} finally{'+E+';} '+F+';',[o(E,'SHA-512'),o(F,'SHA-256')])
add('JEX07','String alg="SHA-256";try{alg="SHA-512";opaque();}finally{MessageDigest.getInstance(alg);}',[o('MessageDigest.getInstance(alg)','unknown','unknown')])
add('JEX08','try {return 7;} finally{'+F+';} '+E+';',[o(F,'SHA-256')],ret='int')
def check(c,r):
 _,s,w=c;rows=r['observations'];left=list(rows)
 if len(rows)!=len(w):return False
 for span,fam,cert in w:
  a=s.index(span);b=a+len(span)
  x=next((x for x in left if x['api']==MD+'.getInstance' and x['family']==fam and x['certainty']==cert and x['start']=={'line':1,'column':a+1} and x['end']=={'line':1,'column':b+1}),None)
  if x is None:return False
  left.remove(x)
 return not left
def main():
 p=argparse.ArgumentParser();p.add_argument('--scanner',type=Path,default=R);p.add_argument('--output',type=Path,required=True);a=p.parse_args()
 spec=importlib.util.spec_from_file_location('adapter',a.scanner/'scripts/java-depth-scan.py');J=importlib.util.module_from_spec(spec);spec.loader.exec_module(J)
 files=[(hashlib.sha256(s.encode()).hexdigest(),s.encode(),s) for _,s,_ in CASES]
 t=time.monotonic();obj=J.scan(files,[],{},shutil.which('java'));rows=[{'id':c[0],'state':'pass' if check(c,r) else 'fail','status':r['status'],'reasonCodes':r['reasonCodes'],'observations':r['observations'],'sourceSha256':r['sha256']} for c,r in zip(CASES,obj['files'])]
 result={'version':1,'mode':'native JDK parse only, post-exposure supplementary controls','duration':time.monotonic()-t,'pass':sum(x['state']=='pass' for x in rows),'fail':sum(x['state']=='fail' for x in rows),'results':rows}
 a.output.write_text(json.dumps(result,sort_keys=True)+'\n');print(json.dumps({k:v for k,v in result.items() if k!='results'}|{'failIds':[x['id'] for x in rows if x['state']=='fail']}));return bool(result['fail'])
if __name__=='__main__':raise SystemExit(main())
