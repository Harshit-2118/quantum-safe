"""Source-first bounded Java terminal-branch and surviving-state controls."""
from __future__ import annotations
import argparse,hashlib,importlib.util,json,shutil,time
from pathlib import Path
R=Path(__file__).resolve().parent
MD='java.security.MessageDigest';E='MessageDigest.getInstance("SHA-256")';F='MessageDigest.getInstance("SHA-512")'
CASES=[]
def add(i,body,expected,params=''):
 src='import java.security.MessageDigest; class C'+i+'{void f('+params+')throws Exception{'+body+'}}'
 CASES.append((i,src,expected))
def fact(span,family,role='factory',certainty='definite',api=MD+'.getInstance'):return (span,family,role,certainty,api)
add('JPATH01','if(true){return;} '+E+';',[])
add('JPATH02','if(false){return;} '+E+';',[fact(E,'SHA-256')])
add('JPATH03','if(flag){return;}else{throw new IllegalArgumentException();} '+E+';',[],params='boolean flag')
add('JPATH04','String alg="SHA-512";if(flag){alg="SHA-256";return;} '+ 'MessageDigest.getInstance(alg);',[fact('MessageDigest.getInstance(alg)','SHA-512')],params='boolean flag')
add('JPATH05','String alg="SHA-512";if(flag){alg="SHA-256";}else{return;} '+ 'MessageDigest.getInstance(alg);',[fact('MessageDigest.getInstance(alg)','SHA-256')],params='boolean flag')
add('JPATH06','String alg="SHA-512";if(flag){alg="SHA-256";} else{alg="SHA-384";} '+'MessageDigest.getInstance(alg);',[fact('MessageDigest.getInstance(alg)','unknown',certainty='unknown')],params='boolean flag')
add('JPATH07','{return;} '+E+';',[])
add('JPATH08','if(flag){throw new IllegalStateException();} '+F+';',[fact(F,'SHA-512')],params='boolean flag')
add('JPATH09','var d='+E+'; if(flag){d=null;return;} d.digest();',[fact(E,'SHA-256'),fact('d.digest()','SHA-256',role='digest',api=MD+'.digest')],params='boolean flag')
add('JPATH10','var d='+E+'; if(flag){d=null;}else{return;} d.digest();',[fact(E,'SHA-256'),fact('d.digest()','unknown',role='operation',certainty='unknown',api='unknown')],params='boolean flag')
def check(c,r):
 _,s,want=c;rows=r['observations'];left=list(rows)
 if len(rows)!=len(want):return False
 for span,family,role,cert,api in want:
  off=s.index(span);start={'line':1,'column':off+1};end={'line':1,'column':off+len(span)+1}
  row=next((x for x in left if x['start']==start and x['end']==end and (x['family'],x['role'],x['certainty'],x['api'])==(family,role,cert,api)),None)
  if row is None:return False
  left.remove(row)
 return not left
def main():
 p=argparse.ArgumentParser();p.add_argument('--scanner',type=Path,default=R.parent);p.add_argument('--output',type=Path,required=True);a=p.parse_args()
 spec=importlib.util.spec_from_file_location('adapter',a.scanner/'scripts/java-depth-scan.py');J=importlib.util.module_from_spec(spec);spec.loader.exec_module(J)
 files=[(hashlib.sha256(s.encode()).hexdigest(),s.encode(),s) for _,s,_ in CASES]
 t=time.monotonic();obj=J.scan(files,[],{},shutil.which('java'));rows=[{'id':c[0],'state':'pass' if check(c,r) else 'fail','status':r['status'],'reasonCodes':r['reasonCodes'],'observations':r['observations'],'sourceSha256':r['sha256']} for c,r in zip(CASES,obj['files'])]
 result={'version':1,'mode':'actual native JDK parse only','duration':time.monotonic()-t,'pass':sum(x['state']=='pass' for x in rows),'fail':sum(x['state']=='fail' for x in rows),'results':rows}
 a.output.write_text(json.dumps(result,sort_keys=True)+'\n');print(json.dumps({k:v for k,v in result.items() if k!='results'}|{'failIds':[x['id'] for x in rows if x['state']=='fail']}));return bool(result['fail'])
if __name__=='__main__':raise SystemExit(main())
