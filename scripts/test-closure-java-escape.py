"""Native source parser: escaped aliases do not erase unrelated receiver evidence."""
import argparse,hashlib,importlib.util,json,shutil,time
from pathlib import Path
R=Path(__file__).resolve().parent
F='Cipher.getInstance("AES/GCM/NoPadding")';C='javax.crypto.Cipher';MD='java.security.MessageDigest'
CASES=[]
def add(i,body,expected,reason=None,fields='',params=''):
 s='import javax.crypto.Cipher; import java.security.MessageDigest; class C'+i+'{'+fields+' void f('+params+')throws Exception{'+body+'}}'
 CASES.append((i,s,expected,reason))
def o(site,api,family,certainty='definite',occ=1):return (site,api,family,certainty,occ)
def known(site,occ=1):return o(site,C+'.doFinal','AES',occ=occ)
def lost(site):return o(site,'unknown','unknown','unknown')
def fac(occ=1):return o(F,C+'.getInstance','AES',occ=occ)
add('JESC01','var a='+F+';var b='+F+';opaque(a);b.doFinal(bytes);',[fac(),fac(2),known('b.doFinal(bytes)')],'receiver-escape')
add('JESC02','var a='+F+';var b=a;opaque(a);b.doFinal(bytes);',[fac(),lost('b.doFinal(bytes)')],'receiver-escape')
add('JESC03','var a='+F+';var b='+F+';if(flag)b=a;opaque(b);a.doFinal(bytes);',[fac(),fac(2),lost('a.doFinal(bytes)')],'receiver-escape',params='boolean flag')
add('JESC04','var a='+F+';var d=MessageDigest.getInstance("SHA-384");opaque(a);d.digest();',[fac(),o('MessageDigest.getInstance("SHA-384")',MD+'.getInstance','SHA-384'),o('d.digest()',MD+'.digest','SHA-384')],'receiver-escape')
add('JESC05','opaque(this.stable); this.stable.doFinal(bytes);',[fac(),lost('this.stable.doFinal(bytes)')],'receiver-escape',fields='final Cipher stable='+F+';')
add('JESC06','var a='+F+';var b='+F+';a.opaque(); b.doFinal(bytes);',[fac(),fac(2),known('b.doFinal(bytes)')],'receiver-escape')
add('JESC07','var a='+F+';var b=a; a.opaque(); b.doFinal(bytes);',[fac(),lost('b.doFinal(bytes)')],'receiver-escape')
add('JESC08','var a='+F+';var b=a; if(flag)b=a; opaque(a);b.doFinal(bytes);',[fac(),lost('b.doFinal(bytes)')],'receiver-escape',params='boolean flag')
add('JESC09','var a='+F+';var b='+F+';new Holder(a);a.doFinal(bytes);b.doFinal(bytes);',[fac(),fac(2),lost('a.doFinal(bytes)'),known('b.doFinal(bytes)')],'receiver-escape')
add('JESC10','var a='+F+';var b='+F+';Object[] xs=new Object[]{a}; opaque(xs); a.doFinal(bytes); b.doFinal(bytes);',[fac(),fac(2),lost('a.doFinal(bytes)'),known('b.doFinal(bytes)')],'receiver-escape')
# Independent seam review: unresolved local helper must use the same escape policy.
add('JESC11','var a='+F+';var b='+F+';sink(a);a.doFinal(bytes);b.doFinal(bytes);',[fac(),fac(2),lost('a.doFinal(bytes)'),known('b.doFinal(bytes)')],'receiver-escape',fields='static void sink(Cipher p){}')
add('JESC12','var a='+F+';var alias=a;sink(alias);a.doFinal(bytes);',[fac(),lost('a.doFinal(bytes)')],'receiver-escape',fields='static void sink(Object p){} static void sink(Cipher p){}')
def pos(s,n):return {'line':1,'column':len(s[:n].encode('utf-16-le'))//2+1}
def check(c,r):
 i,s,e,reason=c;obs=r['observations']
 if len(e)!=len(obs) or (reason and reason not in r['reasonCodes']):return False
 left=list(obs)
 for site,api,family,certainty,n in e:
  off=-1
  for _ in range(n):off=s.index(site,off+1)
  row=next((v for v in left if v['api']==api and v['family']==family and v['certainty']==certainty and v['start']==pos(s,off) and v['end']==pos(s,off+len(site))),None)
  if row is None:return False
  left.remove(row)
 return not left
def main():
 p=argparse.ArgumentParser();p.add_argument('--scanner',type=Path,default=R.parent);p.add_argument('--output',type=Path,required=True);a=p.parse_args()
 spec=importlib.util.spec_from_file_location('adapter',a.scanner/'scripts/java-depth-scan.py');J=importlib.util.module_from_spec(spec);spec.loader.exec_module(J)
 inputs=[(hashlib.sha256(s.encode()).hexdigest(),s.encode(),s) for _,s,_,_ in CASES]
 t=time.monotonic();obj=J.scan(inputs,[],{},shutil.which('java'));rows=[{'id':c[0],'state':'pass' if check(c,r) else 'fail','status':r['status'],'reasonCodes':r['reasonCodes'],'observations':r['observations'],'sourceSha256':r['sha256']} for c,r in zip(CASES,obj['files'])]
 out={'version':1,'mode':'native source-only Java parser','duration':time.monotonic()-t,'pass':sum(x['state']=='pass' for x in rows),'fail':sum(x['state']=='fail' for x in rows),'results':rows}
 a.output.write_text(json.dumps(out,sort_keys=True)+'\n');print(json.dumps({k:v for k,v in out.items() if k!='results'}|{'failIds':[x['id'] for x in rows if x['state']=='fail']}));return bool(out['fail'])
if __name__=='__main__':raise SystemExit(main())
