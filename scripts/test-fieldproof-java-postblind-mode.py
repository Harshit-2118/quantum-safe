"""Post-unblind general Java regression, independently authored inert synthetic cases."""
import argparse,collections,hashlib,importlib.util,json,pathlib,shutil,sys,time
ROOT=pathlib.Path(__file__).resolve().parent
spec=importlib.util.spec_from_file_location('java_depth_scan',ROOT/'java-depth-scan.py');A=importlib.util.module_from_spec(spec);spec.loader.exec_module(A)
MD='java.security.MessageDigest';C='javax.crypto.Cipher';SR='java.security.SecureRandom'
AES={'algorithm':'AES','mode':'GCM','padding':'NoPadding','providerSelection':'unspecified'}
def row(token,api,family,role,certainty='definite',configuration=None):
 return (token,api,family,role,certainty,configuration or {})
def case(id,source,*rows):return {'id':id,'source':source,'rows':rows}
base='import javax.crypto.Cipher;\n'
factory='Cipher.getInstance("AES/GCM/NoPadding")'
def cipher(id,body,mode,certainty='definite',configuration=None,extra='',params=''):
 return case(id,extra+base+f'class Case{id[-2:]} {{ void run({params})throws Exception{{Cipher c={factory};{body};}} }}\n',row(factory,C+'.getInstance','AES','factory',configuration=AES),row(mode,C+'.init','AES','initialize',certainty,configuration))
cases=[
 case('JPOST01','import java.security.MessageDigest;\nclass Case01{void f()throws Exception{MessageDigest d=MessageDigest.getInstance("SHA-224");d.digest(data);}}\n',row('MessageDigest.getInstance("SHA-224")',MD+'.getInstance','SHA-224','factory'),row('d.digest(data)',MD+'.digest','SHA-224','digest')),
 case('JPOST02','class Case02{void f()throws Exception{java.security.MessageDigest.getInstance("SHA-224");}}\n',row('java.security.MessageDigest.getInstance("SHA-224")',MD+'.getInstance','SHA-224','factory')),
 case('JPOST03','import static java.security.MessageDigest.getInstance;\nclass Case03{void f()throws Exception{getInstance("SHA-224");}}\n',row('getInstance("SHA-224")',MD+'.getInstance','SHA-224','factory')),
 case('JPOST04','package localfake;\nclass MessageDigest{static Object getInstance(String s){return null;}} class Case04{void f(){MessageDigest.getInstance("SHA-224");}}\n'),
 case('JPOST05','import java.security.MessageDigest;\nclass Case05{void f(String algorithm)throws Exception{MessageDigest.getInstance(algorithm);}}\n',row('MessageDigest.getInstance(algorithm)',MD+'.getInstance','unknown','factory','unknown',{'algorithmStatus':'dynamic'})),
 case('JPOST06','import java.security.MessageDigest;\nclass Case06{void f()throws Exception{MessageDigest.getInstance("SHA-225");}}\n',row('MessageDigest.getInstance("SHA-225")',MD+'.getInstance','unknown','factory','unknown',{'algorithmStatus':'unrecognized'})),
 cipher('JPOST07','c.init(Cipher.ENCRYPT_MODE,key)','c.init(Cipher.ENCRYPT_MODE,key)',configuration={'direction':'encrypt'}),
 cipher('JPOST08','c.init(Cipher.DECRYPT_MODE,key)','c.init(Cipher.DECRYPT_MODE,key)',configuration={'direction':'decrypt'}),
 cipher('JPOST09','c.init(mode,key)','c.init(mode,key)','unknown',{'directionStatus':'unknown'},params='int mode'),
 cipher('JPOST10','c.init("ENCRYPT_MODE",key)','c.init("ENCRYPT_MODE",key)','unknown',{'directionStatus':'unknown'}),
 cipher('JPOST11','c.init(ENCRYPT_MODE,key)','c.init(ENCRYPT_MODE,key)',configuration={'direction':'encrypt'},extra='import static javax.crypto.Cipher.ENCRYPT_MODE;\n'),
 cipher('JPOST12','c.init(ENCRYPT_MODE,key)','c.init(ENCRYPT_MODE,key)','unknown',{'directionStatus':'unknown'},extra='import static javax.crypto.Cipher.ENCRYPT_MODE;\n',params='int ENCRYPT_MODE'),
 cipher('JPOST13','int m=Cipher.ENCRYPT_MODE; if(flag){m=Cipher.DECRYPT_MODE;} c.init(m,key)','c.init(m,key)','unknown',{'directionStatus':'unknown'},params='boolean flag'),
 cipher('JPOST14','int m=Cipher.ENCRYPT_MODE; if(flag){m=Cipher.ENCRYPT_MODE;} c.init(m,key)','c.init(m,key)',configuration={'direction':'encrypt'},params='boolean flag'),
 cipher('JPOST15','c.init(2,key)','c.init(2,key)',configuration={'direction':'decrypt'}),
 cipher('JPOST16','c.init(13,key)','c.init(13,key)','unknown',{'directionStatus':'unknown'}),
 cipher('JPOST17','c.init(Cipher.WRAP_MODE,key)','c.init(Cipher.WRAP_MODE,key)','unknown',{'directionStatus':'unknown'}),
 cipher('JPOST18','c.init(Cipher.ENCRYPT_MODE)','c.init(Cipher.ENCRYPT_MODE)','unknown',{'operationStatus':'unresolved-overload'}),
 case('JPOST19','import java.security.SecureRandom;\nclass Case19{void f(byte[] out){new SecureRandom().nextBytes(out);}}\n',row('new SecureRandom()',SR,'SecureRandom','constructor',configuration={'algorithmStatus':'unspecified'}),row('new SecureRandom().nextBytes(out)',SR+'.nextBytes','SecureRandom','random-bytes')),
]
def point(s,i):return {'line':s[:i].count('\n')+1,'column':len(s[s.rfind('\n',0,i)+1:i].encode('utf-16-le'))//2+1}
def exp(c):
 s=c['source'];out=[]
 for token,api,fam,role,cert,cfg in c['rows']:
  i=s.index(token);out.append({'start':point(s,i),'end':point(s,i+len(token)),'api':api,'family':fam,'role':role,'certainty':cert,'configuration':cfg})
 return out
def canon(x):return json.dumps(x,sort_keys=True,separators=(',',':'))
p=argparse.ArgumentParser();p.add_argument('--output',type=pathlib.Path,required=True);args=p.parse_args()
files=[(hashlib.sha256(c['source'].encode()).hexdigest(),c['source'].encode(),c['source']) for c in cases]
start=time.monotonic();res=A.scan(files,[],{},shutil.which('java'));results=[]
for c,f in zip(cases,res['files']):
 expected=collections.Counter(map(canon,exp(c)))
 actual=collections.Counter(canon({k:r[k] for k in ('start','end','api','family','role','certainty','configuration')}) for r in f['observations'])
 ok=f['status']=='parsed' and expected==actual
 results.append({'id':c['id'],'state':'pass' if ok else 'fail','status':f['status'],'matched':sum((expected&actual).values()),'expectedCount':sum(expected.values()),'actualCount':sum(actual.values()),'missing':[json.loads(x) for x,n in (expected-actual).items() for _ in range(n)],'extra':[json.loads(x) for x,n in (actual-expected).items() for _ in range(n)]})
out={'version':1,'fidelity':'native-JDK-source-only','workerSha256':hashlib.sha256((ROOT/'JavaSourceInventory.java').read_bytes()).hexdigest(),'hostSha256':hashlib.sha256((ROOT/'java-depth-scan.py').read_bytes()).hexdigest(),'cases':len(results),'pass':sum(r['state']=='pass' for r in results),'fail':sum(r['state']=='fail' for r in results),'elapsedSeconds':round(time.monotonic()-start,3),'results':results}
args.output.write_text(json.dumps(out,sort_keys=True,indent=2)+'\n');print({k:v for k,v in out.items() if k!='results'});raise SystemExit(bool(out['fail']))
