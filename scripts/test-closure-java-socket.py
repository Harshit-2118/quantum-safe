"""Java V2 TLS context-to-socket source linkage; no endpoints contacted."""
import argparse,hashlib,importlib.util,json,shutil,time
from pathlib import Path
R=Path(__file__).resolve().parents[1];TLS='javax.net.ssl.SSLContext';SF='javax.net.ssl.SSLSocketFactory'
CASES=[
 ('63-19','import javax.net.ssl.SSLContext; class A {void f()throws Exception{var c=SSLContext.getInstance("TLSv1.3");var f=c.getSocketFactory();f.createSocket("SYNTHETIC_ENDPOINT",443);}}',[
 ('SSLContext.getInstance("TLSv1.3")',TLS+'.getInstance','TLS','definite',{'protocol':'TLSv1.3'}),
 ('c.getSocketFactory()',TLS+'.getSocketFactory','TLS','definite',{}),
 ('f.createSocket("SYNTHETIC_ENDPOINT",443)',SF+'.createSocket','TLS','definite',{'protocol':'TLSv1.3'})]),
 ('63-20','import javax.net.ssl.SSLContext; class B {static class F {Object createSocket(String h,int p){return null;}} void f()throws Exception{var c=SSLContext.getInstance("TLSv1.2");c.getSocketFactory();new F().createSocket("SYNTHETIC_ENDPOINT",443);}}',[
 ('SSLContext.getInstance("TLSv1.2")',TLS+'.getInstance','TLS','definite',{'protocol':'TLSv1.2'}),
 ('c.getSocketFactory()',TLS+'.getSocketFactory','TLS','definite',{})]),
 ('63-21','import javax.net.ssl.SSLContext; class C {void f(String selector)throws Exception{var c=SSLContext.getInstance(selector);var f=c.getSocketFactory();f.createSocket();}}',[
 ('SSLContext.getInstance(selector)',TLS+'.getInstance','unknown','unknown',{'algorithmStatus':'dynamic'}),
 ('c.getSocketFactory()',TLS+'.getSocketFactory','unknown','unknown',{}),
 ('f.createSocket()',SF+'.createSocket','unknown','unknown',{'protocolStatus':'unknown'})]),
 ('JSOCK-OVERLOAD','class E {void f()throws Exception{var f=javax.net.ssl.SSLContext.getDefault().getSocketFactory();f.createSocket(7);}}',[
 ('javax.net.ssl.SSLContext.getDefault()',TLS+'.getDefault','TLS','definite',{'protocolStatus':'unknown'}),
 ('javax.net.ssl.SSLContext.getDefault().getSocketFactory()',TLS+'.getSocketFactory','TLS','definite',{}),
 ('f.createSocket(7)',SF+'.createSocket','TLS','unknown',{'operationStatus':'unresolved-overload'})]),
 ('JSOCK-NO-USE','class F {void f()throws Exception{javax.net.ssl.SSLContext.getInstance("TLSv1.3").getSocketFactory();}}',[
 ('javax.net.ssl.SSLContext.getInstance("TLSv1.3")',TLS+'.getInstance','TLS','definite',{'protocol':'TLSv1.3'}),
 ('javax.net.ssl.SSLContext.getInstance("TLSv1.3").getSocketFactory()',TLS+'.getSocketFactory','TLS','definite',{})]),
]
def check(c,r):
 _,s,ex=c;rows=r['observations'];left=list(rows)
 if len(rows)!=len(ex):return False
 for span,api,fam,cert,cfg in ex:
  off=s.index(span);end=off+len(span);method=api.rsplit('.',1)[-1];anchor=off+span.rfind(method+'(')
  x=next((v for v in left if (v['api'],v['family'],v['certainty'])==(api,fam,cert) and v['start']=={'line':1,'column':off+1} and v['end']=={'line':1,'column':end+1} and v.get('canonicalAnchor')=={'line':1,'column':anchor+1} and all(v['configuration'].get(k)==value for k,value in cfg.items()) and v['evidence']=='source-only'),None)
  if x is None:return False
  left.remove(x)
 return not left and 'SYNTHETIC_ENDPOINT' not in json.dumps(r) and not any(x in json.dumps(r) for x in ('"negotiated"','"verifiedHandshake"'))
def main():
 p=argparse.ArgumentParser();p.add_argument('--scanner',type=Path,default=R);p.add_argument('--output',type=Path,required=True);a=p.parse_args()
 spec=importlib.util.spec_from_file_location('java_source',a.scanner/'scripts/java-depth-scan.py');J=importlib.util.module_from_spec(spec);spec.loader.exec_module(J)
 files=[(hashlib.sha256(s.encode()).hexdigest(),s.encode(),s) for _,s,_ in CASES];t=time.monotonic()
 import inspect
 out=J.scan(files,[],{},shutil.which('java'),**({'canonical_anchors':True} if 'canonical_anchors' in inspect.signature(J.scan).parameters else {}))
 results=[{'id':c[0],'state':'pass' if check(c,r) else 'fail','status':r['status'],'observations':r['observations'],'sourceSha256':r['sha256']} for c,r in zip(CASES,out['files'])]
 # Default v1 report remains unchanged: getSocketFactory reference only.
 old=J.scan(files[:1],[],{},shutil.which('java'));r=old['files'][0]
 results.append({'id':'JSOCK-LEGACY-V1','state':'pass' if old['version']==1 and [x['api'] for x in r['observations']]==[TLS+'.getInstance',TLS+'.getSocketFactory'] and all('canonicalAnchor' not in x for x in r['observations']) else 'fail','status':r['status'],'observations':r['observations']})
 result={'version':1,'mode':'native JDK parse only; TLS source configuration not negotiation','duration':time.monotonic()-t,'pass':sum(r['state']=='pass' for r in results),'fail':sum(r['state']=='fail' for r in results),'results':results}
 a.output.write_text(json.dumps(result,sort_keys=True,separators=(',',':'))+'\n');print(json.dumps({k:v for k,v in result.items() if k!='results'}|{'failIds':[r['id'] for r in results if r['state']=='fail']}));return bool(result['fail'])
if __name__=='__main__':raise SystemExit(main())
