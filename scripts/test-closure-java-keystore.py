"""Source-first keystore/trust-manager controls against actual JDK parser; no runtime store access."""
from __future__ import annotations
import argparse,hashlib,json,runpy,shutil,time
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
KS='import java.security.KeyStore; '
TM='import javax.net.ssl.TrustManagerFactory; '
CASES=[]
def add(i,body,ops,status='parsed',imps=KS,*,prefix='',reason=None):
 source=imps+'class Case'+i.replace('-','')+'{'+prefix+' void f()throws Exception{'+body+'}}'
 CASES.append((i,source,ops,status,reason))
def fact(op,site,evidence='bound-call',reason='runtime-unverified',config=False):
 return dict(operation=op,site=site,evidence=evidence,reason=reason,configuration=config)
get='KeyStore.getInstance("PKCS12")'
add('60-10','var s='+get+';s.load(null,null);',[fact('keystore-pkcs12',get,config=True),fact('key-read','s.load(null,null)')])
add('60-11','var s=KeyStore.getInstance("PKCS12");s.load(null,null);',[],imps='',prefix='static class KeyStore{static KeyStore getInstance(String s){return null;}void load(Object a,Object b){}}')
add('60-12','var s='+get+';s.load();',[fact('keystore-pkcs12',get,config=True),fact('key-read','s.load()','unknown','unsupported-form')],'partial',reason='unsupported-form')
trust='TrustManagerFactory.getInstance("PKIX")'
add('60-22','var s='+get+';var t='+trust+';t.init(s);',[fact('keystore-pkcs12',get,config=True),fact('truststore-reference','t.init(s)','configured',config=True)],imps=KS+TM)
add('60-23','var s='+get+';var t='+trust+';t.init(s);',[fact('keystore-pkcs12',get,config=True)],imps=KS,prefix='static class TrustManagerFactory{static TrustManagerFactory getInstance(String s){return null;}void init(Object o){}}',status='partial',reason='ambiguous-binding')
add('60-24','var t='+trust+';t.init(null);',[fact('truststore-reference','t.init(null)','unknown','unsupported-form')],imps=TM,status='partial',reason='unsupported-form')
add('JK-OVERLOAD-BAD','var s='+get+';var t=TrustManagerFactory.getInstance("PKIX",7);t.init(s);',[fact('keystore-pkcs12',get,config=True)],imps=KS+TM,status='partial',reason='unsupported-form')
add('JK-OVERLOAD-OPAQUE','var s='+get+';var t=TrustManagerFactory.getInstance("PKIX",opaque);t.init(s);',[fact('keystore-pkcs12',get,config=True),fact('truststore-reference','t.init(s)','configured',config=True)],imps=KS+TM)
add('JK-MANAGER-PARAMS','var t='+trust+';t.init(params);',[fact('truststore-reference','t.init(params)','unknown','unsupported-form')],imps=TM,status='partial',reason='unsupported-form')
add('JK-KEYMANAGER','var s='+get+';var t=KeyManagerFactory.getInstance("SunX509");t.init(s,pwd);',[fact('keystore-pkcs12',get,config=True),fact('keystore-setup','t.init(s,pwd)','configured',config=True)],imps=KS+'import javax.net.ssl.KeyManagerFactory; ')
add('JK-KEYMANAGER-UNRESOLVED','var t=KeyManagerFactory.getInstance("SunX509");t.init(unknown,pwd);',[fact('keystore-setup','t.init(unknown,pwd)','unknown','unsupported-form')],imps='import javax.net.ssl.KeyManagerFactory; ',status='partial',reason='unsupported-form')
add('32-05','var s=KeyStore.getInstance("KeychainStore");s.getCertificate("SYNTHETIC_ALIAS");',[fact('keystore-setup','KeyStore.getInstance("KeychainStore")',config=True),fact('certificate-load','s.getCertificate("SYNTHETIC_ALIAS")')])
add('32-06','var s=KeyStore.getInstance("Windows-ROOT");s.load(null,null);',[fact('keystore-setup','KeyStore.getInstance("Windows-ROOT")',config=True),fact('key-read','s.load(null,null)')])
add('32-11','var p=Security.getProvider("SunPKCS11");p.configure("SYNTHETIC_MODULE");',[fact('keystore-pkcs11','Security.getProvider("SunPKCS11")','configured',config=True),fact('configuration','p.configure("SYNTHETIC_MODULE")','configured',config=True)],imps='import java.security.Security; ')
add('32-14','var s=KeyStore.getInstance("PKCS11");s.load(null,pin);',[fact('keystore-pkcs11','KeyStore.getInstance("PKCS11")',config=True),fact('key-read','s.load(null,pin)')])
add('32-17','KeyStore.getInstance("PKCS11");',[fact('keystore-pkcs11','KeyStore.getInstance("PKCS11")',config=True)])
add('32-18','if(flag){KeyStore.getInstance("PKCS11");}else{KeyStore.getInstance("PKCS12");}',[fact('keystore-pkcs11','KeyStore.getInstance("PKCS11")','conditional-call',config=True),fact('keystore-pkcs12',get,'conditional-call',config=True)])
add('32-22','KeyStore.getInstance("AndroidKeyStore");',[fact('keystore-android','KeyStore.getInstance("AndroidKeyStore")',config=True)])
add('32-25','KeyStore.getInstance("JKS");',[fact('keystore-jks','KeyStore.getInstance("JKS")',config=True)])
def check(c,r):
 id,src,want,status,reason=c
 if r['status']!=status or (reason is not None and r['reason']!=reason):return False
 if len(want)!=len(r['facts']):return False
 actual=list(r['facts'])
 for e in want:
  p=src.index(e['site']);point=(src[:p].count('\n')+1,len(src[:p].rsplit('\n',1)[-1].encode('utf-16-le'))//2+1)
  matched=next((f for f in actual if (f['line'],f['column'])==point and all(f[k]==e[k] for k in ('operation','evidence','reason')) and (f.get('configuration')=='source')==e['configuration']),None)
  if matched is None:return False
  actual.remove(matched)
 return not actual and 'SYNTHETIC_' not in json.dumps(r) and not any(k in json.dumps(r) for k in ['"hardwareVerified"','"runtimeObserved"','"keyBytes"'])
def main():
 p=argparse.ArgumentParser();p.add_argument('--scanner',type=Path,default=ROOT);p.add_argument('--output',type=Path,required=True);a=p.parse_args()
 J=runpy.run_path(str(a.scanner/'scripts/xxl/java_keystore_inventory.py'));files=[]
 for ix,(_,src,_,_,_) in enumerate(CASES,1):files.append({'ordinal':ix,'path':f'Case{ix}.java','language':'java','sha256':hashlib.sha256(src.encode()).hexdigest(),'source':src})
 t=time.monotonic();rows=J['analyze'](files,shutil.which('java'));results=[{'id':c[0],'state':'pass' if check(c,r) else 'fail','status':r['status'],'reason':r['reason'],'facts':r['facts'],'sourceSha256':r['sha256']} for c,r in zip(CASES,rows)]
 obj={'version':1,'mode':'native JDK source-only','duration':time.monotonic()-t,'pass':sum(x['state']=='pass' for x in results),'fail':sum(x['state']=='fail' for x in results),'results':results}
 a.output.write_text(json.dumps(obj,sort_keys=True,separators=(',',':'))+'\n');print(json.dumps({k:v for k,v in obj.items() if k!='results'}|{'failIds':[r['id'] for r in results if r['state']=='fail']}));return int(obj['fail']>0)
if __name__=='__main__':raise SystemExit(main())
