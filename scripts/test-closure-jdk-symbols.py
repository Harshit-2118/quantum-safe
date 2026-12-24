"""Source-first native JDK semantic corroboration, rejection and CLI controls."""
from __future__ import annotations
import argparse,hashlib,json,runpy,shutil,subprocess,sys,tempfile,time,re
from pathlib import Path
R=Path(__file__).resolve().parents[1]
MD='java.security.MessageDigest';CI='javax.crypto.Cipher';SIGN='java.security.Signature';MAC='javax.crypto.Mac';TLS='javax.net.ssl.SSLContext';KP='java.security.KeyPairGenerator';KS='java.security.KeyStore';TM='javax.net.ssl.TrustManagerFactory'
# Labels are source syntax and declared JDK method owners before attribution.
# The test does not invoke any of these target classes.
PLANS=[
 ('60-01','import java.security.MessageDigest;','MessageDigest.getInstance("SHA-384");','',[(MD+'.getInstance','getInstance("SHA-384")')],[]),
 ('60-04','','javax.crypto.Cipher.getInstance("AES/GCM/NoPadding");','',[(CI+'.getInstance','getInstance("AES/GCM/NoPadding")')],[]),
 ('60-07','import java.security.MessageDigest;','MessageDigest.getInstance("SHA-384","SYNTHETIC_PROVIDER");','',[(MD+'.getInstance','getInstance("SHA-384","SYNTHETIC_PROVIDER")')],[]),
 ('60-10','import java.security.KeyStore;','var s=KeyStore.getInstance("PKCS12"); s.load(null,null);','',[],[(KS+'.getInstance','getInstance("PKCS12")'),(KS+'.load','load(null,null)')]),
 ('60-13','import java.security.Signature;','Signature s=Signature.getInstance("Ed25519"); s.initSign(k);','java.security.PrivateKey k',[(SIGN+'.getInstance','getInstance("Ed25519")'),(SIGN+'.initSign','initSign(k)')],[]),
 ('60-16','import javax.crypto.Mac;','Mac a=Mac.getInstance("HmacSHA512"); Mac b=a; b.doFinal(data);','byte[] data',[(MAC+'.getInstance','getInstance("HmacSHA512")'),(MAC+'.doFinal','doFinal(data)')],[]),
 ('60-19','import javax.net.ssl.SSLContext;','SSLContext c=SSLContext.getInstance("TLSv1.2"); c.init(null,null,null);','',[(TLS+'.getInstance','getInstance("TLSv1.2")'),(TLS+'.init','init(null,null,null)')],[]),
 ('60-22','import java.security.KeyStore; import javax.net.ssl.TrustManagerFactory;','var s=KeyStore.getInstance("PKCS12"); var t=TrustManagerFactory.getInstance("PKIX"); t.init(s);','',[],[(KS+'.getInstance','getInstance("PKCS12")'),(TM+'.getInstance','getInstance("PKIX")'),(TM+'.init','init(s)')]),
 ('60-25','import java.security.KeyPairGenerator;','KeyPairGenerator g=KeyPairGenerator.getInstance("RSA"); g.generateKeyPair();','',[(KP+'.getInstance','getInstance("RSA")'),(KP+'.generateKeyPair','generateKeyPair()')],[]),
]
def inp(src):
 raw=src.encode();return (hashlib.sha256(raw).hexdigest(),raw,src)
def point(src,token):
 i=src.index(token);a=re.split(r'\r\n|\r|\n',src[:i]);return {'line':len(a),'column':len(a[-1].encode('utf-16-le'))//2+1}
def posset(s,expected):return {(api,v['line'],v['column']) for api,token in expected for v in [point(s,token)]}
def check(s,r,primary,supplement):
 if r['parserStatus']!='parsed' or r['attributionStatus']!='attributed':return False
 a={(x['api'],x['canonicalAnchor']['line'],x['canonicalAnchor']['column']) for x in r['observations'] if x['jdkSymbolStatus']=='confirmed-jdk-symbol'}
 b={(x['api'],x['anchor']['line'],x['anchor']['column']) for x in r['unmatchedJdkSymbols']}
 return a==posset(s,primary) and b==posset(s,supplement) and len(a)==len(r['observations']) and len(b)==len(r['unmatchedJdkSymbols'])
def main():
 p=argparse.ArgumentParser();p.add_argument('--scanner',type=Path,default=R);p.add_argument('--output',type=Path,required=True);a=p.parse_args()
 J=runpy.run_path(str(a.scanner/'scripts/java-jdk-symbols.py'));java=shutil.which('java');t=time.monotonic();results=[]
 def record(id,ok,**detail):results.append({'id':id,'state':'pass' if ok else 'fail',**detail})
 sources=[imp+'\r\npublic class S'+id.replace('-','')+'{void invoke('+params+')throws Exception{String text="𝄞"; '+body+'}}' for id,imp,body,params,_,_ in PLANS]
 files=list(map(inp,sources));out=J['scan'](files,[],{},java)
 # Corroborate KeyStore/TrustManager lexical rows with actual native key adapter.
 K=runpy.run_path(str(a.scanner/'scripts/xxl/java_keystore_inventory.py'))
 kin=[{'ordinal':i+1,'path':f'S{i+1}.java','language':'java','sha256':files[i][0],'source':sources[i]} for i in (3,7)]
 keyrows={r['ordinal']:r for r in K['analyze'](kin,java)}
 for i,(plan,s,r) in enumerate(zip(PLANS,sources,out['files']),1):
  id,_,_,_,primary,supplement=plan
  ok=check(s,r,primary,supplement) and not out['runtimeProviderVerified'] and 'SYNTHETIC_PROVIDER' not in json.dumps(r)
  if id=='60-10':ok=ok and keyrows[i]['status']=='parsed' and [x['operation'] for x in keyrows[i]['facts']]==['keystore-pkcs12','key-read']
  if id=='60-22':ok=ok and keyrows[i]['status']=='parsed' and [x['operation'] for x in keyrows[i]['facts']]==['keystore-pkcs12','truststore-reference']
  record(id,ok,parserStatus=r['parserStatus'],attributionStatus=r['attributionStatus'],confirmed=len(primary),supplemental=len(supplement),sourceSha256=r['sha256'],observations=r['observations'],unmatchedJdkSymbols=r['unmatchedJdkSymbols'])
 # Actual valid local lookalike; javac should resolve to local class, not java.base.
 negative='public class Local {static class MessageDigest {static Object getInstance(String a){return null;}}void f(){MessageDigest.getInstance("SHA-256");}}'
 n=J['scan']([inp(negative)],[],{},java)['files'][0]
 record('JDKSYM-LOCAL-LOOKALIKE',n['attributionStatus']=='attributed' and n['observations']==[] and n['unmatchedJdkSymbols']==[],attributionStatus=n['attributionStatus'])
 # Wrong overload is a compile-time error. An otherwise valid adjacent unit
 # keeps parser observations but receives no semantic authority credit.
 err='public class TypeError {void f() throws Exception {java.security.MessageDigest.getInstance(7);}}'
 e=J['scan']([inp(err),files[0]],[],{},java)['files']
 record('JDKSYM-TYPE-ERROR',e[0]['attributionStatus']=='type-error' and all(x['jdkSymbolStatus']!='confirmed-jdk-symbol' for x in e[0]['observations']),attributionStatus=e[0]['attributionStatus'])
 record('JDKSYM-BATCH-INCOMPLETE',e[1]['attributionStatus']=='batch-incomplete' and len(e[1]['observations'])==1 and all(x['jdkSymbolStatus']=='attribution-unavailable' for x in e[1]['observations']),attributionStatus=e[1]['attributionStatus'])
 rejected='class Invalid {void f( {}}';r=J['attribute']([inp(rejected)],java)[0]
 record('JDKSYM-PARSE-ERROR',r['status']=='parse-error' and not r['symbols'],attributionStatus=r['status'])
 # Offline external import and intentionally excluded JDK module cannot
 # silently become native symbol proof. No raw diagnostics are exported.
 missing='import synthetic.external.PRIVATE_TYPE; class Missing {void f(PRIVATE_TYPE x){}}'
 external=J['attribute']([inp(missing),inp('class SQL {java.sql.Connection c;}')],java)
 record('JDKSYM-EXTERNAL-UNRESOLVED',external[0]['status']=='type-error' and not external[0]['symbols'] and 'PRIVATE_TYPE' not in json.dumps(external))
 record('JDKSYM-SYSTEM-MODULE-LIMIT',external[1]['status']=='type-error' and not external[1]['symbols'])
 module=J['attribute']([inp('module synthetic.module {}')],java)[0]
 record('JDKSYM-UNSUPPORTED-MODULE',module['status']=='unsupported-module' and not module['symbols'])
 rec=J['attribute']([files[0]],java)[0]
 record('JDKSYM-RECOVERY',rec['status']=='attributed' and len(rec['symbols'])==1,attributionStatus=rec['status'])
 record('JDKSYM-UNAVAILABLE',J['attribute']([files[0]],None)[0]['status']=='unavailable')
 # Closed response rejects forged claims and wrong coordinate, count, or digest.
 sym=rec['symbols'][0];z=sym['anchor'];header=f"S\t1\t{files[0][0]}\tattributed\n";f=f"F\t1\t{z['line']}\t{z['column']}\t{sym['api']}\n"
 def bad(id,text):
  try:J['validate'](text.encode(),[files[0]]);ok=False
  except (ValueError,TypeError,KeyError,IndexError):ok=True
  record(id,ok)
 bad('JDKSYM-FORGED-DIGEST',header.replace(files[0][0],'0'*64)+f)
 bad('JDKSYM-FORGED-OWNER',header+f.replace(sym['api'],'fake.crypto.MessageDigest.getInstance'))
 bad('JDKSYM-OWNER-MEMBER-PAIR',header+f.replace(sym['api'],'javax.net.ssl.SSLParameters.getInstance'))
 bad('JDKSYM-UNALIGNED',header+f.replace(f"\t{z['column']}\t",f"\t{z['column']+1}\t"))
 bad('JDKSYM-DUPLICATE',header+f+f)
 bad('JDKSYM-STALE-STATUS',header.replace('attributed','type-error')+f)
 with tempfile.TemporaryDirectory(prefix='qs-jdk-symbol-test-') as td:
  root=Path(td);data=root/'input';data.mkdir();(data/'S.java').write_bytes(files[0][1]);manifest=root/'approved.json';manifest.write_text(json.dumps({'version':1,'files':[{'path':'S.java','sha256':files[0][0]}]}))
  output=root/'result.json';base=[sys.executable,'-I','-S','-B',str(a.scanner/'scripts/java-jdk-symbols.py'),'--manifest',str(manifest),'--data-root',str(data),'--output',str(output)]
  no=subprocess.run(base,capture_output=True,timeout=5)
  record('JDKSYM-OPT-IN',no.returncode!=0 and not output.exists(),exit=no.returncode)
  yes=subprocess.run(base+['--enable-jdk-symbols'],capture_output=True,timeout=40);j=json.loads(output.read_text()) if output.exists() else {}
  record('JDKSYM-CLI',yes.returncode==0 and j.get('adapter')=='java-jdk-symbols-v1' and j.get('runtimeProviderVerified') is False and j['files'][0]['observations'][0]['jdkSymbolStatus']=='confirmed-jdk-symbol' and 'S.java' not in output.read_text(),exit=yes.returncode)
 result={'version':1,'mode':'native JDK parse + JDK-only attribution, no generation/target execution','duration':time.monotonic()-t,'pass':sum(r['state']=='pass' for r in results),'fail':sum(r['state']=='fail' for r in results),'results':results}
 a.output.write_text(json.dumps(result,sort_keys=True,separators=(',',':'))+'\n');print(json.dumps({k:v for k,v in result.items() if k!='results'}|{'failIds':[r['id'] for r in results if r['state']=='fail']}));return bool(result['fail'])
if __name__=='__main__':raise SystemExit(main())
