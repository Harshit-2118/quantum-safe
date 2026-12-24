"""Actual native JDK source-only keystore probes; inert synthetic fixtures."""
from __future__ import annotations
import argparse,collections,hashlib,json,runpy,shutil,time
from pathlib import Path
R=Path(__file__).resolve().parents[1]
KS='import java.security.KeyStore; '
SEC='import java.security.Security; '
SIG='import java.security.Signature; import java.security.PrivateKey; '
CASES=[]
def c(i,d,source,ops,*,checks=(),group='main',status=None):
    CASES.append(dict(id=i,description=d,source=source,ops=ops,checks=checks,group=group,status=status))
def e(op,v,i=0):return ('evidence',(op,i),v)
def mark(op,t,i=0):return ('site',(op,i),t)
def k(op,role='unknown',i=0):return ('key',(op,i),role)
def no(op,i=0):return ('no-key',(op,i))
def shared(*refs):return ('shared',refs)
def distinct(*refs):return ('distinct',refs)
def ref(op,i=0):return (op,i)
def wrap(body,imp=KS):return imp+'class Case {void run(){'+body+'}}'
c('32-01','native KeyStore setup is source-only bound factory',wrap('var store=KeyStore.getInstance("PKCS12");'),['keystore-pkcs12'],checks=[mark('keystore-pkcs12','KeyStore.getInstance('),e('keystore-pkcs12','bound-call')])
c('32-02','PKCS12 load request not actual store read',wrap('KeyStore s=KeyStore.getInstance("PKCS12");s.load(input,password);'),['keystore-pkcs12','key-read'],checks=[no('key-read')])
c('32-03','JKS source format separate from PKCS12',wrap('KeyStore s=KeyStore.getInstance("JKS");s.getKey("PRIVATE_ALIAS",password);'),['keystore-jks','key-handle'],checks=[k('key-handle')])
c('32-04','AndroidKeyStore source type and opaque alias handle only',wrap('KeyStore s=KeyStore.getInstance("AndroidKeyStore");s.getKey("PRIVATE_ANDROID_ALIAS",password);'),['keystore-android','key-handle'],checks=[k('key-handle')])
c('32-05','Java KeychainStore type is source reference, not Apple runtime proof',wrap('var s=KeyStore.getInstance("KeychainStore");s.getCertificate("PRIVATE_KEYCHAIN");'),['keystore-setup','certificate-load'],checks=[('certificate',ref('certificate-load'))])
c('32-06','OS store name source reference, no OS provider availability',wrap('var s=KeyStore.getInstance("Windows-MY");s.load(null,null);'),['keystore-setup','key-read'])
c('32-08','truststore and keystore configuration references remain distinct','import javax.net.ssl.TrustManagerFactory; '+wrap('System.setProperty("javax.net.ssl.trustStore","PRIVATE_TRUST_PATH");System.setProperty("javax.net.ssl.keyStore","PRIVATE_KEY_PATH");var s=KeyStore.getInstance("JKS");var t=TrustManagerFactory.getInstance("PKIX");t.init(s);'),['truststore-reference','keystore-setup','keystore-jks','truststore-reference'],checks=[e('truststore-reference','configured',0),e('truststore-reference','configured',1)])
c('32-09','dynamic format withholds exact JCA store family',wrap('KeyStore.getInstance(format);'),['keystore-format-unknown'],checks=[e('keystore-format-unknown','unknown')],status='partial')
c('32-10','SunPKCS11 provider obtain and configure only; store source reference',wrap('var p=Security.getProvider("SunPKCS11").configure("PRIVATE_MODULE");KeyStore.getInstance("PKCS11",p);',KS+SEC),['keystore-pkcs11','configuration','keystore-pkcs11'],checks=[e('keystore-pkcs11','configured',0),e('keystore-pkcs11','bound-call',1)])
c('32-11','provider configure file reference no actual PKCS11 module or slot read',wrap('var p=Security.getProvider("SunPKCS11");p.configure("PRIVATE_MODULE_FILE");',SEC),['keystore-pkcs11','configuration'],checks=[e('configuration','configured')])
c('32-14','store load cannot prove hardware session lifecycle',wrap('var s=KeyStore.getInstance("PKCS11");s.load(null,pin);'),['keystore-pkcs11','key-read'],checks=[no('key-read')])
c('32-15','opaque key handle use preserves exact getKey site; role unknown',wrap('var s=KeyStore.getInstance("PKCS12");var h=s.getKey("PRIVATE_HANDLE",password);var sig=Signature.getInstance("SHA256withRSA");sig.initSign((PrivateKey)h);',KS+SIG),['keystore-pkcs12','key-handle','initialize'],checks=[k('key-handle'),k('initialize'),shared(ref('key-handle'),ref('initialize')),mark('initialize','sig.initSign(')])
c('32-17','hardware capability cannot follow PKCS11 store declaration',wrap('KeyStore.getInstance("PKCS11");'),['keystore-pkcs11'],checks=[e('keystore-pkcs11','bound-call')])
c('32-18','conditional fallback source declarations remain possible only',wrap('if(flag){KeyStore.getInstance("PKCS11");}else{KeyStore.getInstance("PKCS12");}'),['keystore-pkcs11','keystore-pkcs12'],checks=[e('keystore-pkcs11','conditional-call'),e('keystore-pkcs12','conditional-call')])
c('32-22','Android store hint not device-bound enforcement or hardware proof',wrap('KeyStore.getInstance("AndroidKeyStore");'),['keystore-android'])
c('32-23','local test provider same name defeats imported authority',KS+'class Case {static class KeyStore{static Object getInstance(String x){return null;}}void run(){KeyStore.getInstance("PKCS11");}}',[])
c('32-24','unselected provider reference is configuration only',wrap('Security.getProvider("SunPKCS11");',SEC),['keystore-pkcs11'],checks=[e('keystore-pkcs11','configured')])
c('32-25','parsed source request does not observe any runtime provider/keystore',wrap('KeyStore.getInstance("JKS");'),['keystore-jks'],checks=[e('keystore-jks','bound-call')])
c('32-26','opaque grouping same key result across two consumers distinct from other handle',wrap('var s=KeyStore.getInstance("PKCS12");var a=s.getKey("PRIVATE_SAME",p);var b=s.getKey("PRIVATE_SAME",p);var sig=Signature.getInstance("SHA256withRSA");sig.initSign((PrivateKey)a);sig.initSign((PrivateKey)b);',KS+SIG),['keystore-pkcs12','key-handle','key-handle','initialize','initialize'],checks=[shared(ref('key-handle',0),ref('initialize',0)),shared(ref('key-handle',1),ref('initialize',1)),distinct(ref('key-handle',0),ref('key-handle',1))])
# Hard negatives and exact uncertainty twins.
c('KSNEG-01','invalid numeric provider argument not a definite store call',wrap('KeyStore.getInstance("PKCS12",7);'),['keystore-setup'],checks=[e('keystore-setup','unknown')],status='partial')
c('KSNEG-02','opaque getEntry is not a proven key handle for signing',wrap('var s=KeyStore.getInstance("JKS");var h=s.getEntry("PRIVATE_HANDLE",p);var sig=Signature.getInstance("SHA256withRSA");sig.initSign((PrivateKey)h);',KS+SIG),['keystore-jks','key-read'],checks=[no('key-read')])
c('KSNEG-03','wrong KeyStore setEntry arity uncertain',wrap('var s=KeyStore.getInstance("JKS");s.setEntry(alias,entry);'),['keystore-jks','key-write'],checks=[e('key-write','unknown')],status='partial')
c('KSNEG-04','same FQ local source import does not bind JCA',wrap('KeyStore.getInstance("PKCS12");'),[],group='spoof')
c('KSNEG-05','local JCA-looking class declaration itself not provider', 'package java.security; class KeyStore {static Object getInstance(String s){return null;}}',[],group='spoof')
c('KSNEG-06','certificate public key handle and certificate identity remain opaque',wrap('var s=KeyStore.getInstance("PKCS12");var c=s.getCertificate("PRIVATE_CERT");var key=c.getPublicKey();'),['keystore-pkcs12','certificate-load','public-key'],checks=[('certificate',ref('certificate-load')),('certificate',ref('public-key')),k('public-key','public')])
c('KSNEG-07','unknown reassignment does not retain store owner',wrap('var s=KeyStore.getInstance("PKCS12");if(flag)s=other();s.getKey(alias,p);'),['keystore-pkcs12'])
c('KSNEG-08','supplementary character preserves UTF16 source point',wrap('String text="😀";KeyStore.getInstance("JKS");'),['keystore-jks'],checks=[mark('keystore-jks','KeyStore.getInstance(')])
c('KSNEG-09','static imported local method shadows known authority','import static java.security.KeyStore.getInstance; class Case {static Object getInstance(String x){return null;}void run(){getInstance("PKCS11");}}',[],status='partial')
c('KSNEG-10','method reference is not key access or store setup',wrap('Object ref=KeyStore::getInstance;'),[])
c('KSNEG-11','after terminal branch no fake invocation',wrap('if(true)return;KeyStore.getInstance("JKS");'),[])
c('KSNEG-12','unrelated String cast cannot promote opaque key into signing use',wrap('var s=KeyStore.getInstance("JKS");var h=s.getKey(alias,p);var sig=Signature.getInstance("SHA256withRSA");sig.initSign((String)h);',KS+SIG),['keystore-jks','key-handle'])
c('KSNEG-13','source-only deletion request not destroyed key',wrap('var s=KeyStore.getInstance("JKS");s.deleteEntry("PRIVATE_ALIAS");'),['keystore-jks','delete-request'])
c('KSNEG-14','literal mention is not PKCS11 provider',wrap('String hint="PKCS11";'),[])
c('KSNEG-15','unsupported short-circuit assignment invalidates store receiver',wrap('var s=KeyStore.getInstance("JKS");boolean x=flag&&(s=other())!=null;s.getKey(alias,p);'),['keystore-jks'],status='partial')
c('KSNEG-16','non-string literal KeyStore alias invalid',wrap('var s=KeyStore.getInstance("JKS");s.getKey(7,p);'),['keystore-jks','key-handle'],checks=[e('key-handle','unknown')],status='partial')
c('KSNEG-17','malformed JCA signature factory cannot establish key-handle consumer',wrap('var s=KeyStore.getInstance("JKS");var h=s.getKey(alias,p);var sig=Signature.getInstance(7);sig.initSign((PrivateKey)h);',KS+SIG),['keystore-jks','key-handle'])
c('KSNEG-18','opaque constructor receiving store invalidates later ownership',wrap('var s=KeyStore.getInstance("JKS");new Holder(s);s.getKey(alias,p);'),['keystore-jks'],status='partial')
c('KSNEG-19','static import spoof of admitted same FQ local declaration withheld','import static java.security.KeyStore.getInstance; class Case {void run(){getInstance("JKS");}}',[],group='spoof',status='partial')
def file(i,p,s):return {'ordinal':i,'path':p,'language':'java','source':s,'sha256':hashlib.sha256(s.encode()).hexdigest()}
def get(f,ref):
    op,i=ref;return [r for r in f if r['operation']==op][i]
def pt(s,t):
    p=s[:s.index(t)];return (p.count('\n')+1,len(p.rsplit('\n',1)[-1].encode('utf-16-le'))//2+1)
def pkey(x):
    k=x.get('key');return (k['ordinal'],k['line'],k['column']) if k else None
def check(case,source,row):
    f=row['facts'];ok=collections.Counter(x['operation'] for x in f)==collections.Counter(case['ops'])
    try:
        for kind,*v in case['checks']:
            if kind in ('shared','distinct'):
                sites=[pkey(get(f,n)) for n in v[0]];ok=ok and None not in sites and (len(set(sites))==1 if kind=='shared' else len(set(sites))==len(sites))
            else:
                x=get(f,v[0])
                if kind=='site':ok=ok and (x['line'],x['column'])==pt(source,v[1])
                elif kind=='key':ok=ok and x.get('key',{}).get('role')==v[1] and x['key']['origin']=='provider-managed'
                elif kind=='no-key':ok=ok and 'key' not in x
                elif kind=='certificate':ok=ok and x.get('certificate',{}).get('signatureFamily')=='unknown'
                else:ok=ok and x.get(kind)==v[1]
        if case['status']:ok=ok and row['status']==case['status']
    except (KeyError,IndexError,TypeError):ok=False
    privacy='PRIVATE_' not in json.dumps(row,sort_keys=True)
    return {'id':case['id'],'state':'pass' if ok and privacy else 'fail','status':row['status'],'reason':row['reason'],'facts':f,'expectedOperations':case['ops'],'privacy':privacy}
def main():
    p=argparse.ArgumentParser();p.add_argument('--output',type=Path,required=True);p.add_argument('--baseline-scanner',type=Path);p.add_argument('--model',type=Path);p.add_argument('--case',action='append',default=[]);a=p.parse_args()
    groups={};start=time.monotonic()
    for ix,case in enumerate(CASES,1):
        if a.case and case['id'] not in a.case:continue
        src=case['source']
        if case['group']=='main':src='package qskey%d; '%ix+src
        groups.setdefault(case['group'],[]).append((case,src,ix))
    out=[]
    if a.baseline_scanner:
        W=runpy.run_path(str(a.baseline_scanner/'scripts/java-depth-scan.py'))
        for cases in groups.values():
            files=[(hashlib.sha256(s.encode()).hexdigest(),s.encode(),s) for _,s,_ in cases]
            r=W['scan'](files,[],{},shutil.which('java'))
            for (c,_,_),q in zip(cases,r['files']):out.append({'id':c['id'],'legacyObservations':len(q['observations']),'legacyStatus':q['status'],'structuredKeyFacts':0})
        o={'version':1,'mode':'actual baseline JDK source adapter; structured KeyStore facts absent','tests':out}
    else:
        W=runpy.run_path(str(R/'scripts/xxl/java_keystore_inventory.py'));M=runpy.run_path(str(a.model)) if a.model else None
        for cases in groups.values():
            files=[file(i,'case%d.java'%i,s) for c,s,i in cases];rows=W['analyze'](files)
            for (c,s,i),q in zip(cases,rows):
                t=check(c,s,q)
                if M:
                    # Root requires contiguous ordinals for inventory; project
                    # test slice maps this isolated one-file row to ordinal1.
                    ff=json.loads(json.dumps(q['facts']))
                    for f in ff:
                        f['ordinal']=1
                        for name in ('key','certificate'):
                            if name in f:f[name]['ordinal']=1
                    cov=[{'ordinal':1,'language':'java','status':q['status'],'reason':q['reason']}]
                    try:
                        local=M['build'](ff,cov);safe=M['restrict'](local);M['validate'](safe)
                        ok='PRIVATE_' not in json.dumps(local)+json.dumps(safe) and all(r.get('position') is None for r in safe['components'] if 'position' in r)
                    except (ValueError,TypeError,KeyError):ok=False
                    t['graphValidation']=ok
                    if not ok:t['state']='fail'
                out.append(t)
        o={'version':1,'mode':'actual native JDK source-only keystore; synthetic fixtures, no store/provider loaded','tests':out,'pass':sum(t['state']=='pass' for t in out),'fail':sum(t['state']=='fail' for t in out)}
    o['elapsedSeconds']=round(time.monotonic()-start,3)
    with a.output.open('x') as f:json.dump(o,f,sort_keys=True,indent=2);f.write('\n')
    print(json.dumps({'cases':len(out),'failIds':[t['id'] for t in out if t.get('state')=='fail']}));return int(o.get('fail',0)!=0)
if __name__=='__main__':raise SystemExit(main())
