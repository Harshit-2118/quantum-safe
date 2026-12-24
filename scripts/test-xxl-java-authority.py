"""Distinct inert native JDK parser controls: Java authority and Spring static candidates.
The compiler parses trusted in-memory strings only; target code is never compiled/executed.
Output is compact and excludes source text, private paths, literal handles or bean names.
"""
from __future__ import annotations
import argparse,hashlib,importlib.util,json,re,shutil,sys,time
from pathlib import Path
ROOT=Path(__file__).resolve().parent
def adapter(root):
    spec=importlib.util.spec_from_file_location('java_depth_scan',root/'scripts/java-depth-scan.py')
    mod=importlib.util.module_from_spec(spec);spec.loader.exec_module(mod);return mod
def file(s):
    raw=s.encode();return hashlib.sha256(raw).hexdigest(),raw,s
C='javax.crypto.Cipher'; MD='java.security.MessageDigest'; SG='java.security.Signature'; KP='java.security.KeyPairGenerator'
BC='org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder'; PE='org.springframework.security.crypto.password.PasswordEncoder'; PEF='org.springframework.security.crypto.factory.PasswordEncoderFactories'; JWT='org.springframework.security.oauth2.jwt.NimbusJwtDecoder'
ci='import javax.crypto.Cipher; '
md='import java.security.MessageDigest; '
spr='import org.springframework.context.annotation.Configuration; import org.springframework.context.annotation.Bean; import org.springframework.security.crypto.password.PasswordEncoder; import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder; '
pr='import org.springframework.context.annotation.Profile; '
primary='import org.springframework.context.annotation.Primary; '
qual='import org.springframework.beans.factory.annotation.Qualifier; '
conditional='import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty; '
scope='import org.springframework.context.annotation.Scope; import org.springframework.context.annotation.ScopedProxyMode; '
prop='import org.springframework.boot.context.properties.ConfigurationProperties; '
value='import org.springframework.beans.factory.annotation.Value; '
testcfg='import org.springframework.boot.test.context.TestConfiguration; '
junit='import org.junit.jupiter.api.Test; '
# Narrow source-first assertion data. Per-row constraints specify exact API, role,
# family, certainty when relevant; no row can match a different role by normalization.
CASES=[]
def fact(api,role,family,certainty='definite',config=None,context=None,span=None):
    x={'api':api,'role':role,'family':family,'certainty':certainty}
    if config is not None:x['configuration']=config
    if context is not None:x['context']=context
    if span is not None:x['span']=span
    return x
def c(id,desc,src,expected,*,status='parsed',reasons=(),group='java',profiles=(),properties=None):
    CASES.append(dict(id=id,description=desc,source=src,expected=expected,status=status,reasons=list(reasons),group=group,profiles=list(profiles),properties=properties or {}))
aes={'algorithm':'AES','mode':'GCM','padding':'NoPadding','providerSelection':'unspecified'}
f=lambda **kw:fact(C+'.getInstance','factory','AES',config=aes,**kw)
d=lambda **kw:fact(MD+'.getInstance','factory','SHA-256',**kw)
c('13-01','bound static import; shadowed local method is not provider', 'import static javax.crypto.Cipher.getInstance; class Case {void f(){ getInstance("AES/GCM/NoPadding"); }}', [f(span='getInstance("AES/GCM/NoPadding")')])
c('13-02','competing wildcard imports do not establish authority','import javax.crypto.*; import other.*; class Case {void f(){Cipher.getInstance("AES/GCM/NoPadding");}}',[fact('unknown','factory','unknown','unknown')])
c('13-03','fully qualified static authority independent of import', 'class Case { void f(){java.security.MessageDigest.getInstance("SHA-256");}}',[d(span='java.security.MessageDigest.getInstance("SHA-256")')])
c('13-04','local type shadow defeats external simple-name inference',ci+'class Case { static class Cipher {static Object getInstance(String x){return null;}} void f(){Cipher.getInstance("AES/GCM/NoPadding");}}',[])
c('13-05','generic helper declaration contains bounded factory, but generic return not proof of caller receiver',ci+'class Case { static <T> Object make(T t){return Cipher.getInstance("AES/GCM/NoPadding");} void f(){make(data).doFinal(data);}}',[f(),fact('unknown','operation','unknown','unknown')])
c('13-06','unique zero-arity overload resolves direct static helper only',ci+'class Case {static Cipher make(){return Cipher.getInstance("AES/GCM/NoPadding");} static Object make(String x){return null;} void f(){make().doFinal(data);}}',[f(),fact(C+'.doFinal','operation','AES')])
c('13-07','method reference alone is not factory invocation; explicit unresolved coverage',ci+'class Case {void f(){Object r=Cipher::getInstance;}}',[],status='partial',reasons=['unsupported-expression'])
c('13-08','reflection is not a bound cryptographic provider','class Case {void f(){Class.forName("javax.crypto.Cipher").getMethod("getInstance").invoke(null,"AES");}}',[fact('unknown','operation','unknown','unsupported')],status='partial',reasons=['reflection-unsupported'])
c('13-09','unavailable classpath is never resolved via target classloader or guessed as JCA', 'import unavailable.Factory; class Case {void f(){Factory.getInstance("SHA-256");}}',[])
c('13-10','final scalar literal preserved into factory',md+'class Case {static final String ALG="SHA-256";void f(){MessageDigest.getInstance(ALG);}}',[d()])
c('13-11','final receiver declared and initialized as exact API in field',md+'class Case {final MessageDigest md=MessageDigest.getInstance("SHA-256");void f(){md.digest();}}',[d(),fact(MD+'.digest','digest','SHA-256')])
c('13-12','static initializer owns local literal receiver, no target execution',md+'class Case {static {MessageDigest m=MessageDigest.getInstance("SHA-256");m.update(data);}}',[d(),fact(MD+'.update','update','SHA-256')])
c('13-13','exact typed constructor field is a possible source receiver but family remains unknown',ci+'class Case {final Cipher c;Case(Cipher x){this.c=x;}void f(){c.doFinal(data);}}',[fact(C+'.doFinal','operation','unknown','unknown')])
c('13-14','fluent chain resolves direct digest factory then digest operation',md+'class Case {void f(){MessageDigest.getInstance("SHA-256").digest(data);}}',[d(),fact(MD+'.digest','digest','SHA-256')])
c('13-15','captured lambda invocation cannot establish activation',md+'class Case {void f(){final String a="SHA-256";Runnable r=()->MessageDigest.getInstance(a);}}',[],status='partial',reasons=['unsupported-expression'])
c('13-16','anonymous class body withheld from definite inventory',ci+'class Case {void f(){new Object(){void f(){Cipher.getInstance("AES/GCM/NoPadding");}};}}',[],status='partial',reasons=['anonymous-class-unsupported'])
c('13-17','nested class accesses exact static final selector',md+'class Case {static final String A="SHA-256";static class Inner{void f(){MessageDigest.getInstance(A);}}}',[d()])
c('13-18','constant switch rule selects closed literal; no execution',md+'class Case {void f(){String a=switch(1){case 1->"SHA-256";default->"SHA-512";};MessageDigest.getInstance(a);}}',[d()])
c('13-19','literal provider selector unverified; omit provider identifier',md+'class Case {void f(){MessageDigest.getInstance("SHA-256","PRIVATE_PROVIDER");}}',[fact(MD+'.getInstance','factory','SHA-256',config={'providerSelection':'specified-unverified'})])
c('13-20','opaque provider argument does not claim effective provider',md+'class Case {void f(java.security.Provider p){MessageDigest.getInstance("SHA-256",p);}}',[fact(MD+'.getInstance','factory','SHA-256','possible',{'providerSelection':'specified-unverified','providerOverload':'unknown'})])
c('13-21','factory inventory does not imply cryptographic operation',ci+'class Case {void f(){Cipher c=Cipher.getInstance("AES/GCM/NoPadding");}}',[f()])
c('13-22','encrypt initialize uses bound JCE mode',ci+'class Case {void f(){Cipher c=Cipher.getInstance("AES/GCM/NoPadding");c.init(Cipher.ENCRYPT_MODE,key);}}',[f(),fact(C+'.init','initialize','AES',config={'direction':'encrypt'})])
c('13-23','decrypt initialize distinct direction',ci+'class Case {void f(){Cipher c=Cipher.getInstance("AES/GCM/NoPadding");c.init(Cipher.DECRYPT_MODE,key);}}',[f(),fact(C+'.init','initialize','AES',config={'direction':'decrypt'})])
c('13-24','generate-keypair role only on bound JCA instance','import java.security.KeyPairGenerator; class Case {void f(){KeyPairGenerator g=KeyPairGenerator.getInstance("RSA");g.generateKeyPair();}}',[fact(KP+'.getInstance','factory','RSA'),fact(KP+'.generateKeyPair','key-generation','RSA')])
c('13-25','sign and verify are distinct call sites','import java.security.Signature; class Case {void f(){Signature s=Signature.getInstance("Ed25519");s.initSign(k);s.sign();s.initVerify(k);s.verify(sig);}}',[fact(SG+'.getInstance','factory','Ed25519'),fact(SG+'.initSign','initialize','Ed25519',config={'purpose':'sign'}),fact(SG+'.sign','signing','Ed25519'),fact(SG+'.initVerify','initialize','Ed25519',config={'purpose':'verify'}),fact(SG+'.verify','verification','Ed25519')])
c('13-26','digest lifecycle distinguishes input update and finalize',md+'class Case {void f(){MessageDigest m=MessageDigest.getInstance("SHA-256");m.update(data);m.digest();}}',[d(),fact(MD+'.update','update','SHA-256'),fact(MD+'.digest','digest','SHA-256')])
c('13-27','JSSE engine client configuration does not imply negotiation','import javax.net.ssl.SSLContext; class Case {void f(){SSLContext c=SSLContext.getInstance("TLSv1.3");var e=c.createSSLEngine();e.setUseClientMode(true);}}',[fact('javax.net.ssl.SSLContext.getInstance','factory','TLS',config={'protocol':'TLSv1.3'}),fact('javax.net.ssl.SSLContext.createSSLEngine','factory-reference','TLS'),fact('javax.net.ssl.SSLEngine.setUseClientMode','configure','TLS',config={'clientMode':True})])
# Extra independent adversarial controls, not credited as extra tasks.
c('JX-A01','static import spoof declared locally in admitted source','import static javax.crypto.Cipher.getInstance; class Case {void f(){getInstance("AES/GCM/NoPadding");}}',[],group='spoof')
c('JX-A02','local source in JCA-named package is not provider binding','package javax.crypto; class Cipher {static Object getInstance(String x){return null;}}',[],group='spoof')
c('JX-A03','switch selector unknown cannot invent a known digest',md+'class Case {void f(int i){String a=switch(i){case 1->"SHA-256";default->"SHA-512";};MessageDigest.getInstance(a);}}',[fact(MD+'.getInstance','factory','unknown','unknown',{'algorithmStatus':'dynamic'})])
c('JX-A04','wrong overload arity cannot create typed receiver',ci+'class Case {void f(){Cipher c=Cipher.getInstance();c.init(Cipher.ENCRYPT_MODE,key);}}',[fact(C+'.getInstance','factory','unknown','unknown',{'algorithmStatus':'unresolved-overload'}),fact(C+'.init','initialize','unknown','unknown',{'direction':'encrypt'})])
c('JX-A06','competing constructors do not select a typed receiver',ci+'class Case {final Cipher c;Case(Cipher x){this.c=x;}Case(){this.c=null;}void f(){c.doFinal(data);}}',[])
c('JX-A07','same-name local class constructor injection is not JCA','class Case {static class Cipher{void doFinal(Object x){}}final Cipher c;Case(Cipher x){this.c=x;}void f(){c.doFinal(data);}}',[])
c('JX-A05','lookalike local static method prevents imported static call','import static javax.crypto.Cipher.getInstance; class Case {static Object getInstance(String a){return null;} void f(){getInstance("AES/GCM/NoPadding");}}',[])

def cfg(body,imports='',annotation='@Configuration'):
    return spr+imports+annotation+' class Config {'+body+'}'
def consumer(qualifier='',extra='',ctor='',body='encoder.encode(data);'):
    return spr+extra+'class Consumer {final PasswordEncoder encoder; Consumer('+qualifier+'PasswordEncoder encoder){this.encoder=encoder;} '+ctor+' void f(){'+body+'}}'
bean='@Bean PasswordEncoder first(){return new BCryptPasswordEncoder();}'
def b(activation=False,context='framework-configuration'):
    return fact(BC,'bean-declaration','bcrypt',config={'activation':'unknown'} if activation else {},context=context)
def enc(selection='single-static-candidate',family='bcrypt'):
    return fact(PE+'.encode','password-encoding',family,'possible' if family!='unknown' else 'unknown',{'selection':selection},'framework-injection')
c('14-01','Configuration class context is source declaration only',cfg('void f(){java.security.MessageDigest.getInstance("SHA-256");}'),[d(context='framework-configuration')],group='spring01')
c('14-02','Bean factory marked declaration, not runtime selection',cfg(bean),[b()],group='spring02')
c('14-03','unique primary narrows possible injection; no active proof',cfg('@Bean @Primary PasswordEncoder first(){return new BCryptPasswordEncoder();} @Bean PasswordEncoder second(){return new BCryptPasswordEncoder();}',primary)+consumer(),[b(),b(),enc('primary-static-candidate')],group='spring03')
c('14-04','literal qualified bean name selects static candidate',cfg(bean+' @Bean PasswordEncoder second(){return new BCryptPasswordEncoder();}')+consumer('@Qualifier("first") ',qual),[b(),b(),enc('qualified-static-candidate')],group='spring04')
c('14-05','conditional bean does not establish active selection',cfg('@Bean @ConditionalOnProperty(name="PRIVATE_PROP") PasswordEncoder first(){return new BCryptPasswordEncoder();}',conditional)+consumer(),[b(True),enc('conditional-unknown','unknown')],group='spring05')
c('14-06','scoped proxy unknown selection even with one matching declaration',cfg('@Bean @Scope(value="PRIVATE_SCOPE", proxyMode=ScopedProxyMode.TARGET_CLASS) PasswordEncoder first(){return new BCryptPasswordEncoder();}',scope)+consumer(),[b(),enc('conditional-unknown','unknown')],group='spring06')
c('14-07','competing constructors yield explicitly uncertain source-only operation',cfg(bean)+consumer(ctor='Consumer(){this.encoder=null;}'),[b(),enc('graph-incomplete','unknown')],group='spring07',status='partial',reasons=['ambiguous-injection'])
c('14-08','exact declared List element operation remains unknown rather than selected bean',cfg(bean)+spr+'class Consumer {final java.util.List<PasswordEncoder> encoders;Consumer(java.util.List<PasswordEncoder> e){this.encoders=e;}void f(){encoders.get(0).encode(data);}}',[b(),enc('graph-incomplete','unknown')],group='spring08',status='partial',reasons=['ambiguous-injection'])
c('14-09','opaque but typed candidate competes with known bean',cfg(bean+' @Bean PasswordEncoder second(){return opaque();}')+consumer(),[b(),enc('competing','unknown')],group='spring09')
c('14-10','explicit synthetic property maps known selector only',value+md+'class Case {@Value("${mode}") String mode;void f(){MessageDigest.getInstance(mode);}}',[fact(MD+'.getInstance','factory','SHA-256','possible')],group='spring10',properties={'mode':'SHA-256'})
c('14-11','ConfigurationProperties cannot prove binding from accessor',prop+md+'@ConfigurationProperties("PRIVATE_PREFIX") class Settings {String value;} class Case {Settings cfg;void f(){MessageDigest.getInstance(cfg.value);}}',[fact(MD+'.getInstance','factory','unknown','unknown',{'algorithmStatus':'unresolved-property-mapping'})],group='spring11')
c('14-12','synthetic profile candidate selects matching class-level declaration',cfg(bean,pr,'@Configuration @Profile("sample")')+consumer(),[b(),enc('synthetic-profile-candidate')],group='spring12',profiles=['sample'])
c('14-15','external secret placeholder unavailable; never output value',value+md+'class Case {@Value("${PRIVATE_SECRET}") String a;void f(){MessageDigest.getInstance(a);}}',[fact(MD+'.getInstance','factory','unknown','unknown',{'algorithmStatus':'unresolved-property'})],group='spring15')
c('14-16','test-only bean cannot supply production candidate',cfg(bean,testcfg,'@TestConfiguration')+consumer(),[b(context='test-only'),enc('missing','unknown')],group='spring16')
c('14-17','runtime override expression remains unknown; no system/env read',value+md+'class Case {@Value("${mode:PRIVATE_DEFAULT}") String mode;void f(){MessageDigest.getInstance(mode);}}',[fact(MD+'.getInstance','factory','unknown','unknown',{'algorithmStatus':'unresolved-property'})],group='spring17',properties={'mode':'SHA-256'})
c('14-18','conflicting relaxed spelling with exact property remains unknown',value+md+'class Case {@Value("${crypto.mode}") String a;void f(){MessageDigest.getInstance(a);}}',[fact(MD+'.getInstance','factory','unknown','unknown',{'algorithmStatus':'unresolved-property'},span='MessageDigest.getInstance(a)')],group='spring18',properties={'crypto.mode':'SHA-256','crypto-mode':'SHA-512'})
c('JX-S06','relaxed spelling alone never supplies an exact property',value+md+'class Case {@Value("${crypto.mode}") String a;void f(){MessageDigest.getInstance(a);}}',[fact(MD+'.getInstance','factory','unknown','unknown',{'algorithmStatus':'unresolved-property'})],group='sx6',properties={'crypto-mode':'SHA-256'})
c('JX-S07','exact synthetic property with same-valued alias stays possible, not runtime resolved',value+md+'class Case {@Value("${crypto.mode}") String a;void f(){MessageDigest.getInstance(a);}}',[fact(MD+'.getInstance','factory','SHA-256','possible')],group='sx7',properties={'crypto.mode':'SHA-256','crypto-mode':'SHA-256'})
c('14-19','PasswordEncoder injection possible only from exact admitted bean',cfg(bean)+consumer(),[b(),enc()],group='spring19')
c('14-20','delegating encoder declaration is not selected concrete family',cfg('@Bean PasswordEncoder first(){return PasswordEncoderFactories.createDelegatingPasswordEncoder();}','import '+PEF+';')+consumer(),[fact(PEF+'.createDelegatingPasswordEncoder','bean-declaration','PasswordEncoder',config={'algorithmStatus':'delegating-unknown'}),enc(family='PasswordEncoder')],group='spring20')
c('14-21','JWT decoder builder declaration not token validation',cfg('@Bean Object token(){return NimbusJwtDecoder.withJwkSetUri("PRIVATE_ENDPOINT").build();}','import '+JWT+';'),[fact(JWT+'.withJwkSetUri','builder','JWT',config={'endpointStatus':'specified-unverified'}),fact(JWT+'.build','bean-declaration','JWT','possible')],group='spring21')
c('14-27','mock security chain and local decoder lookalike do not yield production operation','class MockSecurityChain {Object verify(Object x){return x;}} class NimbusJwtDecoder {static MockSecurityChain withJwkSetUri(String s){return null;}} class Case {void f(){NimbusJwtDecoder.withJwkSetUri("PRIVATE_ENDPOINT").verify(data);}}',[],group='spring27')
# Independent twins: same parameter after runtime conditional, test bean excluded,
# and a typed opaque candidate must not block an explicitly qualified known one.
c('JX-S01','qualified literal can select known despite differently named opaque provider',cfg(bean+' @Bean PasswordEncoder second(){return opaque();}')+consumer('@Qualifier("first") ',qual),[b(),enc('qualified-static-candidate')],group='sx1')
c('JX-S02','opaque primary candidate cannot turn other known candidate into proof',cfg(bean+' @Primary @Bean PasswordEncoder second(){return opaque();}',primary)+consumer(),[b(),enc('primary-static-candidate','unknown')],group='sx2')
c('JX-S04','collection lookalike without exact element owner does not match',cfg(bean)+spr+'class Consumer {final java.util.List<Object> encoders;Consumer(java.util.List<Object> e){this.encoders=e;}void f(){encoders.get(0).encode(data);}}',[b()],group='sx4')
c('JX-S05','wrong injection operation arity cannot become possible selected behavior',cfg(bean)+consumer(body='encoder.encode();'),[b(),fact(PE+'.encode','password-encoding','bcrypt','unknown',{'selection':'single-static-candidate','operationStatus':'unresolved-overload'},'framework-injection')],group='sx5')
c('JX-S03','method profile conditional unknown does not become active by class profile alone',cfg('@Bean @Profile("other") PasswordEncoder first(){return new BCryptPasswordEncoder();}',pr,'@Configuration @Profile("sample")')+consumer(),[b(),enc('conditional-unknown','unknown')],group='sx3',profiles=['sample'])

# Additional exact site anchors on repaired controls. For duplicate source
# markers use occurrence ordinals to distinguish operation identities.
SITE_ANCHORS={
 '13-06':[('Cipher.getInstance("AES/GCM/NoPadding")',1),('make().doFinal(data)',1)],
 '13-13':[('c.doFinal(data)',1)],
 '13-18':[('MessageDigest.getInstance(a)',1)],
 '14-06':[('new BCryptPasswordEncoder()',1),('encoder.encode(data)',1)],
 '14-07':[('new BCryptPasswordEncoder()',1),('encoder.encode(data)',1)],
 '14-08':[('new BCryptPasswordEncoder()',1),('encoders.get(0).encode(data)',1)],
 '14-09':[('new BCryptPasswordEncoder()',1),('encoder.encode(data)',1)],
 '14-12':[('new BCryptPasswordEncoder()',1),('encoder.encode(data)',1)],
 'JX-S02':[('new BCryptPasswordEncoder()',1),('encoder.encode(data)',1)],
 'JX-S05':[('new BCryptPasswordEncoder()',1),('encoder.encode()',1)],
}
for case in CASES:
    markers=SITE_ANCHORS.get(case['id'])
    if markers is not None:
        assert len(markers)==len(case['expected'])
        for row,(marker,occurrence) in zip(case['expected'],markers):
            row.update(span=marker,occurrence=occurrence)

def shape(r):
    return {k:r[k] for k in ('api','role','family','certainty','configuration','context','start','end')}
def coord(s,n):
    p=s[:n];return {'line':p.count('\n')+1,'column':len(p.rsplit('\n',1)[-1].encode('utf-16-le'))//2+1}
def expected(e,s):
    e=dict(e)
    if 'span' in e:
        t=e.pop('span'); n=-1
        for _ in range(e.pop('occurrence',1)):n=s.index(t,n+1)
        e.update(start=coord(s,n),end=coord(s,n+len(t)))
    return e
def matches(rows,expect,s):
    if len(rows)!=len(expect):return False
    ex=[expected(e,s) for e in expect];remaining=list(rows)
    for e in ex:
        at=next((i for i,r in enumerate(remaining) if all(r.get(k)==v for k,v in e.items())),None)
        if at is None:return False
        remaining.pop(at)
    return not remaining
def main():
    p=argparse.ArgumentParser();p.add_argument('--scanner',type=Path,default=ROOT.parent);p.add_argument('--output',type=Path,required=True);p.add_argument('--case',action='append',default=[]);a=p.parse_args()
    J=adapter(a.scanner);java=shutil.which('java'); groups={}
    for ix,x in enumerate(CASES):
        if a.case and x['id'] not in a.case:continue
        g=x['group'];src=x['source']
        # Generated source combines independent declaration snippets; imports
        # must stay before all classes, never between top-level declarations.
        if g.startswith(('spring','sx')):
            imp=re.findall(r'\bimport\s+[^;]+;',src);src=' '.join(dict.fromkeys(imp))+' '+re.sub(r'\bimport\s+[^;]+;','',src)
        # Same native worker batch, isolated package identity for each Java
        # authority case. Framework bean graph cases use separate requests.
        if g=='java':src=f'package qtest{ix}; '+src
        groups.setdefault(g,[]).append((x,src))
    results=[];start=time.monotonic()
    for g,cases in groups.items():
        f=[file(s) for _,s in cases];profiles=cases[0][0]['profiles'];properties=cases[0][0]['properties']
        obj=J.scan(f,profiles,properties,java)
        for (case,src),r in zip(cases,obj['files']):
            rows=list(map(shape,r['observations']));privacy=not any(z in json.dumps(r) for z in ('PRIVATE_PROVIDER','PRIVATE_ENDPOINT','PRIVATE_SECRET','PRIVATE_PROP','PRIVATE_PREFIX','PRIVATE_SCOPE','PRIVATE_DEFAULT'))
            ok=privacy and r['status']==case['status'] and set(case['reasons'])<=set(r['reasonCodes']) and matches(rows,case['expected'],src)
            # Output per-site metadata but no raw source/literals. Expectation
            # labels use closed enums, opaque and exact structural coordinates.
            results.append({'id':case['id'],'state':'pass' if ok else 'fail','status':r['status'],'expectedStatus':case['status'],'reasonCodes':r['reasonCodes'],'privacy':privacy,'observations':rows,'expected':[expected(e,src) for e in case['expected']]})
    out={'version':1,'mode':'native JDK source-only parser; synthetic inputs','tests':results,'pass':sum(r['state']=='pass' for r in results),'fail':sum(r['state']=='fail' for r in results),'elapsedSeconds':round(time.monotonic()-start,3),'batchCount':len(groups)}
    with a.output.open('x') as f:json.dump(out,f,indent=2,sort_keys=True);f.write('\n')
    print(json.dumps({'pass':out['pass'],'fail':out['fail'],'failIds':[r['id'] for r in results if r['state']=='fail'],'groups':len(groups)}));return int(out['fail']!=0)
if __name__=='__main__':raise SystemExit(main())
