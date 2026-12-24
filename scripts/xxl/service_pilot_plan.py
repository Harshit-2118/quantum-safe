"""Source-first authored service pilots. All data synthetic; never executed."""
C='XXL-SERVICE-PILOT-PRIVATE-CANARY'
def plan():
    cases=[]
    # Expected family/role in the actual source-bound inventory; framework
    # facts independent. No implied relation between the framework and a call
    # that is not explicitly proven by the scanner.
    def add(id,name,lang,path,base,after,misleading,partial,base_ops,after_ops,fw=None):
        def files(v):return {path:v} if isinstance(v,str) else v
        cases.append(dict(id=id,name=name,language=lang,states={k:files(v) for k,v in [('baseline',base),('intended',after),('misleading',misleading),('partial',partial)]},baselineOperations=base_ops,intendedOperations=after_ops,framework=fw))
    def py(family):
        return 'import hashlib as digestor\n' + f'digestor.{family}(b"{C}")\n'
    def py_mislead(base):
        return base+'\nclass FakeDigest:\n def sha384(self,payload):return payload\nFakeDigest().sha384(b"'+C+'")\n# SHA-384 alone is a mention.\n'
    django='from django.core.signing import Signer\nsigner=Signer()\n'
    add('42-01','Django signer','python','app.py',django+py('sha1'),
        'from django.core.signing import TimestampSigner\nsigner=TimestampSigner()\n'+py('sha384'),
        py_mislead(django+py('sha1')),{'app.py':django+py('sha384'),'broken.py':'def bad(\n'},
        [['python','SHA-1','digest']],[['python','SHA-384','digest']],
        {'mode':'python','role':'django:signing-provider-declaration','detail':'provider','base':'django-signer','intended':'django-timestamp-signer'})
    flask='from flask import Flask\nfrom flask.sessions import SecureCookieSessionInterface\napp=Flask(__name__)\napp.config["SECRET_KEY"]="'+C+'"\nprovider=SecureCookieSessionInterface()\n'
    def mac(name):return f'import hmac,hashlib\nhmac.new(key,b"{C}",digestmod=hashlib.{name})\n'
    add('42-02','Flask session','python','app.py',flask+mac('sha1'),flask+mac('sha256'),
        py_mislead(flask+mac('sha1')),{'app.py':flask+mac('sha256'),'broken.py':'class MissingSyntax(\n'},
        [['python','HMAC-SHA1','mac']],[['python','HMAC-SHA256','mac']],
        {'mode':'python','role':'flask:session-signer-declaration','detail':'provider','base':'flask-secure-cookie-session-interface','intended':'flask-secure-cookie-session-interface'})
    fast='from fastapi import FastAPI\nfrom httpx import AsyncClient\napp=FastAPI()\n'
    add('42-03','FastAPI client','python','app.py',fast+'client=AsyncClient(verify=False)\n'+py('md5'),
        fast+'client=AsyncClient(verify=True)\n'+py('sha256'),
        py_mislead(fast+'client=AsyncClient(verify=False)\n'+py('md5')),
        {'app.py':fast+'client=AsyncClient(verify=True)\n'+py('sha256'),'bad.py':'if :\n'},
        [['python','MD5','digest']],[['python','SHA-256','digest']],
        {'mode':'python','role':'http-client:client-constructor-declaration','detail':'verifyState','base':'literal-disabled','intended':'literal-enabled'})
    ex='import express from "express";\nimport session from "express-session";\nimport {createHmac} from "node:crypto";\nconst app=express();\n'
    def express(secure,hash):return ex+f'app.use(session({{secret:"{C}",cookie:{{secure:{str(secure).lower()},httpOnly:true}}}}));\ncreateHmac("{hash}",key).update(payload);\n'
    add('42-04','Express middleware','javascript','server.js',express(False,'sha1'),express(True,'sha256'),
        express(False,'sha1')+'const local={createHmac:x=>x};local.createHmac("sha256",key); // HMAC-SHA256 mention\n',
        {'server.js':express(True,'sha256'),'partial.js':'const =\n'},
        [['javascript','HMAC-SHA1','mac']],[['javascript','HMAC-SHA256','mac']],
        {'mode':'js','role':'express:session-cookie-declaration','detail':'secure','base':False,'intended':True})
    def nextsrc(hash):return f'"use server";\nimport {{createHash}} from "node:crypto";\nexport async function action(){{return createHash("{hash}").update("{C}").digest();}}\n'
    add('42-05','Next server action','typescript','app/actions.ts',nextsrc('sha1'),nextsrc('sha512'),
        nextsrc('sha1')+'const fake={createHash:x=>x};fake.createHash("sha512");\n',
        {'app/actions.ts':nextsrc('sha512'),'partial.ts':'export const =;\n'},
        [['typescript','SHA-1','digest']],[['typescript','SHA-512','digest']],
        {'mode':'js','role':'next:server-action-declaration','detail':None,'base':True,'intended':True})
    def nest(hash):return f'import {{Module}} from "@nestjs/common";\nimport {{createHash}} from "node:crypto";\nconst provider=createHash("{hash}").update("{C}");\n@Module({{providers:[{{provide:"{C}",useValue:provider}}]}})\nclass KeyModule{{}}\n'
    add('42-06','Nest provider','typescript','service.ts',nest('sha256'),nest('sha384'),
        nest('sha256')+'const lookalike={createHash:x=>x};lookalike.createHash("sha384");\n',
        {'service.ts':nest('sha384'),'partial.ts':'@Module(\n'},
        [['typescript','SHA-256','digest']],[['typescript','SHA-384','digest']],
        {'mode':'js','role':'nest:custom-provider-declaration','detail':'strategy','base':'value','intended':'value'})
    def spring(algorithm):return f'import org.springframework.context.annotation.Bean;\nimport org.springframework.context.annotation.Configuration;\nimport java.security.KeyPairGenerator;\nimport java.security.KeyPair;\n@Configuration class Service {{\n @Bean KeyPair make() throws Exception {{\n  KeyPairGenerator g=KeyPairGenerator.getInstance("{algorithm}");\n  return g.generateKeyPair();\n }}\n}}\n'
    add('42-07','Spring key service','java','Service.java',spring('RSA'),spring('EC'),
        spring('RSA')+'class Fake { static Object getInstance(String a){return null;} void fake(){getInstance("EC");} }\n',
        {'Service.java':spring('EC'),'Bad.java':'class Bad { void x(\n'},
        [['java','RSA','key-generation']],[['java','EC','key-generation']],
        {'mode':'java','role':'key-generation','detail':None,'base':True,'intended':True})
    def go(version):return f'package pilot\nimport "crypto/tls"\nfunc newConfig() *tls.Config {{ return &tls.Config{{MinVersion: tls.VersionTLS{version}}} }}\n'
    add('42-08','Go TLS client','go','client.go',go('12'),go('13'),
        go('12')+'// VersionTLS13 is not selected.\n',{'client.go':go('13'),'bad.go':'package pilot\nfunc (\n'},
        [['go','TLS','configuration']],[['go','TLS','configuration']],None)
    def mixed(p,j):return {'worker.py':py(p),'app.mjs':f'import {{createHash}} from "node:crypto";\ncreateHash("{j}").update("{C}");\n'}
    base=mixed('sha256','sha256');after=mixed('sha384','sha512')
    misleading={**base,'app.mjs':base['app.mjs']+'const fake={createHash:x=>x};fake.createHash("sha512");\n'}
    add('42-09','Mixed service graph','mixed','unused',base,after,misleading,{**after,'bad.py':'def missing(\n'},
        [['python','SHA-256','digest'],['javascript','SHA-256','digest']],[['python','SHA-384','digest'],['javascript','SHA-512','digest']],None)
    return cases
