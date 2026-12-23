"""Independent source-first authored transitions; separate from sealed Track02 challenge."""
import pathlib,json,hashlib
ROOT=pathlib.Path(__file__).parent
sha=lambda b:hashlib.sha256(b).hexdigest()
def dump(p,j):p.write_text(json.dumps(j,sort_keys=True,indent=2)+'\n')
public=[];expected=[]
def st(files,projection,roles=(),selection=None,profiles=None,spring=None,scope='native'):
 return {'files':files,'projection':projection,'roles':list(roles),'selection':selection,'profiles':profiles,'syntheticProfile':spring,'scope':scope}
def add(id,framework,selector,states):
 assert len(states)==3
 rows=[];labs=[]
 for name,s in zip('ABC',states):
  sid=f'{id}-{name}';files=[{'path':p,'source':text,'sha256':sha(text.encode())} for p,text in s['files'].items()]
  row={'id':sid,'files':files}
  for k in ('selection','profiles','syntheticProfile'):
   if s[k] is not None:row[k]=s[k]
  rows.append(row);labs.append({'id':sid,'projection':s['projection'],'roles':s['roles'],'scope':s['scope']})
 def delta(a,b):
  if 'unknown' in (a,b):return 'incomparable'
  if a=='absent' and b=='absent':return 'unchanged'
  if a=='absent':return 'added'
  if b=='absent':return 'removed'
  return 'unchanged' if a==b else 'changed'
 comparisons=[]
 for a,b in [(0,1),(1,2),(2,0)]:
  comparisons.append({'id':id+'-'+chr(65+a)+chr(65+b),'left':labs[a]['id'],'right':labs[b]['id'],'expected':delta(labs[a]['projection'],labs[b]['projection']),'sameCountChange':labs[a]['projection'] not in {'unknown','absent'} and labs[b]['projection'] not in {'unknown','absent'} and labs[a]['projection']!=labs[b]['projection']})
 public.append({'id':id,'framework':framework,'states':rows})
 expected.append({'id':id,'framework':framework,'selector':selector,'states':labs,'comparisons':comparisons})
def sf(key,container='selected-settings',pick=None):return {'kind':'setting','key':key,'container':container,**({'pick':pick} if pick is not None else {})}
def ff(framework,role,detail):return {'kind':'framework-detail','framework':framework,'role':role,'detail':detail}
def jfact(kind='hash'):return {'kind':kind}
def java(role,detail):return {'kind':'java-config','role':role,'detail':detail}
def sr(*roles):return roles
# 12 independent multi-file services. A/B are known comparable projections; C is ambiguity or negative.
base={'site/__init__.py':'# virtual package\n','site/base.py':'PASSWORD_HASHERS=["django.contrib.auth.hashers.PBKDF2PasswordHasher"]\nSECRET_KEY="FP06-CANARY-SECRET-A"\n','site/settings.py':'from .base import *\nDEBUG=False\n'}
add('FP06-DJ1','django',sf('PASSWORD_HASHERS'),[
 st(base,'django-pbkdf2',['django:settings-module-selected-synthetic','django:password-hashers-configured'],{'settingsModule':'site.settings'}),
 st({**base,'overlay.toml':'PASSWORD_HASHERS=["django.contrib.auth.hashers.Argon2PasswordHasher"]\nSECRET_KEY="FP06-CANARY-SECRET-B"\n'},'django-argon2',['django:password-hashers-configured'],{'settingsModule':'site.settings','configFiles':['overlay.toml']}),
 st(base,'unknown',['django:password-hashers-configured'],{'settingsModule':'site.settings','configFiles':['unavailable.json']})])
dj=lambda signer,mid,override:{'settings.py':f'SIGNING_BACKEND="{signer}"\nMIDDLEWARE=["{mid}"]\n','tests.py':f'from django.test import override_settings\n@override_settings(SESSION_COOKIE_SECURE={override})\ndef test_endpoint(): pass\n'}
add('FP06-DJ2','django',sf('SIGNING_BACKEND'),[
 st(dj('django.core.signing.TimestampSigner','django.middleware.security.SecurityMiddleware','False'),'django-timestamp-signer',['django:middleware-configured','django:signing-backend-configured','django:settings-override-declaration'],{'settingsModule':'settings'}),
 st(dj('django.core.signing.Signer','django.middleware.csrf.CsrfViewMiddleware','True'),'django-signer',['django:middleware-configured','django:signing-backend-configured','django:settings-override-declaration'],{'settingsModule':'settings'}),
 st({'settings.py':'SIGNING_BACKEND="local.mock.Signer"\n','tests.py':'def override_settings(**kw):return lambda f:f\n@override_settings(SESSION_COOKIE_SECURE=False)\ndef sample():pass\n'},'absent',[])])
flask_app='from flask import Flask\nfrom config import Config\ndef factory():\n app=Flask(__name__)\n app.config.from_object(Config)\n return app\n'
add('FP06-FL1','flask',sf('SESSION_COOKIE_SECURE','flask'),[
 st({'config.py':'class Config:\n SESSION_COOKIE_SECURE=True\n SECRET_KEY="FP06-CANARY-SECRET-A"\n','app.py':flask_app},'true',['flask:app-declaration','flask:config-update-declaration']),
 st({'config.py':'class Config:\n SESSION_COOKIE_SECURE=False\n SECRET_KEY="FP06-CANARY-SECRET-B"\n','app.py':flask_app},'false',['flask:app-declaration','flask:config-update-declaration']),
 st({'config.py':'class Config:\n SESSION_COOKIE_SECURE=True\n','app.py':flask_app.replace(' return app',' app.config.update(**external)\n return app')},'unknown',['flask:app-declaration','flask:config-update-declaration'])])
bp='from flask import Blueprint\nrouter=Blueprint("fp_route",__name__)\n@router.get("/fp")\ndef page():return None\n'
def flask_two(boolval,ext,mod):
 return {'routes.py':bp,'app.py':f'from flask import Flask\nfrom {mod} import {ext}\nfrom routes import router\napp=Flask(__name__)\napp.config.update(WTF_CSRF_ENABLED={boolval})\napp.register_blueprint(router)\nplugin={ext}()\nplugin.init_app(app)\nother=Flask(__name__)\nother.config.update(WTF_CSRF_ENABLED=False)\n'}
add('FP06-FL2','flask',sf('WTF_CSRF_ENABLED','flask','first'),[
 st(flask_two('True','LoginManager','flask_login'),'true',['flask:blueprint-declaration','flask:route-registration-declaration','flask:blueprint-registration-declaration','flask:extension-registration']),
 st(flask_two('False','CSRFProtect','flask_wtf.csrf'),'false',['flask:blueprint-declaration','flask:route-registration-declaration','flask:blueprint-registration-declaration','flask:extension-registration']),
 st({'routes.py':'router=object()\n','app.py':'from routes import router\nclass Flask:\n def __init__(self,name):pass\napp=Flask(__name__)\n'},'absent',[])])
def fa_route(verify):
 return {'routes.py':f'from fastapi import APIRouter, Depends\nfrom httpx import AsyncClient\nrouter=APIRouter()\nasync def dep():return AsyncClient(verify={verify})\n@router.get("/x")\nasync def read(c=Depends(dep)):return c\n','app.py':'from fastapi import FastAPI\nfrom routes import router\napp=FastAPI()\napp.include_router(router)\n'}
add('FP06-FA1','fastapi',ff('http-client','client-constructor-declaration','verifyState'),[
 st(fa_route('True'),'literal-enabled',['fastapi:dependency-declaration','fastapi:router-registration-declaration','fastapi:route-registration-declaration']),
 st(fa_route('False'),'literal-disabled',['fastapi:dependency-declaration','fastapi:router-registration-declaration','fastapi:route-registration-declaration']),
 st(fa_route('external'),'unknown',['fastapi:dependency-declaration','fastapi:router-registration-declaration'])])
life='from contextlib import asynccontextmanager\n@asynccontextmanager\nasync def life(app):yield\n'
def lifespan(verify):
 return {'resources.py':life+f'from httpx import AsyncClient\nasync def replacement():return AsyncClient(verify={verify})\nasync def dep():return None\n','app.py':'from fastapi import FastAPI,Depends\nfrom resources import life,dep,replacement\napp=FastAPI(lifespan=life)\napp.dependency_overrides[dep]=replacement\n@app.get("/test")\nasync def x(c=Depends(dep)):return c\n'}
add('FP06-FA2','fastapi',ff('http-client','client-constructor-declaration','verifyState'),[
 st(lifespan('True'),'literal-enabled',['fastapi:lifespan-declaration','fastapi:dependency-override-declaration','fastapi:dependency-declaration']),
 st(lifespan('False'),'literal-disabled',['fastapi:lifespan-declaration','fastapi:dependency-override-declaration','fastapi:dependency-declaration']),
 st({'resources.py':'def dep():return None\ndef replacement():return None\n','app.py':'from resources import dep,replacement\nclass FastAPI:pass\ndef Depends(x):return x\napp=FastAPI()\n'},'absent',[])])
def express_hash(alg):
 return {'middleware.js':f'import {{createHash}} from "node:crypto";\nexport function middleware(flag){{return (req,res,next)=>{{createHash({alg}).digest("hex");next();}};}}\n','routes.js':'import express from "express";\nexport const router=express.Router();\nrouter.get("/a",(req,res)=>res.end());\n','app.js':'import express from "express";\nimport {router} from "./routes.js";\nimport {middleware} from "./middleware.js";\nconst app=express();\napp.use(middleware(true));\napp.use("/api",router);\n'}
add('FP06-EX1','express',jfact(),[
 st(express_hash('"sha256"'),'SHA-256',['express:app-declaration','express:router-declaration','express:mount-declaration','express:middleware-factory-declaration'],scope='native-general-plus-test-declarations'),
 st(express_hash('"sha512"'),'SHA-512',['express:app-declaration','express:router-declaration','express:mount-declaration','express:middleware-factory-declaration'],scope='native-general-plus-test-declarations'),
 st(express_hash('flag'),'unknown',['express:app-declaration','express:router-declaration','express:mount-declaration'],scope='native-general-plus-test-declarations')])
def express_tls(v):
 return {'client.js':f'import https from "node:https";\nexport function request(){{const client=new https.Agent({{rejectUnauthorized:{v}}});return https.request({{agent:client}});}}\n','app.js':'import express from "express";\nimport {request} from "./client.js";\nconst app=express();\napp.get("/a",()=>request());\n'}
add('FP06-EX2','express',{'kind':'tls','setting':'trust-chain'},[
 st(express_tls('true'),'enabled',['express:app-declaration','express:route-declaration'],scope='native-tls-plus-test-declarations'),
 st(express_tls('false'),'disabled',['express:app-declaration','express:route-declaration'],scope='native-tls-plus-test-declarations'),
 st({'client.js':'export function request(){return {agent:{rejectUnauthorized:false}};}\n','app.js':'import {request} from "./client.js";\nfunction express(){return {get(){}};}\nconst app=express();\napp.get("/a",()=>request());\n'},'absent',[],scope='native-tls-plus-test-declarations')])
def next_action(alg):
 return {'app/actions.ts':f'"use server";\nimport {{createHash}} from "node:crypto";\nexport async function action(data:string){{return createHash({alg}).update(data).digest("hex");}}\n','app/client.ts':'"use client";\nimport {action} from "./actions";\nexport function click(){return action("local");}\n'}
add('FP06-NX1','next',jfact(),[
 st(next_action('"sha256"'),'SHA-256',['next:server-module','next:client-module','next:server-action-declaration'],scope='native-general-plus-test-declarations'),
 st(next_action('"sha512"'),'SHA-512',['next:server-module','next:client-module','next:server-action-declaration'],scope='native-general-plus-test-declarations'),
 st(next_action('data'),'unknown',['next:server-module','next:client-module','next:server-action-declaration'],scope='native-general-plus-test-declarations')])
def next_route(alg):
 return {'app/api/route.ts':f'import {{createHash}} from "node:crypto";\nexport async function GET(){{return createHash("{alg}").digest("hex");}}\n','next.config.ts':'export default {env:{FEATURE:"test-only"}};\n','lib/unused.ts':'export function unused(){return 1;}\n'}
add('FP06-NX2','next',jfact(),[
 st(next_route('sha1'),'SHA-1',['next:route-handler-declaration','next:build-config-declaration','next:export-declaration'],scope='native-general-plus-test-declarations'),
 st(next_route('sha384'),'SHA-384',['next:route-handler-declaration','next:build-config-declaration','next:export-declaration'],scope='native-general-plus-test-declarations'),
 st({'app/api/route.ts':'const local={createHash:(x:string)=>x};\nexport async function GET(){return local.createHash("sha1");}\n','next.config.ts':'export default {env:{FEATURE: process.env.FEATURE}};\n','lib/unused.ts':'export function unused(){return 1;}\n'},'absent',['next:route-handler-declaration','next:build-config-declaration'],scope='native-general-plus-test-declarations')])
spring_props={'Config.java':'import org.springframework.beans.factory.annotation.Value;\nimport javax.crypto.Cipher;\nclass Config { @Value("${fieldproof.mode}") String mode; void make()throws Exception{Cipher.getInstance(mode);} }\n','Service.java':'class Service { Config config; }\n'}
add('FP06-SP1','spring',java('factory','mode'),[
 st(spring_props,'GCM',[],spring={'explicitSynthetic':True,'properties':{'fieldproof.mode':'AES/GCM/NoPadding'}},scope='native-java-possible-synthetic'),
 st(spring_props,'CBC',[],spring={'explicitSynthetic':True,'properties':{'fieldproof.mode':'AES/CBC/PKCS5Padding'}},scope='native-java-possible-synthetic'),
 st(spring_props,'unknown',[],scope='native-java-possible-synthetic')])
imports='import org.springframework.context.annotation.Configuration;\nimport org.springframework.context.annotation.Bean;\nimport org.springframework.context.annotation.Primary;\nimport org.springframework.context.annotation.Profile;\nimport org.springframework.security.crypto.password.PasswordEncoder;\nimport org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;\n'
consumer=lambda qualifier:'import org.springframework.security.crypto.password.PasswordEncoder;\nimport org.springframework.beans.factory.annotation.Qualifier;\nclass Consumer{private final PasswordEncoder encoder;Consumer('+qualifier+'PasswordEncoder encoder){this.encoder=encoder;}void run(){encoder.encode(data);}}\n'
beans=lambda a,b:imports+'@Configuration class Config{ @Bean '+a+'PasswordEncoder alpha(){return new BCryptPasswordEncoder();} @Bean '+b+'PasswordEncoder beta(){return new BCryptPasswordEncoder();}}\n'
add('FP06-SP2','spring',java('password-encoding','selection'),[
 st({'Config.java':beans('',''),'Consumer.java':consumer('@Qualifier("alpha") ')},'qualified-static-candidate',[],scope='native-java-possible-synthetic'),
 st({'Config.java':beans('@Primary ',''),'Consumer.java':consumer('')},'primary-static-candidate',[],scope='native-java-possible-synthetic'),
 st({'Config.java':beans('@Profile("alpha") ','@Profile("beta") '),'Consumer.java':consumer('')},'unknown',[],scope='native-java-possible-synthetic')])
# Spring negative twin independent of 36 transition states.
extra={'id':'FP06-SP-NEG','framework':'spring','files':[{'path':'Fake.java','source':'class Fake{String encode(String input){return input;}}\n'},{'path':'Main.java','source':'class Main{void run(){new Fake().encode("x");}}\n'}]}
for f in extra['files']:f['sha256']=sha(f['source'].encode())
plan={'version':1,'scope':'source-only authored framework transition mini-services, separate Track02 sealed challenge; no target execution','services':public,'extraNegativeTwins':[extra]}
dump(ROOT/'fieldproof-framework-plan.json',plan);ps=sha((ROOT/'fieldproof-framework-plan.json').read_bytes())
labels={'version':1,'planSha256':ps,'scope':'source-first expectations; framework declarations, possible synthetic selections, no runtime proof; unsupported JS framework context only test declarations; comparison normalized projection independent from installed product schema','services':expected,'extraNegativeTwins':[{'id':'FP06-SP-NEG','selector':java('password-encoding','selection'),'projection':'absent'}]}
dump(ROOT/'fieldproof-framework-labels.json',labels);ss=sha((ROOT/'fieldproof-framework-labels.json').read_bytes());assert len(public)==12 and sum(len(x['states']) for x in public)==36 and sum(len(x['comparisons']) for x in expected)==36
print(ps,ss)
