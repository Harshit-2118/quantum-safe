"""Framework sidecar controls with closed redacted data only. No app executes."""
import json,runpy,sys,hashlib
from pathlib import Path
R=Path(__file__).resolve().parents[1]
old=runpy.run_path(str(R/'scripts/test-xxl-python-settings.py'))
req,settings,app,key,role,absent,reason,stat=(old[x] for x in ('req','settings','app','key','role','absent','reason','stat'))
F='from flask import Flask\napp=Flask(__name__)\n'
A='from fastapi import FastAPI\napp=FastAPI()\n'
D='from django.conf import settings\n'
CASES=[]
CAN='CLOSURE-INERT-CANARY-PLACEHOLDER'
def g(track,start,examples):
 for i,(r,checks) in enumerate(examples,start):CASES.append((f'{track}-{i:02}',r,checks))
def at(f,r,line):return ('at',f,r,line)
def no_key(name):return ('no-key',name)
def all_keys(k,want):return ('all-keys',k,want)
def private():return ('private',)
g(49,1,[
(req({'a.py':'DEBUG=True\n','b.py':'DEBUG=False\n'},{'settingsModule':'b'}),[key('DEBUG','known',False)]),
(req({'a.py':'DEBUG=True\n','b.py':'DEBUG=False\n'},{'settingsModule':'a'}),[key('DEBUG','known',True)]),
(req({'a.py':'DEBUG=True\n'},{'settingsModule':'missing'}),[reason('selected-settings-module-unavailable'),no_key('DEBUG')]),
(settings('MIDDLEWARE=["django.middleware.security.SecurityMiddleware","django.contrib.sessions.middleware.SessionMiddleware"]\n'),[key('MIDDLEWARE','known',{'count':2,'recognized':['django-security','django-session']})]),
(settings('MIDDLEWARE=["django.contrib.sessions.middleware.SessionMiddleware","django.middleware.security.SecurityMiddleware"]\n'),[key('MIDDLEWARE','known',{'count':2,'recognized':['django-session','django-security']})]),
(settings('MIDDLEWARE=external\n'),[key('MIDDLEWARE','unknown'),role('django','middleware-configured','ambiguous-declaration')]),
(settings('PASSWORD_HASHERS=["django.contrib.auth.hashers.ScryptPasswordHasher"]\n'),[key('PASSWORD_HASHERS','known',{'count':1,'recognized':['django-scrypt']})]),
(settings('PASSWORD_HASHERS=["local.hashers.ScryptPasswordHasher"]\n'),[key('PASSWORD_HASHERS','known',{'count':1,'recognized':['other-configured']})]),
(settings('PASSWORD_HASHERS=[unknown]\n'),[key('PASSWORD_HASHERS','unknown')]),
(settings('SESSION_COOKIE_SECURE=True\n'),[key('SESSION_COOKIE_SECURE','known',True)]),
(settings('SESSION_COOKIE_SECURE="True"\n'),[key('SESSION_COOKIE_SECURE','unknown')]),
(settings('SESSION_COOKIE_SECURE=unknown\nCSRF_COOKIE_SECURE=True\n'),[key('SESSION_COOKIE_SECURE','unknown'),key('CSRF_COOKIE_SECURE','known',True)]),
(app('from django.core.signing import Signer\ns=Signer(salt="'+CAN+'")\n'),[role('django','signing-provider-declaration','declared',{'saltState':'literal-configured'}),at('django','signing-provider-declaration',2),private()]),
(app('from fake import Signer\ns=Signer(salt="'+CAN+'")\n'),[absent('django','signing-provider-declaration'),private()]),
(app('from django.core.signing import Signer\ns=Signer(salt=value)\n'),[role('django','signing-provider-declaration','declared',{'saltState':'unknown'}),private()]),
(settings('CACHES={"default":{"BACKEND":"django.core.cache.backends.redis.RedisCache","LOCATION":"'+CAN+'"}}\n'),[key('CACHES','known',{'count':1,'recognized':['django-redis']}),role('django','cache-backends-configured','synthetic-selection'),private()]),
(settings('CACHES={"default":{"BACKEND":"local.RedisCache","LOCATION":"'+CAN+'"}}\n'),[key('CACHES','known',{'count':1,'recognized':['other-configured']}),private()]),
(settings('CACHES={"default":{"BACKEND":unknown}}\nEMAIL_USE_TLS=True\n'),[key('CACHES','unknown'),key('EMAIL_USE_TLS','known',True),private()]),
(settings('EMAIL_USE_TLS=True\nEMAIL_USE_SSL=False\n'),[key('EMAIL_USE_TLS','known',True),key('EMAIL_USE_SSL','known',False)]),
(settings('EMAIL_USE_TLS=False\nEMAIL_USE_SSL=True\n'),[key('EMAIL_USE_TLS','known',False),key('EMAIL_USE_SSL','known',True)]),
(settings('EMAIL_USE_TLS=external\nEMAIL_USE_SSL=False\n'),[key('EMAIL_USE_TLS','unknown'),key('EMAIL_USE_SSL','known',False)]),
(settings('DATABASES={"default":{"ENGINE":"django.db.backends.postgresql","OPTIONS":{"sslmode":"verify-full"}}}\n'),[role('django','database-tls-configuration','declared',{'provider':'django-postgresql','sslMode':'verify-full','runtimeSelection':'unverified'})]),
(settings('DATABASES={"default":{"ENGINE":"fake.postgresql","OPTIONS":{"sslmode":"verify-full"}}}\n'),[role('django','database-tls-configuration','ambiguous-declaration',{'sslMode':'unknown'})]),
(settings('DATABASES={"default":{"ENGINE":"django.db.backends.postgresql","OPTIONS":{"sslmode":external}}}\n'),[absent('django','database-tls-configuration'),stat('partial'),reason('framework-database-tls-unresolved'),private()]),
(app('from django.test import override_settings as o\n@o(SESSION_COOKIE_SECURE=False)\ndef view():pass\n'),[role('django','settings-override-declaration','declared',{'scope':'test-or-context-override'}),key('SESSION_COOKIE_SECURE','known',False,'@django-override')]),
(app('from fake import override_settings as o\n@o(SESSION_COOKIE_SECURE=False)\ndef view():pass\n'),[absent('django','settings-override-declaration')]),
(app('from django.test import override_settings as o\n@o(**external)\ndef view():pass\n'),[role('django','settings-override-declaration','ambiguous-declaration')]),
])
g(50,1,[
(app('from flask import Flask\ndef create():\n a=Flask(__name__)\n a.config.from_mapping(DEBUG=False)\n return a\n'),[role('flask','app-declaration','declared',{'factoryContext':True}),key('DEBUG','known',False,'@flask-app'),private()]),
(app('from fake import Flask\ndef create():\n a=Flask(__name__)\n a.config.from_mapping(DEBUG=False)\n return a\n'),[absent('flask','app-declaration'),no_key('DEBUG')]),
(app('from flask import Flask\ndef create():\n a=Flask(__name__)\n a.config.from_mapping(DEBUG=False)\n opaque(a)\n return a\n'),[key('DEBUG','unknown',None,'@flask-app'),reason('framework-binding-mutation-unknown')]),
(app(F+'a={"SESSION_COOKIE_SECURE":True}\napp.config.from_mapping(a)\n'),[key('SESSION_COOKIE_SECURE','known',True,'@flask-app')]),
(app(F+'app.config.from_mapping(SESSION_COOKIE_SECURE="true")\n'),[key('SESSION_COOKIE_SECURE','unknown',None,'@flask-app')]),
(app(F+'app.config.from_mapping(DEBUG=True)\napp.config.from_mapping(external)\n'),[key('DEBUG','unknown',None,'@flask-app'),role('flask','config-update-declaration','ambiguous-declaration')]),
(app(F+'from flask import Blueprint\nb=Blueprint("'+CAN+'",__name__)\napp.register_blueprint(b)\n'),[role('flask','blueprint-registration-declaration','declared',{'blueprintBindingKnown':True}),at('flask','blueprint-registration-declaration',5),private()]),
(app(F+'from fake import Blueprint\nb=Blueprint("'+CAN+'",__name__)\napp.register_blueprint(b)\n'),[role('flask','blueprint-registration-declaration','ambiguous-declaration',{'blueprintBindingKnown':False}),private()]),
(app(F+'from flask import Blueprint\nb=Blueprint("x",__name__)\nopaque(b)\napp.register_blueprint(b)\n'),[role('flask','blueprint-registration-declaration','ambiguous-declaration',{'blueprintBindingKnown':False}),reason('framework-binding-mutation-unknown')]),
(app(F+'app.config.update(DEBUG=False)\napp.config.update(DEBUG=True)\n'),[key('DEBUG','known',True,'@flask-app')]),
(app(F+'other=opaque\nother.config.update(DEBUG=True)\n'),[no_key('DEBUG')]),
(app(F+'app.config.update(DEBUG=False)\napp.config.update(**unknown)\napp.config["SESSION_COOKIE_SECURE"]=True\n'),[key('DEBUG','unknown',None,'@flask-app'),key('SESSION_COOKIE_SECURE','known',True,'@flask-app')]),
(app('from flask.sessions import SecureCookieSessionInterface as S\ns=S()\n'),[role('flask','session-signer-declaration','declared',{'runtimeSigner':'unverified'})]),
(app('from fake import SecureCookieSessionInterface as S\ns=S()\n'),[absent('flask','session-signer-declaration')]),
(app('from flask.sessions import SecureCookieSessionInterface as S\nS=external\ns=S()\n'+F+'app.config.update(DEBUG=False)\n'),[absent('flask','session-signer-declaration'),key('DEBUG','known',False,'@flask-app')]),
(app(F+'from flask_login import LoginManager as M\nm=M()\nm.init_app(app)\n'),[role('flask','extension-registration','declared',{'appBindingKnown':True})]),
(app(F+'from flask_login import LoginManager as M\nm=M()\nm.init_app(other)\n'),[role('flask','extension-registration','ambiguous-declaration',{'appBindingKnown':False})]),
(app(F+'from flask_login import LoginManager as M\nm=M()\nopaque(app)\nm.init_app(app)\n'),[role('flask','extension-registration','ambiguous-declaration',{'appBindingKnown':False})]),
(app(F+'@app.after_request\ndef done(v):return v\n'),[role('flask','request-hook-declaration','declared',{'hook':'after_request','localCallableKnown':True})]),
(app('app=unknown\n@app.after_request\ndef done(v):return v\n'),[absent('flask','request-hook-declaration')]),
(app(F+'opaque(app)\n@app.after_request\ndef done(v):return v\n'),[absent('flask','request-hook-declaration'),reason('framework-binding-mutation-unknown')]),
(app(F+'app.config.update(TESTING=True,SECRET_KEY="'+CAN+'")\n'),[key('TESTING','known',True,'@flask-app'),key('SECRET_KEY','known',{'present':True,'redacted':True},'@flask-app'),private()]),
(app(F+'app.config.update(TESTING=False,SECRET_KEY="'+CAN+'")\n'),[key('TESTING','known',False,'@flask-app'),key('SECRET_KEY','known',{'present':True,'redacted':True},'@flask-app'),private()]),
(app(F+'app.config.update(TESTING=True,SECRET_KEY="'+CAN+'")\nopaque(app)\n'),[key('TESTING','unknown',None,'@flask-app'),key('SECRET_KEY','unknown',None,'@flask-app'),private()]),
(app(F+'b=Flask(__name__)\napp.config.update(DEBUG=True)\nb.config.update(DEBUG=False)\n'),[all_keys('DEBUG',[['known',True],['known',False]])]),
(app(F+'b=app\napp.config.update(DEBUG=True)\nb.config.update(DEBUG=False)\n'),[all_keys('DEBUG',[['known',False]])]),
(app(F+'b=Flask(__name__)\napp.config.update(DEBUG=True)\nb.config.update(DEBUG=False)\nopaque([app])\n'),[all_keys('DEBUG',[['unknown',None],['known',False]])]),
])
g(51,1,[
(app(A+'from fastapi import APIRouter,Depends\ndef dep():pass\nr=APIRouter(dependencies=[Depends(dep)])\napp.include_router(r)\n'),[role('fastapi','dependency-declaration','declared',{'localCallableKnown':True}),role('fastapi','router-registration-declaration','declared',{'routerBindingKnown':True})]),
(app(A+'from fake import APIRouter\nfrom fastapi import Depends\ndef dep():pass\nr=APIRouter(dependencies=[Depends(dep)])\napp.include_router(r)\n'),[role('fastapi','router-registration-declaration','ambiguous-declaration',{'routerBindingKnown':False})]),
(app(A+'from fastapi import APIRouter\nr=APIRouter()\nopaque(r)\napp.include_router(r)\n'),[role('fastapi','router-registration-declaration','ambiguous-declaration',{'routerBindingKnown':False}),reason('framework-binding-mutation-unknown')]),
(app(A+'from typing import Annotated\nfrom fastapi import Depends\ndef dep():pass\n@app.get("/")\ndef route(x:Annotated[str,Depends(dep)]):return x\n'),[role('fastapi','dependency-declaration','declared',{'localCallableKnown':True}),at('fastapi','dependency-declaration',7)]),
(app(A+'from typing import Annotated\nfrom fake import Depends\ndef dep():pass\n@app.get("/")\ndef route(x:Annotated[str,Depends(dep)]):return x\n'),[absent('fastapi','dependency-declaration')]),
(app(A+'from typing import Annotated\nfrom fastapi import Depends\n@app.get("/")\ndef route(x:Annotated[str,Depends(unknown)]):return x\n'),[role('fastapi','dependency-declaration','ambiguous-declaration',{'localCallableKnown':False})]),
(app(A+'from fastapi import Depends\ndef dep():pass\n@app.get("/")\ndef page(x=Depends(dep,use_cache=True)):return x\n'),[role('fastapi','dependency-declaration','declared',{'cachePolicy':'explicit-enabled'})]),
(app(A+'from fastapi import Depends\ndef dep():pass\n@app.get("/")\ndef page(x=Depends(dep,use_cache=False)):return x\n'),[role('fastapi','dependency-declaration','declared',{'cachePolicy':'explicit-disabled'})]),
(app(A+'from fastapi import Depends\ndef dep():pass\n@app.get("/")\ndef page(x=Depends(dep,use_cache=unknown)):return x\n'),[role('fastapi','dependency-declaration','declared',{'cachePolicy':'unknown'})]),
(app(A+'from fastapi import Depends\ndef dep():\n yield 1\n@app.get("/")\ndef page(x=Depends(dep)):return x\n'),[role('fastapi','dependency-declaration','declared',{'providerLifetime':'yield-declaration'})]),
(app(A+'from fastapi import Depends\ndef dep():\n def inner():yield 1\n return 1\n@app.get("/")\ndef page(x=Depends(dep)):return x\n'),[role('fastapi','dependency-declaration','declared',{'providerLifetime':'callable-declaration'})]),
(app(A+'from fastapi import Depends\n@opaque\ndef dep():yield 1\n@app.get("/")\ndef page(x=Depends(dep)):return x\n'),[role('fastapi','dependency-declaration','ambiguous-declaration',{'providerLifetime':'unknown'})]),
(app(A+'def origin():pass\ndef swapped():pass\napp.dependency_overrides[origin]=swapped\n'),[role('fastapi','dependency-override-declaration','declared',{'localCallablesKnown':True})]),
(app(A+'def origin():pass\napp.dependency_overrides[origin]=unknown\n'),[role('fastapi','dependency-override-declaration','ambiguous-declaration',{'localCallablesKnown':False})]),
(app(A+'def origin():pass\ndef swapped():pass\nopaque(app)\napp.dependency_overrides[origin]=swapped\n'),[absent('fastapi','dependency-override-declaration'),reason('framework-binding-mutation-unknown')]),
(app('from fastapi import FastAPI\nfrom contextlib import asynccontextmanager\n@asynccontextmanager\nasync def life(app):yield\na=FastAPI(lifespan=life)\n'),[role('fastapi','lifespan-declaration','declared',{'localCallableKnown':True})]),
(app('from fastapi import FastAPI\nfrom fake import asynccontextmanager\n@asynccontextmanager\nasync def life(app):yield\na=FastAPI(lifespan=life)\n'),[role('fastapi','lifespan-declaration','ambiguous-declaration',{'localCallableKnown':False})]),
(app('from fastapi import FastAPI\na=FastAPI(lifespan=unknown)\n'),[role('fastapi','lifespan-declaration','ambiguous-declaration',{'localCallableKnown':False})]),
(app(A+'from fastapi.security import HTTPBearer\nb=HTTPBearer()\n'),[role('fastapi','security-scheme-declaration','declared',{'provider':'HTTPBearer','runtimeAuthentication':'unverified'})]),
(app(A+'from fake import HTTPBearer\nb=HTTPBearer()\n'),[absent('fastapi','security-scheme-declaration')]),
(app(A+'from fastapi.security import HTTPBearer\nHTTPBearer=unknown\nb=HTTPBearer()\n'+ 'from fastapi import Header\nh=Header()\n'),[absent('fastapi','security-scheme-declaration'),role('fastapi','header-declaration','declared')]),
(app(A+'child=FastAPI()\napp.mount("/'+CAN+'",child)\n'),[role('fastapi','app-mount-declaration','declared',{'appBindingKnown':True,'runtimeSelection':'unverified'}),private()]),
(app(A+'child=unknown\napp.mount("/'+CAN+'",child)\n'),[role('fastapi','app-mount-declaration','ambiguous-declaration',{'appBindingKnown':False}),private()]),
(app(A+'child=FastAPI()\nopaque(child)\napp.mount("/"+unknown,child)\n'),[role('fastapi','app-mount-declaration','ambiguous-declaration',{'appBindingKnown':False}),reason('framework-binding-mutation-unknown')]),
(app(A+'from fastapi import BackgroundTasks\ndef job():pass\nb=BackgroundTasks()\nb.add_task(job)\n'),[role('fastapi','background-task-declaration','declared',{'localCallableKnown':True,'runtimeInvocation':'unverified'})]),
(app(A+'from fake import BackgroundTasks\ndef job():pass\nb=BackgroundTasks()\nb.add_task(job)\n'),[absent('fastapi','background-task-declaration')]),
(app(A+'from fastapi import BackgroundTasks\nb=BackgroundTasks()\nb.add_task(unknown)\n'),[role('fastapi','background-task-declaration','ambiguous-declaration',{'localCallableKnown':False,'runtimeInvocation':'unverified'})]),
])
CASES.extend([
 ('AUX-MOUNT-MISSING-PATH',app(A+'child=FastAPI()\napp.mount(app=child)\n'),[role('fastapi','app-mount-declaration','ambiguous-declaration',{'appBindingKnown':False})]),
 ('AUX-BACKGROUND-OPAQUE-KWARGS',app(A+'from fastapi import BackgroundTasks\ndef job():pass\nb=BackgroundTasks()\nb.add_task(job,**unknown)\n'),[role('fastapi','background-task-declaration','ambiguous-declaration',{'localCallableKnown':False,'runtimeInvocation':'unverified'})]),
])
def check(j,c):
 typ,*v=c
 if typ=='at':
  f,r,line=v;actual=[z['source']['line'] for z in j['frameworks'] if z['framework']==f and z['role']==r and z['source']]
  return line in actual,actual
 if typ=='no-key':return not any(z['key']==v[0] for z in j['settings']),[z['key'] for z in j['settings'] if z['key']==v[0]]
 if typ=='all-keys':
  actual=[(z['state'],z['value']) for z in j['settings'] if z['key']==v[0]]
  return sorted(map(str,actual))==sorted(map(str,map(tuple,v[1]))),actual
 if typ=='private':
  ok=CAN not in json.dumps(j) and j['selection']['runtimeSelection']=='unverified'
  return ok,ok
 return old['observe'](j,c)
def execute(root):
 w=runpy.run_path(str(root/'src/lib/python-settings-context.py'));rows=[]
 for id,r,checks in CASES:
  try:j=w['run'](r)
  except w['Reject'] as e:j=w['rejected'](str(e))
  out=[]
  for c in checks:
   yes,val=check(j,c);out.append({'expected':c,'observed':val,'pass':yes})
  rows.append({'id':id,'state':'pass' if all(x['pass'] for x in out) else 'fail','checks':out})
 return rows
if __name__=='__main__':
 root=Path(sys.argv[1]).resolve() if len(sys.argv)>1 else R
 rows=execute(root);print(json.dumps({'version':1,'results':rows,'counts':{x:sum(r['state']==x for r in rows) for x in ('pass','fail')}},sort_keys=True));raise SystemExit(int(any(r['state']=='fail' for r in rows)))
