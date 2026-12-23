#!/usr/bin/env python3
"""Paired native sidecar tests; only scanner executes, never fixture modules."""
import hashlib
import json
import pathlib
import subprocess
import sys
import time
import importlib.util
HERE=pathlib.Path(__file__).resolve().parent
WORKER=HERE.parent/'src/lib/python-settings-context.py'
CANARY='PRIVACY-CANARY-78019'
cases=[]
def file(path,source):return {'path':path,'source':source}
def env(files,selection=None,profiles=None):
 d={'version':1,'files':files}
 if selection is not None:d['selection']=selection
 if profiles is not None:d['profiles']=profiles
 return d
def setting(src,profiles=None,selection=None):
 return env([file('settings.py',src)],selection or {'settingsModule':'settings'},profiles)
def add(pair,variant,request,checks):
 cases.append((pair+'-'+variant,request,checks))
def record(j,key,container='selected-settings'):
 return next((r for r in j['settings'] if r['key']==key and (r['container']==container or (container=='flask' and r['container'].startswith('@flask-app')))),None)
def key_is(key,state,value=None,container='selected-settings'):
 return lambda j: (r:=record(j,key,container)) is not None and r['state']==state and ('value' not in r or r['value']==value)
def role(framework,role,certainty=None,detail=None):
 return lambda j:any(r['framework']==framework and r['role']==role and (certainty is None or r['certainty']==certainty) and (detail is None or all((r['detail'] or {}).get(k)==v for k,v in detail.items())) for r in j['frameworks'])
def absent(framework,role_name):
 return lambda j:not role(framework,role_name)(j)
def reason(code):return lambda j:code in j['reasons']
def status(code):return lambda j:j['status']==code
def unknown(key,container='selected-settings'):return key_is(key,'unknown',None,container)
def no_key(key):return lambda j:record(j,key) is None
def pair(id,a,b,ac,bc):
 add(id,'P',a,ac);add(id,'N',b,bc)
pair('ST01',setting('DEBUG: bool = True\n'),env([file('settings.py','DEBUG=True\n')]),[key_is('DEBUG','known',True)],[no_key('DEBUG'),lambda j:j['selection']['state']=='unselected'])
files=[file('pkg/__init__.py',''),file('pkg/base.py','PASSWORD_HASHERS=["django.contrib.auth.hashers.PBKDF2PasswordHasher"]\nDEBUG=True\n'),file('pkg/settings.py','from .base import *\nDEBUG=False\n')]
pair('ST02',env(files,{'settingsModule':'pkg.settings'}),env(files[1:],{'settingsModule':'pkg.settings'}),[key_is('DEBUG','known',False),key_is('PASSWORD_HASHERS','known',{'count':1,'recognized':['django-pbkdf2']})],[reason('selected-settings-module-unavailable'),no_key('PASSWORD_HASHERS')])
pair('ST03',env([file('base.py','SESSION_COOKIE_SECURE=True\n'),file('settings.py','import base as b\nSESSION_COOKIE_SECURE=b.SESSION_COOKIE_SECURE\n')],{'settingsModule':'settings'}),setting('import external_not_admitted as b\nSESSION_COOKIE_SECURE=b.SESSION_COOKIE_SECURE\n'),[key_is('SESSION_COOKIE_SECURE','known',True)],[unknown('SESSION_COOKIE_SECURE')])
cfg=[file('settings.py','DEBUG=False\nSESSION_COOKIE_SECURE=False\n'),file('a.json','{"DEBUG":true}'),file('b.toml','DEBUG=false\nSESSION_COOKIE_SECURE=true\n')]
pair('ST04',env(cfg,{'settingsModule':'settings','configFiles':['a.json','b.toml'],'profile':'child'},{'child':{'settings':{'DEBUG':True}}}),env(cfg,{'settingsModule':'settings','configFiles':['a.json','missing.json']}),[key_is('DEBUG','known',True),key_is('SESSION_COOKIE_SECURE','known',True),lambda j:j['coverage']['appliedConfigFiles']==2],[unknown('DEBUG'),unknown('SESSION_COOKIE_SECURE'),reason('selected-config-unavailable')])
pair('ST05',env([file('settings.py','DEBUG=False\n')],{'profile':'child'},{'base':{'settingsModule':'settings','settings':{'SESSION_COOKIE_SECURE':True}},'child':{'extends':'base','settings':{'DEBUG':True}}}),env([file('settings.py','DEBUG=True\n')],{'profile':'missing'},{}),[key_is('DEBUG','known',True),key_is('SESSION_COOKIE_SECURE','known',True),lambda j:j['selection']['profileDepth']==2],[status('rejected'),reason('missing-profile')])
src='from os import getenv\nSESSION_COOKIE_SAMESITE=getenv("MODE","Lax")\n'
pair('ST06',setting(src,{'closed':{'env':{},'completeEnv':True}},{'settingsModule':'settings','profile':'closed'}),setting(src),[key_is('SESSION_COOKIE_SAMESITE','known','lax')],[unknown('SESSION_COOKIE_SAMESITE')])
src='import os\nSESSION_COOKIE_SAMESITE=os.environ["MODE"]\n'
pair('ST07',setting(src,{'s':{'env':{'MODE':'Strict'}}},{'settingsModule':'settings','profile':'s'}),setting(src),[key_is('SESSION_COOKIE_SAMESITE','known','strict')],[unknown('SESSION_COOKIE_SAMESITE')])
pair('ST08',env([file('a.json','{"DEBUG":true}')],{'configFiles':['a.json']}),env([file('a.json','{"DEBUG":true,"DEBUG":false}')],{'configFiles':['a.json']}),[key_is('DEBUG','known',True)],[reason('duplicate-key'),unknown('DEBUG')])
pair('ST09',env([file('a.toml','[settings]\nDEBUG=true\n')],{'configFiles':['a.toml']}),env([file('a.toml','DEBUG=true\nDEBUG=false\n')],{'configFiles':['a.toml']}),[key_is('DEBUG','known',True)],[reason('invalid-config'),unknown('DEBUG')])
if importlib.util.find_spec('yaml'):
 pair('ST10',env([file('a.yaml','settings:\n  DEBUG: true\n  PASSWORD_HASHERS: [django.contrib.auth.hashers.Argon2PasswordHasher]\n')],{'configFiles':['a.yaml']}),env([file('a.yaml','DEBUG: &x true\nTESTING: *x\n')],{'configFiles':['a.yaml']}),[key_is('DEBUG','known',True),key_is('PASSWORD_HASHERS','known',{'count':1,'recognized':['django-argon2']})],[reason('yaml-tags-anchors-aliases'),unknown('DEBUG')])
 pair('ST11',env([file('a.yml','SESSION_COOKIE_SAMESITE: Lax\n')],{'configFiles':['a.yml']}),env([file('a.yml','DEBUG: !!python/object/apply:os.system ["echo never"]\n')],{'configFiles':['a.yml']}),[key_is('SESSION_COOKIE_SAMESITE','known','lax')],[reason('yaml-tags-anchors-aliases'),unknown('DEBUG')])
 pair('ST12',env([file('a.yml','DEBUG: true\n')],{'configFiles':['a.yml']}),env([file('a.yml','DEBUG: true\nDEBUG: false\n')],{'configFiles':['a.yml']}),[key_is('DEBUG','known',True)],[reason('duplicate-key'),unknown('DEBUG')])
else:
 add('ST10','UNAVAILABLE',env([file('a.yml','DEBUG: true')],{'configFiles':['a.yml']}),[reason('yaml-parser-unavailable')])
pair('ST13',setting('DEBUG=True\nDEBUG=False\n'),setting('x={"DEBUG": True, "DEBUG":False}\nDEBUG=x["DEBUG"]\n'),[key_is('DEBUG','known',False)],[unknown('DEBUG'),reason('duplicate-python-dict-key')])
pair('ST14',setting('if external:\n DEBUG=True\nelse:\n DEBUG=True\n'),setting('if external:\n DEBUG=True\nelse:\n DEBUG=False\n'),[key_is('DEBUG','known',True)],[unknown('DEBUG')])
pair('ST15',setting('CFG={"DEBUG":True}\nDEBUG=CFG["DEBUG"]\n'),setting('CFG={"DEBUG":True}\nALIAS=CFG\nALIAS["DEBUG"]=False\nDEBUG=CFG["DEBUG"]\n'),[key_is('DEBUG','known',True)],[unknown('DEBUG')])
pair('ST16',setting('CFG={"DEBUG":True}\nDEBUG=CFG["DEBUG"]\n'),setting('CFG={"DEBUG":True}\nopaque(CFG)\nDEBUG=CFG["DEBUG"]\n'),[key_is('DEBUG','known',True)],[unknown('DEBUG')])
pair('ST17',setting('DEBUG=False\nif False:\n DEBUG=True\n'),setting('DEBUG=True\nfor item in external:\n DEBUG=False\n'),[key_is('DEBUG','known',False)],[unknown('DEBUG'),reason('unsupported-settings-control')])
pair('ST18',env([file('a.py','from b import DEBUG\n'),file('b.py','DEBUG=True\n')],{'settingsModule':'a'}),env([file('a.py','from b import DEBUG\n'),file('b.py','from a import DEBUG\n')],{'settingsModule':'a'}),[key_is('DEBUG','known',True)],[reason('settings-module-cycle'),unknown('DEBUG')])
pair('ST19',env([],{'profile':'one'},{'one':{'settings':{'DEBUG':True}}}),env([],{'profile':'one'},{'one':{'extends':'two'},'two':{'extends':'one'}}),[key_is('DEBUG','known',True)],[reason('profile-cycle'),status('rejected')])
pair('ST20',env([file('settings.py','SECRET_KEY="'+CANARY+'"\nMIDDLEWARE=["'+CANARY+'"]\n')],{'settingsModule':'settings','profile':'private_'+CANARY.replace('-','_')},{'private_'+CANARY.replace('-','_'):{'env':{'TOKEN':CANARY}}}),env([file('../'+CANARY+'.py','DEBUG=True')],{}),[key_is('SECRET_KEY','known',{'present':True,'redacted':True}),key_is('MIDDLEWARE','known',{'count':1,'recognized':['other-configured']})],[reason('unsafe-file-path'),status('rejected')])
pair('ST21',env([file('a.py','DEBUG=True')],{'settingsModule':'a'}),env([file('a.py',''),file('A.py','')],{}),[key_is('DEBUG','known',True)],[reason('case-fold-path-collision')])
pair('ST22',env([file('a.py','DEBUG=True')],{'settingsModule':'a'}),env([file('a.py',''),file('a.py','')],{}),[key_is('DEBUG','known',True)],[reason('duplicate-file-path')])
pair('ST23',env([file('web.py','from flask import Flask\napp=Flask(__name__)\n')]),env([file('bad.py','not python : :'),file('web.py','from flask import Flask\napp=Flask(__name__)\n')]),[role('flask','app-declaration'),status('complete')],[role('flask','app-declaration'),reason('python-parse-failed'),status('partial')])
pair('ST24',env([file('settings.py','DEBUG=True\nraise RuntimeError("'+CANARY+'")\n')],{'settingsModule':'settings'}),env([file('.env','DEBUG=True')],{}),[key_is('DEBUG','known',True),status('complete')],[reason('unsafe-file-path')])
pair('FW01',env([file('app.py','from flask import Flask\ndef factory():\n app=Flask(__name__)\n @app.route("/'+CANARY+'")\n async def index(): return None\n return app\n')]),env([file('app.py','from flask import Flask\ndef factory(Flask):\n app=Flask(__name__)\n @app.route("/")\n def index(): return None\n')]),[role('flask','app-declaration','declared',{'factoryContext':True}),role('flask','route-registration-declaration')],[absent('flask','app-declaration'),absent('flask','route-registration-declaration')])
pair('FW02',env([file('pkg/__init__.py',''),file('pkg/blue.py','from flask import Blueprint\nbp=Blueprint("name",__name__)\n@bp.route("/")\ndef index():pass\n'),file('pkg/app.py','from flask import Flask\nfrom .blue import bp\napp=Flask(__name__)\napp.register_blueprint(bp)\n')]),env([file('pkg/__init__.py',''),file('pkg/blue.py','bp=object()\n'),file('pkg/app.py','from flask import Flask\nfrom .blue import bp\napp=Flask(__name__)\napp.register_blueprint(bp)\n')]),[role('flask','blueprint-registration-declaration','declared',{'blueprintBindingKnown':True}),role('flask','route-registration-declaration')],[role('flask','blueprint-registration-declaration','ambiguous-declaration',{'blueprintBindingKnown':False}),absent('flask','route-registration-declaration')])
pair('FW03',env([file('config.py','class Config:\n SESSION_COOKIE_SECURE=True\n'),file('app.py','from flask import Flask\nfrom config import Config\napp=Flask(__name__)\napp.config.from_object(Config)\n')]),env([file('app.py','from flask import Flask\napp=Flask(__name__)\napp.config.from_object(external)\n')]),[key_is('SESSION_COOKIE_SECURE','known',True,'flask')],[role('flask','config-update-declaration','ambiguous-declaration'),reason('unknown-framework-config-update')])
pair('FW04',env([file('app.py','from flask import Flask\napp=Flask(__name__)\napp.config.update(DEBUG=True)\napp.config["DEBUG"]=False\n')]),env([file('app.py','from flask import Flask\napp=Flask(__name__)\napp.config.update(DEBUG=True)\napp.config.update(**opaque)\n')]),[key_is('DEBUG','known',False,'flask')],[unknown('DEBUG','flask'),reason('unknown-framework-config-update')])
pair('FW05',env([file('app.py','from flask import Flask\nfrom flask_login import LoginManager\napp=Flask(__name__)\next=LoginManager()\next.init_app(app)\n')]),env([file('app.py','from flask_login import LoginManager\next=LoginManager()\next.init_app(external)\n')]),[role('flask','extension-registration','declared',{'extension':'flask-login','appBindingKnown':True})],[role('flask','extension-registration','ambiguous-declaration',{'appBindingKnown':False})])
pair('FW06',env([file('app.py','from django.apps import AppConfig\nclass Local(AppConfig):\n def ready(self):pass\n')]),env([file('app.py','class AppConfig:pass\nclass Local(AppConfig):\n def ready(self):pass\n')]),[role('django','app-config-declaration'),role('django','app-ready-hook-declaration')],[absent('django','app-config-declaration'),absent('django','app-ready-hook-declaration')])
pair('FW07',env([file('settings.py','MIDDLEWARE=["django.middleware.security.SecurityMiddleware"]\nSIGNING_BACKEND="django.core.signing.TimestampSigner"\n'),file('test.py','from django.test import override_settings\n@override_settings(SESSION_COOKIE_SECURE=False)\ndef test_it():pass\n')],{'settingsModule':'settings'}),env([file('test.py','def override_settings(**kw):pass\n@override_settings(SESSION_COOKIE_SECURE=False)\ndef test_it():pass\n')]),[role('django','middleware-configured','synthetic-selection'),role('django','signing-backend-configured'),role('django','settings-override-declaration')],[absent('django','settings-override-declaration')])
pair('FW08',env([file('app.py','from django.conf import settings\nsettings.configure(DEBUG=True)\n')]),env([file('app.py','from django.conf import settings\nsettings=external\nsettings.configure(DEBUG=True)\n')]),[role('django','settings-configure-declaration')],[absent('django','settings-configure-declaration')])
pair('FW09',env([file('pkg/__init__.py',''),file('pkg/route.py','from fastapi import APIRouter, Depends\nrouter=APIRouter()\nasync def dep():return 1\n@router.get("/")\nasync def page(x=Depends(dep)):return x\n'),file('pkg/app.py','from fastapi import FastAPI\nfrom .route import router\napp=FastAPI()\napp.include_router(router)\n')]),env([file('pkg/__init__.py',''),file('pkg/route.py','router=external\n'),file('pkg/app.py','from fastapi import FastAPI\nfrom .route import router\napp=FastAPI()\napp.include_router(router)\n')]),[role('fastapi','router-registration-declaration','declared',{'routerBindingKnown':True}),role('fastapi','dependency-declaration','declared',{'localCallableKnown':True})],[role('fastapi','router-registration-declaration','ambiguous-declaration',{'routerBindingKnown':False}),absent('fastapi','dependency-declaration')])
pair('FW10',env([file('app.py','from fastapi import FastAPI, Depends\napp=FastAPI()\nasync def dep():return 1\nasync def replacement():return 2\napp.dependency_overrides[dep]=replacement\n@app.get("/")\nasync def route(x=Depends(dep)):return x\n')]),env([file('app.py','from fastapi import FastAPI, Depends\napp=FastAPI()\napp.dependency_overrides[external]=other\n@app.get("/")\nasync def route(x=Depends(external)):return x\n')]),[role('fastapi','dependency-override-declaration','declared',{'localCallablesKnown':True}),role('fastapi','dependency-declaration','declared')],[role('fastapi','dependency-override-declaration','ambiguous-declaration'),role('fastapi','dependency-declaration','ambiguous-declaration')])
pair('FW11',env([file('app.py','from fastapi import FastAPI\nfrom contextlib import asynccontextmanager\n@asynccontextmanager\nasync def life(app):yield\napp=FastAPI(lifespan=life)\n')]),env([file('app.py','from fastapi import FastAPI\napp=FastAPI(lifespan=external)\n')]),[role('fastapi','lifespan-declaration','declared',{'localCallableKnown':True})],[role('fastapi','lifespan-declaration','ambiguous-declaration')])
pair('FW12',env([file('app.py','from fastapi import FastAPI, Depends\nfrom httpx import AsyncClient\nasync def dep():return AsyncClient(verify=False)\napp=FastAPI()\n@app.get("/")\nasync def route(c=Depends(dep)):return c\n')]),env([file('app.py','from httpx import AsyncClient\nasync def dep(AsyncClient):return AsyncClient(verify=False)\n')]),[role('http-client','client-constructor-declaration','declared',{'async':True,'verifyState':'literal-disabled'}),role('fastapi','dependency-declaration')],[absent('http-client','client-constructor-declaration')])
pair('FW13',env([file('app.py','from fastapi import FastAPI\napp=FastAPI()\nif condition:\n @app.get("/")\n async def route():pass\n')]),env([file('app.py','from fastapi import FastAPI\napp=FastAPI()\nif False:\n @app.get("/")\n async def route():pass\n')]),[role('fastapi','route-registration-declaration','conditional-declaration')],[absent('fastapi','route-registration-declaration')])
pair('FW14',env([file('app.py','from flask import Flask as F\nA=F\napp=A(__name__)\n')]),env([file('app.py','from flask import Flask as F\nF=external\napp=F(__name__)\n')]),[role('flask','app-declaration')],[absent('flask','app-declaration')])
pair('FW15',env([file('app.py','from flask import Flask\napp=Flask(__name__)\n')]),env([file('flask.py','class Flask:pass\n'),file('app.py','from flask import Flask\napp=Flask(__name__)\n')]),[role('flask','app-declaration')],[absent('flask','app-declaration')])
pair('FW16',env([file('settings.py','DEBUG=True\n'),file('manage.py','import os\nos.environ.setdefault("DJANGO_SETTINGS_MODULE","settings")\n')],{'profile':'dev'},{'dev':{'env':{'DJANGO_SETTINGS_MODULE':'settings'}}}),env([file('settings.py','DEBUG=True\n'),file('manage.py','import os\nos.environ.setdefault("DJANGO_SETTINGS_MODULE","settings")\n')]),[key_is('DEBUG','known',True),role('django','settings-module-declaration','ambiguous-declaration')],[no_key('DEBUG'),role('django','settings-module-declaration','ambiguous-declaration')])
pair('FW17',env([file('app.py','from fastapi import FastAPI\ndef factory():\n app=FastAPI()\n return app\n')]),env([file('app.py','from fastapi import FastAPI\ndef factory():\n app=FastAPI()\n FastAPI=external\n return app\n')]),[role('fastapi','app-declaration')],[absent('fastapi','app-declaration')])
pair('FW18',env([file('app.py','from flask import Flask\napp=Flask(__name__)\napp.config.update(DEBUG=True)\n')]),env([file('app.py','from flask import Flask\napp=Flask(__name__)\napp.config.update(DEBUG=True)\nif external:\n app.config["DEBUG"]=False\n')]),[key_is('DEBUG','known',True,'flask')],[unknown('DEBUG','flask')])
pair('ST25',env([file('a.py','DEBUG=True')],{'settingsModule':'a'}),env([file(f'a{i}.py','') for i in range(65)]),[key_is('DEBUG','known',True)],[status('rejected'),reason('file-count-limit')])
pair('ST26',env([file('a.json','{"DEBUG":true}')],{'configFiles':['a.json']}),'{"version":1,"version":1,"files":[]}',[key_is('DEBUG','known',True)],[status('rejected'),reason('duplicate-key')])
pair('ST27',env([file('a.json','{"DEBUG":true}')],{'configFiles':['a.json']}),env([file('a.json','{"DEBUG":true}')],{'configFiles':['a.json','a.json']}),[key_is('DEBUG','known',True)],[status('rejected'),reason('duplicate-config-selection')])
pair('ST28',env([file('base.py','DEBUG=True\n'),file('settings.py','from base import DEBUG\n')],{'settingsModule':'settings'}),env([file('base.py','DEBUG=True\n'),file('base/__init__.py','DEBUG=False\n'),file('settings.py','from base import DEBUG\n')],{'settingsModule':'settings'}),[key_is('DEBUG','known',True)],[reason('ambiguous-module'),unknown('DEBUG')])
pair('ST29',setting('DEBUG=True\n'),setting('DEBUG=True\nopaque_update()\n'),[key_is('DEBUG','known',True)],[unknown('DEBUG'),reason('unknown-settings-side-effect')])
pair('ST30',setting('DEBUG=True\n'),env([file('a.py','')],{'settingsModule':'a'}, {'a':{'extends':'a'}}),[key_is('DEBUG','known',True)],[status('complete'),no_key('DEBUG')])
def run():
 results=[]
 begin=time.monotonic()
 for id,request,checks in cases:
  raw=request if isinstance(request,str) else json.dumps(request,ensure_ascii=True)
  p=subprocess.run([sys.executable,'-I','-B',str(WORKER),'--settings-context-v1','--redact'],input=raw,text=True,capture_output=True,timeout=10)
  try:
   j=json.loads(p.stdout)
   ok_status=(p.returncode==0)==(j['status']=='complete') and p.returncode in (0,2)
   valid=all(k in j for k in ['version','status','reasons','coverage','files','selection','settings','frameworks'])
   failed=[i+1 for i,c in enumerate(checks) if not c(j)]
   privacy=CANARY not in p.stdout+p.stderr and 'sourceLine' not in p.stdout and '"path":' not in p.stdout
   passed=ok_status and valid and not failed and privacy
   results.append({'id':id,'state':'pass' if passed else 'fail','checks':len(checks)+3,'failedCheckOrdinals':failed,'status':j.get('status'),'reasons':j.get('reasons',[]),'protocol':ok_status and valid,'privacy':privacy})
  except Exception as exc:results.append({'id':id,'state':'fail','reason':type(exc).__name__})
 # Determinism proof independent from result content (same fixture, exact bytes).
 request=json.dumps(cases[0][1])
 cmd=[sys.executable,'-I','-B',str(WORKER),'--settings-context-v1','--redact']
 a=subprocess.run(cmd,input=request,text=True,capture_output=True,timeout=10);b=subprocess.run(cmd,input=request,text=True,capture_output=True,timeout=10)
 results.append({'id':'META-DETERMINISM','state':'pass' if a.stdout==b.stdout and a.returncode==b.returncode else 'fail'})
 out={'version':1,'fidelity':'native-cpython-static-sidecar','workerSha256':hashlib.sha256(WORKER.read_bytes()).hexdigest(),'python':sys.version.split()[0],'pairedBehaviors':len({i.rsplit('-',1)[0] for i,_,_ in cases}),'cases':len(cases),'pass':sum(r['state']=='pass' for r in results),'fail':sum(r['state']=='fail' for r in results),'elapsedSeconds':round(time.monotonic()-begin,3),'results':results}
 print(json.dumps(out,sort_keys=True,separators=(',',':')))
 return 0 if out['fail']==0 else 1
if __name__=='__main__':raise SystemExit(run())
