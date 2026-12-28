"""Native source-only settings and framework fixtures. No fixture execution."""
import hashlib,json,runpy,sys,subprocess,tempfile
from pathlib import Path
R=Path(__file__).resolve().parents[1]
CASES=[]
C='XXL-PY-PRIVATE-CANARY'
def req(files,selection=None,profiles=None):
    r={'version':1,'files':[{'path':k,'source':v} for k,v in files.items()]}
    if selection is not None:r['selection']=selection
    if profiles is not None:r['profiles']=profiles
    return r
def settings(source,selection=None,profiles=None):
    return req({'settings.py':source},selection or {'settingsModule':'settings'},profiles)
def config(path,source):
    return req({'settings.py':'DEBUG=True\n',path:source},{'settingsModule':'settings','configFiles':[path]})
def op(id,request,checks,negative=None,negchecks=None):
    cases=[(request,checks)]
    if negative is not None:cases.append((negative,negchecks or []))
    CASES.append((id,'settings',cases))
def ctxt(id,source,want,context=None):
    CASES.append((id,'context',(source,want,context)))
def key(name,state,value=None,container=None):
    return ('key',name,state,value,container)
def role(f,r,cert=None,detail=None):return ('role',f,r,cert,detail)
def absent(f,r): return ('absent',f,r)
def reason(v):return ('reason',v)
def stat(v):return ('status',v)
def coverage(k,v):return ('coverage',k,v)
def privacy():return ('privacy',)
# 07 context: supported narrow test identity and explicit unsupported context
ctxt('07-01','import pytest as p\ndef f():\n with p.raises(ValueError): target()\n','expected-error-test')
ctxt('07-02','def test_hash():\n assert target()\n','test-body')
ctxt('07-03','from pytest import fixture as f\n@f(scope="session")\ndef setup():return target()\n','test-body','test-fixture')
ctxt('07-04','from unittest.mock import patch\n@patch("fake")\ndef test_it():return target()\n','unknown')
ctxt('07-05','def example():return target()\n','unknown','unknown')
ctxt('07-06','if __name__=="__main__":target()\n','cli-command')
ctxt('07-07','def exported():return target()\n__all__=["exported"]\n','library-export')
ctxt('07-08','from timeit import timeit\ndef benchmark():return target()\ntimeit(benchmark)\n','benchmark-harness')
ctxt('07-09','if False:\n target()\n','unknown')
op('07-10',settings('v={"DEBUG":True}\nDEBUG=v["DEBUG"]\n'),[key('DEBUG','known',True)])
op('07-11',settings('base={"DEBUG":True,"SESSION_COOKIE_SECURE":False}\nmerged={**base,"DEBUG":False}\nDEBUG=merged["DEBUG"]\nSESSION_COOKIE_SECURE=merged["SESSION_COOKIE_SECURE"]\n'),
   [key('DEBUG','known',False),key('SESSION_COOKIE_SECURE','known',False)],settings('base=external\nmerged={**base,"DEBUG":False}\nDEBUG=merged["DEBUG"]\n'),[key('DEBUG','unknown')])
op('07-12',settings('class Config:\n DEBUG=False\nDEBUG=Config.DEBUG\n'),[key('DEBUG','known',False)])
op('07-13',settings('import os\nSESSION_COOKIE_SAMESITE=os.getenv("COOKIE","lax")\n',{'settingsModule':'settings','profile':'dev'},{'dev':{'completeEnv':True}}),[key('SESSION_COOKIE_SAMESITE','known','lax')])
op('07-14',settings('import os\nSESSION_COOKIE_SAMESITE=os.getenv("COOKIE","strict")\n'),[key('SESSION_COOKIE_SAMESITE','unknown')])
op('07-15',config('dev.json','{"DEBUG":false,"SESSION_COOKIE_SECURE":true}'),[key('DEBUG','known',False),coverage('appliedConfigFiles',1)])
op('07-16',config('dev.toml','[settings]\nDEBUG=false\nSESSION_COOKIE_SECURE=true\n'),[key('SESSION_COOKIE_SECURE','known',True),coverage('appliedConfigFiles',1)])
op('07-17',config('dev.yaml','DEBUG: false\nSESSION_COOKIE_SECURE: true\n'),[key('DEBUG','known',False),coverage('appliedConfigFiles',1)])
op('07-18',config('dev.json','{"DEBUG":true,"DEBUG":false}'),[reason('duplicate-key'),key('DEBUG','unknown')])
op('07-19',settings('x=0\n'*6000+'DEBUG=True\n'),[reason('ast-node-limit'),stat('partial')])
op('07-20',settings('a='+'{"x":'*28+'True'+'}'*28+'\nDEBUG=a["x"]\n'),[key('DEBUG','unknown')])
op('07-21',config('bad.json','{"DEBUG": true'),[reason('invalid-config'),key('DEBUG','unknown')])
op('07-22',config('external.yaml','DEBUG: !include outside.yml\n'),[reason('yaml-tags-anchors-aliases'),key('DEBUG','unknown')])
CASES.append(('07-23','symlink',None))
op('07-24',req({'settings.py':'DEBUG=True\n'},{'settingsModule':'settings','configFiles':['missing.toml']}),[key('DEBUG','unknown'),reason('selected-config-unavailable')])
op('07-25',settings('DEBUG=True\n',{'settingsModule':'settings','profile':'child'},{'base':{'settings':{'DEBUG':True}},'child':{'extends':'base','settings':{'DEBUG':False}}}),[key('DEBUG','known',False)])
op('07-26',settings('SECRET_KEY="'+C+'"\nSECURITY_PASSWORD_SALT="'+C+'"\n'),[key('SECRET_KEY','known',{'present':True,'redacted':True}),key('SECURITY_PASSWORD_SALT','known',{'present':True,'redacted':True}),privacy()])
op('07-27',settings('DEBUG=True\n'),[key('DEBUG','known',True)],settings('DEBUG=False\n'),[key('DEBUG','known',False)])
# 08 framework declarations, not runtime evidence
def app(src,extra=None):return req({'app.py':src,**(extra or {})})
D='from django.conf import settings\n'
F='from flask import Flask\napp=Flask(__name__)\n'
A='from fastapi import FastAPI\napp=FastAPI()\n'
op('08-01',req({'settings.py':'DEBUG=False\n','run.py':'import os\nos.environ.setdefault("DJANGO_SETTINGS_MODULE","settings")\n'},{'settingsModule':'settings'}),[role('django','settings-module-declaration','ambiguous-declaration'),key('DEBUG','known',False)])
op('08-02',app('from django.test import override_settings as override\n@override(DEBUG=True)\ndef test_it():pass\n'),[role('django','settings-override-declaration','declared')],app('from fake import override_settings as override\n@override(DEBUG=True)\ndef test_it():pass\n'),[absent('django','settings-override-declaration')])
op('08-03',settings('PASSWORD_HASHERS=["django.contrib.auth.hashers.Argon2PasswordHasher","django.contrib.auth.hashers.PBKDF2PasswordHasher"]\n'),[key('PASSWORD_HASHERS','known',{'count':2,'recognized':['django-argon2','django-pbkdf2']})])
op('08-04',app('from django.core.signing import TimestampSigner as TS\nsigner=TS()\n'),[role('django','signing-provider-declaration','declared',{'provider':'django-timestamp-signer'})],app('from fake import TimestampSigner as TS\nsigner=TS()\n'),[absent('django','signing-provider-declaration')])
op('08-05',settings('MIDDLEWARE=["django.middleware.security.SecurityMiddleware","django.middleware.csrf.CsrfViewMiddleware"]\n'),[role('django','middleware-configured','synthetic-selection'),key('MIDDLEWARE','known',{'count':2,'recognized':['django-security','django-csrf']})])
op('08-06',app('from django.test import Client as Browser\nc=Browser()\n'),[role('django','test-client-declaration','declared')],app('from django.test import Client\nClient=fake\nClient()\n'),[absent('django','test-client-declaration')])
op('08-07',app('from django.apps import AppConfig as Config\nclass Example(Config):\n def ready(self):pass\n'),[role('django','app-config-declaration'),role('django','app-ready-hook-declaration')])
op('08-08',app('from django.core.management import call_command as invoke\ninvoke("'+C+'")\n'),[role('django','management-command-declaration'),privacy()],app('def call_command(x):pass\ncall_command("run")\n'),[absent('django','management-command-declaration')])
op('08-09',settings('DATABASES={"default":{"OPTIONS":{"sslmode":"require"}}}\n'),[role('django','database-tls-configuration')])
op('08-10',app('from flask import Flask\ndef create_app():\n app=Flask(__name__)\n return app\n'),[role('flask','app-declaration','declared',{'factoryContext':True})])
op('08-11',app(F+'app.config.from_mapping(DEBUG=False)\n'),[key('DEBUG','known',False,'@flask-app')])
op('08-12',app(F+'app.config.update(DEBUG=True)\napp.config["DEBUG"]=False\n'),[key('DEBUG','known',False,'@flask-app')])
op('08-13',app(F+'from flask_login import LoginManager\nmanager=LoginManager()\nmanager.init_app(app)\n'),[role('flask','extension-registration','declared',{'appBindingKnown':True})],app(F+'from flask_login import LoginManager\nmanager=LoginManager()\nmanager.init_app(other)\n'),[role('flask','extension-registration','ambiguous-declaration',{'appBindingKnown':False})])
op('08-14',app(F+'from flask import Blueprint\nbp=Blueprint("'+C+'",__name__)\napp.register_blueprint(bp)\n'),[role('flask','blueprint-registration-declaration','declared',{'blueprintBindingKnown':True}),privacy()])
op('08-15',app(F+'@app.before_request\ndef before():pass\n'),[role('flask','request-hook-declaration','declared')],app('app=other\n@app.before_request\ndef before():pass\n'),[absent('flask','request-hook-declaration')])
op('08-16',app(F+'with app.app_context():\n pass\n'),[role('flask','application-context-declaration','conditional-declaration')],app('app=other\nwith app.app_context():pass\n'),[absent('flask','application-context-declaration')])
op('08-17',app(F+'from flask.sessions import SecureCookieSessionInterface as Interface\nprovider=Interface()\n'),[role('flask','session-signer-declaration','declared')],app('from fake import SecureCookieSessionInterface as Interface\nprovider=Interface()\n'),[absent('flask','session-signer-declaration')])
op('08-18',app(F+'app.config["SECRET_KEY"]="'+C+'"\n'),[key('SECRET_KEY','known',{'present':True,'redacted':True},'@flask-app'),privacy()])
op('08-19',app(A+'from fastapi import Depends\ndef dep():pass\n@app.get("/")\ndef route(x=Depends(dep)):return x\n'),[role('fastapi','dependency-declaration','declared',{'localCallableKnown':True})])
op('08-20',app(A+'from fastapi import Depends\ndef sub():pass\ndef dep(x=Depends(sub)):return x\n@app.get("/")\ndef route(x=Depends(dep)):return x\n'),[('role-count','fastapi','dependency-declaration',2)])
op('08-21',app(A+'def dep():pass\ndef mock():pass\napp.dependency_overrides[dep]=mock\n'),[role('fastapi','dependency-override-declaration','declared',{'localCallablesKnown':True})])
op('08-22',app('from fastapi import FastAPI\nfrom contextlib import asynccontextmanager\n@asynccontextmanager\nasync def life(app):yield\napp=FastAPI(lifespan=life)\n'),[role('fastapi','lifespan-declaration','declared',{'localCallableKnown':True})])
op('08-23',app(A+'from fastapi import APIRouter\nrouter=APIRouter()\napp.include_router(router)\n'),[role('fastapi','router-registration-declaration','declared',{'routerBindingKnown':True})])
op('08-24',app(A+'from fastapi import Header as H\n@app.get("/")\ndef route(x=H(alias="'+C+'")):return x\n'),[role('fastapi','header-declaration','declared'),privacy()],app('from fake import Header as H\nH()\n'),[absent('fastapi','header-declaration')])
op('08-25',app(A+'from fastapi.security import HTTPBearer as Scheme\nsecurity=Scheme()\n'),[role('fastapi','security-scheme-declaration','declared')],app('from fastapi.security import HTTPBearer\nHTTPBearer=other\nHTTPBearer()\n'),[absent('fastapi','security-scheme-declaration')])
op('08-26',app(A+'from httpx import AsyncClient\n@app.on_event("startup")\nasync def start():\n c=AsyncClient(verify=False)\n'),[role('fastapi','event-hook-declaration'),role('http-client','client-constructor-declaration','declared',{'verifyState':'literal-disabled'})])
op('08-27',app(A+'from fastapi import Depends\ndef dep():pass\n@app.get("/")\ndef route(x=Depends(dep,use_cache=False)):return x\n'),[role('fastapi','dependency-declaration','declared',{'cachePolicy':'explicit-disabled'})],app(A+'from fastapi import Depends\ndef dep():pass\n@app.get("/")\ndef route(x=Depends(dep,use_cache=flag)):return x\n'),[role('fastapi','dependency-declaration','declared',{'cachePolicy':'unknown'})])
def observe(j,x):
    kind,*v=x
    if kind=='key':
        name,state,value,container=v
        rows=[r for r in j['settings'] if r['key']==name and (r['container']=='selected-settings' if container is None else r['container'].startswith(container))]
        actual=[(r['state'],r['value']) for r in rows]
        return (state,value) in actual, actual
    if kind in ('role','absent','role-count'):
        f,r,*opts=v
        rows=[z for z in j['frameworks'] if z['framework']==f and z['role']==r]
        if kind=='absent':return not rows,len(rows)
        if kind=='role-count':return len(rows)==opts[0],len(rows)
        cert,detail=opts
        return any((cert is None or z['certainty']==cert) and (detail is None or all((z['detail'] or {}).get(k)==v for k,v in detail.items())) for z in rows),[(z['certainty'],z['detail']) for z in rows]
    if kind=='reason':return v[0] in j['reasons'],j['reasons']
    if kind=='status':return j['status']==v[0],j['status']
    if kind=='coverage':return j['coverage'].get(v[0])==v[1],j['coverage'].get(v[0])
    if kind=='privacy':
        okay=(C not in json.dumps(j) and all('path' not in z for z in j['files']) and j['selection']['runtimeSelection']=='unverified')
        return okay,okay
    raise ValueError('test kind')
def symlink(root):
    with tempfile.TemporaryDirectory(prefix='xxl-py-symlink-') as d:
        t=Path(d);base=t/'admitted';base.mkdir()
        raw=b'{"DEBUG":true}';(t/'outside.json').write_bytes(raw)
        try:(base/'selected.json').symlink_to(t/'outside.json')
        except OSError:return False,{'mode':'symlink-unavailable'}
        m=t/'manifest.json';m.write_text(json.dumps({'version':1,'files':[{'path':'selected.json','sha256':hashlib.sha256(raw).hexdigest()}],'selection':{'configFiles':['selected.json']}}))
        out=t/'result.json';q=subprocess.run([sys.executable,'-I','-B',str(root/'scripts/depth-inventory.py'),'--manifest',str(m),'--data-root',str(base),'--output',str(out),'--enable-python-settings','--redact'],capture_output=True,timeout=20)
        j=json.loads(out.read_bytes()) if out.exists() else {}
        return q.returncode==2 and j.get('status')=='rejected' and not j.get('files'),{'exit':q.returncode,'status':j.get('status'),'files':len(j.get('files',[]))}
def main():
    root=Path(sys.argv[1]).resolve() if len(sys.argv)>1 else R
    worker=root/'src/lib/python-settings-context.py';w=runpy.run_path(str(worker));context=runpy.run_path(str(root/'scripts/closure-context.py'));out=[]
    for id,typ,data in CASES:
        checks=[]
        if typ=='context':
            source,want,extra=data;n=source.index('target()');start=source.rfind('\n',0,n)+1
            value=context['classify_source'](source,source[:n].count('\n')+1,len(source[start:n].encode('utf-16-le'))//2+1)
            checks.append({'expected':[want,extra],'actual':value,'pass':value.get('context')==want and (id!='07-05' or value.get('reason')=='purpose-not-established') and (extra is None or value.get('sourceContext')==extra)})
        elif typ=='symlink':
            ok,val=symlink(root);checks.append({'expected':'rejected rooted selected-config symlink','actual':val,'pass':ok})
        else:
            for request,expect in data:
                try:j=w['run'](request)
                except w['Reject'] as ex:j=w['rejected'](str(ex))
                except Exception as ex:
                    checks.append({'expected':'bounded worker receipt','actual':type(ex).__name__,'pass':False});continue
                for x in expect:
                    yes,val=observe(j,x)
                    checks.append({'expected':x,'actual':val,'pass':yes})
        out.append({'id':id,'state':'pass' if all(x['pass'] for x in checks) else 'fail','checks':checks})
    print(json.dumps({'version':1,'counts':{x:sum(r['state']==x for r in out) for x in ('pass','fail')},'workerSha256':hashlib.sha256(worker.read_bytes()).hexdigest(),'results':out},sort_keys=True))
    return int(any(r['state']=='fail' for r in out))
if __name__=='__main__':raise SystemExit(main())
