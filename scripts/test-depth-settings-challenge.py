#!/usr/bin/env python3
"""Additional inert adversarial source controls, sealed separately from paired suite."""
import hashlib,json,pathlib,subprocess,sys
WORKER=pathlib.Path(__file__).resolve().parent.parent/'src/lib/python-settings-context.py'
def req(src,selected=None,profiles=None,extra=None):
 d={'version':1,'files':[{'path':'settings.py' if selected else 'app.py','source':src}]+(extra or [])}
 if selected:d['selection']={'settingsModule':'settings',**selected}
 if profiles:d['profiles']=profiles
 return d
def no_role(role):return lambda j:not any(x['role']==role for x in j['frameworks'])
def reason(r):return lambda j:r in j['reasons']
def unknown(key,kind='selected-settings'):return lambda j:any(x['key']==key and x['state']=='unknown' and (x['container']==kind or kind=='flask' and x['container'].startswith('@flask-app')) for x in j['settings'])
def known(key,val):return lambda j:any(x['key']==key and x['value']==val and x['state']=='known' for x in j['settings'])
def no_known(key):return lambda j:not any(x['key']==key and x['state']=='known' for x in j['settings'])
cases=[
 ('CHS01',req('from flask import Flask\ndef factory():\n app=Flask(__name__)\n return app\nFlask=other\n'),[no_role('app-declaration')]),
 ('CHS02',req('import flask\nflask.Flask=other\napp=flask.Flask(__name__)\n'),[no_role('app-declaration')]),
 ('CHS03',req('from flask import Flask\napp=Flask(__name__)\napp.route=other\n@app.route("/")\ndef page():pass\n'),[no_role('route-registration-declaration')]),
 ('CHS04',req('import fastapi\nsetattr(fastapi,"FastAPI",other)\napp=fastapi.FastAPI()\n'),[no_role('app-declaration')]),
 ('CHS05',req('from fastapi import FastAPI\nexec("FastAPI = ...")\napp=FastAPI()\n'),[no_role('app-declaration')]),
 ('CHS06',req('import os\nos.environ["MODE"]="Strict"\nSESSION_COOKIE_SAMESITE=os.getenv("MODE")\n',{'profile':'p'},{'p':{'env':{'MODE':'Lax'},'completeEnv':True}}),[unknown('SESSION_COOKIE_SAMESITE')]),
 ('CHS07',req('import os\nif external:\n os.environ.update({"MODE":"Strict"})\nSESSION_COOKIE_SAMESITE=os.getenv("MODE")\n',{'profile':'p'},{'p':{'env':{'MODE':'Lax'}}}),[unknown('SESSION_COOKIE_SAMESITE')]),
 ('CHS08',req('from flask import Flask\nclass Config(External):\n DEBUG=True\napp=Flask(__name__)\napp.config.from_object(Config)\n'),[no_known('DEBUG')]),
 ('CHS09',req('class Config(External):\n DEBUG=True\nDEBUG=Config.DEBUG\n',{'profile':'p'},{'p':{}}),[unknown('DEBUG')]),
 ('CHS10',req('from flask import Flask\napp=Flask(__name__)\napp.config.update(DEBUG=True,DEBUG=False)\n'),[no_known('DEBUG')]),
 ('CHS11',req('from flask import Flask\napp=Flask(__name__)\nalias=app\napp.route=other\n@alias.route("/")\ndef page():pass\n'),[no_role('route-registration-declaration')]),
 ('CHS12',req('from flask import Flask\ndef factory():\n app=Flask(__name__)\n return app\nOther=other\n'),[lambda j:any(x['role']=='app-declaration' for x in j['frameworks'])]),
 ('CHS13',req('from fastapi import FastAPI,Depends\n@opaque\nasync def dep():return 1\napp=FastAPI()\n@app.get("/")\nasync def route(c=Depends(dep)):return c\n'),[lambda j:any(x['role']=='dependency-declaration' and x['certainty']=='ambiguous-declaration' for x in j['frameworks'])]),
 ('CHS14',req('from flask import Flask\napp=Flask(__name__)\napp.config.update(DEBUG=True)\nsetattr(app,"config",external)\n'),[unknown('DEBUG','flask')]),
 ('CHS15',req('import os\ntry:\n os.environ.update({"MODE":"Strict"})\nexcept Exception:pass\nSESSION_COOKIE_SAMESITE=os.getenv("MODE")\n',{'profile':'p'},{'p':{'env':{'MODE':'Lax'}}}),[unknown('SESSION_COOKIE_SAMESITE')]),
]
out=[]
for id,request,checks in cases:
 p=subprocess.run([sys.executable,'-I','-B',str(WORKER),'--settings-context-v1','--redact'],input=json.dumps(request),text=True,capture_output=True,timeout=10)
 j=json.loads(p.stdout);failed=[i+1 for i,f in enumerate(checks) if not f(j)]
 out.append({'id':id,'state':'fail' if failed else 'pass','failedChecks':failed,'status':j['status'],'reasons':j['reasons']})
r={'version':1,'workerSha256':hashlib.sha256(WORKER.read_bytes()).hexdigest(),'fidelity':'native-cpython-static-sidecar','cases':len(out),'pass':sum(x['state']=='pass' for x in out),'fail':sum(x['state']=='fail' for x in out),'results':out}
print(json.dumps(r,sort_keys=True,separators=(',',':')))
raise SystemExit(bool(r['fail']))
