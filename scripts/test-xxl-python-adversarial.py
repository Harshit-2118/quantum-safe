"""Companion hard negatives and uncertainty twins for new bounded behaviors."""
import ast,json,runpy,sys,hashlib
from pathlib import Path
R=Path(__file__).resolve().parents[1]
h='import hashlib as h\n'
flow=[
 ('AD-NESTED-P',h+'def outer(fn):\n def inner():return fn(data)\n return inner()\nouter(h.sha384)\n',[]),
 ('AD-NESTED-LOCAL',h+'def outer():\n fn=h.sha384\n def inner():return fn(data)\n return inner()\nouter()\n',[(4,'SHA-384')]),
 ('AD-NESTED-N',h+'def outer():\n fn=h.sha384\n def inner():return fn(data)\n inner=unknown\n return inner()\nouter()\n',[]),
 ('AD-NESTED-U',h+'def outer(flag):\n fn=h.sha384 if flag else other\n def inner():return fn(data)\n return inner()\nouter(unknown)\n',[]),
 ('AD-NESTED-LATE',h+'def outer():\n fn=h.sha384\n def inner():return fn(data)\n fn=other\n return inner()\nouter()\n',[]),
 ('AD-NESTED-SHADOW',h+'fn=h.md5\ndef outer():\n fn=unknown\n def inner():return fn(data)\n return inner()\nouter()\n',[]),
 ('AD-WALRUS-P',h+'(fn:=h.sha512)(data)\n',[(2,'SHA-512')]),
 ('AD-WALRUS-N',h+'fn=h.md5\n(fn:=fake)\nfn(data)\n',[]),
 ('AD-WALRUS-U',h+'fn=h.md5\nflag and (fn:=h.sha512)\nfn(data)\n',[]),
 ('AD-ASSERT-P',h+'assert h.sha1(data)\n',[(2,'SHA-1')]),
 ('AD-ASSERT-N',h+'assert True,h.sha1(data)\n',[]),
 ('AD-ASSERT-U',h+'fn=h.md5\nassert (fn:=h.sha1)\nfn(data)\n',[]),
 ('AD-FINALLY-P',h+'def f():\n try:return h.md5\n finally:return h.sha1\nf()(data)\n',[(5,'SHA-1')]),
 ('AD-FINALLY-N',h+'def f():\n try:return h.md5\n finally:return unknown\nf()(data)\n',[]),
 ('AD-FINALLY-U',h+'fn=h.md5\ntry: fn=other\nfinally: make=fn\nmake(data)\n',[]),
 ('AD-FINALLY-OPAQUE',h+'try: x=object.opaque\nfinally: f=h.sha384\nf(data)\n',[]),
 ('AD-COMP-P',h+'f=h.sha1\nitems=[f for f in values]\nf(data)\n',[(4,'SHA-1')]),
 ('AD-COMP-N',h+'items=[h.sha1(data) for h in values]\n',[]),
 ('AD-COMP-U',h+'f=h.sha1\nitems=[(f:=unknown) for x in values]\nf(data)\n',[]),
 ('AD-GEN-P',h+'g=(h.sha512(data) for x in h.sha384(payload))\n',[(2,'SHA-384')]),
 ('AD-GEN-N',h+'g=(h.sha512(data) for x in values)\n',[]),
 ('AD-DICT-P',h+'m={"digest":h.sha384}\nm["digest"](data)\n',[(3,'SHA-384')]),
 ('AD-DICT-N',h+'m={"digest":h.sha384}\nm["digest"]=other\nm["digest"](data)\n',[]),
 ('AD-DICT-U',h+'m={"digest":h.sha384}\nopaque(m)\nm["digest"](data)\n',[]),
 ('AD-DICT-DYNAMIC',h+'m={"digest":h.sha384}\nm[key](data)\n',[]),
 ('AD-DICT-SHADOW',h+'h=fake\nm={"digest":h.sha384}\nm["digest"](data)\n',[]),
 ('AD-AWAIT-ESCAPE',h+'async def make():return h.sha1\nasync def app():\n f=await make()\n g=f\n opaque(g)\n f(payload)\n',[]),
 ('AD-AWAIT-NOESCAPE',h+'async def make():return h.sha1\nasync def app():\n f=await make()\n opaque(payload)\n f(payload)\n',[(6,'SHA-1')]),
]
def request(files):return {'version':1,'files':[{'path':p,'source':v} for p,v in files.items()]}
settings=[
 ('AD-SPREAD-P',{'settings.py':'from flask import Flask\napp=Flask(__name__)\na={"DEBUG":True}\nb={"DEBUG":False}\napp.config.update({**a,**b})\n'},'setting',('DEBUG','known',False)),
 ('AD-SPREAD-N',{'app.py':'from flask import Flask\napp=Flask(__name__)\na={"DEBUG":True}\napp.config.update({**a,**external})\n'},'role',('flask','config-update-declaration','ambiguous-declaration',{})),
 ('AD-SPREAD-U',{'app.py':'from flask import Flask\napp=Flask(__name__)\napp.config.update(**{"DEBUG":True},DEBUG=False)\n'},'role',('flask','config-update-declaration','ambiguous-declaration',{})),
 ('AD-SPREAD-DUP',{'app.py':'from flask import Flask\napp=Flask(__name__)\napp.config.update({"DEBUG":True},**{"DEBUG":False})\n'},'setting',('DEBUG','known',False)),
 ('AD-DEP-U',{'app.py':'from fastapi import Depends\ndef dep():pass\ndef run(x=Depends(dep,**opaque)):return x\n'},'role',('fastapi','dependency-declaration','ambiguous-declaration',{'localCallableKnown':False,'cachePolicy':'unknown'})),
 ('AD-DEP-DUP',{'app.py':'from fastapi import Depends\ndef dep():pass\ndef run(x=Depends(dep,dependency=dep)):return x\n'},'role',('fastapi','dependency-declaration','ambiguous-declaration',{'localCallableKnown':False})),
 ('AD-CLIENT-U',{'app.py':'from httpx import AsyncClient\nclient=AsyncClient(verify=False,**opaque)\n'},'role',('http-client','client-constructor-declaration','declared',{'verifyState':'unknown'})),
 ('AD-LIFE-U',{'app.py':'from fastapi import FastAPI\nasync def life(app):yield\napp=FastAPI(lifespan=life,**opaque)\n'},'role',('fastapi','lifespan-declaration','ambiguous-declaration',{'localCallableKnown':False})),
 ('AD-DJ-SHADOW',{'django.py':'class Client:pass\n','app.py':'from django.test import Client\nClient()\n'},'absent',('django','test-client-declaration')),
 ('AD-FLASK-SHADOW',{'flask/__init__.py':'','app.py':'from flask.sessions import SecureCookieSessionInterface\nSecureCookieSessionInterface()\n'},'absent',('flask','session-signer-declaration')),
 ('AD-FASTAPI-SHADOW',{'fastapi.py':'','app.py':'from fastapi.security import HTTPBearer\nHTTPBearer()\n'},'absent',('fastapi','security-scheme-declaration')),
 ('AD-FLASK-REFERENCE',{'app.py':'from flask import Flask\napp=Flask(__name__)\nx=app.before_request\n'},'absent',('flask','request-hook-declaration')),
 ('AD-DB-P',{'settings.py':'DATABASES={"private-canary":{"ENGINE":"django.db.backends.postgresql","PASSWORD":"private-canary","OPTIONS":{"sslmode":"verify-full"}}}\n'},'role',('django','database-tls-configuration','declared',{'provider':'django-postgresql','sslMode':'verify-full','runtimeSelection':'unverified'})),
 ('AD-DB-N',{'settings.py':'DATABASES={"default":{"ENGINE":"fake.backend","OPTIONS":{"sslmode":"require"}}}\n'},'role',('django','database-tls-configuration','ambiguous-declaration',{'provider':'unknown','sslMode':'unknown'})),
 ('AD-DB-U',{'settings.py':'DATABASES={"default":{"ENGINE":"django.db.backends.postgresql","OPTIONS":{"sslmode":opaque}}}\n'},'absent',('django','database-tls-configuration')),
 ('AD-FLASK-OPAQUE-HOOK',{'app.py':'from flask import Flask\napp=Flask(__name__)\napp.before_request(opaque)\n'},'role',('flask','request-hook-declaration','ambiguous-declaration',{'localCallableKnown':False})),
]
def main():
 root=Path(sys.argv[1]).resolve() if len(sys.argv)>1 else R
 w=runpy.run_path(str(root/'src/lib/python-flow.py'));s=runpy.run_path(str(root/'src/lib/python-settings-context.py'));rows=[]
 for id,src,exp in flow:
  x=w['analyze_flow'](ast.parse(src),src,'main.py');act=sorted((z['start']['line'],z['algorithm']) for z in x['calls']);ok=act==sorted(exp) and not x['limitReached']
  if id=='AD-ASSERT-P':ok=ok and all(z['conditional'] for z in x['calls'])
  rows.append({'id':id,'state':'pass' if ok else 'fail','expected':exp,'actual':act})
 for id,files,kind,exp in settings:
  req=request(files)
  if id.startswith('AD-DB-'):req['selection']={'settingsModule':'settings'}
  x=s['run'](req)
  if kind=='setting':
   name,state,value=exp;act=[(z['state'],z['value']) for z in x['settings'] if z['key']==name];ok=(state,value) in act
  else:
   provider,role,*rest=exp;act=[(z['certainty'],z['detail']) for z in x['frameworks'] if z['framework']==provider and z['role']==role]
   ok=not act if kind=='absent' else any(cert==rest[0] and all((d or {}).get(k)==v for k,v in rest[1].items()) for cert,d in act)
  if id=='AD-DB-P':ok=ok and 'private-canary' not in json.dumps(x)
  rows.append({'id':id,'state':'pass' if ok else 'fail','expected':exp,'actual':act})
 # Distinct source root collision: module/file and package initializer.
 collision=w['ProjectFlow']({'owner.py':'from hashlib import sha1 as make\n','owner/__init__.py':'from hashlib import sha512 as make\n','main.py':'from owner import make\nmake(data)\n'}).analyze()
 ok=not collision['calls'] and any(z['reason']=='ambiguous-module' for z in collision['issues'])
 rows.append({'id':'AD-ROOT-COLLISION','state':'pass' if ok else 'fail','expected':'no operation; ambiguous module','actual':{'calls':len(collision['calls']),'issues':sorted({z['reason'] for z in collision['issues']})}})
 print(json.dumps({'results':rows,'counts':{k:sum(z['state']==k for z in rows) for k in ('pass','fail')}},sort_keys=True))
 return int(any(z['state']=='fail' for z in rows))
if __name__=='__main__':raise SystemExit(main())
