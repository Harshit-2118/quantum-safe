"""Additional authored source-only scope assertions; no sampled code runs."""
import hashlib,json,pathlib,subprocess,sys
R=pathlib.Path(__file__).resolve().parents[1];P=R/'scripts/fixtures/fieldproof-framework-plan.json';plan=json.loads(P.read_bytes())
worker=pathlib.Path(sys.argv[1]);out=pathlib.Path(sys.argv[2])
def run(files):
 q=subprocess.run([sys.executable,'-I','-B',str(worker),'--settings-context-v1','--redact'],input=json.dumps({'version':1,'files':[{k:f[k] for k in ('path','source')} for f in files]}),text=True,capture_output=True,timeout=20)
 j=json.loads(q.stdout);assert 'FP06-CANARY' not in q.stdout+q.stderr
 return j
rows=[]
fl=next(s for s in plan['services'] if s['id']=='FP06-FL2')
for st,expected in zip(fl['states'][:2],[[True,False],[False,False]]):
 j=run(st['files']);keys=sorted([v for v in j['settings'] if v['key']=='WTF_CSRF_ENABLED' and v['container'].startswith('@flask-app:')],key=lambda r:(int(r['container'].split(':')[1].split('-')[-1]),int(r['container'].split(':')[2])))
 got=[v['value'] for v in keys];distinct=len({v['container'] for v in keys})==2
 rows.append({'id':st['id']+'-APP-SCOPE','state':'pass' if got==expected and distinct else 'fail','expected':expected,'actual':got,'distinctContainers':distinct})
# Two additional first-authored fixtures; explicit source declarations only.
life=[{'path':'resource.py','source':'from contextlib import asynccontextmanager\nfrom httpx import AsyncClient\n@asynccontextmanager\nasync def life(app):\n client=AsyncClient(verify=False)\n yield client\n'},{'path':'app.py','source':'from fastapi import FastAPI\nfrom resource import life\napp=FastAPI(lifespan=life)\n'}]
j=run(life);hooks=[x for x in j['frameworks'] if x['role']=='lifespan-declaration'];clients=[x for x in j['frameworks'] if x['role']=='client-constructor-declaration']
ok=any(x['detail']['localCallableKnown'] for x in hooks) and any(x['context']=='async-function-definition' and x['detail']['verifyState']=='literal-disabled' for x in clients)
rows.append({'id':'FP06-LIFE-RESOURCE','state':'pass' if ok else 'fail','sourceDeclarations':{'hook':bool(hooks),'client':bool(clients)},'runtimeResourceLink':'unverified'})
test=[{'path':'app.py','source':'from fastapi import FastAPI\napp=FastAPI()\nasync def dep():return None\n'},{'path':'test_app.py','source':'import pytest\nfrom app import app, dep\nasync def replacement():return None\n@pytest.fixture\ndef substitute():app.dependency_overrides[dep]=replacement\n'}]
j=run(test);over=[x for x in j['frameworks'] if x['role']=='dependency-override-declaration']
ok=any(x['detail']['localCallablesKnown'] and x['context']=='function-definition' for x in over)
rows.append({'id':'FP06-TEST-DI','state':'pass' if ok else 'fail','sourceOverrideDeclaration':bool(over),'fixtureTestIdentity':'not-normalized-by-settings-worker','runtimeSubstitution':'unverified','reasons':j['reasons']})
out.write_text(json.dumps({'version':1,'workerSha256':hashlib.sha256(worker.read_bytes()).hexdigest(),'mode':'native-python-source-context supplemental','results':rows,'pass':sum(x['state']=='pass' for x in rows),'fail':sum(x['state']=='fail' for x in rows)},sort_keys=True,indent=2)+'\n')
print(rows)
