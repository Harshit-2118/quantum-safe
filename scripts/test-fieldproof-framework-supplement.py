"""Verify source-declaration details and secret-only config changes."""
import argparse,hashlib,json,pathlib,subprocess,sys
R=pathlib.Path(__file__).resolve().parents[1];p=argparse.ArgumentParser();p.add_argument('--worker',type=pathlib.Path,required=True);p.add_argument('--js',type=pathlib.Path,required=True);p.add_argument('--output',type=pathlib.Path,required=True);a=p.parse_args()
raw=(R/'scripts/fixtures/fieldproof-framework-supplement.json').read_bytes();plan=json.loads(raw);actual=json.loads(a.js.read_bytes())['actual']
mount=sorted([r for r in actual[plan['expressMountOrder']['state']]['declarationRecords'] if r['role']=='express:mount-declaration'],key=lambda r:r['detail']['declarationOrder'])
targets=[r['detail']['target'] for r in mount]
m_ok=targets==plan['expressMountOrder']['targets'] and all(r['detail']['activation']=='unknown' for r in mount)
def build_state(id):
 row=next(r for r in actual[id]['declarationRecords'] if r['role']=='next:build-config-declaration')
 return row['detail']
b1,b2=build_state(plan['nextBuildContext']['stateKnown']),build_state(plan['nextBuildContext']['stateUnknown'])
b_ok=b1['state']==plan['nextBuildContext']['known'] and b2['state']==plan['nextBuildContext']['unknown'] and b1['runtime']==b2['runtime']=='unknown'
def worker(src):
 req={'version':1,'files':[{'path':'settings.py','source':src}],'selection':{'settingsModule':'settings'}}
 return subprocess.run([sys.executable,'-I','-B',str(a.worker),'--settings-context-v1','--redact'],input=json.dumps(req),text=True,capture_output=True,timeout=20)
x,y=(worker(plan['redaction'][k]) for k in ('first','second'))
data=json.loads(x.stdout);r_ok=x.returncode==y.returncode==0 and x.stdout==y.stdout and 'FP06-CANARY' not in x.stdout+x.stderr+y.stdout+y.stderr and any(r['key']=='SECRET_KEY' and r['value']=={'present':True,'redacted':True} for r in data['settings'])
items=[{'id':'FP06-SUP-MOUNT','state':'pass' if m_ok else 'fail','targets':targets,'mode':'native-TS-test-only-source-declarations','activation':'unknown'},{'id':'FP06-SUP-BUILD','state':'pass' if b_ok else 'fail','known':b1,'unknown':b2,'mode':'native-TS-test-only-source-declarations'},{'id':'FP06-SUP-REDACT','state':'pass' if r_ok else 'fail','byteEqual':x.stdout==y.stdout,'mode':'native-python-redaction','outputSha256':hashlib.sha256(x.stdout.encode()).hexdigest()}]
out={'version':1,'planSha256':hashlib.sha256(raw).hexdigest(),'results':items,'pass':sum(i['state']=='pass' for i in items),'fail':sum(i['state']=='fail' for i in items)}
a.output.write_text(json.dumps(out,sort_keys=True,indent=2)+'\n');print(out['pass'],out['fail'])
raise SystemExit(bool(out['fail']))
