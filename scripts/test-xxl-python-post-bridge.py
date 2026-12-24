"""Real typed scanner, actual Ajv and advanced inventory projection for post-exposure fixes."""
import argparse,hashlib,json,subprocess,sys,tempfile
from pathlib import Path
p=argparse.ArgumentParser();p.add_argument('--scanner',type=Path,default=Path(__file__).resolve().parents[1]);a=p.parse_args();R=a.scanner.resolve()
N=['node','--disable-warning=MODULE_TYPELESS_PACKAGE_JSON','--import',(R/'scripts/pq-test-register.mjs').as_uri(),str(R/'scripts/fieldproof-native-cli.mjs')]
CANARY='XXL-PY-POST-BRIDGE-PRIVATE'
src='import hashlib as h, hmac as m\nselector=("sha384","sha1")[0]\nh.new(selector,data)\nm.digest(key,b"'+CANARY+'","sha256")\n'
rows=[]
def record(id,ok,actual):rows.append({'id':id,'state':'pass' if ok else 'fail','actual':actual})
with tempfile.TemporaryDirectory(prefix='xxl-post-bridge-') as td:
 t=Path(td);data=t/'source';data.mkdir();(data/'service.py').write_bytes(src.encode())
 for mode,flags in [('local',[]),('restricted',['--redact'])]:
  q=subprocess.run(N+[str(data),'--format','json','--python-syntax',sys.executable,*flags],cwd=R,capture_output=True,timeout=60)
  try:x=json.loads(q.stdout);inventory=x['inventory'];summary=x['summary']
  except (ValueError,KeyError):x={};inventory=[];summary={}
  if mode=='local':
   bound=sorted((v['algorithm'],loc['dataFlow']['resolvedCallee']) for v in inventory for loc in v.get('locations',[]) if loc.get('dataFlow'))
   ok=q.returncode==0 and bound==[('HMAC-SHA256','hmac.digest'),('SHA-384','hashlib.new')]
   record('POST-TYPED-LOCAL',ok,{'exit':q.returncode,'bound':bound,'inventoryOnly':summary.get('inventoryOnly'),'ruleSetVersion':x.get('provenance',{}).get('ruleSetVersion')})
  else:
   labels=sorted(v['algorithm'] for v in inventory);privacy=CANARY.encode() not in q.stdout and str(data).encode() not in q.stdout
   record('POST-TYPED-RESTRICTED',q.returncode==0 and 'HMAC-SHA256' in labels and 'SHA-384' in labels and privacy,{'exit':q.returncode,'labels':labels,'privateCanaryAbsent':privacy})
  verdict=subprocess.run(['node',str(R/'scripts/fieldproof08-schema-check.mjs'),mode],input=q.stdout,cwd=R,capture_output=True,timeout=30)
  record('POST-AJV-'+mode.upper(),verdict.returncode==0,{'exit':verdict.returncode})
 manifest=t/'manifest.json';manifest.write_text(json.dumps({'version':1,'files':[{'path':'service.py','sha256':hashlib.sha256(src.encode()).hexdigest()}]}));out=t/'report.json'
 cli=[sys.executable,'-I','-S','-B',str(R/'scripts/advanced-inventory.py'),'scan','--manifest',str(manifest),'--data-root',str(data),'--output',str(out)]
 q=subprocess.run(cli,cwd=R,capture_output=True,timeout=90)
 try:x=json.loads(out.read_bytes());ops=sorted((r['family'],r['operation'],r['evidence']) for r in x['components'] if r['kind']=='operation' and r['evidence'] in ('bound-call','conditional-call'))
 except (OSError,ValueError,KeyError):x={};ops=[]
 record('POST-ADVANCED-MAC',('HMAC-SHA256','mac','bound-call') in ops and ('SHA-384','digest','bound-call') in ops and CANARY not in json.dumps(x) and x.get('deploymentEvidence')=='not-collected',{'exit':q.returncode,'operations':ops,'status':x.get('status')})
 # An opaque namespace escape must not preserve the stale provider even
 # when both prior and subsequent text labels match a known algorithm.
 source='import hashlib as h\nh.sha1(data)\nopaque(h)\nh.sha384(data)\n'
 (data/'service.py').write_text(source)
 q=subprocess.run(N+[str(data),'--format','json','--python-syntax',sys.executable],cwd=R,capture_output=True,timeout=60)
 try:x=json.loads(q.stdout);bound=sorted((v['algorithm'],loc['dataFlow']['resolvedCallee']) for v in x['inventory'] for loc in v.get('locations',[]) if loc.get('dataFlow'))
 except (ValueError,KeyError):x={};bound=[]
 record('POST-TYPED-ESCAPE',bound==[('SHA-1','hashlib.sha1')] and q.returncode in (0,2),{'exit':q.returncode,'bound':bound,'incomplete':x.get('summary',{}).get('incomplete')})
print(json.dumps({'version':1,'mode':'actual native TypeScript + CPython worker, Ajv, advanced CLI; synthetic inert target','sourceHashes':{n:hashlib.sha256((R/n).read_bytes()).hexdigest() for n in ('src/lib/python-flow.py','src/lib/python-source-context.ts','scripts/xxl/advanced-source-driver.mjs') if (R/n).exists()},'counts':{k:sum(r['state']==k for r in rows) for k in ('pass','fail')},'results':rows},sort_keys=True))
raise SystemExit(any(r['state']=='fail' for r in rows))
